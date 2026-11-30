"""One collection run, step by step. Each step lives in its own module; this file only wires them together."""
import datetime as dt
import json
import os

from .. import config, db, epss
from . import changes as changes_mod, cve, insights as insights_mod, kev, kisa_notices, packages, store, updates as updates_mod
from .classify import is_hot
from .common import DAYS_CVE, DAYS_KEV_LIST, RETAIN_DAYS, days_ago, log


def run(full=False, kisa_items=None, skip_kisa=False, skip_packages=False):
    """One collection run. Returns the summary dict. kisa_items overrides the boho.or.kr scrape (testing)."""
    work = config.WORK_DIR
    os.makedirs(work, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)

    conn = db.connect()
    try:
        with db.advisory_lock(conn, db.LOCK_COLLECT) as got:
            if not got:
                raise RuntimeError("다른 수집 작업이 이미 실행 중입니다")
            return _run(conn, full, kisa_items, skip_kisa, skip_packages, work, now)
    finally:
        conn.close()


def _load_state(conn):
    with conn.cursor() as cur:
        prior_meta = db.get_snapshot(cur, "meta", {}) or {}
        cur.execute("SELECT item FROM cve_store")
        prior_crit = [r[0] for r in cur.fetchall()]
        cur.execute("SELECT cve_id, row FROM kev_cache")
        kevcache = {k: list(v) for k, v in cur.fetchall()}
        cur.execute("SELECT item FROM kisa_notices")
        prior_kisa = [r[0] for r in cur.fetchall()]
        cur.execute("SELECT item FROM change_days ORDER BY day DESC")
        prior_changes = [r[0] for r in cur.fetchall()]
        prior_pkg = db.get_snapshot(cur, "packages", {}) or {}
    conn.commit()
    return prior_meta, prior_crit, kevcache, prior_kisa, prior_changes, prior_pkg


def _epss_scores(conn, ids, today_s):
    """FIRST EPSS, fetched once a day and cached in kv_state. Empty on failure: the run goes on without scores."""
    try:
        with conn.cursor() as cur:
            ep = epss.daily(cur, ids, today_s)
        conn.commit()
        return ep
    except Exception as e:
        log.warning("EPSS 단계 실패, 점수 없이 계속: %s", e)
        conn.rollback()
        return {}


def _run(conn, full_flag, kisa_override, skip_kisa, skip_packages, work, now):
    today = now.date()
    today_s = today.isoformat()
    prior_meta, prior_crit, kevcache, prior_kisa, prior_changes, prior_pkg = _load_state(conn)
    prior_crit_by = {c["id"]: c for c in prior_crit}
    prior_kevcache = {k: list(v) for k, v in kevcache.items()}
    events = []  # diff events for changes

    # ---------- 1. downloads: KEV catalog, then what changed in cvelistV5
    catalog = kev.fetch_catalog()
    kv = catalog["vulnerabilities"]
    kev_ids = {v["cveID"] for v in kv}
    kv_by = {v["cveID"]: v for v in kv}
    plan = cve.plan(prior_meta, bool(kevcache), full_flag, today)

    # ---------- 2. KEV enrichment (cached)
    kevcache, kev_fetched, kev_fail = kev.enrich(kevcache, kev_ids, plan.changed, plan.full)
    kev_all = kev.build_items(kv, kevcache, prior_kevcache, events)

    # ---------- 3. critical CVEs (upsert)
    crit_map, cstats = cve.collect(plan, prior_crit, now, today)
    crit_all = cve.flag(crit_map.values(), prior_crit_by, kev_ids, events)
    kev.exploitation_events(kevcache, prior_kevcache, kv_by, crit_map, events)
    crit_all.sort(key=lambda r: (r["published"], r["score"]), reverse=True)   # stored: 90 days, >=9.0 or major >=7.0
    cut_d = (now - dt.timedelta(days=DAYS_CVE)).date().isoformat()
    recent9 = [c for c in crit_all if c["score"] >= 9.0 and c["published"] >= cut_d]    # insights window: 14 days, >=9.0
    archive9_src = [c for c in crit_all if c["score"] >= 9.0 and c["published"] < cut_d]
    log.info("critical %d added %d updated %d removed %d fetch-failed %d events %d", len(recent9),
             cstats["added"], cstats["updated"], cstats["removed"], cstats["skipped"], len(events))

    # ---------- 4. the other sources
    changes = changes_mod.merge(prior_changes, events, bool(prior_kevcache or prior_crit), now, today)
    kisa_items, kisa_status, kisa_new = kisa_notices.collect(prior_kisa, kisa_override, skip_kisa, today)
    pkg_ghsa, pkg_mal, pkg_status = packages.collect(prior_pkg, skip_packages, work, today, kev_ids)

    # ---------- 5. derived views
    insights = insights_mod.build(kev_all, recent9, today)
    updates = updates_mod.build(crit_all, kev_ids)
    kev_list = sorted([k for k in kev_all if k["added"] >= days_ago(today, DAYS_KEV_LIST)], key=lambda k: k["added"], reverse=True)
    archive9 = [cve.archive_item(c) for c in archive9_src]

    # ---------- 6. FIRST EPSS for everything the page lists
    ep = _epss_scores(conn, [k["id"] for k in kev_list] + [c["id"] for c in recent9] + [it["id"] for g in updates for it in g["items"]]
                      + [x["cve"] for x in pkg_ghsa if x.get("cve")] + [c["id"] for c in archive9], today_s)
    kev_list = [epss.annotate(k, ep) for k in kev_list]
    recent9_ep = [epss.annotate(c, ep) for c in recent9]
    archive9 = [epss.annotate(c, ep) for c in archive9]
    for g in updates:
        g["items"] = [epss.annotate(it, ep) for it in g["items"]]
    pkg_ghsa = [epss.annotate(x, ep, "cve") for x in pkg_ghsa]

    # ---------- 7. snapshots served to the page
    meta = {"generatedAt": now.isoformat(timespec="seconds"), "kevCatalogVersion": catalog.get("catalogVersion"),
            "kevTotal": catalog.get("count"), "windowCveDays": DAYS_CVE, "windowKevDays": DAYS_KEV_LIST,
            "kevCount": len(kev_list), "criticalCount": len(recent9), "storedCount": len(crit_all), "retainDays": RETAIN_DAYS,
            "deltaCursor": plan.newest.isoformat(), "mode": "full" if plan.full else "incremental",
            "kisaStatus": kisa_status, "kisaFetchedAt": now.isoformat(timespec="seconds") if kisa_status == "ok" else prior_meta.get("kisaFetchedAt"),
            "pkgStatus": pkg_status, "schedule": config.COLLECT_CRON, "scheduleTz": config.TZ}
    docs = {"meta": meta, "insights": insights, "kev": {"items": kev_list}, "critical": {"items": recent9_ep},
            "archive": {"items": archive9}, "updates": {"items": updates},
            "kisa": {"items": kisa_items}, "changes": changes,
            "packages": {"updatedAt": meta["generatedAt"], "ghsaDays": packages.PKG_DAYS, "malDays": packages.MAL_DAYS,
                         "ghsa": pkg_ghsa, "mal": pkg_mal, "_status": pkg_status}}

    # ---------- 8. write everything in one transaction
    by_id = {c["id"]: c for c in crit_all}
    cands = store.translation_candidates(kev_list, recent9_ep, updates, by_id, pkg_ghsa, archive9_src)
    sizes, tq = store.save(conn, docs, crit_all, kevcache, kisa_items, changes, cands, {g["gid"] for g in updates})

    summary = {"mode": meta["mode"], "reason": plan.reason, "since": plan.since.isoformat(), "cursor": meta["deltaCursor"],
               "changedRecords": len(plan.changed), "kevEnrichFetched": kev_fetched, "kevTotal": len(kev_ids),
               "kevNew7d": sum(1 for k in kev_all if k["added"] >= days_ago(today, 7)),
               "critical": len(recent9), "critAdded": cstats["added"], "critUpdated": cstats["updated"], "critRemoved": cstats["removed"],
               "fetchFailed": cstats["skipped"] + kev_fail, "zipFailed": cstats["zipFailed"], "stored": len(crit_all), "updateGroups": len(updates),
               "hot": sum(1 for c in recent9 if is_hot(c)), "events": len(events),
               "pkgStatus": pkg_status, "pkgAdvisories": len(pkg_ghsa), "pkgCritical": sum(1 for x in pkg_ghsa if x["sev"] == "C"),
               "pkgMalicious": len(pkg_mal), "kisaStatus": kisa_status, "kisaNew": kisa_new, "kisaTotal": len(kisa_items),
               "translation": tq, "sizes": sizes}
    log.info("collect done %s", json.dumps({k: v for k, v in summary.items() if k != "sizes"}, ensure_ascii=False))
    return summary
