"""Critical CVEs from cvelistV5: what to fetch this run (deltaLog), the 90-day backfill, and the upsert.

Stored items: CVSS 9.0+, or 7.0+ for a widely used product (classify.MAJOR), published in the last RETAIN_DAYS.
"""
import collections
import concurrent.futures as cf
import dataclasses
import datetime as dt
import io
import json
import zipfile

from .classify import MAJOR_MIN_SCORE, is_edge, major_of
from .common import RETAIN_DAYS, get, log, pdate
from .records import RAW, best_cvss, first_cwe, fix_from_record, rec_url, refs_from_record, ssvc, vec_parts

ZIP_URL = "https://github.com/CVEProject/cvelistV5/releases/download/cve_{d}_at_end_of_day/{d}_delta_CVEs_at_end_of_day.zip"
ARCH_KEYS = ("id", "published", "score", "vendor", "product", "major", "av", "pr", "ui", "exploitation", "kev", "edge", "cwe", "assigner")
SKIP = object()   # fetch failed: keep whatever is stored


@dataclasses.dataclass
class Plan:
    full: bool
    reason: str | None   # why this is a full run (None = incremental)
    since: dt.datetime   # deltaLog entries fetched at or after this are applied
    newest: dt.datetime  # next run's cursor
    changed: dict        # {cve id: record URL}


def plan(prior_meta, have_kevcache, full_flag, today):
    """Read cvelistV5 deltaLog (~30 days) and decide between a full rebuild and an incremental run."""
    delta = json.loads(get(RAW + "deltaLog.json", 180))
    times = [pdate(d["fetchTime"]) for d in delta]
    oldest, newest = min(times), max(times)

    cursor = pdate(prior_meta.get("deltaCursor"))
    reason = None
    if full_flag:
        reason = "--full"
    elif not cursor:
        reason = "no cursor in state"
    elif not have_kevcache:
        reason = "no kevcache in state"
    elif cursor - dt.timedelta(hours=1) < oldest:
        reason = "cursor older than deltaLog window"
    full = reason is not None
    today0 = dt.datetime.combine(today, dt.time(0), tzinfo=dt.timezone.utc)
    since = today0 if full else cursor - dt.timedelta(hours=1)

    changed = {}
    for d, t in zip(delta, times):
        if t >= since:
            for n in d.get("new", []) + d.get("updated", []):
                changed[n["cveId"]] = n["githubLink"]
    log.info("mode %s since %s changed %d", "FULL (" + reason + ")" if full else "INCREMENTAL", since.isoformat(), len(changed))
    return Plan(full, reason, since, newest, changed)


def process_record(rec, retain_cut):
    """CVE record -> stored item, or None when it does not qualify (any more)."""
    meta = rec.get("cveMetadata", {})
    cid = meta.get("cveId")
    if not cid or meta.get("state") != "PUBLISHED":
        return None
    tp = pdate(meta.get("datePublished"))
    if not tp or tp < retain_cut:
        return None
    c = best_cvss(rec)
    if not c:
        return None
    cna = rec.get("containers", {}).get("cna", {})
    aff = cna.get("affected", []) or []
    vendor = (aff[0].get("vendor", "") if aff else "")[:80]
    product = (aff[0].get("product", "") if aff else "")[:80]
    major = major_of(vendor, meta.get("assignerShortName", ""))
    if c[0] < 9.0 and not (major and c[0] >= MAJOR_MIN_SCORE):
        return None
    desc = next((d["value"] for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), "")
    vp = vec_parts(c[1])
    sv = ssvc(rec)
    products = []
    for a in aff:
        pn = (a.get("product") or "")[:60]
        if pn and pn not in products:
            products.append(pn)
    return {
        "id": cid, "published": tp.date().isoformat(), "score": c[0], "cvssVersion": c[3], "vector": c[1], "scoreSource": c[2],
        "vendor": vendor, "product": product, "cwe": first_cwe(cna)[:40], "summary": desc[:420],
        "assigner": meta.get("assignerShortName", ""), "exploitation": sv.get("exploitation"),
        "automatable": sv.get("automatable"), "techImpact": sv.get("technical impact"),
        "av": vp.get("AV"), "pr": vp.get("PR"), "ui": vp.get("UI"), "kev": False, "edge": False,
        "refs": refs_from_record(cna), "fix": fix_from_record(cna), "major": major, "products": products[:6],
    }


def _iter_zips(days, workers=4):
    """Yield (day, ZipFile|None) in order while keeping at most `workers` downloads in memory."""
    def fetch(d):
        try:
            return zipfile.ZipFile(io.BytesIO(get(ZIP_URL.format(d=d), 300)))
        except Exception as e:
            log.warning("zip failed %s %s", d, e)
            return None
    with cf.ThreadPoolExecutor(workers) as ex:
        pending = collections.deque()
        it = iter(days)
        for d in it:
            pending.append((d, ex.submit(fetch, d)))
            if len(pending) >= workers:
                break
        while pending:
            d, fut = pending.popleft()
            nxt = next(it, None)
            if nxt is not None:
                pending.append((nxt, ex.submit(fetch, nxt)))
            yield d, fut.result()


def _backfill(crit_map, today, retain_cut, stats):
    """Full run: replay RETAIN_DAYS of daily delta archives (each holds every record changed that day), oldest first."""
    zdays = [(today - dt.timedelta(days=i)).isoformat() for i in range(RETAIN_DAYS, 0, -1)]
    for i, (d, z) in enumerate(_iter_zips(zdays)):
        if z is None:
            stats["zipFailed"] += 1
            continue
        for name in z.namelist():
            if not name.endswith(".json"):
                continue
            try:
                rec = json.loads(z.read(name))
            except Exception:
                continue
            cid = rec.get("cveMetadata", {}).get("cveId")
            if not cid:
                continue
            r = process_record(rec, retain_cut)
            if r is None:
                crit_map.pop(cid, None)
            else:
                crit_map[cid] = r
        z.close()
        if (i + 1) % 10 == 0:
            log.info("backfill %d/%d days, items %d", i + 1, len(zdays), len(crit_map))
    log.info("backfill days %d zip failures %d items %d", len(zdays), stats["zipFailed"], len(crit_map))


def collect(p, prior_crit, now, today):
    """Apply this run's changes to the stored items. Returns ({cve id: item}, counters)."""
    retain_cut = now - dt.timedelta(days=RETAIN_DAYS)
    retain_d = retain_cut.date().isoformat()
    crit_map = {} if p.full else {c["id"]: c for c in prior_crit if c.get("published", "") >= retain_d}
    stats = {"added": 0, "updated": 0, "removed": 0, "skipped": 0, "zipFailed": 0}
    if p.full:
        _backfill(crit_map, today, retain_cut, stats)

    def fetch(item):
        cid, url = item
        try:
            rec = json.loads(get(url))
        except Exception:
            return cid, SKIP
        return cid, process_record(rec, retain_cut)

    # items stored before "products" existed are re-read once
    need_upgrade = [] if p.full else [cid for cid, c in crit_map.items() if "products" not in c and cid not in p.changed]
    targets = dict(p.changed)
    for cid in need_upgrade:
        targets[cid] = rec_url(cid)
    with cf.ThreadPoolExecutor(32) as ex:
        for cid, r in ex.map(fetch, targets.items()):
            if r is SKIP:
                stats["skipped"] += 1
                continue
            if r is None:
                if cid in crit_map:
                    del crit_map[cid]
                    stats["removed"] += 1
                continue
            if cid in crit_map:
                stats["updated"] += 1
            else:
                stats["added"] += 1
            crit_map[cid] = r
    return crit_map, stats


def flag(items, prior_by, kev_ids, events):
    """Re-derive major/kev/edge (so list changes apply to stored items) and append exploitation upgrades
    (crit_active, crit_poc) seen since the last run. Returns the items as a list."""
    out = list(items)
    for c in out:
        c["major"] = major_of(c["vendor"], c.get("assigner", ""))
        c["kev"] = c["id"] in kev_ids
        c["edge"] = is_edge(c["vendor"], c["product"])
        p = prior_by.get(c["id"])
        if p is not None:
            pe, ne = p.get("exploitation"), c.get("exploitation")
            if ne == "active" and pe != "active":
                events.append({"type": "crit_active", "id": c["id"], "vendor": c["vendor"], "product": c["product"]})
            elif ne in ("poc", "public poc") and pe not in ("poc", "public poc", "active"):
                events.append({"type": "crit_poc", "id": c["id"], "vendor": c["vendor"], "product": c["product"]})
    return out


def archive_item(c):
    """Compact form for the archive snapshot (older than the 14-day window)."""
    o = {k: c.get(k) for k in ARCH_KEYS if c.get(k) not in (None, "", [], False)}
    o["summary"] = c["summary"][:140]
    if c.get("fix"):
        o["fix"] = c["fix"][:2]
    if c.get("refs"):
        o["refs"] = c["refs"][:1]
    return o
