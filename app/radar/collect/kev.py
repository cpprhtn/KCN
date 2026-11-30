"""CISA KEV catalog, enriched from the CVE records (cached per CVE in kev_cache)."""
import concurrent.futures as cf
import datetime as dt
import json

from .classify import is_edge
from .common import get, log, pdate
from .records import best_cvss, fix_from_record, rec_url, refs_from_notes, refs_from_record, ssvc, vec_parts

KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
KCACHE_LEN = 13  # [pub, score, ver, src, av, pr, ui, automatable, techImpact, refs, fix, ransomware, exploitation]


def fetch_catalog():
    return json.loads(get(KEV_URL, 90))


def _enrich_one(cid):
    """kev_cache row for one CVE, or None when its record could not be read."""
    try:
        rec = json.loads(get(rec_url(cid)))
    except Exception:
        return cid, None
    cna = rec.get("containers", {}).get("cna", {})
    tp = pdate(rec.get("cveMetadata", {}).get("datePublished"))
    c = best_cvss(rec)
    sv = ssvc(rec)
    vp = vec_parts(c[1] if c else "")
    return cid, [tp.date().isoformat() if tp else None, c[0] if c else None, c[3] if c else None, c[2] if c else None,
                 vp.get("AV"), vp.get("PR"), vp.get("UI"), sv.get("automatable"), sv.get("technical impact"),
                 refs_from_record(cna), fix_from_record(cna), None, sv.get("exploitation")]


def enrich(kevcache, kev_ids, changed, full):
    """Re-fetch new KEV IDs, IDs changed in the deltaLog and old-format rows (all of them on a full run).
    Returns (kevcache trimmed to the catalog, number fetched, number that failed and had no cached row)."""
    if full:
        need = sorted(kev_ids)
    else:
        need = sorted({c for c in kev_ids if c not in kevcache or len(kevcache[c]) < KCACHE_LEN or c in changed})
    failed = 0
    with cf.ThreadPoolExecutor(32) as ex:
        for cid, row in ex.map(_enrich_one, need):
            if row:
                kevcache[cid] = row
            elif cid not in kevcache:
                failed += 1
    kevcache = {k: (list(v) + [None] * KCACHE_LEN)[:KCACHE_LEN] for k, v in kevcache.items() if k in kev_ids}
    log.info("kev enrich fetched %d failed(new) %d", len(need), failed)
    return kevcache, len(need), failed


def build_items(kv, kevcache, prior_kevcache, events):
    """KEV catalog entries joined with their cache rows. Records the ransomware flag in kevcache and
    appends a kev_ransomware event when it turned to Known since the last run."""
    out = []
    for v in kv:
        cid = v["cveID"]
        c = kevcache.get(cid) or [None] * KCACHE_LEN
        rw = v.get("knownRansomwareCampaignUse", "Unknown")
        prev = prior_kevcache.get(cid)
        if prev and len(prev) >= 12 and prev[11] and prev[11] != "Known" and rw == "Known":
            events.append({"type": "kev_ransomware", "id": cid, "vendor": v["vendorProject"], "product": v["product"]})
        c[11] = rw
        kevcache[cid] = c
        lag = (dt.date.fromisoformat(v["dateAdded"]) - dt.date.fromisoformat(c[0])).days if c[0] else None
        note_refs = refs_from_notes(v.get("notes", ""))
        refs = (note_refs + [u for u in (c[9] or []) if u not in note_refs])[:3]
        out.append({
            "id": cid, "vendor": v["vendorProject"], "product": v["product"], "name": v["vulnerabilityName"],
            "added": v["dateAdded"], "due": v["dueDate"], "action": v["requiredAction"][:300],
            "ransomware": rw, "forensic": str(v.get("forensicTriage", "")).lower() == "yes",
            "summary": v["shortDescription"][:420],
            "cwes": v.get("cwes", []) or [], "published": c[0], "lagDays": lag, "score": c[1], "cvssVersion": c[2],
            "scoreSource": c[3], "av": c[4], "pr": c[5], "ui": c[6], "automatable": c[7], "techImpact": c[8],
            "refs": refs, "fix": c[10] or [], "edge": is_edge(v["vendorProject"], v["product"]),
        })
    return out


def exploitation_events(kevcache, prior_kevcache, kv_by, crit_ids, events):
    """KEV-listed CVEs outside the critical store: SSVC exploitation turned "active" since the last run."""
    for cid, row in kevcache.items():
        prev = prior_kevcache.get(cid)
        if prev and len(prev) >= KCACHE_LEN and row[12] == "active" and prev[12] not in ("active", None) and cid not in crit_ids:
            v = kv_by[cid]
            events.append({"type": "crit_active", "id": cid, "vendor": v["vendorProject"], "product": v["product"]})
