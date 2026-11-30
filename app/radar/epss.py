"""FIRST EPSS ("probability of exploitation in the next 30 days"), shared by collect and summary.

collect looks up every CVE it serves once a day and keeps the scores in kv_state['epss_cache'], so the page can
show and sort by EPSS. A failed lookup keeps yesterday's numbers rather than blanking them.
"""
import json
import logging
import re
import urllib.parse
import urllib.request

from . import config, db

log = logging.getLogger("radar.epss")

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
BATCH = 100
CACHE_KEY = "epss_cache"


def fetch(ids, limit=300, timeout=20):
    """{cve: (epss, percentile)} from FIRST. Stops at the first failure and returns what it has."""
    if not config.EPSS_URL or not ids:
        return {}
    out = {}
    ids = [i for i in dict.fromkeys(ids) if CVE_RE.fullmatch(i)][:limit]
    for n in range(0, len(ids), BATCH):
        url = config.EPSS_URL + "?" + urllib.parse.urlencode({"cve": ",".join(ids[n:n + BATCH]), "limit": BATCH})
        try:
            req = urllib.request.Request(url, headers={"User-Agent": config.USER_AGENT, "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                for d in json.loads(r.read()).get("data") or []:
                    out[d["cve"]] = (float(d.get("epss") or 0), float(d.get("percentile") or 0))
        except Exception as e:
            log.warning("EPSS 조회 실패: %s", e)
            break
    return out


def daily(cur, ids, today_s, limit=8000):
    """Scores for ids, fetched at most once per day. Returns {cve: [epss, percentile]}."""
    cache = db.kv_get(cur, CACHE_KEY) or {}
    m = cache.get("m") or {}
    want = [i for i in dict.fromkeys(ids) if CVE_RE.fullmatch(i)][:limit]
    todo = want if cache.get("day") != today_s else [i for i in want if i not in m]
    got = fetch(todo, limit=limit) if todo else {}
    if got:
        m.update({k: [round(e, 5), round(p, 4)] for k, (e, p) in got.items()})
    full = cache.get("day") == today_s or (todo and len(got) >= len(todo) * 0.9)
    keep = set(want)
    m = {k: v for k, v in m.items() if k in keep}
    db.kv_set(cur, CACHE_KEY, {"day": today_s if full else cache.get("day"), "m": m})
    log.info("EPSS %d건 (새로 조회 %d/%d)", len(m), len(got), len(todo))
    return m


def annotate(item, m, key="id"):
    """Copy of item with epss/epssP added when known."""
    v = m.get(item.get(key) or "")
    return dict(item, epss=v[0], epssP=v[1]) if v else item
