"""NVD CVE API 2.0, queried synchronously while the request waits: keyword + publication window.

Without NVD_API_KEY the API allows 5 requests per 30 seconds, so requests are spaced ~6.5 s apart (about 40 s for
the default topics). With a key the limit is 50 per 30 seconds.
"""
import datetime as dt
import json
import time
import urllib.error
import urllib.parse
import urllib.request

from .. import config
from .common import log

PAGE = 2000          # NVD maximum per page
MAX_PAGES = 3


class NvdError(RuntimeError):
    pass


class _Pacer:
    def __init__(self):
        self.last = 0.0

    def wait(self):
        gap = 0.8 if config.NVD_API_KEY else 6.5
        d = self.last + gap - time.monotonic()
        if d > 0:
            time.sleep(d)
        self.last = time.monotonic()


def _get(url, pacer, tries=3):
    headers = {"User-Agent": config.USER_AGENT, "Accept": "application/json"}
    if config.NVD_API_KEY:
        headers["apiKey"] = config.NVD_API_KEY
    last = None
    for attempt in range(tries):
        pacer.wait()
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=config.NVD_TIMEOUT) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            last = NvdError(f"NVD HTTP {e.code}: {e.read()[:200].decode('utf-8', 'replace')}")
            if e.code in (400, 401, 404):
                raise last
            time.sleep(6 * (attempt + 1))           # 403/429/5xx: rate limit or outage
        except Exception as e:
            last = NvdError(f"NVD 요청 실패: {e}")
    raise last


def _ts(d, end=False):
    return d.isoformat() + ("T23:59:59.999" if end else "T00:00:00.000")


def search(keyword, start, end, pacer=None):
    """Raw NVD 'cve' objects published between start and end (dates, at most 120 days apart)."""
    pacer = pacer or _Pacer()
    out, idx = [], 0
    for _ in range(MAX_PAGES):
        qs = urllib.parse.urlencode({"keywordSearch": keyword, "pubStartDate": _ts(start), "pubEndDate": _ts(end, True),
                                     "resultsPerPage": PAGE, "startIndex": idx})
        res = _get(config.NVD_URL + "?" + qs, pacer)
        vulns = res.get("vulnerabilities") or []
        out += [v["cve"] for v in vulns if isinstance(v, dict) and v.get("cve")]
        idx += len(vulns)
        if not vulns or idx >= int(res.get("totalResults") or 0):
            break
    log.info("NVD '%s' %s~%s: %d건", keyword, start, end, len(out))
    return out


def fetch_all(queries, days, today=None):
    """{query: [cve, ...]} for every query, run one after another. A failing query is reported, not fatal,
    unless every query fails."""
    today = today or dt.date.today()
    start = today - dt.timedelta(days=max(1, min(days, 120)) - 1)
    pacer, got, errors = _Pacer(), {}, {}
    for q in queries:
        try:
            got[q] = search(q, start, today, pacer)
        except Exception as e:
            log.warning("NVD 검색 실패 '%s': %s", q, e)
            errors[q] = str(e)[:200]
    if not got:
        raise NvdError("NVD 검색이 모두 실패했습니다: " + "; ".join(f"{k}: {v}" for k, v in errors.items()))
    return got, errors, start


# ---------- reading one NVD record
def _metric(cve):
    """(score, vector, source) preferring CVSS 4.0 > 3.1 > 3.0, Primary over Secondary."""
    m = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        arr = m.get(key) or []
        arr = sorted(arr, key=lambda x: 0 if x.get("type") == "Primary" else 1)
        for x in arr:
            d = x.get("cvssData") or {}
            if d.get("baseScore") is not None:
                return float(d["baseScore"]), d.get("vectorString") or "", x.get("source") or ""
    return None, "", ""


def _cwe(cve):
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            v = d.get("value") or ""
            if v.startswith("CWE-"):
                return v
    return ""


def _ranges(cve, limit=6):
    """Affected version ranges from the CPE configuration: ["6.1 ~ <6.1.115", "<6.6.60", …] (NVD-analysed records only)."""
    out = []
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue
                prod = (m.get("criteria") or "").split(":")[4:5]
                s = m.get("versionStartIncluding") or m.get("versionStartExcluding") or ""
                e = m.get("versionEndExcluding")
                ei = m.get("versionEndIncluding")
                if not (e or ei):
                    continue
                r = (prod[0] + " " if prod and prod[0] not in ("linux_kernel",) else "") + (s + " ~ " if s else "") + ("<" + e if e else "≤" + ei)
                if r not in out:
                    out.append(r)
                if len(out) >= limit:
                    return out
    return out


def item(cve):
    desc = next((d.get("value") for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "") or ""
    score, vector, src = _metric(cve)
    return {
        "id": cve.get("id"), "published": (cve.get("published") or "")[:10], "status": cve.get("vulnStatus") or "",
        "desc": desc, "score": score, "vector": vector, "scoreSource": src, "cwe": _cwe(cve),
        "kev": bool(cve.get("cisaExploitAdd")), "kevAdded": cve.get("cisaExploitAdd") or "",
        "kevAction": (cve.get("cisaRequiredAction") or "")[:200], "ranges": _ranges(cve),
        "refs": [r.get("url") for r in (cve.get("references") or [])[:3] if r.get("url")],
    }
