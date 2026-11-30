"""KISA 보호나라 security notices: normalize the scraped list (radar/kisa.py), merge with the stored ones,
and fetch a few notice bodies per run (affected products, versions and CVEs are only in the body)."""
import re
import time

from .. import config, kisa as kisa_mod
from .common import KISA_KEEP_DAYS, days_ago, log

KISA_VENDOR = re.compile(r"^(.+?)\s*(?:제품\s*)?보안\s*(?:업데이트|조치)\s*권고")
KISA_VENDOR2 = re.compile(r"^([A-Za-z0-9][A-Za-z0-9.+_ -]{0,30}?)\s*(?:신규\s*)?(?:보안\s*)?취약점")
KISA_VENDOR3 = re.compile(r"^([A-Za-z0-9가-힣.+_-]+)(?:\s+[A-Za-z0-9가-힣.+_-]+)?\s*(?:대상|이용자|사용자)\b")
KISA_BODY_VENDOR = re.compile(r"o\s+([A-Za-z0-9가-힣.+_ -]{2,30}?)(?:社)?(?:는|은)\s")
KISA_DETAIL_MAX = 15      # notice bodies fetched per run (new notices first; the rest on later runs)


def kisa_norm(it):
    m = re.search(r"nttId=(\d+)", str(it.get("url", "") or ""))
    if m:
        ntt = m.group(1)
    elif re.fullmatch(r"\d+", str(it.get("nttId", ""))):
        ntt = str(it["nttId"])
    else:
        return None
    title = " ".join(str(it.get("title", "")).split())[:200]
    date = str(it.get("date", ""))[:10]
    if not title or not re.match(r"^\d{4}-\d{2}-\d{2}$", date):
        return None
    vm = KISA_VENDOR.match(title)
    vm2 = None if vm else KISA_VENDOR2.match(title)
    vm3 = None if (vm or vm2) else KISA_VENDOR3.match(title)
    vendor = (vm or vm2 or vm3).group(1).strip() if (vm or vm2 or vm3) else ""
    out = {"ntt": ntt, "title": title, "date": date,
           "url": f"https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000133&nttId={ntt}&menuNo=205020",
           "vendor": vendor, "kind": "update" if vm else ("vuln" if vm2 else "notice"),
           "cves": sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", title)))}
    if it.get("body"):
        kisa_add_body(out, {"body": it["body"], "cves": it.get("cves") or []})
    return out


def kisa_add_body(k, detail):
    """Merge a fetched notice body into a normalized notice: body text, CVEs from the body, vendor fallback."""
    k["body"] = detail.get("body") or ""
    k["cves"] = sorted(set(k.get("cves") or []) | set(detail.get("cves") or []))
    if not k.get("vendor"):
        m = KISA_BODY_VENDOR.search(k["body"])
        if m:
            k["vendor"] = m.group(1).strip()
    return k


def _fetch_list(override, skip):
    """(raw list or None, status). override replaces the boho.or.kr scrape (testing)."""
    if override is not None:
        return override, "skipped"
    if skip or not config.KISA_ENABLED:
        return None, "skipped"
    try:
        raw = kisa_mod.fetch()
    except Exception as e:
        log.warning("KISA 수집 실패: %s", e)
        raw = None
    return raw, ("failed" if raw is None else "skipped")


def _fetch_bodies(kisa_map, keep_from):
    todo = sorted([k for k in kisa_map.values() if "body" not in k and k["date"] >= keep_from], key=lambda k: k["date"], reverse=True)
    got = 0
    for k in todo[:KISA_DETAIL_MAX]:
        d = kisa_mod.fetch_detail(k["url"])
        if d:
            kisa_add_body(k, d)
            got += 1
        time.sleep(0.5)
    if todo:
        log.info("KISA 본문 %d/%d건 (남은 %d건은 다음 수집 때)", got, min(len(todo), KISA_DETAIL_MAX), max(0, len(todo) - KISA_DETAIL_MAX))


def collect(prior_kisa, override, skip, today):
    """Returns (notices of the last KISA_KEEP_DAYS newest first, status ok|failed|skipped, number new this run)."""
    kisa_map = {k["ntt"]: k for k in prior_kisa if k.get("ntt")}
    keep_from = days_ago(today, KISA_KEEP_DAYS)
    new = 0
    raw, status = _fetch_list(override, skip)
    if raw is not None:
        if isinstance(raw, list) and raw:
            for it in raw:
                n = kisa_norm(it) if isinstance(it, dict) else None
                if n:
                    if n["ntt"] not in kisa_map and n["date"] >= keep_from:
                        new += 1
                    prev = kisa_map.get(n["ntt"])
                    if prev and prev.get("body") and not n.get("body"):
                        kisa_add_body(n, prev)      # keep the body fetched on an earlier run
                    kisa_map[n["ntt"]] = n
            status = "ok"
        else:
            status = "failed"
    if override is None and not skip and config.KISA_ENABLED and status == "ok":
        _fetch_bodies(kisa_map, keep_from)
    items = sorted([k for k in kisa_map.values() if k["date"] >= keep_from], key=lambda k: (k["date"], k["ntt"]), reverse=True)
    return items, status, new
