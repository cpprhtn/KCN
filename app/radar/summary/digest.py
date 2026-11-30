"""The model's input: the last WINDOW_DAYS of stored snapshots, as Korean sections the prompt refers to by source name.

build_digest also returns every id that appears in the input (allowed), so response.parse can drop made-up ones.
"""
import datetime as dt
import re

from .. import config, db, epss, rss
from .common import CVE_RE, clip, today as _today

WINDOW_DAYS = 2
DEV_DAYS = 3

# global intel feeds: what to leave out of / push up in the briefing input
NOISE_RE = re.compile(r"informational change only|updated an acknowledg|updated faq|stormcast", re.I)
VULN_RE = re.compile(r"vulnerab|exploit|zero[- ]?day|0[- ]?day|\bpatch|flaw|\bRCE\b|remote code|bypass|injection|"
                     r"advisory|in the wild|backdoor|취약점|악용", re.I)
ITW_RE = re.compile(r"in the wild|actively exploit|exploited|zero[- ]?day|0[- ]?day|실제 악용|악용 중", re.I)
KIND_HEAD = {"gov": "해외 정부·CERT 권고", "vendor": "제조사 보안 공지(PSIRT)",
             "exploit": "공개 익스플로잇·취약점 연구", "news": "보안 뉴스 보도"}
SRC_KEV, SRC_CVE, SRC_KISA, SRC_EPSS, SRC_VR = "CISA KEV", "CVE 레코드", "KISA 보호나라", "EPSS", "CISA Vulnrichment"
SRC_GHSA, SRC_MAL = "GitHub Advisory", "OpenSSF 악성 패키지"


def _is_rce(c):
    return c.get("av") == "N" and c.get("pr") == "N" and c.get("ui") in ("N", None)


def _has_sig(c):
    return bool(c.get("kev")) or c.get("exploitation") in ("active", "poc", "public poc")


def _fix(fx):
    out = []
    for f in (fx or [])[:2]:
        p = (f.get("p") + " ") if f.get("p") else ""
        if f.get("lt"):
            out.append(f"{p}{f['lt']} 이상")
        elif f.get("le"):
            out.append(f"{p}{f['le']} 이하 영향")
    return ", ".join(out)


def _epss(ids):
    """{cve: (epss, percentile)} from FIRST. Empty on any failure: the briefing goes ahead without it."""
    return epss.fetch(ids, limit=300)


def _pick_intel(intel_items, fmeta, kev_ids, crit_by, mentions):
    """Rank the global intel entries for the model's attention. Returns [(score, at, kind, entry)], best first,
    at most INTEL_DIGEST_MAX and at most a fifth of that from any one feed."""
    cand = []
    for r in intel_items:
        kind = (fmeta.get(r["feed"]) or {}).get("kind") or "news"
        text = (r.get("title") or "") + "\n" + (r.get("body") or "")[:1500]
        if NOISE_RE.search(text):
            continue
        cv = r.get("cves") or []
        if kind == "news" and not cv and not VULN_RE.search(text):
            continue
        sc = 0
        sc += 4 if any(c in kev_ids for c in cv) else 0
        sc += 2 if ITW_RE.search(text) else 0
        sc += {"exploit": 2, "gov": 1, "vendor": 1}.get(kind, 0)
        cvss = r.get("cvss") or max([crit_by[c].get("score") or 0 for c in cv if c in crit_by] or [0])
        sc += 2 if cvss >= 9 else 1 if cvss >= 7 else 0
        sc += min(2, sum(1 for c in cv if len(mentions.get(c, ())) >= 2))
        cand.append((sc, r.get("at", ""), kind, r))
    cand.sort(key=lambda x: (x[0], x[1]), reverse=True)
    # one busy feed (ZDI publishes dozens a day) must not crowd out the others
    per_feed, used, picked = max(3, config.INTEL_DIGEST_MAX // 5), {}, []
    for x in cand:
        f = x[3]["feed"]
        if used.get(f, 0) < per_feed and len(picked) < config.INTEL_DIGEST_MAX:
            used[f] = used.get(f, 0) + 1
            picked.append(x)
    return picked


def build_digest(cur, today=None):
    """Returns (prompt_text, allowed_ids, counts, source_names). Empty prompt when nothing happened."""
    today = today or _today()
    since = (today - dt.timedelta(days=WINDOW_DAYS)).isoformat()
    kev = (db.get_snapshot(cur, "kev", {}) or {}).get("items", [])
    crit = (db.get_snapshot(cur, "critical", {}) or {}).get("items", [])
    upd = (db.get_snapshot(cur, "updates", {}) or {}).get("items", [])
    kisa = (db.get_snapshot(cur, "kisa", {}) or {}).get("items", [])
    changes = (db.get_snapshot(cur, "changes", {}) or {}).get("days", [])
    ko = (db.get_snapshot(cur, "ko", {}) or {}).get("items", {})

    def say(i, en):
        k = (ko.get(i) or {}).get("t")
        return clip(k or en, 220)

    lines, allowed = [], set()

    # ---- KEV, newly exploited, new Critical, vendor updates
    k_new = [k for k in kev if k.get("added", "") >= since]
    if k_new:
        lines.append(f"## 실제 악용 목록에 새로 추가 (출처: {SRC_KEV})")
        for k in k_new[:15]:
            allowed.add(k["id"])
            tags = [t for t, on in (("랜섬웨어에 쓰임", k.get("ransomware") == "Known"), ("경계 장비", k.get("edge")),
                                    ("침해 흔적 점검 필요", k.get("forensic"))) if on]
            lines.append(f"- {k['id']} | {k.get('vendor')} {k.get('product')} | {say(k['id'], k.get('summary') or k.get('name'))}"
                         + (f" | 수정: {_fix(k.get('fix'))}" if _fix(k.get("fix")) else "") + (f" | {', '.join(tags)}" if tags else ""))
    ev_active = []
    ev_poc = 0
    for d in changes:
        if d.get("date", "") < since:
            continue
        for e in d.get("items", []):
            if e.get("type") in ("crit_active", "kev_ransomware"):
                ev_active.append(e)
            elif e.get("type") == "crit_poc":
                ev_poc += 1
    if ev_active:
        lines.append(f"## 악용·랜섬웨어 사용이 새로 확인됨 (출처: {SRC_KEV}, {SRC_VR})")
        seen = set()
        for e in ev_active[:12]:
            if e["id"] in seen:
                continue
            seen.add(e["id"])
            allowed.add(e["id"])
            what = "랜섬웨어 사용 확인" if e["type"] == "kev_ransomware" else "실제 악용 확인"
            lines.append(f"- {e['id']} | {e.get('vendor')} {e.get('product')} | {what}")
    c_new = [c for c in crit if c.get("published", "") >= since]
    hot = sorted([c for c in c_new if _is_rce(c) and _has_sig(c)], key=lambda c: -(c.get("score") or 0))
    if hot:
        lines.append(f"## 새 Critical 중 인증 없이 원격 공격 가능 + PoC/악용 신호 (출처: {SRC_CVE})")
        for c in hot[:10]:
            allowed.add(c["id"])
            lines.append(f"- {c['id']} | {c.get('vendor')} {c.get('product')} | CVSS {c.get('score')} | {say(c['id'], c.get('summary'))}"
                         + (f" | 수정: {_fix(c.get('fix'))}" if _fix(c.get("fix")) else "") + (" | 경계 장비" if c.get("edge") else ""))
    groups = [g for g in upd if g.get("date", "") >= since and (g.get("kev") or g.get("exploited") or (g.get("maxScore", 0) >= 9 and g.get("nRemote")))]
    groups.sort(key=lambda g: (len(g.get("kev") or []), g.get("maxScore", 0)), reverse=True)
    if groups:
        lines.append(f"## 주요 벤더 보안 업데이트 (출처: {SRC_CVE})")
        for g in groups[:8]:
            ids = (g.get("kev") or []) + [i for i in (g.get("cves") or [])[:2] if i not in (g.get("kev") or [])]
            allowed.update(ids)
            lines.append(f"- {g['vendor']} ({', '.join((g.get('products') or [])[:3])}) | CVE {g.get('count')}건, 최고 {g.get('maxScore')}점, "
                         f"인증 없이 원격 {g.get('nRemote')}건, 실제 악용 {len(g.get('kev') or [])}건 | 대표 CVE: {', '.join(ids[:3])}"
                         + (f" | 수정: {', '.join(g.get('fixes')[:2])}" if g.get("fixes") else ""))

    # ---- domestic: KNVD feed entries, KISA notices
    rss_snap = db.get_snapshot(cur, "rss", {}) or {}
    fmeta = {f["name"]: f for f in rss_snap.get("feeds", [])}
    label = lambda r: (fmeta.get(r["feed"]) or {}).get("label") or r["feed"]
    group = lambda r: (fmeta.get(r["feed"]) or {}).get("group") or "knvd"
    recent = [r for r in rss_snap.get("items", []) if r.get("date", "") >= since]
    knvd_items = [r for r in recent if group(r) == "knvd"]
    intel_items = [r for r in recent if group(r) == "intel"]
    sources = {SRC_KEV, SRC_CVE, SRC_KISA, SRC_VR}
    if knvd_items:
        lines.append("## KNVD(KISA 보안취약점 정보포털) 새 글")
        for r in knvd_items[:12]:
            allowed.update(r.get("cves") or [])
            sources.add(label(r))
            title = say(f"rss:{r['feed']}:{r['id']}:t", r.get("title")) if r.get("lang") == "en" else clip(r.get("title"), 160)
            extra = f" | CVSS {r['cvss']}" if r.get("cvss") is not None else ""
            cves = ", ".join((r.get("cves") or [])[:3])
            lines.append(f"- [{label(r)}] {r['date']} {title}{extra}" + (f" | {cves}" if cves else ""))
    k_kisa = [k for k in kisa if k.get("date", "") >= since]
    if k_kisa:
        lines.append(f"## KISA 보호나라 권고 (출처: {SRC_KISA})")
        for k in k_kisa[:10]:
            allowed.update(k.get("cves") or [])
            lines.append(f"- {k['date']} {k['title']}")

    # ---- global intel: every source that mentions a CVE, then the entries worth the model's attention
    kev_ids = {k["id"] for k in kev}
    crit_by = {c["id"]: c for c in crit}
    kev_by = {k["id"]: k for k in kev}
    mentions = {}
    for r in recent:
        for cid in r.get("cves") or []:
            mentions.setdefault(cid, set()).add(label(r))
    for k in k_kisa:
        for cid in k.get("cves") or []:
            mentions.setdefault(cid, set()).add(SRC_KISA)
    picked = _pick_intel(intel_items, fmeta, kev_ids, crit_by, mentions)
    for kind in ("gov", "vendor", "exploit", "news"):
        rows = [r for _, _, k, r in picked if k == kind]
        if not rows:
            continue
        lines.append(f"## {KIND_HEAD[kind]}")
        for r in rows:
            sources.add(label(r))
            key = f"rss:{r['feed']}:{r['id']}"
            if r.get("lang") == "en":
                title = say(key + ":t", r.get("title"))
                lead = (ko.get(key + ":d") or {}).get("t") or rss.lead_text(r.get("body") or "")
            else:
                title, lead = clip(r.get("title"), 160), rss.lead_text(r.get("body") or "")
            cv = r.get("cves") or []
            shown = cv[:4]
            allowed.update(shown)
            allowed.update(c for c in CVE_RE.findall(r.get("title") or "") if c in cv)
            cves = ", ".join(c + (" (KEV)" if c in kev_ids else "") for c in shown) + (f" 외 {len(cv) - 4}건" if len(cv) > 4 else "")
            lines.append(f"- [{label(r)}] {r['date']} {clip(title, 160)}"
                         + (f" | CVSS {r['cvss']}" if r.get("cvss") is not None else "")
                         + (f" | {cves}" if cves else "") + (f" | 내용: {clip(lead, 220)}" if lead else ""))
    multi = [(c, srcs) for c, srcs in mentions.items() if len(srcs) >= 2]
    multi.sort(key=lambda x: (x[0] in kev_ids, len(x[1]), (crit_by.get(x[0]) or {}).get("score") or 0), reverse=True)
    if multi:
        lines.append("## 여러 출처가 함께 다룬 CVE")
        for cid, srcs in multi[:12]:
            allowed.add(cid)
            sources.update(srcs)
            info = crit_by.get(cid) or kev_by.get(cid) or {}
            prod = " ".join(x for x in (info.get("vendor"), info.get("product")) if x)
            lines.append(f"- {cid} | 출처 {len(srcs)}곳: {', '.join(sorted(srcs))}" + (" | KEV 등재" if cid in kev_ids else "")
                         + (f" | CVSS {info['score']}" if info.get("score") else "") + (f" | {prod}" if prod else ""))

    # ---- developers: package advisories and the malicious packages worth knowing about
    dev_adv, dev_mal = dev_section(cur, today, lines, allowed, sources, kev_ids)

    # ---- FIRST EPSS for every CVE in the input
    ep = _epss(sorted(i for i in allowed if CVE_RE.fullmatch(i))) if lines else {}
    top = sorted(((c, v) for c, v in ep.items() if v[0] >= 0.05), key=lambda x: -x[1][0])[:12]
    if top:
        sources.add(SRC_EPSS)
        lines.append(f"## 30일 내 악용 확률이 높은 CVE (출처: {SRC_EPSS}, FIRST)")
        for cid, (e, pct) in top:
            lines.append(f"- {cid} | EPSS {e * 100:.1f}% (전체 CVE 중 상위 {max(0.1, (1 - pct) * 100):.1f}%)")
    counts = {"kevNew": len(k_new), "exploitedNew": len(ev_active), "pocNew": ev_poc, "critNew": len(c_new),
              "hot": len(hot), "updates": len(groups), "kisa": len(k_kisa), "knvd": len(knvd_items),
              "intel": len(picked), "intelAll": len(intel_items), "multiSource": len(multi), "epss": len(top),
              "feeds": len({r["feed"] for r in recent}), "devAdv": dev_adv, "devMal": dev_mal}
    if not lines:
        return "", allowed, counts, sources
    head = (f"기준일: {today.isoformat()} (최근 {WINDOW_DAYS}일)\n"
            f"새 Critical(CVSS 9.0+) {len(c_new)}건, PoC 새로 공개 {ev_poc}건, "
            f"해외 정보원 {counts['feeds']}곳에서 새 글 {len(intel_items) + len(knvd_items)}건.\n")
    return head + "\n".join(lines), allowed, counts, sources


def dev_section(cur, today, lines, allowed, sources, kev_ids):
    """Append the "개발자 관련" sections; returns (advisories, malicious packages) counted."""
    pkg = db.get_snapshot(cur, "packages", {}) or {}
    since = (today - dt.timedelta(days=DEV_DAYS)).isoformat()
    adv = [x for x in pkg.get("ghsa") or [] if x.get("pub", "") >= since and (x.get("kev") or x.get("sev") == "C")]
    adv.sort(key=lambda x: (bool(x.get("kev")), x.get("epss") or 0, x.get("pub", "")), reverse=True)
    if adv:
        sources.add(SRC_GHSA)
        lines.append(f"## 개발자 관련: 오픈소스 패키지 고위험 권고 (출처: {SRC_GHSA}, 최근 {DEV_DAYS}일)")
        for x in adv[:12]:
            allowed.add(x["id"])
            if x.get("cve"):
                allowed.add(x["cve"])
            pk = ", ".join(f"{p['e']}:{p['n']}" + (f" (수정 {', '.join(p['fix'][:2])})" if p.get("fix") else "") for p in (x.get("p") or [])[:3])
            lines.append(f"- {x['id']}" + (f" ({x['cve']})" if x.get("cve") else "") + f" | {pk} | {'Critical' if x.get('sev') == 'C' else 'High'}"
                         + (" | KEV 등재" if x.get("kev") or x.get("cve") in kev_ids else "") + f" | {clip(x.get('s'), 160)}")
    mal = [m for m in pkg.get("mal") or [] if m.get("pub", "") >= since and (m.get("k") == "compromised" or (m.get("k") == "typosquat" and not m.get("fam")))]
    mal.sort(key=lambda m: (m.get("k") == "compromised", m.get("pub", "")), reverse=True)
    if mal:
        sources.add(SRC_MAL)
        lines.append(f"## 개발자 관련: 주목할 악성 패키지 (출처: {SRC_MAL}, 최근 {DEV_DAYS}일)")
        for m in mal[:8]:
            allowed.add(m["id"])
            what = "유명 패키지 자체 또는 계정 탈취 의심" if m.get("k") == "compromised" else f"유명 패키지 {m.get('t')} 이름 흉내"
            lines.append(f"- {m['id']} | {m['e']}:{m['n']} | {what}" + (f" | {clip(m.get('s'), 140)}" if m.get("s") else ""))
    return len(adv), len(mal)
