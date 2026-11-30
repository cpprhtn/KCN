"""Korean briefing written by ChatGPT (OpenAI Chat Completions API), on SUMMARY_CRON (default 07:00, 12:00, 19:00)
with every run kept in summary_history. Also runs on demand via POST /api/summarize (see verify_public_key).

Default target: https://api.openai.com/v1, model gpt-5-mini. Reasoning tokens count toward max_completion_tokens.
Any OpenAI-compatible /chat/completions endpoint works by changing OPENAI_BASE_URL.

The model only sees the last ~2 days of collected data: CISA KEV, CVE records, KISA·KNVD, and the global intel feeds
(정부·CERT, 제조사 PSIRT, 익스플로잇·연구, 보안 뉴스; see rss.INTEL_FEEDS), plus cross-source mentions and FIRST EPSS.
Any CVE id it returns that was not in that input is dropped, so the page never links to an id the model made up.
"""
import base64
import binascii
import datetime as dt
import hmac
import json
import logging
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from zoneinfo import ZoneInfo

from psycopg.types.json import Jsonb

from . import config, db, epss, rss

log = logging.getLogger("radar.summary")

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
THINK_RE = re.compile(r"<think>.*?</think>", re.S | re.I)
FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.M)
LEVELS = ("urgent", "watch", "info")
WINDOW_DAYS = 2

SYSTEM = """당신은 한국 기업의 인프라·보안 운영 담당자와, 오픈소스 패키지로 서비스를 만드는 개발자(AI 코딩 도구로 개발하는 사람 포함)를 위한
취약점 브리핑을 쓰는 분석가입니다.
입력은 여러 정보원(CISA KEV, CVE 레코드, 국내 KISA·KNVD, 해외 정부·CERT, 제조사 PSIRT, 익스플로잇·취약점 연구, 보안 뉴스, EPSS,
GitHub Advisory, OpenSSF 악성 패키지)에서 최근 수집한 내용입니다. 이것을 서로 맞춰 보고 분석해 오늘 무엇이 중요한지 정리합니다.
규칙:
- 입력 데이터에 있는 사실만 씁니다. 입력에 없는 CVE·GHSA 번호, 패키지 이름, 버전, 벤더, 수치는 절대 만들지 않습니다.
- 같은 취약점·같은 제품 이슈가 여러 출처에 나오면 하나의 항목으로 묶고, 근거가 된 출처를 sources에 모두 적습니다.
- 우선순위: 실제 악용(KEV, 정부·제조사의 악용 확인) > 공개 익스플로잇/PoC + 인증 없이 원격 > 경계 장비(VPN·방화벽·공유기·메일 게이트웨이)
  > 여러 출처가 동시에 다룸·EPSS 높음 > 주요 벤더 정기 업데이트 > 국내 권고.
- 보안 뉴스나 연구 블로그에만 나온 "악용" 주장은 "보도됨"이라고 쓰고, KEV·정부·제조사 확인이 없으면 urgent가 아니라 watch로 둡니다.
- 국내(KISA·KNVD)에서도 다룬 해외 이슈는 그 사실을 함께 씁니다.
- 쉬운 한국어로, 담당자가 무엇을 해야 하는지(업데이트 버전, 외부 노출 차단, 침해 흔적 점검)를 분명히 씁니다.
- dev_points는 개발자용입니다. "개발자 관련" 섹션의 패키지 권고·악성 패키지와, 위 섹션 중 웹 프레임워크·런타임·DB·AI 도구처럼
  개발자가 직접 설치해 쓰는 것만 다룹니다. 보안 용어 대신 "어떤 걸 쓰고 있으면 무슨 일이 생기는지"를 1~2문장으로 쓰고,
  fix에는 입력에 나온 수정 버전으로 올리라는 한 줄(예: "next 15.2.3 이상으로 업데이트")을 씁니다. 해당이 없으면 빈 배열로 둡니다.
- 반드시 아래 JSON 하나만 출력합니다. 설명이나 코드 블록 표시를 붙이지 않습니다.
{"headline": "오늘 상황을 한 문장으로(60자 이내)",
 "points": [{"level": "urgent|watch|info", "title": "짧은 제목(25자 이내)", "text": "1~2문장 설명",
             "ids": ["CVE-..."], "sources": ["입력에 나온 출처 이름"]}],
 "actions": ["오늘 할 일 한 줄", "..."],
 "dev_points": [{"title": "짧은 제목(25자 이내)", "text": "1~2문장, 쉬운 말", "pkgs": ["npm:패키지명"],
                 "ids": ["CVE-... 또는 GHSA-... 또는 MAL-..."], "fix": "할 일 한 줄"}]}
- sources에는 입력의 출처 이름(섹션 제목의 '출처:' 뒤 이름이나 각 줄 맨 앞 [대괄호] 안 이름)을 그대로 씁니다.
- points는 3~8개, actions는 1~5개, dev_points는 0~5개. urgent는 실제 악용이 확인된 것에만 씁니다."""

# global intel feeds: what to leave out of / push up in the briefing input
NOISE_RE = re.compile(r"informational change only|updated an acknowledg|updated faq|stormcast", re.I)
VULN_RE = re.compile(r"vulnerab|exploit|zero[- ]?day|0[- ]?day|\bpatch|flaw|\bRCE\b|remote code|bypass|injection|"
                     r"advisory|in the wild|backdoor|취약점|악용", re.I)
ITW_RE = re.compile(r"in the wild|actively exploit|exploited|zero[- ]?day|0[- ]?day|실제 악용|악용 중", re.I)
KIND_HEAD = {"gov": "해외 정부·CERT 권고", "vendor": "제조사 보안 공지(PSIRT)",
             "exploit": "공개 익스플로잇·취약점 연구", "news": "보안 뉴스 보도"}
SRC_KEV, SRC_CVE, SRC_KISA, SRC_EPSS, SRC_VR = "CISA KEV", "CVE 레코드", "KISA 보호나라", "EPSS", "CISA Vulnrichment"
SRC_GHSA, SRC_MAL = "GitHub Advisory", "OpenSSF 악성 패키지"
DEV_DAYS = 3
PKG_ID_RE = re.compile(r"GHSA(?:-[0-9a-z]{4}){3}|MAL-\d{4}-\d{1,8}")


_run_lock = threading.Lock()


def enabled():
    return bool(config.OPENAI_API_KEY) and config.SUMMARY_ENABLED


# ---------- on-demand trigger: the caller proves it holds the public key of SUMMARY_PRIVATE_KEY

def _b64(s):
    s = "".join(s.split())
    return base64.urlsafe_b64decode(s.replace("+", "-").replace("/", "_") + "=" * (-len(s) % 4))


def _load_private(text):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    text = text.strip().replace("\\n", "\n")
    if "BEGIN" in text:
        k = serialization.load_pem_private_key(text.encode(), password=None)
        if not isinstance(k, Ed25519PrivateKey):
            raise ValueError("SUMMARY_PRIVATE_KEY는 Ed25519 키여야 합니다")
        return k
    raw = _b64(text)
    if len(raw) != 32:
        raise ValueError("SUMMARY_PRIVATE_KEY는 base64로 된 32바이트 Ed25519 키여야 합니다")
    return Ed25519PrivateKey.from_private_bytes(raw)


def _raw_public(key):
    from cryptography.hazmat.primitives import serialization
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def expected_public_key():
    """Raw 32-byte public key derived from SUMMARY_PRIVATE_KEY, or None when it is not set."""
    if not config.SUMMARY_PRIVATE_KEY:
        return None
    return _raw_public(_load_private(config.SUMMARY_PRIVATE_KEY))


def parse_public_key(text):
    """Accepts base64/base64url of the raw 32 bytes, or a PEM public key. Returns raw bytes or None."""
    text = (text or "").strip().replace("\\n", "\n")
    if not text or len(text) > 2000:
        return None
    try:
        if "BEGIN" in text:
            from cryptography.hazmat.primitives import serialization
            k = serialization.load_pem_public_key(text.encode())
            return k.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        raw = _b64(text)
        return raw if len(raw) == 32 else None
    except (ValueError, TypeError, binascii.Error):
        return None


def verify_public_key(text):
    want = expected_public_key()
    got = parse_public_key(text)
    return bool(want and got) and hmac.compare_digest(want, got)


def keygen():
    """New Ed25519 pair as base64: (private for .env, public for the POST body)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = Ed25519PrivateKey.generate()
    priv = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    return base64.b64encode(priv).decode(), base64.b64encode(_raw_public(k)).decode()


def run_now(slot=None):
    """Briefing on request (POST /api/summarize). Returns None when one is already being written."""
    if not _run_lock.acquire(blocking=False):
        return None
    try:
        slot = slot or dt.datetime.now(ZoneInfo(config.TZ)).strftime("%H:%M")
        return run(slot=slot)
    finally:
        _run_lock.release()


def _today():
    return dt.datetime.now(ZoneInfo(config.TZ)).date()


def _is_rce(c):
    return c.get("av") == "N" and c.get("pr") == "N" and c.get("ui") in ("N", None)


def _has_sig(c):
    return bool(c.get("kev")) or c.get("exploitation") in ("active", "poc", "public poc")


def _clip(s, n):
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[:n - 1] + "…"


def _fix(fx):
    out = []
    for f in (fx or [])[:2]:
        p = (f.get("p") + " ") if f.get("p") else ""
        if f.get("lt"):
            out.append(f"{p}{f['lt']} 이상")
        elif f.get("le"):
            out.append(f"{p}{f['le']} 이하 영향")
    return ", ".join(out)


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
        return _clip(k or en, 220)

    lines, allowed = [], set()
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
            title = say(f"rss:{r['feed']}:{r['id']}:t", r.get("title")) if r.get("lang") == "en" else _clip(r.get("title"), 160)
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
                title, lead = _clip(r.get("title"), 160), rss.lead_text(r.get("body") or "")
            cv = r.get("cves") or []
            shown = cv[:4]
            allowed.update(shown)
            allowed.update(c for c in CVE_RE.findall(r.get("title") or "") if c in cv)
            cves = ", ".join(c + (" (KEV)" if c in kev_ids else "") for c in shown) + (f" 외 {len(cv) - 4}건" if len(cv) > 4 else "")
            lines.append(f"- [{label(r)}] {r['date']} {_clip(title, 160)}"
                         + (f" | CVSS {r['cvss']}" if r.get("cvss") is not None else "")
                         + (f" | {cves}" if cves else "") + (f" | 내용: {_clip(lead, 220)}" if lead else ""))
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
                         + (" | KEV 등재" if x.get("kev") or x.get("cve") in kev_ids else "") + f" | {_clip(x.get('s'), 160)}")
    mal = [m for m in pkg.get("mal") or [] if m.get("pub", "") >= since and (m.get("k") == "compromised" or (m.get("k") == "typosquat" and not m.get("fam")))]
    mal.sort(key=lambda m: (m.get("k") == "compromised", m.get("pub", "")), reverse=True)
    if mal:
        sources.add(SRC_MAL)
        lines.append(f"## 개발자 관련: 주목할 악성 패키지 (출처: {SRC_MAL}, 최근 {DEV_DAYS}일)")
        for m in mal[:8]:
            allowed.add(m["id"])
            what = "유명 패키지 자체 또는 계정 탈취 의심" if m.get("k") == "compromised" else f"유명 패키지 {m.get('t')} 이름 흉내"
            lines.append(f"- {m['id']} | {m['e']}:{m['n']} | {what}" + (f" | {_clip(m.get('s'), 140)}" if m.get("s") else ""))
    return len(adv), len(mal)


def _epss(ids):
    """{cve: (epss, percentile)} from FIRST. Empty on any failure: the briefing goes ahead without it."""
    return epss.fetch(ids, limit=300)


def _call(prompt):
    body = {
        "model": config.OPENAI_MODEL,
        "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}],
        "max_completion_tokens": config.SUMMARY_MAX_TOKENS,
        "response_format": {"type": "json_object"},
    }
    if config.OPENAI_REASONING_EFFORT:
        body["reasoning_effort"] = config.OPENAI_REASONING_EFFORT
    if config.OPENAI_TEMPERATURE:
        body["temperature"] = float(config.OPENAI_TEMPERATURE)
    data = json.dumps(body).encode("utf-8")
    url = config.OPENAI_BASE_URL.rstrip("/") + "/chat/completions"
    last = None
    for attempt in range(3):
        req = urllib.request.Request(url, data=data, headers={
            "Content-Type": "application/json", "Authorization": "Bearer " + config.OPENAI_API_KEY})
        try:
            with urllib.request.urlopen(req, timeout=config.SUMMARY_TIMEOUT) as r:
                res = json.loads(r.read())
            choice = (res.get("choices") or [{}])[0]
            msg = choice.get("message") or {}
            text = msg.get("content") or ""
            if msg.get("refusal"):
                raise RuntimeError("모델이 응답을 거절함: " + str(msg["refusal"])[:300])
            if not text.strip():
                if choice.get("finish_reason") == "length":
                    raise RuntimeError("추론 중 max_tokens 소진 — SUMMARY_MAX_TOKENS를 늘리거나 "
                                       "OPENAI_REASONING_EFFORT를 낮추세요")
                raise RuntimeError("빈 응답: " + json.dumps(res, ensure_ascii=False)[:300])
            return text
        except urllib.error.HTTPError as e:
            detail = e.read()[:400].decode("utf-8", "replace")
            last = RuntimeError(f"HTTP {e.code}: {detail}")
            if e.code in (400, 401, 403, 404, 422) or (e.code == 429 and "insufficient_quota" in detail):
                break                                   # config problem: retrying won't help
        except Exception as e:
            last = e
        time.sleep(5 * (attempt + 1))
    raise last


def parse(text, allowed, sources=None):
    t = THINK_RE.sub("", text).strip()
    t = FENCE_RE.sub("", t).strip()
    a, b = t.find("{"), t.rfind("}")
    if a < 0 or b <= a:
        raise ValueError("JSON을 찾지 못함: " + t[:200])
    obj = json.loads(t[a:b + 1])
    head = _clip(obj.get("headline"), 90)
    points = []
    for p in obj.get("points") or []:
        if not isinstance(p, dict):
            continue
        txt = _clip(p.get("text"), 320)
        title = _clip(p.get("title"), 60)
        if not (txt or title):
            continue
        ids = [i for i in (p.get("ids") or []) if isinstance(i, str) and i in allowed]
        # ids mentioned in the prose must also exist in the input
        bogus = [i for i in CVE_RE.findall(title + " " + txt) if i not in allowed]
        for i in bogus:
            txt = txt.replace(i, "").replace("()", "").strip()
            title = title.replace(i, "").strip()
        lvl = p.get("level") if p.get("level") in LEVELS else "info"
        src = []
        for x in p.get("sources") or []:
            x = str(x).strip().strip("[]").strip() if isinstance(x, str) else ""
            if x and x not in src and (sources is None or x in sources):
                src.append(x)
        points.append({"level": lvl, "title": title, "text": txt, "ids": ids[:4], "sources": src[:5]})
    actions = [_clip(x, 160) for x in (obj.get("actions") or []) if isinstance(x, str) and x.strip()][:5]
    if not head or not points:
        raise ValueError("headline/points 비어 있음")
    order = {l: i for i, l in enumerate(LEVELS)}
    points.sort(key=lambda p: order[p["level"]])
    return {"headline": head, "points": points[:8], "actions": actions, "dev_points": parse_dev(obj.get("dev_points"), allowed)}


def parse_dev(raw, allowed):
    """Developer points: same id rule as points (only ids that were in the input), CVE/GHSA/MAL ids in prose dropped."""
    out = []
    for p in raw if isinstance(raw, list) else []:
        if not isinstance(p, dict):
            continue
        title, txt, fix = _clip(p.get("title"), 60), _clip(p.get("text"), 320), _clip(p.get("fix"), 160)
        for i in set(CVE_RE.findall(title + " " + txt + " " + fix) + PKG_ID_RE.findall(title + " " + txt + " " + fix)):
            if i not in allowed:
                title, txt, fix = (x.replace(i, "").replace("()", "").strip() for x in (title, txt, fix))
        if not (title or txt):
            continue
        ids = [i for i in (p.get("ids") or []) if isinstance(i, str) and i in allowed][:4]
        pkgs = [_clip(x, 80) for x in (p.get("pkgs") or []) if isinstance(x, str) and x.strip()][:4]
        out.append({"title": title, "text": txt, "ids": ids, "pkgs": pkgs, "fix": fix})
    return out[:5]


def run(force=False, slot=""):
    """Generate a briefing now (worker: on SUMMARY_CRON slots). Every success is also kept in summary_history.
    Returns a status dict; never raises for expected failures. `force` is kept for the CLI."""
    if not enabled():
        return {"skipped": "OPENAI_API_KEY 미설정"}
    today = _today()
    with db.connect() as c:
        with c.cursor() as cur:
            prompt, allowed, counts, sources = build_digest(cur, today)
        c.commit()
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    base = {"date": today.isoformat(), "generatedAt": now, "model": config.OPENAI_MODEL, "counts": counts,
            "windowDays": WINDOW_DAYS, "slot": slot}
    if not prompt:
        doc = dict(base, status="ok", headline="지난 이틀 동안 새로 생긴 주요 취약점이 없습니다.", points=[], actions=[], quiet=True)
    else:
        rid = db.run_start("summary")
        try:
            raw = _call(prompt)
            try:
                out = parse(raw, allowed, sources)
            except Exception as e:
                log.warning("요약 형식 오류, 한 번 더 요청: %s", e)
                out = parse(_call(prompt + "\n\n반드시 지정한 JSON 형식 하나만 출력하세요."), allowed, sources)
            doc = dict(base, status="ok", **out)
            db.run_finish(rid, "ok", {"counts": counts, "points": len(out["points"])})
        except Exception as e:
            log.error("요약 생성 실패: %s", e)
            db.run_finish(rid, "failed", error=str(e)[:2000])
            # keep the last good summary visible; the page shows its date
            return {"failed": str(e)[:300]}
    with db.connect() as c:
        with c.cursor() as cur:
            db.put_snapshot(cur, "summary", doc)
            cur.execute("INSERT INTO summary_history (day, slot, doc) VALUES (%s, %s, %s)", (today, slot, Jsonb(doc)))
        c.commit()
    log.info("오늘의 요약 저장: %s", doc["headline"])
    return {"ok": True, "points": len(doc["points"]), "headline": doc["headline"]}


def history(cur, before=None, limit=20):
    """Past briefings for /api/summaries, newest first."""
    if before:
        cur.execute("SELECT id, generated_at, slot, doc FROM summary_history WHERE generated_at < %s ORDER BY generated_at DESC LIMIT %s", (before, limit))
    else:
        cur.execute("SELECT id, generated_at, slot, doc FROM summary_history ORDER BY generated_at DESC LIMIT %s", (limit,))
    return [dict(doc, id=i, at=at.isoformat(timespec="seconds"), slot=slot or doc.get("slot") or "") for i, at, slot, doc in cur.fetchall()]
