"""RSS/Atom/RDF feed poller.

Two groups of feeds share the rss_items table:
  knvd   RSS_FEEDS   KNVD 보안공지·공개 취약점 (+ anything the operator adds) -> KNVD tab
  intel  INTEL_FEEDS 해외 정부·CERT, 제조사 PSIRT, 익스플로잇·연구, 보안 뉴스 -> 해외 소식 tab
Both are fed into the AI briefing (summary.build_digest).

Feeds only carry their latest ~10 entries, so the worker polls them every RSS_INTERVAL_MIN and keeps every
entry it has ever seen in the rss_items table (never pruned). The browser reads the "rss" snapshot
(recent RSS_SNAPSHOT_DAYS) and /api/rss for older history.

Entries that are mostly English are queued into the translations table under keys
  rss:<feed>:<guid>:t   (title)
  rss:<feed>:<guid>:d   (first part of the body)
and LibreTranslate fills them in; the page shows the Korean text from the "ko" snapshot.
"""
import datetime as dt
import email.utils
import hashlib
import html
import logging
import re
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

from psycopg.types.json import Jsonb

from . import config, db, translate

log = logging.getLogger("radar.rss")


CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
HANGUL_RE = re.compile(r"[가-힣]")
LATIN_RE = re.compile(r"[A-Za-z]")
URL_RE = re.compile(r"https?://\S+")
BR_RE = re.compile(r"<br\s*/?>", re.I)
BLOCK_RE = re.compile(r"</(p|div|li|tr|h\d)>", re.I)
TAG_RE = re.compile(r"<[^>]+>")
MD_ESC_RE = re.compile(r"\\([\[\]()*_~`#|\\-])")       # KNVD bodies carry markdown escapes like \[1\]
ATOM = "{http://www.w3.org/2005/Atom}"
CONTENT = "{http://purl.org/rss/1.0/modules/content/}encoded"
RSS1 = "{http://purl.org/rss/1.0/}"
RDF = "{http://www.w3.org/1999/02/22-rdf-syntax-ns#}"
DC = "{http://purl.org/dc/elements/1.1/}"
KINDS = ("gov", "vendor", "exploit", "news")
# "CVSS v3.1 base score 9.8", "CVSSv3 Score: 8.1", "assigned a CVSS rating of 7.8"
CVSS_TEXT_RE = re.compile(r"CVSS\s*(?:v?[234](?:\.\d)?)?\s*(?:base\s*)?(?:score|rating)?\s*(?:of|:|=|is)?\s*(\d{1,2}\.\d)\b", re.I)


def _parse_list(text, group, var):
    out = []
    for part in re.split(r"[;\n]", text or ""):
        bits = [b.strip() for b in part.split("|")]
        if len(bits) not in (3, 4) or not bits[0] or not bits[2].startswith("http"):
            continue
        if not re.fullmatch(r"[a-z0-9_-]{1,32}", bits[0]):
            log.warning("%s 이름은 영문 소문자·숫자·-_ 만 됩니다: %r", var, bits[0])
            continue
        kind = bits[3].lower() if len(bits) == 4 and bits[3].lower() in KINDS else ("news" if group == "intel" else "")
        out.append((bits[0], bits[1], bits[2], group, kind))
    return out


def feeds(group=None):
    """[(name, label, url, group, kind)] from RSS_FEEDS (group 'knvd') and INTEL_FEEDS (group 'intel').
    Entries are 'name|label|url' (+ '|kind' for INTEL_FEEDS) separated by ';' or newlines."""
    out = _parse_list(config.RSS_FEEDS, "knvd", "RSS_FEEDS")
    if config.INTEL_ENABLED:
        taken = {f[0] for f in out}
        for f in _parse_list(config.INTEL_FEEDS, "intel", "INTEL_FEEDS"):
            if f[0] in taken:
                log.warning("INTEL_FEEDS 이름 %r 이 RSS_FEEDS와 겹쳐 건너뜁니다", f[0])
                continue
            taken.add(f[0])
            out.append(f)
    return [f for f in out if group is None or f[3] == group]


# ---------------------------------------------------------------- parsing
def clean_html(s):
    s = html.unescape(s or "")
    s = BR_RE.sub("\n", s)
    s = BLOCK_RE.sub("\n", s)
    s = html.unescape(TAG_RE.sub("", s))
    s = MD_ESC_RE.sub(r"\1", s)
    lines = [" ".join(l.split()) for l in s.replace("\r", "").split("\n")]
    out, blank = [], False
    for l in lines:
        if not l:
            if out and not blank:
                out.append("")
            blank = True
            continue
        out.append(l)
        blank = False
    return "\n".join(out).strip()


def lang_of(*texts):
    """'en' when the prose (URLs, CVE ids and table rows removed) is mostly Latin letters."""
    s = " ".join(t or "" for t in texts)
    s = URL_RE.sub(" ", s)
    s = CVE_RE.sub(" ", s)
    s = "\n".join(l for l in s.split("\n") if not l.lstrip().startswith("|"))
    hg, lt = len(HANGUL_RE.findall(s)), len(LATIN_RE.findall(s))
    if hg + lt == 0:
        return "ko"
    # one Hangul syllable carries roughly 2-3 Latin letters' worth of text
    return "en" if hg * 2.5 < lt * 0.15 else "ko"


def _date(s):
    if not s:
        return None
    s = s.strip()
    try:
        d = email.utils.parsedate_to_datetime(s)
    except Exception:
        try:
            d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        except Exception:
            return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d


def _table_rows(body):
    """Markdown-ish tables ('| a | b |') -> list of tables, each a list of cell lists (separator rows dropped)."""
    tables, cur = [], []
    for line in body.split("\n"):
        l = line.strip()
        if l.startswith("|") and l.count("|") >= 2:
            cells = [c.strip() for c in l.strip("|").split("|")]
            if all(re.fullmatch(r":?-{2,}:?", c) for c in cells if c):
                continue
            cur.append(cells)
        elif cur:
            tables.append(cur)
            cur = []
    if cur:
        tables.append(cur)
    return tables


def extras(body):
    """Max CVSS and severity from tables with a CVSS / 심각도 column (KNVD 공개 취약점)."""
    best, sev = None, None
    for t in _table_rows(body):
        head = [h.upper() for h in t[0]]
        ci = next((i for i, h in enumerate(head) if "CVSS" in h), None)
        si = next((i for i, h in enumerate(t[0]) if "심각도" in h or h.upper() == "SEVERITY"), None)
        for row in t[1:]:
            if ci is not None and ci < len(row):
                m = re.search(r"\d{1,2}(?:\.\d)?", row[ci])
                if m:
                    v = float(m.group(0))
                    if 0 <= v <= 10 and (best is None or v > best):
                        best = v
                        sev = row[si] if si is not None and si < len(row) else sev
    if best is None:
        # advisories without a table: "CVSSv3 Score: 8.1", "assigned a CVSS rating of 7.8"
        vals = [float(m.group(1)) for m in CVSS_TEXT_RE.finditer(body)]
        vals = [v for v in vals if 0 < v <= 10]
        if vals:
            best = max(vals)
    out = {}
    if best is not None:
        out["cvss"] = best
    if sev:
        out["sev"] = sev
    return out


def parse(xml_text, feed, body_max=None):
    if isinstance(xml_text, bytes):
        xml_text = xml_text.lstrip(b"\xef\xbb\xbf \t\r\n")
    else:
        xml_text = xml_text.lstrip("\ufeff \t\r\n")
    root = ET.fromstring(xml_text)
    out = []
    if root.tag == RDF + "RDF":                                   # RSS 1.0 (JVN 등)
        for it in root.findall(RSS1 + "item"):
            link = (it.findtext(RSS1 + "link") or "").strip()
            out.append({"title": it.findtext(RSS1 + "title") or "", "link": link,
                        "raw": it.findtext(CONTENT) or it.findtext(RSS1 + "description") or "",
                        "guid": it.get(RDF + "about") or link,
                        "date": _date(it.findtext(DC + "date") or it.findtext("{http://purl.org/dc/terms/}modified")),
                        "category": ", ".join((c.text or "").strip() for c in it.findall(DC + "subject") if (c.text or "").strip())})
    elif root.tag == ATOM + "feed":
        entries = root.findall(ATOM + "entry")
        for e in entries:
            link = ""
            for l in e.findall(ATOM + "link"):
                if l.get("rel", "alternate") == "alternate":
                    link = l.get("href", "")
                    break
            body = e.findtext(ATOM + "content") or e.findtext(ATOM + "summary") or ""
            out.append({"title": e.findtext(ATOM + "title") or "", "link": link, "raw": body,
                        "guid": e.findtext(ATOM + "id") or link,
                        "date": _date(e.findtext(ATOM + "updated") or e.findtext(ATOM + "published")),
                        "category": ", ".join(c.get("term", "") for c in e.findall(ATOM + "category") if c.get("term"))})
    else:
        for it in root.iter("item"):
            link = (it.findtext("link") or "").strip()
            out.append({"title": it.findtext("title") or "", "link": link,
                        "raw": it.findtext(CONTENT) or it.findtext("description") or "",
                        "guid": (it.findtext("guid") or "").strip() or link,
                        "date": _date(it.findtext("pubDate") or it.findtext("{http://purl.org/dc/elements/1.1/}date")),
                        "category": ", ".join((c.text or "").strip() for c in it.findall("category") if (c.text or "").strip())})
    items = []
    for x in out:
        title = " ".join(html.unescape(TAG_RE.sub("", x["title"])).split())
        if not title:
            continue
        body = clean_html(x["raw"])[: body_max or config.RSS_BODY_MAX]
        guid = x["guid"]
        m = re.search(r"[?&]id=([A-Za-z0-9_-]+)", guid)        # KNVD: detail?id=<hex>
        guid = m.group(1) if m else hashlib.sha1(guid.encode("utf-8")).hexdigest()[:24]
        cves = sorted({c.upper() for c in CVE_RE.findall(title + "\n" + body)})
        items.append({"feed": feed, "guid": guid, "title": title, "link": " ".join(x["link"].split()), "body": body,
                      "category": x["category"][:200], "published": x["date"], "cves": cves,
                      "lang": lang_of(title, body), "extra": extras(body)})
    return items


def _get(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": config.USER_AGENT,
                                               "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


# ---------------------------------------------------------------- translation text
SECTION_SKIP = re.compile(r"^(□\s*)?(참고\s*사이트|문의\s*사항|작성)", re.I)


def lead_text(body):
    """Prose part of the body for translation: no tables, URLs or footer sections."""
    keep = []
    for l in body.split("\n"):
        s = l.strip()
        if not s or s.startswith("|") or s.startswith("※"):
            continue
        if SECTION_SKIP.match(s):
            break
        s = URL_RE.sub("", s).strip()
        s = re.sub(r"^(□|o|-|•)\s*", "", s)
        if len(s) > 2:
            keep.append(s)
    return " ".join(keep)


def tr_keys(it):
    base = f"rss:{it['feed']}:{it['guid']}"
    return base + ":t", base + ":d"


def queue_translation(cur, it, intel=False):
    if it["lang"] != "en":
        return 0
    kt, kd = tr_keys(it)
    # intel feeds bring many more entries: after KEV/Critical (0-1) for titles, after the archive (4) for bodies
    pt, pd = (2, 5) if intel else (1, 2)
    rows = [(kt, translate.prep(it["title"]), pt), (kd, translate.prep(lead_text(it["body"])), pd)]
    n = 0
    for key, src, pr in rows:
        if not src:
            continue
        cur.execute("""INSERT INTO translations (key, src, src_hash, priority) VALUES (%s, %s, %s, %s)
                       ON CONFLICT (key) DO UPDATE SET src = EXCLUDED.src, src_hash = EXCLUDED.src_hash,
                         status = 'pending', attempts = 0, error = NULL, updated_at = now()
                       WHERE translations.src_hash <> EXCLUDED.src_hash AND translations.engine NOT IN ('manual', 'seed')""",
                    (key, src, translate.h(src), pr))
        n += cur.rowcount
    return n


# ---------------------------------------------------------------- storage + snapshot
def upsert(cur, it):
    """Returns 'new', 'updated' or None."""
    cur.execute("""INSERT INTO rss_items (feed, guid, title, link, body, category, published, cves, lang, extra)
                   VALUES (%(feed)s, %(guid)s, %(title)s, %(link)s, %(body)s, %(category)s, %(published)s, %(cves)s, %(lang)s, %(extra)s)
                   ON CONFLICT (feed, guid) DO UPDATE SET title = EXCLUDED.title, link = EXCLUDED.link, body = EXCLUDED.body,
                     category = EXCLUDED.category, published = EXCLUDED.published, cves = EXCLUDED.cves, lang = EXCLUDED.lang,
                     extra = EXCLUDED.extra, updated_at = now()
                   WHERE (rss_items.title, rss_items.body, rss_items.link) IS DISTINCT FROM (EXCLUDED.title, EXCLUDED.body, EXCLUDED.link)
                   RETURNING (xmax = 0) AS inserted""",
                {**it, "extra": Jsonb(it["extra"])})
    r = cur.fetchone()
    if not r:
        return None
    return "new" if r[0] else "updated"


def row_json(r):
    feed, guid, title, link, body, category, published, cves, lang, extra, first_seen = r
    d = {"feed": feed, "id": guid, "title": title, "link": link, "body": body, "cat": category,
         "date": published.astimezone(dt.timezone(dt.timedelta(hours=9))).date().isoformat(),
         "at": published.isoformat(timespec="seconds"), "cves": list(cves or []), "lang": lang,
         "seen": first_seen.isoformat(timespec="seconds")}
    d.update(extra or {})
    return d


COLS = "feed, guid, title, link, body, category, published, cves, lang, extra, first_seen"


def build_snapshot(cur, status=None):
    now = dt.datetime.now(dt.timezone.utc)
    meta = []
    items = []
    for name, label, url, group, kind in feeds():
        intel = group == "intel"
        since = now - dt.timedelta(days=config.INTEL_SNAPSHOT_DAYS if intel else config.RSS_SNAPSHOT_DAYS)
        cur.execute(f"""SELECT {COLS} FROM rss_items WHERE feed = %s AND published >= %s
                        ORDER BY published DESC, guid LIMIT %s""",
                    (name, since, config.INTEL_SNAPSHOT_MAX if intel else config.RSS_SNAPSHOT_MAX))
        rows = cur.fetchall()
        items.extend(row_json(r) for r in rows)
        cur.execute("SELECT count(*), min(published) FROM rss_items WHERE feed = %s", (name,))
        total, oldest = cur.fetchone()
        st = (status or {}).get(name) or {}
        meta.append({"name": name, "label": label, "url": url, "group": group, "kind": kind, "total": total,
                     "inSnapshot": len(rows), "oldest": oldest.isoformat(timespec="seconds") if oldest else None, **st})
    items.sort(key=lambda d: d["at"], reverse=True)
    body = {"generatedAt": now.isoformat(timespec="seconds"),
            "days": config.RSS_SNAPSHOT_DAYS, "intelDays": config.INTEL_SNAPSHOT_DAYS, "feeds": meta, "items": items}
    return db.put_snapshot(cur, "rss", body)


def history(cur, feed=None, before=None, q=None, limit=50, group=None):
    """Older entries for /api/rss (the whole archive, newest first)."""
    where, args = [], []
    if feed:
        where.append("feed = %s"); args.append(feed)
    elif group:
        where.append("feed = ANY(%s)"); args.append([f[0] for f in feeds(group)])
    if before:
        where.append("published < %s"); args.append(before)
    if q:
        where.append("(title ILIKE %s OR body ILIKE %s OR %s = ANY(cves))")
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        args += [like, like, q.upper()]
    sql = f"SELECT {COLS} FROM rss_items" + (" WHERE " + " AND ".join(where) if where else "") + \
          " ORDER BY published DESC, guid LIMIT %s"
    cur.execute(sql, args + [limit])
    return [row_json(r) for r in cur.fetchall()]


def _due(prev, name, now):
    """Intel feeds are polled at most every INTEL_INTERVAL_MIN (the RSS loop itself runs more often)."""
    st = prev.get(name) or {}
    at = _date(st.get("fetchedAt")) if st.get("status") == "ok" else None
    return at is None or now - at >= dt.timedelta(minutes=config.INTEL_INTERVAL_MIN - 2)


def _fetch(feed, now):
    name, label, url, group, kind = feed
    intel = group == "intel"
    its = parse(_get(url), name, body_max=config.INTEL_BODY_MAX if intel else None)
    if intel:
        # vendor feeds such as MSRC list thousands of entries: keep the newest few, skip the old ones
        oldest = now - dt.timedelta(days=config.INTEL_MAX_AGE_DAYS)
        its = [it for it in its if it["published"] is None or it["published"] >= oldest]
        its.sort(key=lambda it: it["published"] or now, reverse=True)
        its = its[: config.INTEL_MAX_PER_FETCH]
    return its


def run(force=False):
    """Poll every feed once (intel feeds only when due, unless force). Returns a stats dict."""
    now = dt.datetime.now(dt.timezone.utc)
    status, stats = {}, {"new": 0, "updated": 0, "queued": 0, "failed": [], "skipped": 0}
    with db.connect() as c:
        with c.cursor() as cur:
            prev0 = db.kv_get(cur, "rss_status", {}) or {}
    todo = []
    for f in feeds():
        if f[3] == "intel" and not force and not _due(prev0, f[0], now):
            stats["skipped"] += 1
            continue
        todo.append(f)
    fetched = {}
    intel = {f[0] for f in todo if f[3] == "intel"}

    def one(f):
        try:
            return f[0], _fetch(f, now), None
        except Exception as e:
            return f[0], None, e

    with ThreadPoolExecutor(max_workers=6) as ex:
        for name, its, err in ex.map(one, todo):
            if err is None:
                fetched[name] = its
                status[name] = {"status": "ok", "fetchedAt": now.isoformat(timespec="seconds"), "count": len(its)}
            else:
                log.warning("RSS %s 실패: %s", name, err)
                stats["failed"].append(name)
                status[name] = {"status": "failed", "error": str(err)[:200]}
    with db.connect() as c, db.advisory_lock(c, db.LOCK_RSS) as got:
        if not got:
            return {"skipped": "busy"}
        with c.cursor() as cur:
            prev = db.kv_get(cur, "rss_status", {}) or {}
            for name, its in fetched.items():
                for it in its:
                    if it["published"] is None:
                        it["published"] = now
                    r = upsert(cur, it)
                    if r:
                        stats[r] += 1
                    stats["queued"] += queue_translation(cur, it, intel=name in intel)
            for name, st in status.items():
                # on failure keep the last successful fetchedAt so the page can say how stale it is
                prev[name] = st if st["status"] == "ok" else {**(prev.get(name) or {}), **st}
            db.kv_set(cur, "rss_status", prev)
            build_snapshot(cur, prev)
        c.commit()
    log.info("RSS 새 글 %d, 바뀐 글 %d, 번역 대기 %d, 건너뜀 %d, 실패 %s", stats["new"], stats["updated"], stats["queued"],
             stats["skipped"], stats["failed"] or "-")
    return stats
