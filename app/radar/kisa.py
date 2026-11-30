"""KISA 보호나라 보안공지 scraper.

fetch() returns [{"title", "date", "url"}] (the shape collect.kisa_notices.kisa_norm expects), or None when nothing could be read.
The list page is server-rendered: a <table> with 번호 | 제목(link to view.do?...nttId=N) | 조회수 | 첨부 | 게시일.

fetch_detail(url) reads one notice (view.do). Its body sits in <div class="content_html"> and uses the same
"□ 개요 / o ..." layout as KNVD; tables become "| a | b |" rows so the page renders them like KNVD bodies.
"""
import html
import logging
import re
import time
import urllib.request

from . import config, rss

log = logging.getLogger("radar.kisa")

LIST_URL = "https://www.boho.or.kr/kr/bbs/list.do?menuNo=205020&bbsId=B0000133&pageIndex={page}"
ROW_RE = re.compile(r"<tr\b[^>]*>(.*?)</tr>", re.S | re.I)
A_RE = re.compile(r"<a\b[^>]*href=[\"']([^\"']*nttId=(\d+)[^\"']*)[\"'][^>]*>(.*?)</a>", re.S | re.I)
DATE_RE = re.compile(r"(20\d{2})[-./](\d{2})[-./](\d{2})")
TAG_RE = re.compile(r"<[^>]+>")


BADGE_RE = re.compile(r"<(span|em|i|strong|b)\b[^>]*class=[\"'][^\"']*(new|icon|ico|badge|label|attach|file)[^\"']*[\"'][^>]*>.*?</\1>", re.S | re.I)
EDGE_WORD_RE = re.compile(r"^(?:N|NEW|새글)\s+|\s+(?:N|NEW|새글)$")


def _text(s):
    s = BADGE_RE.sub(" ", s)
    t = " ".join(html.unescape(TAG_RE.sub(" ", s)).split())
    return EDGE_WORD_RE.sub("", t).strip()


def parse(page_html):
    out, seen = [], set()
    rows = ROW_RE.findall(page_html)
    for row in rows:
        m = A_RE.search(row)
        if not m:
            continue
        ntt = m.group(2)
        title = _text(m.group(3))
        # the date column comes after the title; search the remainder first, then the whole row
        rest = row[m.end():]
        d = DATE_RE.search(rest) or DATE_RE.search(row)
        if not title or not d or ntt in seen:
            continue
        seen.add(ntt)
        out.append({"title": title, "date": "-".join(d.groups()),
                    "url": f"https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000133&nttId={ntt}&menuNo=205020"})
    if not out and not rows:
        # markup without a table: pair each link with the next date that follows it
        for m in A_RE.finditer(page_html):
            ntt = m.group(2)
            d = DATE_RE.search(page_html, m.end(), m.end() + 2000)
            title = _text(m.group(3))
            if title and d and ntt not in seen:
                seen.add(ntt)
                out.append({"title": title, "date": "-".join(d.groups()),
                            "url": f"https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000133&nttId={ntt}&menuNo=205020"})
    return out


def _get(url, timeout=30, tries=3):
    last = None
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": config.USER_AGENT,
                "Accept": "text/html,application/xhtml+xml",
                "Accept-Language": "ko-KR,ko;q=0.9,en;q=0.5",
            })
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read()
                cs = r.headers.get_content_charset() or "utf-8"
            return raw.decode(cs, errors="replace")
        except Exception as e:
            last = e
            time.sleep(2 * (i + 1))
    raise last


def fetch(pages=None):
    pages = pages or config.KISA_PAGES
    items, ok_pages = [], 0
    for p in range(1, pages + 1):
        try:
            got = parse(_get(LIST_URL.format(page=p)))
        except Exception as e:
            log.warning("KISA page %s 실패: %s", p, e)
            continue
        if got:
            ok_pages += 1
        items.extend(got)
    if not ok_pages:
        return None
    log.info("KISA %s건 (%s페이지)", len(items), ok_pages)
    return items


CONTENT_RE = re.compile(r"<div\b[^>]*class=[\"']content_html[\"'][^>]*>", re.I)
TR_RE = re.compile(r"<tr\b[^>]*>(.*?)</tr>", re.S | re.I)
CELL_RE = re.compile(r"<t[hd]\b[^>]*>(.*?)</t[hd]>", re.S | re.I)
TABLE_TAG_RE = re.compile(r"</?(?:table|thead|tbody)\b[^>]*>", re.I)
ROW_GAP_RE = re.compile(r"(\|[^\n]*\|)\n\n(?=\|)")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
BODY_MAX = 4000


def _row(m):
    cells = [_text(c).replace("|", "/") for c in CELL_RE.findall(m.group(1))]
    return "\n| " + " | ".join(cells) + " |\n" if cells else ""


def parse_detail(page_html):
    """-> {"body": plain text, "cves": [...]} or None when the page has no notice body."""
    m = CONTENT_RE.search(page_html or "")
    if not m:
        return None
    end = page_html.find("<script", m.end())
    seg = page_html[m.end():end if end > 0 else m.end() + 80000]
    seg = TABLE_TAG_RE.sub("\n", TR_RE.sub(_row, seg))
    text = rss.clean_html(seg)
    # each table row is one line; drop the blank lines clean_html leaves between them
    while ROW_GAP_RE.search(text):
        text = ROW_GAP_RE.sub(r"\1\n", text)
    if not text:
        return None
    return {"body": text[:BODY_MAX], "cves": sorted(set(CVE_RE.findall(text)))}


def fetch_detail(url):
    try:
        return parse_detail(_get(url, tries=2))
    except Exception as e:
        log.warning("KISA 본문 실패 %s: %s", url, e)
        return None

