"""Shared pieces of the collector: retention windows, HTTP download, date parsing."""
import datetime as dt
import logging
import urllib.request

from .. import config

log = logging.getLogger("radar.collect")

DAYS_CVE, DAYS_KEV_LIST, KISA_KEEP_DAYS, CHANGES_KEEP_DAYS = 14, 90, 90, 14
RETAIN_DAYS = 90          # CVE items are kept this long
SNAPSHOT_NAMES = ("meta", "insights", "kev", "critical", "archive", "updates", "kisa", "changes", "packages", "ko", "summary", "rss")


def get(url, timeout=40, tries=3):
    last = None
    for _ in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": config.USER_AGENT})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except Exception as e:
            last = e
            if getattr(e, "code", None) == 404:
                break
    raise last


def pdate(s):
    if not s:
        return None
    try:
        t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)
    except Exception:
        return None


def clean(x, n):
    return " ".join(str(x or "").split())[:n]


def days_ago(today, n):
    """ISO date n days before today (the cut-off strings every window compares against)."""
    return (today - dt.timedelta(days=n)).isoformat()
