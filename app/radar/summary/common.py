"""Shared by the summary modules: CVE id pattern, text clipping, briefing date."""
import datetime as dt
import logging
import re
from zoneinfo import ZoneInfo

from .. import config

log = logging.getLogger("radar.summary")

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


def today():
    return dt.datetime.now(ZoneInfo(config.TZ)).date()


def clip(s, n):
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[:n - 1] + "…"
