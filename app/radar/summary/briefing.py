"""Writing a briefing: build the input, call the model, keep the result (snapshot + summary_history)."""
import datetime as dt
import threading
from zoneinfo import ZoneInfo

from psycopg.types.json import Jsonb

from .. import config, db
from . import llm
from .common import log, today as _today
from .digest import WINDOW_DAYS, build_digest
from .response import parse

_run_lock = threading.Lock()


def enabled():
    return bool(config.OPENAI_API_KEY) and config.SUMMARY_ENABLED


def run_now(slot=None):
    """Briefing on request (POST /api/summarize). Returns None when one is already being written."""
    if not _run_lock.acquire(blocking=False):
        return None
    try:
        slot = slot or dt.datetime.now(ZoneInfo(config.TZ)).strftime("%H:%M")
        return run(slot=slot)
    finally:
        _run_lock.release()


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
            raw = llm.call(prompt)
            try:
                out = parse(raw, allowed, sources)
            except Exception as e:
                log.warning("요약 형식 오류, 한 번 더 요청: %s", e)
                out = parse(llm.call(prompt + "\n\n반드시 지정한 JSON 형식 하나만 출력하세요."), allowed, sources)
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
