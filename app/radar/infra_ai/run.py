"""One synchronous analysis: NVD search -> digest -> model -> parse -> infra_ai_history. Called by POST /api/infra/ai."""
import datetime as dt
import threading
import time

from psycopg.types.json import Jsonb

from .. import config, db, openai_api
from . import nvd
from .common import log, today
from .digest import build
from .prompt import SYSTEM
from .response import parse
from .topics import ORDER, queries_for

_lock = threading.Lock()
DAYS = (3, 7, 14, 30)


def enabled():
    return bool(config.OPENAI_API_KEY) and config.INFRA_AI_ENABLED


def normalize(topics, days):
    sel = [t for t in ORDER if t in set(topics or ORDER)] or list(ORDER)
    try:
        d = int(days)
    except (TypeError, ValueError):
        d = 7
    return sel, min(DAYS, key=lambda x: abs(x - d))


def _call(prompt):
    return openai_api.chat(SYSTEM, prompt, api_key=config.OPENAI_API_KEY, base_url=config.OPENAI_BASE_URL,
                           model=config.INFRA_AI_MODEL, max_tokens=config.INFRA_AI_MAX_TOKENS, timeout=config.INFRA_AI_TIMEOUT,
                           effort=config.OPENAI_REASONING_EFFORT, temperature=config.OPENAI_TEMPERATURE, tries=2)


def recent(cur, sel, days, minutes):
    """The last result for the same topics and window, if it is newer than `minutes`."""
    cur.execute("""SELECT id, generated_at, doc FROM infra_ai_history
                   WHERE params = %s AND generated_at > now() - make_interval(mins => %s)
                   ORDER BY generated_at DESC LIMIT 1""", (Jsonb({"topics": sel, "days": days}), minutes))
    r = cur.fetchone()
    return dict(r[2], id=r[0], at=r[1].isoformat(timespec="seconds"), cached=True) if r else None


def analyze(topics=None, days=7):
    """Returns the stored doc, {"busy": True} when another analysis is running, or {"failed": "..."}."""
    sel, days = normalize(topics, days)
    with db.connect(autocommit=True) as c:
        with c.cursor() as cur:
            hit = recent(cur, sel, days, config.INFRA_AI_COOLDOWN_MIN) if config.INFRA_AI_COOLDOWN_MIN > 0 else None
    if hit:
        return hit
    if not _lock.acquire(blocking=False):
        return {"busy": True}
    t0 = time.monotonic()
    rid = db.run_start("infra_ai")
    try:
        end = today()
        fetched, nvd_errors, start = nvd.fetch_all(queries_for(sel), days, end)
        prompt, allowed, stats, items = build(fetched, sel, days, start, end)
        base = {"generatedAt": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "model": config.INFRA_AI_MODEL,
                "params": {"topics": sel, "days": days}, "stats": stats, "items": items, "nvdErrors": nvd_errors}
        if not prompt:
            doc = dict(base, headline=f"최근 {days}일 선택한 주제에서 새로 공개된 CVE가 없습니다.", overview="", topics=[],
                       actions=[], checks=[], kernelPlan="", quiet=True)
        else:
            raw = _call(prompt)
            try:
                out = parse(raw, allowed, sel)
            except Exception as e:
                log.warning("인프라 AI 응답 형식 오류, 한 번 더 요청: %s", e)
                out = parse(_call(prompt + "\n\n반드시 지정한 JSON 형식 하나만 출력하세요."), allowed, sel)
            doc = dict(base, **out)
        doc["elapsedSec"] = round(time.monotonic() - t0, 1)
        with db.connect(autocommit=True) as c:
            row = c.execute("INSERT INTO infra_ai_history (params, doc) VALUES (%s, %s) RETURNING id, generated_at",
                            (Jsonb({"topics": sel, "days": days}), Jsonb(doc))).fetchone()
        db.run_finish(rid, "ok", {"topics": sel, "days": days, "cves": stats["total"], "sent": stats["sent"], "sec": doc["elapsedSec"]})
        log.info("인프라 AI 분석 저장 (%s, %d일, CVE %d건, %.0f초)", ",".join(sel), days, stats["total"], doc["elapsedSec"])
        return dict(doc, id=row[0], at=row[1].isoformat(timespec="seconds"), cached=False)
    except Exception as e:
        log.error("인프라 AI 분석 실패: %s", e)
        db.run_finish(rid, "failed", error=str(e)[:2000])
        return {"failed": str(e)[:300]}
    finally:
        _lock.release()


def history(cur, limit=20):
    """Past analyses without their item lists, newest first."""
    cur.execute("""SELECT id, generated_at, doc->'params', doc->>'headline', doc->'stats'->'total'
                   FROM infra_ai_history ORDER BY generated_at DESC LIMIT %s""", (limit,))
    return [{"id": i, "at": at.isoformat(timespec="seconds"), "params": p, "headline": h, "total": n} for i, at, p, h, n in cur.fetchall()]


def get(cur, rid=None):
    if rid:
        cur.execute("SELECT id, generated_at, doc FROM infra_ai_history WHERE id = %s", (rid,))
    else:
        cur.execute("SELECT id, generated_at, doc FROM infra_ai_history ORDER BY generated_at DESC LIMIT 1")
    r = cur.fetchone()
    return dict(r[2], id=r[0], at=r[1].isoformat(timespec="seconds")) if r else None
