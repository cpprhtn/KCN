"""The OpenAI-compatible /chat/completions call."""
import json
import time
import urllib.error
import urllib.request

from .. import config
from .prompt import SYSTEM


def call(prompt):
    """Model reply text. Retries transient failures; raises on configuration errors or after three tries."""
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
