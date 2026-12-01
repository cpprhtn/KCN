"""Minimal client for an OpenAI-compatible /chat/completions endpoint, shared by the briefing and the translator."""
import json
import time
import urllib.error
import urllib.request


class ConfigError(RuntimeError):
    """The request can never succeed as configured (bad key, unknown model, no quota): retrying won't help."""


def _config_problem(code, detail):
    if code == 400:
        return "context_length" not in detail          # a too-large request is the caller's to split, not a config problem
    return code in (401, 403, 404, 422) or (code == 429 and "insufficient_quota" in detail)


def chat(system, user, *, api_key, base_url, model, max_tokens, timeout, effort="", temperature="", tries=3):
    """Reply text of one JSON-mode completion. Retries transient failures; raises ConfigError for configuration
    problems and RuntimeError for the rest."""
    body = {
        "model": model,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "max_completion_tokens": max_tokens,
        "response_format": {"type": "json_object"},
    }
    if effort:
        body["reasoning_effort"] = effort
    if temperature:
        body["temperature"] = float(temperature)
    data = json.dumps(body).encode("utf-8")
    url = base_url.rstrip("/") + "/chat/completions"
    last = None
    for attempt in range(tries):
        req = urllib.request.Request(url, data=data, headers={
            "Content-Type": "application/json", "Authorization": "Bearer " + api_key})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                res = json.loads(r.read())
            choice = (res.get("choices") or [{}])[0]
            msg = choice.get("message") or {}
            text = msg.get("content") or ""
            if msg.get("refusal"):
                raise RuntimeError("모델이 응답을 거절함: " + str(msg["refusal"])[:300])
            if not text.strip():
                if choice.get("finish_reason") == "length":
                    raise RuntimeError("추론 중 max_tokens 소진 — 최대 토큰을 늘리거나 추론 양(REASONING_EFFORT)을 낮추세요")
                raise RuntimeError("빈 응답: " + json.dumps(res, ensure_ascii=False)[:300])
            return text
        except urllib.error.HTTPError as e:
            detail = e.read()[:400].decode("utf-8", "replace")
            if _config_problem(e.code, detail):
                raise ConfigError(f"HTTP {e.code}: {detail}")
            last = RuntimeError(f"HTTP {e.code}: {detail}")
        except Exception as e:
            last = e
        if attempt < tries - 1:
            time.sleep(5 * (attempt + 1))
    raise last
