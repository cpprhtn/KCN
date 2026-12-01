import io
import json
import urllib.error

import pytest

from radar import config, openai_api, translate


@pytest.fixture
def gpt(monkeypatch):
    """Fake chat endpoint: records each request's items and answers with `reply(items)`."""
    monkeypatch.setattr(config, "TRANSLATE_ENGINE", "openai")
    calls = []

    def use(reply):
        def chat(system, user, **kw):
            items = json.loads(user)["items"]
            calls.append(items)
            return reply(items)
        monkeypatch.setattr(openai_api, "chat", chat)
        return calls
    return use


def ko(items, skip=()):
    return json.dumps({"t": {k: "번역 " + v for k, v in items.items() if v not in skip}}, ensure_ascii=False)


def test_one_request_for_the_whole_batch(gpt):
    calls = gpt(ko)
    rows = [("CVE-1", "alpha"), ("CVE-2", "beta"), ("CVE-3", "gamma")]
    assert translate._translate_batch(rows) == [("CVE-1", "번역 alpha", None), ("CVE-2", "번역 beta", None), ("CVE-3", "번역 gamma", None)]
    assert calls == [{"1": "alpha", "2": "beta", "3": "gamma"}]


def test_item_left_out_of_the_reply_is_an_error_for_that_row_only(gpt):
    gpt(lambda items: ko(items, skip=("beta",)))
    out = translate._translate_batch([("a", "alpha"), ("b", "beta")])
    assert out[0] == ("a", "번역 alpha", None)
    assert out[1][0] == "b" and out[1][1] is None and out[1][2]


def test_broken_reply_splits_the_batch_in_half(gpt):
    # anything with "bad" in it breaks the whole reply (e.g. truncated JSON)
    calls = gpt(lambda items: "{\"t\": {" if "bad" in items.values() else ko(items))
    rows = [("a", "alpha"), ("b", "bad"), ("c", "gamma"), ("d", "delta")]
    out = dict((k, (t, e)) for k, t, e in translate._translate_batch(rows))
    assert out["a"] == ("번역 alpha", None) and out["c"] == ("번역 gamma", None) and out["d"] == ("번역 delta", None)
    assert out["b"][0] is None and out["b"][1]
    assert [len(c) for c in calls] == [4, 2, 1, 1, 2]


def test_config_error_is_not_swallowed(gpt, monkeypatch):
    def chat(system, user, **kw):
        raise openai_api.ConfigError("HTTP 404: model not found")
    monkeypatch.setattr(openai_api, "chat", chat)
    with pytest.raises(openai_api.ConfigError):
        translate._translate_batch([("a", "alpha"), ("b", "beta")])


def test_ready_needs_the_translation_key(monkeypatch):
    monkeypatch.setattr(config, "TRANSLATE_ENGINE", "openai")
    monkeypatch.setattr(config, "TRANSLATE_OPENAI_API_KEY", "")
    assert translate.ready()
    monkeypatch.setattr(config, "TRANSLATE_OPENAI_API_KEY", "sk-x")
    assert translate.ready() is None


def test_chat_uses_given_key_and_model_and_flags_config_errors(monkeypatch):
    seen = []

    def urlopen(req, timeout=None):
        seen.append((req.full_url, req.headers["Authorization"], json.loads(req.data)))
        if len(seen) == 1:
            return io.BytesIO(json.dumps({"choices": [{"message": {"content": "{\"ok\": 1}"}}]}).encode())
        raise urllib.error.HTTPError(req.full_url, 401, "no", {}, io.BytesIO(b"bad key"))
    monkeypatch.setattr(openai_api.urllib.request, "urlopen", urlopen)
    assert openai_api.chat("s", "u", api_key="k1", base_url="https://x/v1/", model="m1", max_tokens=5, timeout=1) == "{\"ok\": 1}"
    url, auth, body = seen[0]
    assert url == "https://x/v1/chat/completions" and auth == "Bearer k1" and body["model"] == "m1"
    assert "reasoning_effort" not in body
    with pytest.raises(openai_api.ConfigError):
        openai_api.chat("s", "u", api_key="k1", base_url="https://x/v1", model="m1", max_tokens=5, timeout=1)
    assert len(seen) == 2          # no retry on a config error
