"""Korean briefing written by ChatGPT (OpenAI Chat Completions API), on SUMMARY_CRON (default 07:00, 12:00, 19:00)
with every run kept in summary_history. Also runs on demand via POST /api/summarize (see keys.verify_public_key).

Default target: https://api.openai.com/v1, model gpt-5-mini. Reasoning tokens count toward max_completion_tokens.
Any OpenAI-compatible /chat/completions endpoint works by changing OPENAI_BASE_URL.

The model only sees the last ~2 days of collected data: CISA KEV, CVE records, KISA·KNVD, and the global intel feeds
(정부·CERT, 제조사 PSIRT, 익스플로잇·연구, 보안 뉴스; see rss.INTEL_FEEDS), plus cross-source mentions and FIRST EPSS.
Any CVE id it returns that was not in that input is dropped, so the page never links to an id the model made up.

Modules:
  briefing  run / run_now / history: build the input, call the model, store the result
  digest    the model's input, built from the stored snapshots
  prompt    the system prompt (rules + output JSON shape)
  llm       the Chat Completions call
  response  parsing and checking the model's JSON
  keys      Ed25519 key check for the on-demand trigger
"""
from .briefing import enabled, history, run, run_now
from .digest import build_digest
from .keys import keygen, verify_public_key
from .response import parse

__all__ = ["build_digest", "enabled", "history", "keygen", "parse", "run", "run_now", "verify_public_key"]
