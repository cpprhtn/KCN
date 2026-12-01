"""The briefing's model call (OPENAI_* settings)."""
from .. import config, openai_api
from .prompt import SYSTEM


def call(prompt):
    """Model reply text. Retries transient failures; raises on configuration errors or after three tries."""
    return openai_api.chat(SYSTEM, prompt, api_key=config.OPENAI_API_KEY, base_url=config.OPENAI_BASE_URL,
                           model=config.OPENAI_MODEL, max_tokens=config.SUMMARY_MAX_TOKENS, timeout=config.SUMMARY_TIMEOUT,
                           effort=config.OPENAI_REASONING_EFFORT, temperature=config.OPENAI_TEMPERATURE)
