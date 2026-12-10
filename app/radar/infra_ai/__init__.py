"""AI deep-dive for infra engineers: Ceph, Linux kernel, virtualization and network CVEs.

On SUMMARY_CRON (default 07:00, 12:00, 19:00, right after the AI briefing) the worker, step by step:
  1. searches NVD (CVE API 2.0) for the chosen topics and window (nvd),
  2. tags each CVE with topics; Linux kernel CVEs get ceph / virt / network from their subsystem (topics),
  3. adds FIRST EPSS, ranks by risk and caps the list (digest),
  4. asks the OpenAI-compatible model (OPENAI_* settings, INFRA_AI_MODEL) for a structured Korean analysis (prompt),
  5. drops any CVE id that was not in the input (response) and keeps the result in infra_ai_history (run).
The page reads the results from GET /api/infra/ai. Run one now: python -m radar infra-ai
"""
from .run import DAYS, analyze, enabled, get, history, normalize
from .topics import ORDER, TOPICS, queries_for

__all__ = ["DAYS", "ORDER", "TOPICS", "analyze", "enabled", "get", "history", "normalize", "queries_for"]
