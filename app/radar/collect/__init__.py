"""Critical Vulnerability Radar - incremental collector (PostgreSQL edition).

Same pipeline as the original collector.py (v5), with state kept in PostgreSQL instead of JSON files:
  * CISA KEV catalog: downloaded whole each run (~2 MB).
  * KEV enrichment cached in kev_cache; only new KEV IDs, IDs changed in the CVE deltaLog since the last run,
    and old-format rows are re-fetched.
  * Critical CVEs: prior items from cve_store; only records listed new/updated in cvelistV5 cves/deltaLog.json
    since (cursor - 1h) are fetched and upserted/removed.
  * deltaLog keeps ~30 days. If the cursor is older (or state is missing) a full rebuild runs (90 daily zips).
  * changes: diff events between runs, 14 days kept.
  * KISA notices are scraped from boho.or.kr directly.
  * Korean text comes from LibreTranslate (see translate.py); this module only queues what needs translating.

Modules, in the order a run uses them (pipeline.py wires them together):
  common        retention windows, HTTP download, date parsing
  records       reading a cvelistV5 CVE record (CVSS, SSVC, CWE, refs, affected versions)
  classify      tags: widely used product, edge device, severity band, "hot"
  kev           CISA KEV catalog + kev_cache enrichment
  cve           deltaLog plan, 90-day backfill, critical CVE upsert
  changes       diff events merged per day
  kisa_notices  KISA 보호나라 notices
  packages      GitHub Advisory (High/Critical) and OpenSSF malicious packages
  insights      aggregates for the insights page
  updates       product update groups (vendor x date)
  store         translation queue + the single write transaction
"""
from .common import SNAPSHOT_NAMES, pdate
from .pipeline import run

__all__ = ["SNAPSHOT_NAMES", "pdate", "run"]
