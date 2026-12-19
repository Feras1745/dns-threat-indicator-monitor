---
description: Generate or refresh per-feature team_knowledge/ documentation and 00_MASTER_SUMMARY.md
---

# Feature Explainer Workflow

Maintain an up-to-date, viva-ready knowledge base inside `team_knowledge/` so every team member can explain any part of the DNS Threat Indicator Monitoring Tool clearly.

## Procedure

1. Inspect the current modules (`dns_monitor/*.py`, `app.py`, `tests/*.py`, `data/`).
2. For each core feature area, create or update its dedicated numbered Markdown file in `team_knowledge/`:
   - `01_csv_loading_and_threat_intel.md`
   - `02_domain_cleaning_and_matching.md`
   - `03_behavioral_sliding_windows.md`
   - `04_safe_export_and_defanging.md`
   - `05_soc_login_and_audit_log.md`
   - `06_modern_siem_dashboard_and_xai.md`
3. Every feature file MUST contain exactly these four sections:
   1. **Plain-English Overview**
   2. **Exact Technical Architecture** (exact file paths, functions, schemas, and data flow)
   3. **Edge Cases & Tests** (specific pytest tests and edge cases verified)
   4. **30-Second Viva Q&A** (2–3 crisp instructor questions and concise answers)
4. Refresh `team_knowledge/00_MASTER_SUMMARY.md` with an end-to-end architecture overview, pipeline diagram, index links to every feature file, and safety/offline guarantees.
5. Keep all example domains and URLs defanged (`[.]`, `hxxps://`) or inside inline code—never render live clickable links.
