---
description: Verify tests, offline safety, unclickable domains/sources, formula escaping, schema contracts, and repo hygiene
---

# Code Maintainer Workflow

Run a strict engineering and security gate across the DNS Threat Indicator Monitoring Tool repository and output a crisp **PASS / FAIL** checklist.

## Checklist Procedure

1. **Automated Test Suite**:
   - Run `python -m pytest -v` using the project virtual environment (`.venv`).
   - Verify 100% pass rate with zero skipped, xfailed, or weakened tests.

2. **100% Offline Compliance**:
   - Scan `app.py` and `dns_monitor/*.py` for prohibited networking/web imports (`requests`, `urllib`, `http.client`, `socket`, `dns`, `dnspython`, `aiohttp`, `httpx`).
   - Scan `app.py` CSS/HTML/SVG blocks for external URLs (`http://`, `https://`, `@import`, external CDN/font/icon links).

3. **Unclickable Domains & Threat-Intel Sources**:
   - Verify `app.py` never uses `st.column_config.LinkColumn` or `<a href=...>` for domains or indicator sources.
   - Verify `dns_monitor/export.py` defangs both `domain` and `source` (`http://` -> `hxxp://`, `https://` -> `hxxps://`, `.` -> `[.]`).

4. **CSV Formula-Injection & Defanging**:
   - Verify `safe_cell()` neutralizes string prefixes `=`, `+`, `-`, `@`, `\t`, `\r` with `'` while leaving numeric values (such as `-5`) untouched.
   - Verify `to_csv()` maps `safe_cell` across every column including Threat Intel fields (`source`, `confidence`, `severity`, `date`) and `xai_path`.

5. **Schema & `finding_id` Backward Compatibility**:
   - Verify `FINDING_COLUMNS` in `dns_monitor/__init__.py` matches the 10-column contract.
   - Verify `finding_id` generation in `matching.py`, `frequency.py`, and `subdomains.py` remains deterministic so existing records in `reviews.db` stay linked.
   - Verify `save_review` and `add_reviews` signatures remain unchanged.

6. **`.gitignore` Hygiene & Secret Scan**:
   - Confirm `.gitignore` ignores `.venv/`, `__pycache__/`, `.pytest_cache/`, `reviews.db`, `data/benchmark/*.csv`, `data/generated/`, and `*.large.csv`.
   - Scan tracked files for leaked real API keys, tokens, private keys, or stray debug/temp files (excluding documented fictional demo credentials).

## Output Format

Return a compact Markdown table (`Check | Status (PASS/FAIL) | Evidence / Action Needed`) with no filler prose.
