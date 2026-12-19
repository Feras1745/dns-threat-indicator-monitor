# 04 — Safe Export & Defanging

## 1. Plain-English Overview

Security analysts frequently open exported CSV files in Excel or paste Markdown summaries into tickets and chat. Because attacker-controlled DNS labels, Threat Intel feed URLs, or analyst notes could contain spreadsheet formulas or clickable malicious links, every export passes through automatic formula neutralization and URL/domain defanging.

## 2. Exact Technical Architecture

- **Primary module**: `dns_monitor/export.py`
- **`safe_cell(value)`**:
  - Checks `isinstance(value, str)` and whether the string starts with any of `("=", "+", "-", "@", "\t", "\r")`.
  - Prefixes matching strings with a single quote (`'`), neutralizing spreadsheet formula execution (CSV / DDE injection) while leaving numeric values (e.g., `-5`) and normal text untouched.
- **`to_csv(findings)`**:
  - Copies the DataFrame (never mutates the caller's DataFrame), maps `safe_cell` across **every** column—including `source`, `confidence`, `severity`, `date`, `xai_path`, and `audit_logs` columns—and returns `table.to_csv(index=False)`.
- **`defang_text(value)`**:
  - Case-insensitively replaces `https://` -> `hxxps://` and `http://` -> `hxxp://`.
  - Replaces bare `.` with `[.]` via negative lookbehind/lookahead (`(?<!\[)\.(?!\])`) so already-defanged `[.]` text is never double-bracketed.
  - Escapes `|` as `\|` to keep Markdown tables intact.
- **`summary_report(findings)`**:
  - Outputs Markdown title, `Total findings: <n>`, counts by method/client/status, a Markdown table with defanged `domain` (and defanged `source` + `confidence` whenever present in `findings.columns`), and ends with `Findings are warnings for review. They are not proof of compromise.`

## 3. Edge Cases & Tests

Verified in `tests/test_export.py`:
- All 6 formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) are escaped with `'`.
- Numeric `-5` and normal text remain unchanged; original DataFrame is never mutated.
- Empty DataFrame exports header line only; empty summary reports `Total findings: 0` plus disclaimer.
- Threat Intel fields (`source`, `confidence`, `severity`, `date`) and `xai_path` with formula prefixes are neutralized in `to_csv()`.
- `summary_report()` turns `https://urlhaus.abuse.ch` into `hxxps://urlhaus[.]abuse[.]ch` and `bad.test` into `bad[.]test` without leaving live URLs or domains.

## 4. 30-Second Viva Q&A

- **Q: Why does `safe_cell(-5)` return `-5` instead of `'-5`?**
  **A:** Because `-5` is a numeric `int`, not a formula string. Checking `isinstance(value, str)` preserves real numeric columns while still escaping string cells like `"-cmd"` or `"=HYPERLINK(...)"`.
- **Q: How do you guarantee no link is clickable in exported Markdown?**
  **A:** `defang_text` rewrites `http://`/`https://` to `hxxp://`/`hxxps://` and replaces every dot with `[.]`, breaking automatic URL detection in Markdown viewers, browsers, and chat tools.
