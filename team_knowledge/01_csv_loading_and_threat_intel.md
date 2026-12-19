# 01 — CSV Loading & Threat Intelligence

## 1. Plain-English Overview

This feature safely ingests offline UTF-8 CSV files for DNS logs, threat-indicator lists, and optional allowlists. Instead of crashing when a single log line has a broken timestamp, invalid IP, or malformed Threat Intel rating, it isolates bad rows with their exact CSV line number and continues analyzing valid traffic. Legacy 2-column indicator files and enriched 6-column Threat Intelligence feeds both work seamlessly.

## 2. Exact Technical Architecture

- **Primary module**: `dns_monitor/loaders.py` (depends on `clean_domain` from `dns_monitor/cleaning.py`, Python stdlib `datetime` and `ipaddress`, and `pandas`).
- **Shared helper**: `_read_csv_table(file, required_columns)` rewinds stream (`seek(0)`), reads with `dtype=str`, `keep_default_na=False`, `skip_blank_lines=False`, `index_col=False`, `encoding="utf-8-sig"`, converts `EmptyDataError`/`UnicodeDecodeError`/`ParserError` into clear `ValueError` messages, lowercases/strips headers, and validates required columns.
- **`load_logs(file) -> (logs_df, errors_df)`**:
  - Requires `timestamp`, `client_ip`, `queried_domain`, `query_type`, `response_code` and at least 1 data row.
  - Validates exact `%Y-%m-%d %H:%M:%S` timestamp, IPv4/IPv6 via `ipaddress.ip_address`, domain via `clean_domain`, and non-empty uppercased `query_type`/`response_code`.
  - Preserves exact `LOG_COLUMNS = ["row_no", "timestamp", "client_ip", "queried_domain", "clean_domain", "query_type", "response_code"]` even when 0 rows pass validation.
- **`load_indicators(file) -> (indicators_df, errors_df)`**:
  - Requires `indicator`; optionally accepts `description`, `source`, `confidence`, `severity`, `date`.
  - Defaults missing or blank optional fields cleanly: `source="Local"`, `confidence="Medium"`, `severity="Medium"`, `date=""`.
  - Normalizes `confidence` and `severity` case-insensitively to `High`, `Medium`, or `Low`; malformed levels are skipped into `errors_df` with `row_no` and `reason`.
  - Deduplicates on `clean_indicator` and raises `ValueError` if 0 valid indicators remain.
  - Returns `INDICATOR_COLUMNS = ["indicator", "clean_indicator", "description", "source", "confidence", "severity", "date"]`.
- **`load_allowlist(file) -> (set[str], errors_df)`**: Requires `domain`, cleans with `clean_domain`, returns a deduplicated set of clean domains plus skipped rows.

## 3. Edge Cases & Tests

Verified in `tests/test_loaders.py`:
- `data/dns_log_sample.csv`: 19 valid rows; rows 21 (bad timestamp), 22 (`999.1.1.1`), and 23 (blank domain) rejected with exact `row_no`.
- Header-only (`log_empty.csv`), completely empty `BytesIO(b"")`, and missing-column (`log_missing_column.csv`) files raise `ValueError`.
- All-bad-row DNS log returns an empty DataFrame with exact `LOG_COLUMNS` preserved.
- Defanged indicators (`bad[.]test`) and duplicates (`bad.test` + `BAD.test.`) produce 1 clean indicator + 1 warning.
- Legacy 2-column `indicators.csv` populates Threat Intel defaults (`Local`, `Medium`, `Medium`, `""`).
- Enriched 6-column Threat Intel CSV normalizes mixed-case `high`/`low`/`medium` and rejects invalid levels (`Critical`, `Extreme`) into `errors_df`.

## 4. 30-Second Viva Q&A

- **Q: Why do you pass `keep_default_na=False` and `dtype=str` to `pd.read_csv`?**
  **A:** So pandas never silently turns strings like `"NA"` or blank cells into `NaN` floats or drops blank lines that would shift CSV `row_no` line numbers away from the real file.
- **Q: What happens if a teammate uploads a legacy 2-column `indicators.csv`?**
  **A:** `load_indicators` checks for optional columns dynamically and fills safe defaults (`source="Local"`, `confidence="Medium"`, `severity="Medium"`, `date=""`), keeping 100% backward compatibility.
