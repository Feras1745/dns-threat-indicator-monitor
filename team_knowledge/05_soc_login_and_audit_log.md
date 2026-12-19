# 05 — SOC Login & Activity Audit Log

## 1. Plain-English Overview

In a real SOC, analysts must be accountable for what they inspect, classify, and export. This feature adds a 100% offline local login gate (supporting both `Tier 1 Analyst` and `SOC Manager` roles), persistent SQLite analyst review storage, and an automatic activity audit trail that managers can filter and export without Streamlit reruns creating duplicate log spam.

## 2. Exact Technical Architecture

- **Primary modules**: `dns_monitor/reviews.py` and `app.py`, backed by local gitignored SQLite file `reviews.db`.
- **Three SQLite tables inside `reviews.db`**:
  1. `reviews (finding_id TEXT PRIMARY KEY, status TEXT, note TEXT, reviewed_at TEXT)` — preserved with unchanged `save_review(finding_id, status, note, db_path="reviews.db")` and `add_reviews(findings, db_path="reviews.db")` signatures.
  2. `users (username TEXT PRIMARY KEY, salt TEXT NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL, created_at TEXT NOT NULL)` — passwords hashed with stdlib `hashlib.pbkdf2_hmac("sha256", ..., 120_000)` + random 16-byte salt and verified via constant-time `hmac.compare_digest`.
  3. `audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, username TEXT, role TEXT, action TEXT, target TEXT, details TEXT)` — queried newest first (`ORDER BY id DESC`) with optional `username`, `action`, and case-insensitive `keyword` filtering.
- **Pre-seeded fictional demo accounts** (created on first run via `init_auth_db`):
  - `analyst` / `soc-demo-2026` (`Tier 1 Analyst`)
  - `manager` / `soc-lead-2026` (`SOC Manager`)
  - Plus one-click demo buttons (`Quick Demo: Tier 1 Analyst`, `Quick Demo: SOC Manager`) and local account registration.
- **Deduplicated Audit Events in `app.py`**:
  - `LOGIN`, `LOGOUT`, `ACCOUNT_CREATED` on auth transitions.
  - `FILE_UPLOAD` deduplicated via `st.session_state["_logged_uploads"]` (filename + size fingerprint).
  - `VIEW_FINDING` deduplicated via `st.session_state["_last_viewed_finding_id"]` (logs defanged domain).
  - `SAVE_REVIEW` on review submission (logs `finding_id`, status, and `[username]`-tagged note).
  - `EXPORT_CSV` / `EXPORT_SUMMARY` via `on_click` callbacks on download buttons.
- **Role-Based Access in `SOC Manager Audit Log` tab**:
  - `SOC Manager`: full team audit table, multi-filters (Analyst, Action, Keyword), and formula-safe `Download Audit Log (CSV)`.
  - `Tier 1 Analyst`: role notice plus a compact view of only their own 25 most recent actions.

## 3. Edge Cases & Tests

Verified in `tests/test_reviews.py` (all using isolated `tmp_path` SQLite DBs):
- Unreviewed findings default to `"Needs review"` with empty `note` and `reviewed_at`.
- Updating an existing review overwrites with newest status/note; SQL-injection quotes in notes are stored verbatim via parameterized queries.
- Invalid review status raises `ValueError`.
- PBKDF2 login succeeds for seeded `analyst` and `manager`, rejects bad passwords, validates new account rules (length, role, duplicate username).
- Audit log records in newest-first order, filters accurately by user/action/keyword, and neutralizes formula payloads during CSV export.

## 4. 30-Second Viva Q&A

- **Q: Why use `PBKDF2-HMAC-SHA256` with per-user salts instead of plain SHA-256?**
  **A:** Plain hashes are vulnerable to rainbow tables and fast brute-forcing. Per-user random 16-byte salts plus 120,000 PBKDF2 iterations slow offline guessing dramatically while requiring zero third-party packages.
- **Q: How do you stop Streamlit reruns from logging duplicate `FILE_UPLOAD` or `VIEW_FINDING` rows?**
  **A:** We store the last logged file `(name, size)` fingerprint and last `_last_viewed_finding_id` in `st.session_state`, only inserting a new SQLite audit row when the user uploads a new file or switches to a different finding.
