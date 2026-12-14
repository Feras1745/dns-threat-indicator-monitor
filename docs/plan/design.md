# Design

## Workflow

```mermaid
flowchart TD
    S[Sign in] --> F[DNS log, indicator list, allowlist: local CSV files]
    F --> L[Load, check and clean<br>loaders.py, cleaning.py]
    L --> M[Exact and suffix matching<br>matching.py]
    L --> C[Repeated queries and many subdomains<br>frequency.py, subdomains.py]
    M --> A[Allowlist filter and priority<br>matching.py]
    C --> A
    A --> R[Saved reviews<br>reviews.py and SQLite]
    R --> D[Dashboard<br>app.py]
    D --> E[CSV and summary export<br>export.py]
    D --> G[Activity log<br>users.py and SQLite]
```

## Functions

| Function | Gives back | Owner |
|---|---|---|
| `clean_domain(text)` | The clean domain, or `None` | Abdelrahman |
| `load_logs(file)` | Good rows and rejected rows | Adam |
| `load_indicators(file)` | Indicators and rejected rows | Adam |
| `load_allowlist(file)` | Trusted domains and rejected rows | Adam |
| `match_indicators(logs, indicators, use_suffix)` | Exact and suffix findings | Adam |
| `detect_frequency(logs, threshold, window_minutes)` | Repeated query findings | Feras |
| `detect_many_subdomains(logs, threshold, window_minutes)` | Subdomain findings | Feras |
| `apply_allowlist(findings, allowlist)` | Kept and hidden findings | Adam |
| `add_priority(findings)` | Findings with a priority | Adam |
| `save_review(finding_id, status, note)` | Saves one decision | Adam |
| `add_reviews(findings)` | Findings with status and note | Adam |
| `check_login(username, password)` | The user, or `None` | Adam |
| `log_action(user, action, target, details)` | Saves one activity line | Adam |
| `to_csv(findings)` | CSV text | Ali |
| `summary_report(findings)` | Summary text | Ali |

## Data dictionary

### Log file

| Field | Type | Rule | Example |
|---|---|---|---|
| `timestamp` | Date and time | `YYYY-MM-DD HH:MM:SS`, years 1970 to 2100 | `2026-12-01 10:00:05` |
| `client_ip` | Text | A valid IPv4 or IPv6 address | `192.0.2.10` |
| `queried_domain` | Text | Must be a valid domain after cleaning | `A.Bad.Test.` |
| `query_type` | Text | Not empty, stored in capitals | `A` |
| `response_code` | Text | Not empty, stored in capitals | `NXDOMAIN` |

### Indicator list and allowlist

| Field | Type | Rule | Example |
|---|---|---|---|
| `indicator` | Text | Valid domain, listed once, `[.]` accepted | `bad[.]test` |
| `description` | Text | Optional | `Test indicator` |
| `domain` (allowlist) | Text | Valid domain | `repeat.example` |

### Added by the app

| Field | Type | Rule | Example |
|---|---|---|---|
| `row_no` | Number | Line in the file, the header is line 1 | `3` |
| `clean_domain` | Text | Lowercase, no spaces, no final dot | `a.bad.test` |
| `clean_indicator` | Text | The indicator after cleaning | `bad.test` |

### Findings

| Field | Type | Rule | Example |
|---|---|---|---|
| `finding_id` | Text | Method, client, domain, time and lines | `exact\|192.0.2.10\|bad.test\|2026-12-01 10:00:05\|3` |
| `method` | Text | `exact`, `suffix`, `frequency` or `many_subdomains` | `exact` |
| `client_ip` | Text | The device that asked | `192.0.2.10` |
| `domain` | Text | The domain, or the parent domain | `bad.test` |
| `timestamp` | Date and time | First query of the finding | `2026-12-01 10:00:05` |
| `indicator` | Text | Empty for the two counting rules | `bad.test` |
| `count` | Number | Queries, or different names | `5` |
| `row_numbers` | Text | Lines joined with `;` | `7;8;9;10;11` |
| `response_code` | Text | Codes joined with `;` | `NOERROR` |
| `explanation` | Text | One sentence saying why it was flagged | |
| `priority` | Text | `High`, `Medium` or `Low` | `High` |
| `status` | Text | `Needs review`, `Confirmed suspicious` or `Benign` | `Benign` |
| `note` | Text | The analyst's comment | `Update check` |
| `reviewed_at` | Date and time | When the review was saved | `2026-12-20 14:00:00` |

## Database

One local SQLite file, `reviews.db`, with three tables. It is never uploaded.

| Table | Columns | Holds |
|---|---|---|
| `reviews` | `finding_id` (key), `status`, `note`, `reviewed_at` | One decision per finding |
| `accounts` | `username` (key), `salt`, `password_hash`, `role` | Sign-in accounts, no plain passwords |
| `activity` | `id`, `timestamp`, `username`, `role`, `action`, `target`, `details` | What was done and by whom |

## Detection rules

**Exact:** the clean domain is the same as an indicator.

**Suffix:** the domain ends with a dot and then the indicator. `a.bad.test` matches `bad.test`;
`notbad.test` and `bad.test.example` do not. If two indicators fit, the longer one is used.

**Repeated queries**

1. Group the lines with the same device and domain and sort them by time.
2. From each query, count how many fall inside the time window.
3. 5 or more within 1 minute raises a finding. Both numbers can be changed.
4. Windows that share a query are joined, so one long burst shows up once.

**Many different subdomains (our own addition):** counting repeats misses a device that asks for
`a.tunnel.example`, then `b.tunnel.example`, because every name appears once.

1. Find the parent domain: the last two parts, or three for names such as `uni.edu.eg`.
2. Group the lines by device and parent domain.
3. Count the different names inside the time window.
4. 5 or more raises a finding.

**Allowlist and priority:** a trusted domain hides only the two counting findings, never an indicator
match. Priority is High for exact, Medium for suffix and many subdomains, and Low for repeats.
