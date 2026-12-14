# Design

This page shows how the app works, which function does each job and what data it uses.

## How the app works

```mermaid
flowchart TD
    S["1. Sign in"] --> F["2. Choose the files<br>DNS log, suspicious domains, trusted domains"]
    F --> L["3. Check and clean the data<br>loaders.py, cleaning.py"]
    L --> M["4a. Look for listed domains<br>matching.py"]
    L --> C["4b. Look for unusual query patterns<br>frequency.py, subdomains.py"]
    M --> A["5. Hide trusted domains and set priority<br>matching.py"]
    C --> A
    A --> R["6. Add saved reviews<br>reviews.py"]
    R --> D["7. Show the dashboard<br>app.py"]
    D --> E["8. Download the results<br>export.py"]
    S -. records .-> G["Activity log<br>users.py"]
    D -. records .-> G
```

Solid arrows show the order of the steps. Dotted arrows show what is written to the activity log.
The trusted domain list only hides findings from step 4b. It never hides a match with a suspicious domain.

## Functions

| Step | Function | What you get back | Owner |
|---|---|---|---|
| Sign in | `create_first_manager(username, password)` | The first manager account | Adam |
| Sign in | `create_account(username, password, role)` | A new account | Adam |
| Sign in | `check_login(username, password)` | The user, or `None` if wrong | Adam |
| Check files | `load_logs(file)` | Good rows and rejected rows | Adam |
| Check files | `load_indicators(file)` | Suspicious domains and rejected rows | Adam |
| Check files | `load_allowlist(file)` | Trusted domains and rejected rows | Adam |
| Clean | `clean_domain(text)` | The clean domain, or `None` if not valid | Abdelrahman |
| Detect | `match_indicators(logs, indicators, use_suffix)` | Exact and suffix findings | Adam |
| Detect | `detect_frequency(logs, threshold, window_minutes)` | Repeated query findings | Feras |
| Detect | `detect_many_subdomains(logs, threshold, window_minutes)` | Many subdomain findings | Feras |
| Sort | `apply_allowlist(findings, allowlist)` | Findings kept and findings hidden | Adam |
| Sort | `add_priority(findings)` | Findings with High, Medium or Low | Adam |
| Review | `save_review(finding_id, status, note)` | Nothing, it saves the decision | Adam |
| Review | `add_reviews(findings)` | Findings with their status and note | Adam |
| Activity | `log_action(user, action, target, details)` | Nothing, it saves one line | Adam |
| Activity | `load_activity()` | The activity log, newest first | Adam |
| Activity | `filter_activity(table, usernames, actions, word)` | Only the matching lines | Adam |
| Export | `to_csv(findings)` | A table file (CSV) | Ali |
| Export | `summary_report(findings)` | A short summary | Ali |

## Data dictionary

All input files are CSV files saved as UTF-8. All sample data is made up.

### DNS log (you provide it)

| Field | What it means | Type | What is accepted | Example |
|---|---|---|---|---|
| `timestamp` | When the query happened | Date and time | `YYYY-MM-DD HH:MM:SS`, years 1970 to 2100 | `2026-12-01 10:00:05` |
| `client_ip` | The device that asked | Text | An IPv4 or IPv6 address | `192.0.2.10` |
| `queried_domain` | The domain it asked for | Text | A valid domain | `A.Bad.Test.` |
| `query_type` | The kind of record asked for | Text | Anything but empty | `A` |
| `response_code` | The server's answer | Text | Anything but empty | `NXDOMAIN` |

### Suspicious and trusted domains (you provide them)

| Field | What it means | Type | What is accepted | Example |
|---|---|---|---|---|
| `indicator` | A suspicious domain to watch for (an "indicator") | Text | A valid domain, listed once. `bad[.]test` is fine | `bad.test` |
| `description` | Why it is on the list | Text | Optional | `Test indicator` |
| `domain` | A trusted domain, in the allowlist file | Text | A valid domain | `repeat.example` |

### Added by the app while checking files

| Field | What it means | Type | Example |
|---|---|---|---|
| `row_no` | Line number in the file. The header is line 1 | Number | `3` |
| `clean_domain` | The domain in small letters, without outer spaces or a final dot | Text | `a.bad.test` |
| `clean_indicator` | The suspicious domain after the same cleaning | Text | `bad.test` |
| `reason` | Why a row was rejected | Text | `Invalid timestamp: 'yesterday'` |

### A finding (something for a person to check)

| Field | What it means | Type | Example |
|---|---|---|---|
| `finding_id` | Its unique name: rule, device, domain, time and lines | Text | `exact\|192.0.2.10\|bad.test\|2026-12-01 10:00:05\|3` |
| `method` | The rule that found it: `exact`, `suffix`, `frequency` or `many_subdomains` | Text | `exact` |
| `client_ip` | The device that asked | Text | `192.0.2.10` |
| `domain` | The domain, or the parent domain for many subdomains | Text | `bad.test` |
| `timestamp` | When the first of these queries happened | Date and time | `2026-12-01 10:00:05` |
| `indicator` | The suspicious domain it matched. Empty for `frequency` and `many_subdomains` | Text | `bad.test` |
| `count` | How many queries, or how many different names | Number | `1` |
| `row_numbers` | The log lines behind it, separated by `;` | Text | `7;8;9;10;11` |
| `response_code` | The server's answers, separated by `;` | Text | `NOERROR` |
| `explanation` | Why it was flagged, and a reminder that a person must check it | Text | `192.0.2.10 queried bad.test, ... Review needed; this is not proof of compromise.` |
| `priority` | `High`, `Medium` or `Low` | Text | `High` |
| `status` | `Needs review`, `Confirmed suspicious` or `Benign` (harmless) | Text | `Benign` |
| `note` | The reviewer's comment | Text | `Update check` |
| `reviewed_at` | When the review was saved | Date and time | `2026-12-14 14:00:00` |

## Database

The app keeps its own data in one file on the computer, `reviews.db`. It is never uploaded.

| Table | What it keeps | Columns |
|---|---|---|
| `reviews` | One decision for each finding | `finding_id` (key), `status`, `note`, `reviewed_at` |
| `accounts` | Who can sign in. Passwords are stored only as salted hashes | `username` (key), `salt`, `password_hash`, `role` |
| `activity` | Who did what, and when | `id` (key), `timestamp`, `username`, `role`, `action`, `target`, `details` |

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
