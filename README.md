# DNS Threat Indicator Monitoring Tool

CyberOps Project 7. A dashboard that checks exported DNS logs against a local list of
suspicious domains. It works offline and never contacts any domain.

A finding is a warning to check. It is not proof of compromise.

## Team

| Member | Part |
|---|---|
| Feras Rajaee Askar (leader) | Planning, `frequency.py`, `subdomains.py` |
| Adam Nabil Tadros | `loaders.py`, `matching.py`, `reviews.py`, `users.py`, `app.py` |
| Aly Wael Azzam | `export.py`, report |
| Abdelrahman Ahab | `cleaning.py`, sample files, manual tests |

## Built with

| Tool | Used for |
|---|---|
| Python 3.10 or newer | The whole program |
| Streamlit | The dashboard |
| pandas | Reading and filtering the tables |
| SQLite (built into Python) | Saved reviews, accounts and the activity log |
| Jinja2 | Colouring the findings table |
| pytest | Automated tests |

## Install and run

You need Python 3.10 or newer. Install once while online. The app then runs offline.

Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

macOS: use `python3 -m venv .venv` and `source .venv/bin/activate`.

If PowerShell refuses to run the activate script, skip it and run these two commands:

```powershell
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m streamlit run app.py
```

The app opens at `http://localhost:8501`.

## Signing in

There are no default passwords.

1. On the first run, create the manager account and choose a password of 8 characters or more.
2. The manager adds other accounts in the **Activity log** tab.
3. A Tier 1 Analyst sees their own activity. A SOC Manager sees everyone's and can export it.
4. Failed sign-ins are recorded in the activity log.

Passwords are stored as salted PBKDF2 hashes in `reviews.db`, which is not uploaded to GitHub.

## How to use it

1. Upload a DNS log and an indicator list in the sidebar. The allowlist is optional.
2. Read the counts and the rejected rows.
3. Filter the findings and pick one to review.
4. Choose a status, write a note and press **Save review**.
5. Download the findings (CSV) or the summary.

In the sidebar you can also switch subdomain matching off and change the limits and the time window.

Sample files are in `data/`. All of them are made up.

## Input files

All files are CSV, saved as UTF-8.

| File | Column | Meaning |
|---|---|---|
| DNS log | `timestamp` | Time as `YYYY-MM-DD HH:MM:SS`, years 1970 to 2100 |
| DNS log | `client_ip` | Address of the computer that asked |
| DNS log | `queried_domain` | Domain that was asked for |
| DNS log | `query_type` | Record type, for example `A` |
| DNS log | `response_code` | Answer, for example `NOERROR` or `NXDOMAIN` |
| Indicator list | `indicator` | Suspicious domain with at least one dot. `bad[.]test` is accepted |
| Indicator list | `description` | Optional note |
| Allowlist | `domain` | Trusted domain |

Broken rows are skipped and listed with their line number.

## Detection rules

| Rule | Priority | Meaning | Default |
|---|---|---|---|
| exact | High | The domain is on the indicator list | always on |
| suffix | Medium | The domain is under a listed domain, split at dots | on |
| many_subdomains | Medium | One client asks for many names under one parent | 5 in 1 minute |
| frequency | Low | One client asks for the same domain many times | 5 in 1 minute |

`a.bad.test` matches `bad.test`. `notbad.test` and `bad.test.example` do not.
The allowlist hides only the behaviour rules (frequency, many_subdomains and beaconing). It never hides an indicator match.

The full rules, with examples, are in [the design page](docs/plan/design.md#detection-rules).

## Our additions

The brief asks for matching, one frequency check, review and export. We added these. The allowlist and the
charts are the brief's optional extensions; the others are our own ideas.

| Addition | Why it helps | By | Checked by |
|---|---|---|---|
| Many subdomains rule | Finds new names that a repeat count misses, as in DNS tunnelling | Feras | Test 14, `test_subdomains.py` |
| Sign-in, two roles and an activity log | Shows who reviewed and exported what | Adam | Tests 18 and 20, `test_users.py` |
| High, Medium and Low priority | The most urgent findings come first | Adam | Test 15, `test_matching.py` |
| Trusted domain list (allowlist), optional extension in the brief | Fewer false alarms, without hiding listed domains | Adam | Test 11, `test_matching.py` |
| Query charts, optional extension in the brief | Shows bursts at a glance | Adam | Test 13 |
| Indicators written like `bad[.]test` | Lists can be shared without clickable domains | Abdelrahman | Test 17, `test_cleaning.py` |
| Safe CSV and summary | No spreadsheet formulas and no clickable domains | Aly | Test 16, `test_export.py` |

## Safety

- No DNS lookups or web requests.
- Domains are never links, and the summary writes them as `bad[.]test`.
- CSV exports stop spreadsheet formulas from running.

## Tests

```
python -m pytest
```

Manual results, screenshots and a backup video are in `docs/test-results/`.

The **Windows and macOS check** on the Actions tab runs the tests and a short app check on both systems.

## Folders

```
app.py            dashboard
dns_monitor/      loading, cleaning, matching, counting rules, reviews, users, export
data/             sample files
tests/            automated tests
docs/             plan, notes, test results, final report and screenshots
.github/          the Windows and macOS check
```

## Limitations

- It reads saved files, not live traffic.
- The sign-in protects the app, not the database file. Someone with access to the computer can edit or delete `reviews.db`.
- There is no lock after repeated wrong passwords.
- A trusted name covers only that exact name, not the names under it.
- A review of a counting finding shows "Needs review" again if new limits change its log lines.
- Start the app from the project folder, because `reviews.db` is created in the folder you start it from.
- The subdomain rule knows only a short list of two-part endings such as `co.uk` and `edu.eg`.
- The subdomain rule skips reverse lookups (`.arpa`), so data hidden in them would be missed.
- Normal software, such as updaters, can trigger the counting rules, so every finding needs a person to check it.
