# Design

This page shows how the app works, which function does each job and what data it uses.

## How the app works

```mermaid
flowchart TD
    S["1. Sign in"] --> F["2. Choose the files<br>DNS log, suspicious domains, trusted domains"]
    F --> L["3. Check and clean the data<br>loaders.py, cleaning.py"]
    L --> M["4a. Look for listed domains<br>matching.py"]
    L --> C["4b. Look for unusual query patterns<br>frequency.py, subdomains.py, beaconing.py"]
    M --> A["5. Hide trusted domains<br>matching.py"]
    C --> A
    A --> T["6. Add threat intelligence<br>pipeline.py"]
    T --> P["7. Set the priority and the reason<br>random_forest.py, decision_tree.py, pipeline.py"]
    P --> X["AI tunnelling check, adds warnings only<br>tunnelling.py, random_forest.py"]
    X --> R["8. Add saved reviews<br>reviews.py"]
    R --> D["9. Show the dashboard<br>app.py"]
    D --> E["10. Download the results<br>export.py"]
    D --> V["Evaluation tab<br>evaluation.py, benchmark.py"]
    S -. records .-> G["Activity log<br>users.py"]
    D -. records .-> G
```

Solid arrows show the order of the steps. Dotted arrows show what is written to the activity log.
The trusted domain list only hides findings from step 4b. It never hides a match with a suspicious domain.
The Evaluation tab does not use the files you upload. It tests the tool on a fake benchmark and shows the
saved results.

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
| Clean | `clean_log_domain(text)` | The same for a DNS log row, where symbols before the main domain are allowed | Team |
| Detect | `match_indicators(logs, indicators, use_suffix)` | Exact and suffix findings | Adam |
| Detect | `detect_frequency(logs, threshold, window_minutes)` | Repeated query findings | Feras |
| Detect | `detect_many_subdomains(logs, threshold, window_minutes)` | Many subdomain findings | Feras |
| Detect | `detect_beaconing(logs, min_queries, cv_threshold)` | Regular timing findings | Team |
| Sort | `apply_allowlist(findings, allowlist)` | Findings kept and findings hidden | Adam |
| Sort | `add_priority(findings)` | Findings with the fixed High, Medium or Low | Adam |
| Sort | `attach_threat_intel(findings, indicators)` | Findings with source, confidence, severity and date | Team |
| Sort | `set_priority(findings, logs, indicators, engine)` | Findings with a priority, the reason and a what-if hint | Team |
| Sort | `apply_safety_floor(findings)` | Findings where a listed-domain match is never too low | Team |
| Detect | `detect_tunnelling(logs)` | AI tunnelling warnings and the reason for each | Team |
| Sort | `add_ai_tunnelling(findings, logs, allowlist, indicators)` | Findings with the AI warnings added, and the ones the allowlist hid | Team |
| Sort | `find_everything(logs, indicators, allowlist, settings)` | The findings and the ones the allowlist hid | Team |
| Review | `save_review(finding_id, status, note)` | Nothing, it saves the decision | Adam |
| Review | `add_reviews(findings)` | Findings with their status and note | Adam |
| Activity | `log_action(user, action, target, details)` | Nothing, it saves one line | Adam |
| Activity | `load_activity()` | The activity log, newest first | Adam |
| Activity | `filter_activity(table, usernames, actions, word)` | Only the matching lines | Adam |
| Export | `to_csv(findings)` | A table file (CSV) | Aly |
| Export | `summary_report(findings)` | A short summary | Aly |
| Measure | `evaluate(logs, indicators, truth, seeds)` | Scores for the fixed rules, the tree and the forest on fake data | Team |
| Measure | `train_default_models()` | A trained tree, a trained forest and the CV limit | Team |

## Data dictionary

All input files are CSV files saved as UTF-8. All sample data is made up.

### DNS log (you provide it)

| Field | What it means | Type | What is accepted | Example |
|---|---|---|---|---|
| `timestamp` | When the query happened | Date and time | `YYYY-MM-DD HH:MM:SS`, years 1970 to 2100 | `2026-12-01 10:00:05` |
| `client_ip` | The device that asked | Text | An IPv4 or IPv6 address | `192.0.2.10` |
| `queried_domain` | The domain it asked for | Text | A valid domain. The parts before the main domain may also hold symbols |  `A.Bad.Test.` |
| `query_type` | The kind of record asked for | Text | Anything but empty | `A` |
| `response_code` | The server's answer | Text | Anything but empty | `NXDOMAIN` |

### Suspicious and trusted domains (you provide them)

| Field | What it means | Type | What is accepted | Example |
|---|---|---|---|---|
| `indicator` | A suspicious domain to watch for (an "indicator") | Text | A valid domain with at least one dot, listed once. `bad[.]test` is fine | `bad.test` |
| `description` | Why it is on the list | Text | Optional | `Test indicator` |
| `domain` | A trusted domain, in the allowlist file | Text | A valid domain | `repeat.example` |

### Added by the app while checking files

| Field | What it means | Type | Example |
|---|---|---|---|
| `row_no` | Line number in the file. The header is line 1 | Number | `3` |
| `clean_domain` | The domain after [cleaning](#first-clean-the-domain) | Text | `a.bad.test` |
| `clean_indicator` | The suspicious domain after the same cleaning | Text | `bad.test` |
| `reason` | Why a row was rejected | Text | `Invalid timestamp: 'yesterday'` |

### Optional threat intelligence columns (in the indicator list)

| Field | What it means | Type | What is accepted | Example |
|---|---|---|---|---|
| `source` | Who reported the indicator | Text | Optional. Shown as `unknown` when empty | `Class Lab Feed A (synthetic)` |
| `confidence` | How sure the source is | Text | `Low`, `Medium` or `High`. Empty means Medium | `High` |
| `severity` | How bad it would be | Text | `Low`, `Medium` or `High`. Empty means Medium | `High` |
| `date` | When it was reported | Date | `YYYY-MM-DD` | `2026-12-10` |

### A finding (something for a person to check)

| Field | What it means | Type | Example |
|---|---|---|---|
| `finding_id` | Its unique name: rule, device, domain, time and lines | Text | `exact\|192.0.2.10\|bad.test\|2026-12-01 10:00:05\|3` |
| `method` | The rule that found it: `exact`, `suffix`, `frequency`, `many_subdomains`, `beaconing` or `ai_tunnelling` | Text | `exact` |
| `ai_flag` | `yes` when the AI tunnelling detector flagged it | Text | `yes` |
| `client_ip` | The device that asked | Text | `192.0.2.10` |
| `domain` | The domain, or the parent domain for many subdomains | Text | `bad.test` |
| `timestamp` | When the first of these queries happened | Date and time | `2026-12-01 10:00:05` |
| `indicator` | The suspicious domain it matched. Empty for the three behaviour rules | Text | `bad.test` |
| `count` | How many queries, or how many different names | Number | `1` |
| `row_numbers` | The log lines behind it, separated by `;` | Text | `7;8;9;10;11` |
| `response_code` | The server's answers, separated by `;` | Text | `NOERROR` |
| `explanation` | Why it was flagged, and a reminder that a person must check it | Text | `192.0.2.10 queried bad.test, ... Review needed; this is not proof of compromise.` |
| `priority` | `High`, `Medium` or `Low` | Text | `High` |
| `source`, `confidence`, `severity`, `date` | The threat intelligence of the matched indicator. Empty for the behaviour rules | Text | `Class Lab Feed A (synthetic)` |
| `xai_path` | The reason for the priority in one line | Text | `indicator_confidence (2.00) > 0.50 -> High` |
| `xai_nodes` | The same reason as steps: step, this finding, other branch. Shown on screen, not in the CSV | List | `1. indicator_confidence`, `2.00 > 0.50`, `<= 0.50 (Low)` |
| `counterfactual` | A what-if hint: which change would lower the priority | Text | `What-If: If indicator_confidence were <= 0.50 ...` |
| `status` | `Needs review`, `Confirmed suspicious` or `Benign` (harmless) | Text | `Benign` |
| `note` | The reviewer's comment | Text | `Update check` |
| `reviewed_at` | When the review was saved | Date and time | `2026-12-14 14:00:00` |

## Other files made by the app

| File | What it keeps |
|---|---|
| `data/model/decision_tree.json` | The trained level tree and the CV limit chosen on the fake benchmark |
| `data/model/level_forest.json` | The trained random forest that sets High, Medium, Low |
| `data/eval_results.json` | The results of the evaluation: scores, scenarios, signal use, speed and memory |
| `data/model/tunnel_forest.json` | The trained random forest of the AI tunnelling detector |
| `data/model/tunnel_tree.json` | The single decision tree of the AI tunnelling detector |
| `data/tunnel_results.json` | The results of the detector's test |
| `data/tunnel_demo/` | Small made-up demo files for the detector |
| `data/benchmark/` | The fake benchmark files. Made on demand, not uploaded to GitHub |
| `data/final_data/` | A larger made-up set for the presentation, made by `scripts/generate_final_data.py` |

## Database

The app keeps its own data in one file on the computer, `reviews.db`. It is never uploaded.

| Table | What it keeps | Columns |
|---|---|---|
| `reviews` | One decision for each finding | `finding_id` (key), `status`, `note`, `reviewed_at` |
| `accounts` | Who can sign in. Passwords are stored only as salted hashes | `username` (key), `salt`, `password_hash`, `role` |
| `activity` | Who did what, and when | `id` (key), `timestamp`, `username`, `role`, `action`, `target`, `details` |

## Detection rules

A finding is a warning for a person to check. It is not proof of compromise. Each finding shows the
device, the domain, the log line numbers, why it was flagged and, for a list match, the listed domain.

### First, clean the domain

Before any rule runs, every domain is written the same way:

- spaces at both ends are removed
- capital letters become small letters
- `[.]` and `(.)` become a normal dot
- one final dot is removed

So `A.Bad[.]Test.` becomes `a.bad.test`. A row with a domain that is still not valid is rejected and
shown with its line number.

### The five rules

| Rule (name in the app) | What it finds | Fixed priority | Default |
|---|---|---|---|
| `exact` | The domain is on the suspicious domain list | High | Always on |
| `suffix` | The domain is under a listed domain | Medium | On, with a switch to turn it off |
| `many_subdomains` | One device asks for many different names under one parent | Medium | 5 names in 1 minute |
| `beaconing` | One device asks for one domain at very regular times | Medium | At least 5 queries, CV of the gaps at or below 0.25 |
| `frequency` | One device asks for the same domain again and again | Low | 5 queries in 1 minute |

The fixed priority is used by the **Fixed rules** method. The default method is the random forest
(see [Priority](#priority)).

An **indicator** is one domain on the suspicious domain list.

### `exact` and `suffix`: the suspicious domain list

With `bad.test` on the list:

| Domain asked | Result |
|---|---|
| `bad.test` | `exact` |
| `a.bad.test` | `suffix` |
| `notbad.test` | No match, because there is no dot before `bad.test` |
| `bad.test.example` | No match, because the name does not end with `bad.test` |

- If two listed domains fit, the longer one is used.
- Every matching log line is its own finding.

### `frequency`: the same domain again and again

1. Take one device and one domain.
2. Starting at each query, count the queries in the next minute.
3. 5 or more raises a finding.

The minute can start at any second, and a query exactly 60 seconds later still counts.

### `many_subdomains`: many different names (our own addition)

`frequency` misses a device that asks for `a.tunnel.example`, then `b.tunnel.example`, because each
name appears only once.

1. Find the parent domain: the last two parts (`tunnel.example`), or the last three for endings such
   as `edu.eg` (`uni.edu.eg`).
2. Take one device and one parent domain.
3. Count the different names under that parent in 1 minute. The parent name itself is not counted.
4. 5 or more raises a finding.

Reverse lookups (names ending in `.arpa`) are skipped, because they are normal traffic.

### `beaconing`: very regular timing

A program on a timer asks again and again with the same gap. A person does not.

1. Take one device and one domain, and sort its queries by time.
2. Work out the gaps between neighbouring queries.
3. CV = standard deviation of the gaps / mean of the gaps.
4. At least 5 queries and a CV at or below the limit (default 0.25) raise a finding.

A CV near 0 means a steady rhythm. All the queries are used, not only those in one minute, so slow
beacons are found. The default limit is the one chosen on the fake benchmark when the tree was trained. In the evaluation, it is chosen on the training devices only.
A burst of queries in one second is not beaconing, because the mean gap is 0.

### For the two counting rules (frequency and many_subdomains)

- The limits and the time window can be changed in the sidebar.
- Time windows that share a query are joined into one finding. So one finding can be longer than the
  window, for example 9 queries in 120 seconds.

### AI tunnelling detector

DNS tunnelling hides data inside domain names. A slow tunnel stays under the limit of `many_subdomains`, so
this check looks at a whole day.

1. Take one device, one parent domain and one day. At least 5 different names are needed.
2. Measure three clues: how many different names, the average length of the hidden part, and its average
   randomness (Shannon entropy, H = - sum of p x log2 p, where p is the share of each letter).
3. A random forest of 101 small trees votes. 51 votes or more raise a warning. The user can choose one
   decision tree instead.

Each tree learns from its own random sample of the training cases and looks at one random clue at each
question. The trees are at most 8 questions deep (`scripts/train_tunnel_model.py`, seed 42).

The detector only adds. If a `many_subdomains` warning for the same device and domain was made from the same
log lines, that warning is marked and raised to at least Medium. If not, a new Medium warning is added. It never removes a warning
or lowers a level. It misses short hidden pieces, and it learned from made-up data only.

### Trusted domains

- The trusted domain list (allowlist) hides only `frequency`, `many_subdomains`, `beaconing` and
  `ai_tunnelling` findings. It never hides `exact` or `suffix`.
- The name must be the same. Trusting `vendor.example` does not hide `updates.vendor.example`.
- For `many_subdomains`, add the parent domain to the list.

### Priority

Findings are shown High first, then Medium, then Low. The sidebar has three methods.

| Method | How it works |
|---|---|
| Fixed rules | The priority follows the rule: exact High, suffix Medium, many_subdomains Medium, beaconing Medium, frequency Low |
| Random forest (default) | 101 small trees read 7 signals and vote. The level with the most votes wins, and a draw goes to the more urgent level |
| Decision tree | One small tree reads the same 7 signals and sets the priority |

The 7 signals: `exact_match`, `suffix_match`, `repeated_count`, `distinct_subdomains`, `inter_arrival_cv`,
`indicator_confidence` and `nxdomain_ratio`. The confidence of an indicator is turned into a number:
none 0, Low 1, Medium 2, High 3. A missing confidence counts as Medium.

With the forest or the tree, a safety floor keeps an `exact` match at High or above and a `suffix` match at
Medium or above.

The tree is a CART tree (Gini impurity, depth 4) written in plain Python in `decision_tree.py`. The forest in
`random_forest.py` is 101 such trees: each learns from its own random sample of the findings, and each
question looks at 3 of the 7 signals (seed 42). `scripts/train_model.py` trains both on the fake benchmark
and saves them in `data/model/`.

**Why this level?** shows the votes of the forest and the questions of one tree, or the steps of the single
tree. A what-if hint says which change of one signal would lower the priority. The hint never promises a
drop below the safety floor. The age of an indicator is shown for information only and does not change the
priority.

### Evaluation

`scripts/generate_benchmark.py` makes a fake benchmark (seed 42, 120 devices, about 50,800 rows). Each
device-domain pair has a hidden label. `scripts/evaluate.py` splits the devices 70% and 30% at random,
five times, trains on the 70% and tests on the 30%, and saves the scores in `data/eval_results.json`.
The Evaluation tab only shows what was saved, or runs it again when you press the button.
