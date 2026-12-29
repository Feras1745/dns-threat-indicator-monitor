# Test plan

> **Screen words.** These tests were written before the screen words were made simpler. Old name, then new name:
> Match subdomains of indicators = Also check names under listed domains; Repeated queries = Repeated name: how
> many times; Different subdomains = Many names: how many; Beaconing: regularity limit (CV) = Timer pattern: limit
> (CV); Priority method = How to set High, Medium, Low; Indicator list = List of bad domains; Allowlist = Safe
> list; Review a finding = Check a warning; Why this priority? = Why this level?; Client = Device; Domain
> contains = Name contains; Match status = Found by; Response code = DNS answer; Review status = Status;
> Queries per Minute = Questions per minute; exact = Listed domain; suffix = Listed sub-name; frequency =
> Repeated name; many_subdomains = Many names; beaconing = Timer pattern.

We test the app in three ways: manual tests, quality checks and automated tests. The actual results and
screenshots are in [the test results](../test-results/results.md).

## Before each manual test

Sign in, then upload `dns_log_sample.csv` and `indicators.csv` from the `data/` folder, with no allowlist.
Keep **Also check names under listed domains** on, **Repeated name: how many times** 5, **Many names: how many** 5,
**Time window (minutes)** 1, **Timer pattern: limit (CV)** 0.25, **How to set High, Medium, Low** Random forest,
the **AI tunnelling detector** on and **AI tunnelling model** Random forest.
All sample files are in `data/`. With these settings the default files give 5 findings: `bad.test` (High),
`a.bad.test` (High), `repeat.example` frequency (Low), `repeat.example` beaconing (Low) and `slow.example`
beaconing (Low).

Tests 1 to 20 were first run in phase one, on the version with four rules. Their expected results below are
the ones for the current version. The phase-one results are kept as history in
[the first run](../test-results/results-first-run.md). The results on the current version are in
[the test results](../test-results/results.md). Tests 21 to 25 are new.

## Manual tests

The numbers stay the same as in the requirements, so they are not always in order.

### Loading files

| No. | Steps | Expected result |
|---|---|---|
| 7 | Upload `indicators_empty.csv` as the indicator list, then `indicators_wrong_header.csv` | A clear message each time |
| 8 | Upload `log_missing_column.csv` as the DNS log, then `log_empty.csv`, then `dns_log_sample.csv` | Two clear messages, then lines 21 to 23 rejected |

### Matching the suspicious domain list

| No. | Steps | Expected result |
|---|---|---|
| 1 | Turn **Match subdomains of indicators** off | Line 3 is an exact match, with no suffix finding. 4 findings are left |
| 2 | Turn it on | Line 4 is a suffix match. Lines 5 and 6 are not matched |
| 3 | Turn it off, then on again | The line 4 finding goes away, then comes back |
| 6 | Under **Review a finding**, choose line 4 | The log line shows `A.Bad.Test.` and `a.bad.test` |
| 17 | Upload `indicators_defanged.csv` as the indicator list | Line 3 still matches |

### Counting rules and trusted domains

| No. | Steps | Expected result |
|---|---|---|
| 4 | Look at the `frequency` finding | Only one, for lines 7 to 11. `quiet.example` (4 queries) is not flagged |
| 5 | Set **Time window (minutes)** to 2, then back to 1 | A second `frequency` finding (lines 16 to 20) appears, then goes away. The total goes from 5 to 6 and back |
| 11 | Upload `allowlist.csv` | The `frequency` and `beaconing` findings for `repeat.example` are hidden (2 removed by allowlist). The two matches and the `slow.example` beaconing finding stay (3 findings) |
| 14 | Upload `dns_log_subdomains.csv` as the DNS log, then switch to Fixed rules | One warning: Many names, `tunnel.example`, count 5, lines 2 to 6, Low with the random forest (Medium with Fixed rules) |

### Dashboard

| No. | Steps | Expected result |
|---|---|---|
| 9 | Use one filter at a time: **Device** 192.0.2.11, **Name contains** `repeat`, **Found by** Listed sub-name, **DNS answer** NXDOMAIN. Then download the CSV | 1, 2 (Repeated name and Timer pattern), 1, then 2 warnings. The file has those 2 |
| 13 | Look at the top 10 chart, then **Questions per minute** for `repeat.example` and `slow.example` | Top 10: `repeat.example` 5, `slow.example` 5, `quiet.example` 4. Per minute: 5 in one minute, then 3 and 2 |
| 15 | Look at the order of the warnings, then set **How to set High, Medium, Low** to Decision tree and to Fixed rules | Random forest and Decision tree: High, High, Low, Low, Low. Fixed rules: High, Medium, Medium, Medium, Low. Never a lower one above a higher one |
| 19 | Save line 3 as **Confirmed suspicious**, then choose that under **Status** | Only line 3 is shown |

### Review and summary

| No. | Steps | Expected result |
|---|---|---|
| 10 | Save a review with a note, restart the app and upload the files again | The status and note are still there |
| 16 | Download the summary | 5 findings. Counts by Priority: High 2, Low 3. Domains are written like `bad[.]test`, and the last line says findings are not proof |

### New in version 2

| No. | Steps | Expected result |
|---|---|---|
| 21 | With the default files and settings, look at the **Timer pattern** count and filter **Found by** Timer pattern | The count is 2. The warnings are `repeat.example` (lines 7 to 11) and `slow.example` (lines 16 to 20), both Low. The timer rule also catches `slow.example` at a 1 minute window, which the repeat count does not |
| 22 | Upload `data/final_data/final_dns_log.csv`, `final_indicators.csv` and `final_allowlist.csv`. Set **Timer pattern: limit (CV)** to 0, then 0.05, then 0.25 | 6, 7, then 8 warnings in total. At 0 there is no Timer pattern warning. At 0.05 `heartbeat-sync.test` appears. At 0.25 `chat.corp.example` appears too |
| 23 | With the default files, set **How to set High, Medium, Low** to Fixed rules, then Decision tree, then Random forest | Fixed rules: `a.bad.test` and the two Timer pattern warnings are Medium. Tree and forest: `a.bad.test` is High and the Timer pattern warnings are Low |
| 24 | With the default files, choose line 3 under **Check a warning** and read **Why this level?**. Then use the three `final_data` files, choose `shadow-c2.test` and read the same box | Line 3: the votes of the forest (101 of 101 say High), the questions of one tree, and a what-if hint that says the safety rule keeps an exact match at High. `shadow-c2.test`: source Class Lab Feed A (synthetic), confidence High, severity High, dated 2026-12-10, 5 days old on the day of the last query |
| 25 | Open the **Evaluation** tab (do not press the button) | It shows 50,803 fake DNS rows, 120 devices, 1,958 labelled pairs (133 malicious) and 5 splits. Accuracy: fixed rules 92.8%, tree 97.9%, forest 98.0%. False positives: 38.4, 2.0 and 0.0. The note under the tables says the scores do not predict results on real networks |
| 26 | Upload `data/tunnel_demo/dns_log.csv` and `indicators.csv`, open the `slow-drip.test` warning, then set **AI tunnelling model** to Decision tree and open it again | 4 warnings both times. Random forest: 100 of 101 trees say tunnelling. Decision tree: "The decision tree says this is tunnelling" |

Test 25 can be repeated with the button. The accuracy, precision and recall numbers must stay the same.
Only the speed numbers change.

### Sign-in and activity log

| No. | Steps | Expected result |
|---|---|---|
| 18 | Log out, try a wrong password, sign in, then open **Activity log** | An error message, then LOGOUT, LOGIN_FAILED and LOGIN in the log |
| 20 | As the manager, add a Tier 1 Analyst on the **Activity log** tab. Sign in as the analyst and open that tab | Only the analyst's own actions, and no **Add an account** form |

### Another computer

| No. | Steps | Expected result |
|---|---|---|
| 12 | Follow the README on another computer with the internet off | Everything works |

## Quality checks

| Check | How | Expected result |
|---|---|---|
| Speed | Load a made-up log of 10,000 lines | Shown in less than 10 seconds |
| Offline | Run the tests with the network switched off | Everything works |
| No clickable domains | Look at the screens | No domain is a link |
| Windows and macOS | Run the Windows and macOS check on the Actions tab | It passes on both |
| No password in the code | Look through the code | No password is written in it, and only salted hashes are saved |

## Types of test data

| Type | Examples | Tests |
|---|---|---|
| Normal | `university.example`, `quiet.example` | 2, 4 |
| Suspicious | `bad.test`, `repeat.example`, `tunnel.example`, `shadow-c2.test` | 1, 2, 4, 14, 24 |
| Invalid | Empty or broken files, a bad date or IP address, a wrong password | 7, 8, 18 |
| Edge case | `A.Bad.Test.`, `notbad.test`, `bad[.]test`, slow repeated queries, regular timing | 2, 5, 6, 17, 21, 22 |
| Larger made-up data | `data/final_data/` (1,227 rows) and the benchmark (50,803 rows) | 22, 24, 25 |

## The brief's minimum tests

| The brief asks | Our tests |
|---|---|
| An exact indicator match is identified | 1, 2 |
| A similar substring is not matched | 2 |
| Suffix matches only at a domain boundary | 2, 3 |
| Repeated queries trigger the rule | 4, 5, 21 |
| Letter case is normalised | 6 |
| Empty or broken indicator file gives a clear error | 7 |

## Automated tests

Run `python -m pytest`. There are 214 tests, with one test file for each module.

| Test file | Tests | What it checks |
|---|---|---|
| `test_app.py` | 1 | The screen shows text from a file as plain text, never as a link or picture |
| `test_loaders.py` | 20 | Reading files, missing columns, empty files, empty lines, bad rows and threat intelligence columns |
| `test_cleaning.py` | 29 | Cleaning domains, symbols in DNS log names and rejecting invalid ones |
| `test_matching.py` | 7 | Exact and suffix matches, trusted domains and priority |
| `test_frequency.py` | 12 | The repeated queries rule, on both sides of its limits |
| `test_subdomains.py` | 12 | The many subdomains rule, including reverse lookups |
| `test_beaconing.py` | 8 | Regular timing, the CV limit and the smallest number of queries |
| `test_decision_tree.py` | 7 | Building the tree, its steps, the what-if hint and saving it |
| `test_model.py` | 10 | Training, saving and loading the tree, and the CV limit |
| `test_pipeline.py` | 16 | The whole path from rules to priority, the choice of method, the safety floor and the allowlist |
| `test_benchmark.py` | 8 | The fake benchmark: only safe domains, labels and the same result for the same seed |
| `test_evaluation.py` | 9 | The scores, the split by device and the saved results |
| `test_charts.py` | 7 | The chart tables, including queries per device |
| `test_reviews.py` | 5 | Saving reviews, and a findings table with no links |
| `test_export.py` | 16 | The CSV download and the summary, including counts by priority |
| `test_users.py` | 9 | Accounts, sign-in and the activity log |
| `test_random_forest.py` | 8 | Building and saving the forest, the votes for High, Medium, Low, and that every what-if hint is true |
| `test_tunnelling.py` | 30 | The three clues, the vote of the forest or the single tree, the warnings, the fake data and the trusted list |

The app screen itself is checked by a short smoke test (`.github/smoke_test.py`) on Windows and macOS.
