# Test plan

We test the app in three ways: manual tests, quality checks and automated tests. The actual results and
screenshots are in [the test results](../test-results/results.md).

## Before each manual test

Sign in, then upload `dns_log_sample.csv` and `indicators.csv` from the `data/` folder, with no allowlist.
Keep **Match subdomains of indicators** on, **Repeated queries** 5, **Different subdomains** 5 and
**Time window (minutes)** 1. All sample files are in `data/`.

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
| 1 | Turn **Match subdomains of indicators** off | Line 3 is an exact match, with no suffix finding |
| 2 | Turn it on | Line 4 is a suffix match. Lines 5 and 6 are not matched |
| 3 | Turn it off, then on again | The line 4 finding goes away, then comes back |
| 6 | Under **Review a finding**, choose line 4 | The log line shows `A.Bad.Test.` and `a.bad.test` |
| 17 | Upload `indicators_defanged.csv` as the indicator list | Line 3 still matches |

### Counting rules and trusted domains

| No. | Steps | Expected result |
|---|---|---|
| 4 | Look at the `frequency` finding | Only one, for lines 7 to 11. `quiet.example` (4 queries) is not flagged |
| 5 | Set **Time window (minutes)** to 2, then back to 1 | A second finding (lines 16 to 20) appears, then goes away |
| 11 | Upload `allowlist.csv` | The `frequency` finding is hidden. The matches stay |
| 14 | Upload `dns_log_subdomains.csv` as the DNS log | One finding: `tunnel.example`, count 5 |

### Dashboard

| No. | Steps | Expected result |
|---|---|---|
| 9 | Use one filter at a time: **Client** 192.0.2.11, **Domain contains** `repeat`, **Match status** `suffix`, **Response code** NXDOMAIN. Then download the CSV | 1, 1, 1, then 2 findings. The file has those 2 |
| 13 | Look at the top 10 chart, then **Queries per Minute** for `repeat.example` and `slow.example` | Top 10: `repeat.example` 5, `slow.example` 5, `quiet.example` 4. Per minute: 5 in one minute, then 3 and 2 |
| 15 | Look at the order of the findings | High, then Medium, then Low |
| 19 | Save line 3 as **Confirmed suspicious**, then choose that under **Review status** | Only line 3 is shown |

### Review and summary

| No. | Steps | Expected result |
|---|---|---|
| 10 | Save a review with a note, restart the app and upload the files again | The status and note are still there |
| 16 | Download the summary | 3 findings, with domains written like `bad[.]test` |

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
| Suspicious | `bad.test`, `repeat.example`, `tunnel.example` | 1, 2, 4, 14 |
| Invalid | Empty or broken files, a bad date or IP address, a wrong password | 7, 8, 18 |
| Edge case | `A.Bad.Test.`, `notbad.test`, `bad[.]test`, slow repeated queries | 2, 5, 6, 17 |

## The brief's minimum tests

| The brief asks | Our tests |
|---|---|
| An exact indicator match is identified | 1, 2 |
| A similar substring is not matched | 2 |
| Suffix matches only at a domain boundary | 2, 3 |
| Repeated queries trigger the rule | 4, 5 |
| Letter case is normalised | 6 |
| Empty or broken indicator file gives a clear error | 7 |

## Automated tests

Run `python -m pytest`. There are 85 tests, with one test file for each module.

| Test file | Tests | What it checks |
|---|---|---|
| `test_loaders.py` | 14 | Reading files, missing columns, empty files and bad rows |
| `test_cleaning.py` | 16 | Cleaning domains and rejecting invalid ones |
| `test_matching.py` | 6 | Exact and suffix matches, trusted domains and priority |
| `test_frequency.py` | 12 | The repeated queries rule, on both sides of its limits |
| `test_subdomains.py` | 12 | The many subdomains rule, including reverse lookups |
| `test_reviews.py` | 5 | Saving reviews, and a findings table with no links |
| `test_export.py` | 11 | The CSV download and the summary |
| `test_users.py` | 9 | Accounts, sign-in and the activity log |
