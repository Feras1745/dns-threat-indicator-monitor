# Requirements

## The project

A dashboard that works without the internet. It reads a DNS log and a list of suspicious domains,
finds matches and unusual query patterns, shows the log lines behind each one, lets a person review
it and saves the results.

**Problem:** DNS logs are long. One visit to a bad domain can easily hide among thousands of normal
lines, and checking them by hand takes too long.

## Goals

1. Load the files and clearly say what is wrong with bad data.
2. Match listed domains and their subdomains, without matching names that only look similar.
3. Notice a device that keeps asking for one name, for many new names under one domain, or for one name at very regular times.
4. Show the reason and the log lines for every finding.
5. Let a person decide what each finding means, then export it.
6. Never contact any of the domains.
7. Put the most urgent findings first, and explain each priority step by step.
8. Show where a listed domain came from (source, confidence, severity, date) when the list says so.
9. Measure how well the tool works on made-up data, and say honestly where it is weaker.
10. Find data hidden inside domain names (DNS tunnelling), even when it is sent slowly, and say why.

## Scope

| We do | We do not |
|---|---|
| Read CSV files stored on the computer | Capture live traffic |
| Use made-up data and domains | Use real people's or companies' data |
| Flag matches and unusual patterns | Download blocklists or look up domains |
| Let a person review and export | Block anything or change a network |
| Test on synthetic (made-up) data only | Claim results on real networks |

## What the app must do

Test numbers are from [the test plan](test-plan.md).

| No. | The app must | Owner | Test |
|---|---|---|---|
| 1 | Load and check the DNS log and indicator list | Adam | 7, 8 |
| 2 | Clean domain names so they can be compared | Abdelrahman | 6 |
| 3 | Match domains exactly | Adam | 1 |
| 4 | Match subdomains only at a dot, with an on/off switch | Adam | 2, 3 |
| 5 | Detect repeated queries, with limits you can change | Feras | 4, 5 |
| 6 | Show the matched value and the log lines behind it | Adam | 6 |
| 7 | Filter by client, domain, match status and response code | Adam | 9 |
| 8 | Save the analyst's review | Adam | 10, 19 |
| 9 | Export the results to CSV | Aly | 9 |
| 10 | Work offline | Adam | 12 |
| 11 | Allow a list of trusted domains | Adam | 11 |
| 12 | Show query charts, including queries per minute | Adam | 13 |
| 13 | Detect many different subdomains | Feras | 14 |
| 14 | Put the most urgent findings first | Adam | 15 |
| 15 | Make a summary with unclickable domains | Aly | 16 |
| 16 | Accept indicators written like `bad[.]test` | Abdelrahman | 17 |
| 17 | Require sign-in and keep an activity log | Adam | 18, 20, `test_users.py` |
| 18 | Detect domains asked at very regular times (beaconing), using the coefficient of variation (CV) of the gaps, with a limit you can change | Team | 21, 22, `test_beaconing.py` |
| 19 | Set the priority with a random forest or a decision tree, never rank an exact match below High or a suffix match below Medium, and let the user switch between them and fixed rules | Team | 15, 23, `test_random_forest.py`, `test_decision_tree.py`, `test_pipeline.py` |
| 20 | Explain each priority: the votes and the questions of one tree (or all the steps of the single tree) and a what-if hint | Team | 24, `test_random_forest.py`, `test_decision_tree.py`, `test_pipeline.py` |
| 21 | Show threat intelligence for a listed domain: source, confidence, severity, date and age | Team | 24, `test_loaders.py`, `test_pipeline.py` |
| 22 | Measure the tool on a synthetic benchmark with a split by device, repeated five times, and show it in an Evaluation tab | Team | 25, `test_benchmark.py`, `test_evaluation.py` |
| 23 | Show queries per device and the response codes in charts | Team | 13, `test_charts.py` |
| 24 | Count the findings by priority, method, client and status in the summary | Aly | 16, `test_export.py` |
| 25 | Save the trained tree and its CV limit, so a run can be repeated | Team | `test_model.py` |
| 26 | Flag possible DNS tunnelling with a random forest or a decision tree, show the reason, and let the user switch it off | Team | 26, `test_tunnelling.py`, `test_random_forest.py` |

## How well it must do it

| No. | Requirement | How we check it |
|---|---|---|
| 1 | Bad files give a clear message and the app does not crash | Tests 7 and 8, `test_loaders.py` |
| 2 | Every finding can be traced to its log lines | Test 6 |
| 3 | No domain can be clicked | Look at each screen |
| 4 | 10,000 log lines take less than 10 seconds | The evaluation run: 50,803 rows in about 5 seconds, 10,227 rows per second (`data/eval_results.json`) |
| 5 | It runs on Windows and macOS | The [Windows and macOS check](../../.github/workflows/cross-platform.yml) on both |
| 6 | No password is written in the code | `users.py` stores only salted hashes |
| 7 | Every number in the reports comes from a real run | `data/eval_results.json` is made by `scripts/evaluate.py`. A test checks it is not typed by hand |
| 8 | Only fake data | Domains end in `.test` or `.example` and addresses are in the documentation ranges. A test checks the benchmark |
