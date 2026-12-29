# Manual test results (current app)

Date: 29 December 2026
App version: the final code, with the random forest for High, Medium, Low and for the AI tunnelling detector.
Setup: Python 3.13, Streamlit 1.68.0, a fresh `reviews.db`, and only fake data (`.test` and `.example` names,
documentation IP addresses).

How the tests were run: a browser script did the steps of [the test plan](../plan/test-plan.md) in the real app,
took the screenshots and read the values from the page (tables, counters, messages and downloaded files). The
chart values of test 13 were read from the pictures. The expected results are the ones in the test plan, written
here with the current screen words.

Earlier runs are kept as history: [21 December](results-21-december.md) (before the AI detector) and
[phase one](results-first-run.md).

Default setup unless a test says otherwise: `dns_log_sample.csv`, `indicators.csv`, no safe list, the switch for
names under listed domains on, 5 times, 5 names, 1 minute, timer limit (CV) 0.25, random forest (for the level and the AI detector), AI detector on.
With this setup the app starts with 5 warnings, 19 good rows and 3 bad rows ([start screen](v2/test-00-start.png)).

**Summary: 25 of 26 tests passed. Test 12 was not run (it needs a second computer). No test failed.**

| No. | What was done | What should happen | What happened | Pass / Fail | Screenshot |
|---|---|---|---|---|---|
| 1 | Turn **Also check names under listed domains** off | Line 3 is a Listed domain warning and there is no Listed sub-name. 4 warnings are left | 4 warnings: High Listed domain bad.test (line 3); Low Repeated name repeat.example (lines 7 to 11); Low Timer pattern repeat.example (lines 7 to 11); Low Timer pattern slow.example (lines 16 to 20) | Pass | [test-01-suffix-off](v2/test-01-suffix-off.png) |
| 2 | Leave that switch on | Line 4 is a Listed sub-name. Lines 5 and 6 are not matched | 5 warnings. Line 4: High Listed sub-name a.bad.test. notbad.test (line 5) and bad.test.example (line 6) are not matched | Pass | [test-02-suffix-on](v2/test-02-suffix-on.png) |
| 3 | Turn the switch off, then on again | The line 4 warning goes away, then comes back | 4 warnings, then 5 | Pass | [test-03a-off](v2/test-03a-off.png), [test-03b-on-again](v2/test-03b-on-again.png) |
| 4 | Look at the Repeated name warning | Only one, for lines 7 to 11. quiet.example (4 questions) is not flagged | One warning: repeat.example, lines 7 to 11. quiet.example is not flagged | Pass | [test-04-frequency](v2/test-04-frequency.png) |
| 5 | Set **Time window (minutes)** to 2, then back to 1 | A second Repeated name warning (lines 16 to 20) appears, then goes away. 5, then 6, then 5 | At 2 minutes: 6 warnings, with a second Repeated name warning (lines 16 to 20). Back at 1 minute: 5 | Pass | [test-05a-two-minutes](v2/test-05a-two-minutes.png), [test-05b-back-to-one](v2/test-05b-back-to-one.png) |
| 6 | Under **Check a warning**, choose line 4 | The log line shows A.Bad.Test. and a.bad.test | Both forms are shown | Pass | [test-06-original-and-clean](v2/test-06-original-and-clean.png) |
| 7 | Upload indicators_empty.csv as the list of bad domains, then indicators_wrong_header.csv | A clear message each time | "The indicator file contains no valid indicators.", then "Missing required column(s): indicator." | Pass | [test-07a-empty-indicators](v2/test-07a-empty-indicators.png), [test-07b-wrong-header](v2/test-07b-wrong-header.png) |
| 8 | Upload log_missing_column.csv, then log_empty.csv, then dns_log_sample.csv | Two clear messages, then lines 21 to 23 rejected | "Missing required column(s): client_ip.", then "The DNS log file contains no data rows.", then the bad rows 21 to 23 | Pass | [test-08a-missing-column](v2/test-08a-missing-column.png), [test-08b-empty-log](v2/test-08b-empty-log.png), [test-08c-rejected-rows](v2/test-08c-rejected-rows.png) |
| 9 | Use one filter at a time: **Device** 192.0.2.11, **Name contains** repeat, **Found by** Listed sub-name, **DNS answer** NXDOMAIN. Then download the CSV | 1, 2, 1, then 2 warnings. The file has those 2 | 1, 2, 1 and 2 warnings. The downloaded file has the 2 | Pass | [test-09-filters](v2/test-09-filters.png) |
| 10 | Save a check with a note, restart the app and upload the files again | The status and note are still there | Still there after the restart: Confirmed suspicious, note "check device 192.0.2.10" | Pass | [test-10a-saved](v2/test-10a-saved.png), [test-10b-after-restart](v2/test-10b-after-restart.png) |
| 11 | Upload allowlist.csv as the safe list | The two repeat.example warnings are hidden. 3 warnings stay | 3 warnings: High Listed domain bad.test; High Listed sub-name a.bad.test; Low Timer pattern slow.example. Hidden (safe list): 2 | Pass | [test-11-allowlist](v2/test-11-allowlist.png) |
| 12 | Follow the README on another computer with the internet off | Everything works | Not run. It needs a second computer | Not run | - |
| 13 | Look at the top 10 chart, then **Questions per minute** for repeat.example and slow.example | Top 10: repeat.example 5, slow.example 5, quiet.example 4. Per minute: 5 in one minute, then 3 and 2 | Top 10: 5, 5 and 4. repeat.example: 5 at 10:01. slow.example: 3 at 10:03 and 2 at 10:04 | Pass | [test-13a-top10](v2/test-13a-top10.png), [test-13b-per-minute-repeat](v2/test-13b-per-minute-repeat.png), [test-13b-per-minute-slow](v2/test-13b-per-minute-slow.png) |
| 14 | Upload dns_log_subdomains.csv as the DNS log, then use Fixed rules | One Many names warning: tunnel.example, count 5, lines 2 to 6, Low with the random forest, Medium with Fixed rules | One warning: tunnel.example, count 5, lines 2 to 6, Low, then Medium | Pass | [test-14a-tree](v2/test-14a-tree.png), [test-14b-fixed-rules](v2/test-14b-fixed-rules.png) |
| 15 | Look at the order, then set **How to set High, Medium, Low** to Decision tree and to Fixed rules | Forest and tree: High, High, Low, Low, Low. Fixed rules: High, Medium, Medium, Medium, Low | Exactly those orders | Pass | [test-15-fixed-order](v2/test-15-fixed-order.png) |
| 16 | Download the summary | 5 warnings. High 2, Low 3. Domains written like bad[.]test. The last lines say this is not proof | Total findings: 5. High 2, Low 3. Domains written like bad[.]test. The last line says they are not proof of an attack | Pass | [summary file](v2/test-16-summary.md), [test-16-summary-button](v2/test-16-summary-button.png) |
| 17 | Upload indicators_defanged.csv as the list of bad domains | Line 3 still matches | Line 3 matches (High Listed domain bad.test) | Pass | [test-17-defanged](v2/test-17-defanged.png) |
| 18 | Log out, try a wrong password, sign in, then open Activity log | An error message, then LOGOUT, LOGIN_FAILED and LOGIN in the log | The wrong password was refused. The log holds LOGOUT, LOGIN_FAILED and LOGIN | Pass | [test-18a-wrong-password](v2/test-18a-wrong-password.png), [test-18b-activity-log](v2/test-18b-activity-log.png) |
| 19 | Save line 3 as Confirmed suspicious, then choose that under **Status** | Only line 3 is shown | Only line 3: High Listed domain bad.test | Pass | [test-19-status-filter](v2/test-19-status-filter.png) |
| 20 | As the manager, add a Tier 1 Analyst. Sign in as the analyst and open the Activity log | Only the analyst's own actions, and no form to add accounts | Only the lines of analyst1, and no form | Pass | [test-20a-add-account](v2/test-20a-add-account.png), [test-20b-analyst-view](v2/test-20b-analyst-view.png) |
| 21 | Look at the **Timer pattern** count and filter **Found by** Timer pattern | 2 warnings: repeat.example (lines 7 to 11) and slow.example (lines 16 to 20), both Low | Count 2: exactly those two, both Low | Pass | [test-21-beaconing](v2/test-21-beaconing.png) |
| 22 | Upload the three final_data files. Set **Timer pattern: limit (CV)** to 0, then 0.05, then 0.25 | 6, 7, then 8 warnings. heartbeat-sync.test appears at 0.05, chat.corp.example at 0.25 | 6 warnings (no timer pattern), 7 (heartbeat-sync.test), 8 (chat.corp.example too). 1223 good rows, 4 bad rows, 4 hidden by the safe list | Pass | [test-22-cv-0](v2/test-22-cv-0.png), [test-22-cv-0_05](v2/test-22-cv-0_05.png), [test-22-cv-0_25](v2/test-22-cv-0_25.png) |
| 23 | With the sample files, use Fixed rules, then Decision tree, then Random forest | Fixed rules: a.bad.test and both timer warnings Medium. Tree and forest: a.bad.test High, timer warnings Low | As expected all three ways | Pass | [test-23a-fixed](v2/test-23a-fixed.png), [test-23b-tree-again](v2/test-23b-tree-again.png), [test-23c-forest-again](v2/test-23c-forest-again.png) |
| 24 | Read **Why this level?** for line 3, then for shadow-c2.test in the final data | Line 3: 101 of 101 trees say High, and a what-if line that keeps it High. shadow-c2.test: its source, confidence, severity and date | Line 3 shows "101 of 101 trees said High" and says it stays High. shadow-c2.test shows Class Lab Feed A (synthetic), High, High, 2026-12-10 | Pass | [test-24a-why-line3](v2/test-24a-why-line3.png), [test-24b-why-intel](v2/test-24b-why-intel.png) |
| 25 | Open the **Evaluation** tab | 50,803 fake rows, 120 devices, 1,958 pairs, 5 splits. Accuracy 92.8% (rules), 97.9% (tree), 98.0% (forest). False alarms 38.4, 2.0 and 0.0 | All those numbers are shown, with the note that they do not predict real networks | Pass | [test-25-evaluation](v2/test-25-evaluation.png) |
| 26 | With the tunnel demo files, open slow-drip.test, then set **AI tunnelling model** to Decision tree and open it again | 4 warnings both times. Forest: 100 of 101 trees. Tree: "The decision tree says this is tunnelling" | As expected both ways | Pass | [test-26a-ai-forest](v2/test-26a-ai-forest.png), [test-26b-ai-tree](v2/test-26b-ai-tree.png) |

## Project brief: minimum tests

| Required by the brief | Covered by | Result |
|---|---|---|
| An exact indicator is found | Tests 1 and 2 | Pass |
| A similar domain is not matched | Test 2 (notbad.test, line 5) | Pass |
| Subdomain match only at a dot | Tests 2 and 3 (bad.test.example is not matched) | Pass |
| Repeated queries trigger the rule | Tests 4 and 5 | Pass |
| Letter case is normalised | Test 6 (A.Bad.Test.) | Pass |
| Empty or broken indicator file gives a clear error | Test 7 | Pass |

## Quality checks

| Check | How | What should happen | What happened | Pass / Fail |
|---|---|---|---|---|
| Speed | Load two made-up logs of 10,000 lines (60 devices) in the browser, three times each | Shown in less than 10 seconds | 2.9 to 4.8 s ([picture](v2/quality-speed.png)) | Pass |
| No clickable domains | Load the final_data files and list every link and picture on the Dashboard, AI panel, Evaluation and Activity log | No domain is a link | No link holds any of the 51 domains of the data ([picture](v2/quality-no-links.png)) | Pass |
| No password in the code | Search the code and data for password, secret, token and API key | No password is written in the code | Only code that reads, checks or hashes a typed password, or makes a random test password | Pass |
| Offline | Fresh copy, new environment, network switched off ([details](offline-check-v2.md)) | Tests and app start work | 214 tests passed and the start-up check passed | Pass |
| Windows and macOS | GitHub Actions on the final code (commit 6a151f1, 29 December) | Passes on both | 214 tests and the app start-up check passed on both | Pass |

Speed of the analysis alone (without the browser, five runs each, random forest, measured on 28 December): 10,000 lines took 1.5 to
3.2 s with the AI detector and 1.5 to 3.3 s without it. 50,803 lines took 5.7 to 9.0 s with it and 5.3 to 6.2 s
without it.

## Automated tests

- `python -m pytest`: 214 passed (full list in [`pytest-output-v2.txt`](pytest-output-v2.txt)).

## Failures sent to code owners

No test failed.

## Last review (29 December 2026)

A last review of the code found four small problems. All are fixed, and the fixes have their own automated tests.

| Problem | Fix |
|---|---|
| The `source` text of the list of bad domains could turn into a link or a picture under **Why this level?** | The line is now shown as plain text |
| An AI detector warning could be joined to a Many names warning of another day, and its chart counted all days | The two are joined only when they come from the same log lines. The chart shows the judged day only |
| Log lines with symbols in the name (seen in files made from captures) were rejected as bad rows | Such names are now read in the DNS log. The list of bad domains and the safe list stay strict |
| Empty lines were counted as bad rows | Empty lines are now ignored. Line numbers do not change |

The manual tests, the offline check and the quality checks on this page were run again after these fixes.

## Still open

- Test 12 (second computer, internet off).

## Backup video

- [`backup-demo.mp4`](backup-demo.mp4) was recorded on 21 December 2026, before the AI detector and the simpler
  screen words. It shows the older screen. It has no sound.
