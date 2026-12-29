# Manual test results, 21 December 2026 (kept as history)

> This run was made before the AI tunnelling detector was added. The current results are in [`results.md`](results.md).
> The screenshot names below now show the newer pictures of later runs. The speed and no-link pictures were replaced too.

> **Screen words.** These tests were written before the screen words were made simpler. Old name, then new name:
> Match subdomains of indicators = Also check names under listed domains; Repeated queries = Repeated name: how
> many times; Different subdomains = Many names: how many; Beaconing: regularity limit (CV) = Timer pattern: limit
> (CV); Priority method = How to set High, Medium, Low; Indicator list = List of bad domains; Allowlist = Safe
> list; Review a finding = Check a warning; Why this priority? = Why this level?; Client = Device; Domain
> contains = Name contains; Match status = Found by; Response code = DNS answer; Review status = Status;
> Queries per Minute = Questions per minute; exact = Listed domain; suffix = Listed sub-name; frequency =
> Repeated name; many_subdomains = Many names; beaconing = Timer pattern.

This is the second full manual run, on the current app (version 2). The first run (14 December 2026, phase-one
app) is kept as history in [`results-first-run.md`](results-first-run.md).

Run by: Feras Rajaee Askar (team leader)
Date: 21 December 2026
App version: branch `v2-integration` on GitHub. The code and tests are the same as the files from commit `a97b6f1` ("Add tests for version 2 changes (160 total)") on. Later commits change only comments, import order and one help text in `app.py`, `pipeline.py` and `evaluation.py`. The 160 automated tests and the app start-up check were run again after those changes. On 21 December 2026 every app, data and test file of the tested copy was compared with the file on GitHub, and all were identical.
Setup: Python 3.13, Streamlit 1.68.0, a fresh `reviews.db` for every test, and only fake data (`.test` and `.example` names, `192.0.2.x` addresses).

How the tests were run: each test was done in the real app, in a browser, with the exact steps of
[the test plan](../plan/test-plan.md). The values in the "What happened" column were read from the page itself
(tables, counters, messages, chart tooltips and the downloaded files), then compared with the expected result.
Nothing was changed to make a test pass. The expected results are the ones written in the test plan.

Default setup unless a test says otherwise: `dns_log_sample.csv`, `indicators.csv`, no allowlist, Match subdomains of indicators on,
5 repeated queries, 5 different subdomains, 1 minute, regularity limit (CV) 0.25, Priority method Decision tree.
With this setup the app starts with 5 findings, 19 valid rows and 3 rejected rows ([start screen](v2/test-00-start.png)).

**Summary: 24 of 25 tests passed. Test 12 was not run (it needs a second computer). No test failed.**

| No. | What I did | What should happen | What happened | Pass / Fail | Screenshot |
|---|---|---|---|---|---|
| 1 | Turn Match subdomains of indicators off | Line 3 is an exact match, with no suffix finding. 4 findings are left | 4 findings: High exact bad.test (line 3); Low frequency repeat.example (lines 7 to 11); Low beaconing repeat.example (lines 7 to 11); Low beaconing slow.example (lines 16 to 20). Suffix count 0 | Pass | [test-01-suffix-off](v2/test-01-suffix-off.png) |
| 2 | Leave Match subdomains of indicators on | Line 4 is a suffix match. Lines 5 and 6 are not matched | Line 4 match status: suffix. Line 5 (notbad.test): not matched. Line 6 (bad.test.example): not matched. Suffix finding present: True | Pass | [test-02-suffix-on](v2/test-02-suffix-on.png) |
| 3 | Turn Match subdomains off, then on again | The line 4 finding goes away, then comes back | Off: 4 findings, no suffix finding. On again: 5 findings, suffix a.bad.test (line 4) is back | Pass | [test-03a-off](v2/test-03a-off.png), [test-03b-on-again](v2/test-03b-on-again.png) |
| 4 | Look at the frequency finding | Only one, for lines 7 to 11. quiet.example (4 queries) is not flagged | 1 frequency finding: repeat.example lines 7 to 11, count 5. quiet.example flagged: False | Pass | [test-04-frequency](v2/test-04-frequency.png) |
| 5 | Set Time window (minutes) to 2, then back to 1 | A second frequency finding (lines 16 to 20) appears, then goes away. The total goes from 5 to 6 and back | At 2 minutes: 6 findings, second frequency finding present (lines 16 to 20). Back at 1 minute: 5 findings | Pass | [test-05a-two-minutes](v2/test-05a-two-minutes.png), [test-05b-back-to-one](v2/test-05b-back-to-one.png) |
| 6 | Under Review a finding, choose line 4 | The log line shows A.Bad.Test. and a.bad.test | Log line 4: queried_domain A.Bad.Test., clean_domain a.bad.test | Pass | [test-06-original-and-clean](v2/test-06-original-and-clean.png) |
| 7 | Upload indicators_empty.csv as the indicator list, then indicators_wrong_header.csv | A clear message each time | Message 1: The indicator file contains no valid indicators.; Message 2: Missing required column(s): indicator.; crash screen: False | Pass | [test-07a-empty-indicators](v2/test-07a-empty-indicators.png), [test-07b-wrong-header](v2/test-07b-wrong-header.png) |
| 8 | Upload log_missing_column.csv, then log_empty.csv, then dns_log_sample.csv | Two clear messages, then lines 21 to 23 rejected | Message 1: Missing required column(s): client_ip.; Message 2: The DNS log file contains no data rows.; rejected lines: 21, 22, 23 (Invalid timestamp: 'yesterday'; Invalid client IP: '999.1.1.1'; Invalid queried domain: '') | Pass | [test-08a-missing-column](v2/test-08a-missing-column.png), [test-08b-empty-log](v2/test-08b-empty-log.png), [test-08c-rejected-rows](v2/test-08c-rejected-rows.png) |
| 9 | Use one filter at a time: Client 192.0.2.11, Domain contains repeat, Match status suffix, Response code NXDOMAIN. Then download the CSV | 1, 2 (frequency and beaconing), 1, then 2 findings. The file has those 2 | Findings after each filter: 1, 2, 1, 2. CSV file has 2 rows (bad.test, a.bad.test) | Pass | [test-09-filters](v2/test-09-filters.png) |
| 10 | Save a review with a note, restart the app and upload the files again | The status and note are still there | After restart: status Benign, note "Checked by the team, normal subdomain" | Pass | [test-10a-saved](v2/test-10a-saved.png), [test-10b-after-restart](v2/test-10b-after-restart.png) |
| 11 | Upload allowlist.csv | The frequency and beaconing findings for repeat.example are hidden (2 removed by allowlist). The two matches and the slow.example beaconing finding stay (3 findings) | Removed by allowlist: 2. 3 findings: High exact bad.test (line 3); High suffix a.bad.test (line 4); Low beaconing slow.example (lines 16 to 20) | Pass | [test-11-allowlist](v2/test-11-allowlist.png) |
| 12 | Follow the README on another computer with the internet off | Everything works | Not run yet. It needs a second computer, so the team runs it | Not run | - |
| 13 | Look at the top 10 chart, then Queries per Minute for repeat.example and slow.example | Top 10: repeat.example 5, slow.example 5, quiet.example 4. Per minute: 5 in one minute, then 3 and 2 | Top 10 bars (read by hovering): repeat.example: 5; slow.example: 5; quiet.example: 4. repeat.example per minute: timestamp 2026-12-01 10:01 count 5. slow.example per minute: timestamp 2026-12-01 10:03 count 3, timestamp 2026-12-01 10:04 count 2 | Pass | [test-13a-top10](v2/test-13a-top10.png), [test-13b-per-minute-slow](v2/test-13b-per-minute-slow.png) |
| 14 | Upload dns_log_subdomains.csv as the DNS log, then switch to Fixed rules | One finding: many_subdomains, tunnel.example, count 5, lines 2 to 6, priority Low with the decision tree (Medium with Fixed rules) | 1 finding: many_subdomains tunnel.example count 5 lines 2 to 6 priority Low (Decision tree); priority Medium (Fixed rules) | Pass | [test-14a-tree](v2/test-14a-tree.png), [test-14b-fixed-rules](v2/test-14b-fixed-rules.png) |
| 15 | Look at the order of the findings, then set Priority method to Fixed rules | Decision tree: High, High, Low, Low, Low. Fixed rules: High, Medium, Medium, Medium, Low. Never a lower one above a higher one | Decision tree: High, High, Low, Low, Low. Fixed rules: High, Medium, Medium, Medium, Low. Sorted correctly: True | Pass | [test-15-fixed-order](v2/test-15-fixed-order.png) |
| 16 | Download the summary | 5 findings. Counts by Priority: High 2, Low 3. Domains are written like bad[.]test, and the last line says findings are not proof | Total findings: 5. Counts by Priority: High 2, Low 3. Domains written like bad[.]test: True. Last line: Findings are warnings for review. They are not proof of compromise. | Pass | [test-16-summary-button](v2/test-16-summary-button.png) |
| 17 | Upload indicators_defanged.csv as the indicator list | Line 3 still matches | 5 findings: High exact bad.test (line 3); High suffix a.bad.test (line 4); Low frequency repeat.example (lines 7 to 11); Low beaconing repeat.example (lines 7 to 11); Low beaconing slow.example (lines 16 to 20) | Pass | [test-17-defanged](v2/test-17-defanged.png) |
| 18 | Log out, try a wrong password, sign in, then open Activity log | An error message, then LOGOUT, LOGIN_FAILED and LOGIN in the log | Error message: "Wrong username or password.". Log shows (newest first): LOGIN, LOGIN_FAILED, LOGOUT, LOGIN | Pass | [test-18a-wrong-password](v2/test-18a-wrong-password.png), [test-18b-activity-log](v2/test-18b-activity-log.png) |
| 19 | Save line 3 as Confirmed suspicious, then choose that under Review status | Only line 3 is shown | Message: Review saved. After the filter: 1 finding: High exact bad.test (line 3) | Pass | [test-19-status-filter](v2/test-19-status-filter.png) |
| 20 | As the manager, add a Tier 1 Analyst on the Activity log tab. Sign in as the analyst and open that tab | Only the analyst's own actions, and no Add an account form | Account added: True. The analyst sees actions of: analyst1. Add an account form shown: False | Pass | [test-20a-add-account](v2/test-20a-add-account.png), [test-20b-analyst-view](v2/test-20b-analyst-view.png) |
| 21 | With the default files and settings, look at the Beaconing count and filter Match status beaconing | The count is 2. The findings are repeat.example (lines 7 to 11) and slow.example (lines 16 to 20), both Low. Beaconing also catches slow.example at a 1 minute window, which frequency does not | Beaconing count 2. Filtered findings: Low repeat.example (lines 7 to 11); Low slow.example (lines 16 to 20). The frequency rule finds only repeat.example | Pass | [test-21-beaconing](v2/test-21-beaconing.png) |
| 22 | Upload the three final_data files. Set the CV limit to 0, then 0.05, then 0.25 | 6, 7, then 8 findings in total. At 0 there is no beaconing finding. At 0.05 heartbeat-sync.test appears. At 0.25 chat.corp.example appears too | CV 0: 6 findings, beaconing: none. CV 0.05: 7 findings, beaconing: heartbeat-sync.test. CV 0.25: 8 findings, beaconing: chat.corp.example, heartbeat-sync.test | Pass | [test-22-cv-0](v2/test-22-cv-0.png), [test-22-cv-0_05](v2/test-22-cv-0_05.png), [test-22-cv-0_25](v2/test-22-cv-0_25.png) |
| 23 | With the default files, change Priority method to Fixed rules and back | Fixed rules: a.bad.test is Medium and the two beaconing findings are Medium. Decision tree: a.bad.test is High and the beaconing findings are Low | Fixed rules: a.bad.test Medium, beaconing Medium and Medium. Decision tree: a.bad.test High, beaconing Low and Low | Pass | [test-23a-fixed](v2/test-23a-fixed.png), [test-23b-tree-again](v2/test-23b-tree-again.png) |
| 24 | With the default files, choose line 3 under Review a finding and read Why this priority?. Then use the three final_data files, choose shadow-c2.test and read the same box | Line 3: the step indicator_confidence 2.00 > 0.50, priority High, and a what-if hint that says the safety rule keeps an exact match at High. shadow-c2.test: source Class Lab Feed A (synthetic), confidence High, severity High, dated 2026-12-10, 5 days old on the day of the last query | Line 3 steps: 1. indicator_confidence 2.00 > 0.50; 2. Triage Priority High (Gini=0.00). What-if: If indicator_confidence were ≤ 0.50 (currently 2.00), the tree would lower the priority, but the safety rule keeps an exact indicator match at High or above. So it stays High.; shadow-c2.test: Threat intelligence: source Class Lab Feed A (synthetic), confidence High, severity High, dated 2026-12-10. The indicator was 5 day(s) old on the day of the last query in this log. | Pass | [test-24a-why-line3](v2/test-24a-why-line3.png), [test-24b-why-intel](v2/test-24b-why-intel.png) |
| 25 | Open the Evaluation tab (do not press the button) | It shows 50,803 fake DNS rows, 120 devices, 1,958 labelled pairs (133 malicious) and 5 splits. The tree row shows accuracy 97.9% +- 0.4 and false positives 2.0. The fixed rules row shows accuracy 92.8% +- 0.5 and false positives 38.4. The note under the tables says the scores do not predict results on real networks | Caption: 50,803 fake DNS rows, 120 devices, 1,958 labelled pairs (133 malicious), 5 splits. Accuracy: fixed rules 92.8% +- 0.5, tree 97.9% +- 0.4. False positives: fixed rules 38.4, tree 2.0. The note says the scores do not predict results on real networks | Pass | [test-25-evaluation](v2/test-25-evaluation.png) |

Tests 21 to 25 are the new tests for the version 2 features (beaconing, CV limit, decision tree, explanations with threat intelligence, Evaluation tab).

## Project brief: minimum tests

| Required by the brief | Covered by | Result |
|---|---|---|
| An exact indicator is found | Tests 1 and 2 | Pass |
| A similar domain is not matched | Test 2 (notbad.test, line 5) | Pass |
| Subdomain match only at a dot boundary | Tests 2 and 3 (bad.test.example is not matched) | Pass |
| Repeated queries trigger the rule | Tests 4 and 5 | Pass |
| Letter case is normalised | Test 6 (A.Bad.Test.) | Pass |
| Empty or broken indicator file gives a clear error | Test 7 | Pass |

## Quality checks

| Check | How | What should happen | What happened | Pass / Fail |
|---|---|---|---|---|
| Speed | Load a made-up log of 10,000 lines (fake .example names, 60 devices) | Shown in less than 10 seconds | 10,000 lines: valid rows 10000, findings counted 67, shown after 6.6 s | Pass |
| No clickable domains | Load the three final_data files, then look at every tab (Dashboard, Evaluation, Activity log) with different findings selected. List every link and image on the page. Open the downloaded summary and CSV | No domain is a link | 11 links on each page, all of them in-page heading anchors (for example `#findings`). None contains a domain from the data, and the downloads contain no web address. Domains in the summary are written like bad[.]test | Pass |
| No password in the code | Search `app.py`, `dns_monitor`, `scripts`, `.github` and `data` for password, secret, token and API key, and read `dns_monitor/users.py` | No password is written in the code, and only salted hashes are saved | Every match only reads, checks or hashes a password that a person types (or makes a random test password). No password is written in any file. `users.py` saves a random salt and a PBKDF2-HMAC-SHA256 hash (200,000 rounds), never the password. There is no default account: the first person to sign in creates the manager | Pass |
| Offline | Fresh copy of the project, new environment, network switched off ([details](offline-check-v2.md)) | Tests and app start work | 160 automated tests passed and the app smoke test passed | Pass |
| Windows and macOS | GitHub Actions run on the final code | Passes on both | Not run yet for version 2. The team runs it on the final code | Pending |

Speed in more detail: the same 10,000 line log was also analysed without the browser (load, match and rules, three runs).
It took 4.7 to 4.9 seconds each time. The rest of the 6.6 seconds is the browser drawing the page. The first
run (phase one app) took under 4 seconds. Both are inside the 10 second limit.
The time depends more on the number of different device and domain pairs than on the number of lines. This log has 7,705 pairs.
The 50,803 row benchmark has only 1,958 pairs, so it needs about the same time (4.97 seconds).

Screenshots: [`v2/quality-speed.png`](v2/quality-speed.png) and [`v2/quality-no-links.png`](v2/quality-no-links.png).

## Automated tests

- `python -m pytest`: 160 passed (full output in [`pytest-output-v2.txt`](pytest-output-v2.txt)).
- Offline check on a fresh copy: [`offline-check-v2.md`](offline-check-v2.md).

## Failures sent to code owners

No test failed.

## Still open

- Test 12 (second computer, internet off): to be done by the team.
- Windows and macOS check for version 2: to be run on the final code.

## Backup video

- File: [`backup-demo.mp4`](backup-demo.mp4), recorded on 21 December 2026 from the real version 2 app, 2 minutes 11 seconds (1440 x 900, H.264, 2.4 MB), with captions and no sound.
- It shows: sign-in, the sample files (5 findings), Why this priority?, Fixed rules and Decision tree (with the findings table after each change), the final data (8 findings), threat intelligence, the beaconing limit (CV) at 0.05 and 0.25, the Evaluation tab and the Activity log.
- It uses fake data only. The password typed in the video belongs to a throw-away test copy.
- Plays on another computer: not checked yet. The team opens it once on a second computer.
