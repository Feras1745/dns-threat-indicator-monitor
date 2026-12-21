# Manual test results

> **History.** This page records the first full manual run of 14 December 2026, on the phase-one app
> (commit 2d2d775, four rules, 85 automated tests). The app has changed since then: it now has a beaconing
> rule, a decision tree, threat intelligence and an Evaluation tab, and 160 automated tests. Some expected
> results below are different now. For example, the default sample files give 5 findings, not 3. The
> current expected results are in [the test plan](../plan/test-plan.md). Tests 1 to 20 must be run again
> on the current app, together with the new tests 21 to 25. The current automated check is in
> [`offline-check-v2.md`](offline-check-v2.md).

Owner: Abdelrahman Ahab
Date: 14 December 2026
App version (commit): 2d2d775 for the first full run. Later runs are noted below the table.

Default setup unless a test says otherwise: `dns_log_sample.csv`, `indicators.csv`, no allowlist, Match subdomains of indicators on, 5 queries, 1 minute.

| No. | What I did | What should happen | What happened | Pass / Fail | Screenshot |
|---|---|---|---|---|---|
| 1 | Turned Match subdomains of indicators off | Line 3 is an exact match, no suffix finding | Exact 1 (line 3), suffix 0 | Pass | test-1.png |
| 2 | Turned it on | Lines 5 and 6 are not matched | Only lines 3 and 4 matched | Pass | test-2.png |
| 3 | Turned it off, then on | The line 4 finding goes away, then comes back | It went away and came back | Pass | test-3.png |
| 4 | Looked at the frequency finding | Only one, lines 7 to 11 | One finding, lines 7 to 11 | Pass | test-4.png |
| 5 | Set the time window to 2 minutes, then back to 1 | A second frequency finding, lines 16 to 20 | Lines 16 to 20 appeared, then went away | Pass | test-5.png |
| 6 | Chose the line 4 finding under Review a finding | Supporting row shows A.Bad.Test. and a.bad.test | Both values shown | Pass | test-6.png |
| 7 | Uploaded indicators_empty.csv, then indicators_wrong_header.csv | A clear message each time, no results | "The indicator file contains no valid indicators.", then "Missing required column(s): indicator." | Pass | test-7.png |
| 8 | Uploaded log_missing_column.csv, log_empty.csv, then the sample | Two clear messages, then lines 21 to 23 rejected | "Missing required column(s): client_ip.", "The DNS log file contains no data rows.", then lines 21 to 23 rejected | Pass | test-8.png |
| 9 | Filtered one at a time by client 192.0.2.11, domain repeat, match status suffix and response code NXDOMAIN, then downloaded the CSV | 1, 1, 1, then 2; the file has those 2 | 1, 1, 1, then 2; the CSV had bad.test and a.bad.test | Pass | test-9.png |
| 10 | Marked line 3 Confirmed suspicious, wrote a note, saved, restarted the app | Status and note are still there | Both were still there | Pass | test-10.png |
| 11 | Uploaded allowlist.csv | Frequency finding disappears, exact and suffix stay | 1 removed by allowlist, 2 findings left | Pass | test-11.png |
| 12 | Follow the README on another computer with the internet off | Everything works | Not run yet | Not run | - |
| 13 | Looked at the top 10 chart, then the per-minute chart for repeat.example and slow.example | 5, 5 and 4; then 5 in one minute, and 3 and 2 in two minutes | The charts showed these counts | Pass | test-13.png |
| 14 | Uploaded dns_log_subdomains.csv as the log | One finding: many_subdomains, tunnel.example, count 5 | Exactly that finding | Pass | test-14.png |
| 15 | Checked the order of findings | High, then Medium, then Low | High, Medium, Low | Pass | test-15.png |
| 16 | Downloaded the summary and opened it | 3 findings, domains like bad[.]test | 3 findings, all domains defanged | Pass | test-16.png |
| 17 | Uploaded indicators_defanged.csv | Line 3 is still an exact match | Line 3 matched exactly | Pass | test-17.png |
| 18 | Logged out, tried a wrong password, signed in and opened the Activity log | An error message, then LOGOUT, LOGIN_FAILED and LOGIN | "Wrong username or password.", then all three in the log | Pass | test-18.png |
| 19 | Saved line 3 as Confirmed suspicious, then chose it under Review status | Only line 3 is shown | Only line 3 was shown | Pass | test-19.png |
| 20 | Added a Tier 1 Analyst, signed in as that analyst and opened the Activity log | Only their own actions, and no Add an account form | Only their own sign-in was listed, with no form | Pass | test-20.png |

Tests 19 and 20 were added to the plan later and run on commit 2649e1d.

## Project brief: minimum tests

| Required by the brief | Covered by | Result |
|---|---|---|
| An exact indicator is found | Tests 1 and 2 | Pass |
| A similar domain is not matched | Test 2 (notbad.test, line 5) | Pass |
| Subdomain match only at a dot boundary | Tests 2 and 3 (bad.test.example is not matched) | Pass |
| Repeated queries trigger the rule | Tests 4 and 5 | Pass |
| Letter case is normalised | Test 6 (A.Bad.Test.) | Pass |
| Empty or broken indicator file gives a clear error | Test 7 | Pass |

## Automated tests and offline check

- `python -m pytest`: 85 passed (full output in `pytest-output.txt`).
- The automated tests and tests 1 to 11 and 13 to 20 ran with network access disabled.

Two small changes came after the other manual tests: the subdomain rule now skips reverse lookups, and
the app no longer shows Streamlit's Deploy button. The automated tests and tests 14, 19 and 20 were run
again on commit 2649e1d and passed.

A later change (commit 7f267fe) only shortens long lists of row numbers on screen. The automated tests and
the Windows and macOS check were run again on it and passed.

The next change (commit 77734bb) rejects indicators with no dot, such as `test`. The automated tests and
the Windows and macOS check were run again on commit 4e63740, which includes it, and passed.

## Quality checks

| Check | What happened | Pass / Fail |
|---|---|---|
| Speed | A 10,000 line log was shown in under 4 seconds, even with 5,000 matches | Pass |
| Offline | The automated and manual tests worked with the network switched off (test 12 not run) | Pass |
| No clickable domains | No domain was a link | Pass |
| Windows and macOS | Passed on both (details below) | Pass |
| No password in the code | None written in it; only salted hashes are saved | Pass |

## Windows and macOS

The **Windows and macOS check** (run 5, commit 4e63740, 14 December 2026) passed on both systems:

- the automated tests;
- a start of the app that signed in, loaded the sample files and found the same 3 findings.

These ran on GitHub's test machines with internet access, so test 12 still has to be done by a person.

## Failures sent to code owners

No test failed.

## Backup video

- File: `backup-demo.mp4`
- Plays on another computer: not checked yet
