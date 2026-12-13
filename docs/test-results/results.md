# Manual test results

Tester: Abdelrahman Ahab  
Date: _fill in_  
App version (commit): _fill in_

Default setup unless a test says otherwise: `dns_log_sample.csv`, `indicators.csv`, no allowlist, subdomain switch on, 5 queries, 1 minute.

| No. | What I did | What should happen | What happened | Pass / Fail | Screenshot |
|---|---|---|---|---|---|
| 1 | Turn the subdomain switch off | Line 3 is an exact match; no suffix finding | _to fill_ | _to fill_ | test-1.png |
| 2 | Turn the switch on | Lines 5 and 6 are not matched | _to fill_ | _to fill_ | test-2.png |
| 3 | Turn it off, then on | The line 4 finding goes away, then comes back | _to fill_ | _to fill_ | test-3.png |
| 4 | Look at the frequency finding | Only one, lines 7 to 11 | _to fill_ | _to fill_ | test-4.png |
| 5 | Set the time window to 2 minutes, then back to 1 | A second frequency finding, lines 16 to 20 | _to fill_ | _to fill_ | test-5.png |
| 6 | Under Review a finding, choose the line 4 finding | Supporting row shows A.Bad.Test. and a.bad.test | _to fill_ | _to fill_ | test-6.png |
| 7 | Upload indicators_empty.csv, then indicators_wrong_header.csv as indicator list | A clear message each time, no results | _to fill_ | _to fill_ | test-7.png |
| 8 | Upload log_missing_column.csv, then log_empty.csv, then the sample | Two clear messages; then lines 21 to 23 rejected | _to fill_ | _to fill_ | test-8.png |
| 9 | Filter Client 192.0.2.11; remove it; filter Response code NXDOMAIN; download CSV | 1 finding, then 2; the file has those 2 | _to fill_ | _to fill_ | test-9.png |
| 10 | Mark the line 3 finding Confirmed suspicious, write a note, save. Stop the app, start it, upload again | Status and note are still there | _to fill_ | _to fill_ | test-10.png |
| 11 | Upload allowlist.csv | Frequency finding disappears; exact and suffix stay | _to fill_ | _to fill_ | test-11.png |
| 12 | On another computer, follow the README, then turn the internet off and run | Everything works | _to fill_ | _to fill_ | test-12.png |
| 13 | Look at the charts | repeat.example 5, slow.example 5, quiet.example 4, five others 1 | _to fill_ | _to fill_ | test-13.png |
| 14 | Upload dns_log_subdomains.csv as the log | One finding: many_subdomains, tunnel.example, count 5 | _to fill_ | _to fill_ | test-14.png |
| 15 | With the sample again, check the order of findings | High, then Medium, then Low | _to fill_ | _to fill_ | test-15.png |
| 16 | Press Download summary and open the file | 3 findings; domains look like bad[.]test | _to fill_ | _to fill_ | test-16.png |
| 17 | Upload indicators_defanged.csv as indicator list | Line 3 is still an exact match | _to fill_ | _to fill_ | test-17.png |

## Failures sent to code owners

| Test | Owner | Error sent | Fixed? | Re-test result |
|---|---|---|---|---|

## Backup video

- File: _fill in_
- Plays on another computer: _yes / no_
