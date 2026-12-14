# Test plan

Default setup: `dns_log_sample.csv`, `indicators.csv`, no allowlist, subdomain switch on, 5 queries, 1 minute.
Actual results and screenshots are in [`docs/test-results/`](../test-results/results.md).

## Manual tests

| No. | Steps | Expected result |
|---|---|---|
| 1 | Turn the subdomain switch off | Line 3 is an exact match, no suffix finding |
| 2 | Turn the switch on | Lines 5 and 6 are not matched |
| 3 | Turn it off, then on | The line 4 finding goes away, then comes back |
| 4 | Look at the frequency finding | Only one, lines 7 to 11 |
| 5 | Set the window to 2 minutes, then back to 1 | A second finding, lines 16 to 20 |
| 6 | Open the line 4 finding | Shows `A.Bad.Test.` and `a.bad.test` |
| 7 | Upload `indicators_empty.csv`, then `indicators_wrong_header.csv` | A clear message each time |
| 8 | Upload `log_missing_column.csv`, `log_empty.csv`, then the sample | Two messages, then lines 21 to 23 rejected |
| 9 | Filter one at a time: client 192.0.2.11, domain `repeat`, match status `suffix`, response code NXDOMAIN; then download | 1 finding, 1, 1, then 2; the file has those 2 |
| 10 | Save a review, restart the app, load again | Status and note are still there |
| 11 | Upload `allowlist.csv` | The frequency finding is hidden, matches stay |
| 12 | Follow the README on another computer, internet off | Everything works |
| 13 | Look at the top 10 chart, then the per-minute chart for `repeat.example` and `slow.example` | Top 10: 5, 5 and 4 for the three repeated names. Per minute: 5 in one minute; 3 and 2 in two minutes |
| 14 | Upload `dns_log_subdomains.csv` as the log | One finding: `tunnel.example`, count 5 |
| 15 | Check the order of the findings | High, then Medium, then Low |
| 16 | Download the summary | 3 findings, domains like `bad[.]test` |
| 17 | Upload `indicators_defanged.csv` | Line 3 still matches |
| 18 | Log out, try a wrong password, sign in and open the Activity log | An error message, then LOGOUT, LOGIN_FAILED and LOGIN in the log |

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

Run `python -m pytest`. There is one test file for each module in `tests/`.

The two counting rules have 24 tests (12 for repeated queries, 12 for subdomains): both sides of each
limit, inside and outside the time window, two devices, mixed line order, reverse lookups, an empty log and wrong settings.
