# Analysis

This page shows what the app can get wrong, what the analyst should do and what our samples showed.
A finding is a warning to check, not proof of compromise.

## False alarms: flagged but harmless

| Example | Why it is flagged | What the analyst should do |
|---|---|---|
| Update or backup software | It asks for the same name again and again (`frequency`) | Check the program. If it is safe, add the full name to the trusted domain list (allowlist) |
| One visit asking for several record types | A, AAAA and HTTPS requests each count as one query (`frequency`) | Check the query types in the log lines |
| Large websites and delivery networks | They use many subdomains (`many_subdomains`) | Check who owns the parent domain. If it is safe, add the parent to the trusted list |
| A program that checks a server on a timer, such as a mail or weather check | The queries come at regular times (`beaconing`) | Check the program. If it is safe, add the full name to the trusted list |
| An out-of-date indicator | The domain is safe now but still on the list (`exact` or `suffix`) | Check where the list came from and update it |
| Security testing | Someone asks for listed domains on purpose | Confirm with them and mark it Benign |

## Misses: harmful but not flagged

| Example | Why we miss it | Possible improvement |
|---|---|---|
| A bad domain that is not on the list | List matching only finds listed domains and their subdomains | Keep the list up to date |
| A look-alike name, such as `b4d.test` when `bad.test` is listed | The name is different from the listed one | Add known look-alikes to the list |
| Slow repeated queries with irregular gaps | They never reach the limit inside one time window, and the timing is not regular enough for `beaconing` | Study normal traffic, then lower the limit or use a longer time window |
| Malware that adds random delays (jitter) to its timing | The CV of the gaps is above the limit, so `beaconing` does not fire | Raise the CV limit a little, and accept more false alarms |
| Only a few subdomains at a time | Fewer than 5 different names in the window | Lower the limit after studying normal traffic |
| Several devices sharing the work | Each device is counted alone | Also count each domain across devices |
| Data hidden in reverse lookups | `many_subdomains` skips names ending in `.arpa` | Add a separate check for unusual reverse lookups |
| A trusted domain that is misused | The trusted list hides its `frequency`, `many_subdomains` and `beaconing` findings | Keep the list short and review it often |
| An attack the random forest or the tree ranks too low | On our benchmark the forest finds 66.4% of the attacks and the tree 70.5%, against 89.4% for the fixed rules (see below) | Read the Low findings too. The safety rule keeps every listed-domain match at High or Medium |
| A tunnel with short hidden pieces | The AI detector misses pieces of 8 letters or less, and most pieces of 11 to 13 letters (up to 15 with only 0-9 and a-f) | Keep `many_subdomains` on. Teach the detector with more kinds of examples |
| A broken log line | It is rejected, so no rule checks it | Read the rejected rows after each upload |
| Encrypted DNS sent to another server | The query never reaches this log | Collect logs from that server too |

## Limits of the tool

- It reads saved files, not live traffic.
- The AI tunnelling detector learned from made-up data only. Real tunnels may look different.
- It only warns. It does not block anything.
- It knows only the indicators in the list you give it. It does not download new ones.
- The subdomain rule knows only a short list of two-part endings, such as `co.uk` and `edu.eg`.
- The sign-in protects the app, not the database file. Someone with access to the computer can edit or
  delete `reviews.db`.
- There is no lock after repeated wrong passwords.
- A trusted name covers only that exact name. Trusting `good.example` does not hide findings for
  `www.good.example`.
- A review of a counting finding belongs to its log lines. If new limits or a new time window change those
  lines, the finding shows "Needs review" again.
- `reviews.db` is created in the folder you start the app from. Start it from the project folder, or saved
  reviews will seem to be missing.

## What the evaluation showed

The Evaluation tab tests the tool on fake data that we made ourselves: 120 devices, 50,803 rows, 1,958
device-domain pairs, 133 of them malicious. The devices are split 70% and 30%, five times. Numbers are
the mean of the five test sets (`data/eval_results.json`).

| Measure | Fixed rules | Decision tree + safety floor | Random forest + safety floor |
|---|---|---|---|
| Accuracy | 92.8% | 97.9% | 98.0% |
| Precision | 45.5% | 92.9% | 100.0% |
| Recall (attacks found) | 89.4% | 70.5% | 66.4% |
| False alarms per split | 38.4 | 2.0 | 0.0 |

- The tree and the forest remove almost all the false alarms, but they also miss more attacks.
- The forest is not clearly better than one tree: no false alarms, but fewer attacks found.
- DNS tunnelling alerts fall from 98% (rules) to 35% (tree) and 24% (forest). Beaconing alerts fall from
  60% to 49% and 44%. Those warnings are still listed, as Low. Exact and suffix hits stay at 100%.
- Harmless timer-based polling alerts fall from 38% to 7% (tree) and 0% (forest), and harmless CDN
  subdomains from 89% to 0% with both.
- The benchmark is our own invention, with harmless look-alikes and hidden attacks. It shows how the methods
  compare. It does not show how the tool would do on a real network.

## What the AI detector's test showed

Tested on 602 made-up cases that it did not learn from, 165 of them attacks (`data/tunnel_results.json`).

| Method | Attacks found | False alarms (of 437 safe) |
|---|---|---|
| Old rule: 5 new names in 1 minute | 40 | 184 |
| One decision tree | 158 | 2 |
| AI alone (random forest) | 162 | 1 |
| The app: old rule + AI | 163 | 185 |

The app keeps the old rule, so it also keeps that rule's false alarms. The same program made the teaching
data and the test data, so these numbers do not tell how it would do on a real network.

## What the analyst does with a finding

1. Start with High, then Medium, then Low. Open **Why this level?** to see how the priority was set.
2. Open the finding and read its log lines: which device, when, which query type and what the answer was.
3. Look for a normal explanation, such as the false alarms above.
4. Choose a status and write the reason in the note:
   - **Benign:** there is a safe explanation.
   - **Confirmed suspicious:** there is no safe explanation and it needs action.
   - **Needs review:** not sure yet. Write what still has to be checked.
5. Tell the SOC Manager about confirmed findings. Never open or visit the domain.

## What our samples showed

With the default settings on `dns_log_sample.csv`:

| Domain or line | Result | Why |
|---|---|---|
| `bad.test` | `exact`, High | It is on the list |
| `A.Bad.Test.` | `suffix`, High with the forest or the tree (Medium with fixed rules) | After cleaning it is `a.bad.test`, which is under `bad.test` |
| `repeat.example` | `frequency`, Low, and `beaconing`, Low | 5 queries in 40 seconds, exactly 10 seconds apart (lines 7 to 11) |
| `notbad.test`, `bad.test.example` | Not flagged | They only look like `bad.test` |
| `quiet.example` | Not flagged | Only 4 queries |
| `slow.example` | `beaconing`, Low | 5 queries exactly 20 seconds apart (lines 16 to 20). `frequency` flags it only with a 2 minute window |
| `university.example` | Not flagged | An ordinary query |
| Lines 21 to 23 | Rejected | A bad time, a bad IP address and an empty domain |

With `dns_log_subdomains.csv`, five different names under `tunnel.example` in 40 seconds gave one
`many_subdomains` finding (Low with the forest or the tree, Medium with fixed rules).

With the default settings that is 5 findings on `dns_log_sample.csv`. With the allowlist `allowlist.csv`,
the two `repeat.example` findings are hidden and 3 are left.
