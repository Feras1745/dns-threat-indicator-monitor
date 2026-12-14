# Analysis

This page shows what the app can get wrong, what the analyst should do and what our samples showed.
A finding is a warning to check, not proof of compromise.

## False alarms: flagged but harmless

| Example | Why it is flagged | What the analyst should do |
|---|---|---|
| Update or backup software | It asks for the same name again and again (`frequency`) | Check the program. If it is safe, add the full name to the trusted domain list (allowlist) |
| One visit asking for several record types | A, AAAA and HTTPS requests each count as one query (`frequency`) | Check the query types in the log lines |
| Large websites and delivery networks | They use many subdomains (`many_subdomains`) | Check who owns the parent domain. If it is safe, add the parent to the trusted list |
| An out-of-date indicator | The domain is safe now but still on the list (`exact` or `suffix`) | Check where the list came from and update it |
| Security testing | Someone asks for listed domains on purpose | Confirm with them and mark it Benign |

## Misses: harmful but not flagged

| Example | Why we miss it | Possible improvement |
|---|---|---|
| A bad domain that is not on the list | List matching only finds listed domains and their subdomains | Keep the list up to date |
| A look-alike name, such as `b4d.test` when `bad.test` is listed | The name is different from the listed one | Add known look-alikes to the list |
| Slow repeated queries | They never reach the limit inside one time window | Add a second, longer window |
| Only a few subdomains at a time | Fewer than 5 different names in the window | Lower the limit after studying normal traffic |
| Several devices sharing the work | Each device is counted alone | Also count each domain across devices |
| Data hidden in reverse lookups | `many_subdomains` skips names ending in `.arpa` | Add a separate check for unusual reverse lookups |
| A trusted domain that is misused | The trusted list hides its `frequency` and `many_subdomains` findings | Keep the list short and review it often |
| A broken log line | It is rejected, so no rule checks it | Read the rejected rows after each upload |
| Encrypted DNS sent to another server | The query never reaches this log | Collect logs from that server too |

## Limits of the tool

- It reads saved files, not live traffic.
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

## What the analyst does with a finding

1. Start with High, then Medium, then Low.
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
| `A.Bad.Test.` | `suffix`, Medium | After cleaning it is `a.bad.test`, which is under `bad.test` |
| `repeat.example` | `frequency`, Low | 5 queries in 40 seconds (lines 7 to 11) |
| `notbad.test`, `bad.test.example` | Not flagged | They only look like `bad.test` |
| `quiet.example` | Not flagged | Only 4 queries |
| `slow.example` | Not flagged | 5 queries in 80 seconds. A 2 minute window does flag it |
| `university.example` | Not flagged | An ordinary query |
| Lines 21 to 23 | Rejected | A bad time, a bad IP address and an empty domain |

With `dns_log_subdomains.csv`, five different names under `tunnel.example` in 40 seconds gave one
`many_subdomains` finding (Medium).
