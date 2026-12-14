# Analysis

## False alarms: flagged but harmless

| Example | Why it is flagged | What to do |
|---|---|---|
| Update or backup software | It asks for the same name again and again | Check the program, then add the domain to the allowlist |
| Large websites and delivery networks | They use many subdomains | Check who owns the parent domain |
| An old indicator | The domain is no longer harmful | Check where the list came from and update it |
| Security testing | Someone queries listed domains on purpose | Confirm with them and mark it Benign |

## Misses: harmful but not flagged

| Example | Why we miss it | Possible improvement |
|---|---|---|
| A domain that is not on the list | Matching needs the domain to be listed | Keep the list up to date |
| Very slow queries | They never reach the limit inside one window | Add a second, longer window |
| Data hidden in reverse lookups | The subdomain rule skips names ending in `.arpa` | Add a separate check for unusual reverse lookups |
| Only a few subdomains at a time | Fewer than 5 in the window | Lower the limit after studying normal traffic |
| Several devices sharing the work | Each device is counted alone | Also count each domain across devices |
| Encrypted DNS sent somewhere else | The query never reaches this log | Collect logs from that server too |

## What the analyst does with a finding

1. Start with the High ones.
2. Read the log lines: which device, when, and what the answer was.
3. Look for a normal explanation.
4. Mark it Confirmed suspicious or Benign and write the reason.
5. Pass confirmed ones on to be investigated, without opening the domain.

## What our sample showed

With the default settings, `repeat.example` (lines 7 to 11) was flagged. `quiet.example` (4 queries) and
`slow.example` (5 queries in 80 seconds) were not. With a 2 minute window `slow.example` was flagged too.
In the subdomain sample, five names under `tunnel.example` were reported as one finding.
