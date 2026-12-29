# DNS Threat Indicator Monitoring Summary

Total findings: 5

## Counts by Priority
- High: 2
- Low: 3

Flagged by the AI tunnelling detector: 0

## Counts by Method
- beaconing: 2
- exact: 1
- suffix: 1
- frequency: 1

## Counts by Client
- 192.0.2.20: 2
- 192.0.2.10: 1
- 192.0.2.11: 1
- 192.0.2.22: 1

## Counts by Status
- Needs review: 5

## Findings

| priority | method | client | domain | count | status | source | confidence | reason |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| High | exact | 192.0.2.10 | bad[.]test | 1 | Needs review | unknown | Medium | Random forest: 101 of 101 trees said High. Tree 1 as an example: share of 'no such name' answers (1.00) > 0.87 -> times the same name was asked (1.00) <= 6.50 -> number of different names (0.00) <= 3.00 -> High |
| High | suffix | 192.0.2.11 | a[.]bad[.]test | 1 | Needs review | unknown | Medium | Random forest: 101 of 101 trees said High. Tree 1 as an example: share of 'no such name' answers (1.00) > 0.87 -> times the same name was asked (1.00) <= 6.50 -> number of different names (0.00) <= 3.00 -> High |
| Low | frequency | 192.0.2.20 | repeat[.]example | 5 | Needs review |  |  | Random forest: 99 of 101 trees said Low, 2 said Medium. Tree 1 as an example: share of 'no such name' answers (0.00) <= 0.87 -> number of different names (0.00) <= 2.50 -> trust in the list entry (0.00) <= 0.50 -> share of 'no such name' answers (0.00) <= 0.03 -> Low |
| Low | beaconing | 192.0.2.20 | repeat[.]example | 5 | Needs review |  |  | Random forest: 99 of 101 trees said Low, 2 said Medium. Tree 1 as an example: share of 'no such name' answers (0.00) <= 0.87 -> number of different names (0.00) <= 2.50 -> trust in the list entry (0.00) <= 0.50 -> share of 'no such name' answers (0.00) <= 0.03 -> Low |
| Low | beaconing | 192.0.2.22 | slow[.]example | 5 | Needs review |  |  | Random forest: 99 of 101 trees said Low, 2 said Medium. Tree 1 as an example: share of 'no such name' answers (0.00) <= 0.87 -> number of different names (0.00) <= 2.50 -> trust in the list entry (0.00) <= 0.50 -> share of 'no such name' answers (0.00) <= 0.03 -> Low |

These are warnings to check. They are not proof of an attack.