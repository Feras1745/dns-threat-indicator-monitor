# Feras Rajaee Askar: contribution notes

## What I did

- Led the team, set up the repository and split the work.
- Wrote the plan in `docs/plan/`: requirements, design, data dictionary, test plan and analysis.
- `dns_monitor/frequency.py`: finds a device that asks for the same domain too often.
- `dns_monitor/subdomains.py`: finds a device that asks for many different names under one parent.
- `tests/test_frequency.py` and `tests/test_subdomains.py`.

## How my two checks work

Both sort one device's queries by time and move a time window along them. The first counts queries for
the same domain. The second counts different names under the same parent domain. The default limit for
both is 5 in 1 minute, a value chosen for our sample data.

## A problem and how it was solved

Checking a window from every query would report one long burst several times. When two windows share a
query they are joined, so the analyst sees one finding.

The second check also flagged reverse lookups (names ending in `.arpa`), which are normal traffic.
The rule now skips them, and a test checks this.

## Why the second check

Counting repeats cannot see `a.tunnel.example`, `b.tunnel.example` and so on, because every name is new.
DNS tunnelling and computer-generated names can look like this.
