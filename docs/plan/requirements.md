# Requirements

## The project

A dashboard that works without the internet. It reads a DNS log and a list of suspicious domains,
finds matches and unusual query patterns, shows the log lines behind each one, lets a person review
it and saves the results.

**Problem:** DNS logs are long. One visit to a bad domain can easily hide among thousands of normal
lines, and checking them by hand takes too long.

## Goals

1. Load the files and clearly say what is wrong with bad data.
2. Match listed domains and their subdomains, without matching names that only look similar.
3. Notice a device that keeps asking for one name, or for many new names under one domain.
4. Show the reason and the log lines for every finding.
5. Let a person decide what each finding means, then export it.
6. Never contact any of the domains.

## Scope

| We do | We do not |
|---|---|
| Read CSV files stored on the computer | Capture live traffic |
| Use made-up data and domains | Use real people's or companies' data |
| Flag matches and unusual patterns | Download blocklists or look up domains |
| Let a person review and export | Block anything or change a network |

## What the app must do

Test numbers are from [the test plan](test-plan.md).

| No. | The app must | Owner | Test |
|---|---|---|---|
| 1 | Load and check the DNS log and indicator list | Adam | 7, 8 |
| 2 | Clean domain names so they can be compared | Abdelrahman | 6 |
| 3 | Match domains exactly | Adam | 1 |
| 4 | Match subdomains only at a dot, with an on/off switch | Adam | 2, 3 |
| 5 | Detect repeated queries, with limits you can change | Feras | 4, 5 |
| 6 | Show the matched value and the log lines behind it | Adam | 6 |
| 7 | Filter by client, domain, match status and response code | Adam | 9 |
| 8 | Save the analyst's review | Adam | 10, 19 |
| 9 | Export the results to CSV | Aly | 9 |
| 10 | Work offline | Adam | 12 |
| 11 | Allow a list of trusted domains | Adam | 11 |
| 12 | Show query charts, including queries per minute | Adam | 13 |
| 13 | Detect many different subdomains | Feras | 14 |
| 14 | Put the most urgent findings first | Adam | 15 |
| 15 | Make a summary with unclickable domains | Aly | 16 |
| 16 | Accept indicators written like `bad[.]test` | Abdelrahman | 17 |
| 17 | Require sign-in and keep an activity log | Adam | 18, 20, `test_users.py` |

## How well it must do it

| No. | Requirement | How we check it |
|---|---|---|
| 1 | Bad files give a clear message and the app does not crash | Tests 7 and 8, `test_loaders.py` |
| 2 | Every finding can be traced to its log lines | Test 6 |
| 3 | No domain can be clicked | Look at each screen |
| 4 | 10,000 log lines take less than 10 seconds | Time the whole app |
| 5 | It runs on Windows and macOS | The [Windows and macOS check](../../.github/workflows/cross-platform.yml) on both |
| 6 | No password is written in the code | `users.py` stores only salted hashes |
