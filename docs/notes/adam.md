# Adam Nabil Tadros: contribution notes

## What I built

- `dns_monitor/loaders.py`: reads the three CSV files and lists broken rows with their line numbers, including rows with too many values.
- `dns_monitor/matching.py`: exact and subdomain matching, the allowlist and the priority.
- `dns_monitor/reviews.py`: saves the status and note for each finding in SQLite.
- `dns_monitor/users.py`: sign-in accounts and the activity log.
- `app.py`: the dashboard.
- `tests/`: `test_loaders.py`, `test_matching.py`, `test_reviews.py`, `test_users.py`.

## How it works

The app reads the files, runs the rules, joins the results into one findings table, removes
what the allowlist covers, sorts by priority and adds any saved reviews.

## Sign-in

No password is written in the code. The first run creates the manager, and only the manager
adds accounts. A password is stored as a salted hash, so it cannot be read back.

## A problem I had and how I solved it

When I switched from one finding to another, the note box kept the old note, because
Streamlit remembers a widget by its key. I put the finding ID inside the key
(`note_<finding_id>`), so each finding has its own box.
