# Abdelrahman Ahab: contribution notes

## What I built

- `dns_monitor/cleaning.py`: puts every domain into one standard form before matching.
- `tests/test_cleaning.py`: tests for the cleaning rules.
- `data/`: nine made-up CSV files. Some are correct and some are broken on purpose.
- `docs/test-results/`: the first manual run (14 December 2026) and its screenshots. It is kept as history in `results-first-run.md`.

## How cleaning works

1. Remove spaces at both ends and make the text lowercase.
2. Turn `[.]` and `(.)` back into dots. This is my addition, so indicators can be written safely as `bad[.]test`.
3. Remove one dot at the end.
4. Reject the domain if it is empty or longer than 253 characters.
5. Check each part between the dots: 1 to 63 characters, only a-z, 0-9, `-` and `_`, and no `-` at the start or end.

Anything invalid returns `None`, and the app lists that row as rejected.

## Why clean before matching

`A.Bad.Test.` in a log and `bad.test` in the indicator list belong together. Without cleaning, the match is missed.

## A problem and how it was solved

A domain with a hidden line break, such as `bad\n.test`, was accepted. The cause was that `match()` with `$` allows one line break at the end. Changing it to `fullmatch()` fixed it, and a new test checks it.
