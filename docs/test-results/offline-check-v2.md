# Offline check (automated, 29 December 2026)

This is **not** manual test 12. Test 12 needs a person, a second computer and the README. This check proves the
same idea on one machine, with a script.

## What was done

1. A fresh copy of the final code in an empty folder.
2. A new Python virtual environment and `pip install -r requirements.txt` (the tests ran in this environment).
3. A network sandbox with no connection to anything outside the machine (a connection to 8.8.8.8 failed). Only
   `localhost` was switched on, which Streamlit needs.
4. Inside that sandbox:
   - `python -m pytest`: **214 passed** (list in [`pytest-output-v2.txt`](pytest-output-v2.txt)).
   - `.github/smoke_test.py` (starts the app, signs in, loads the sample files): **passed**. It ran in the
     same new environment, with the computer's installed browser. It found the same 5 warnings:
     exact bad.test, suffix a.bad.test, frequency repeat.example, beaconing repeat.example, beaconing slow.example.

## What this does not prove

- It was the same computer that built the code, not a second computer.
- It ran on Linux. Windows and macOS are checked by the GitHub workflow "Windows and macOS check".
- A person still has to do manual test 12.

## Earlier checks

The same check passed on 21 December 2026 (160 tests, before the AI detector), on 27 December (188 tests,
before the random forest set High, Medium, Low) and on 28 December (196 tests, before the last review).
