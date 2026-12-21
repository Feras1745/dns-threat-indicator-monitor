# Offline check of version 2 (automated, 21 December 2026)

The numbers on this page are for the project after the full check of 21 December (160 tests). The earlier run of the same check gave 158 tests, before two small fixes: the summary now counts findings by priority, and the what-if hint no longer promises a drop below the safety floor.

This is **not** manual test 12. Test 12 needs a person, a second computer and the README. This check proves the same idea on one machine, with a script.

## What was done

1. A fresh clone of branch `v2-integration` (commit `8bf7701`) in an empty folder.
2. A new Python virtual environment and `pip install -r requirements.txt` (the tests ran in this environment).
3. A network sandbox with no connection to anything outside the machine (a connection to 8.8.8.8 failed). Only the loopback address `localhost` was switched on, which Streamlit needs.
4. Inside that sandbox:
   - `python -m pytest`: **160 passed** (output in `pytest-output-v2.txt`).
   - `.github/smoke_test.py` (starts the app, signs in, loads the sample files): **passed**. It ran with the computer's own Python, because the browser test library is installed there. It found the same 5 findings as the default sample: exact bad.test, suffix a.bad.test, frequency repeat.example, beaconing repeat.example, beaconing slow.example.

## What this does not prove

- It was the same computer that built the code, not a second computer.
- Windows and macOS were not tested. That is done by the GitHub workflow "Windows and macOS check" and has not yet been run for `v2-integration`.
- A person still has to do manual test 12.

## Backup video

`backup-demo.mp4` was checked with `ffprobe`: H.264 video, yuv420p, 1366 x 768, 25 frames per second, 58 seconds, 0.85 MB, no audio. This is the most widely playable MP4 format. It has **not** been played on another computer. The video shows the old version of the app (3 findings), so it must be recorded again for version 2 in Phase 4.
