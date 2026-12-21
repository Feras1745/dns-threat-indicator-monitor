# Version 2: what was added after phase one

This page lists the work added after the first manual test run (14 December 2026). It is team work,
led by Feras Rajaee Askar. Phase one (the four rules, review, export, sign-in and the first 85 tests)
is described in the four personal notes in this folder.

## What was added

| Part | Files | What it does |
|---|---|---|
| Beaconing rule | `dns_monitor/beaconing.py` | Finds a domain asked at very regular times, using the coefficient of variation (CV) of the gaps |
| Decision tree | `dns_monitor/decision_tree.py` | A small tree in plain Python that sets the priority and shows each step |
| Safety floor and pipeline | `dns_monitor/pipeline.py` | Runs all rules, hides trusted domains, adds threat intelligence, sets priority |
| Threat intelligence | `dns_monitor/loaders.py` | Reads optional `source`, `confidence`, `severity` and `date` columns |
| Fake benchmark | `dns_monitor/benchmark.py`, `scripts/generate_benchmark.py` | Makes 120 fake devices and about 50,800 fake DNS rows with hidden labels |
| Training | `dns_monitor/model.py`, `scripts/train_model.py` | Trains the tree on training devices and saves it with its CV limit |
| Evaluation | `dns_monitor/evaluation.py`, `scripts/evaluate.py`, Evaluation tab | Compares fixed rules and the tree on test devices, five times |
| Charts | `dns_monitor/charts.py` | Queries per device and response codes |
| Presentation data | `scripts/generate_final_data.py`, `data/final_data/` | A larger made-up set for the demo |
| Tests | 75 new tests (85 before, 160 now) | One test file for each new module |

## Rules we kept

- Fake data only. Domains end in `.test` or `.example`. Addresses are in the documentation ranges.
- No network calls. The app never contacts any domain.
- Every number in the reports comes from a real run and is saved in `data/eval_results.json`.
- Every explanation ends with "Review needed; this is not proof of compromise."

## Checks made on this version

- 160 automated tests pass, also with warnings turned into errors.
- A fresh copy of the project, with a new environment and the network switched off, passes the tests and
  the app smoke test. See [`offline-check-v2.md`](../test-results/offline-check-v2.md).
- Training and evaluating again gives the same tree and the same scores. Only the speed numbers change.
- Every data file was scanned: no domain outside `.test`, `.example` or `.arpa`, and no address outside the
  documentation ranges.

## Still to do by the team

- Manual test 12: follow the README on a second computer with the internet off.
- Run the manual tests again on the current app (tests 1 to 20 and the new 21 to 25) and replace the old
  screenshots and the backup video.
- Run the Windows and macOS check for this branch.

## AI help

An AI assistant (Claude) helped to write code, tests and documents for version 2, under the direction of
the team leader. The team checked the results and is responsible for them. Tell the doctors in the report
how the assistant was used, as the course rules ask.
