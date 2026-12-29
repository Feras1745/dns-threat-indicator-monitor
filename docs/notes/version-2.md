# Version 2: what was added after phase one

This page lists the work added after the first manual test run (14 December 2026). It is team work,
led by Feras Rajaee Askar. Phase one (the four rules, review, export, sign-in and the first 85 tests)
is described in the four personal notes in this folder.

## What was added

| Part | Files | What it does |
|---|---|---|
| Beaconing rule | `dns_monitor/beaconing.py` | Finds a domain asked at very regular times, using the coefficient of variation (CV) of the gaps |
| Decision tree | `dns_monitor/decision_tree.py` | A small tree in plain Python that can set the priority and shows each step |
| Random forest | `dns_monitor/random_forest.py` | 101 small trees that vote. The default for High, Medium, Low and for the AI detector |
| Safety floor and pipeline | `dns_monitor/pipeline.py` | Runs all rules, hides trusted domains, adds threat intelligence, sets priority |
| Threat intelligence | `dns_monitor/loaders.py` | Reads optional `source`, `confidence`, `severity` and `date` columns |
| Fake benchmark | `dns_monitor/benchmark.py`, `scripts/generate_benchmark.py` | Makes 120 fake devices and about 50,800 fake DNS rows with hidden labels |
| Training | `dns_monitor/model.py`, `scripts/train_model.py` | Trains the tree and the forest on the fake benchmark and saves them with the CV limit |
| Evaluation | `dns_monitor/evaluation.py`, `scripts/evaluate.py`, Evaluation tab | Compares fixed rules, the tree and the forest on test devices, five times |
| Charts | `dns_monitor/charts.py` | Queries per device and response codes |
| Presentation data | `scripts/generate_final_data.py`, `data/final_data/` | A larger made-up set for the demo |
| AI tunnelling detector | `dns_monitor/tunnelling.py`, `dns_monitor/random_forest.py`, `dns_monitor/tunnel_data.py`, `scripts/train_tunnel_model.py` | Looks for data hidden inside names with a random forest, or with one tree if the user chooses. It only adds warnings |
| Tests | 129 new tests (85 before, 214 now) | One test file for each new module |

## Rules we kept

- Fake data only. Domains end in `.test` or `.example`. Addresses are in the documentation ranges.
- No network calls. The app never contacts any domain.
- Every number in the reports comes from a real run and is saved in `data/eval_results.json`.
- Every explanation ends with "Review needed; this is not proof of compromise."

## Checks made on this version

- 214 automated tests pass, also with warnings turned into errors.
- A fresh copy of the project, with a new environment and the network switched off, passes the tests and
  the app smoke test. See [`offline-check-v2.md`](../test-results/offline-check-v2.md).
- Manual tests 1 to 26 were run again on the app on 29 December 2026: 25 passed and test 12 is still open (it needs a second computer). See [`results.md`](../test-results/results.md).
- The Windows and macOS check on GitHub passed on both on 29 December 2026 (commit 6a151f1).
- Training and evaluating again gives the same tree and the same scores. Only the speed numbers change.
- Every data file was scanned: no domain outside `.test`, `.example` or `.arpa`, and no address outside the
  documentation ranges.

## Still to do by the team

- Manual test 12: follow the README on a second computer with the internet off.
