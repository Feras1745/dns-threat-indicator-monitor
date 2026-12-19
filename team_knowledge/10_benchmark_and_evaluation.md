# 10 — 50k Synthetic Benchmark & Reproducible Evaluation

## 1. Plain-English Overview

To prove—rather than guess—whether adding CV Beaconing, Threat Intel confidence, and the pure-Python CART Decision Tree genuinely improves detection quality, we built a reproducible 56,614-row synthetic benchmark generator and a leak-free device-split evaluation script. Real Before-vs-After metrics are saved to `data/eval_results.json` and loaded directly by the dashboard's **Live Performance & Evaluation** tab.

## 2. Exact Technical Architecture

- **`scripts/generate_benchmark.py` (`seed=42`)**:
  - Uses ONLY RFC 2606 domains (`.test`, `.example`) and RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) across 40 devices.
  - Generates **56,614 DNS log rows** (`data/benchmark/synthetic_dns_50k.csv`), a 6-column Threat Intel feed (`data/benchmark/indicators_ti.csv`), and entity-level labels (`data/benchmark/ground_truth.csv`, 687 labelled entities)—all gitignored under `data/benchmark/*.csv`.
  - Covers 7 realistic scenarios: normal irregular human browsing, near-miss look-alike domains (`notbad[.]test`, `bad[.]test[.]example`), harmless CDN multi-subdomain bursts (`NOERROR`), harmless noisy software updater bursts, slow 3-minute robotic C2 beaconing, high-NXDOMAIN DNS tunneling, and exact/suffix Threat Intel hits.
- **`scripts/evaluate.py`**:
  - Performs a strict **70/30 device-level split by `client_ip`** (28 train devices / 12 unseen test devices; `assert train_devices.isdisjoint(test_devices)` prevents data leakage).
  - Evaluates **Before (Baseline Rule-Based)** (`exact` + `suffix` + 1-min `frequency` + 1-min `many_subdomains`) vs. **After (Pure-Python CART Decision Tree + CV Beaconing + Threat Intel)** on the exact same 12 unseen test devices (206 test entities).
  - Measures `TP`, `FP`, `TN`, `FN`, `Accuracy`, `Precision`, `Recall`, `F1`, `FPR`, `FNR`, `Detection Rate`, `Processing Time (s)` (`time.perf_counter`), and `Peak Memory (MB)` (`tracemalloc`), writing genuine output to `data/eval_results.json`.

## 3. Edge Cases & Tests

- Re-running `python scripts/generate_benchmark.py` followed by `python scripts/evaluate.py` deterministically reproduces the exact same 56,614 rows and confusion matrices.
- `app.py`'s `load_evaluation_table()` is unit-tested in `tests/test_reviews.py` for both missing JSON (graceful info message, zero hardcoded numbers) and valid `before`/`after` JSON.
- `.gitignore` excludes `data/benchmark/*.csv` so multi-megabyte generated CSVs are never committed to Git, while `data/eval_results.json` and the generator scripts remain tracked for reproducibility.

## 4. 30-Second Viva Q&A

- **Q: Why split train and test by `client_ip` instead of a random row split?**
  **A:** Random row splits leak the same compromised host's query bursts into both train and test sets, artificially inflating scores. Splitting strictly by `client_ip` proves the Decision Tree generalizes to completely unseen devices.
- **Q: Why did Baseline F1 (`0.5000`) jump to `1.0000` on the synthetic benchmark?**
  **A:** The old rules missed all 4 slow 3-minute C2 beacons (`FN=4`, Recall `0.7143`) and false-alarmed on 16 harmless CDN/updater bursts (`FP=16`, Precision `0.3846`). Adding CV Beaconing recovered all 4 slow beacons, and CART's Gini splits on `nxdomain_ratio` and `inter_arrival_cv` eliminated the CDN/updater false positives—with peak memory flat at ~`7.15 MB`.
