# 08 — CV Beaconing Detector

## 1. Plain-English Overview

Stealthy malware often "beacons" home every few minutes (for example, once every 3 minutes) to evade simple 1-minute query-count alerts. The Coefficient-of-Variation (CV) Beaconing Detector measures how *regular* the time gaps are between consecutive queries for the same domain from the same device: human browsing is bursty and irregular (high CV), while automated C2 beacons tick like a metronome (low CV).

## 2. Exact Technical Architecture

- **Primary module**: `dns_monitor/beaconing.py` (Python stdlib `math` + `pandas`, zero external packages).
- **Metric formula**:
  - For each `(client_ip, clean_domain)` with at least `min_queries` (default `5`), sort by `(timestamp, row_no)` and compute consecutive inter-arrival gaps $g_i = t_{i+1} - t_i$ in seconds.
  - Compute $CV = \frac{\sigma(g)}{\mu(g)}$ via `compute_inter_arrival_cv(gaps)` using population standard deviation.
  - **Zero-mean safety**: If $\mu(g) == 0.0$ (all queries share an identical timestamp), return `0.0` immediately—never divide by zero.
- **Threshold justification (`cv_threshold = 0.25`)**:
  - Robotic beacons with $\le 10$–$15\%$ jitter produce $CV \approx 0.01$–$0.15$, whereas human browsing inter-arrivals typically produce $CV \ge 0.60$–$1.50$. A threshold of `0.25` cleanly captures slow periodic beacons on our 56k-row synthetic benchmark without false-alarming on irregular human traffic.
- **Functions exported**:
  - `compute_inter_arrival_cv(gaps)`
  - `compute_group_cv_map(logs, min_queries=5)` — feeds `inter_arrival_cv` directly into `dns_monitor/decision_tree.py`.
  - `detect_beaconing(logs, min_queries=5, cv_threshold=0.25)` — returns a `FINDING_COLUMNS` DataFrame with `method="beaconing"`, deterministic `finding_id`, and plain-English explanation ending with `"Review needed; this is not proof of compromise."`.

## 3. Edge Cases & Tests

Verified in `tests/test_beaconing.py`:
- Regular ~60s robotic beacon (`[0, 60, 121, 180, 241, 300]`) -> flagged with `method="beaconing"` and low `CV=`.
- Irregular human browsing (`[0, 2, 147, 151, 471, 482]`) -> `CV > 0.8`, ignored.
- Too few queries (4 queries < `min_queries=5`) -> ignored.
- Zero mean gap (`[0, 0, 0, 0, 0]`) -> safely returns `CV=0.000` with zero `ZeroDivisionError`.
- Invalid parameters (`min_queries < 2`, `cv_threshold < 0`) -> raise `ValueError`.

## 4. 30-Second Viva Q&A

- **Q: What does the CV Beaconing Detector catch that `frequency.py` misses?**
  **A:** `frequency.py` requires 5 queries inside a 1-minute window. A slow C2 implant checking in every 3 minutes never hits 5 queries per minute, but its inter-arrival CV is near `0.01`—so `beaconing.py` catches it immediately.
- **Q: Why does a low CV still require analyst review?**
  **A:** Legitimate NTP clients, health-check probes, or telemetry agents can also poll periodically; CV flags robotic regularity as a warning, not proof of compromise.
