# DNS Threat Indicator Monitoring Tool — Master Knowledge Summary

## System Overview

The **DNS Threat Indicator Monitoring Tool** is a 100% offline Python and Streamlit Security Operations Center (SOC) workstation designed to triage exported DNS query logs against threat-indicator feeds, sliding-window behavioral detectors, CV beaconing analysis, and a pure-Python Explainable CART Decision Tree. Every alert is framed as an analyst triage warning—**never as automatic proof of compromise**.

## End-to-End Pipeline

```text
Uploaded CSVs (DNS Log + 2/6-col Indicator List + Optional Allowlist)
        │
        ▼
[dns_monitor/loaders.py + cleaning.py]
  • UTF-8 CSV parsing, header normalization, strict row validation
  • Domain normalization & defang handling ([.] / (.) -> .)
  • Optional Threat Intel metadata (source, confidence, severity, date)
        │
        ├──► [dns_monitor/matching.py]    → exact & dot-boundary suffix hits
        ├──► [dns_monitor/frequency.py]   → repeated-query bursts
        ├──► [dns_monitor/subdomains.py]  → unique-subdomain bursts
        └──► [dns_monitor/beaconing.py]   → low-CV periodic C2 beaconing
        │
        ▼
[apply_allowlist → decision_tree.score_findings_with_tree → add_reviews → attach_threat_intel]
  • Pure-Python CART Decision Tree (Gini impurity, max_depth=4) scores High/Medium/Low
  • Produces exact XAI decision path, themed inline SVG nodes, and Counterfactual What-If hint
  • Enriched with SQLite analyst reviews & defanged TI metadata
        │
        ▼
[app.py + dns_monitor/reviews.py + dns_monitor/export.py + scripts/evaluate.py]
  • Dynamic Theme Engine (4 offline presets + Custom Accent Color picker)
  • PBKDF2 Auth, SOC Manager Audit Log, 4 Real-Data Charts, Live Evaluation Tab
  • Formula-safe CSV export & defanged Markdown summary reports
```

## Core Safety & Offline Guarantees

- **Zero network or DNS calls**: No external CDNs, remote fonts, web requests, ML cloud APIs, or live DNS lookups.
- **Unclickable indicators & sources**: Domains and Threat Intel sources are defanged (`[.]`, `hxxp://`, `hxxps://`) and never rendered as clickable hyperlinks.
- **Formula-injection defense**: `safe_cell()` neutralizes `=`, `+`, `-`, `@`, `\t`, and `\r` string prefixes across every CSV export column (including `xai_path`, `counterfactual`, `source`, and audit logs).
- **Genuine evaluation only**: All Before-vs-After metrics in `data/eval_results.json` come from real execution of `scripts/evaluate.py` on an unseen 30% device split of 56,614 synthetic rows—zero fabricated numbers.

## Feature Guide Index

1. [01 — CSV Loading & Threat Intelligence](01_csv_loading_and_threat_intel.md) (`dns_monitor/loaders.py`)
2. [02 — Domain Cleaning & Indicator Matching](02_domain_cleaning_and_matching.md) (`dns_monitor/cleaning.py`, `dns_monitor/matching.py`)
3. [03 — Behavioral Sliding Windows](03_behavioral_sliding_windows.md) (`dns_monitor/frequency.py`, `dns_monitor/subdomains.py`)
4. [04 — Safe Export & Defanging](04_safe_export_and_defanging.md) (`dns_monitor/export.py`)
5. [05 — SOC Login & Activity Audit Log](05_soc_login_and_audit_log.md) (`dns_monitor/reviews.py`, `app.py`)
6. [06 — Modern SIEM Dashboard & XAI Viewer](06_modern_siem_dashboard_and_xai.md) (`app.py`)
7. [07 — Dynamic Theme Engine](07_dynamic_theme_engine.md) (`app.py`)
8. [08 — CV Beaconing Detector](08_cv_beaconing_detector.md) (`dns_monitor/beaconing.py`)
9. [09 — Pure-Python CART Decision Tree & XAI](09_decision_tree_and_xai.md) (`dns_monitor/decision_tree.py`)
10. [10 — 50k Synthetic Benchmark & Reproducible Evaluation](10_benchmark_and_evaluation.md) (`scripts/generate_benchmark.py`, `scripts/evaluate.py`)
11. [11 — Allowlist Conflict Detection & Plain-English SOC Translator](11_allowlist_conflict_and_soc_translator.md) (`dns_monitor/matching.py`, `app.py`, `data/final_data/`)
