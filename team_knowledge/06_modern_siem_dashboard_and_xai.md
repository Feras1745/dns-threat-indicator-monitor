# 06 — Modern SIEM Dashboard & XAI Viewer

## 1. Plain-English Overview

The Streamlit UI wraps all offline detection engines into a dark-mode SIEM workstation built for rapid Tier 1 triage and SOC Manager oversight. Analysts get color-coded severity/status tables, plain-English tooltips, a 5-step Guided Tour, an inline SVG Explainable AI (XAI) Decision Path diagram showing *why* each alert fired, four real-data charts, and a dedicated Performance & Evaluation tab that displays genuine benchmark metrics without ever fabricating numbers.

## 2. Exact Technical Architecture

- **Primary file**: `app.py` (bound to `localhost` via `.streamlit/config.toml`).
- **Offline Dark-Mode SIEM Theme (`SIEM_DARK_CSS`)**:
  - Injected via `st.markdown(..., unsafe_allow_html=True)` using local system sans/monospace fonts only (`ui-sans-serif`, `Segoe UI`, `ui-monospace`)—zero external CDNs or network fetches.
- **Triage Color Coding (`style_findings_table`)**:
  - Pandas `.style.map(...)` on `priority` (`High` `#5c1a1a`, `Medium` `#5c3d1a`, `Low` `#1a3a5c`) and `status` (`Confirmed suspicious` `#5c1a1a`, `Benign` `#1a4d2e`, `Needs review` `#374151`), plus `st.error`/`st.warning`/`st.info` banners in `Review a finding`.
- **Threat Intel & XAI Decision Path Viewer**:
  - `attach_threat_intel(findings, indicators)` attaches defanged `source`, `confidence`, `severity`, and `date` without modifying `FINDING_COLUMNS` or `finding_id`.
  - `build_xai_steps(finding)` reads `xai_path` metadata when supplied by a decision-tree classifier, or gracefully builds the deterministic rule-based path for `exact`, `suffix`, `many_subdomains`, and `frequency`.
  - `render_xai_svg(finding, steps)` generates a self-contained inline `<svg>` highlighting the active decision path in priority accent colors with XML-escaped, defanged labels.
- **4 Real-Data Charts** (computed directly from uploaded valid logs):
  1. `Top 10 Queried Domains` (bar chart)
  2. `Response-Code Breakdown` (`NOERROR`, `NXDOMAIN`, `SERVFAIL`, etc. bar chart)
  3. `Queries per Minute` (domain-filtered 1-minute resampled bar chart)
  4. `Query Timeline per Device` (`client_ip`-filterable 1-minute resampled multi-series line chart)
- **3 Main Tabs**:
  1. `Threat Triage Dashboard`
  2. `SOC Manager Audit Log`
  3. `Live Performance & Evaluation` — reads `data/eval_results.json` via `load_evaluation_table()` when present; displays a clear setup info box (never hardcoded numbers) when absent.
- **Guided Tour & Plain-English Legend**: 5-step `st.session_state` walkthrough (`Previous` / `Next` / `Exit Tour`) plus collapsible `How to read this dashboard & detection rules` expander and `help=` tooltips on every sidebar control and metric card.

## 3. Edge Cases & Tests

Verified in `tests/test_reviews.py` and across the full pytest suite:
- `style_findings_table()` emits expected triage hex colors and zero `<a ` anchor tags.
- `render_xai_svg()` XML-escapes dynamic text, defangs domains, and embeds zero external URLs.
- `load_evaluation_table()` returns `(None, None)` when `data/eval_results.json` is absent and parses `before`/`after` JSON cleanly when present.
- `finding_id`-scoped widget keys (`status_{selected_id}`, `note_{selected_id}`) plus pre-instantiation `_pending_note_sync` prevent Streamlit widget-state leakage across findings and reruns.

## 4. 30-Second Viva Q&A

- **Q: Why render the XAI Decision Tree as inline SVG instead of an external JS graph library?**
  **A:** Inline SVG renders natively in the browser with zero external CDNs, zero extra Python dependencies, deterministic offline behavior, and full HTML-escaping of untrusted log text.
- **Q: What does the Live Performance & Evaluation tab show if `eval_results.json` hasn't been generated yet?**
  **A:** It shows an honest info message explaining how to run `python scripts/evaluate.py`—we deliberately never hardcode or fabricate accuracy, F1, or latency numbers in the UI.
