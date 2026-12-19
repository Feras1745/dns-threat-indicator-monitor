# 11 — Allowlist Conflict Detection & Plain-English SOC Translator

## 1. Plain-English Overview

In real Security Operations Centers, two human problems slow down investigations: (1) an attacker or misconfiguration adds a malicious domain to the company's Allowlist, creating a dangerous blind spot, and (2) junior Tier 1 analysts get slowed down by raw Machine Learning jargon like `CV = 0.04` or `Gini impurity`. This feature solves both: it actively flags **Allowlist Conflicts** whenever a Threat Intelligence alert matches an allowlisted domain, and translates every technical alert into a 4-box Plain-English SOC Incident Brief while keeping the full AI/CART Decision Tree one click away under **Under the Hood**.

## 2. Exact Technical Architecture

- **Allowlist Conflict Detection (`dns_monitor/matching.py`)**:
  - `domain_matches_allowlist(domain, allowed)` checks both exact domain membership and dot-boundary parent suffixes (so allowlisting `shadow-c2[.]test` catches conflicts on both `shadow-c2[.]test` and `stage1[.]shadow-c2[.]test` without falsely flagging `notbad[.]test`).
  - `apply_allowlist(findings, allowlist)` preserves the core safety rule (ONLY behavioral `frequency` and `many_subdomains` bursts are suppressed; `exact` and `suffix` indicator hits are **never** hidden) and annotates every kept finding with `in_allowlist` (`bool`) and `allowlist_status` (`"⚠️ Conflict: In Allowlist"` vs. `"No"`).
- **SOC-First 4-Tab Layout & Plain-English Attack Translator (`app.py`)**:
  - **4 Tabs**: `1. Alert Triage`, `2. Traffic Analytics`, `3. Performance & Benchmarks`, `4. SOC Manager Audit Log`.
  - **Top 4-Card KPI Strip**: `Total Valid Queries`, `Active Alerts`, `High Priority`, and `Allowlist Conflicts`.
  - **Alert Queue**: Highlights `"⚠️ Conflict: In Allowlist"` in amber-red (`#9a3412` / `#fef3c7`) via `style_findings_table()`.
  - **SOC Incident Brief**:
    - Shows a prominent `st.warning` banner whenever `in_allowlist == True`.
    - `translate_finding_for_soc(finding, feature_row)` converts `exact`, `suffix`, `beaconing`, `many_subdomains`, and `frequency` into 4 plain-English boxes: **What Happened**, **How This Attack Works**, **Why Our System Flagged It** (e.g., `"96% robotic"` instead of raw `CV = 0.04`), and **Recommended SOC Next Steps**.
    - Technical AI details (7 CART features, themed inline SVG tree, `xai_path`, Counterfactual What-If hint) live inside the collapsible `st.expander("Under the Hood: AI Decision Tree & XAI Explanation")`.
- **Presentation Dataset (`data/final_data/` & `scripts/generate_final_data.py`)**:
  - `final_dns_log.csv` (1,227 rows across 16 devices, 4 malformed rows), `final_indicators.csv` (16 6-column Threat Intel entries), and `final_allowlist.csv` (10 entries including intentional conflict `shadow-c2[.]test`).

## 3. Edge Cases & Tests

Verified in `tests/test_matching.py` and `tests/test_reviews.py`:
- `test_allowlist_conflict_flags_exact_and_suffix_without_hiding`: confirms `exact` (`bad[.]test`) and `suffix` (`a[.]bad[.]test`) are NEVER suppressed when `bad[.]test` is in the allowlist and BOTH receive `in_allowlist == True` and `"⚠️ Conflict: In Allowlist"`.
- `domain_matches_allowlist("notbad.test", {"bad.test"})` returns `False` (strict dot-boundary check).
- `test_plain_english_translator_and_allowlist_conflict_styling`: verifies `"96% robotic"` translation for `CV = 0.04`, allowlist-poisoning guidance in `next_steps`, `#9a3412` conflict highlighting, and zero `<a ` clickable links.

## 4. 30-Second Viva Q&A

- **Q: Why warn on an Allowlist Conflict instead of trusting either the Allowlist or the Threat Feed silently?**
  **A:** Silently hiding the alert would let allowlist poisoning blind the SOC; silently ignoring the allowlist would leave a broken corporate allowlist unfixed. Flagging `"⚠️ Conflict: In Allowlist"` surfaces both the threat AND the configuration risk immediately.
- **Q: Why hide the Decision Tree SVG inside an expander by default?**
  **A:** Tier 1 analysts need to triage fast in plain English ("What happened and what do I do next?"), while instructors, engineers, and Tier 2 responders can click `Under the Hood` to inspect the full Gini CART tree, 7 signals, and counterfactuals.
