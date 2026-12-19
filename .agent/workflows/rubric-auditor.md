---
description: Audit repository against the CyberOps marking rubric and Phase One feedback, outputting a prioritized Marks-at-Risk gap report
---

# Rubric Auditor Workflow

Inspect the live codebase, test suite, Streamlit UI text, and documentation against the project marking rubric and Phase One feedback Parts A, B, D, and E. **Do NOT write essays or filler narrative.**

## Rubric Weights to Audit

1. **Working Software (25%)**: End-to-end offline Streamlit workflow, error handling on malformed/empty CSVs, sidebar controls & defaults, persistent SQLite reviews, responsive charts.
2. **CyberOps Logic (30%)**: Accurate domain normalization/defanging, exact + dot-boundary suffix matching (longest indicator wins), sliding-window frequency & unique-subdomain detection, allowlist scoping (behavioral only), Threat Intel metadata (`source`, `confidence`, `severity`, `date`), unclickable domains/sources, formula-safe CSV + defanged Markdown exports, local PBKDF2 auth & SOC audit trail.
3. **Innovation (15%)**: XAI Decision Path & inline SVG tree viewer, dark-mode offline SIEM UI, role-based SOC Manager Audit Log, Guided Tour, and genuine Before-vs-After benchmark integration (`data/eval_results.json`, zero fabricated numbers).
4. **Documentation (15%)**: Complete `README.md`, individual notes (`docs/notes/*.md`), `team_knowledge/` reference docs, explicit limitations and "warnings, not proof" framing.
5. **Testing (10%)**: Unit tests covering edge cases across cleaning, loaders (legacy + 6-column TI), matching, frequency, subdomains, reviews/auth/audit, and export safety.
6. **Demo Readiness (5%)**: Quick-demo login buttons (`Tier 1 Analyst` & `SOC Manager`), Guided Tour, clean sample CSVs in `data/`, zero console errors.

## Phase One Feedback Check (Parts A / B / D / E)

- **Part A (Offline & Safe Handling)**: Zero network calls, defanged indicators/sources, formula-safe CSV, localhost-only binding.
- **Part B (Detection Accuracy & Enrichment)**: Dot-boundary matching, sliding windows, Threat Intel enrichment, beaconing/decision-tree readiness without fake metrics.
- **Part D (Analyst Triage UX & Auditability)**: Color-coded priority/status, plain-English explanations & tooltips, persistent SQLite review notes, role-gated SOC audit log.
- **Part E (Verification & Evidence)**: Reproducible `pytest` suite and genuine evaluation pipeline (`data/eval_results.json`).

## Output Format

Output ONLY a prioritized **"Marks-at-Risk" Gap Table**:
- Columns: `Priority | Rubric Category (Weight) | Requirement | Status (DONE / PARTIAL / MISSING) | Concrete Next Fix`
- Sort `MISSING` first, then `PARTIAL`, then `DONE`.
