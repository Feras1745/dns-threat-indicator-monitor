# 09 — Pure-Python CART Decision Tree & XAI

## 1. Plain-English Overview

Static rules treat every subdomain burst or indicator match the same way—causing false alarms on harmless CDN traffic while failing to explain *how* multiple signals combined. Our pure-Python CART Decision Tree weighs seven DNS and Threat Intel signals together to assign `High`, `Medium`, or `Low` triage priority, and produces both an exact step-by-step XAI decision path and a plain-English **Counterfactual What-If Hint** showing what single signal change would lower the alert's priority.

## 2. Exact Technical Architecture

- **Primary module**: `dns_monitor/decision_tree.py` (100% pure Python stdlib `collections.Counter` + `pandas`; zero `scikit-learn` or external ML dependencies).
- **Algorithm (`CARTDecisionTree(max_depth=4, min_samples_split=2)`)**:
  - Greedy binary splits minimizing weighted **Gini impurity**: $G = 1 - \sum_c p_c^2$.
  - Evaluates midpoints between sorted distinct feature values across all 7 features (`FEATURE_NAMES`):
    1. `exact_match` (`0` or `1`)
    2. `suffix_match` (`0` or `1`)
    3. `repeated_count` (queries for `(client_ip, domain)`)
    4. `distinct_subdomains` (unique subdomains under parent)
    5. `inter_arrival_cv` (from `compute_group_cv_map`)
    6. `indicator_confidence` (`Low=1`, `Medium=2`, `High=3`, none=`0`)
    7. `nxdomain_ratio` (fraction of `NXDOMAIN` responses, `0.0`–`1.0`)
- **Explainable Output (`predict_one(features)`)**:
  - `priority`: `"High"`, `"Medium"`, or `"Low"`
  - `xai_path`: Exact human-readable split path (e.g., `exact_match (1.00) > 0.50 -> indicator_confidence (3.00) > 1.50 -> High`)
  - `xai_nodes`: Structured node/threshold/alternate-branch dicts consumed by `app.py`'s themed inline SVG tree renderer
  - `counterfactual`: Tests flipping each split along the taken path one by one to report the exact single-signal threshold that would drop the priority lower (e.g., `"What-If: If nxdomain_ratio were <= 0.45 (currently 0.90), priority would drop from High to Medium."`).
- **Dashboard & Export Integration**:
  - `score_findings_with_tree(findings, logs, indicators, tree)` runs in `app.py`, displays the themed SVG + path + counterfactual in `Review a finding`, and passes `xai_path` through `safe_cell()` in CSV export and `defang_text()` in Markdown summary export.

## 3. Edge Cases & Tests

Verified in `tests/test_decision_tree.py`:
- Gini impurity bounds (`0.0` for pure nodes, `0.5` for balanced binary split).
- Every major SOC branch verified: High-confidence exact match (`High`), Medium-confidence suffix match (`Medium`), DNS tunneling with high NXDOMAIN (`High`), low-CV robotic beaconing (`Medium`), and irregular frequency burst (`Low`).
- Counterfactual output verified for `High`/`Medium` (starts with `"What-If:"`) and `Low` (`"Already at Low priority"`).
- Unfitted tree and invalid `max_depth < 1` / `min_samples_split < 2` raise clean `RuntimeError`/`ValueError`.

## 4. 30-Second Viva Q&A

- **Q: Why write CART in pure Python instead of importing `scikit-learn`?**
  **A:** Writing CART from scratch keeps the project 100% lightweight with zero extra ML dependencies, demonstrates full mastery of Gini impurity splitting, and gives direct access to internal nodes for custom XAI paths, inline SVG rendering, and exact counterfactual generation.
- **Q: What is a counterfactual hint and why does a Tier 1 SOC analyst care?**
  **A:** A counterfactual tells the analyst *"which single signal pushed this alert to High priority"*—for example, showing that if `nxdomain_ratio` were low instead of `0.90`, the burst would look like benign CDN traffic rather than DNS tunneling.
