"""Pure-Python CART Decision Tree (Gini impurity, max_depth=4) with local XAI & counterfactuals.

Uses only Python standard library + pandas (zero external ML frameworks).
"""
from collections import Counter

import pandas as pd

from dns_monitor.beaconing import compute_group_cv_map
from dns_monitor.matching import PRIORITY_ORDER

FEATURE_NAMES = [
    "exact_match",
    "suffix_match",
    "repeated_count",
    "distinct_subdomains",
    "inter_arrival_cv",
    "indicator_confidence",
    "nxdomain_ratio",
]

CONFIDENCE_TO_NUM = {"Low": 1.0, "Medium": 2.0, "High": 3.0}
PRIORITY_CLASSES = ("High", "Medium", "Low")


class _TreeNode:
    """Internal CART node representing either a binary split or a leaf class prediction."""

    __slots__ = ("feature", "threshold", "left", "right", "prediction", "counts", "gini")

    def __init__(
        self,
        prediction,
        counts,
        gini,
        feature=None,
        threshold=None,
        left=None,
        right=None,
    ):
        self.feature = feature
        self.threshold = threshold
        self.left = left
        self.right = right
        self.prediction = prediction
        self.counts = counts
        self.gini = gini

    @property
    def is_leaf(self):
        return self.feature is None


def gini_impurity(labels):
    """Compute Gini impurity: 1 - sum(p_c^2)."""
    total = len(labels)
    if total == 0:
        return 0.0
    counts = Counter(labels)
    return 1.0 - sum((cnt / total) ** 2 for cnt in counts.values())


def _majority_class(labels):
    """Return majority priority class with deterministic tie-breaking (High > Medium > Low)."""
    counts = Counter(labels)
    return min(
        counts.keys(),
        key=lambda cls: (-counts[cls], PRIORITY_ORDER.get(cls, 99)),
    )


class CARTDecisionTree:
    """Pure-Python binary CART classifier using Gini impurity with local XAI explanations."""

    def __init__(self, max_depth=4, min_samples_split=2, feature_names=None):
        if max_depth < 1:
            raise ValueError("max_depth must be at least 1.")
        if min_samples_split < 2:
            raise ValueError("min_samples_split must be at least 2.")
        self.max_depth = int(max_depth)
        self.min_samples_split = int(min_samples_split)
        self.feature_names = list(feature_names or FEATURE_NAMES)
        self.root = None

    def _normalize_rows(self, X):
        """Convert DataFrame or iterable of dicts into list of float feature vectors."""
        if isinstance(X, pd.DataFrame):
            records = X[self.feature_names].to_dict(orient="records")
        else:
            records = list(X)
        return [[float(row.get(name, 0.0)) for name in self.feature_names] for row in records]

    def fit(self, X, y):
        """Fit the CART decision tree using greedy Gini-impurity reduction."""
        vectors = self._normalize_rows(X)
        labels = [str(lbl) for lbl in y]
        if not vectors or len(vectors) != len(labels):
            raise ValueError("X and y must be non-empty and have the same length.")
        self.root = self._build_node(vectors, labels, depth=0)
        return self

    def _find_best_split(self, vectors, labels):
        """Find (best_feature_idx, best_threshold, best_gain) minimizing weighted Gini."""
        n_samples = len(labels)
        parent_gini = gini_impurity(labels)
        best_gain = 0.0
        best_feat = None
        best_thresh = None

        for feat_idx in range(len(self.feature_names)):
            pairs = sorted((vec[feat_idx], lbl) for vec, lbl in zip(vectors, labels))
            right_counts = Counter(labels)
            left_counts = Counter()

            for i in range(n_samples - 1):
                val, lbl = pairs[i]
                next_val = pairs[i + 1][0]
                left_counts[lbl] += 1
                right_counts[lbl] -= 1
                if right_counts[lbl] == 0:
                    del right_counts[lbl]

                # Only split between distinct feature values
                if val == next_val:
                    continue

                left_n = i + 1
                right_n = n_samples - left_n
                left_gini = 1.0 - sum((c / left_n) ** 2 for c in left_counts.values())
                right_gini = 1.0 - sum((c / right_n) ** 2 for c in right_counts.values())
                weighted_gini = (left_n / n_samples) * left_gini + (right_n / n_samples) * right_gini
                gain = parent_gini - weighted_gini

                if gain > best_gain + 1e-12:
                    best_gain = gain
                    best_feat = feat_idx
                    best_thresh = (val + next_val) / 2.0

        return best_feat, best_thresh, best_gain

    def _build_node(self, vectors, labels, depth):
        counts = dict(Counter(labels))
        prediction = _majority_class(labels)
        node_gini = gini_impurity(labels)

        if (
            depth >= self.max_depth
            or len(labels) < self.min_samples_split
            or node_gini == 0.0
        ):
            return _TreeNode(prediction=prediction, counts=counts, gini=node_gini)

        best_feat, best_thresh, best_gain = self._find_best_split(vectors, labels)
        if best_feat is None or best_gain <= 0.0:
            return _TreeNode(prediction=prediction, counts=counts, gini=node_gini)

        left_vecs, left_lbls = [], []
        right_vecs, right_lbls = [], []
        for vec, lbl in zip(vectors, labels):
            if vec[best_feat] <= best_thresh:
                left_vecs.append(vec)
                left_lbls.append(lbl)
            else:
                right_vecs.append(vec)
                right_lbls.append(lbl)

        if not left_lbls or not right_lbls:
            return _TreeNode(prediction=prediction, counts=counts, gini=node_gini)

        return _TreeNode(
            prediction=prediction,
            counts=counts,
            gini=node_gini,
            feature=self.feature_names[best_feat],
            threshold=best_thresh,
            left=self._build_node(left_vecs, left_lbls, depth + 1),
            right=self._build_node(right_vecs, right_lbls, depth + 1),
        )

    def _predict_class_from_dict(self, features):
        node = self.root
        while not node.is_leaf:
            val = float(features.get(node.feature, 0.0))
            node = node.left if val <= node.threshold else node.right
        return node.prediction

    def _collect_all_splits(self, node, acc):
        """Collect all unique (feature, threshold) splits across the fitted tree."""
        if node is None or node.is_leaf:
            return
        acc.append((node.feature, node.threshold))
        self._collect_all_splits(node.left, acc)
        self._collect_all_splits(node.right, acc)

    def _build_counterfactual(self, features, predicted, path_splits):
        """Find a single feature threshold flip that lowers the predicted priority."""
        current_rank = PRIORITY_ORDER.get(predicted, 2)
        if predicted == "Low":
            return "Already at Low priority; no lower triage tier exists."

        # Try path splits first, then all tree splits to find a true single-signal flip.
        candidates = [(f, t, wl) for f, t, wl in reversed(path_splits)]
        all_splits = []
        self._collect_all_splits(self.root, all_splits)
        seen = {(f, round(t, 4)) for f, t, _ in candidates}
        for feat, thresh in all_splits:
            key = (feat, round(thresh, 4))
            if key not in seen:
                seen.add(key)
                cur = float(features.get(feat, 0.0))
                candidates.append((feat, thresh, cur <= thresh))

        for feat, thresh, went_left in candidates:
            current_val = float(features.get(feat, 0.0))
            cf_features = dict(features)
            if went_left:
                cf_features[feat] = thresh + 0.05
                op_text = f"> {thresh:.2f}"
            else:
                cf_features[feat] = max(0.0, thresh - 0.05)
                op_text = f"<= {thresh:.2f}"

            cf_pred = self._predict_class_from_dict(cf_features)
            cf_rank = PRIORITY_ORDER.get(cf_pred, 2)
            if cf_rank > current_rank:
                return (
                    f"What-If: If {feat} were {op_text} (currently {current_val:.2f}), "
                    f"priority would drop from {predicted} to {cf_pred}."
                )

        return (
            f"Priority remains {predicted} unless multiple signals fall below their "
            "decision thresholds together."
        )

    def predict_one(self, features):
        """Return priority, XAI path text, structured SVG nodes, and counterfactual hint."""
        if self.root is None:
            raise RuntimeError("Decision tree must be fitted before prediction.")

        node = self.root
        path_tokens = []
        xai_nodes = []
        path_splits = []

        step_num = 1
        while not node.is_leaf:
            val = float(features.get(node.feature, 0.0))
            went_left = val <= node.threshold
            op = "<=" if went_left else ">"
            alt_op = ">" if went_left else "<="
            alt_child = node.right if went_left else node.left

            rule_text = f"{node.feature} ({val:.2f}) {op} {node.threshold:.2f}"
            path_tokens.append(rule_text)
            xai_nodes.append(
                {
                    "node": f"{step_num}. {node.feature}",
                    "feature": node.feature,
                    "threshold": round(node.threshold, 3),
                    "value": round(val, 3),
                    "direction": op,
                    "decision": f"{val:.2f} {op} {node.threshold:.2f}",
                    "alt_branch": f"{alt_op} {node.threshold:.2f} ({alt_child.prediction})",
                }
            )
            path_splits.append((node.feature, node.threshold, went_left))
            node = node.left if went_left else node.right
            step_num += 1

        predicted = node.prediction
        path_tokens.append(predicted)
        xai_nodes.append(
            {
                "node": f"{step_num}. Triage Priority",
                "feature": "priority",
                "threshold": None,
                "value": predicted,
                "direction": "leaf",
                "decision": f"{predicted} (Gini={node.gini:.2f})",
                "alt_branch": "",
            }
        )

        counterfactual = self._build_counterfactual(features, predicted, path_splits)
        return {
            "priority": predicted,
            "xai_path": " -> ".join(path_tokens),
            "xai_nodes": xai_nodes,
            "counterfactual": counterfactual,
        }

    def predict(self, X):
        """Predict priority labels for a DataFrame or list of feature dicts."""
        if self.root is None:
            raise RuntimeError("Decision tree must be fitted before prediction.")
        if isinstance(X, pd.DataFrame):
            records = X[self.feature_names].to_dict(orient="records")
        else:
            records = list(X)
        return [self._predict_class_from_dict(row) for row in records]


def build_default_tree():
    """Train a deterministic reference CART tree covering core offline DNS triage patterns."""
    samples = [
        # Exact indicator matches -> High (High/Medium confidence) or Medium (Low confidence)
        ({"exact_match": 1, "suffix_match": 0, "repeated_count": 1, "distinct_subdomains": 0, "inter_arrival_cv": 1.0, "indicator_confidence": 3, "nxdomain_ratio": 1.0}, "High"),
        ({"exact_match": 1, "suffix_match": 0, "repeated_count": 2, "distinct_subdomains": 0, "inter_arrival_cv": 0.9, "indicator_confidence": 2, "nxdomain_ratio": 0.5}, "High"),
        ({"exact_match": 1, "suffix_match": 0, "repeated_count": 1, "distinct_subdomains": 0, "inter_arrival_cv": 1.0, "indicator_confidence": 2, "nxdomain_ratio": 0.0}, "High"),
        ({"exact_match": 1, "suffix_match": 0, "repeated_count": 1, "distinct_subdomains": 0, "inter_arrival_cv": 1.0, "indicator_confidence": 1, "nxdomain_ratio": 0.0}, "Medium"),
        ({"exact_match": 1, "suffix_match": 0, "repeated_count": 1, "distinct_subdomains": 0, "inter_arrival_cv": 1.0, "indicator_confidence": 1, "nxdomain_ratio": 1.0}, "Medium"),
        # Suffix indicator matches -> High if High confidence, else Medium
        ({"exact_match": 0, "suffix_match": 1, "repeated_count": 1, "distinct_subdomains": 1, "inter_arrival_cv": 1.0, "indicator_confidence": 3, "nxdomain_ratio": 1.0}, "High"),
        ({"exact_match": 0, "suffix_match": 1, "repeated_count": 1, "distinct_subdomains": 1, "inter_arrival_cv": 1.0, "indicator_confidence": 2, "nxdomain_ratio": 0.5}, "Medium"),
        ({"exact_match": 0, "suffix_match": 1, "repeated_count": 1, "distinct_subdomains": 1, "inter_arrival_cv": 1.0, "indicator_confidence": 1, "nxdomain_ratio": 0.0}, "Medium"),
        # DNS tunneling (many distinct subdomains + high NXDOMAIN) -> High
        ({"exact_match": 0, "suffix_match": 0, "repeated_count": 8, "distinct_subdomains": 8, "inter_arrival_cv": 0.7, "indicator_confidence": 0, "nxdomain_ratio": 0.9}, "High"),
        ({"exact_match": 0, "suffix_match": 0, "repeated_count": 6, "distinct_subdomains": 6, "inter_arrival_cv": 0.6, "indicator_confidence": 0, "nxdomain_ratio": 0.8}, "High"),
        # Harmless CDN look-alike (many distinct subdomains, NOERROR) -> Medium / Low
        ({"exact_match": 0, "suffix_match": 0, "repeated_count": 7, "distinct_subdomains": 7, "inter_arrival_cv": 0.8, "indicator_confidence": 0, "nxdomain_ratio": 0.0}, "Medium"),
        ({"exact_match": 0, "suffix_match": 0, "repeated_count": 5, "distinct_subdomains": 5, "inter_arrival_cv": 0.9, "indicator_confidence": 0, "nxdomain_ratio": 0.0}, "Medium"),
        # Robotic C2 beaconing (low CV <= 0.25) -> Medium
        ({"exact_match": 0, "suffix_match": 0, "repeated_count": 12, "distinct_subdomains": 0, "inter_arrival_cv": 0.05, "indicator_confidence": 0, "nxdomain_ratio": 0.0}, "Medium"),
        ({"exact_match": 0, "suffix_match": 0, "repeated_count": 8, "distinct_subdomains": 0, "inter_arrival_cv": 0.12, "indicator_confidence": 0, "nxdomain_ratio": 0.1}, "Medium"),
        # Irregular repeated frequency burst or isolated NXDOMAIN typo -> Low
        ({"exact_match": 0, "suffix_match": 0, "repeated_count": 6, "distinct_subdomains": 0, "inter_arrival_cv": 0.75, "indicator_confidence": 0, "nxdomain_ratio": 0.0}, "Low"),
        ({"exact_match": 0, "suffix_match": 0, "repeated_count": 9, "distinct_subdomains": 0, "inter_arrival_cv": 0.95, "indicator_confidence": 0, "nxdomain_ratio": 0.0}, "Low"),
        ({"exact_match": 0, "suffix_match": 0, "repeated_count": 5, "distinct_subdomains": 1, "inter_arrival_cv": 0.85, "indicator_confidence": 0, "nxdomain_ratio": 0.0}, "Low"),
        ({"exact_match": 0, "suffix_match": 0, "repeated_count": 2, "distinct_subdomains": 0, "inter_arrival_cv": 1.0, "indicator_confidence": 0, "nxdomain_ratio": 1.0}, "Low"),
    ]
    X_train = [item[0] for item in samples]
    y_train = [item[1] for item in samples]
    return CARTDecisionTree(max_depth=4, min_samples_split=2).fit(X_train, y_train)


def extract_finding_features(findings, logs, indicators=None, cv_map=None):
    """Extract the 7 numeric CART signals for each row in findings."""
    if findings.empty:
        return pd.DataFrame(columns=FEATURE_NAMES)

    if cv_map is None:
        cv_map = compute_group_cv_map(logs)

    conf_lookup = {}
    if indicators is not None and not indicators.empty:
        for _, row in indicators.iterrows():
            clean_ind = str(row["clean_indicator"])
            conf_str = str(row.get("confidence", "Medium") or "Medium")
            conf_lookup[clean_ind] = CONFIDENCE_TO_NUM.get(conf_str, 2.0)

    logs_by_row = logs.set_index("row_no") if not logs.empty and "row_no" in logs.columns else None
    group_counts = (
        logs.groupby(["client_ip", "clean_domain"]).size().to_dict()
        if not logs.empty
        else {}
    )

    feature_rows = []
    for _, row in findings.iterrows():
        method = str(row["method"])
        client_ip = str(row["client_ip"])
        domain = str(row["domain"])
        indicator = str(row.get("indicator", "") or "").strip()

        row_nums = [
            int(num)
            for num in str(row.get("row_numbers", "")).split(";")
            if num.strip().isdigit()
        ]

        if logs_by_row is not None and row_nums:
            valid_nums = [num for num in row_nums if num in logs_by_row.index]
            if valid_nums:
                rcodes = logs_by_row.loc[valid_nums, "response_code"]
                if isinstance(rcodes, str):
                    nx_ratio = 1.0 if rcodes == "NXDOMAIN" else 0.0
                else:
                    nx_ratio = float((rcodes == "NXDOMAIN").mean())
            else:
                nx_ratio = 1.0 if "NXDOMAIN" in str(row.get("response_code", "")) else 0.0
        else:
            nx_ratio = 1.0 if "NXDOMAIN" in str(row.get("response_code", "")) else 0.0

        rep_count = float(group_counts.get((client_ip, domain), row.get("count", 1)))
        distinct_subs = float(row["count"]) if method == "many_subdomains" else 0.0
        cv_val = float(cv_map.get((client_ip, domain), 1.0))
        ind_conf = conf_lookup.get(indicator, 0.0) if indicator else 0.0

        feature_rows.append(
            {
                "exact_match": 1.0 if method == "exact" else 0.0,
                "suffix_match": 1.0 if method == "suffix" else 0.0,
                "repeated_count": rep_count,
                "distinct_subdomains": distinct_subs,
                "inter_arrival_cv": cv_val,
                "indicator_confidence": ind_conf,
                "nxdomain_ratio": nx_ratio,
            }
        )

    return pd.DataFrame(feature_rows, columns=FEATURE_NAMES)


def score_findings_with_tree(findings, logs, indicators=None, tree=None):
    """Apply CARTDecisionTree to findings, populating priority, xai_path, xai_nodes, counterfactual."""
    result = findings.copy()
    if result.empty:
        for col in ("priority", "xai_path", "xai_nodes", "counterfactual"):
            if col not in result.columns:
                result[col] = pd.Series(dtype=object)
        return result.reset_index(drop=True)

    active_tree = tree if tree is not None else build_default_tree()
    features_df = extract_finding_features(result, logs, indicators=indicators)

    priorities, paths, nodes_list, counterfactuals = [], [], [], []
    for _, feat_row in features_df.iterrows():
        explained = active_tree.predict_one(feat_row.to_dict())
        priorities.append(explained["priority"])
        paths.append(explained["xai_path"])
        nodes_list.append(explained["xai_nodes"])
        counterfactuals.append(explained["counterfactual"])

    result["priority"] = priorities
    result["xai_path"] = paths
    result["xai_nodes"] = nodes_list
    result["counterfactual"] = counterfactuals

    ordered_cols = ["priority"] + [col for col in result.columns if col != "priority"]
    result = result[ordered_cols]
    result = result.assign(_priority_rank=result["priority"].map(PRIORITY_ORDER).fillna(3))
    result = result.sort_values(["_priority_rank", "timestamp"], kind="mergesort")
    return result.drop(columns=["_priority_rank"]).reset_index(drop=True)
