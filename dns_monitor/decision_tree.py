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

# What the screen calls each clue. The code names above stay the same in the saved tree.
PLAIN_NAMES = {
    "exact_match": "name is on the bad list",
    "suffix_match": "name is under a listed domain",
    "repeated_count": "times the same name was asked",
    "distinct_subdomains": "number of different names",
    "inter_arrival_cv": "timer check (CV)",
    "indicator_confidence": "trust in the list entry",
    "nxdomain_ratio": "share of 'no such name' answers",
}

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

    def __init__(self, max_depth=4, min_samples_split=2, feature_names=None,
                 min_samples_leaf=1, max_features=None, rng=None):
        if max_depth < 1:
            raise ValueError("max_depth must be at least 1.")
        if min_samples_split < 2:
            raise ValueError("min_samples_split must be at least 2.")
        self.max_depth = int(max_depth)
        self.min_samples_split = int(min_samples_split)
        self.min_samples_leaf = int(min_samples_leaf)
        # Used by the random forest: each question looks at only some clues, picked at random.
        self.max_features = max_features
        self.rng = rng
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

        order = list(range(len(self.feature_names)))
        tries = len(order)
        if self.max_features is not None and self.max_features < len(order):
            self.rng.shuffle(order)
            tries = self.max_features

        for position, feat_idx in enumerate(order):
            # Look past the random picks only if none of them could split the examples.
            if position >= tries and best_feat is not None:
                break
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
                # Never build a rule from only a handful of examples.
                if min(left_n, right_n) < self.min_samples_leaf:
                    continue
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
            return "Already at Low priority. There is no lower level."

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
                    f"What-If: If {PLAIN_NAMES.get(feat, feat)} were {op_text} (now {current_val:.2f}), "
                    f"priority would drop from {predicted} to {cf_pred}."
                )

        return (
            f"It stays {predicted} unless several clues change at the same time."
        )

    def trace(self, features):
        """Walk down the tree for one finding.

        Returns (level, the questions as text, the questions as rows, the splits taken, the last box).
        """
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

            plain = PLAIN_NAMES.get(node.feature, node.feature)
            rule_text = f"{plain} ({val:.2f}) {op} {node.threshold:.2f}"
            path_tokens.append(rule_text)
            xai_nodes.append(
                {
                    "node": f"{step_num}. {plain}",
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

        return node.prediction, path_tokens, xai_nodes, path_splits, node

    def predict_one(self, features):
        """Return priority, XAI path text, structured SVG nodes, and counterfactual hint."""
        predicted, path_tokens, xai_nodes, path_splits, node = self.trace(features)
        path_tokens.append(predicted)
        xai_nodes.append(
            {
                "node": f"{len(xai_nodes) + 1}. Level",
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

    def to_dict(self):
        """Return the fitted tree as plain dicts and lists, so it can be saved as JSON."""
        if self.root is None:
            raise RuntimeError("Decision tree must be fitted before it can be saved.")

        def node_to_dict(node):
            result = {"prediction": node.prediction, "counts": node.counts, "gini": node.gini}
            if not node.is_leaf:
                result.update({"feature": node.feature, "threshold": node.threshold,
                               "left": node_to_dict(node.left), "right": node_to_dict(node.right)})
            return result

        return {"max_depth": self.max_depth, "min_samples_split": self.min_samples_split,
                "feature_names": self.feature_names, "root": node_to_dict(self.root)}

    @classmethod
    def from_dict(cls, data):
        """Rebuild a tree from the output of to_dict()."""
        tree = cls(max_depth=data["max_depth"], min_samples_split=data["min_samples_split"],
                   feature_names=data["feature_names"])

        def node_from_dict(item):
            kwargs = {"prediction": item["prediction"], "counts": item["counts"], "gini": item["gini"]}
            if "feature" in item:
                kwargs.update(feature=item["feature"], threshold=item["threshold"],
                              left=node_from_dict(item["left"]), right=node_from_dict(item["right"]))
            return _TreeNode(**kwargs)

        tree.root = node_from_dict(data["root"])
        return tree

    def feature_importance(self):
        """Return {feature: share} showing how much each signal helped, as shares adding up to 1.

        For every split, the drop in Gini (weighted by how many training rows reached it)
        is credited to the feature that made the split.
        """
        if self.root is None:
            raise RuntimeError("Decision tree must be fitted before importance can be measured.")
        credit = {name: 0.0 for name in self.feature_names}

        def visit(node):
            if node.is_leaf:
                return
            size = sum(node.counts.values())
            left_size = sum(node.left.counts.values())
            right_size = sum(node.right.counts.values())
            drop = size * node.gini - left_size * node.left.gini - right_size * node.right.gini
            credit[node.feature] += max(drop, 0.0)
            visit(node.left)
            visit(node.right)

        visit(self.root)
        total = sum(credit.values())
        return {name: (value / total if total else 0.0) for name, value in credit.items()}

    def predict(self, X):
        """Predict priority labels for a DataFrame or list of feature dicts."""
        if self.root is None:
            raise RuntimeError("Decision tree must be fitted before prediction.")
        if isinstance(X, pd.DataFrame):
            records = X[self.feature_names].to_dict(orient="records")
        else:
            records = list(X)
        return [self._predict_class_from_dict(row) for row in records]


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

    # A plain dictionary is much faster than asking pandas for the rows of each finding.
    codes = (dict(zip(logs["row_no"].tolist(), logs["response_code"].tolist()))
             if not logs.empty and "row_no" in logs.columns else {})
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

        answers = [codes[num] for num in row_nums if num in codes]
        if answers:
            nx_ratio = answers.count("NXDOMAIN") / len(answers)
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
    if tree is None:
        raise ValueError("A trained decision tree is required. Load or train one first.")
    result = findings.copy()
    if result.empty:
        for col in ("priority", "xai_path", "xai_nodes", "counterfactual"):
            if col not in result.columns:
                result[col] = pd.Series(dtype=object)
        return result.reset_index(drop=True)

    active_tree = tree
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
