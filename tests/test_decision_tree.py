import pandas as pd
import pytest

from dns_monitor import FINDING_COLUMNS
from dns_monitor.decision_tree import (
    CARTDecisionTree,
    FEATURE_NAMES,
    gini_impurity,
    score_findings_with_tree,
)


def test_gini_impurity_bounds():
    assert gini_impurity([]) == 0.0
    assert gini_impurity(["High", "High", "High"]) == 0.0
    assert pytest.approx(gini_impurity(["High", "Low"]), rel=1e-6) == 0.5


def row(**changes):
    """One example with every signal at its quiet value. Change only what the test needs."""
    base = {"exact_match": 0, "suffix_match": 0, "repeated_count": 1, "distinct_subdomains": 0,
            "inter_arrival_cv": 1.0, "indicator_confidence": 0, "nxdomain_ratio": 0.0}
    base.update(changes)
    return base


def small_tree():
    """A tiny tree trained on a few made-up examples. It exists only for these tests."""
    examples = [
        (row(exact_match=1, indicator_confidence=3), "High"),
        (row(exact_match=1, indicator_confidence=2), "High"),
        (row(distinct_subdomains=8, nxdomain_ratio=0.9), "High"),
        (row(distinct_subdomains=6, nxdomain_ratio=0.8), "High"),
        (row(inter_arrival_cv=0.05, repeated_count=12), "Medium"),
        (row(inter_arrival_cv=0.10, repeated_count=9), "Medium"),
        (row(repeated_count=6), "Low"),
        (row(repeated_count=2, nxdomain_ratio=1.0), "Low"),
        (row(repeated_count=5, inter_arrival_cv=0.9), "Low"),
    ]
    return CARTDecisionTree(max_depth=3).fit([x for x, _ in examples], [y for _, y in examples])


def test_tree_learns_the_examples_and_explains_each_answer():
    tree = small_tree()
    exact = tree.predict_one(row(exact_match=1, indicator_confidence=3))
    assert exact["priority"] == "High"
    assert exact["xai_path"].endswith("High") and "->" in exact["xai_path"]
    assert len(exact["xai_nodes"]) >= 2
    assert "What-If:" in exact["counterfactual"]

    beacon = tree.predict_one(row(inter_arrival_cv=0.08, repeated_count=10))
    assert beacon["priority"] == "Medium"

    quiet = tree.predict_one(row(repeated_count=6, inter_arrival_cv=0.85))
    assert quiet["priority"] == "Low"
    assert "Already at Low priority" in quiet["counterfactual"]


def test_tree_survives_being_saved_and_loaded():
    import json
    tree = small_tree()
    restored = CARTDecisionTree.from_dict(json.loads(json.dumps(tree.to_dict())))
    probes = [row(exact_match=1, indicator_confidence=3), row(inter_arrival_cv=0.08, repeated_count=10),
              row(distinct_subdomains=7, nxdomain_ratio=0.9), row(repeated_count=6)]
    assert restored.predict(probes) == tree.predict(probes)
    assert restored.predict_one(probes[0])["xai_path"] == tree.predict_one(probes[0])["xai_path"]


def test_feature_importance_adds_up_to_one_and_names_the_useful_signals():
    importance = small_tree().feature_importance()
    assert set(importance) == set(FEATURE_NAMES)
    assert abs(sum(importance.values()) - 1.0) < 1e-9
    assert all(value >= 0 for value in importance.values())
    # No example has a suffix match, so that signal can get no credit.
    assert importance["suffix_match"] == 0.0
    assert max(importance.values()) > 0.0


def test_scoring_needs_a_tree():
    with pytest.raises(ValueError, match="trained decision tree"):
        score_findings_with_tree(pd.DataFrame(columns=FINDING_COLUMNS), pd.DataFrame())
    with pytest.raises(RuntimeError):
        CARTDecisionTree().to_dict()
    with pytest.raises(RuntimeError):
        CARTDecisionTree().feature_importance()


def test_score_findings_with_tree_populates_xai_columns():
    logs = pd.DataFrame(
        [
            {
                "row_no": 2,
                "timestamp": pd.Timestamp("2026-12-01 10:00:00"),
                "client_ip": "192.0.2.10",
                "queried_domain": "bad.test",
                "clean_domain": "bad.test",
                "query_type": "A",
                "response_code": "NXDOMAIN",
            }
        ]
    )
    indicators = pd.DataFrame(
        [
            {
                "indicator": "bad.test",
                "clean_indicator": "bad.test",
                "description": "Test",
                "source": "Local",
                "confidence": "High",
                "severity": "High",
                "date": "2026-12-01",
            }
        ]
    )
    findings = pd.DataFrame(
        [
            {
                "finding_id": "exact|192.0.2.10|bad.test|2026-12-01 10:00:00|2",
                "method": "exact",
                "client_ip": "192.0.2.10",
                "domain": "bad.test",
                "timestamp": pd.Timestamp("2026-12-01 10:00:00"),
                "indicator": "bad.test",
                "count": 1,
                "row_numbers": "2",
                "response_code": "NXDOMAIN",
                "explanation": "Exact match. Review needed; this is not proof of compromise.",
            }
        ],
        columns=FINDING_COLUMNS,
    )

    scored = score_findings_with_tree(findings, logs, indicators=indicators, tree=small_tree())
    assert scored.loc[0, "priority"] == "High"
    assert "->" in scored.loc[0, "xai_path"]
    assert isinstance(scored.loc[0, "xai_nodes"], list)
    assert "What-If:" in scored.loc[0, "counterfactual"]


def test_tree_validation_guards():
    with pytest.raises(ValueError):
        CARTDecisionTree(max_depth=0)
    with pytest.raises(ValueError):
        CARTDecisionTree(min_samples_split=1)
    with pytest.raises(RuntimeError):
        CARTDecisionTree().predict_one({"exact_match": 1})
