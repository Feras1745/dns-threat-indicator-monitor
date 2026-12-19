import pandas as pd
import pytest

from dns_monitor import FINDING_COLUMNS
from dns_monitor.decision_tree import (
    CARTDecisionTree,
    build_default_tree,
    gini_impurity,
    score_findings_with_tree,
)


def test_gini_impurity_bounds():
    assert gini_impurity([]) == 0.0
    assert gini_impurity(["High", "High", "High"]) == 0.0
    assert pytest.approx(gini_impurity(["High", "Low"]), rel=1e-6) == 0.5


def test_default_tree_branches_xai_path_and_counterfactuals():
    tree = build_default_tree()

    # Exact match with High confidence -> High priority + counterfactual
    exact_res = tree.predict_one(
        {
            "exact_match": 1,
            "suffix_match": 0,
            "repeated_count": 1,
            "distinct_subdomains": 0,
            "inter_arrival_cv": 1.0,
            "indicator_confidence": 3,
            "nxdomain_ratio": 1.0,
        }
    )
    assert exact_res["priority"] == "High"
    assert "->" in exact_res["xai_path"]
    assert exact_res["xai_path"].endswith("High")
    assert len(exact_res["xai_nodes"]) >= 2
    assert "What-If:" in exact_res["counterfactual"]

    # Suffix match with Medium confidence -> Medium priority
    suffix_res = tree.predict_one(
        {
            "exact_match": 0,
            "suffix_match": 1,
            "repeated_count": 1,
            "distinct_subdomains": 1,
            "inter_arrival_cv": 1.0,
            "indicator_confidence": 2,
            "nxdomain_ratio": 0.5,
        }
    )
    assert suffix_res["priority"] == "Medium"
    assert suffix_res["xai_path"].endswith("Medium")

    # DNS tunneling (many subdomains + high NXDOMAIN) -> High
    tunnel_res = tree.predict_one(
        {
            "exact_match": 0,
            "suffix_match": 0,
            "repeated_count": 7,
            "distinct_subdomains": 7,
            "inter_arrival_cv": 0.7,
            "indicator_confidence": 0,
            "nxdomain_ratio": 0.9,
        }
    )
    assert tunnel_res["priority"] == "High"
    assert "What-If:" in tunnel_res["counterfactual"]

    # Robotic C2 beaconing (low CV) -> Medium
    beacon_res = tree.predict_one(
        {
            "exact_match": 0,
            "suffix_match": 0,
            "repeated_count": 10,
            "distinct_subdomains": 0,
            "inter_arrival_cv": 0.08,
            "indicator_confidence": 0,
            "nxdomain_ratio": 0.0,
        }
    )
    assert beacon_res["priority"] == "Medium"
    assert "What-If:" in beacon_res["counterfactual"]

    # Irregular repeated frequency -> Low
    freq_res = tree.predict_one(
        {
            "exact_match": 0,
            "suffix_match": 0,
            "repeated_count": 6,
            "distinct_subdomains": 0,
            "inter_arrival_cv": 0.85,
            "indicator_confidence": 0,
            "nxdomain_ratio": 0.0,
        }
    )
    assert freq_res["priority"] == "Low"
    assert "Already at Low priority" in freq_res["counterfactual"]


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

    scored = score_findings_with_tree(findings, logs, indicators=indicators)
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
