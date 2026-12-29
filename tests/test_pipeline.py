from datetime import datetime, timedelta

import pandas as pd
import pytest

from dns_monitor import FINDING_COLUMNS
from dns_monitor.loaders import load_indicators
from dns_monitor.pipeline import (
    ENGINE_FOREST, ENGINE_RULES, ENGINE_TREE, apply_safety_floor, attach_threat_intel, find_everything, intel_age_days, run_rules, set_priority)

START = datetime(2026, 12, 1, 10, 0, 0)
SETTINGS = {"use_suffix": True, "repeats": 5, "subdomains": 5, "minutes": 1}


def make_logs(rows):
    """rows are (seconds after start, client, domain, response code)."""
    return pd.DataFrame({
        "row_no": range(2, len(rows) + 2),
        "timestamp": [START + timedelta(seconds=row[0]) for row in rows],
        "client_ip": [row[1] for row in rows],
        "queried_domain": [row[2] for row in rows],
        "clean_domain": [row[2] for row in rows],
        "query_type": "A",
        "response_code": [row[3] for row in rows],
    })


@pytest.fixture
def indicators(tmp_path):
    path = tmp_path / "indicators.csv"
    path.write_text(
        "indicator,description,source,confidence,severity,date\n"
        "bad.test,Fictional,class-lab,Low,High,2026-12-01\n"
        "worse.test,Fictional,class-lab,High,High,2026-12-01\n", encoding="utf-8")
    return load_indicators(path)[0]


def test_attach_threat_intel_fills_only_indicator_findings(indicators):
    findings = pd.DataFrame([
        {"indicator": "bad.test", "method": "exact"},
        {"indicator": "", "method": "frequency"},
    ])
    result = attach_threat_intel(findings, indicators)
    assert list(result.loc[0, ["source", "confidence", "severity", "date"]]) == [
        "class-lab", "Low", "High", "2026-12-01"]
    assert list(result.loc[1, ["source", "confidence", "severity", "date"]]) == ["", "", "", ""]


def test_attach_threat_intel_on_empty_findings_keeps_the_columns(indicators):
    result = attach_threat_intel(pd.DataFrame(columns=FINDING_COLUMNS), indicators)
    assert result.empty
    assert {"source", "confidence", "severity", "date"} <= set(result.columns)


def test_find_everything_returns_all_four_rule_types(indicators, tmp_path):
    rows = [(0, "192.0.2.10", "bad.test", "NOERROR")]                                   # exact
    rows += [(i, "192.0.2.11", "same.example", "NOERROR") for i in range(0, 5)]         # frequency (burst)
    rows += [(5 + i, "192.0.2.12", f"n{i}.many.example", "NXDOMAIN") for i in range(6)]  # subdomains
    rows += [(i * 60, "192.0.2.13", "beacon.test", "NOERROR") for i in range(8)]        # beaconing
    findings, removed = find_everything(make_logs(rows), indicators, set(), SETTINGS,
                                        db_path=tmp_path / "r.db")
    assert {"exact", "frequency", "many_subdomains", "beaconing"} <= set(findings["method"])
    assert removed.empty
    for column in ("priority", "xai_path", "xai_nodes", "counterfactual", "source", "status"):
        assert column in findings.columns


def test_find_everything_with_no_findings_has_the_same_columns(indicators, tmp_path):
    logs = make_logs([(0, "192.0.2.10", "fine.example", "NOERROR")])
    findings, removed = find_everything(logs, indicators, set(), SETTINGS, db_path=tmp_path / "r.db")
    assert findings.empty and removed.empty
    assert "priority" in findings.columns and "status" in findings.columns


def test_allowlist_hides_only_behaviour_findings_and_never_an_indicator(indicators, tmp_path):
    rows = [(i, "192.0.2.11", "same.example", "NOERROR") for i in range(5)]
    rows += [(10, "192.0.2.10", "bad.test", "NOERROR")]
    findings, removed = find_everything(make_logs(rows), indicators, {"same.example", "bad.test"},
                                        SETTINGS, db_path=tmp_path / "r.db")
    # Five queries one second apart are a repeat burst and also look like a timer.
    assert set(removed["method"]) == {"frequency", "beaconing"}
    assert "exact" in set(findings["method"])


def test_the_random_forest_is_the_default_and_the_tree_can_be_chosen(indicators, tmp_path):
    logs = make_logs([(0, "192.0.2.10", "worse.test", "NOERROR")])
    by_default = find_everything(logs, indicators, set(), SETTINGS, db_path=tmp_path / "r.db")[0]
    forest = find_everything(logs, indicators, set(), dict(SETTINGS, engine=ENGINE_FOREST),
                             db_path=tmp_path / "r.db")[0]
    tree = find_everything(logs, indicators, set(), dict(SETTINGS, engine=ENGINE_TREE),
                           db_path=tmp_path / "r.db")[0]
    assert by_default.iloc[0]["xai_path"] == forest.iloc[0]["xai_path"]
    assert forest.iloc[0]["xai_path"].startswith("Random forest:")
    assert "trees" not in tree.iloc[0]["xai_path"]
    assert forest.iloc[0]["priority"] == tree.iloc[0]["priority"] == "High"


def test_fixed_rules_engine_keeps_the_old_priorities(indicators, tmp_path):
    rows = [(0, "192.0.2.10", "bad.test", "NOERROR"), (1, "192.0.2.10", "a.worse.test", "NOERROR")]
    settings = dict(SETTINGS, engine=ENGINE_RULES)
    findings, _ = find_everything(make_logs(rows), indicators, set(), settings, db_path=tmp_path / "r.db")
    assert dict(zip(findings["method"], findings["priority"])) == {"exact": "High", "suffix": "Medium"}
    assert findings["xai_path"].str.startswith("Fixed rule").all()


def test_set_priority_rejects_an_unknown_engine(indicators):
    with pytest.raises(ValueError, match="Unknown priority engine"):
        set_priority(pd.DataFrame(columns=FINDING_COLUMNS), make_logs([]), indicators, "Magic")


def test_safety_floor_raises_but_never_lowers():
    findings = pd.DataFrame({
        "method": ["exact", "suffix", "suffix", "frequency"],
        "priority": ["Low", "Low", "High", "Low"],
        "xai_path": ["path"] * 4,
        "tag": ["a", "b", "c", "d"],
        "timestamp": pd.to_datetime(["2026-12-01 10:00:00"] * 4),
    })
    result = apply_safety_floor(findings).set_index("tag")
    assert result.loc["a", "priority"] == "High"      # exact raised from Low
    assert result.loc["b", "priority"] == "Medium"    # suffix raised from Low
    assert result.loc["c", "priority"] == "High"      # a higher priority is kept
    assert result.loc["d", "priority"] == "Low"       # other methods are not touched


def test_safety_floor_explains_itself_in_the_path():
    findings = pd.DataFrame({"method": ["exact"], "priority": ["Medium"], "xai_path": ["tree path"],
                             "timestamp": pd.to_datetime(["2026-12-01 10:00:00"])})
    result = apply_safety_floor(findings)
    assert result.loc[0, "xai_path"] == "tree path | Safety rule: an exact indicator match is never below High."
    untouched = apply_safety_floor(findings.assign(priority="High"))
    assert untouched.loc[0, "xai_path"] == "tree path"


def test_a_low_confidence_exact_hit_is_never_below_high_in_the_full_pipeline(indicators, tmp_path):
    logs = make_logs([(0, "192.0.2.10", "bad.test", "NOERROR")])     # bad.test has Low confidence
    findings, _ = find_everything(logs, indicators, set(), SETTINGS, db_path=tmp_path / "r.db")
    assert findings.loc[0, "method"] == "exact"
    assert findings.loc[0, "priority"] == "High"


def test_findings_are_sorted_high_first(indicators, tmp_path):
    rows = [(i, "192.0.2.11", "same.example", "NOERROR") for i in range(5)]
    rows += [(100, "192.0.2.10", "worse.test", "NOERROR")]
    findings, _ = find_everything(make_logs(rows), indicators, set(), SETTINGS, db_path=tmp_path / "r.db")
    ranks = findings["priority"].map({"High": 0, "Medium": 1, "Low": 2}).tolist()
    assert ranks == sorted(ranks)


def test_run_rules_returns_findings_before_the_allowlist_and_priority(indicators):
    rows = [(i, "192.0.2.11", "same.example", "NOERROR") for i in range(5)]
    rows += [(10, "192.0.2.10", "bad.test", "NOERROR")]
    findings = run_rules(make_logs(rows), indicators, SETTINGS)
    assert set(findings["method"]) == {"exact", "frequency", "beaconing"}
    assert "priority" not in findings.columns


def test_set_priority_uses_the_tree_it_is_given(indicators):
    from dns_monitor.decision_tree import FEATURE_NAMES, CARTDecisionTree
    quiet = dict.fromkeys(FEATURE_NAMES, 0.0)
    loud = dict(quiet, exact_match=1.0)
    tree = CARTDecisionTree(max_depth=2).fit([quiet, loud], ["Low", "High"])
    rows = [(0, "192.0.2.10", "bad.test", "NOERROR")]
    logs = make_logs(rows)
    findings = run_rules(logs, indicators, SETTINGS)
    scored = set_priority(findings, logs, indicators, ENGINE_TREE, tree=tree)
    assert list(scored["priority"]) == ["High"]


def test_intel_age_is_counted_from_the_last_query_not_from_today(indicators):
    logs = make_logs([(0, "192.0.2.10", "a.example", "NOERROR"), (3600, "192.0.2.10", "a.example", "NOERROR")])
    assert intel_age_days("2026-11-21", logs) == 10        # the log day is 2026-12-01
    assert intel_age_days("2026-12-01", logs) == 0
    assert intel_age_days("2026-12-05", logs) == -4        # indicator added after the log
    assert intel_age_days("", logs) is None
    assert intel_age_days("2026-11-21", logs.iloc[0:0]) is None


def test_what_if_hint_never_promises_a_drop_below_the_safety_floor():
    row = {"timestamp": pd.to_datetime("2026-12-01 10:00:00"), "xai_path": "tree path",
           "priority": "High",
           "counterfactual": "What-If: If indicator_confidence were <= 0.50 (currently 2.00), "
                             "priority would drop from High to Medium."}
    findings = pd.DataFrame([{**row, "method": "exact"}, {**row, "method": "suffix"}])
    result = apply_safety_floor(findings)
    exact = result[result["method"] == "exact"].iloc[0]["counterfactual"]
    suffix = result[result["method"] == "suffix"].iloc[0]["counterfactual"]
    assert "safety rule keeps an exact indicator match at High" in exact
    assert "drop from High to Medium" not in exact
    assert suffix.endswith("priority would drop from High to Medium.")   # the floor allows Medium
