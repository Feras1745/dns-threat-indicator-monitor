import hashlib
import json
from pathlib import Path

import pandas as pd
import pytest

from dns_monitor import FINDING_COLUMNS, tunnel_data, tunnelling
from dns_monitor.charts import tree_picture
from dns_monitor.export import summary_report, to_csv
from dns_monitor.loaders import load_indicators, load_logs
from dns_monitor.matching import PRIORITY_ORDER
from dns_monitor.pipeline import find_everything

HEX_PARTS = ["9f3a1c7e4b2d8a60", "07bd5e9c1f4a2368", "c4e8017a9b2f6d35",
             "5a1d9e37c08b4f62", "e62b4c0f8d9a1735", "3c7f0a5d1e9b8246"]


def make_logs(names, client="192.0.2.50", start="2026-12-01 09:00:00", gap=300):
    times = pd.date_range(start, periods=len(names), freq=f"{gap}s")
    rows = [(t.strftime("%Y-%m-%d %H:%M:%S"), client, name, "A", "NOERROR")
            for t, name in zip(times, names)]
    return tunnel_data.as_log_table(rows)


def test_hidden_part_drops_the_main_domain_and_the_dots():
    assert tunnelling.hidden_part("ab.cd.bad.test", "bad.test") == "abcd"


def test_entropy_matches_hand_worked_values():
    assert tunnelling.entropy("aaaa") == 0.0
    assert tunnelling.entropy("abab") == pytest.approx(1.0)
    assert tunnelling.entropy("abcd") == pytest.approx(2.0)
    assert tunnelling.entropy("") == 0.0


def test_clues_match_hand_worked_values():
    logs = make_logs([f"{p}.slow-drip.test" for p in ["ab", "cd", "ef", "gh", "ij"]])
    group = tunnelling.measure_groups(logs).iloc[0]
    assert group["name_count"] == 5
    assert group["avg_length"] == 2
    assert group["avg_entropy"] == pytest.approx(1.0)
    assert group["total_characters"] == 10
    assert group["timing_cv"] == 0


def test_a_repeated_name_is_counted_once():
    names = [f"{p}.slow-drip.test" for p in ["ab", "cd", "ef", "gh", "ij", "ab", "ab"]]
    assert tunnelling.measure_groups(make_logs(names)).iloc[0]["name_count"] == 5


def test_fewer_than_five_names_is_not_judged():
    logs = make_logs([f"{p}.slow-drip.test" for p in HEX_PARTS[:4]])
    assert tunnelling.measure_groups(logs).empty
    assert tunnelling.detect_tunnelling(logs)[0].empty


def test_two_devices_and_two_days_are_kept_apart():
    names = [f"{p}.slow-drip.test" for p in HEX_PARTS]
    logs = pd.concat([make_logs(names, "192.0.2.50"), make_logs(names, "192.0.2.51"),
                      make_logs(names, "192.0.2.50", "2026-12-02 09:00:00")], ignore_index=True)
    logs["row_no"] = range(2, len(logs) + 2)
    assert len(tunnelling.measure_groups(logs)) == 3


def test_slow_tunnel_is_found_and_explained():
    logs = make_logs([f"{p}.slow-drip.test" for p in HEX_PARTS], gap=900)
    findings, details = tunnelling.detect_tunnelling(logs)
    assert list(findings.columns) == FINDING_COLUMNS
    row = findings.iloc[0]
    assert (row["method"], row["domain"], row["count"]) == ("ai_tunnelling", "slow-drip.test", 6)
    assert "not proof of compromise" in row["explanation"]
    info = details[row["finding_id"]]
    assert info["steps"] and info["what_if"]
    votes, total = info["votes"]
    assert total == 101 and votes > total / 2
    assert len(info["examples"]) == 3


def test_the_single_tree_can_be_used_instead_of_the_forest():
    logs = make_logs([f"{p}.slow-drip.test" for p in HEX_PARTS], gap=900)
    tree = tunnelling.load_model(tunnelling.TREE_PATH)[0]
    assert len(tree.trees) == 1
    findings, details = tunnelling.detect_tunnelling(logs, tree)
    row = findings.iloc[0]
    assert "the decision tree says so" in row["explanation"]
    assert details[row["finding_id"]]["votes"] == (1, 1)


def test_a_saved_tree_loads_back_the_same(tmp_path):
    tree = tunnelling.load_model(tunnelling.TREE_PATH)[0].trees[0]
    tunnelling.save_model(tree, tmp_path / "tree.json", {"note": "test"})
    again = tunnelling.load_model(tmp_path / "tree.json")[0]
    assert again.trees[0].to_dict() == tree.to_dict()


def test_ordinary_browsing_is_not_flagged():
    names = [f"{p}.company.example" for p in ["www", "mail", "api", "img", "news", "shop", "help"]]
    assert tunnelling.detect_tunnelling(make_logs(names))[0].empty


def test_empty_log_gives_no_findings():
    logs = make_logs([])
    findings, details = tunnelling.detect_tunnelling(logs)
    assert findings.empty and details == {}


def test_missing_model_gives_a_clear_message(tmp_path):
    with pytest.raises(ValueError, match="train_tunnel_model"):
        tunnelling.load_model(tmp_path / "nothing.json")


def test_made_up_data_is_repeatable_and_uses_only_safe_names():
    rows, truth = tunnel_data.generate(seed=3, device_count=20)
    assert (rows, truth) == tunnel_data.generate(seed=3, device_count=20)
    assert all(name.endswith((".test", ".example")) for _, _, name, _, _ in rows)
    assert all(ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")) for _, ip, *_ in rows)


def test_running_total_counts_each_name_once():
    logs = make_logs(["ab.bad.test", "cdef.bad.test", "ab.bad.test", "g.other.test"])
    totals = tunnelling.hidden_characters_over_time(logs, "192.0.2.50", "bad.test")
    assert list(totals["hidden characters"]) == [2, 6]


def test_saved_results_and_model_agree():
    root = Path(__file__).resolve().parent.parent
    results = json.loads((root / "data" / "tunnel_results.json").read_text(encoding="utf-8"))
    forest, metadata = tunnelling.load_model()
    assert results["clues"] == metadata["clues"] == forest.feature_names
    assert results["trees"] == metadata["trees"] == len(forest.trees)
    logs = tunnel_data.as_log_table(tunnel_data.generate(tunnel_data.FINAL_TEST_SEED)[0])
    groups = tunnelling.measure_groups(logs)
    flagged = sum(tunnelling.vote(forest, row)[0]
                  for row in groups[forest.feature_names].to_dict("records"))
    final = results["final"]["ai_alone"]
    assert len(groups) == results["final_groups"]
    assert flagged == final["tp"] + final["fp"]
    tree = tunnelling.load_model(tunnelling.TREE_PATH)[0]
    by_tree = sum(tunnelling.vote(tree, row)[0] for row in groups[tree.feature_names].to_dict("records"))
    one = results["final"]["single_tree"]
    assert by_tree == one["tp"] + one["fp"]


# ---------------------------------------------------------------- inside the app
ROOT = Path(__file__).resolve().parent.parent
SETTINGS = dict(use_suffix=True, repeats=5, subdomains=5, minutes=1, cv_limit=0.25)


def run_demo(tmp_path, tunnel_ai, allowlist=()):
    logs = load_logs(ROOT / "data" / "tunnel_demo" / "dns_log.csv")[0]
    indicators = load_indicators(ROOT / "data" / "tunnel_demo" / "indicators.csv")[0]
    return find_everything(logs, indicators, set(allowlist), dict(SETTINGS, tunnel_ai=tunnel_ai),
                           db_path=tmp_path / "reviews.db")


def test_the_slow_tunnel_appears_only_with_the_detector_on(tmp_path):
    off, _ = run_demo(tmp_path, False)
    on, _ = run_demo(tmp_path, True)
    assert "slow-drip.test" not in set(off["domain"])
    row = on[on["domain"] == "slow-drip.test"].iloc[0]
    assert (row["method"], row["priority"], row["ai_flag"]) == ("ai_tunnelling", "Medium", "yes")
    assert len(on) == len(off) + 1


def test_a_finding_both_detectors_make_is_shown_once(tmp_path):
    on, _ = run_demo(tmp_path, True)
    fast = on[on["domain"] == "exfil-tunnel.test"]
    assert len(fast) == 1
    assert (fast.iloc[0]["method"], fast.iloc[0]["ai_flag"]) == ("many_subdomains", "yes")
    assert fast.iloc[0]["priority"] in ("High", "Medium")


def test_the_detector_never_removes_or_lowers_a_finding(tmp_path):
    off, _ = run_demo(tmp_path, False)
    on, _ = run_demo(tmp_path, True)
    after = dict(zip(on["finding_id"], on["priority"]))
    for finding_id, priority in zip(off["finding_id"], off["priority"]):
        assert PRIORITY_ORDER[after[finding_id]] <= PRIORITY_ORDER[priority]


def test_the_allowlist_hides_an_ai_finding(tmp_path):
    on, removed = run_demo(tmp_path, True, allowlist=["slow-drip.test"])
    assert "slow-drip.test" not in set(on["domain"])
    assert "ai_tunnelling" in set(removed["method"])


def test_export_keeps_the_flag_and_leaves_out_the_screen_details(tmp_path):
    on, _ = run_demo(tmp_path, True)
    header = to_csv(on).splitlines()[0].split(",")
    assert "ai_flag" in header and "ai_details" not in header
    assert "Flagged by the AI tunnelling detector: 2" in summary_report(on)


def test_the_tree_picture_marks_one_path():
    logs = make_logs([f"{p}{p}.slow-drip.test" for p in HEX_PARTS], gap=900)
    findings, details = tunnelling.detect_tunnelling(logs)
    info = details[findings.iloc[0]["finding_id"]]
    tree = tunnelling.load_model()[0].trees[info["example_tree"]]
    picture = tree_picture(tree, info["steps"], tunnelling.CLUE_NAMES)
    assert picture.startswith("digraph")
    # One red border for each question and for the end point, one red line for each step.
    assert picture.count("penwidth=3") == 2 * len(info["steps"]) + 1


@pytest.mark.parametrize("engine", ["Random forest", "Decision tree", "Fixed rules"])
def test_a_log_where_only_the_ai_finds_something(tmp_path, engine):
    logs = make_logs([f"{p}{p}.slow-drip.test" for p in HEX_PARTS], gap=900)
    indicators = load_indicators(ROOT / "data" / "tunnel_demo" / "indicators.csv")[0]
    findings, _ = find_everything(logs, indicators, set(), dict(SETTINGS, tunnel_ai=True, engine=engine),
                                  db_path=tmp_path / "reviews.db")
    row = findings.iloc[0]
    assert len(findings) == 1 and row["method"] == "ai_tunnelling"
    # everything the screen reads must be there
    for column in ["priority", "xai_path", "xai_nodes", "counterfactual", "source", "confidence",
                   "status", "note", "ai_flag", "ai_details"]:
        assert column in findings.columns


@pytest.mark.parametrize("engine", ["Random forest", "Decision tree", "Fixed rules"])
def test_a_log_with_nothing_to_find_still_works_with_the_detector_on(tmp_path, engine):
    logs = make_logs(["www.company.example"])
    indicators = load_indicators(ROOT / "data" / "tunnel_demo" / "indicators.csv")[0]
    findings, removed = find_everything(logs, indicators, set(),
                                        dict(SETTINGS, tunnel_ai=True, engine=engine),
                                        db_path=tmp_path / "reviews.db")
    assert findings.empty and removed.empty
    assert "ai_flag" in findings.columns


def two_days(tmp_path, second_day):
    """Six short harmless names, fast, on one day. Then a slow tunnel under the same domain."""
    head = "timestamp,client_ip,queried_domain,query_type,response_code\n"
    rows = [f"2026-12-01 09:00:{second:02d},192.0.2.60,{word}.slow.test,A,NOERROR"
            for second, word in enumerate(["www", "mail", "api", "cdn", "img", "docs"])]
    rows += [f"2026-12-{second_day:02d} {10 + step // 4:02d}:{15 * (step % 4):02d}:00,192.0.2.60,"
             f"{hashlib.sha256(str(step).encode()).hexdigest()[:32]}.slow.test,TXT,NOERROR"
             for step in range(12)]
    (tmp_path / "log.csv").write_text(head + "\n".join(rows) + "\n", encoding="utf-8")
    (tmp_path / "bad.csv").write_text("indicator\nbad.test\n", encoding="utf-8")
    logs = load_logs(tmp_path / "log.csv")[0]
    findings, _ = find_everything(
        logs, load_indicators(tmp_path / "bad.csv")[0], set(),
        {"use_suffix": True, "repeats": 5, "subdomains": 5, "minutes": 1, "tunnel_ai": True},
        db_path=tmp_path / "reviews.db")
    return logs, findings


def test_an_ai_warning_from_another_day_stays_separate(tmp_path):
    logs, findings = two_days(tmp_path, second_day=2)
    by_method = findings.set_index("method")
    assert sorted(by_method.index) == ["ai_tunnelling", "many_subdomains"]
    assert by_method.loc["many_subdomains", "ai_flag"] == ""
    assert by_method.loc["ai_tunnelling", "timestamp"].day == 2
    assert by_method.loc["ai_tunnelling", "count"] == 12


def test_an_ai_warning_about_the_same_rows_is_still_joined(tmp_path):
    _, findings = two_days(tmp_path, second_day=1)
    assert list(findings["method"]) == ["many_subdomains"]
    assert list(findings["ai_flag"]) == ["yes"]


def test_the_chart_counts_only_the_day_that_was_judged(tmp_path):
    logs, findings = two_days(tmp_path, second_day=2)
    details = findings.set_index("method").loc["ai_tunnelling", "ai_details"]
    totals = tunnelling.hidden_characters_over_time(logs, "192.0.2.60", "slow.test", details["day"])
    assert details["day"] == "2026-12-02"
    assert len(totals) == 12 and totals["hidden characters"].iloc[-1] == 12 * 32
