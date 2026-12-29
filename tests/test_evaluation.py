import pandas as pd
import pytest

from dns_monitor import evaluation, model
from dns_monitor.evaluation import (
    confusion_metrics, entity_alerts, evaluate, evaluate_split, load_results, overall_table, save_results,
    scenario_table, split_devices)


def test_confusion_metrics_match_a_worked_example():
    actual = [1, 1, 1, 1, 0, 0, 0, 0, 0, 0]
    predicted = [1, 1, 1, 0, 1, 0, 0, 0, 0, 0]
    result = confusion_metrics(actual, predicted)
    assert (result["tp"], result["fp"], result["tn"], result["fn"]) == (3, 1, 5, 1)
    assert result["accuracy"] == pytest.approx(0.8)
    assert result["precision"] == pytest.approx(0.75)
    assert result["recall"] == pytest.approx(0.75)
    assert result["f1"] == pytest.approx(0.75)
    assert result["false_positive_rate"] == pytest.approx(1 / 6)
    assert result["false_negative_rate"] == pytest.approx(0.25)


def test_confusion_metrics_never_divide_by_zero():
    nothing = confusion_metrics([0, 0, 0], [0, 0, 0])
    assert nothing["precision"] == 0.0 and nothing["recall"] == 0.0 and nothing["f1"] == 0.0
    assert nothing["accuracy"] == 1.0
    assert confusion_metrics([], [])["accuracy"] == 0.0
    with pytest.raises(ValueError):
        confusion_metrics([1], [1, 0])


def test_split_is_repeatable_disjoint_and_changes_with_the_seed():
    devices = [f"192.0.2.{n}" for n in range(10, 50)]
    train, test = split_devices(devices, seed=1)
    assert train.isdisjoint(test) and train | test == set(devices)
    assert len(test) == 12                                    # 30% of 40
    assert split_devices(devices, seed=1) == (train, test)
    assert split_devices(devices, seed=2)[1] != test
    with pytest.raises(ValueError):
        split_devices(devices, seed=1, test_share=1.5)


def test_entity_alert_needs_high_or_medium_and_uses_the_highest_priority():
    truth = pd.DataFrame({"client_ip": ["a", "a", "b", "c"], "entity_domain": ["x", "y", "x", "x"],
                          "is_malicious": [1, 0, 1, 0]})
    findings = pd.DataFrame({"client_ip": ["a", "a", "b"], "domain": ["x", "x", "x"],
                             "priority": ["Low", "Medium", "Low"]})
    table = entity_alerts(findings, truth)
    assert list(table["alerted"]) == [1, 0, 0, 0]


@pytest.fixture(scope="module")
def small_results():
    logs, indicators, truth = model.make_benchmark(seed=21, device_count=60)
    return evaluate(logs, indicators, truth, seeds=(1, 2)), (logs, indicators, truth)


def test_a_split_never_trains_on_its_test_devices_and_has_no_unlabelled_findings(small_results):
    _, (logs, indicators, truth) = small_results
    result = evaluate_split(logs, indicators, truth, seed=3)
    assert result["train_devices"] + result["test_devices"] == truth["client_ip"].nunique()
    assert result["unlabelled_findings"] == 0
    for name in evaluation.METHODS:
        counts = result[name]
        assert counts["tp"] + counts["fp"] + counts["tn"] + counts["fn"] == sum(
            total for total, _ in counts["scenarios"].values())


def test_evaluation_has_all_parts_and_sensible_values(small_results):
    results, _ = small_results
    assert set(results) == {"metadata", "overall", "per_scenario", "feature_importance",
                            "forest_feature_importance", "performance"}
    assert results["metadata"]["unlabelled_findings"] == 0
    assert results["metadata"]["split_seeds"] == [1, 2]
    for name in ("old", "new", "forest"):
        for metric in evaluation.METRIC_NAMES:
            assert 0.0 <= results["overall"][name][metric]["mean"] <= 1.0
    assert abs(sum(results["feature_importance"].values()) - 1.0) < 1e-9
    assert abs(sum(results["forest_feature_importance"].values()) - 1.0) < 1e-9
    performance = results["performance"]
    assert performance["cpu_seconds"] > 0 and performance["wall_seconds"] > 0 and performance["peak_memory_mb"] > 0
    assert set(results["per_scenario"]) == set(evaluation.benchmark.SCENARIOS)


def test_indicator_hits_are_always_caught_by_both_methods(small_results):
    results, _ = small_results
    for scenario in ("exact_indicator_hit", "suffix_indicator_hit"):
        assert results["per_scenario"][scenario]["old_rate"] == 1.0
        assert results["per_scenario"][scenario]["new_rate"] == 1.0
        assert results["per_scenario"][scenario]["forest_rate"] == 1.0


def test_results_round_trip_and_make_tables(small_results, tmp_path):
    results, _ = small_results
    path = tmp_path / "out" / "eval.json"
    assert load_results(path) is None
    save_results(results, path)
    again = load_results(path)
    assert again["overall"]["new"]["f1"]["mean"] == pytest.approx(results["overall"]["new"]["f1"]["mean"])
    assert "Fixed rules" in overall_table(again).columns
    assert len(scenario_table(again)) == len(evaluation.benchmark.SCENARIOS)
    assert len(evaluation.performance_table(again)) == 6
    shares = evaluation.importance_table(again)
    assert list(shares.columns) == ["Signal", "Decision tree", "Random forest"]
    assert shares["Random forest"].is_monotonic_decreasing
    assert "Random forest + safety floor" in overall_table(again).columns


def test_the_committed_results_file_comes_from_a_real_run():
    results = load_results()
    assert results is not None
    assert results["metadata"]["data"].startswith("synthetic")
    assert results["metadata"]["unlabelled_findings"] == 0
    # Honest numbers are below a perfect 1.0 on a benchmark that contains look-alikes.
    assert results["overall"]["new"]["f1"]["mean"] < 1.0
    assert results["overall"]["old"]["f1"]["mean"] < 1.0
    assert results["overall"]["forest"]["f1"]["mean"] < 1.0
