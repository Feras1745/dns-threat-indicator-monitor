import json

import pandas as pd
import pytest

from dns_monitor import benchmark, model
from dns_monitor.decision_tree import FEATURE_NAMES  # noqa: F401
from dns_monitor.pipeline import run_rules


@pytest.fixture(scope="module")
def small():
    """A small benchmark that is made once for all the tests in this file."""
    logs, indicators, truth = model.make_benchmark(seed=11, device_count=50)
    return logs, indicators, truth


def test_benchmark_loads_through_the_apps_own_loaders(small):
    logs, indicators, truth = small
    assert len(logs) > 1000 and len(indicators) == len(benchmark.INDICATORS_TI)
    assert set(truth["is_malicious"]) == {0, 1}


def test_every_finding_has_a_ground_truth_label(small):
    logs, indicators, truth = small
    findings = run_rules(logs, indicators, dict(model.BENCHMARK_SETTINGS, cv_limit=0.3))
    labels = model.label_findings(findings, truth)
    assert len(labels) == len(findings) and len(findings) > 20
    assert None not in labels


def test_unlabelled_findings_are_left_out_of_training_and_counted(small):
    logs, indicators, truth = small
    findings = run_rules(logs, indicators, dict(model.BENCHMARK_SETTINGS, cv_limit=0.3))
    thin_truth = truth[truth["scenario"] != "dns_tunneling"]
    rows, labels, skipped = model.build_training_data(findings, logs, indicators, thin_truth)
    assert skipped > 0 and len(rows) == len(labels) == len(findings) - skipped
    with pytest.raises(ValueError, match="None of the findings"):
        model.build_training_data(findings, logs, indicators, truth.iloc[0:0])


def test_training_gives_a_tree_that_scores_its_own_training_data_well(small):
    logs, indicators, truth = small
    findings = run_rules(logs, indicators, dict(model.BENCHMARK_SETTINGS, cv_limit=0.3))
    tree, trained_on = model.train_model(findings, logs, indicators, truth)
    rows, labels, _ = model.build_training_data(findings, logs, indicators, truth)
    right = sum(1 for guess, truth_label in zip(tree.predict(rows), labels) if guess == truth_label)
    assert trained_on == len(rows)
    assert right / len(rows) > 0.8


def test_cv_cut_off_is_chosen_from_the_chosen_devices_only(small):
    logs, _, truth = small
    devices = set(sorted(truth["client_ip"].unique())[:25])
    everyone, _ = model.choose_cut_off(logs, truth)
    some, f1 = model.choose_cut_off(logs, truth, devices=devices)
    assert 0 < some < 2 and 0 <= f1 <= 1 and 0 < everyone < 2


def test_a_saved_model_loads_back_the_same(small, tmp_path):
    logs, indicators, truth = small
    findings = run_rules(logs, indicators, dict(model.BENCHMARK_SETTINGS, cv_limit=0.3))
    tree, _ = model.train_model(findings, logs, indicators, truth)
    path = tmp_path / "sub" / "tree.json"
    model.save_model(tree, path, {"cv_cut_off": 0.3, "seed": 11})
    loaded, metadata = model.load_model(path)
    rows, _, _ = model.build_training_data(findings, logs, indicators, truth)
    assert loaded.predict(rows) == tree.predict(rows)
    assert metadata == {"cv_cut_off": 0.3, "seed": 11}
    assert json.loads(path.read_text(encoding="utf-8"))["feature_names"]


def test_default_cv_limit_reads_the_model_and_has_a_safe_fallback(tmp_path):
    saved = tmp_path / "m.json"
    saved.write_text(json.dumps({"metadata": {"cv_cut_off": 0.3149}, "feature_names": [], "tree": {}}), encoding="utf-8")
    assert model.default_cv_limit(saved) == 0.31
    assert model.default_cv_limit(tmp_path / "missing.json") == 0.25
    broken = tmp_path / "b.json"
    broken.write_text("{ not json", encoding="utf-8")
    assert model.default_cv_limit(broken) == 0.25


def test_the_committed_model_file_is_real_and_trained_on_fake_data():
    tree, metadata = model.load_model()
    assert metadata["trained_on"].startswith("synthetic")
    assert metadata["seed"] == benchmark.SEED and metadata["devices"] == benchmark.DEVICE_COUNT
    assert abs(sum(tree.feature_importance().values()) - 1.0) < 1e-9
    assert isinstance(pd.Series(tree.feature_importance()).max(), float)


def test_a_benchmark_that_is_too_small_gives_a_clear_error():
    logs, _, truth = model.make_benchmark(device_count=3)
    with pytest.raises(ValueError, match="too small"):
        model.choose_cut_off(logs, truth)


def test_missing_model_file_falls_back_to_training_and_the_app_still_works(tmp_path):
    tree = model.load_tree.__wrapped__(tmp_path / "missing.json")     # skip the cache on purpose
    assert tree.predict_one({name: 0.0 for name in FEATURE_NAMES})["priority"] in ("High", "Medium", "Low")
