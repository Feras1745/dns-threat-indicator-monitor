"""Honest evaluation of the decision tree and the random forest against the fixed-rules baseline.

How the test works, in plain steps:
  1. The 120 benchmark devices are shuffled with a seed and split 70% train / 30% test.
     The test devices are never seen during training or when the CV cut-off is chosen.
  2. The CV cut-off is picked on the training devices only.
  3. The detection rules (exact, suffix, frequency, many_subdomains, beaconing) run on the logs.
     The tree and the forest are trained on the findings of the training devices.
  4. The test devices are scored three ways: fixed rules, tree plus safety floor, forest plus
     safety floor.
  5. Each (device, domain) pair is one "entity". An entity is alerted when its highest priority is
     High or Medium. The ground truth says if it really is malicious. That gives TP, FP, TN and FN.
  6. Steps 1 to 5 repeat with several seeds, and the results are shown as mean +- standard deviation.
"""
import json
import random
import time
import tracemalloc
from datetime import date
from pathlib import Path
from statistics import mean, stdev

import pandas as pd

from dns_monitor import benchmark
from dns_monitor.decision_tree import FEATURE_NAMES, PLAIN_NAMES, CARTDecisionTree
from dns_monitor.matching import PRIORITY_ORDER
from dns_monitor.model import (BENCHMARK_SETTINGS, TREE_DEPTH, build_training_data, choose_cut_off,
                               train_forest)
from dns_monitor.pipeline import ENGINE_FOREST, ENGINE_RULES, ENGINE_TREE, run_rules, set_priority

RESULTS_PATH = Path(__file__).resolve().parent.parent / "data" / "eval_results.json"
DEFAULT_SEEDS = (1, 2, 3, 4, 5)
TEST_SHARE = 0.30
ALERT_LEVELS = ("High", "Medium")
# old = fixed rules, new = decision tree, forest = random forest
METHODS = {"old": "Fixed rules", "new": "Decision tree + safety floor", "forest": "Random forest + safety floor"}
METRIC_NAMES = ["accuracy", "precision", "recall", "f1", "false_positive_rate", "false_negative_rate"]


def confusion_metrics(actual, predicted):
    """Return TP, FP, TN, FN and the six metrics from two lists of 0/1 flags.

    A metric with an empty denominator is 0.0, never an error.
    """
    if len(actual) != len(predicted):
        raise ValueError("actual and predicted must be the same length.")
    tp = sum(1 for a, p in zip(actual, predicted) if a == 1 and p == 1)
    fp = sum(1 for a, p in zip(actual, predicted) if a == 0 and p == 1)
    tn = sum(1 for a, p in zip(actual, predicted) if a == 0 and p == 0)
    fn = sum(1 for a, p in zip(actual, predicted) if a == 1 and p == 0)

    def ratio(top, bottom):
        return top / bottom if bottom else 0.0

    precision = ratio(tp, tp + fp)
    recall = ratio(tp, tp + fn)
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "accuracy": ratio(tp + tn, tp + fp + tn + fn),
        "precision": precision,
        "recall": recall,
        "f1": ratio(2 * precision * recall, precision + recall),
        "false_positive_rate": ratio(fp, fp + tn),
        "false_negative_rate": ratio(fn, fn + tp),
    }


def split_devices(devices, seed, test_share=TEST_SHARE):
    """Shuffle the devices with the seed. Return (train devices, test devices)."""
    if not 0 < test_share < 1:
        raise ValueError("test_share must be between 0 and 1.")
    ordered = sorted(devices)
    random.Random(seed).shuffle(ordered)
    cut = max(1, int(round(len(ordered) * test_share)))
    return set(ordered[cut:]), set(ordered[:cut])


def entity_alerts(findings, truth):
    """Return a table with one row per truth entity and whether the findings alerted on it.

    findings must have a 'priority' column. An entity with no finding is not alerted.
    """
    best = {}
    for ip, domain, priority in zip(findings["client_ip"], findings["domain"], findings["priority"]):
        key = (ip, domain)
        if key not in best or PRIORITY_ORDER[priority] < PRIORITY_ORDER[best[key]]:
            best[key] = priority
    table = truth.copy()
    table["alerted"] = [1 if best.get((ip, domain)) in ALERT_LEVELS else 0
                        for ip, domain in zip(table["client_ip"], table["entity_domain"])]
    return table


def _scenario_counts(table):
    """Return {scenario: [entities, alerted]} for one scored truth table."""
    counts = {}
    for scenario, group in table.groupby("scenario"):
        counts[scenario] = [len(group), int(group["alerted"].sum())]
    return counts


def evaluate_split(logs, indicators, truth, seed, test_share=TEST_SHARE):
    """Run one train/test split. Returns results for the fixed rules, the tree and the forest."""
    train_devices, test_devices = split_devices(truth["client_ip"].unique(), seed, test_share)

    cut_off, cut_f1 = choose_cut_off(logs, truth, devices=train_devices)
    findings = run_rules(logs, indicators, dict(BENCHMARK_SETTINGS, cv_limit=cut_off))
    train_findings = findings[findings["client_ip"].isin(train_devices)].reset_index(drop=True)
    test_findings = findings[findings["client_ip"].isin(test_devices)].reset_index(drop=True)

    rows, labels, _ = build_training_data(train_findings, logs, indicators, truth)
    tree = CARTDecisionTree(max_depth=TREE_DEPTH).fit(rows, labels)
    forest = train_forest(rows, labels)

    test_truth = truth[truth["client_ip"].isin(test_devices)]
    known = set(zip(test_truth["client_ip"], test_truth["entity_domain"]))
    unlabelled = sum(1 for key in zip(test_findings["client_ip"], test_findings["domain"]) if key not in known)

    started = time.perf_counter()
    tree_scored = set_priority(test_findings, logs, indicators, ENGINE_TREE, tree=tree)
    scoring_seconds = time.perf_counter() - started
    started = time.perf_counter()
    forest_scored = set_priority(test_findings, logs, indicators, ENGINE_FOREST, forest=forest)
    forest_seconds = time.perf_counter() - started
    rules_scored = set_priority(test_findings, logs, indicators, ENGINE_RULES)

    results = {"seed": seed, "cut_off": cut_off, "cut_off_f1": cut_f1,
               "train_devices": len(train_devices), "test_devices": len(test_devices),
               "test_findings": len(test_findings), "unlabelled_findings": unlabelled,
               "scoring_seconds_per_finding": scoring_seconds / len(test_findings) if len(test_findings) else 0.0,
               "forest_seconds_per_finding": forest_seconds / len(test_findings) if len(test_findings) else 0.0,
               "importance": tree.feature_importance(), "forest_importance": forest.feature_importance()}
    for name, scored in (("old", rules_scored), ("new", tree_scored), ("forest", forest_scored)):
        table = entity_alerts(scored, test_truth)
        results[name] = confusion_metrics(list(table["is_malicious"]), list(table["alerted"]))
        results[name]["scenarios"] = _scenario_counts(table)
        results[name]["alert_findings"] = int(scored["priority"].isin(ALERT_LEVELS).sum())
        results[name]["alert_entities"] = int(table["alerted"].sum())
    return results


def _summary(values):
    """Return {mean, std} of a list. Standard deviation is 0.0 for a single value."""
    return {"mean": mean(values), "std": stdev(values) if len(values) > 1 else 0.0}


def measure_performance(logs, indicators, truth, cut_off):
    """Time one full run (rules + random forest scoring) and measure its memory in a separate pass.

    The forest, the app's default, is trained on all devices first, then it is not part of the timing.
    CPU time is the processor time of this program. Wall time is the real clock time.
    Memory is measured separately because tracing memory makes the code run slower.
    """
    settings = dict(BENCHMARK_SETTINGS, cv_limit=cut_off)
    rows, labels, _ = build_training_data(run_rules(logs, indicators, settings), logs, indicators, truth)
    forest = train_forest(rows, labels)

    cpu_start, wall_start = time.process_time(), time.perf_counter()
    findings = run_rules(logs, indicators, settings)
    rules_wall = time.perf_counter() - wall_start
    set_priority(findings, logs, indicators, ENGINE_FOREST, forest=forest)
    cpu_seconds = time.process_time() - cpu_start
    wall_seconds = time.perf_counter() - wall_start

    forest._seen.clear()        # so the memory run does the same work again
    tracemalloc.start()
    scored = run_rules(logs, indicators, settings)
    set_priority(scored, logs, indicators, ENGINE_FOREST, forest=forest)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {"dns_rows": int(len(logs)), "findings": int(len(findings)),
            "cpu_seconds": cpu_seconds, "wall_seconds": wall_seconds,
            "rules_wall_seconds": rules_wall,
            "rows_per_second": len(logs) / wall_seconds if wall_seconds else 0.0,
            "peak_memory_mb": peak / (1024 * 1024)}


def evaluate(logs, indicators, truth, seeds=DEFAULT_SEEDS, test_share=TEST_SHARE, benchmark_seed=benchmark.SEED):
    """Run every split and return one JSON-friendly result dictionary."""
    splits = [evaluate_split(logs, indicators, truth, seed, test_share) for seed in seeds]

    overall = {}
    for name in METHODS:
        overall[name] = {metric: _summary([split[name][metric] for split in splits]) for metric in METRIC_NAMES}
        for count in ("tp", "fp", "tn", "fn", "alert_findings", "alert_entities"):
            overall[name][count] = _summary([split[name][count] for split in splits])

    scenarios = {}
    for scenario in benchmark.SCENARIOS:
        entry = {"malicious": benchmark.SCENARIOS[scenario][0]}
        for name in METHODS:
            total = sum(split[name]["scenarios"].get(scenario, [0, 0])[0] for split in splits)
            alerted = sum(split[name]["scenarios"].get(scenario, [0, 0])[1] for split in splits)
            entry["entities"] = total
            entry[name + "_alerted"] = alerted
            entry[name + "_rate"] = alerted / total if total else 0.0
        scenarios[scenario] = entry

    importance = {feature: mean(split["importance"][feature] for split in splits) for feature in FEATURE_NAMES}
    forest_importance = {feature: mean(split["forest_importance"][feature] for split in splits)
                         for feature in FEATURE_NAMES}
    cut_offs = [split["cut_off"] for split in splits]
    performance = measure_performance(logs, indicators, truth, mean(cut_offs))
    performance["scoring_ms_per_finding"] = 1000 * mean(s["forest_seconds_per_finding"] for s in splits)
    performance["tree_scoring_ms_per_finding"] = 1000 * mean(s["scoring_seconds_per_finding"] for s in splits)

    return {
        "metadata": {
            "generated_on": date.today().isoformat(),
            "data": "synthetic benchmark (fake data only)",
            "benchmark_seed": benchmark_seed,
            "split_seeds": list(seeds),
            "test_share": test_share,
            "devices": int(truth["client_ip"].nunique()),
            "dns_rows": int(len(logs)),
            "entities": int(len(truth)),
            "malicious_entities": int(truth["is_malicious"].sum()),
            "unlabelled_findings": sum(split["unlabelled_findings"] for split in splits),
            "cv_cut_off_mean": mean(cut_offs),
            "cv_cut_off_std": stdev(cut_offs) if len(cut_offs) > 1 else 0.0,
        },
        "overall": overall,
        "per_scenario": scenarios,
        "feature_importance": importance,
        "forest_feature_importance": forest_importance,
        "performance": performance,
    }


def load_results(path=RESULTS_PATH):
    """Return the saved evaluation results, or None when the file does not exist yet."""
    target = Path(path)
    return json.loads(target.read_text(encoding="utf-8")) if target.exists() else None


def save_results(results, path=RESULTS_PATH):
    """Write the results as readable JSON."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")


def run_default_evaluation(seeds=DEFAULT_SEEDS, benchmark_seed=benchmark.SEED, device_count=benchmark.DEVICE_COUNT):
    """Make a fresh benchmark in a temp folder and evaluate it."""
    from dns_monitor.model import make_benchmark
    logs, indicators, truth = make_benchmark(benchmark_seed, device_count)
    return evaluate(logs, indicators, truth, seeds=seeds, benchmark_seed=benchmark_seed)


# ----------------------------------------------------------------------------- tables for the dashboard
METRIC_LABELS = {"accuracy": "Accuracy", "precision": "Precision", "recall": "Recall (detection rate)",
                 "f1": "F1 score", "false_positive_rate": "False positive rate",
                 "false_negative_rate": "False negative rate"}
SCENARIO_LABELS = {
    "normal_browsing": "Normal browsing", "near_miss_benign": "Look-alike names (harmless)",
    "benign_periodic_poll": "Timer-based polling (harmless)", "harmless_cdn_subdomains": "CDN subdomains (harmless)",
    "harmless_updater_burst": "Updater burst (harmless)", "benign_mistyped_names": "Mistyped names (harmless)",
    "slow_robotic_beaconing": "Beaconing (attack)", "dns_tunneling": "DNS tunnelling (attack)",
    "exact_indicator_hit": "Exact indicator hit (attack)", "suffix_indicator_hit": "Suffix indicator hit (attack)",
}


def _percent(entry):
    return f"{100 * entry['mean']:.1f}% +- {100 * entry['std']:.1f}"


def overall_table(results):
    """Return the metrics of the three methods as a table of text."""
    rows = []
    for metric, label in METRIC_LABELS.items():
        rows.append({"Metric": label, **{title: _percent(results["overall"][name][metric])
                                         for name, title in METHODS.items()}})
    for count, label in (("tp", "True positives (TP)"), ("fp", "False positives (FP)"),
                         ("tn", "True negatives (TN)"), ("fn", "False negatives (FN)"),
                         ("alert_entities", "Device and domain pairs warned about")):
        rows.append({"Metric": label + ", average per split",
                     **{title: f"{results['overall'][name][count]['mean']:.1f}" for name, title in METHODS.items()}})
    return pd.DataFrame(rows)


def scenario_table(results):
    """Return, per scenario, how often each method raised an alert (a High or Medium priority)."""
    rows = []
    for scenario, entry in results["per_scenario"].items():
        rows.append({"Scenario": SCENARIO_LABELS.get(scenario, scenario),
                     "Should warn?": "Yes" if entry["malicious"] else "No",
                     "Cases tested": entry["entities"],
                     "Fixed rules warned": f"{100 * entry['old_rate']:.0f}%",
                     "Decision tree warned": f"{100 * entry['new_rate']:.0f}%",
                     "Random forest warned": f"{100 * entry['forest_rate']:.0f}%"})
    return pd.DataFrame(rows)


def importance_table(results):
    """Return the signals sorted from most to least used, for the tree and for the forest."""
    tree, forest = results["feature_importance"], results["forest_feature_importance"]
    names = sorted(forest, key=lambda name: -forest[name])
    return pd.DataFrame({"Signal": [PLAIN_NAMES.get(name, name) for name in names],
                         "Decision tree": [tree[name] for name in names],
                         "Random forest": [forest[name] for name in names]})


def performance_table(results):
    """Return CPU time, response time, throughput and memory as a table of text."""
    perf = results["performance"]
    return pd.DataFrame([
        {"Measure": "DNS rows processed", "Value": f"{perf['dns_rows']:,}"},
        {"Measure": "CPU time for the full run", "Value": f"{perf['cpu_seconds']:.2f} s"},
        {"Measure": "Real time for the full run", "Value": f"{perf['wall_seconds']:.2f} s"},
        {"Measure": "Speed", "Value": f"{perf['rows_per_second']:,.0f} rows per second"},
        {"Measure": "Time to explain and score one finding", "Value": f"{perf['scoring_ms_per_finding']:.1f} ms"},
        {"Measure": "Most extra memory used", "Value": f"{perf['peak_memory_mb']:.1f} MB"},
    ])
