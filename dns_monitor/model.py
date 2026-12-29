"""Training, saving and loading the two models for the level: a decision tree and a random forest.

They are trained from labelled findings, not typed in by hand. The labels come from the
synthetic benchmark's ground truth file (see benchmark.py). The findings come from
pipeline.run_rules(), which is the same function the dashboard uses, so the models are trained
on exactly what they will be asked to score.
"""
import json
import tempfile
from datetime import date
from functools import lru_cache
from pathlib import Path

import pandas as pd

from dns_monitor import benchmark
from dns_monitor.beaconing import choose_cv_threshold, compute_group_cv_map
from dns_monitor.decision_tree import FEATURE_NAMES, CARTDecisionTree, extract_finding_features
from dns_monitor.loaders import load_indicators, load_logs
from dns_monitor.pipeline import run_rules
from dns_monitor.random_forest import RandomForest

MODEL_PATH = Path(__file__).resolve().parent.parent / "data" / "model" / "decision_tree.json"
TREE_DEPTH = 4

# The forest uses the same depth as the tree, so the comparison is fair. Each question looks at
# 3 of the 7 clues (about the square root of 7, the usual choice for a random forest).
FOREST_PATH = MODEL_PATH.with_name("level_forest.json")
FOREST_TREES = 101
FOREST_CLUES = 3
FOREST_SEED = 42

# The rule settings used when the benchmark is analysed. They match the dashboard defaults.
BENCHMARK_SETTINGS = {"use_suffix": True, "repeats": 5, "subdomains": 5, "minutes": 1}


def load_benchmark_folder(folder):
    """Read synthetic_dns.csv, indicators_ti.csv and ground_truth.csv through the app's own loaders."""
    folder = Path(folder)
    logs, log_errors = load_logs(folder / "synthetic_dns.csv")
    indicators, indicator_errors = load_indicators(folder / "indicators_ti.csv")
    if len(log_errors) or len(indicator_errors):
        raise ValueError("The benchmark files should have no bad rows, but some were found.")
    truth = pd.read_csv(folder / "ground_truth.csv", dtype={"is_malicious": int})
    return logs, indicators, truth


def make_benchmark(seed=benchmark.SEED, device_count=benchmark.DEVICE_COUNT, noise=None, folder=None):
    """Write a fresh benchmark and return (logs, indicators, truth). Uses a temp folder by default."""
    if folder is None:
        with tempfile.TemporaryDirectory() as temp:
            benchmark.write_benchmark(temp, seed, device_count, noise)
            return load_benchmark_folder(temp)
    benchmark.write_benchmark(folder, seed, device_count, noise)
    return load_benchmark_folder(folder)


def label_findings(findings, truth):
    """Return the expected priority for each finding, or None when the finding has no label.

    A finding is matched to the truth table by (client_ip, domain).
    """
    lookup = {(row.client_ip, row.entity_domain): row.expected_priority
              for row in truth.itertuples(index=False)}
    return [lookup.get((ip, domain)) for ip, domain in zip(findings["client_ip"], findings["domain"])]


def build_training_data(findings, logs, indicators, truth):
    """Return (feature rows, labels). Findings without a label are left out and counted."""
    labels = label_findings(findings, truth)
    keep = [index for index, label in enumerate(labels) if label is not None]
    if not keep:
        raise ValueError("None of the findings has a label in the ground truth.")
    features = extract_finding_features(findings, logs, indicators=indicators)
    rows = features.iloc[keep].to_dict(orient="records")
    return rows, [labels[index] for index in keep], len(labels) - len(keep)


def choose_cut_off(logs, truth, devices=None):
    """Pick the CV cut-off with the best F1 score on the training devices. Returns (cut_off, f1).

    Only entities with at least five queries can be beacons, so only those are used.
    A group is a beacon when the ground truth says its scenario is slow_robotic_beaconing.
    """
    scenario = {(row.client_ip, row.entity_domain): row.scenario
                for row in truth.itertuples(index=False)}
    values, flags = [], []
    for (ip, domain), cv in compute_group_cv_map(logs).items():
        if devices is not None and ip not in devices:
            continue
        values.append(cv)
        flags.append(1 if scenario.get((ip, domain)) == "slow_robotic_beaconing" else 0)
    try:
        return choose_cv_threshold(values, flags)
    except ValueError as error:
        raise ValueError("The benchmark is too small to choose a CV limit: it has no beacon among "
                         "the chosen devices. Use at least 30 devices.") from error


def train_model(findings, logs, indicators, truth, max_depth=TREE_DEPTH):
    """Fit the tree on labelled findings. Returns (tree, number of training rows)."""
    rows, labels, _ = build_training_data(findings, logs, indicators, truth)
    tree = CARTDecisionTree(max_depth=max_depth).fit(rows, labels)
    return tree, len(rows)


def train_forest(rows, labels):
    """Fit the random forest on the same labelled findings as the tree."""
    forest = RandomForest(FEATURE_NAMES, FOREST_TREES, FOREST_CLUES, TREE_DEPTH,
                          min_samples_leaf=1, seed=FOREST_SEED)
    return forest.fit(rows, labels)


def save_forest(forest, path, metadata):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {"metadata": metadata, "forest": forest.to_dict()}
    target.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")


@lru_cache(maxsize=1)
def load_forest(path=FOREST_PATH):
    """Return the forest the app uses. If the file is missing, it is trained again."""
    if Path(path).exists():
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        return RandomForest.from_dict(payload["forest"])
    return train_default_models()[1]


def save_model(tree, path, metadata):
    """Write the tree and its facts (seed, devices, CV cut-off, date) as readable JSON."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {"metadata": metadata, "feature_names": FEATURE_NAMES, "tree": tree.to_dict()}
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def load_model(path=MODEL_PATH):
    """Return (tree, metadata) from a saved model file."""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    return CARTDecisionTree.from_dict(payload["tree"]), payload["metadata"]


def train_default_models(seed=benchmark.SEED, device_count=benchmark.DEVICE_COUNT):
    """Train both on the whole benchmark. Returns (tree, forest, metadata)."""
    logs, indicators, truth = make_benchmark(seed, device_count)
    cut_off, f1 = choose_cut_off(logs, truth)
    settings = dict(BENCHMARK_SETTINGS, cv_limit=cut_off)
    findings = run_rules(logs, indicators, settings)
    rows, labels, _ = build_training_data(findings, logs, indicators, truth)
    tree = CARTDecisionTree(max_depth=TREE_DEPTH).fit(rows, labels)
    forest = train_forest(rows, labels)
    trained_on = len(rows)
    metadata = {
        "trained_on": "synthetic benchmark (fake data only)",
        "seed": seed,
        "devices": device_count,
        "dns_rows": int(len(logs)),
        "training_findings": trained_on,
        "tree_depth": TREE_DEPTH,
        "cv_cut_off": round(cut_off, 4),
        "cv_cut_off_f1": round(f1, 4),
        "trained_on_date": date.today().isoformat(),
    }
    return tree, forest, metadata


@lru_cache(maxsize=1)
def load_tree(path=MODEL_PATH):
    """Return the tree the app uses.

    The saved file is the normal source. If it is missing, the tree is trained again from
    the benchmark, so the app still starts. The result is kept, so it is read only once.
    """
    if Path(path).exists():
        return load_model(path)[0]
    return train_default_models()[0]


def default_cv_limit(path=MODEL_PATH, fallback=0.25):
    """The CV limit the dashboard starts with: the cut-off chosen when the tree was trained.

    Using the same value for training and for the dashboard keeps the tree looking at the
    same kind of findings that it learned from. The analyst can still change it.
    """
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        return round(float(payload["metadata"]["cv_cut_off"]), 2)
    except (OSError, KeyError, ValueError, TypeError):
        return fallback
