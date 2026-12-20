"""Device-split offline evaluation: Baseline (Rule-Based) vs. Decision Tree + CV + TI.

Reads gitignored benchmark CSVs from data/benchmark/ and writes genuine, reproducible
Before-vs-After metrics to data/eval_results.json (zero fabricated numbers).
"""
import json
from pathlib import Path
import sys
import time
import tracemalloc

import pandas as pd

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from dns_monitor.beaconing import compute_group_cv_map, detect_beaconing
from dns_monitor.decision_tree import CARTDecisionTree, CONFIDENCE_TO_NUM, FEATURE_NAMES
from dns_monitor.frequency import detect_frequency
from dns_monitor.loaders import load_indicators, load_logs
from dns_monitor.matching import match_indicators
from dns_monitor.subdomains import detect_many_subdomains

BENCHMARK_DIR = ROOT_DIR / "data" / "benchmark"
EVAL_OUTPUT_PATH = ROOT_DIR / "data" / "eval_results.json"


def _build_entity_feature_frame(logs_subset, indicators, truth_subset, findings_df):
    """Build the 7 CART feature signals for every labelled (client_ip, entity_domain)."""
    cv_map = compute_group_cv_map(logs_subset)
    conf_lookup = {
        str(row["clean_indicator"]): CONFIDENCE_TO_NUM.get(str(row["confidence"]), 2.0)
        for _, row in indicators.iterrows()
    }

    exact_pairs = {}
    suffix_pairs = {}
    sub_counts = {}
    freq_counts = {}

    if not findings_df.empty:
        for _, row in findings_df.iterrows():
            key = (str(row["client_ip"]), str(row["domain"]))
            method = str(row["method"])
            if method == "exact":
                exact_pairs[key] = conf_lookup.get(str(row["indicator"]), 2.0)
            elif method == "suffix":
                suffix_pairs[key] = conf_lookup.get(str(row["indicator"]), 2.0)
            elif method == "many_subdomains":
                sub_counts[key] = max(sub_counts.get(key, 0.0), float(row["count"]))
            elif method == "frequency":
                freq_counts[key] = max(freq_counts.get(key, 0.0), float(row["count"]))

    # Pre-aggregate query counts and NXDOMAIN ratio per (client_ip, clean_domain) and parent
    domain_stats = {}
    for (ip, dom), grp in logs_subset.groupby(["client_ip", "clean_domain"]):
        domain_stats[(ip, dom)] = (
            float(len(grp)),
            float((grp["response_code"] == "NXDOMAIN").mean()),
        )

    parent_stats = {}
    if not logs_subset.empty:
        from dns_monitor.subdomains import parent_domain

        with_parent = logs_subset.assign(_parent=logs_subset["clean_domain"].map(parent_domain))
        with_parent = with_parent.dropna(subset=["_parent"])
        for (ip, parent), grp in with_parent.groupby(["client_ip", "_parent"]):
            parent_stats[(ip, parent)] = (
                float(grp["clean_domain"].nunique()),
                float((grp["response_code"] == "NXDOMAIN").mean()),
            )

    rows = []
    for _, gt in truth_subset.iterrows():
        key = (str(gt["client_ip"]), str(gt["entity_domain"]))
        is_exact = 1.0 if key in exact_pairs else 0.0
        is_suffix = 1.0 if key in suffix_pairs else 0.0
        ind_conf = exact_pairs.get(key, suffix_pairs.get(key, 0.0))

        rep_cnt, dom_nx = domain_stats.get(key, (freq_counts.get(key, 0.0), 0.0))
        p_subs, p_nx = parent_stats.get(key, (0.0, 0.0))
        distinct_subs = max(sub_counts.get(key, 0.0), p_subs)
        nx_ratio = p_nx if distinct_subs >= 5 and p_subs >= 5 else dom_nx
        cv_val = float(cv_map.get(key, 1.0))

        rows.append(
            {
                "exact_match": is_exact,
                "suffix_match": is_suffix,
                "repeated_count": rep_cnt,
                "distinct_subdomains": distinct_subs,
                "inter_arrival_cv": cv_val,
                "indicator_confidence": ind_conf,
                "nxdomain_ratio": nx_ratio,
            }
        )

    return pd.DataFrame(rows, columns=FEATURE_NAMES)


def _compute_binary_metrics(y_true, y_pred, elapsed_s, peak_mb):
    """Compute confusion matrix and standard detection metrics."""
    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 1)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 1)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 0)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 0)

    total = tp + fp + tn + fn
    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0

    return {
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn,
        "Accuracy": round(accuracy, 4),
        "Precision": round(precision, 4),
        "Recall": round(recall, 4),
        "F1": round(f1, 4),
        "FPR": round(fpr, 4),
        "FNR": round(fnr, 4),
        "Detection Rate": round(recall, 4),
        "Processing Time (s)": round(elapsed_s, 4),
        "Peak Memory (MB)": round(peak_mb, 2),
    }


def run_evaluation(benchmark_dir=BENCHMARK_DIR, output_path=EVAL_OUTPUT_PATH):
    """Run device-split evaluation and write genuine Before-vs-After metrics to JSON."""
    b_dir = Path(benchmark_dir)
    logs, _ = load_logs(b_dir / "synthetic_dns_50k.csv")
    indicators, _ = load_indicators(b_dir / "indicators_ti.csv")
    truth = pd.read_csv(b_dir / "ground_truth.csv")

    # Strict device-level split (70% train devices, 30% unseen test devices)
    devices = sorted(truth["client_ip"].unique())
    split_idx = int(len(devices) * 0.70)
    train_devices = set(devices[:split_idx])
    test_devices = set(devices[split_idx:])
    assert train_devices.isdisjoint(test_devices)

    train_logs = logs[logs["client_ip"].isin(train_devices)].reset_index(drop=True)
    test_logs = logs[logs["client_ip"].isin(test_devices)].reset_index(drop=True)
    train_truth = truth[truth["client_ip"].isin(train_devices)].reset_index(drop=True)
    test_truth = truth[truth["client_ip"].isin(test_devices)].reset_index(drop=True)
    y_test_bin = [int(v) for v in test_truth["is_malicious"]]

    # --- 1. Baseline (Old Rule-Based: exact + suffix + frequency + many_subdomains) ---
    tracemalloc.start()
    t0 = time.perf_counter()
    base_ind = match_indicators(test_logs, indicators, use_suffix=True)
    base_freq = detect_frequency(test_logs, threshold=5, window_minutes=1)
    base_sub = detect_many_subdomains(test_logs, threshold=5, window_minutes=1)
    base_non_empty = [df for df in (base_ind, base_freq, base_sub) if not df.empty]
    base_findings = (
        pd.concat(base_non_empty, ignore_index=True) if base_non_empty else base_ind
    )
    flagged_baseline = set(zip(base_findings["client_ip"], base_findings["domain"]))
    y_pred_baseline = [
        1 if (str(r["client_ip"]), str(r["entity_domain"])) in flagged_baseline else 0
        for _, r in test_truth.iterrows()
    ]
    base_elapsed = time.perf_counter() - t0
    _, base_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    before_metrics = _compute_binary_metrics(
        y_test_bin, y_pred_baseline, base_elapsed, base_peak / (1024 * 1024)
    )

    # --- 2. Train pure-Python CART Decision Tree strictly on train devices ---
    tr_ind = match_indicators(train_logs, indicators, use_suffix=True)
    tr_freq = detect_frequency(train_logs, threshold=5, window_minutes=1)
    tr_sub = detect_many_subdomains(train_logs, threshold=5, window_minutes=1)
    tr_bcn = detect_beaconing(train_logs, min_queries=5, cv_threshold=0.25)
    tr_non_empty = [df for df in (tr_ind, tr_freq, tr_sub, tr_bcn) if not df.empty]
    tr_findings = pd.concat(tr_non_empty, ignore_index=True) if tr_non_empty else tr_ind

    X_train = _build_entity_feature_frame(train_logs, indicators, train_truth, tr_findings)
    y_train_prio = list(train_truth["expected_priority"])
    tree = CARTDecisionTree(max_depth=4, min_samples_split=2).fit(X_train, y_train_prio)

    # --- 3. Evaluate New (Decision Tree + CV + Threat Intel) on unseen test devices ---
    tracemalloc.start()
    t1 = time.perf_counter()
    new_ind = match_indicators(test_logs, indicators, use_suffix=True)
    new_freq = detect_frequency(test_logs, threshold=5, window_minutes=1)
    new_sub = detect_many_subdomains(test_logs, threshold=5, window_minutes=1)
    new_bcn = detect_beaconing(test_logs, min_queries=5, cv_threshold=0.25)
    new_non_empty = [df for df in (new_ind, new_freq, new_sub, new_bcn) if not df.empty]
    new_findings = (
        pd.concat(new_non_empty, ignore_index=True) if new_non_empty else new_ind
    )
    X_test = _build_entity_feature_frame(test_logs, indicators, test_truth, new_findings)
    pred_priorities = tree.predict(X_test)
    y_pred_new = [1 if prio in ("High", "Medium") else 0 for prio in pred_priorities]
    new_elapsed = time.perf_counter() - t1
    _, new_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    after_metrics = _compute_binary_metrics(
        y_test_bin, y_pred_new, new_elapsed, new_peak / (1024 * 1024)
    )

    payload = {
        "before": before_metrics,
        "after": after_metrics,
        "metadata": {
            "total_dns_rows": int(len(logs)),
            "train_devices": len(train_devices),
            "test_devices": len(test_devices),
            "train_entities": int(len(train_truth)),
            "test_entities": int(len(test_truth)),
            "split_method": "device_level_client_ip_70_30",
            "model": "Pure-Python CART Decision Tree (Gini, max_depth=4) + CV Beaconing + Threat Intel",
        },
    }

    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


if __name__ == "__main__":
    results = run_evaluation()
    print(json.dumps(results, indent=2))
