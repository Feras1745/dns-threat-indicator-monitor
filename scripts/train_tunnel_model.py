"""Train the tunnelling detector, compare it with simpler methods and save the results.

Run:  python scripts/train_tunnel_model.py

Step 1 (development data, seed 42): five splits by device, 70% to learn and 30% to test.
        This is where the clues are chosen.
Step 2 (final test, seed 2029): train on all the development data, then test once on data
        that played no part in any choice.
Step 3: the same model on the project's original benchmark, which was not made for it.

All data is made up. Every number written to data/tunnel_results.json comes from this run.
"""
import json
import random
import sys
from datetime import date
from pathlib import Path
from statistics import mean

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dns_monitor import tunnel_data, tunnelling  # noqa: E402
from dns_monitor.model import make_benchmark  # noqa: E402
from dns_monitor.subdomains import detect_many_subdomains  # noqa: E402

SPLIT_SEEDS = [1, 2, 3, 4, 5]
TRAIN_SHARE = 0.7
MIN_GAIN = 0.01        # an extra clue is kept only if F1 rises by at least this much
RESULTS_PATH = ROOT / "data" / "tunnel_results.json"
FEATURE_SETS = {
    "tree_3_clues": tunnelling.MAIN_CLUES,
    "tree_3_plus_total": tunnelling.MAIN_CLUES + ["total_characters"],
    "tree_3_plus_timing": tunnelling.MAIN_CLUES + ["timing_cv"],
    "tree_all_5": tunnelling.MAIN_CLUES + tunnelling.EXTRA_CLUES,
}


def load(seed):
    """Return (groups with labels, pairs the old rule flags, truth)."""
    log_rows, truth = tunnel_data.generate(seed)
    logs = tunnel_data.as_log_table(log_rows)
    groups = tunnelling.measure_groups(logs)
    labels = {(ip, parent): (scenario, attack) for ip, parent, scenario, attack in truth}
    groups["scenario"] = [labels[(ip, p)][0] for ip, p in zip(groups["client_ip"], groups["parent"])]
    groups["attack"] = [labels[(ip, p)][1] for ip, p in zip(groups["client_ip"], groups["parent"])]
    return groups, old_rule_pairs(logs), logs


def old_rule_pairs(logs):
    """The device and domain pairs that the existing many_subdomains rule flags."""
    found = detect_many_subdomains(logs, threshold=5, window_minutes=1)
    return set(zip(found["client_ip"], found["domain"]))


def old_rule_flags(groups, pairs):
    return [(ip, parent) in pairs for ip, parent in zip(groups["client_ip"], groups["parent"])]


def scores(groups, flags, old_flags):
    """Precision, recall, F1 and false alarms for one method on one set of groups."""
    attack = list(groups["attack"])
    tp = sum(f and a for f, a in zip(flags, attack))
    fp = sum(f and not a for f, a in zip(flags, attack))
    fn = sum((not f) and a for f, a in zip(flags, attack))
    safe = len(attack) - sum(attack)
    extra = sum(f and not old and not a for f, old, a in zip(flags, old_flags, attack))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    by_scenario = {}
    for name in tunnel_data.SCENARIOS:
        chosen = [f for f, s in zip(flags, groups["scenario"]) if s == name]
        if chosen:
            by_scenario[name] = {"groups": len(chosen), "flagged": int(sum(chosen))}
    return {
        "precision": precision,
        "recall": recall,
        "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
        "false_alarms_per_100_safe": 100 * fp / safe if safe else 0.0,
        "extra_false_alarms_per_100_safe": 100 * extra / safe if safe else 0.0,
        "tp": int(tp), "fp": int(fp), "fn": int(fn), "safe_groups": int(safe),
        "scenarios": by_scenario,
    }


def best_daily_count(groups):
    """The fairest simple rule: the name count limit with the best F1 on training data."""
    old = [False] * len(groups)
    options = range(tunnelling.MIN_NAMES, 41)
    return max(options, key=lambda n: (scores(groups, list(groups["name_count"] >= n), old)["f1"], n))


def fit(groups, clues):
    rows = groups[clues].to_dict(orient="records")
    labels = [tunnelling.ATTACK if attack else tunnelling.NORMAL for attack in groups["attack"]]
    return tunnelling.train_tree(rows, labels, clues)


def ask(tree, groups):
    return [tunnelling.judge(tree, row)[0] for row in groups[tree.feature_names].to_dict("records")]


FOREST_SETTINGS = {      # (clues tried at each question, depth, smallest number of examples)
    "forest_1_clue_small": (1, 4, 5),
    "forest_2_clues_small": (2, 4, 5),
    "forest_1_clue_deep": (1, 8, 1),
    "forest_2_clues_deep": (2, 8, 1),
}
FRESH_SEED = 2030        # data made after the forest settings were fixed


def fit_forest(groups, clues, setting):
    rows = groups[clues].to_dict(orient="records")
    labels = [tunnelling.ATTACK if attack else tunnelling.NORMAL for attack in groups["attack"]]
    return tunnelling.train_forest(rows, labels, clues, *setting)


def ask_forest(forest, groups):
    return [tunnelling.vote(forest, row)[0]
            for row in groups[forest.feature_names].to_dict("records")]


def average(results):
    keys = ["precision", "recall", "f1", "false_alarms_per_100_safe", "extra_false_alarms_per_100_safe"]
    return {key: mean(result[key] for result in results) for key in keys}


def choose_clues(development):
    """Keep the three main clues unless a larger set is clearly better."""
    base = development["tree_3_clues"]["f1"]
    better = [name for name in FEATURE_SETS
              if name != "tree_3_clues" and development[name]["f1"] >= base + MIN_GAIN]
    return max(better, key=lambda name: development[name]["f1"]) if better else "tree_3_clues"


def importance(tree):
    return {tunnelling.CLUE_NAMES[k]: v for k, v in tree.feature_importance().items()}


def blind_spots(forest, names_per_day=30, trials=200):
    """Made-up tunnels with one fixed piece size: what share does the model flag?"""
    rng = random.Random(99)
    table = {}
    for alphabet_name, alphabet in (("hex", tunnel_data.HEX), ("base32", tunnel_data.BASE32)):
        row = {}
        for length in range(3, 61):       # 3 to 60 letters, every size
            hits = 0
            for _ in range(trials):
                parts = [tunnel_data._text(rng, alphabet, length, length) for _ in range(names_per_day)]
                values = {"name_count": float(names_per_day), "avg_length": float(length),
                          "avg_entropy": mean(map(tunnelling.entropy, parts))}
                hits += tunnelling.vote(forest, values)[0]
            row[str(length)] = round(100 * hits / trials)
        table[alphabet_name] = row
    return table


def main():
    groups, pairs, _ = load(tunnel_data.DEVELOPMENT_SEED)
    devices = sorted(set(groups["client_ip"]))
    collected = {}
    for seed in SPLIT_SEEDS:
        shuffled = devices[:]
        random.Random(seed).shuffle(shuffled)
        train_devices = set(shuffled[:int(len(shuffled) * TRAIN_SHARE)])
        train = groups[groups["client_ip"].isin(train_devices)]
        test = groups[~groups["client_ip"].isin(train_devices)]
        old = old_rule_flags(test, pairs)
        limit = best_daily_count(train)
        methods = {"old_rule": old, "daily_count": list(test["name_count"] >= limit)}
        for name, clues in FEATURE_SETS.items():
            methods[name] = ask(fit(train, clues), test)
        for name, setting in FOREST_SETTINGS.items():
            methods[name] = ask_forest(fit_forest(train, tunnelling.MAIN_CLUES, setting), test)
        for name, flags in methods.items():
            collected.setdefault(name, []).append(scores(test, flags, old))
    development = {name: average(results) for name, results in collected.items()}

    chosen = choose_clues(development)
    clues = FEATURE_SETS[chosen]
    tree = fit(groups, clues)
    forest_name = max(FOREST_SETTINGS, key=lambda name: development[name]["f1"])
    forest = fit_forest(groups, clues, FOREST_SETTINGS[forest_name])
    limit = best_daily_count(groups)

    final_groups, final_pairs, _ = load(tunnel_data.FINAL_TEST_SEED)
    old = old_rule_flags(final_groups, final_pairs)
    ai = ask_forest(forest, final_groups)
    final = {
        "old_rule": scores(final_groups, old, old),
        "daily_count": scores(final_groups, list(final_groups["name_count"] >= limit), old),
        "single_tree": scores(final_groups, ask(tree, final_groups), old),
        "ai_alone": scores(final_groups, ai, old),
        "app_old_rule_plus_ai": scores(final_groups, [a or o for a, o in zip(ai, old)], old),
    }

    fresh_groups, fresh_pairs, _ = load(FRESH_SEED)
    fresh_old = old_rule_flags(fresh_groups, fresh_pairs)
    fresh_forest = ask_forest(forest, fresh_groups)
    fresh = {
        "old_rule": scores(fresh_groups, fresh_old, fresh_old),
        "single_tree": scores(fresh_groups, ask(tree, fresh_groups), fresh_old),
        "ai_alone": scores(fresh_groups, fresh_forest, fresh_old),
        "app_old_rule_plus_ai": scores(
            fresh_groups, [a or o for a, o in zip(fresh_forest, fresh_old)], fresh_old),
    }

    # The original benchmark was written earlier for another purpose.
    logs, _, truth = make_benchmark()
    bench = tunnelling.measure_groups(logs)
    labels = {(r.client_ip, r.entity_domain): r.scenario for r in truth.itertuples(index=False)}
    bench_pairs = old_rule_pairs(logs)
    flags = ask_forest(forest, bench)
    original = {}
    for (ip, parent), flag in zip(zip(bench["client_ip"], bench["parent"]), flags):
        entry = original.setdefault(labels.get((ip, parent), "not_labelled"),
                                    {"groups": 0, "old_rule": 0, "ai": 0})
        entry["groups"] += 1
        entry["old_rule"] += int((ip, parent) in bench_pairs)
        entry["ai"] += int(flag)

    tunnelling.save_model(tree, tunnelling.TREE_PATH, {
        "trained_on": "made-up data only",
        "seed": tunnel_data.DEVELOPMENT_SEED,
        "devices": tunnel_data.DEVICES,
        "training_groups": int(len(groups)),
        "attack_groups": int(groups["attack"].sum()),
        "clues": clues,
        "model": "decision tree",
        "max_depth": tunnelling.MAX_DEPTH,
        "min_examples_per_rule": tunnelling.MIN_LEAF,
        "trained_on_date": date.today().isoformat(),
    })
    tunnelling.save_model(forest, tunnelling.MODEL_PATH, {
        "trained_on": "made-up data only",
        "seed": tunnel_data.DEVELOPMENT_SEED,
        "devices": tunnel_data.DEVICES,
        "training_groups": int(len(groups)),
        "attack_groups": int(groups["attack"].sum()),
        "clues": clues,
        "model": "random forest",
        "trees": forest.n_trees,
        "clues_per_question": forest.max_features,
        "max_depth": forest.max_depth,
        "min_examples_per_rule": forest.min_samples_leaf,
        "trained_on_date": date.today().isoformat(),
    })
    results = {
        "generated_on": date.today().isoformat(),
        "data": "made-up (synthetic) only",
        "split_seeds": SPLIT_SEEDS,
        "development": development,
        "chosen": chosen,
        "forest": forest_name,
        "trees": forest.n_trees,
        "clues": clues,
        "daily_count_limit": int(limit),
        "training_groups": int(len(groups)),
        "attack_groups": int(groups["attack"].sum()),
        "final_groups": int(len(final_groups)),
        "final_attack_groups": int(final_groups["attack"].sum()),
        "final": final,
        "fresh_check": {"seed": FRESH_SEED, "groups": int(len(fresh_groups)),
                        "attack_groups": int(fresh_groups["attack"].sum()), "final": fresh},
        "original_benchmark": original,
        "clue_importance": importance(forest),
        "blind_spots_percent_flagged": blind_spots(forest),
    }
    RESULTS_PATH.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    print("DEVELOPMENT (mean of 5 splits)")
    for name, value in development.items():
        print(f"  {name:20s}", {k: round(v, 3) for k, v in value.items()})
    print("CHOSEN:", chosen, clues, "| daily count limit:", limit)
    print("FINAL TEST", results["final_groups"], "groups,", results["final_attack_groups"], "attacks")
    for name, value in final.items():
        print(f"  {name:22s} P={value['precision']:.3f} R={value['recall']:.3f} F1={value['f1']:.3f} "
              f"FA={value['false_alarms_per_100_safe']:.1f} extraFA={value['extra_false_alarms_per_100_safe']:.1f}")
        print("     ", {k: f"{v['flagged']}/{v['groups']}" for k, v in value["scenarios"].items()})
    print("FOREST:", forest_name)
    for name, value in fresh.items():
        print(f"  fresh {name:22s} TP={value['tp']} FP={value['fp']} FN={value['fn']}")
    print("ORIGINAL BENCHMARK", original)
    print("IMPORTANCE", results["clue_importance"])
    print("BLIND SPOTS", results["blind_spots_percent_flagged"])


if __name__ == "__main__":
    main()
