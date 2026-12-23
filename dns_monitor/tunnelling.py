"""AI DNS tunnelling detector.

DNS tunnelling means hiding data inside domain names and sending it out, piece by piece.
Example: 9f3a1c7e4b2d.data-pipe.test   ->   hidden part "9f3a1c7e4b2d", domain "data-pipe.test"

How this file works, in order:
  1. measure_groups     put together all names one device asked under one domain in one day,
                        and measure the clues
  2. judge              ask the decision tree yes/no questions about the clues
  3. detect_tunnelling  make a warning when the tree says so, and save the reason

It only reads a saved log. It never visits or looks up a domain.
"""
import json
import math
from collections import Counter
from functools import lru_cache
from pathlib import Path

import pandas as pd

from dns_monitor import FINDING_COLUMNS
from dns_monitor.beaconing import compute_inter_arrival_cv
from dns_monitor.decision_tree import CARTDecisionTree
from dns_monitor.subdomains import parent_domain

METHOD = "ai_tunnelling"
MIN_NAMES = 5
MAX_DEPTH = 4
MIN_LEAF = 5        # no rule may be learned from fewer than five examples
ATTACK, NORMAL = "Tunnelling", "Normal"
MODEL_PATH = Path(__file__).resolve().parent.parent / "data" / "model" / "tunnel_tree.json"

MAIN_CLUES = ["name_count", "avg_length", "avg_entropy"]
EXTRA_CLUES = ["total_characters", "timing_cv"]
CLUE_NAMES = {
    "name_count": "Different names",
    "avg_length": "Average hidden length",
    "avg_entropy": "Randomness (entropy)",
    "total_characters": "Total hidden characters",
    "timing_cv": "Timing regularity (CV)",
}
GROUP_COLUMNS = ["client_ip", "parent", "day", *MAIN_CLUES, *EXTRA_CLUES,
                 "first_time", "row_numbers", "response_code", "examples"]


def hidden_part(domain, parent):
    """The text before the main domain, without dots. "ab.cd.bad.test" gives "abcd"."""
    return domain[:-(len(parent) + 1)].replace(".", "")


def entropy(text):
    """Randomness of a text (Shannon entropy). "www" gives 0, "mail" gives 2.

    For each letter: p = how often it appears / length. Entropy = - sum of p * log2(p).
    """
    if not text:
        return 0.0
    total = len(text)
    value = -sum((n / total) * math.log2(n / total) for n in Counter(text).values())
    return value + 0.0      # turns -0.0 into 0.0


def measure_groups(logs):
    """One row of clues for each device + main domain + day.

    A group with fewer than 5 different names is skipped, because it is too little to judge.
    """
    if logs.empty:
        return pd.DataFrame(columns=GROUP_COLUMNS)
    rows = logs.assign(parent=logs["clean_domain"].map(parent_domain))
    rows = rows.dropna(subset=["parent"])
    rows = rows.assign(day=rows["timestamp"].dt.strftime("%Y-%m-%d"))

    groups = []
    for (client_ip, parent, day), group in rows.groupby(["client_ip", "parent", "day"]):
        if group["clean_domain"].nunique() < MIN_NAMES:
            continue
        group = group.sort_values(["timestamp", "row_no"])
        names = list(dict.fromkeys(group["clean_domain"]))
        parts = [hidden_part(name, parent) for name in names]
        times = list(group["timestamp"])
        gaps = [(later - earlier).total_seconds() for earlier, later in zip(times, times[1:])]
        cv = compute_inter_arrival_cv(gaps)
        groups.append({
            "client_ip": client_ip,
            "parent": parent,
            "day": day,
            "name_count": float(len(parts)),
            "avg_length": sum(map(len, parts)) / len(parts),
            "avg_entropy": sum(map(entropy, parts)) / len(parts),
            "total_characters": float(sum(map(len, parts))),
            # Queries that all arrive in the same second are a burst, not a timer.
            "timing_cv": 1.0 if cv is None else cv,
            "first_time": times[0],
            "row_numbers": ";".join(str(number) for number in group["row_no"]),
            "response_code": ";".join(sorted(set(group["response_code"]))),
            "examples": names[:3],
        })
    return pd.DataFrame(groups, columns=GROUP_COLUMNS)


def train_tree(rows, labels, clues):
    """Teach the tree. Each example has its clues and a label: Tunnelling or Normal."""
    tree = CARTDecisionTree(max_depth=MAX_DEPTH, feature_names=clues, min_samples_leaf=MIN_LEAF)
    return tree.fit(rows, labels)


def judge(tree, values):
    """Go down the tree, one yes/no question at a time.

    Returns (flag it or not, the questions asked, the examples in the last box).
    The answer is "flag it" only if most teaching examples in the last box were attacks.
    """
    node, steps = tree.root, []
    while not node.is_leaf:
        value = float(values[node.feature])
        low = value <= node.threshold
        steps.append({"feature": node.feature, "value": value, "threshold": node.threshold,
                      "at_or_below": low})
        node = node.left if low else node.right
    suspicious = node.counts.get(ATTACK, 0) > node.counts.get(NORMAL, 0)
    return suspicious, steps, dict(node.counts)


def what_if(tree, values):
    """Try changing one clue at a time. Say which change would flip the answer."""
    suspicious, steps, _ = judge(tree, values)
    for step in reversed(steps):
        changed = dict(values)
        shift = max(abs(step["threshold"]) * 0.01, 0.01)
        changed[step["feature"]] = step["threshold"] + (shift if step["at_or_below"] else -shift)
        if judge(tree, changed)[0] != suspicious:
            side = "above" if step["at_or_below"] else "at or below"
            return (f"What if: if {CLUE_NAMES[step['feature']].lower()} were {side} "
                    f"{step['threshold']:.2f} (now {step['value']:.2f}), this would "
                    f"{'not ' if suspicious else ''}be flagged.")
    return "Changing only one clue would not change the answer."


def save_model(tree, path, metadata):
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {"metadata": metadata, "tree": tree.to_dict()}
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


@lru_cache(maxsize=2)
def load_model(path=MODEL_PATH):
    """Read the saved tree and the notes about how it was made."""
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        return CARTDecisionTree.from_dict(payload["tree"]), payload["metadata"]
    except (OSError, KeyError, ValueError) as error:
        raise ValueError("The tunnelling model is missing or broken. "
                         "Run: python scripts/train_tunnel_model.py") from error


def _details(group, tree, steps, counts):
    """Collect what the screen needs to explain one warning."""
    shown = []
    for number, step in enumerate(steps, start=1):
        sign, other = ("<=", ">") if step["at_or_below"] else (">", "<=")
        shown.append({
            "step": f"{number}. {CLUE_NAMES[step['feature']]}",
            "answer": f"{step['value']:.2f} {sign} {step['threshold']:.2f}",
            "other_branch": f"{other} {step['threshold']:.2f}",
        })
    return {
        "clues": {name: float(group[name]) for name in MAIN_CLUES + EXTRA_CLUES},
        "used_clues": list(tree.feature_names),
        "steps": shown,
        "training_match": (counts.get(ATTACK, 0), sum(counts.values())),
        "what_if": what_if(tree, {name: group[name] for name in tree.feature_names}),
        "examples": list(group["examples"]),
        "parent": group["parent"],
        "client_ip": group["client_ip"],
    }


def detect_tunnelling(logs, tree=None):
    """Check the whole log. Returns (warnings, the reason for each warning)."""
    if tree is None:
        tree = load_model()[0]
    findings, details = [], {}
    for _, group in measure_groups(logs).iterrows():
        values = {name: group[name] for name in tree.feature_names}
        suspicious, steps, counts = judge(tree, values)
        if not suspicious:
            continue
        finding_id = (f"{METHOD}|{group['client_ip']}|{group['parent']}|"
                      f"{group['first_time']:%Y-%m-%d %H:%M:%S}|{group['row_numbers']}")
        findings.append({
            "finding_id": finding_id,
            "method": METHOD,
            "client_ip": group["client_ip"],
            "domain": group["parent"],
            "timestamp": group["first_time"],
            "indicator": "",
            "count": int(group["name_count"]),
            "row_numbers": group["row_numbers"],
            "response_code": group["response_code"],
            "explanation": (
                f"{group['client_ip']} asked for {int(group['name_count'])} different names under "
                f"{group['parent']} on {group['day']}. On average the hidden part has "
                f"{group['avg_length']:.0f} letters, and its randomness score is "
                f"{group['avg_entropy']:.2f}. The AI thinks data may be hidden inside these names "
                "(DNS tunnelling). Review needed; this is not proof of compromise."
            ),
        })
        details[finding_id] = _details(group, tree, steps, counts)
    table = pd.DataFrame(findings, columns=FINDING_COLUMNS)
    return table.sort_values(["timestamp", "client_ip", "domain"], ignore_index=True), details


def hidden_characters_over_time(logs, client_ip, parent):
    """For the chart: hidden letters added up over time, for one device and one domain.

    A name asked twice is counted only the first time.
    """
    rows = logs[(logs["client_ip"] == client_ip)
                & (logs["clean_domain"].map(parent_domain) == parent)]
    rows = rows.sort_values(["timestamp", "row_no"]).drop_duplicates("clean_domain")
    totals = rows["clean_domain"].map(lambda name: len(hidden_part(name, parent))).cumsum()
    return pd.DataFrame({"time": rows["timestamp"].values, "hidden characters": totals.values})
