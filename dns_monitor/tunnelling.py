"""AI DNS tunnelling detector.

DNS tunnelling means hiding data inside domain names and sending it out, piece by piece.
Example: 9f3a1c7e4b2d.data-pipe.test   ->   hidden part "9f3a1c7e4b2d", domain "data-pipe.test"

How this file works, in order:
  1. measure_groups     put together all names one device asked under one domain in one day,
                        and measure the clues
  2. vote               every tree in a random forest asks yes/no questions and votes
                        (or one decision tree answers alone, if the user chooses that)
  3. detect_tunnelling  make a warning when most trees say so, and save the reason

It only reads a saved log. It never visits or looks up a domain.
"""
import json
import math
from bisect import bisect_left
from collections import Counter
from itertools import groupby
from operator import itemgetter
from functools import lru_cache
from pathlib import Path

import pandas as pd

from dns_monitor import FINDING_COLUMNS
from dns_monitor.beaconing import compute_inter_arrival_cv
from dns_monitor.decision_tree import CARTDecisionTree
from dns_monitor.random_forest import RandomForest
from dns_monitor.subdomains import parent_domain

METHOD = "ai_tunnelling"
MIN_NAMES = 5
N_TREES = 101       # an odd number, so a vote can never be a draw
MAX_DEPTH = 4       # these two are for the single decision tree
MIN_LEAF = 5        # no rule may be learned from fewer than five examples
ATTACK, NORMAL = "Tunnelling", "Normal"
MODEL_PATH = Path(__file__).resolve().parent.parent / "data" / "model" / "tunnel_forest.json"
TREE_PATH = MODEL_PATH.with_name("tunnel_tree.json")
FOREST, TREE = "Random forest", "Decision tree"
MODEL_PATHS = {FOREST: MODEL_PATH, TREE: TREE_PATH}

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

    # Sort once, then walk through plain lists. This is much faster than asking pandas for each group.
    rows = rows.sort_values(["client_ip", "parent", "day", "timestamp", "row_no"])
    columns = ["client_ip", "parent", "day", "clean_domain", "timestamp", "row_no", "response_code"]
    lines = zip(*(rows[column].tolist() for column in columns))

    groups = []
    for (client_ip, parent, day), group in groupby(lines, key=itemgetter(0, 1, 2)):
        _, _, _, domains, times, row_numbers, codes = zip(*group)
        names = list(dict.fromkeys(domains))
        if len(names) < MIN_NAMES:
            continue
        parts = [hidden_part(name, parent) for name in names]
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
            "row_numbers": ";".join(str(number) for number in row_numbers),
            "response_code": ";".join(sorted(set(codes))),
            "examples": names[:3],
        })
    return pd.DataFrame(groups, columns=GROUP_COLUMNS)


def train_tree(rows, labels, clues):
    """Teach the tree. Each example has its clues and a label: Tunnelling or Normal."""
    tree = CARTDecisionTree(max_depth=MAX_DEPTH, feature_names=clues, min_samples_leaf=MIN_LEAF)
    return tree.fit(rows, labels)


def train_forest(rows, labels, clues, max_features, max_depth, min_leaf, seed=42):
    """Teach the forest the same way, with many trees."""
    forest = RandomForest(clues, N_TREES, max_features, max_depth, min_leaf, seed)
    return forest.fit(rows, labels)


def as_forest(tree):
    """A single tree, treated as a forest of one, so the same code can use both."""
    forest = RandomForest(tree.feature_names, 1, len(tree.feature_names), MAX_DEPTH, MIN_LEAF)
    forest.trees = [tree]
    return forest


def vote(forest, values):
    """Ask every tree. Returns (flag it or not, how many trees said tunnelling)."""
    votes = sum(judge(tree, values)[0] for tree in forest.trees)
    return votes * 2 > len(forest.trees), votes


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


def _yes_ranges(node, clue, values, low, high, found):
    """Which values of one clue lead this tree to "tunnelling", with the other clues fixed?

    Each answer is a range: above `low` and at most `high`.
    """
    if node.is_leaf:
        if node.counts.get(ATTACK, 0) > node.counts.get(NORMAL, 0):
            found.append((low, high))
    elif node.feature != clue:
        child = node.left if values[node.feature] <= node.threshold else node.right
        _yes_ranges(child, clue, values, low, high, found)
    else:
        if low < node.threshold:
            _yes_ranges(node.left, clue, values, low, min(high, node.threshold), found)
        if high > node.threshold:
            _yes_ranges(node.right, clue, values, max(low, node.threshold), high, found)


def what_if(forest, values):
    """Try changing one clue at a time. Find the smallest change that flips the vote."""
    suspicious = vote(forest, values)[0]

    def thresholds(node, clue, found):
        if not node.is_leaf:
            if node.feature == clue:
                found.add(node.threshold)
            thresholds(node.left, clue, found)
            thresholds(node.right, clue, found)
        return found

    for clue in forest.feature_names:
        cuts, ranges = set(), []
        for tree in forest.trees:
            thresholds(tree.root, clue, cuts)
            _yes_ranges(tree.root, clue, values, -math.inf, math.inf, ranges)
        if not cuts:
            continue
        cuts = sorted(cuts)
        starts = sorted(low for low, _ in ranges)
        ends = sorted(high for _, high in ranges)
        if clue == "name_count":            # a count is a whole number
            tries = range(MIN_NAMES, int(cuts[-1]) + 2)
        else:                               # one value inside every gap between two cuts
            tries = ([max(cuts[0] - 0.01, 0.0), cuts[-1] + 0.01]
                     + [(low + high) / 2 for low, high in zip(cuts, cuts[1:])])
        # Round first, so the number on the screen is exactly the number that was checked.
        for value in sorted({round(float(v), 2) for v in tries}, key=lambda v: (abs(v - values[clue]), v)):
            # Trees saying yes at this value = ranges that started minus ranges that ended.
            votes = bisect_left(starts, value) - bisect_left(ends, value)
            if (votes * 2 > len(forest.trees)) != suspicious:
                return (f"What if: if {CLUE_NAMES[clue].lower()} were {value:.2f} "
                        f"(now {values[clue]:.2f}) and nothing else changed, this would "
                        f"{'not ' if suspicious else ''}be flagged.")
    return "Changing only one clue would not change the answer."


def save_model(model, path, metadata):
    """Write a forest or a single tree as JSON."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    kind = "tree" if isinstance(model, CARTDecisionTree) else "forest"
    payload = {"metadata": metadata, kind: model.to_dict()}
    target.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")


@lru_cache(maxsize=2)
def load_model(path=MODEL_PATH):
    """Read a saved model and the notes about how it was made. A tree comes back as a forest of one."""
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        if "tree" in payload:
            return as_forest(CARTDecisionTree.from_dict(payload["tree"])), payload["metadata"]
        return RandomForest.from_dict(payload["forest"]), payload["metadata"]
    except (OSError, KeyError, ValueError) as error:
        raise ValueError("The tunnelling model is missing or broken. "
                         "Run: python scripts/train_tunnel_model.py") from error


def _details(group, forest, votes):
    """Collect what the screen needs to explain one warning."""
    values = {name: group[name] for name in forest.feature_names}
    # Show the questions of one tree, as an example: the first that voted "tunnelling".
    number_of_tree, steps = next((number, judge(tree, values)[1])
                                 for number, tree in enumerate(forest.trees)
                                 if judge(tree, values)[0])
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
        "used_clues": list(forest.feature_names),
        "steps": shown,
        "votes": (votes, len(forest.trees)),
        "example_tree": number_of_tree,
        "what_if": what_if(forest, values),
        "examples": list(group["examples"]),
        "parent": group["parent"],
        "client_ip": group["client_ip"],
        "day": group["day"],
    }


def _who_said_so(votes, total):
    return "the decision tree says so" if total == 1 else f"{votes} of {total} trees said so"


def detect_tunnelling(logs, forest=None):
    """Check the whole log. Returns (warnings, the reason for each warning).

    forest: the model to ask. None means the saved random forest.
    """
    if forest is None:
        forest = load_model()[0]
    findings, details = [], {}
    for _, group in measure_groups(logs).iterrows():
        values = {name: group[name] for name in forest.feature_names}
        suspicious, votes = vote(forest, values)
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
                f"(DNS tunnelling): {_who_said_so(votes, len(forest.trees))}. Review needed; "
                "this is not proof of compromise."
            ),
        })
        details[finding_id] = _details(group, forest, votes)
    table = pd.DataFrame(findings, columns=FINDING_COLUMNS)
    return table.sort_values(["timestamp", "client_ip", "domain"], ignore_index=True), details


def hidden_characters_over_time(logs, client_ip, parent, day=None):
    """For the chart: hidden letters added up over time, for one device and one domain.

    day: a date such as "2026-12-01". The AI judges one day, so the chart shows that day only.

    A name asked twice is counted only the first time.
    """
    rows = logs[(logs["client_ip"] == client_ip)
                & (logs["clean_domain"].map(parent_domain) == parent)]
    if day:
        rows = rows[rows["timestamp"].dt.strftime("%Y-%m-%d") == day]
    rows = rows.sort_values(["timestamp", "row_no"]).drop_duplicates("clean_domain")
    totals = rows["clean_domain"].map(lambda name: len(hidden_part(name, parent))).cumsum()
    return pd.DataFrame({"time": rows["timestamp"].values, "hidden characters": totals.values})
