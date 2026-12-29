"""Runs every rule on the loaded files and returns the findings.

The steps are the same each time: find, hide allowlisted noise, add threat intelligence,
set the priority, add the saved reviews. The dashboard only draws the result, so this part
can be tested without Streamlit.
"""
import re

import pandas as pd

from dns_monitor import FINDING_COLUMNS, tunnelling
from dns_monitor.beaconing import DEFAULT_CV_THRESHOLD, DEFAULT_MIN_QUERIES, detect_beaconing
from dns_monitor.decision_tree import score_findings_with_tree
from dns_monitor.frequency import detect_frequency
from dns_monitor.matching import PRIORITY_BY_METHOD, PRIORITY_ORDER, apply_allowlist, match_indicators
from dns_monitor.reviews import add_reviews
from dns_monitor.subdomains import detect_many_subdomains
from dns_monitor.tunnelling import detect_tunnelling

ENGINE_FOREST = "Random forest"
ENGINE_TREE = "Decision tree"
ENGINE_RULES = "Fixed rules"
ENGINES = [ENGINE_FOREST, ENGINE_TREE, ENGINE_RULES]

# An indicator match is never ranked lower than this, whatever the model says.
SAFETY_FLOOR = {"exact": "High", "suffix": "Medium"}

INTEL_COLUMNS = ["source", "confidence", "severity", "date"]


def _default_tree():
    """The trained tree the app uses. It is read from data/model/decision_tree.json.

    The import is inside the function because model.py also uses this module.
    """
    from dns_monitor.model import load_tree
    return load_tree()


def _default_forest():
    """The trained forest, read from data/model/level_forest.json."""
    from dns_monitor.model import load_forest
    return load_forest()


def _sort_by_priority(findings):
    """High first, then Medium, then Low. Findings of the same priority stay in time order."""
    if findings.empty:
        return findings.reset_index(drop=True)
    rank = findings["priority"].map(PRIORITY_ORDER).fillna(len(PRIORITY_ORDER))
    return (findings.assign(_rank=rank)
            .sort_values(["_rank", "timestamp"], kind="mergesort")
            .drop(columns="_rank")
            .reset_index(drop=True))


def attach_threat_intel(findings, indicators):
    """Add source, confidence, severity and date from the matching indicator.

    Findings that do not come from an indicator (frequency, many_subdomains, beaconing)
    get empty cells.
    """
    result = findings.copy()
    lookup = indicators.set_index("clean_indicator")[INTEL_COLUMNS].to_dict("index")
    for column in INTEL_COLUMNS:
        result[column] = [lookup.get(name, {}).get(column, "") for name in result["indicator"]]
    return result


def intel_age_days(indicator_date, logs):
    """Return how many days old an indicator was on the day of the last query in the log.

    The age is counted from the log, not from today's date, so an old log still gives a
    fair answer. Returns None when the indicator has no date. A negative number means the
    indicator was added after the last query. The age is shown to the analyst only. It does
    not change the priority.
    """
    if not indicator_date or logs.empty:
        return None
    last_query = logs["timestamp"].max().normalize()
    return (last_query - pd.Timestamp(indicator_date)).days


def _a(word):
    return "an" if word[0] in "aeiou" else "a"


def apply_safety_floor(findings):
    """Raise an indicator match that the model ranked too low. Never lowers a priority.

    The reason is added to the explanation path, so the analyst can see why it was raised.
    """
    result = findings.copy()
    for method, floor in SAFETY_FLOOR.items():
        too_low = (result["method"] == method) & (
            result["priority"].map(PRIORITY_ORDER) > PRIORITY_ORDER[floor])
        result.loc[too_low, "xai_path"] = (
            result.loc[too_low, "xai_path"]
            + f" | Safety rule: {_a(method)} {method} indicator match is never below {floor}.")
        result.loc[too_low, "priority"] = floor
    if "counterfactual" in result.columns:
        result["counterfactual"] = [_keep_hint_true(hint, method) for hint, method
                                    in zip(result["counterfactual"], result["method"])]
    return _sort_by_priority(result)


def _keep_hint_true(hint, method):
    """The what-if hint comes from the model alone. Make sure it does not promise a drop
    below the safety floor, because the floor would stop that drop."""
    floor = SAFETY_FLOOR.get(method)
    dropped_to = re.search(r"priority would drop from \w+ to (\w+)\.$", hint)
    if floor and dropped_to and PRIORITY_ORDER.get(dropped_to.group(1), 2) > PRIORITY_ORDER[floor]:
        return (hint.split(", priority would drop")[0]
                + f", the model would lower the priority, but the safety rule keeps "
                  f"{_a(method)} {method} indicator match at {floor} or above. "
                  f"So it stays {floor}.")
    return hint


def set_priority(findings, logs, indicators, engine=ENGINE_FOREST, tree=None, forest=None):
    """Add priority, xai_path, xai_nodes and counterfactual with the chosen engine.

    tree, forest: a trained model. If it is None, the saved one is loaded.
    """
    if engine == ENGINE_RULES:
        result = findings.copy()
        result["priority"] = result["method"].map(PRIORITY_BY_METHOD).fillna("Low")
        result["xai_path"] = [f"Fixed rule: a {method} finding is {priority}."
                              for method, priority in zip(result["method"], result["priority"])]
        result["xai_nodes"] = [[] for _ in range(len(result))]
        result["counterfactual"] = ""
        ordered = ["priority"] + [column for column in result.columns if column != "priority"]
        return _sort_by_priority(result[ordered])

    if engine == ENGINE_TREE:
        model = tree if tree is not None else _default_tree()
    elif engine == ENGINE_FOREST:
        model = forest if forest is not None else _default_forest()
    else:
        raise ValueError(f"Unknown priority engine '{engine}'.")
    # A tree and a forest answer in the same way, so one function scores with either.
    scored = score_findings_with_tree(findings, logs, indicators=indicators, tree=model)
    return apply_safety_floor(scored)


def run_rules(logs, indicators, settings):
    """Run the detection rules and return all findings, with no allowlist and no priority.

    The rules are exact, suffix, frequency, many_subdomains and beaconing.

    The dashboard, the training script and the evaluation all call this one function, so
    the tree is trained on exactly the findings that the app later scores.
    settings keys: use_suffix, repeats, subdomains, minutes. Optional: cv_limit (default 0.25).
    """
    results = [
        match_indicators(logs, indicators, use_suffix=settings["use_suffix"]),
        detect_frequency(logs, threshold=settings["repeats"], window_minutes=settings["minutes"]),
        detect_many_subdomains(logs, threshold=settings["subdomains"],
                               window_minutes=settings["minutes"]),
        detect_beaconing(logs, min_queries=DEFAULT_MIN_QUERIES,
                         cv_threshold=settings.get("cv_limit", DEFAULT_CV_THRESHOLD)),
    ]
    results = [table for table in results if not table.empty]
    return pd.concat(results, ignore_index=True) if results else pd.DataFrame(columns=FINDING_COLUMNS)


def add_ai_tunnelling(findings, logs, allowlist, indicators, model_kind=tunnelling.FOREST):
    """Add the AI warnings to the other warnings.

    The AI only adds. It never removes a warning and never lowers a level.
    - The "many names" rule already warned about some of the same log rows (same device
      and domain): mark that warning, and make it at least Medium. No second warning.
    - Otherwise: add a new Medium warning.
    Returns (all warnings, AI warnings hidden by the safe list).
    """
    found, details = detect_tunnelling(logs, tunnelling.load_model(tunnelling.MODEL_PATHS[model_kind])[0])
    found, removed = apply_allowlist(found, allowlist)

    result = findings.copy()
    result["ai_flag"] = ""
    result["ai_details"] = pd.Series([None] * len(result), index=result.index, dtype=object)

    new_rows = []
    for _, ai in found.iterrows():
        candidates = result.index[(result["method"] == "many_subdomains")
                                  & (result["client_ip"] == ai["client_ip"])
                                  & (result["domain"] == ai["domain"])]
        # The AI judged one day. A warning from another day must not take its place.
        ai_rows = set(ai["row_numbers"].split(";"))
        same = [index for index in candidates
                if ai_rows.intersection(result.at[index, "row_numbers"].split(";"))]
        if not same:
            new_rows.append(ai.to_dict())
            continue
        for index in same:
            result.at[index, "ai_flag"] = "yes"
            result.at[index, "ai_details"] = details[ai["finding_id"]]
            result.at[index, "explanation"] += " The AI tunnelling detector also flags this."
            if PRIORITY_ORDER[result.at[index, "priority"]] > PRIORITY_ORDER["Medium"]:
                result.at[index, "priority"] = "Medium"
                result.at[index, "xai_path"] += " | Raised to Medium because the AI also flags it."
                result.at[index, "counterfactual"] = ""

    if new_rows:
        added = attach_threat_intel(pd.DataFrame(new_rows, columns=FINDING_COLUMNS), indicators)
        added["priority"] = "Medium"
        added["xai_path"] = "Found by the AI. A new warning from the AI is Medium."
        added["xai_nodes"] = [[] for _ in range(len(added))]
        added["counterfactual"] = ""
        added["ai_flag"] = "yes"
        added["ai_details"] = [details[finding_id] for finding_id in added["finding_id"]]
        added = added[result.columns]
        result = added if result.empty else pd.concat([result, added], ignore_index=True)

    return _sort_by_priority(result), removed


def find_everything(logs, indicators, allowlist, settings, db_path="reviews.db"):
    """Run all the rules and return (findings, removed by the allowlist).

    settings keys: use_suffix, repeats, subdomains, minutes. Optional keys:
    engine (default random forest), cv_limit (default 0.25), tunnel_ai (default off) and
    tunnel_model ("Random forest" or "Decision tree").
    db_path is the file where the saved reviews are kept.
    """
    combined = run_rules(logs, indicators, settings)
    kept, removed = apply_allowlist(combined, allowlist)
    enriched = attach_threat_intel(kept, indicators)
    scored = set_priority(enriched, logs, indicators, settings.get("engine", ENGINE_FOREST))
    if settings.get("tunnel_ai", False):
        scored, hidden = add_ai_tunnelling(scored, logs, allowlist, indicators,
                                           settings.get("tunnel_model", tunnelling.FOREST))
        if not hidden.empty:
            removed = hidden if removed.empty else pd.concat([removed, hidden], ignore_index=True)
    return add_reviews(scored, db_path=db_path), removed
