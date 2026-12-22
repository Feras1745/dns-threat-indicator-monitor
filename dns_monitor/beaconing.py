"""Coefficient-of-Variation (CV) beaconing detector for offline DNS log analysis.

Periodic command-and-control (C2) beacons typically query a domain at regular
intervals with low jitter (CV <= 0.25), whereas human browsing produces bursty,
irregular inter-arrival times (CV typically >= 0.60).
"""
import math

import pandas as pd

from dns_monitor import FINDING_COLUMNS

DEFAULT_MIN_QUERIES = 5
DEFAULT_CV_THRESHOLD = 0.25


def compute_inter_arrival_cv(gaps):
    """Return CV = standard deviation of the gaps divided by their average.

    Returns None when CV is not defined: there are no gaps, or the average gap is 0
    (all queries came in the same second). A burst is not a timer, so it must never
    look like a perfectly regular beacon.
    """
    values = [float(g) for g in gaps]
    if not values:
        return None
    mean_gap = sum(values) / len(values)
    if mean_gap == 0.0:
        return None
    variance = sum((v - mean_gap) ** 2 for v in values) / len(values)
    return math.sqrt(variance) / mean_gap


def compute_group_cv_map(logs, min_queries=DEFAULT_MIN_QUERIES):
    """Return {(client_ip, clean_domain): cv_float} for groups with >= min_queries."""
    if min_queries < 2:
        raise ValueError("min_queries must be at least 2.")

    cv_map = {}
    if logs.empty:
        return cv_map

    for (client_ip, domain), group in logs.groupby(["client_ip", "clean_domain"]):
        if len(group) < min_queries:
            continue
        ordered = group.sort_values(["timestamp", "row_no"])
        times = list(ordered["timestamp"])
        gaps = [
            (times[idx + 1] - times[idx]).total_seconds()
            for idx in range(len(times) - 1)
        ]
        cv = compute_inter_arrival_cv(gaps)
        if cv is not None:
            cv_map[(client_ip, domain)] = cv
    return cv_map


def choose_cv_threshold(cv_values, is_beacon):
    """Pick the CV cut-off from labelled training data. Returns (cut_off, f1_score).

    A cut-off is tried halfway between each pair of neighbouring CV values. The F1 score
    of "CV at or below the cut-off means beacon" is worked out for each one. When several
    cut-offs tie for the best score, the one in the middle of that range is returned, so
    the choice has room on both sides.
    """
    pairs = sorted((float(cv), int(flag)) for cv, flag in zip(cv_values, is_beacon))
    if len(pairs) < 2 or not any(flag for _, flag in pairs):
        raise ValueError("Need at least two labelled values and at least one beacon.")

    values = sorted({cv for cv, _ in pairs})
    candidates = [(low + high) / 2 for low, high in zip(values, values[1:])] or [values[0]]
    total_beacons = sum(flag for _, flag in pairs)

    scored = []
    for cut in candidates:
        flagged = [flag for cv, flag in pairs if cv <= cut]
        true_pos = sum(flagged)
        false_pos = len(flagged) - true_pos
        precision = true_pos / (true_pos + false_pos) if flagged else 0.0
        recall = true_pos / total_beacons
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        scored.append((cut, f1))

    best = max(f1 for _, f1 in scored)
    tied = [cut for cut, f1 in scored if abs(f1 - best) < 1e-12]
    return tied[len(tied) // 2], best


def detect_beaconing(
    logs,
    min_queries=DEFAULT_MIN_QUERIES,
    cv_threshold=DEFAULT_CV_THRESHOLD,
):
    """Flag (client_ip, clean_domain) pairs exhibiting low-CV robotic query periodicity."""
    if min_queries < 2:
        raise ValueError("min_queries must be at least 2.")
    if cv_threshold < 0:
        raise ValueError("cv_threshold must be non-negative.")

    findings = []
    if logs.empty:
        return pd.DataFrame(columns=FINDING_COLUMNS)

    for (client_ip, domain), group in logs.groupby(["client_ip", "clean_domain"]):
        if len(group) < min_queries:
            continue

        ordered = group.sort_values(["timestamp", "row_no"])
        times = list(ordered["timestamp"])
        gaps = [
            (times[idx + 1] - times[idx]).total_seconds()
            for idx in range(len(times) - 1)
        ]
        mean_gap = sum(gaps) / len(gaps)
        cv = compute_inter_arrival_cv(gaps)

        if cv is None or cv > cv_threshold:
            continue

        first_time = times[0]
        rows = ";".join(str(num) for num in ordered["row_no"])
        rcodes = ";".join(sorted(set(ordered["response_code"])))
        findings.append(
            {
                "finding_id": f"beaconing|{client_ip}|{domain}|{first_time:%Y-%m-%d %H:%M:%S}|{rows}",
                "method": "beaconing",
                "client_ip": client_ip,
                "domain": domain,
                "timestamp": first_time,
                "indicator": "",
                "count": len(ordered),
                "row_numbers": rows,
                "response_code": rcodes,
                "explanation": (
                    f"{client_ip} asked for {domain} {len(ordered)} times at very regular times, like a timer "
                    f"(average wait {mean_gap:.1f} seconds, CV={cv:.3f}, limit {cv_threshold:.2f}). "
                    "Review needed; this is not proof of compromise."
                ),
            }
        )

    result = pd.DataFrame(findings, columns=FINDING_COLUMNS)
    return result.sort_values(["timestamp", "client_ip", "domain"], ignore_index=True)
