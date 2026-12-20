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
    """Compute CV = std(gaps) / mean(gaps) safely; returns 0.0 if mean == 0."""
    values = [float(g) for g in gaps]
    if not values:
        return None
    mean_gap = sum(values) / len(values)
    if mean_gap == 0.0:
        return 0.0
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
                    f"{client_ip} queried {domain} {len(ordered)} times with regular "
                    f"inter-arrival timing (mean gap {mean_gap:.1f}s, CV={cv:.3f} <= {cv_threshold:.2f}). "
                    "Review needed; this is not proof of compromise."
                ),
            }
        )

    result = pd.DataFrame(findings, columns=FINDING_COLUMNS)
    return result.sort_values(["timestamp", "client_ip", "domain"], ignore_index=True)
