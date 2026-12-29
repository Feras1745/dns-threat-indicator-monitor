"""Frequency detection: flags a client that asks for the same domain too often."""
from datetime import timedelta

import pandas as pd

from dns_monitor import FINDING_COLUMNS


def detect_frequency(logs, threshold=5, window_minutes=1):
    """Return one finding for each burst of repeated queries.

    A burst is at least `threshold` queries for the same clean_domain, from the
    same client_ip, within `window_minutes`.
    """
    if threshold < 2:
        raise ValueError("The threshold must be at least 2.")
    if window_minutes < 1:
        raise ValueError("The time window must be at least 1 minute.")

    window = timedelta(minutes=window_minutes)
    findings = []

    for (client_ip, domain), group in logs.groupby(["client_ip", "clean_domain"]):
        if len(group) < threshold:
            continue        # too few lines to ever reach the limit

        group = group.sort_values(["timestamp", "row_no"])
        times = list(group["timestamp"])

        for first, last in find_bursts(times, threshold, window):
            burst = group.iloc[first:last + 1]
            findings.append(
                build_finding(client_ip, domain, burst, threshold, window_minutes)
            )

    result = pd.DataFrame(findings, columns=FINDING_COLUMNS)
    return result.sort_values(["timestamp", "client_ip", "domain"], ignore_index=True)


def find_bursts(times, threshold, window):
    """Return (first, last) positions of each burst in a sorted list of times."""
    bursts = []
    end = 0

    for start in range(len(times)):
        # Move the end forward while the next query is still inside the window.
        while end + 1 < len(times) and times[end + 1] - times[start] <= window:
            end += 1

        if end - start + 1 < threshold:
            continue

        if bursts and start <= bursts[-1][1]:
            # This window shares a query with the last burst, so join them.
            bursts[-1] = (bursts[-1][0], end)
        else:
            bursts.append((start, end))

    return bursts


def build_finding(client_ip, domain, burst, threshold, window_minutes):
    """Turn the log rows of one burst into a finding."""
    first_time = burst["timestamp"].iloc[0]
    last_time = burst["timestamp"].iloc[-1]
    seconds = int((last_time - first_time).total_seconds())
    rows = ";".join(str(number) for number in burst["row_no"])
    unit = "minute" if window_minutes == 1 else "minutes"

    return {
        "finding_id": f"frequency|{client_ip}|{domain}|{first_time:%Y-%m-%d %H:%M:%S}|{rows}",
        "method": "frequency",
        "client_ip": client_ip,
        "domain": domain,
        "timestamp": first_time,
        "indicator": "",
        "count": len(burst),
        "row_numbers": rows,
        "response_code": ";".join(sorted(set(burst["response_code"]))),
        "explanation": (
            f"{client_ip} asked for {domain} {len(burst)} times in {seconds} seconds "
            f"(the limit is {threshold} in {window_minutes} {unit}). "
            "Review needed; this is not proof of compromise."
        ),
    }
