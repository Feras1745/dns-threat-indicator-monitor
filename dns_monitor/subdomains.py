"""Our extra check: flags a client that asks for many different subdomains of one domain."""
from datetime import timedelta

import pandas as pd

from dns_monitor import FINDING_COLUMNS

# Short second-level labels used in names such as example.co.uk or example.edu.eg.
SECOND_LEVEL = {"ac", "co", "com", "edu", "gov", "net", "org"}


def parent_domain(domain):
    """Return the parent of a subdomain, or None if the name is not a subdomain."""
    labels = domain.split(".")
    # Reverse lookups (names ending in .arpa) are normal traffic, so they are not counted.
    if labels[-1] == "arpa":
        return None
    size = 2
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL:
        size = 3
    if len(labels) <= size:
        return None
    return ".".join(labels[-size:])


def detect_many_subdomains(logs, threshold=5, window_minutes=1):
    """Return one finding for each burst of different subdomain names."""
    if threshold < 2:
        raise ValueError("The threshold must be at least 2.")
    if window_minutes < 1:
        raise ValueError("The time window must be at least 1 minute.")

    window = timedelta(minutes=window_minutes)
    rows = logs.assign(parent=logs["clean_domain"].map(parent_domain))
    rows = rows.dropna(subset=["parent"])
    findings = []

    for (client_ip, parent), group in rows.groupby(["client_ip", "parent"]):
        if len(group) < threshold:
            continue        # too few lines to ever reach the limit

        group = group.sort_values(["timestamp", "row_no"])
        for first, last in find_bursts(group, threshold, window):
            burst = group.iloc[first:last + 1]
            findings.append(build_finding(client_ip, parent, burst, threshold, window_minutes))

    result = pd.DataFrame(findings, columns=FINDING_COLUMNS)
    return result.sort_values(["timestamp", "client_ip", "domain"], ignore_index=True)


def find_bursts(group, threshold, window):
    """Return (first, last) positions where enough different names appear in the window."""
    times = list(group["timestamp"])
    names = list(group["clean_domain"])
    bursts = []
    end = 0

    for start in range(len(times)):
        while end + 1 < len(times) and times[end + 1] - times[start] <= window:
            end += 1

        if len(set(names[start:end + 1])) < threshold:
            continue

        if bursts and start <= bursts[-1][1]:
            bursts[-1] = (bursts[-1][0], end)
        else:
            bursts.append((start, end))

    return bursts


def build_finding(client_ip, parent, burst, threshold, window_minutes):
    """Turn the log rows of one burst into a finding."""
    first_time = burst["timestamp"].iloc[0]
    seconds = int((burst["timestamp"].iloc[-1] - first_time).total_seconds())
    names = burst["clean_domain"].nunique()
    rows = ";".join(str(number) for number in burst["row_no"])
    unit = "minute" if window_minutes == 1 else "minutes"

    return {
        "finding_id": f"many_subdomains|{client_ip}|{parent}|{first_time:%Y-%m-%d %H:%M:%S}|{rows}",
        "method": "many_subdomains",
        "client_ip": client_ip,
        "domain": parent,
        "timestamp": first_time,
        "indicator": "",
        "count": names,
        "row_numbers": rows,
        "response_code": ";".join(sorted(set(burst["response_code"]))),
        "explanation": (
            f"{client_ip} asked for {names} different names under {parent} in {seconds} seconds "
            f"(the limit is {threshold} in {window_minutes} {unit}). "
            "Review needed; this is not proof of compromise."
        ),
    }
