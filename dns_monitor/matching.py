"""Exact and dot-boundary suffix indicator matching, allowlist filtering, and priority."""
import pandas as pd

from dns_monitor import FINDING_COLUMNS

PRIORITY_BY_METHOD = {
    "exact": "High",
    "suffix": "Medium",
    "many_subdomains": "Medium",
    "beaconing": "Medium",
    "frequency": "Low",
    "ai_tunnelling": "Medium",
}
PRIORITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}


def find_domain_match(domain, indicator_map, use_suffix=True):
    """Return (method, matched_indicator) for a cleaned domain, or (None, None)."""
    if domain in indicator_map:
        return "exact", domain

    if use_suffix:
        labels = domain.split(".")
        # Walk from longest parent suffix to shortest so the most specific indicator wins.
        for idx in range(1, len(labels)):
            candidate = ".".join(labels[idx:])
            if candidate in indicator_map:
                return "suffix", candidate

    return None, None


def _build_indicator_map(indicators):
    """Build {clean_indicator: description} from an indicators DataFrame."""
    if indicators.empty:
        return {}
    has_desc = "description" in indicators.columns
    mapping = {}
    for _, row in indicators.iterrows():
        clean_ind = str(row["clean_indicator"])
        desc = str(row["description"]).strip() if has_desc else ""
        mapping[clean_ind] = desc
    return mapping


def match_indicators(logs, indicators, use_suffix=True):
    """Match cleaned DNS log rows against cleaned threat indicators."""
    indicator_map = _build_indicator_map(indicators)
    findings = []

    for _, row in logs.iterrows():
        domain = row["clean_domain"]
        method, matched = find_domain_match(domain, indicator_map, use_suffix=use_suffix)
        if method is None:
            continue

        client_ip = row["client_ip"]
        timestamp = row["timestamp"]
        row_no = row["row_no"]
        description = indicator_map.get(matched, "")
        desc_note = f" ({description})" if description else ""

        if method == "exact":
            reason = f"{client_ip} asked for {domain}, which is on the list of bad domains{desc_note}, in log row {row_no}."
        else:
            reason = f"{client_ip} asked for {domain}, a name under the listed domain {matched}{desc_note}, in log row {row_no}."

        findings.append(
            {
                "finding_id": f"{method}|{client_ip}|{domain}|{timestamp:%Y-%m-%d %H:%M:%S}|{row_no}",
                "method": method,
                "client_ip": client_ip,
                "domain": domain,
                "timestamp": timestamp,
                "indicator": matched,
                "count": 1,
                "row_numbers": str(row_no),
                "response_code": row["response_code"],
                "explanation": f"{reason} Review needed; this is not proof of compromise.",
            }
        )

    return pd.DataFrame(findings, columns=FINDING_COLUMNS)


# The allowlist may hide only the rules that judge behaviour (how often, how many, how regular).
# It must never hide an indicator match, because a known-bad domain is bad whoever allowlisted it.
ALLOWLIST_HIDES = ["frequency", "many_subdomains", "beaconing", "ai_tunnelling"]


def apply_allowlist(findings, allowlist):
    """Remove behaviour findings (including AI tunnelling) whose domain is allowlisted."""
    allowed = set(allowlist or ())
    removable = findings["method"].isin(ALLOWLIST_HIDES) & findings["domain"].isin(allowed)
    kept = findings.loc[~removable].reset_index(drop=True)
    removed = findings.loc[removable].reset_index(drop=True)
    return kept, removed


def add_priority(findings):
    """Add priority (High/Medium/Low) and sort High -> Medium -> Low, then timestamp."""
    result = findings.copy()
    result["priority"] = result["method"].map(PRIORITY_BY_METHOD).fillna("Low")

    ordered_cols = ["priority"] + [col for col in result.columns if col != "priority"]
    result = result[ordered_cols]

    if result.empty:
        return result.reset_index(drop=True)

    result = result.assign(_priority_rank=result["priority"].map(PRIORITY_ORDER).fillna(3))
    result = result.sort_values(["_priority_rank", "timestamp"], kind="mergesort")
    return result.drop(columns=["_priority_rank"]).reset_index(drop=True)
