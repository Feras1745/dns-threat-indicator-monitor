from datetime import datetime
from pathlib import Path

import pandas as pd

from dns_monitor import FINDING_COLUMNS
from dns_monitor.frequency import detect_frequency
from dns_monitor.loaders import load_allowlist, load_indicators, load_logs
from dns_monitor.matching import (
    ALLOWLIST_CONFLICT_LABEL,
    add_priority,
    apply_allowlist,
    domain_matches_allowlist,
    match_indicators,
)

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def test_match_indicators_switch_off():
    logs, _ = load_logs(DATA_DIR / "dns_log_sample.csv")
    indicators, _ = load_indicators(DATA_DIR / "indicators.csv")

    findings = match_indicators(logs, indicators, use_suffix=False)
    assert list(findings.columns) == FINDING_COLUMNS
    assert len(findings) == 1
    assert findings.loc[0, "row_numbers"] == "3"
    assert findings.loc[0, "method"] == "exact"
    assert findings.loc[0, "domain"] == "bad.test"
    assert findings.loc[0, "explanation"].endswith("Review needed; this is not proof of compromise.")


def test_match_indicators_switch_on_respects_dot_boundaries():
    logs, _ = load_logs(DATA_DIR / "dns_log_sample.csv")
    indicators, _ = load_indicators(DATA_DIR / "indicators.csv")

    findings = match_indicators(logs, indicators, use_suffix=True)
    assert list(findings["row_numbers"]) == ["3", "4"]
    assert list(findings["method"]) == ["exact", "suffix"]
    # Rows 5 (notbad.test) and 6 (bad.test.example) must never match bad.test
    assert "5" not in set(findings["row_numbers"])
    assert "6" not in set(findings["row_numbers"])


def test_longest_matching_indicator_wins():
    logs = pd.DataFrame(
        [
            {
                "row_no": 2,
                "timestamp": pd.Timestamp("2026-12-01 10:00:00"),
                "client_ip": "192.0.2.10",
                "queried_domain": "host.a.bad.test",
                "clean_domain": "host.a.bad.test",
                "query_type": "A",
                "response_code": "NXDOMAIN",
            }
        ]
    )
    indicators = pd.DataFrame(
        [
            {"indicator": "bad.test", "clean_indicator": "bad.test", "description": "Parent"},
            {"indicator": "a.bad.test", "clean_indicator": "a.bad.test", "description": "Child"},
        ]
    )

    findings = match_indicators(logs, indicators, use_suffix=True)
    assert len(findings) == 1
    assert findings.loc[0, "method"] == "suffix"
    assert findings.loc[0, "indicator"] == "a.bad.test"


def test_apply_allowlist_keeps_exact_and_suffix_removes_behavioral():
    logs, _ = load_logs(DATA_DIR / "dns_log_sample.csv")
    indicators, _ = load_indicators(DATA_DIR / "indicators.csv")
    allowlist, _ = load_allowlist(DATA_DIR / "allowlist.csv")

    ind_findings = match_indicators(logs, indicators, use_suffix=True)
    freq_findings = detect_frequency(logs)
    sub_finding = pd.DataFrame(
        [
            {
                "finding_id": "many_subdomains|192.0.2.23|bad.test|2026-12-01 10:06:00|2;3;4;5;6",
                "method": "many_subdomains",
                "client_ip": "192.0.2.23",
                "domain": "bad.test",
                "timestamp": pd.Timestamp("2026-12-01 10:06:00"),
                "indicator": "",
                "count": 5,
                "row_numbers": "2;3;4;5;6",
                "response_code": "NXDOMAIN",
                "explanation": "Test. Review needed; this is not proof of compromise.",
            }
        ],
        columns=FINDING_COLUMNS,
    )

    combined = pd.concat([ind_findings, freq_findings, sub_finding], ignore_index=True)
    kept, removed = apply_allowlist(combined, allowlist)

    # Exact (bad.test) and suffix (a.bad.test) stay; frequency (repeat.example) and many_subdomains (bad.test) removed
    assert list(kept["method"]) == ["exact", "suffix"]
    assert set(removed["method"]) == {"frequency", "many_subdomains"}
    assert len(removed) == 2


def test_add_priority_ordering():
    rows = [
        ("frequency", datetime(2026, 12, 1, 10, 0, 0)),
        ("suffix", datetime(2026, 12, 1, 10, 2, 0)),
        ("exact", datetime(2026, 12, 1, 10, 5, 0)),
        ("many_subdomains", datetime(2026, 12, 1, 10, 1, 0)),
    ]
    findings = pd.DataFrame(
        [
            {
                "finding_id": f"{m}|{i}",
                "method": m,
                "client_ip": "192.0.2.1",
                "domain": "example.test",
                "timestamp": pd.Timestamp(ts),
                "indicator": "",
                "count": 1,
                "row_numbers": str(i),
                "response_code": "NOERROR",
                "explanation": "Review needed; this is not proof of compromise.",
            }
            for i, (m, ts) in enumerate(rows, start=2)
        ],
        columns=FINDING_COLUMNS,
    )

    prioritized = add_priority(findings)
    assert list(prioritized["priority"]) == ["High", "Medium", "Medium", "Low"]
    assert list(prioritized["method"]) == ["exact", "many_subdomains", "suffix", "frequency"]


def test_allowlist_conflict_flags_exact_and_suffix_without_hiding():
    logs, _ = load_logs(DATA_DIR / "dns_log_sample.csv")
    indicators, _ = load_indicators(DATA_DIR / "indicators.csv")
    allowlist, _ = load_allowlist(DATA_DIR / "allowlist.csv")  # contains repeat.example & bad.test

    ind_findings = match_indicators(logs, indicators, use_suffix=True)
    kept, removed = apply_allowlist(ind_findings, allowlist)

    # Exact (bad.test) and suffix (a.bad.test) are NEVER hidden and BOTH flag conflict
    assert len(removed) == 0
    assert len(kept) == 2
    assert list(kept["in_allowlist"]) == [True, True]
    assert list(kept["allowlist_status"]) == [ALLOWLIST_CONFLICT_LABEL, ALLOWLIST_CONFLICT_LABEL]
    assert domain_matches_allowlist("sub.bad.test", allowlist) is True
    assert domain_matches_allowlist("notbad.test", allowlist) is False

    # Without allowlist, no conflict is flagged
    kept_no_allow, _ = apply_allowlist(ind_findings, set())
    assert list(kept_no_allow["in_allowlist"]) == [False, False]
    assert list(kept_no_allow["allowlist_status"]) == ["No", "No"]
