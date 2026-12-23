from datetime import datetime
from pathlib import Path

import pandas as pd

from dns_monitor import FINDING_COLUMNS
from dns_monitor.frequency import detect_frequency
from dns_monitor.loaders import load_allowlist, load_indicators, load_logs
from dns_monitor.matching import add_priority, apply_allowlist, match_indicators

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
    assert "in log row 3." in findings.loc[0, "explanation"]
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
    logs = pd.DataFrame([{
        "row_no": 2, "timestamp": pd.Timestamp("2026-12-01 10:00:00"), "client_ip": "192.0.2.10",
        "queried_domain": "host.a.bad.test", "clean_domain": "host.a.bad.test", "query_type": "A",
        "response_code": "NXDOMAIN",
    }])
    indicators = pd.DataFrame([
        {"indicator": "bad.test", "clean_indicator": "bad.test", "description": "Parent"},
        {"indicator": "a.bad.test", "clean_indicator": "a.bad.test", "description": "Child"},
    ])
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
    sub_finding = pd.DataFrame([{
        "finding_id": "many_subdomains|192.0.2.23|bad.test|2026-12-01 10:06:00|2;3;4;5;6",
        "method": "many_subdomains", "client_ip": "192.0.2.23", "domain": "bad.test",
        "timestamp": pd.Timestamp("2026-12-01 10:06:00"), "indicator": "", "count": 5,
        "row_numbers": "2;3;4;5;6", "response_code": "NXDOMAIN",
        "explanation": "Test. Review needed; this is not proof of compromise.",
    }], columns=FINDING_COLUMNS)
    combined = pd.concat([ind_findings, freq_findings, sub_finding], ignore_index=True)
    kept, removed = apply_allowlist(combined, allowlist)
    assert list(kept["method"]) == ["exact", "suffix"]
    assert set(removed["method"]) == {"frequency", "many_subdomains"}
    assert len(removed) == 2


def test_add_priority_ordering():
    rows = [
        ("frequency", datetime(2026, 12, 1, 10, 0, 0)), ("suffix", datetime(2026, 12, 1, 10, 2, 0)),
        ("exact", datetime(2026, 12, 1, 10, 5, 0)), ("many_subdomains", datetime(2026, 12, 1, 10, 1, 0)),
    ]
    findings = pd.DataFrame([
        {"finding_id": f"{m}|{i}", "method": m, "client_ip": "192.0.2.1", "domain": "example.test",
         "timestamp": pd.Timestamp(ts), "indicator": "", "count": 1, "row_numbers": str(i),
         "response_code": "NOERROR", "explanation": "Review needed; this is not proof of compromise."}
        for i, (m, ts) in enumerate(rows, start=2)
    ], columns=FINDING_COLUMNS)
    prioritized = add_priority(findings)
    assert list(prioritized["priority"]) == ["High", "Medium", "Medium", "Low"]
    assert list(prioritized["method"]) == ["exact", "many_subdomains", "suffix", "frequency"]


def test_no_match_gives_empty_table_with_columns():
    logs, _ = load_logs(DATA_DIR / "dns_log_sample.csv")
    indicators = pd.DataFrame([{"clean_indicator": "nothing.test", "description": ""}])
    findings = match_indicators(logs, indicators)
    assert findings.empty
    assert list(findings.columns) == FINDING_COLUMNS


def test_allowlist_also_hides_beaconing_but_never_an_indicator_match():
    from dns_monitor.matching import ALLOWLIST_HIDES
    assert ALLOWLIST_HIDES == ["frequency", "many_subdomains", "beaconing", "ai_tunnelling"]
    rows = [("beaconing", "mail.example"), ("beaconing", "evil.test"),
            ("exact", "mail.example"), ("suffix", "mail.example")]
    findings = pd.DataFrame([
        {"finding_id": f"{m}|{d}", "method": m, "client_ip": "192.0.2.1", "domain": d,
         "timestamp": pd.Timestamp("2026-12-01 10:00:00"), "indicator": "", "count": 5,
         "row_numbers": "2", "response_code": "NOERROR",
         "explanation": "Review needed; this is not proof of compromise."}
        for m, d in rows
    ], columns=FINDING_COLUMNS)
    kept, removed = apply_allowlist(findings, {"mail.example"})
    # The allowlisted beacon is hidden. The other beacon, and both indicator matches, stay.
    assert list(removed["method"]) == ["beaconing"] and list(removed["domain"]) == ["mail.example"]
    assert sorted(zip(kept["method"], kept["domain"])) == [
        ("beaconing", "evil.test"), ("exact", "mail.example"), ("suffix", "mail.example")]
