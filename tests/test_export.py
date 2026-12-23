import io

import pandas as pd
import pytest

from dns_monitor import FINDING_COLUMNS
from dns_monitor.export import DISCLAIMER, safe_cell, summary_report, to_csv


@pytest.mark.parametrize("prefix", ["=", "+", "-", "@", "\t", "\r"])
def test_safe_cell_escapes_formula_prefixes(prefix):
    raw = f"{prefix}SUM(A1:A2)"
    assert safe_cell(raw) == f"'{raw}"


def test_safe_cell_leaves_normal_text_and_numbers_unchanged():
    assert safe_cell("Normal analyst note") == "Normal analyst note"
    assert safe_cell("") == ""
    assert safe_cell(-5) == -5
    assert safe_cell(42) == 42


def test_to_csv_neutralizes_cells_without_mutating_original():
    df = pd.DataFrame([{"domain": "bad.test", "count": -5, "note": "=cmd|' /C calc'!A0"}])
    csv_text = to_csv(df)
    assert df.loc[0, "note"] == "=cmd|' /C calc'!A0"
    assert df.loc[0, "count"] == -5
    parsed = pd.read_csv(io.StringIO(csv_text))
    assert parsed.loc[0, "note"] == "'=cmd|' /C calc'!A0"
    assert parsed.loc[0, "count"] == -5


def test_to_csv_empty_dataframe_returns_header_only():
    empty = pd.DataFrame(columns=FINDING_COLUMNS)
    lines = to_csv(empty).strip().splitlines()
    assert lines == [",".join(FINDING_COLUMNS)]


def test_summary_report_defangs_domains_and_includes_counts():
    findings = pd.DataFrame([{
        "priority": "High", "finding_id": "exact|192.0.2.10|bad.test|2026-12-01 10:00:05|3", "method": "exact",
        "client_ip": "192.0.2.10", "domain": "bad.test", "timestamp": pd.Timestamp("2026-12-01 10:00:05"),
        "indicator": "bad.test", "count": 1, "row_numbers": "3", "response_code": "NXDOMAIN",
        "explanation": "Review needed; this is not proof of compromise.", "status": "Needs review",
    }])
    report = summary_report(findings)
    assert "Total findings: 1" in report
    assert "bad[.]test" in report
    assert "bad.test" not in report
    assert "| priority | method | client | domain | count | status |" in report
    assert report.endswith(DISCLAIMER)


def test_summary_report_counts_by_priority_in_order():
    base = {"client_ip": "192.0.2.10", "domain": "bad.test", "count": 1, "status": "Needs review"}
    findings = pd.DataFrame([
        {**base, "method": "frequency", "priority": "Low"},
        {**base, "method": "exact", "priority": "High"},
        {**base, "method": "suffix", "priority": "High"},
    ])
    report = summary_report(findings)
    assert "## Counts by Priority\n- High: 2\n- Low: 1\n" in report
    assert "Medium" not in report.split("## Counts by Method")[0]


def test_summary_report_empty_table():
    empty = pd.DataFrame(columns=FINDING_COLUMNS)
    report = summary_report(empty)
    assert "Total findings: 0" in report
    assert report.endswith(DISCLAIMER)


# ---------------------------------------------------------------- threat intelligence and reasons
def one_finding(**extra):
    row = {
        "priority": "High", "finding_id": "exact|192.0.2.10|bad.test|2026-12-01 10:00:05|3", "method": "exact",
        "client_ip": "192.0.2.10", "domain": "bad.test", "timestamp": pd.Timestamp("2026-12-01 10:00:05"),
        "indicator": "bad.test", "count": 1, "row_numbers": "3", "response_code": "NXDOMAIN",
        "explanation": "Review needed; this is not proof of compromise.", "status": "Needs review",
    }
    row.update(extra)
    return pd.DataFrame([row])


def test_defang_text_breaks_links_and_table_separators():
    from dns_monitor.export import defang_text, plain_text
    assert defang_text("https://evil.test/a") == "hxxps://evil[.]test/a"
    assert defang_text("HTTP://evil.test") == "hxxp://evil[.]test"
    assert defang_text("a|b\nc") == "a\\|b c"
    assert plain_text("cv (0.05) <= 0.25 | x") == "cv (0.05) <= 0.25 \\| x"


def test_summary_report_adds_source_confidence_and_reason_columns_only_when_present():
    plain = summary_report(one_finding())
    assert "| priority | method | client | domain | count | status |" in plain
    assert "source" not in plain

    rich = summary_report(one_finding(source="class.lab", confidence="High",
                                      xai_path="inter_arrival_cv (0.05) <= 0.25 -> High"))
    assert "| priority | method | client | domain | count | status | source | confidence | reason |" in rich
    assert "class[.]lab" in rich
    assert "| High |" in rich
    assert "inter_arrival_cv (0.05) <= 0.25 -> High" in rich
    assert "bad.test" not in rich


def test_summary_report_cannot_be_broken_by_text_from_a_file():
    report = summary_report(one_finding(source="x|y https://evil.test", confidence="High", xai_path="ok"))
    row = [line for line in report.splitlines() if line.startswith("| High")][0]
    assert "hxxps://evil[.]test" in row
    assert "x\\|y" in row


def test_to_csv_leaves_out_the_step_list_and_keeps_the_rest():
    table = one_finding(xai_nodes=[{"node": "1"}], source="=bad", xai_path="a -> High")
    parsed = pd.read_csv(io.StringIO(to_csv(table)))
    assert "xai_nodes" not in parsed.columns
    assert parsed.loc[0, "source"] == "'=bad"
    assert parsed.loc[0, "xai_path"] == "a -> High"
