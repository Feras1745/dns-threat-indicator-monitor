import io

import pandas as pd
import pytest

from dns_monitor import FINDING_COLUMNS
from dns_monitor.export import DISCLAIMER, defang_text, safe_cell, summary_report, to_csv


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
    df = pd.DataFrame(
        [
            {
                "domain": "bad.test",
                "count": -5,
                "note": "=cmd|' /C calc'!A0",
            }
        ]
    )
    csv_text = to_csv(df)

    # Original DataFrame must remain untouched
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
    findings = pd.DataFrame(
        [
            {
                "priority": "High",
                "finding_id": "exact|192.0.2.10|bad.test|2026-12-01 10:00:05|3",
                "method": "exact",
                "client_ip": "192.0.2.10",
                "domain": "bad.test",
                "timestamp": pd.Timestamp("2026-12-01 10:00:05"),
                "indicator": "bad.test",
                "count": 1,
                "row_numbers": "3",
                "response_code": "NXDOMAIN",
                "explanation": "Review needed; this is not proof of compromise.",
                "status": "Needs review",
            }
        ]
    )

    report = summary_report(findings)
    assert "Total findings: 1" in report
    assert "bad[.]test" in report
    assert "bad.test" not in report
    assert "| priority | method | client | domain | count | status |" in report
    assert report.endswith(DISCLAIMER)


def test_summary_report_empty_table():
    empty = pd.DataFrame(columns=FINDING_COLUMNS)
    report = summary_report(empty)
    assert "Total findings: 0" in report
    assert report.endswith(DISCLAIMER)


def test_to_csv_escapes_threat_intel_and_xai_fields():
    df = pd.DataFrame(
        [
            {
                "domain": "bad.test",
                "source": "=HYPERLINK(\"http://evil.example\")",
                "confidence": "+High",
                "severity": "-High",
                "date": "@2026-12-20",
                "xai_path": "\troot -> exact_match -> High",
            }
        ]
    )
    csv_text = to_csv(df)
    parsed = pd.read_csv(io.StringIO(csv_text))
    assert parsed.loc[0, "source"].startswith("'=")
    assert parsed.loc[0, "confidence"] == "'+High"
    assert parsed.loc[0, "severity"] == "'-High"
    assert parsed.loc[0, "date"] == "'@2026-12-20"
    assert parsed.loc[0, "xai_path"].startswith("'\t")


def test_defang_text_and_summary_report_with_threat_intel():
    assert (
        defang_text("https://urlhaus.abuse.ch/downloads/text/")
        == "hxxps://urlhaus[.]abuse[.]ch/downloads/text/"
    )
    assert defang_text("HTTP://feed.example.org/ioc") == "hxxp://feed[.]example[.]org/ioc"
    assert defang_text("bad[.]test") == "bad[.]test"

    findings = pd.DataFrame(
        [
            {
                "priority": "High",
                "finding_id": "exact|192.0.2.10|bad.test|2026-12-01 10:00:05|3",
                "method": "exact",
                "client_ip": "192.0.2.10",
                "domain": "bad.test",
                "timestamp": pd.Timestamp("2026-12-01 10:00:05"),
                "indicator": "bad.test",
                "count": 1,
                "row_numbers": "3",
                "response_code": "NXDOMAIN",
                "explanation": "Review needed; this is not proof of compromise.",
                "status": "Needs review",
                "source": "https://urlhaus.abuse.ch",
                "confidence": "High",
            }
        ]
    )
    report = summary_report(findings)
    assert "| priority | method | client | domain | count | status | source | confidence |" in report
    assert "hxxps://urlhaus[.]abuse[.]ch" in report
    assert "https://urlhaus.abuse.ch" not in report
    assert "bad[.]test" in report
    assert "| High |" in report
    assert report.endswith(DISCLAIMER)
