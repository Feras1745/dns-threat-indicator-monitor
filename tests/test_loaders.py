import io
from pathlib import Path

import pytest

from dns_monitor.loaders import INDICATOR_COLUMNS, LOG_COLUMNS, load_allowlist, load_indicators, load_logs

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def test_load_sample_log():
    logs, errors = load_logs(DATA_DIR / "dns_log_sample.csv")
    assert len(logs) == 19
    assert list(logs.columns) == LOG_COLUMNS
    assert list(errors["row_no"]) == [21, 22, 23]


def test_load_logs_missing_column_raises():
    with pytest.raises(ValueError, match="client_ip"):
        load_logs(DATA_DIR / "log_missing_column.csv")


def test_load_logs_header_only_raises():
    with pytest.raises(ValueError, match="no data rows"):
        load_logs(DATA_DIR / "log_empty.csv")


def test_load_logs_completely_empty_file_raises():
    with pytest.raises(ValueError, match="empty"):
        load_logs(io.BytesIO(b""))


def test_load_logs_all_bad_rows_keeps_columns():
    csv_text = (
        "timestamp,client_ip,queried_domain,query_type,response_code\n"
        "bad-date,192.0.2.1,example.com,A,NOERROR\n"
    )
    logs, errors = load_logs(io.StringIO(csv_text))
    assert logs.empty
    assert list(logs.columns) == LOG_COLUMNS
    assert len(errors) == 1
    assert errors.loc[0, "row_no"] == 2


def test_load_indicators_empty_and_wrong_header_raise():
    with pytest.raises(ValueError, match="no valid indicators"):
        load_indicators(DATA_DIR / "indicators_empty.csv")

    with pytest.raises(ValueError, match="indicator"):
        load_indicators(DATA_DIR / "indicators_wrong_header.csv")


def test_load_indicators_defanged_and_duplicates():
    indicators, errors = load_indicators(DATA_DIR / "indicators_defanged.csv")
    assert list(indicators["clean_indicator"]) == ["bad.test"]
    assert errors.empty

    dup_csv = io.StringIO("indicator,description\nbad.test,First\nBAD.test.,Duplicate\n")
    indicators, errors = load_indicators(dup_csv)
    assert len(indicators) == 1
    assert indicators.loc[0, "clean_indicator"] == "bad.test"
    assert len(errors) == 1
    assert errors.loc[0, "row_no"] == 3


def test_load_allowlist():
    allowed, errors = load_allowlist(DATA_DIR / "allowlist.csv")
    assert allowed == {"repeat.example", "bad.test"}
    assert errors.empty

    bad_allow = io.StringIO("domain\ngood.example\nbad..domain\n")
    allowed, errors = load_allowlist(bad_allow)
    assert allowed == {"good.example"}
    assert list(errors["row_no"]) == [3]


def test_load_indicators_legacy_two_column_defaults():
    indicators, errors = load_indicators(DATA_DIR / "indicators.csv")
    assert errors.empty
    assert list(indicators.columns) == INDICATOR_COLUMNS
    assert list(indicators["source"]) == ["Local", "Local"]
    assert list(indicators["confidence"]) == ["Medium", "Medium"]
    assert list(indicators["severity"]) == ["Medium", "Medium"]
    assert list(indicators["date"]) == ["", ""]


def test_load_indicators_full_six_column_threat_intel():
    csv_text = (
        "indicator,description,source,confidence,severity,date\n"
        "bad[.]test,C2 beacon,URLhaus Feed, high , HIGH ,2026-12-10\n"
        "phish.example,Credential harvest,OpenPhish,low,medium,2026-12-15\n"
    )
    indicators, errors = load_indicators(io.StringIO(csv_text))
    assert errors.empty
    assert list(indicators["clean_indicator"]) == ["bad.test", "phish.example"]
    assert list(indicators["source"]) == ["URLhaus Feed", "OpenPhish"]
    assert list(indicators["confidence"]) == ["High", "Low"]
    assert list(indicators["severity"]) == ["High", "Medium"]
    assert list(indicators["date"]) == ["2026-12-10", "2026-12-15"]


def test_load_indicators_partial_optional_and_invalid_ti_levels():
    csv_text = (
        "indicator,description,source,confidence,severity,date\n"
        "valid.example,Partial fields,, , ,2026-12-18\n"
        "bad-conf.example,Bad confidence,ThreatFox,Critical,High,2026-12-18\n"
        "bad-sev.example,Bad severity,ThreatFox,High,Extreme,2026-12-18\n"
    )
    indicators, errors = load_indicators(io.StringIO(csv_text))
    assert len(indicators) == 1
    assert indicators.loc[0, "clean_indicator"] == "valid.example"
    assert indicators.loc[0, "source"] == "Local"
    assert indicators.loc[0, "confidence"] == "Medium"
    assert indicators.loc[0, "severity"] == "Medium"
    assert indicators.loc[0, "date"] == "2026-12-18"

    assert list(errors["row_no"]) == [3, 4]
    assert "confidence" in errors.loc[0, "reason"].lower()
    assert "severity" in errors.loc[1, "reason"].lower()
