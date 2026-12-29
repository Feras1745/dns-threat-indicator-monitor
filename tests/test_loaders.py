import io
from pathlib import Path

import pytest

from dns_monitor.loaders import LOG_COLUMNS, load_allowlist, load_indicators, load_logs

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
    # A name with no dot is too broad, so it is rejected.
    one_part = io.StringIO("indicator,description\ntest,Too broad\nbad.test,Fine\n")
    indicators, errors = load_indicators(one_part)
    assert list(indicators["clean_indicator"]) == ["bad.test"]
    assert list(errors["row_no"]) == [2]


def test_load_allowlist():
    allowed, errors = load_allowlist(DATA_DIR / "allowlist.csv")
    assert allowed == {"repeat.example", "bad.test"}
    assert errors.empty
    bad_allow = io.StringIO("domain\ngood.example\nbad..domain\n")
    allowed, errors = load_allowlist(bad_allow)
    assert allowed == {"good.example"}
    assert list(errors["row_no"]) == [3]


HEADER = "timestamp,client_ip,queried_domain,query_type,response_code\n"
GOOD = "2026-12-01 10:00:00,192.0.2.10,bad.test,A,NOERROR\n"


def test_row_with_extra_values_is_rejected():
    broken = "2026-12-01 10:00:00,192.0.2.10,bad,.test,A,NOERROR\n"
    logs, errors = load_logs(io.StringIO(HEADER + broken + GOOD))
    assert list(logs["row_no"]) == [3]
    assert list(errors["row_no"]) == [2]


def test_year_outside_range_is_rejected():
    logs, errors = load_logs(io.StringIO(HEADER + GOOD.replace("2026", "9999") + GOOD))
    assert len(logs) == 1
    assert list(errors["row_no"]) == [2]


@pytest.mark.parametrize("data", [
    b"timestamp," + HEADER.encode() + GOOD.encode(),
    (HEADER + GOOD).replace("bad", "b\x00ad").encode(),
    (HEADER + '2026-12-01 10:00:00,192.0.2.10,"bad.test,A,NOERROR\n').encode(),
    (HEADER + GOOD).encode("utf-16"),
])
def test_broken_files_give_a_clear_error(data):
    with pytest.raises(ValueError):
        load_logs(io.BytesIO(data))


# ---------------------------------------------------------------- threat intelligence columns
def write_indicators(tmp_path, text):
    path = tmp_path / "indicators.csv"
    path.write_text(text, encoding="utf-8")
    return path


def test_old_two_column_indicator_file_gets_defaults(tmp_path):
    path = write_indicators(tmp_path, "indicator,description\nbad.test,Fictional\n")
    indicators, errors = load_indicators(path)
    assert errors.empty
    row = indicators.iloc[0]
    assert (row["source"], row["confidence"], row["severity"], row["date"]) == ("unknown", "Medium", "Medium", "")


def test_indicator_file_with_only_the_indicator_column_still_loads(tmp_path):
    indicators, errors = load_indicators(write_indicators(tmp_path, "indicator\nbad.test\n"))
    assert errors.empty
    assert list(indicators["clean_indicator"]) == ["bad.test"]
    assert indicators.loc[0, "description"] == ""


def test_full_threat_intel_columns_are_read(tmp_path):
    path = write_indicators(
        tmp_path,
        "indicator,description,source,confidence,severity,date\n"
        "bad.test,Fictional,class-lab,HIGH,low,2026-12-01\n",
    )
    indicators, errors = load_indicators(path)
    assert errors.empty
    row = indicators.iloc[0]
    # Levels are accepted in any letter case and stored the same way every time.
    assert (row["source"], row["confidence"], row["severity"], row["date"]) == (
        "class-lab", "High", "Low", "2026-12-01")


def test_bad_confidence_severity_and_date_reject_only_that_row(tmp_path):
    path = write_indicators(
        tmp_path,
        "indicator,description,source,confidence,severity,date\n"
        "good.test,ok,lab,high,high,2026-12-01\n"
        "bad-conf.test,x,lab,certain,high,2026-12-01\n"
        "bad-sev.test,x,lab,high,huge,2026-12-01\n"
        "bad-date.test,x,lab,high,high,01/12/2026\n"
        "bad-day.test,x,lab,high,high,2026-02-31\n",
    )
    indicators, errors = load_indicators(path)
    assert list(indicators["clean_indicator"]) == ["good.test"]
    assert list(errors["row_no"]) == [3, 4, 5, 6]
    reasons = list(errors["reason"])
    assert reasons[0].startswith("Invalid confidence: 'certain'")
    assert reasons[1].startswith("Invalid severity: 'huge'")
    assert reasons[2].startswith("Invalid date: '01/12/2026'")
    assert reasons[3].startswith("Invalid date: '2026-02-31'")


def test_intel_columns_do_not_break_the_dot_and_duplicate_rules(tmp_path):
    path = write_indicators(
        tmp_path,
        "indicator,description,source,confidence,severity,date\n"
        "test,one part,lab,high,high,2026-12-01\n"
        "bad.test,first,lab,high,high,2026-12-01\n"
        "BAD.test,again,lab,low,low,2026-12-02\n",
    )
    indicators, errors = load_indicators(path)
    assert list(indicators["clean_indicator"]) == ["bad.test"]
    assert [reason.split(":")[0] for reason in errors["reason"]] == ["Indicator needs a dot", "Duplicate indicator"]


def test_empty_lines_are_ignored_and_line_numbers_stay():
    log = io.StringIO("timestamp,client_ip,queried_domain,query_type,response_code\n"
                      "2026-12-01 08:00:00,192.0.2.10,a.example,A,NOERROR\n"
                      "\n,,,,\n"
                      "2026-12-01 08:00:05,192.0.2.10,b.example,A,NOERROR\n\n")
    rows, errors = load_logs(log)
    assert (list(rows["row_no"]), len(errors)) == ([2, 5], 0)
