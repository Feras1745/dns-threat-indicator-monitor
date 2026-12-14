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
