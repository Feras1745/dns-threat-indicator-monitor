from datetime import datetime, timedelta

import pandas as pd
import pytest

from dns_monitor import FINDING_COLUMNS
from dns_monitor.frequency import detect_frequency

START = datetime(2026, 12, 1, 10, 0, 0)


def make_logs(seconds, client="192.0.2.20", domain="repeat.example"):
    """Build log rows at the given number of seconds after START."""
    return pd.DataFrame(
        {
            "row_no": range(2, len(seconds) + 2),
            "timestamp": [START + timedelta(seconds=s) for s in seconds],
            "client_ip": client,
            "clean_domain": domain,
            "response_code": "NOERROR",
        }
    )


def test_threshold_reached():
    result = detect_frequency(make_logs([0, 10, 20, 30, 40]))
    assert len(result) == 1
    assert result.loc[0, "count"] == 5
    assert result.loc[0, "row_numbers"] == "2;3;4;5;6"
    assert "5 times in 40 seconds" in result.loc[0, "explanation"]


def test_one_below_threshold():
    assert detect_frequency(make_logs([0, 10, 20, 30])).empty


def test_exactly_on_the_window_edge():
    assert len(detect_frequency(make_logs([0, 15, 30, 45, 60]))) == 1


def test_just_outside_the_window():
    assert detect_frequency(make_logs([0, 15, 30, 45, 61])).empty


def test_slow_queries_do_not_alert():
    slow = make_logs([0, 20, 40, 60, 80])
    assert detect_frequency(slow).empty
    assert len(detect_frequency(slow, window_minutes=2)) == 1


def test_long_burst_gives_one_finding():
    result = detect_frequency(make_logs([0, 10, 20, 30, 40, 50, 60, 70, 80]))
    assert len(result) == 1
    assert result.loc[0, "count"] == 9


def test_two_separate_bursts():
    result = detect_frequency(make_logs([0, 1, 2, 3, 4, 600, 601, 602, 603, 604]))
    assert list(result["count"]) == [5, 5]


def test_clients_are_counted_separately():
    first = make_logs([0, 1, 2], client="192.0.2.20")
    second = make_logs([3, 4, 5], client="192.0.2.21")
    assert detect_frequency(pd.concat([first, second], ignore_index=True)).empty


def test_row_order_does_not_matter():
    logs = make_logs([40, 0, 30, 10, 20])
    assert detect_frequency(logs).loc[0, "row_numbers"] == "3;5;6;4;2"


def test_empty_log_keeps_the_columns():
    result = detect_frequency(make_logs([]))
    assert result.empty
    assert list(result.columns) == FINDING_COLUMNS


@pytest.mark.parametrize("settings", [{"threshold": 1}, {"window_minutes": 0}])
def test_bad_settings_are_rejected(settings):
    with pytest.raises(ValueError):
        detect_frequency(make_logs([0, 1]), **settings)
