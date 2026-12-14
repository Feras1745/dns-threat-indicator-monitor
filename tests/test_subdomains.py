from datetime import datetime, timedelta

import pandas as pd
import pytest

from dns_monitor import FINDING_COLUMNS
from dns_monitor.subdomains import detect_many_subdomains, parent_domain

START = datetime(2026, 12, 1, 10, 6, 0)


def make_logs(names, step=10, client="192.0.2.23"):
    return pd.DataFrame(
        {
            "row_no": range(2, len(names) + 2),
            "timestamp": [START + timedelta(seconds=i * step) for i in range(len(names))],
            "client_ip": client,
            "clean_domain": names,
            "response_code": "NXDOMAIN",
        }
    )


FIVE = [f"{x}.tunnel.example" for x in "abcde"]


def test_five_different_names_alert():
    result = detect_many_subdomains(make_logs(FIVE))
    assert list(result.columns) == FINDING_COLUMNS
    assert len(result) == 1
    assert result.loc[0, "domain"] == "tunnel.example"
    assert result.loc[0, "count"] == 5
    assert result.loc[0, "row_numbers"] == "2;3;4;5;6"


def test_same_name_repeated_does_not_alert():
    assert detect_many_subdomains(make_logs(["a.tunnel.example"] * 8, step=5)).empty


def test_four_names_do_not_alert():
    assert detect_many_subdomains(make_logs(FIVE[:4])).empty


def test_slow_queries_do_not_alert():
    assert detect_many_subdomains(make_logs(FIVE, step=30)).empty


def test_clients_are_counted_separately():
    logs = pd.concat([make_logs(FIVE[:3]), make_logs(FIVE[3:], client="192.0.2.24")])
    assert detect_many_subdomains(logs).empty


def test_reverse_lookups_do_not_alert():
    names = [f"{number}.2.0.192.in-addr.arpa" for number in range(1, 6)]
    assert detect_many_subdomains(make_logs(names)).empty


@pytest.mark.parametrize(
    "name, parent",
    [
        ("a.tunnel.example", "tunnel.example"),
        ("tunnel.example", None),
        ("localhost", None),
        ("www.uni.edu.eg", "uni.edu.eg"),
        ("uni.edu.eg", None),
    ],
)
def test_parent_domain(name, parent):
    assert parent_domain(name) == parent


def test_bad_settings():
    with pytest.raises(ValueError):
        detect_many_subdomains(make_logs(FIVE), threshold=1)
    with pytest.raises(ValueError):
        detect_many_subdomains(make_logs(FIVE), window_minutes=0)
