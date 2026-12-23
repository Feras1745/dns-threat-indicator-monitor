import pandas as pd

from dns_monitor.charts import queries_per_device, response_code_counts


def make_logs(rows):
    """rows are (timestamp text, client, response code)."""
    return pd.DataFrame({
        "timestamp": pd.to_datetime([row[0] for row in rows]),
        "client_ip": [row[1] for row in rows],
        "response_code": [row[2] for row in rows],
    })


LOGS = make_logs([
    ("2026-12-01 10:00:05", "192.0.2.10", "NOERROR"),
    ("2026-12-01 10:00:40", "192.0.2.10", "NOERROR"),
    ("2026-12-01 10:03:10", "192.0.2.10", "NXDOMAIN"),
    ("2026-12-01 10:01:20", "192.0.2.11", "NXDOMAIN"),
])


def test_queries_per_device_counts_each_client_per_minute():
    table = queries_per_device(LOGS)
    assert list(table.columns) == ["192.0.2.10", "192.0.2.11"]
    assert table.loc["2026-12-01 10:00", "192.0.2.10"] == 2
    assert table.loc["2026-12-01 10:03", "192.0.2.10"] == 1
    assert table.loc["2026-12-01 10:01", "192.0.2.11"] == 1


def test_queries_per_device_shows_quiet_minutes_as_zero():
    table = queries_per_device(LOGS)
    assert len(table) == 4                      # 10:00, 10:01, 10:02, 10:03
    assert table.loc["2026-12-01 10:02"].sum() == 0
    assert table.values.sum() == len(LOGS)      # nothing is lost or counted twice


def test_queries_per_device_can_be_limited_to_some_clients():
    table = queries_per_device(LOGS, ["192.0.2.11"])
    assert list(table.columns) == ["192.0.2.11"]
    assert table.values.sum() == 1


def test_queries_per_device_empty_inputs_give_an_empty_table():
    assert queries_per_device(LOGS.iloc[0:0]).empty
    assert queries_per_device(LOGS, ["198.51.100.99"]).empty


def test_response_code_counts_most_common_first():
    table = response_code_counts(LOGS)
    assert list(table["response_code"]) == ["NOERROR", "NXDOMAIN"]
    assert list(table["queries"]) == [2, 2] or list(table["queries"]) == [2, 2]
    assert table["queries"].sum() == len(LOGS)


def test_response_code_counts_empty_log_keeps_the_columns():
    table = response_code_counts(LOGS.iloc[0:0])
    assert list(table.columns) == ["response_code", "queries"]
    assert table.empty


def test_busiest_clients_lists_the_most_active_first():
    from dns_monitor.charts import busiest_clients
    assert busiest_clients(LOGS) == ["192.0.2.10", "192.0.2.11"]
    assert busiest_clients(LOGS, how_many=1) == ["192.0.2.10"]
    assert busiest_clients(LOGS.iloc[0:0]) == []
