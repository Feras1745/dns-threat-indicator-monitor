"""Tables for the two extra charts. Each function returns a table that Streamlit can draw."""
import pandas as pd


def busiest_clients(logs, how_many=3):
    """Return the clients with the most queries, busiest first.

    The chart starts with these, because drawing every device at once is unreadable.
    """
    return list(logs["client_ip"].value_counts().head(how_many).index)


def queries_per_device(logs, clients=None):
    """Return the number of queries per minute for each client.

    One column per client, one row per minute. Minutes with no queries show 0, so a
    quiet period is a visible gap and not a straight line between two busy minutes.
    An empty "clients" list means all clients.
    """
    chosen = logs[logs["client_ip"].isin(clients)] if clients else logs
    if chosen.empty:
        return pd.DataFrame()

    table = (
        chosen.groupby(["client_ip", pd.Grouper(key="timestamp", freq="1min")])
        .size()
        .unstack(level=0, fill_value=0)
    )
    every_minute = pd.date_range(table.index.min(), table.index.max(), freq="1min")
    return table.reindex(every_minute, fill_value=0).rename_axis("minute")


def response_code_counts(logs):
    """Return how many queries got each DNS answer, most common first.

    Many NXDOMAIN answers (the name does not exist) is a common clue for tunnelling.
    """
    counts = logs["response_code"].value_counts()
    return pd.DataFrame({"response_code": counts.index, "queries": counts.values})
