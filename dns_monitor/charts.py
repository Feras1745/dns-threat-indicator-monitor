"""Tables and pictures for the extra charts."""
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


def tree_picture(tree, steps, clue_names):
    """Return the tunnelling tree as Graphviz text, with the path of one finding in red."""
    path = [step["answer"].split()[1] == "<=" for step in steps]
    lines = ["digraph tree {", 'node [shape=box, style="rounded,filled", fillcolor=white, '
             'fontname="Helvetica", fontsize=11];', 'edge [fontname="Helvetica", fontsize=10];']

    def draw(node, name, depth, on_path):
        border = ', color="#c62828", penwidth=3' if on_path else ', color="#9e9e9e"'
        if node.is_leaf:
            attack = node.counts.get("Tunnelling", 0)
            total = sum(node.counts.values())
            suspicious = attack > node.counts.get("Normal", 0)
            title = "WARN: may be tunnelling" if suspicious else "Looks normal"
            fill = "#fde0dc" if suspicious else "#e8f5e9"
            lines.append(f'{name} [label="{title}\\n{attack} of {total} training examples '
                         f'were attacks", fillcolor="{fill}"{border}];')
            return
        lines.append(f'{name} [label="{clue_names[node.feature]} <= {node.threshold:.2f} ?"{border}];')
        for child, is_left, text in ((node.left, True, "yes"), (node.right, False, "no")):
            taken = on_path and depth < len(path) and path[depth] == is_left
            style = ' color="#c62828", penwidth=3' if taken else ' color="#9e9e9e"'
            lines.append(f'{name} -> {name}{int(is_left)} [label=" {text}",{style}];')
            draw(child, f"{name}{int(is_left)}", depth + 1, taken)

    draw(tree.root, "n", 0, True)
    lines.append("}")
    return "\n".join(lines)
