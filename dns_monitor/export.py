"""Safe CSV export (formula-injection mitigation) and defanged Markdown summary reports."""
from dns_monitor.matching import PRIORITY_BY_METHOD

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
DISCLAIMER = "Findings are warnings for review. They are not proof of compromise."


def safe_cell(value):
    """Prefix string values starting with spreadsheet formula characters with a single quote."""
    if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
        return f"'{value}"
    return value


def to_csv(findings):
    """Return CSV text for findings with formula-like string cells neutralized."""
    table = findings.copy()
    for col in table.columns:
        table[col] = table[col].map(safe_cell)
    return table.to_csv(index=False)


def _format_counts(series):
    counts = series.value_counts()
    return [f"- {key}: {count}" for key, count in counts.items()]


def summary_report(findings):
    """Build a Markdown summary report with defanged domains and review disclaimer."""
    lines = [
        "# DNS Threat Indicator Monitoring Summary",
        "",
        f"Total findings: {len(findings)}",
        "",
    ]

    if not findings.empty:
        statuses = (
            findings["status"]
            if "status" in findings.columns
            else findings["method"].map(lambda _: "Needs review")
        )
        priorities = (
            findings["priority"]
            if "priority" in findings.columns
            else findings["method"].map(PRIORITY_BY_METHOD).fillna("Low")
        )

        lines.append("## Counts by Method")
        lines.extend(_format_counts(findings["method"]))
        lines.append("")

        lines.append("## Counts by Client")
        lines.extend(_format_counts(findings["client_ip"]))
        lines.append("")

        lines.append("## Counts by Status")
        lines.extend(_format_counts(statuses))
        lines.append("")

        lines.append("## Findings")
        lines.append("")
        lines.append("| priority | method | client | domain | count | status |")
        lines.append("| --- | --- | --- | --- | --- | --- |")

        for idx, (_, row) in enumerate(findings.iterrows()):
            defanged = str(row["domain"]).replace(".", "[.]")
            priority = priorities.iloc[idx]
            status = statuses.iloc[idx]
            lines.append(
                f"| {priority} | {row['method']} | {row['client_ip']} | "
                f"{defanged} | {row['count']} | {status} |"
            )
        lines.append("")

    lines.append(DISCLAIMER)
    return "\n".join(lines)
