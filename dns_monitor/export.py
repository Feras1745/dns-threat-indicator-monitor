"""Safe CSV export (formula-injection mitigation) and defanged Markdown summary reports."""
import re

from dns_monitor.matching import PRIORITY_BY_METHOD

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
DISCLAIMER = "These are warnings to check. They are not proof of an attack."


def safe_cell(value):
    """Prefix string values starting with spreadsheet formula characters with a single quote."""
    if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
        return f"'{value}"
    return value


def defang_text(value):
    """Make text from a file safe to print in a Markdown table.

    Web addresses and dots are broken up so nothing can turn into a clickable link,
    and the table separator is escaped so a value cannot break the table.
    """
    text = " ".join(str(value).split())
    text = re.sub(r"(?i)https://", "hxxps://", text)
    text = re.sub(r"(?i)http://", "hxxp://", text)
    return text.replace(".", "[.]").replace("|", "\\|")


def plain_text(value):
    """Keep one line of text and escape the table separator. Dots stay as they are."""
    return " ".join(str(value).split()).replace("|", "\\|")


def to_csv(findings):
    """Return CSV text for findings with formula-like string cells neutralized."""
    # xai_nodes is a list of steps for the screen. It does not fit in one CSV cell.
    table = findings.drop(columns=["xai_nodes", "ai_details"], errors="ignore")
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

        lines.append("## Counts by Priority")
        counts = priorities.value_counts()
        lines.extend(f"- {level}: {counts[level]}" for level in ("High", "Medium", "Low") if level in counts)
        lines.append("")

        if "ai_flag" in findings.columns:
            lines.append(f"Flagged by the AI tunnelling detector: {int((findings['ai_flag'] == 'yes').sum())}")
            lines.append("")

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
        # Extra columns appear only when the findings have them (threat intelligence and the reason).
        extra = [(name, defang_text if name == "source" else plain_text)
                 for name in ("source", "confidence", "xai_path") if name in findings.columns]
        headers = ["priority", "method", "client", "domain", "count", "status"]
        headers += ["reason" if name == "xai_path" else name for name, _ in extra]
        lines.append("| " + " | ".join(headers) + " |")
        lines.append("| " + " | ".join("---" for _ in headers) + " |")

        for idx, (_, row) in enumerate(findings.iterrows()):
            cells = [priorities.iloc[idx], row["method"], row["client_ip"],
                     defang_text(row["domain"]), row["count"], statuses.iloc[idx]]
            cells += [clean(row[name]) for name, clean in extra]
            lines.append("| " + " | ".join(str(cell) for cell in cells) + " |")
        lines.append("")

    lines.append(DISCLAIMER)
    return "\n".join(lines)
