"""Safe CSV export (formula-injection mitigation) and defanged Markdown summary reports."""
import re

from dns_monitor.matching import PRIORITY_BY_METHOD

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
DISCLAIMER = "Findings are warnings for review. They are not proof of compromise."


def safe_cell(value):
    """Prefix string values starting with spreadsheet formula characters with a single quote."""
    if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
        return f"'{value}"
    return value


def defang_text(value):
    """Defang URLs and domain-like dots so text can never render as a clickable link."""
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    text = re.sub(r"(?i)https://", "hxxps://", text)
    text = re.sub(r"(?i)http://", "hxxp://", text)
    text = re.sub(r"(?<!\[)\.(?!\])", "[.]", text)
    return text.replace("|", "\\|")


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
    """Build a Markdown summary report with defanged domains/sources and review disclaimer."""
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
        include_source = "source" in findings.columns
        include_confidence = "confidence" in findings.columns
        include_xai = "xai_path" in findings.columns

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

        headers = ["priority", "method", "client", "domain", "count", "status"]
        if include_source:
            headers.append("source")
        if include_confidence:
            headers.append("confidence")
        if include_xai:
            headers.append("xai_path")

        lines.append("| " + " | ".join(headers) + " |")
        lines.append("| " + " | ".join("---" for _ in headers) + " |")

        for idx, (_, row) in enumerate(findings.iterrows()):
            defanged_domain = defang_text(row["domain"])
            priority = priorities.iloc[idx]
            status = statuses.iloc[idx]
            cells = [
                str(priority),
                str(row["method"]),
                str(row["client_ip"]),
                defanged_domain,
                str(row["count"]),
                str(status),
            ]
            if include_source:
                cells.append(defang_text(row["source"]))
            if include_confidence:
                cells.append(str(row["confidence"]))
            if include_xai:
                cells.append(defang_text(row["xai_path"]))
            lines.append("| " + " | ".join(cells) + " |")
        lines.append("")

    lines.append(DISCLAIMER)
    return "\n".join(lines)
