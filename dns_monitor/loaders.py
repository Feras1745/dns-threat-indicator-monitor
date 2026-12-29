"""Read and check the three CSV files: DNS log, indicator list and allowlist."""
import csv
import io
import ipaddress
from datetime import datetime

import pandas as pd

from dns_monitor.cleaning import clean_domain, clean_log_domain

LOG_REQUIRED_COLUMNS = ["timestamp", "client_ip", "queried_domain", "query_type", "response_code"]
LOG_COLUMNS = ["row_no", "timestamp", "client_ip", "queried_domain", "clean_domain",
               "query_type", "response_code"]
INDICATOR_COLUMNS = ["indicator", "clean_indicator", "description",
                     "source", "confidence", "severity", "date"]
# Threat-intelligence levels. A blank cell means "Medium" so old 2-column files still work.
INTEL_LEVELS = {"high": "High", "medium": "Medium", "low": "Low"}
DEFAULT_SOURCE = "unknown"
ERROR_COLUMNS = ["row_no", "reason"]
FIRST_YEAR, LAST_YEAR = 1970, 2100


def _read_text(file):
    """Return the text of an uploaded file or a file path."""
    if hasattr(file, "read"):
        file.seek(0)
        data = file.read()
    else:
        with open(file, "rb") as handle:
            data = handle.read()
    if isinstance(data, str):
        return data
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("The CSV file must be UTF-8 encoded.") from exc


def _read_rows(file, required_columns):
    """Return (rows, errors). Each row is (row_no, {column: value})."""
    text = _read_text(file)
    if "\x00" in text:
        raise ValueError("This is not a plain text CSV file.")
    try:
        lines = list(csv.reader(io.StringIO(text, newline=""), strict=True))
    except csv.Error as exc:
        raise ValueError("The CSV file is broken and could not be read.") from exc
    if not lines:
        raise ValueError("The CSV file is empty.")

    header = [name.strip().lower() for name in lines[0]]
    missing = [name for name in required_columns if name not in header]
    if missing:
        raise ValueError(f"Missing required column(s): {', '.join(missing)}.")
    if any(header.count(name) > 1 for name in required_columns):
        raise ValueError("A required column name appears twice.")

    rows, errors = [], []
    for row_no, cells in enumerate(lines[1:], start=2):
        if not any(cell.strip() for cell in cells):
            continue        # an empty line, often left at the end by a spreadsheet program
        # Extra text after the last column means the row is broken, so do not guess.
        if any(cell.strip() for cell in cells[len(header):]):
            errors.append({"row_no": row_no, "reason": "Too many values in this row"})
            continue
        cells = cells + [""] * (len(header) - len(cells))
        rows.append((row_no, {name: cell.strip() for name, cell in zip(header, cells)}))
    return rows, errors


def _errors_table(errors):
    table = pd.DataFrame(errors, columns=ERROR_COLUMNS)
    return table.sort_values("row_no").reset_index(drop=True)


def _log_problem(row, domain):
    """Return why a log row is not valid, or None if it is fine."""
    try:
        time = datetime.strptime(row["timestamp"], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return f"Invalid timestamp: '{row['timestamp']}'"
    if not FIRST_YEAR <= time.year <= LAST_YEAR:
        return f"Invalid timestamp: '{row['timestamp']}'"
    try:
        ipaddress.ip_address(row["client_ip"])
    except ValueError:
        return f"Invalid client IP: '{row['client_ip']}'"
    if domain is None:
        return f"Invalid queried domain: '{row['queried_domain']}'"
    if not row["query_type"]:
        return "Missing query_type"
    if not row["response_code"]:
        return "Missing response_code"
    return None


def load_logs(file):
    """Return (logs, errors) for a DNS log."""
    rows, errors = _read_rows(file, LOG_REQUIRED_COLUMNS)
    if not rows and not errors:
        raise ValueError("The DNS log file contains no data rows.")

    valid = []
    for row_no, row in rows:
        domain = clean_log_domain(row["queried_domain"])
        problem = _log_problem(row, domain)
        if problem:
            errors.append({"row_no": row_no, "reason": problem})
            continue
        valid.append({
            "row_no": row_no,
            "timestamp": row["timestamp"],
            "client_ip": row["client_ip"],
            "queried_domain": row["queried_domain"],
            "clean_domain": domain,
            "query_type": row["query_type"].upper(),
            "response_code": row["response_code"].upper(),
        })

    logs = pd.DataFrame(valid, columns=LOG_COLUMNS)
    logs["timestamp"] = pd.to_datetime(logs["timestamp"], format="%Y-%m-%d %H:%M:%S")
    return logs, _errors_table(errors)


def _intel_problem(row):
    """Check the optional threat-intelligence cells of one indicator row.

    Return (source, confidence, severity, date, problem). The problem is None when all is fine.
    """
    values = {}
    for name in ("confidence", "severity"):
        text = row.get(name, "")
        if not text:
            values[name] = "Medium"
        elif text.lower() in INTEL_LEVELS:
            values[name] = INTEL_LEVELS[text.lower()]
        else:
            return None, None, None, None, f"Invalid {name}: '{text}' (use High, Medium or Low)"

    date = row.get("date", "")
    if date:
        try:
            datetime.strptime(date, "%Y-%m-%d")
        except ValueError:
            return None, None, None, None, f"Invalid date: '{date}' (use YYYY-MM-DD)"

    source = row.get("source", "") or DEFAULT_SOURCE
    return source, values["confidence"], values["severity"], date, None


def load_indicators(file):
    """Return (indicators, errors). At least one valid indicator is needed.

    Only the "indicator" column is required. The optional columns description, source,
    confidence, severity and date are checked when they are present.
    """
    rows, errors = _read_rows(file, ["indicator"])
    valid, seen = [], set()
    for row_no, row in rows:
        cleaned = clean_domain(row["indicator"])
        if cleaned is None:
            errors.append({"row_no": row_no, "reason": f"Invalid indicator: '{row['indicator']}'"})
            continue
        if "." not in cleaned:
            # One part such as "test" would match every domain that ends in it.
            errors.append({"row_no": row_no, "reason": f"Indicator needs a dot: '{row['indicator']}'"})
            continue
        if cleaned in seen:
            errors.append({"row_no": row_no, "reason": f"Duplicate indicator: '{cleaned}'"})
            continue
        source, confidence, severity, date, problem = _intel_problem(row)
        if problem:
            errors.append({"row_no": row_no, "reason": problem})
            continue
        seen.add(cleaned)
        valid.append({
            "indicator": row["indicator"],
            "clean_indicator": cleaned,
            "description": row.get("description", ""),
            "source": source,
            "confidence": confidence,
            "severity": severity,
            "date": date,
        })
    if not valid:
        raise ValueError("The indicator file contains no valid indicators.")
    return pd.DataFrame(valid, columns=INDICATOR_COLUMNS), _errors_table(errors)


def load_allowlist(file):
    """Return (set of trusted domains, errors)."""
    rows, errors = _read_rows(file, ["domain"])
    allowed = set()
    for row_no, row in rows:
        cleaned = clean_domain(row["domain"])
        if cleaned is None:
            errors.append({"row_no": row_no, "reason": f"Invalid allowlist domain: '{row['domain']}'"})
        else:
            allowed.add(cleaned)
    return allowed, _errors_table(errors)
