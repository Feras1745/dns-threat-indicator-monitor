"""CSV loaders and row-level validators for DNS logs, indicators, and allowlists."""
from datetime import datetime
import ipaddress

import pandas as pd

from dns_monitor.cleaning import clean_domain

LOG_REQUIRED_COLUMNS = [
    "timestamp",
    "client_ip",
    "queried_domain",
    "query_type",
    "response_code",
]
LOG_COLUMNS = [
    "row_no",
    "timestamp",
    "client_ip",
    "queried_domain",
    "clean_domain",
    "query_type",
    "response_code",
]
INDICATOR_COLUMNS = ["indicator", "clean_indicator", "description"]
ERROR_COLUMNS = ["row_no", "reason"]


def _read_csv_table(file, required_columns):
    """Read a UTF-8 CSV file as strings and verify required headers exist."""
    if hasattr(file, "seek"):
        file.seek(0)

    try:
        table = pd.read_csv(
            file,
            dtype=str,
            keep_default_na=False,
            skip_blank_lines=False,
            index_col=False,
            encoding="utf-8-sig",
        )
    except pd.errors.EmptyDataError as exc:
        raise ValueError("The CSV file is empty.") from exc
    except UnicodeDecodeError as exc:
        raise ValueError("The CSV file must be UTF-8 encoded.") from exc
    except pd.errors.ParserError as exc:
        raise ValueError("The CSV file is malformed and could not be parsed.") from exc

    table.columns = [str(col).strip().lower() for col in table.columns]
    missing = [col for col in required_columns if col not in table.columns]
    if missing:
        raise ValueError(f"Missing required column(s): {', '.join(missing)}.")

    return table.fillna("")


def load_logs(file):
    """Load and validate DNS query log rows, returning (logs_df, errors_df)."""
    table = _read_csv_table(file, LOG_REQUIRED_COLUMNS)
    if table.empty:
        raise ValueError("The DNS log file contains no data rows.")

    valid_rows = []
    errors = []

    for index, row in table.iterrows():
        row_no = int(index) + 2
        raw_timestamp = str(row["timestamp"]).strip()
        raw_ip = str(row["client_ip"]).strip()
        raw_domain = str(row["queried_domain"]).strip()
        query_type = str(row["query_type"]).strip().upper()
        response_code = str(row["response_code"]).strip().upper()

        try:
            datetime.strptime(raw_timestamp, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            errors.append({"row_no": row_no, "reason": f"Invalid timestamp: '{raw_timestamp}'"})
            continue

        try:
            ipaddress.ip_address(raw_ip)
        except ValueError:
            errors.append({"row_no": row_no, "reason": f"Invalid client IP: '{raw_ip}'"})
            continue

        cleaned_domain = clean_domain(raw_domain)
        if cleaned_domain is None:
            errors.append({"row_no": row_no, "reason": f"Invalid queried domain: '{raw_domain}'"})
            continue

        if not query_type:
            errors.append({"row_no": row_no, "reason": "Missing query_type"})
            continue

        if not response_code:
            errors.append({"row_no": row_no, "reason": "Missing response_code"})
            continue

        valid_rows.append(
            {
                "row_no": row_no,
                "timestamp": raw_timestamp,
                "client_ip": raw_ip,
                "queried_domain": raw_domain,
                "clean_domain": cleaned_domain,
                "query_type": query_type,
                "response_code": response_code,
            }
        )

    logs = pd.DataFrame(valid_rows, columns=LOG_COLUMNS)
    logs["timestamp"] = pd.to_datetime(logs["timestamp"], format="%Y-%m-%d %H:%M:%S")
    errors_df = pd.DataFrame(errors, columns=ERROR_COLUMNS)
    return logs, errors_df


def load_indicators(file):
    """Load and clean threat indicators, returning (indicators_df, errors_df)."""
    table = _read_csv_table(file, ["indicator"])
    has_description = "description" in table.columns

    valid_rows = []
    errors = []
    seen = set()

    for index, row in table.iterrows():
        row_no = int(index) + 2
        raw_indicator = str(row["indicator"]).strip()
        description = str(row["description"]).strip() if has_description else ""

        cleaned = clean_domain(raw_indicator)
        if cleaned is None:
            errors.append({"row_no": row_no, "reason": f"Invalid indicator: '{raw_indicator}'"})
            continue

        if cleaned in seen:
            errors.append({"row_no": row_no, "reason": f"Duplicate indicator: '{cleaned}'"})
            continue

        seen.add(cleaned)
        valid_rows.append(
            {
                "indicator": raw_indicator,
                "clean_indicator": cleaned,
                "description": description,
            }
        )

    if not valid_rows:
        raise ValueError("The indicator file contains no valid indicators.")

    indicators = pd.DataFrame(valid_rows, columns=INDICATOR_COLUMNS)
    errors_df = pd.DataFrame(errors, columns=ERROR_COLUMNS)
    return indicators, errors_df


def load_allowlist(file):
    """Load and clean an optional allowlist CSV, returning (set_of_domains, errors_df)."""
    table = _read_csv_table(file, ["domain"])

    allowed = set()
    errors = []

    for index, row in table.iterrows():
        row_no = int(index) + 2
        raw_domain = str(row["domain"]).strip()
        cleaned = clean_domain(raw_domain)
        if cleaned is None:
            errors.append({"row_no": row_no, "reason": f"Invalid allowlist domain: '{raw_domain}'"})
            continue
        allowed.add(cleaned)

    errors_df = pd.DataFrame(errors, columns=ERROR_COLUMNS)
    return allowed, errors_df
