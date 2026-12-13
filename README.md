# DNS Threat Indicator Monitoring Tool

An offline Python and Streamlit dashboard for reviewing exported DNS query logs against threat-indicator lists and behavioral burst rules. All detections are designed as analyst triage warnings—**findings are warnings for review, not proof of compromise**.

## Scope and Safety Design

- **Strictly offline**: No live DNS queries, HTTP requests, or external threat-intelligence API calls are ever made.
- **Synthetic test data**: All sample logs and indicators in `data/` use reserved documentation IPs (`192.0.2.0/24`, RFC 5737) and fictional `.example` / `.test` domains (RFC 2606).
- **Safe rendering and exports**: Domains are never rendered as clickable links, Markdown summaries defang dots (`[.]`), and CSV exports neutralize spreadsheet formula prefixes (`=`, `+`, `-`, `@`, tab, carriage return).

## Team Members

- Feras Rajaee Askar
- Adam Tadros
- Ali Wael Azzam
- Abdelrahman Ahab

## Installation, Running, and Testing

Create and activate a virtual environment, then install dependencies:

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

Start the local Streamlit dashboard (bound to `localhost` via `.streamlit/config.toml`):

```powershell
streamlit run app.py
```

Run the automated test suite:

```powershell
python -m pytest
```

## Input CSV Schemas

All CSV files must be UTF-8 encoded (UTF-8 BOM supported). Headers are matched case-insensitively after trimming whitespace.

### 1. DNS Log CSV (Required)

Required columns: `timestamp`, `client_ip`, `queried_domain`, `query_type`, `response_code`

- `timestamp`: Exact `YYYY-MM-DD HH:MM:SS` format
- `client_ip`: Valid IPv4 or IPv6 address
- `queried_domain`: Valid DNS name (normalized to lowercase, trailing root dot and `[.]`/`(.)` defanging handled)
- `query_type` / `response_code`: Non-empty values (normalized to uppercase)

Malformed rows are skipped and reported with their exact 1-based CSV `row_no` and rejection reason rather than crashing analysis.

### 2. Indicator List CSV (Required)

Required column: `indicator` (optional column: `description`)

- Supports normal and defanged indicator names (e.g., `bad[.]test`).
- Invalid or duplicate cleaned indicators are skipped with warnings; at least one valid indicator is required.

### 3. Allowlist CSV (Optional)

Required column: `domain`

- Suppresses **behavioral** findings (`frequency` and `many_subdomains`) whose `domain` appears in the allowlist.
- Never suppresses `exact` or `suffix` threat-indicator matches.

## Detection Methods, Priorities, and Defaults

| Method | Priority | Default Rule | Description |
| --- | --- | --- | --- |
| `exact` | High | Always enabled | Cleaned queried domain equals a cleaned indicator |
| `suffix` | Medium | `Match subdomains of indicators` = `True` | Dot-boundary parent suffix match (longest matching indicator wins) |
| `many_subdomains` | Medium | `5` unique subdomains within `1` minute | Burst of distinct subdomains under one parent domain from the same client |
| `frequency` | Low | `5` queries within `1` minute | Burst of repeated queries for the same domain from the same client |

## Folder Structure

```text
.
├── .streamlit/
│   └── config.toml                # Localhost-only Streamlit configuration
├── app.py                         # Streamlit analyst review dashboard
├── data/                          # Synthetic sample logs, indicators, allowlist, and edge-case CSVs
├── dns_monitor/
│   ├── __init__.py                # Shared FINDING_COLUMNS schema
│   ├── cleaning.py                # Domain defang normalization and label validation
│   ├── export.py                  # Formula-safe CSV export and defanged Markdown summary
│   ├── frequency.py               # Sliding-window repeated query burst detector
│   ├── loaders.py                 # CSV readers and row-level validation
│   ├── matching.py                # Exact/suffix indicator matching, allowlist, and priority sorting
│   ├── reviews.py                 # Local SQLite persistence for analyst review statuses and notes
│   └── subdomains.py              # Sliding-window unique-subdomain burst detector
├── docs/
│   └── notes/
│       └── adam.md                # Individual implementation notes
├── requirements.txt               # Project dependencies
└── tests/                         # Pytest unit test suites for all modules
```

## Limitations

- **Offline batch files only**: Processes uploaded CSV snapshots rather than streaming live packet captures or syslog feeds.
- **Heuristic parent-domain extraction**: `many_subdomains` uses a lightweight static list of common two-part second-level domains (such as `co.uk` or `edu.eg`) rather than fetching the full Mozilla Public Suffix List over the network.
- **Single-analyst local SQLite store**: Review notes and statuses are stored locally in `reviews.db` keyed by deterministic `finding_id`, without multi-user authentication or role-based access control.
- **Triage aid, not attribution**: Legitimate CDNs, software updaters, or internal services can trigger frequency or subdomain bursts; every finding requires human investigation.
