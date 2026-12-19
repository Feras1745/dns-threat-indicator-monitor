"""Streamlit dashboard for offline DNS threat indicator and behavioral log review."""
import html
import json
from pathlib import Path

import pandas as pd
import streamlit as st

from dns_monitor import FINDING_COLUMNS
from dns_monitor.beaconing import compute_group_cv_map, detect_beaconing
from dns_monitor.decision_tree import (
    build_default_tree,
    extract_finding_features,
    score_findings_with_tree,
)
from dns_monitor.export import defang_text, summary_report, to_csv
from dns_monitor.frequency import detect_frequency
from dns_monitor.loaders import ERROR_COLUMNS, load_allowlist, load_indicators, load_logs
from dns_monitor.matching import (
    ALLOWLIST_CONFLICT_LABEL,
    apply_allowlist,
    find_domain_match,
    match_indicators,
)
from dns_monitor.reviews import (
    ROLES,
    STATUSES,
    add_reviews,
    authenticate_user,
    create_user_account,
    init_auth_db,
    load_audit_logs,
    log_audit_event,
    save_review,
)
from dns_monitor.subdomains import detect_many_subdomains

DEFAULT_DB_PATH = "reviews.db"
EVAL_RESULTS_PATH = Path("data") / "eval_results.json"

FINDINGS_TABLE_COLUMNS = [
    "priority",
    "method",
    "client_ip",
    "domain",
    "timestamp",
    "indicator",
    "count",
    "row_numbers",
    "response_code",
    "status",
]

THEME_PRESETS = {
    "Obsidian SIEM": {
        "bg": "#090d16",
        "surface": "#111827",
        "surface_alt": "#162033",
        "border": "#243247",
        "text": "#e5e7eb",
        "muted": "#94a3b8",
        "accent": "#06b6d4",
        "is_light": False,
    },
    "Clean SOC Light": {
        "bg": "#f8fafc",
        "surface": "#ffffff",
        "surface_alt": "#eff6ff",
        "border": "#cbd5e1",
        "text": "#0f172a",
        "muted": "#475569",
        "accent": "#1d4ed8",
        "is_light": True,
    },
    "Cyber Emerald": {
        "bg": "#061310",
        "surface": "#0c1f1a",
        "surface_alt": "#122d26",
        "border": "#1f453b",
        "text": "#e2f5ee",
        "muted": "#86b8a6",
        "accent": "#10b981",
        "is_light": False,
    },
    "Midnight Crimson": {
        "bg": "#12090d",
        "surface": "#1c1015",
        "surface_alt": "#28151d",
        "border": "#42212e",
        "text": "#f5e6eb",
        "muted": "#b893a1",
        "accent": "#e11d48",
        "is_light": False,
    },
}

PRIORITY_STYLES = {
    "High": "background-color: #5c1a1a; color: #f8fafc; font-weight: 600;",
    "Medium": "background-color: #5c3d1a; color: #f8fafc; font-weight: 600;",
    "Low": "background-color: #1a3a5c; color: #f8fafc; font-weight: 600;",
}

STATUS_STYLES = {
    "Confirmed suspicious": "background-color: #5c1a1a; color: #f8fafc; font-weight: 600;",
    "Benign": "background-color: #1a4d2e; color: #f8fafc; font-weight: 600;",
    "Needs review": "background-color: #374151; color: #d1d5db;",
}

ALLOWLIST_CONFLICT_STYLE = "background-color: #9a3412; color: #fef3c7; font-weight: 700;"

TOUR_STEPS = [
    (
        "Step 1 of 5: Upload DNS Logs, Threat Intel Indicators, and Allowlist",
        "Use the left sidebar to upload a DNS log CSV, an Indicator list CSV (2-column or "
        "6-column Threat Intel feed), and an optional Allowlist CSV—for example from "
        "`data/final_data/`. You can also switch between 4 offline palettes in the sidebar "
        "`Theme` expander.",
    ),
    (
        "Step 2 of 5: Scan the 4-Card KPI Strip & Check Rejected Rows",
        "At the top of `1. Alert Triage`, check `Total Valid Queries`, `Active Alerts`, "
        "`High Priority`, and `Allowlist Conflicts` at a glance. Any malformed CSV lines are "
        "safely isolated in the `Rejected rows` drawer without crashing analysis.",
    ),
    (
        "Step 3 of 5: Filter the Color-Coded Alert Queue & Spot Allowlist Conflicts",
        "Use the simple `Priority`, `Status`, and `Search` filters above the Alert Queue. "
        "Watch for bright amber-red `⚠️ Conflict: In Allowlist` badges—these flag domains "
        "that appear in your Allowlist yet still matched Threat Intelligence.",
    ),
    (
        "Step 4 of 5: Read the Plain-English SOC Incident Brief & Save Reviews",
        "Select any alert under `SOC Incident Brief (Review a finding)` to read 4 jargon-free "
        "boxes explaining What Happened, How This Attack Works, Why It Was Flagged, and Next "
        "Steps. Open `Under the Hood: AI Decision Tree & XAI Explanation` for the inline SVG "
        "CART tree and What-If hint, then save your review to `reviews.db`.",
    ),
    (
        "Step 5 of 5: Explore Traffic Analytics, Benchmarks & SOC Manager Audit Log",
        "Switch to `2. Traffic Analytics` for all four real-data charts and raw log rows, "
        "`3. Performance & Benchmarks` for genuine Before-vs-After metrics from "
        "`data/eval_results.json`, and `4. SOC Manager Audit Log` for team activity tracking.",
    ),
]


def build_theme_css(preset_name="Obsidian SIEM", accent_override=None):
    """Build 100% offline CSS custom properties for the selected theme and accent color."""
    theme = THEME_PRESETS.get(preset_name, THEME_PRESETS["Obsidian SIEM"])
    accent = accent_override or theme["accent"]
    return f"""
<style>
:root {{
    --siem-bg: {theme["bg"]};
    --siem-surface: {theme["surface"]};
    --siem-surface-alt: {theme["surface_alt"]};
    --siem-border: {theme["border"]};
    --siem-text: {theme["text"]};
    --siem-muted: {theme["muted"]};
    --siem-accent: {accent};
    --siem-font: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    --siem-mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}}

.stApp {{
    background-color: var(--siem-bg);
    color: var(--siem-text);
    font-family: var(--siem-font);
}}

[data-testid="stSidebar"] {{
    background-color: var(--siem-surface);
    border-right: 1px solid var(--siem-border);
}}

[data-testid="stMetric"] {{
    background-color: var(--siem-surface);
    border: 1px solid var(--siem-border);
    border-top: 3px solid var(--siem-accent);
    border-radius: 10px;
    padding: 0.75rem 0.9rem;
}}

[data-testid="stMetricLabel"] {{
    color: var(--siem-muted);
    font-size: 0.82rem;
    letter-spacing: 0.02em;
}}

[data-testid="stMetricValue"] {{
    color: var(--siem-text);
    font-family: var(--siem-mono);
}}

[data-testid="stExpander"] {{
    background-color: var(--siem-surface);
    border: 1px solid var(--siem-border);
    border-radius: 10px;
}}

.stButton > button[kind="primary"] {{
    background-color: var(--siem-accent);
    border-color: var(--siem-accent);
    color: #ffffff;
}}

.stButton > button:hover {{
    border-color: var(--siem-accent);
    color: var(--siem-accent);
}}

.stTabs [data-baseweb="tab-list"] {{
    gap: 0.5rem;
    border-bottom: 1px solid var(--siem-border);
}}

.stTabs [data-baseweb="tab"] {{
    background-color: var(--siem-surface);
    border: 1px solid var(--siem-border);
    border-bottom: none;
    border-radius: 8px 8px 0 0;
    padding: 0.45rem 1rem;
    color: var(--siem-muted);
}}

.stTabs [aria-selected="true"] {{
    background-color: var(--siem-surface-alt);
    color: var(--siem-text);
    border-color: var(--siem-accent);
    border-top: 2px solid var(--siem-accent);
}}

.siem-xai-card {{
    background-color: var(--siem-surface);
    border: 1px solid var(--siem-border);
    border-left: 3px solid var(--siem-accent);
    border-radius: 10px;
    padding: 0.75rem;
    margin: 0.5rem 0 0.75rem 0;
    overflow-x: auto;
}}
</style>
"""


def get_active_theme():
    """Return (preset_name, accent_color, theme_dict) from session_state."""
    preset = st.session_state.get("theme_preset", "Obsidian SIEM")
    if preset not in THEME_PRESETS:
        preset = "Obsidian SIEM"
        st.session_state["theme_preset"] = preset
    theme = THEME_PRESETS[preset]
    accent = st.session_state.get("theme_accent", theme["accent"])
    return preset, accent, theme


def inject_dynamic_theme():
    """Inject the active offline Dynamic Theme CSS into Streamlit."""
    preset, accent, _ = get_active_theme()
    st.markdown(build_theme_css(preset, accent), unsafe_allow_html=True)


def render_theme_controls():
    """Render the compact Theme expander below existing sidebar controls."""
    preset, accent, _ = get_active_theme()
    preset_names = list(THEME_PRESETS.keys())

    with st.sidebar.expander("Theme", expanded=False):
        chosen_preset = st.selectbox(
            "Theme preset",
            options=preset_names,
            index=preset_names.index(preset),
            help="Switch instantly between 4 offline SOC color presets.",
        )
        if chosen_preset != preset:
            st.session_state["theme_preset"] = chosen_preset
            st.session_state["theme_accent"] = THEME_PRESETS[chosen_preset]["accent"]
            st.rerun()

        chosen_accent = st.color_picker(
            "Custom Accent Color",
            value=accent,
            help="Override the active accent color across buttons, tabs, KPI borders, and the XAI SVG tree.",
        )
        if chosen_accent != accent:
            st.session_state["theme_accent"] = chosen_accent
            st.rerun()


def style_priority_cell(value):
    """Return CSS style string for a finding priority cell."""
    return PRIORITY_STYLES.get(value, "")


def style_status_cell(value):
    """Return CSS style string for a review status cell."""
    return STATUS_STYLES.get(value, "")


def style_allowlist_cell(value):
    """Highlight allowlist conflicts in bright amber-red."""
    if value == ALLOWLIST_CONFLICT_LABEL:
        return ALLOWLIST_CONFLICT_STYLE
    return ""


def style_findings_table(table):
    """Apply triage color coding to priority, status, and allowlist_status without links."""
    styler = table.style.map(style_priority_cell, subset=["priority"]).map(
        style_status_cell, subset=["status"]
    )
    if "allowlist_status" in table.columns:
        styler = styler.map(style_allowlist_cell, subset=["allowlist_status"])
    return styler


def format_audited_note(note, username):
    """Prefix non-empty analyst notes with [username] if not already prefixed."""
    raw = "" if note is None else str(note).strip()
    prefix = f"[{username}] "
    if not raw:
        return ""
    if raw.startswith(prefix) or raw == f"[{username}]":
        return raw
    return f"{prefix}{raw}"


def attach_threat_intel(findings, indicators):
    """Enrich findings with defanged Threat Intel source, confidence, severity, and date."""
    result = findings.copy()
    ti_lookup = {}
    if not indicators.empty:
        for _, row in indicators.iterrows():
            clean_ind = str(row["clean_indicator"])
            ti_lookup[clean_ind] = (
                defang_text(row.get("source", "Local") or "Local"),
                str(row.get("confidence", "Medium") or "Medium"),
                str(row.get("severity", "Medium") or "Medium"),
                str(row.get("date", "") or ""),
            )

    if result.empty:
        for col in ("source", "confidence", "severity", "date"):
            result[col] = pd.Series(dtype=str)
        return result

    sources, confidences, severities, dates = [], [], [], []
    for ind in result["indicator"]:
        key = str(ind).strip()
        if key and key in ti_lookup:
            src, conf, sev, dt = ti_lookup[key]
        else:
            src, conf, sev, dt = "", "", "", ""
        sources.append(src)
        confidences.append(conf)
        severities.append(sev)
        dates.append(dt)

    result["source"] = sources
    result["confidence"] = confidences
    result["severity"] = severities
    result["date"] = dates
    return result


def translate_finding_for_soc(finding, feature_row=None):
    """Translate a technical finding and its signals into 4 plain-English SOC boxes."""
    method = str(finding.get("method", "unknown"))
    client_ip = str(finding.get("client_ip", "unknown device"))
    domain = defang_text(finding.get("domain", ""))
    indicator = defang_text(finding.get("indicator", ""))
    count = int(finding.get("count", 1) or 1)
    rcodes = str(finding.get("response_code", ""))
    source = str(finding.get("source", "") or "Local Threat List")
    confidence = str(finding.get("confidence", "") or "Medium")
    in_allowlist = bool(finding.get("in_allowlist", False))

    cv_val = float(feature_row.get("inter_arrival_cv", 1.0)) if feature_row else 1.0
    nx_ratio = float(feature_row.get("nxdomain_ratio", 0.0)) if feature_row else 0.0
    nx_pct = int(round(nx_ratio * 100))

    conflict_step = (
        " Check why this domain was added to your Allowlist—it may be misconfigured or poisoned."
        if in_allowlist
        else ""
    )

    if method == "exact":
        return {
            "what_happened": (
                f"Device {client_ip} tried to reach {domain}, which matches a known threat "
                f"domain on your intelligence list."
            ),
            "how_attack_works": (
                "Threat intelligence feeds act like a wanted poster for the internet. When an "
                "infected computer connects to a known bad address, it is often trying to "
                "download malware, steal passwords, or ask an attacker for instructions."
            ),
            "why_flagged": (
                f"The queried address matched indicator {indicator} word-for-word from "
                f"{source} ({confidence} confidence). DNS response: {rcodes}."
            ),
            "next_steps": (
                f"1. Identify who owns device {client_ip} (user laptop vs. server).\n"
                f"2. Inspect the supporting log lines below for surrounding activity.{conflict_step}\n"
                "3. Isolate or escalate if unexpected, then mark Confirmed suspicious or Benign."
            ),
        }

    if method == "suffix":
        return {
            "what_happened": (
                f"Device {client_ip} contacted {domain}, a sub-address hosted under known "
                f"threat domain {indicator}."
            ),
            "how_attack_works": (
                "Attackers frequently spin up fresh prefixes (like 'login' or 'stage1') under "
                "one malicious parent domain so basic exact-match blocklists miss them. "
                "Matching at the dot boundary catches these variants without false alarms."
            ),
            "why_flagged": (
                f"The address sits directly beneath threat indicator {indicator} from "
                f"{source} ({confidence} confidence). DNS response: {rcodes}."
            ),
            "next_steps": (
                f"1. Check if the user on {client_ip} clicked a phishing link or ran a new download.\n"
                f"2. Review the exact supporting log row below.{conflict_step}\n"
                "3. Record your decision and analyst note in reviews.db."
            ),
        }

    if method == "beaconing":
        regularity_pct = max(0, min(100, int(round((1.0 - cv_val) * 100))))
        return {
            "what_happened": (
                f"Device {client_ip} is calling {domain} on a strict robotic timer "
                f"({count} repeated check-ins), which is a classic sign of malware reporting "
                f"back to its attacker."
            ),
            "how_attack_works": (
                "Command-and-Control (C2) beaconing works like a spy checking in by wristwatch "
                "at fixed intervals. Humans browse in messy, unpredictable bursts, whereas "
                "infected software sends quiet, steady heartbeats while waiting for orders."
            ),
            "why_flagged": (
                f"Timing regularity was {regularity_pct}% robotic across {count} queries to "
                f"{domain}—far more uniform than normal human web browsing."
            ),
            "next_steps": (
                f"1. Check whether {client_ip} runs an expected health-check tool, updater, or agent.\n"
                "2. Inspect the evenly spaced timestamps in the supporting log rows below.\n"
                "3. If no legitimate software explains the timer, escalate as Confirmed suspicious."
            ),
        }

    if method == "many_subdomains":
        return {
            "what_happened": (
                f"Device {client_ip} rapidly looked up {count} different sub-addresses under "
                f"{domain} in a short burst."
            ),
            "how_attack_works": (
                "DNS Tunneling hides stolen files or secret commands inside fake subdomain "
                "names—similar to sneaking a secret message out of a building by writing words "
                "into fake apartment numbers on outgoing envelopes."
            ),
            "why_flagged": (
                f"The device generated {count} unique sub-names rapidly, and {nx_pct}% of "
                f"those lookups failed to resolve (NXDOMAIN)—a strong indicator of encoded "
                f"tunneling or randomly generated malware names rather than normal browsing."
            ),
            "next_steps": (
                f"1. Check the raw log lines below: do the subdomains look like random hex/gibberish?\n"
                f"2. Verify if {domain} is a known content-delivery network (CDN) or unknown domain.\n"
                "3. Escalate immediately if subdomains look encoded, or mark Benign if expected CDN."
            ),
        }

    return {
        "what_happened": (
            f"Device {client_ip} queried {domain} {count} times in a rapid burst."
        ),
        "how_attack_works": (
            "Sudden query floods happen when malware repeatedly retries a blocked server, "
            "or when a misconfigured application gets stuck asking the same DNS question "
            "over and over."
        ),
        "why_flagged": (
            f"The device exceeded your repeated-query threshold with {count} lookups in one "
            f"window (responses: {rcodes})."
        ),
        "next_steps": (
            f"1. Check whether {client_ip} is experiencing an application error or retry loop.\n"
            "2. Inspect the supporting log lines below for failed responses (SERVFAIL/NXDOMAIN).\n"
            "3. Add trusted noisy domains to your Allowlist if verified Benign."
        ),
    }


def build_xai_steps(finding):
    """Build step-by-step XAI decision path entries from CART xai_nodes, xai_path, or fallback."""
    xai_nodes = finding.get("xai_nodes") if hasattr(finding, "get") else None
    if isinstance(xai_nodes, list) and xai_nodes:
        steps = []
        for item in xai_nodes:
            label = str(item.get("node", "Rule"))
            detail = defang_text(item.get("decision", ""))
            alt = defang_text(item.get("alt_branch", ""))
            steps.append((label, detail, alt))
        return steps

    raw_xai = finding.get("xai_path", "") if hasattr(finding, "get") else ""
    if isinstance(raw_xai, str) and raw_xai.strip():
        parts = [part.strip() for part in raw_xai.replace("->", ";").split(";") if part.strip()]
        if parts:
            return [
                (f"Step {idx}", defang_text(part), "Alternate branch")
                for idx, part in enumerate(parts, start=1)
            ]

    method = str(finding.get("method", "unknown"))
    priority = str(finding.get("priority", "Low"))
    domain = defang_text(finding.get("domain", ""))
    return [
        ("1. Schema Check", f"Valid query for {domain}", ""),
        ("2. Indicator Gate", f"Evaluated method: {method}", "Alternate branch"),
        ("3. Allowlist Gate", "Behavioral allowlist checked", "Allowlist skip"),
        ("4. Triage Output", f"Priority: {priority}", ""),
    ]


def render_xai_svg(finding, steps, accent_color=None, is_light=False):
    """Build a self-contained offline inline SVG decision-path diagram styled with active accent."""
    accent = accent_color or "#06b6d4"
    fill_active = "#eff6ff" if is_light else "#142235"
    text_primary = "#0f172a" if is_light else "#f8fafc"
    text_secondary = "#334155" if is_light else "#cbd5e1"
    alt_fill = "#f1f5f9" if is_light else "#0f172a"
    alt_stroke = "#94a3b8" if is_light else "#334155"
    alt_text = "#475569" if is_light else "#94a3b8"

    node_w = 210
    node_h = 64
    gap = 34
    pad_x = 18
    pad_y = 20
    width = pad_x * 2 + len(steps) * node_w + max(0, len(steps) - 1) * gap
    height = 154

    svg_parts = [
        '<div class="siem-xai-card">',
        f'<svg width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label="XAI Decision Path Diagram">',
        "<defs>"
        f'<marker id="arrow-active" viewBox="0 0 10 10" refX="9" refY="5" '
        f'markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        f'<path d="M 0 1 L 10 5 L 0 9 z" fill="{html.escape(accent)}" />'
        "</marker>"
        "</defs>",
    ]

    for idx, step in enumerate(steps):
        label = step[0]
        detail = step[1]
        alt_label = step[2] if len(step) > 2 else ""

        x = pad_x + idx * (node_w + gap)
        y = pad_y
        safe_label = html.escape(str(label)[:28])
        safe_detail = html.escape(str(detail)[:32] + ("..." if len(str(detail)) > 32 else ""))

        svg_parts.append(
            f'<rect x="{x}" y="{y}" width="{node_w}" height="{node_h}" rx="8" '
            f'fill="{fill_active}" stroke="{html.escape(accent)}" stroke-width="2" />'
        )
        svg_parts.append(
            f'<text x="{x + 12}" y="{y + 24}" fill="{text_primary}" font-size="12" '
            f'font-weight="600" font-family="ui-sans-serif, Segoe UI, sans-serif">{safe_label}</text>'
        )
        svg_parts.append(
            f'<text x="{x + 12}" y="{y + 44}" fill="{text_secondary}" font-size="10.5" '
            f'font-family="ui-monospace, Consolas, monospace">{safe_detail}</text>'
        )

        if idx < len(steps) - 1:
            x1 = x + node_w
            x2 = x + node_w + gap - 4
            cy = y + node_h // 2
            svg_parts.append(
                f'<line x1="{x1}" y1="{cy}" x2="{x2}" y2="{cy}" '
                f'stroke="{html.escape(accent)}" stroke-width="2.2" marker-end="url(#arrow-active)" />'
            )

        if alt_label and idx < len(steps) - 1:
            bx = x + node_w // 2
            by1 = y + node_h
            by2 = y + node_h + 26
            safe_alt = html.escape(str(alt_label)[:26])
            svg_parts.append(
                f'<line x1="{bx}" y1="{by1}" x2="{bx}" y2="{by2}" '
                f'stroke="{alt_stroke}" stroke-width="1.2" stroke-dasharray="3,3" />'
            )
            svg_parts.append(
                f'<rect x="{x + 18}" y="{by2}" width="{node_w - 36}" height="24" rx="5" '
                f'fill="{alt_fill}" stroke="{alt_stroke}" stroke-width="1" />'
            )
            svg_parts.append(
                f'<text x="{bx}" y="{by2 + 15}" text-anchor="middle" fill="{alt_text}" '
                f'font-size="9.5" font-family="ui-sans-serif, Segoe UI, sans-serif">{safe_alt}</text>'
            )

    svg_parts.append("</svg></div>")
    return "".join(svg_parts)


def load_evaluation_table(eval_path=EVAL_RESULTS_PATH):
    """Load genuine Before-vs-After metrics from data/eval_results.json if present."""
    path = Path(eval_path)
    if not path.exists():
        return None, None

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"Could not parse {path}: {exc}"

    if isinstance(payload, list):
        return pd.DataFrame(payload), None

    if isinstance(payload, dict):
        if "before" in payload and "after" in payload:
            before_map = payload["before"] or {}
            after_map = payload["after"] or {}
            keys = list(dict.fromkeys([*before_map.keys(), *after_map.keys()]))
            rows = [
                {"Metric": key, "Before": before_map.get(key, ""), "After": after_map.get(key, "")}
                for key in keys
            ]
            return pd.DataFrame(rows), None
        if "baseline" in payload and "upgraded" in payload:
            base_map = payload["baseline"] or {}
            upg_map = payload["upgraded"] or {}
            keys = list(dict.fromkeys([*base_map.keys(), *upg_map.keys()]))
            rows = [
                {"Metric": key, "Before": base_map.get(key, ""), "After": upg_map.get(key, "")}
                for key in keys
            ]
            return pd.DataFrame(rows), None
        return pd.DataFrame([{"Metric": k, "Value": v} for k, v in payload.items()]), None

    return None, f"Unsupported JSON structure in {path}."


def _complete_sign_in(user, details, db_path=DEFAULT_DB_PATH):
    """Store authenticated user in session_state, reset dedup trackers, and log LOGIN."""
    st.session_state["soc_user"] = user
    st.session_state["_logged_uploads"] = {}
    st.session_state.pop("_last_viewed_finding_id", None)
    log_audit_event(
        username=user["username"],
        role=user["role"],
        action="LOGIN",
        target=user["username"],
        details=details,
        db_path=db_path,
    )


def render_login_gate(db_path=DEFAULT_DB_PATH):
    """Render the local offline SOC authentication screen and halt until signed in."""
    init_auth_db(db_path)

    st.subheader("Local Offline SOC Workstation Sign-In")
    st.write(
        "Sign in locally to track analyst triage reviews and SOC audit logs in `reviews.db`. "
        "Passwords use stdlib `PBKDF2-HMAC-SHA256`—no external libraries or network calls."
    )

    demo_col1, demo_col2 = st.columns(2)
    if demo_col1.button("Quick Demo: Tier 1 Analyst", type="primary"):
        user = authenticate_user("analyst", "soc-demo-2026", db_path=db_path) or {
            "username": "analyst",
            "role": "Tier 1 Analyst",
        }
        _complete_sign_in(user, "Signed in via Quick Demo (Tier 1 Analyst)", db_path=db_path)
        st.rerun()

    if demo_col2.button("Quick Demo: SOC Manager", type="secondary"):
        user = authenticate_user("manager", "soc-lead-2026", db_path=db_path) or {
            "username": "manager",
            "role": "SOC Manager",
        }
        _complete_sign_in(user, "Signed in via Quick Demo (SOC Manager)", db_path=db_path)
        st.rerun()

    sign_in_tab, register_tab = st.tabs(["Sign In", "Register Local Account"])

    with sign_in_tab:
        with st.form("soc_login_form"):
            login_username = st.text_input("Username", placeholder="analyst or manager")
            login_password = st.text_input(
                "Password", type="password", placeholder="soc-demo-2026"
            )
            submitted = st.form_submit_button("Sign in")

        if submitted:
            user = authenticate_user(login_username, login_password, db_path=db_path)
            if user is None:
                st.error("Invalid username or password.")
            else:
                _complete_sign_in(
                    user, f"Authenticated with password as {user['role']}", db_path=db_path
                )
                st.rerun()

        st.caption(
            "Pre-seeded demo accounts: `analyst` / `soc-demo-2026` (`Tier 1 Analyst`) "
            "and `manager` / `soc-lead-2026` (`SOC Manager`)."
        )

    with register_tab:
        with st.form("soc_register_form"):
            new_username = st.text_input("New username")
            new_password = st.text_input("New password", type="password")
            new_role = st.selectbox("Role", options=ROLES)
            create_submitted = st.form_submit_button("Create account")

        if create_submitted:
            try:
                created_user = create_user_account(
                    new_username, new_password, role=new_role, db_path=db_path
                )
                log_audit_event(
                    username=created_user["username"],
                    role=created_user["role"],
                    action="ACCOUNT_CREATED",
                    target=created_user["username"],
                    details=f"Registered new local account with role {created_user['role']}",
                    db_path=db_path,
                )
                _complete_sign_in(
                    created_user,
                    "Auto-signed in after local account creation",
                    db_path=db_path,
                )
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))

    st.stop()


def track_file_upload_audit(soc_user, slot_key, slot_label, uploaded_file):
    """Deduplicate FILE_UPLOAD audit events across Streamlit reruns using session_state."""
    logged = st.session_state.setdefault("_logged_uploads", {})
    if uploaded_file is None:
        logged.pop(slot_key, None)
        return

    file_name = getattr(uploaded_file, "name", slot_label)
    file_size = getattr(uploaded_file, "size", None)
    fingerprint = (file_name, file_size)

    if logged.get(slot_key) != fingerprint:
        size_note = f" ({file_size} bytes)" if file_size is not None else ""
        log_audit_event(
            username=soc_user["username"],
            role=soc_user["role"],
            action="FILE_UPLOAD",
            target=str(file_name),
            details=f"Uploaded {slot_label}{size_note}",
        )
        logged[slot_key] = fingerprint


def render_guided_tour():
    """Render the interactive 5-step guided tour banner when active."""
    if not st.session_state.get("tour_active", False):
        return

    step_idx = int(st.session_state.get("tour_step", 0))
    step_idx = max(0, min(step_idx, len(TOUR_STEPS) - 1))
    st.session_state["tour_step"] = step_idx
    title, body = TOUR_STEPS[step_idx]

    with st.container(border=True):
        st.markdown(f"### Guided Tour — {title}")
        st.write(body)
        st.progress((step_idx + 1) / len(TOUR_STEPS))

        btn_cols = st.columns([1, 1, 1, 5])
        if btn_cols[0].button("Previous", disabled=(step_idx == 0), key="tour_prev"):
            st.session_state["tour_step"] = step_idx - 1
            st.rerun()
        if btn_cols[1].button(
            "Next", disabled=(step_idx == len(TOUR_STEPS) - 1), key="tour_next"
        ):
            st.session_state["tour_step"] = step_idx + 1
            st.rerun()
        if btn_cols[2].button("Exit Tour", key="tour_exit"):
            st.session_state["tour_active"] = False
            st.rerun()


def render_legend_expander():
    """Render a collapsible plain-English legend of detection rules, Allowlist Conflict, and XAI."""
    with st.expander("How to read this dashboard & detection rules"):
        st.markdown(
            """
**What This Tool Detects (Plain English)**
- **`exact` (Threat List Match):** A device queried a domain that appears word-for-word on your Threat Intelligence list (e.g., `shadow-c2[.]test`).
- **`suffix` (Malicious Subdomain Match):** A device queried a sub-address under a known threat domain at a strict dot boundary (e.g., `stage1[.]shadow-c2[.]test`), without falsely flagging look-alikes like `notbad[.]test`.
- **`beaconing` (Robotic Check-In Timer):** A device queried the same domain on a steady, machine-like schedule—a classic sign of malware checking in for instructions.
- **`many_subdomains` (Possible DNS Tunneling):** A device rapidly looked up many different sub-addresses under one domain, often failing to resolve (`NXDOMAIN`).
- **`frequency` (Query Burst Flood):** A device repeated lookups for one domain faster than your configured threshold.

**Allowlist Conflicts & Safety Rules**
- An uploaded Allowlist quiets noisy behavioral bursts (`frequency` and `many_subdomains`), but **never hides** `exact` or `suffix` Threat Intelligence matches. If a threat match also appears in your Allowlist, it is flagged with **`⚠️ Conflict: In Allowlist`** so you can investigate misconfiguration or allowlist poisoning.
- **Findings are warnings for review. They are not proof of compromise.** Every alert includes a Plain-English SOC Incident Brief by default, with technical AI/Decision Tree details tucked one click away under **`Under the Hood`**.
"""
        )


def render_priority_banner(finding):
    """Display a colored triage callout banner above the incident brief."""
    summary_line = (
        f"Priority: {finding['priority']}  |  "
        f"Alert Type: {finding['method']}  |  "
        f"Review Status: {finding['status']}"
    )
    if finding["priority"] == "High":
        st.error(summary_line)
    elif finding["priority"] == "Medium":
        st.warning(summary_line)
    else:
        st.info(summary_line)


def render_audit_log_section(soc_user):
    """Render the SOC Manager Audit Log (full team view for SOC Manager; own activity for Tier 1)."""
    st.subheader("SOC Manager Audit Log")

    if soc_user["role"] != "SOC Manager":
        st.info(
            "Full team audit logs, filters, and CSV audit exports require the `SOC Manager` "
            "role. Showing a compact view of your own recent session activity below."
        )
        own_logs = load_audit_logs(username=soc_user["username"]).head(25)
        st.dataframe(own_logs, hide_index=True)
        return

    all_logs = load_audit_logs()
    analyst_options = sorted(all_logs["username"].unique()) if not all_logs.empty else []
    action_options = sorted(all_logs["action"].unique()) if not all_logs.empty else []

    a_col1, a_col2, a_col3 = st.columns(3)
    selected_analysts = a_col1.multiselect(
        "Filter by Analyst",
        options=analyst_options,
        help="Show audit entries recorded by specific SOC usernames.",
    )
    selected_actions = a_col2.multiselect(
        "Filter by Action type",
        options=action_options,
        help="Filter by event category (LOGIN, FILE_UPLOAD, VIEW_FINDING, SAVE_REVIEW, EXPORT_CSV, etc.).",
    )
    audit_keyword = a_col3.text_input(
        "Keyword search",
        value="",
        help="Case-insensitive search across timestamps, users, actions, targets, and details.",
    )

    filtered_audit = load_audit_logs(
        username=selected_analysts or None,
        action=selected_actions or None,
        keyword=audit_keyword,
    )

    st.caption(f"Showing {len(filtered_audit)} audit event(s) (newest first).")
    st.dataframe(filtered_audit, hide_index=True)

    st.download_button(
        "Download Audit Log (CSV)",
        data=to_csv(filtered_audit),
        file_name="audit_log.csv",
        mime="text/csv",
        help="Export the filtered audit trail with spreadsheet formula-injection protection.",
    )


def render_performance_tab(eval_path=EVAL_RESULTS_PATH):
    """Display genuine Before-vs-After evaluation results when data/eval_results.json exists."""
    st.subheader("Performance & Benchmarks")
    eval_df, err_msg = load_evaluation_table(eval_path)

    if err_msg:
        st.error(err_msg)
        return

    if eval_df is None:
        st.info(
            "No live evaluation results file (`data/eval_results.json`) was found yet. "
            "Run `python scripts/generate_benchmark.py` and `python scripts/evaluate.py` "
            "to populate genuine Before-vs-After metrics. No hardcoded numbers are shown."
        )
        return

    try:
        raw_meta = json.loads(Path(eval_path).read_text(encoding="utf-8")).get("metadata", {})
    except (OSError, json.JSONDecodeError):
        raw_meta = {}

    if raw_meta:
        st.caption(
            f"Benchmark: {raw_meta.get('total_dns_rows', 0):,} DNS rows | "
            f"Device split: {raw_meta.get('train_devices', 0)} train / "
            f"{raw_meta.get('test_devices', 0)} unseen test devices | "
            f"Model: {raw_meta.get('model', 'CART + CV + TI')}"
        )

    st.dataframe(eval_df, hide_index=True)


def run_detection_pipeline(
    log_file,
    indicator_file,
    allowlist_file,
    use_suffix,
    freq_threshold,
    sub_threshold,
    window_minutes,
):
    """Load uploaded CSVs and run all detectors + CART scoring once per render."""
    if log_file is None or indicator_file is None:
        return None, "empty_upload", None

    try:
        logs, log_errors = load_logs(log_file)
        indicators, indicator_errors = load_indicators(indicator_file)
        if allowlist_file is not None:
            allowlist, allowlist_errors = load_allowlist(allowlist_file)
        else:
            allowlist = set()
            allowlist_errors = pd.DataFrame(columns=ERROR_COLUMNS)
    except ValueError as exc:
        return None, "load_error", str(exc)

    if logs.empty:
        return (
            {
                "logs": logs,
                "log_errors": log_errors,
                "indicator_errors": indicator_errors,
                "allowlist_errors": allowlist_errors,
            },
            "no_valid_rows",
            None,
        )

    indicator_findings = match_indicators(logs, indicators, use_suffix=use_suffix)
    frequency_findings = detect_frequency(
        logs, threshold=freq_threshold, window_minutes=window_minutes
    )
    subdomain_findings = detect_many_subdomains(
        logs, threshold=sub_threshold, window_minutes=window_minutes
    )
    beaconing_findings = detect_beaconing(logs, min_queries=freq_threshold)

    non_empty = [
        frame
        for frame in (
            indicator_findings,
            frequency_findings,
            subdomain_findings,
            beaconing_findings,
        )
        if not frame.empty
    ]
    if non_empty:
        combined = pd.concat(non_empty, ignore_index=True)
    else:
        combined = pd.DataFrame(columns=FINDING_COLUMNS)

    kept, removed = apply_allowlist(combined, allowlist)
    cart_tree = build_default_tree()
    cv_map = compute_group_cv_map(logs)
    findings = score_findings_with_tree(kept, logs, indicators=indicators, tree=cart_tree)
    findings = add_reviews(findings)
    findings = attach_threat_intel(findings, indicators)
    features_df = extract_finding_features(findings, logs, indicators=indicators, cv_map=cv_map)

    return (
        {
            "logs": logs,
            "log_errors": log_errors,
            "indicators": indicators,
            "indicator_errors": indicator_errors,
            "allowlist_errors": allowlist_errors,
            "findings": findings,
            "removed": removed,
            "features_df": features_df,
        },
        "ok",
        None,
    )


def render_alert_triage_tab(soc_user, bundle):
    """Render Tab 1: SOC-First Alert Triage (4-card KPI strip, Alert Queue, SOC Incident Brief)."""
    logs = bundle["logs"]
    log_errors = bundle["log_errors"]
    findings = bundle["findings"]
    removed = bundle["removed"]
    features_df = bundle["features_df"]

    for _, err in bundle["indicator_errors"].iterrows():
        st.warning(f"Skipped indicator row {err['row_no']}: {err['reason']}")
    for _, err in bundle["allowlist_errors"].iterrows():
        st.warning(f"Skipped allowlist row {err['row_no']}: {err['reason']}")

    # Top: Clean 4-card SOC KPI strip
    high_count = int((findings["priority"] == "High").sum()) if not findings.empty else 0
    conflict_count = (
        int(findings["in_allowlist"].sum())
        if (not findings.empty and "in_allowlist" in findings.columns)
        else 0
    )

    kpi_cols = st.columns(4)
    kpi_cols[0].metric(
        "Total Valid Queries",
        f"{len(logs):,}",
        help="DNS log rows that passed timestamp, IP address, domain, query type, and response code validation.",
    )
    kpi_cols[1].metric(
        "Active Alerts",
        len(findings),
        help="Total prioritized findings awaiting or completed in SOC triage after behavioral allowlist suppression.",
    )
    kpi_cols[2].metric(
        "High Priority",
        high_count,
        help="Alerts scored High priority by the CART triage model (review these first).",
    )
    kpi_cols[3].metric(
        "Allowlist Conflicts",
        conflict_count,
        help="Threat Intelligence alerts whose domain also appears in your uploaded Allowlist—verify for misconfiguration or poisoning.",
    )

    st.caption(
        f"Breakdown — Exact: {int((findings['method'] == 'exact').sum())} | "
        f"Suffix: {int((findings['method'] == 'suffix').sum())} | "
        f"Beaconing: {int((findings['method'] == 'beaconing').sum())} | "
        f"Many subdomains: {int((findings['method'] == 'many_subdomains').sum())} | "
        f"Frequency: {int((findings['method'] == 'frequency').sum())} | "
        f"Removed by allowlist: {len(removed)} | "
        f"Rejected rows: {len(log_errors)}"
    )

    # Middle: Full-width Alert Queue with simple SOC filters
    st.subheader("Alert Queue")
    f_col1, f_col2, f_col3 = st.columns([1.2, 1.2, 2.0])
    selected_priorities = f_col1.multiselect(
        "Priority",
        options=["High", "Medium", "Low"],
        help="Focus on High, Medium, or Low priority alerts.",
    )
    selected_reviews = f_col2.multiselect(
        "Status",
        options=STATUSES,
        help="Filter by analyst review status (e.g., show only 'Needs review').",
    )
    search_query = f_col3.text_input(
        "Search",
        value="",
        placeholder="Filter by domain, client IP, alert type, or indicator...",
        help="Case-insensitive literal search across domain, client IP, alert type, and indicator.",
    )

    with st.expander("More Filters (Client, Alert Type, Response Code)", expanded=False):
        adv_c1, adv_c2, adv_c3 = st.columns(3)
        client_options = sorted(findings["client_ip"].unique()) if not findings.empty else []
        method_options = ["exact", "suffix", "beaconing", "frequency", "many_subdomains"]
        rcode_options = (
            sorted(
                {
                    code
                    for raw_codes in findings["response_code"]
                    for code in str(raw_codes).split(";")
                    if code
                }
            )
            if not findings.empty
            else []
        )
        selected_clients = adv_c1.multiselect("Client", options=client_options)
        selected_methods = adv_c2.multiselect("Match status", options=method_options)
        selected_rcodes = adv_c3.multiselect("Response code", options=rcode_options)

    shown = findings.copy()
    shown_features = features_df.copy()

    mask = pd.Series(True, index=shown.index)
    if selected_priorities:
        mask &= shown["priority"].isin(selected_priorities)
    if selected_reviews:
        mask &= shown["status"].isin(selected_reviews)
    if search_query.strip():
        needle = search_query.strip().lower()
        searchable = (
            shown["domain"].astype(str)
            + " "
            + shown["client_ip"].astype(str)
            + " "
            + shown["method"].astype(str)
            + " "
            + shown["indicator"].astype(str)
        ).str.lower()
        mask &= searchable.str.contains(needle, regex=False)
    if selected_clients:
        mask &= shown["client_ip"].isin(selected_clients)
    if selected_methods:
        mask &= shown["method"].isin(selected_methods)
    if selected_rcodes:
        mask &= shown["response_code"].apply(
            lambda val: any(code in selected_rcodes for code in str(val).split(";"))
        )

    shown = shown.loc[mask].reset_index(drop=True)
    shown_features = shown_features.loc[mask].reset_index(drop=True)

    display_cols = list(FINDINGS_TABLE_COLUMNS)
    for extra_col in ("allowlist_status", "source", "confidence"):
        if extra_col in shown.columns:
            display_cols.append(extra_col)

    st.dataframe(
        style_findings_table(shown[display_cols]),
        hide_index=True,
        column_config={
            "allowlist_status": st.column_config.TextColumn("Allowlist Status"),
            "source": st.column_config.TextColumn("TI Source"),
            "confidence": st.column_config.TextColumn("TI Confidence"),
        },
    )

    export_df = shown.drop(columns=["xai_nodes"], errors="ignore")
    export_count = len(export_df)
    dl_col1, dl_col2 = st.columns(2)
    dl_col1.download_button(
        "Download findings (CSV)",
        data=to_csv(export_df),
        file_name="findings.csv",
        mime="text/csv",
        help="Download filtered findings CSV (including XAI path) with formula-injection escaping.",
        on_click=log_audit_event,
        kwargs={
            "username": soc_user["username"],
            "role": soc_user["role"],
            "action": "EXPORT_CSV",
            "target": "findings.csv",
            "details": f"Exported {export_count} filtered finding(s) to CSV",
        },
    )
    dl_col2.download_button(
        "Download summary",
        data=summary_report(export_df),
        file_name="summary.md",
        mime="text/markdown",
        help="Download Markdown triage summary with defanged ([.]) domains, sources, and XAI paths.",
        on_click=log_audit_event,
        kwargs={
            "username": soc_user["username"],
            "role": soc_user["role"],
            "action": "EXPORT_SUMMARY",
            "target": "summary.md",
            "details": f"Exported {export_count} filtered finding(s) to Markdown summary",
        },
    )

    if st.session_state.pop("review_saved_flag", False):
        st.success("Review saved")

    # Bottom / Main Focus: SOC Incident Brief (Review a finding)
    if not shown.empty:
        st.divider()
        st.subheader("SOC Incident Brief (Review a finding)")
        finding_lookup = {
            row["finding_id"]: (idx, row) for idx, row in shown.iterrows()
        }

        def format_finding(fid):
            _, item = finding_lookup[fid]
            conflict_tag = " [⚠️ ALLOWLIST CONFLICT]" if item.get("in_allowlist", False) else ""
            return (
                f"[{item['priority']}] {item['method']} | {item['client_ip']} | "
                f"{item['domain']} | rows {item['row_numbers']} ({item['status']}){conflict_tag}"
            )

        selected_id = st.selectbox(
            "Finding",
            options=list(shown["finding_id"]),
            format_func=format_finding,
            help="Select an alert to read its plain-English incident brief, raw evidence, and review controls.",
        )
        sel_idx, current = finding_lookup[selected_id]
        current_features = (
            shown_features.iloc[sel_idx].to_dict() if sel_idx < len(shown_features) else {}
        )

        # Deduplicated VIEW_FINDING audit logging when switching findings
        if st.session_state.get("_last_viewed_finding_id") != selected_id:
            defanged_domain = defang_text(current["domain"])
            log_audit_event(
                username=soc_user["username"],
                role=soc_user["role"],
                action="VIEW_FINDING",
                target=selected_id,
                details=(
                    f"Inspected {current['method']} finding for {defanged_domain} "
                    f"(client {current['client_ip']})"
                ),
            )
            st.session_state["_last_viewed_finding_id"] = selected_id

        # Prominent Allowlist Conflict Warning Banner (TA's Feature)
        if bool(current.get("in_allowlist", False)):
            st.warning(
                "Allowlist Conflict Detected: This domain is listed in your Allowlist, yet it "
                "triggered a Threat Intelligence alert. Verify whether the allowlist was "
                "misconfigured or poisoned."
            )

        render_priority_banner(current)

        # 1. Plain-English Attack Translator (Default SOC View — ZERO ML jargon)
        brief = translate_finding_for_soc(current, current_features)
        b_row1_c1, b_row1_c2 = st.columns(2)
        with b_row1_c1:
            with st.container(border=True):
                st.markdown("**1. What Happened (Plain English)**")
                st.write(brief["what_happened"])
        with b_row1_c2:
            with st.container(border=True):
                st.markdown("**2. How This Attack Works (Beginner Guide)**")
                st.write(brief["how_attack_works"])

        b_row2_c1, b_row2_c2 = st.columns(2)
        with b_row2_c1:
            with st.container(border=True):
                st.markdown("**3. Why Our System Flagged It**")
                st.write(brief["why_flagged"])
        with b_row2_c2:
            with st.container(border=True):
                st.markdown("**4. Recommended SOC Next Steps**")
                st.write(brief["next_steps"])

        # Threat Intelligence metadata as plain unclickable text when present
        if str(current.get("source", "")).strip() or str(current.get("confidence", "")).strip():
            ti_parts = [
                f"Threat Intel Source: {current.get('source', '') or 'Local'}",
                f"Confidence: {current.get('confidence', '') or 'Medium'}",
                f"Severity: {current.get('severity', '') or 'Medium'}",
            ]
            if str(current.get("date", "")).strip():
                ti_parts.append(f"Feed Date: {current.get('date')}")
            st.text(" | ".join(ti_parts))

        # 2. Collapsible Technical AI & Decision Tree Details (For Engineers / Instructors)
        with st.expander("Under the Hood: AI Decision Tree & XAI Explanation", expanded=False):
            st.text(f"Raw Rule Explanation: {current['explanation']}")
            _, active_accent, active_theme = get_active_theme()
            xai_steps = build_xai_steps(current)
            st.markdown(
                render_xai_svg(
                    current,
                    xai_steps,
                    accent_color=active_accent,
                    is_light=active_theme["is_light"],
                ),
                unsafe_allow_html=True,
            )
            st.text(f"Decision Path: {current.get('xai_path', '')}")
            if str(current.get("counterfactual", "")).strip():
                st.info(str(current["counterfactual"]))
            if current_features:
                st.caption("CART Input Signals (7 numeric features):")
                st.dataframe(pd.DataFrame([current_features]), hide_index=True)

        # Supporting raw DNS log evidence
        st.markdown("**Supporting DNS Log Rows**")
        row_nums = {
            int(num)
            for num in str(current["row_numbers"]).split(";")
            if num.strip().isdigit()
        }
        supporting_logs = logs[logs["row_no"].isin(row_nums)]
        st.dataframe(supporting_logs, hide_index=True)

        pending_sync = st.session_state.pop("_pending_note_sync", None)
        if pending_sync is not None:
            sync_key, sync_val = pending_sync
            st.session_state[sync_key] = sync_val

        rev_c1, rev_c2 = st.columns([1, 2])
        status_index = (
            STATUSES.index(current["status"]) if current["status"] in STATUSES else 0
        )
        chosen_status = rev_c1.selectbox(
            "Status",
            options=STATUSES,
            index=status_index,
            key=f"status_{selected_id}",
            help="Persist triage status locally in reviews.db.",
        )
        analyst_note = rev_c2.text_input(
            "Analyst note",
            value=current["note"],
            key=f"note_{selected_id}",
            help="Optional investigation note stored in reviews.db and the SOC audit log.",
        )

        if st.button("Save review", type="primary"):
            audited_note = format_audited_note(analyst_note, soc_user["username"])
            save_review(selected_id, chosen_status, audited_note)
            log_audit_event(
                username=soc_user["username"],
                role=soc_user["role"],
                action="SAVE_REVIEW",
                target=selected_id,
                details=f"status={chosen_status}; note={audited_note}",
            )
            st.session_state["_pending_note_sync"] = (f"note_{selected_id}", audited_note)
            st.session_state["review_saved_flag"] = True
            st.rerun()

    if not log_errors.empty:
        with st.expander(f"Rejected rows ({len(log_errors)})", expanded=False):
            st.dataframe(log_errors[["row_no", "reason"]], hide_index=True)


def render_traffic_analytics_tab(bundle, use_suffix):
    """Render Tab 2: All 4 real-data charts + full validated DNS log table."""
    logs = bundle["logs"]
    indicators = bundle["indicators"]

    st.subheader("DNS Traffic Analytics")
    chart_row1_col1, chart_row1_col2 = st.columns(2)
    with chart_row1_col1:
        st.markdown("**Top 10 Queried Domains**")
        top_domains = logs["clean_domain"].value_counts().head(10)
        st.bar_chart(top_domains)

    with chart_row1_col2:
        st.markdown("**Response-Code Breakdown**")
        rcode_breakdown = logs["response_code"].value_counts()
        st.bar_chart(rcode_breakdown)

    chart_row2_col1, chart_row2_col2 = st.columns(2)
    with chart_row2_col1:
        st.markdown("**Queries per Minute**")
        selected_domain = st.selectbox(
            "Domain",
            options=sorted(logs["clean_domain"].unique()),
            help="Plot per-minute DNS query volume for the selected cleaned domain.",
        )
        per_minute = (
            logs.loc[logs["clean_domain"] == selected_domain]
            .set_index("timestamp")
            .resample("1min")
            .size()
        )
        st.bar_chart(per_minute)

    with chart_row2_col2:
        st.markdown("**Query Timeline per Device**")
        device_options = sorted(logs["client_ip"].unique())
        chosen_devices = st.multiselect(
            "Filter devices (client_ip)",
            options=device_options,
            help="Select one or more devices to compare query volume over time (leave empty for all).",
        )
        device_logs = (
            logs[logs["client_ip"].isin(chosen_devices)] if chosen_devices else logs
        )
        device_timeline = (
            device_logs.set_index("timestamp")
            .groupby("client_ip")
            .resample("1min")
            .size()
            .unstack(level=0, fill_value=0)
        )
        st.line_chart(device_timeline)

    st.subheader("All Valid Log Rows")
    indicator_map = {
        row["clean_indicator"]: row["description"] for _, row in indicators.iterrows()
    }
    all_rows = logs.copy()
    all_rows["match_status"] = [
        find_domain_match(dom, indicator_map, use_suffix=use_suffix)[0] or "not matched"
        for dom in all_rows["clean_domain"]
    ]
    st.dataframe(all_rows, hide_index=True)


def main():
    st.set_page_config(page_title="DNS Threat Indicator Monitoring Tool", layout="wide")
    inject_dynamic_theme()

    st.title("DNS Threat Indicator Monitoring Tool")
    st.caption("Offline review of DNS logs. Findings are warnings, not proof.")

    soc_user = st.session_state.get("soc_user")
    if not soc_user:
        render_login_gate()

    # Sidebar identity, logout, and guided tour
    st.sidebar.markdown(
        f"**User:** `{soc_user['username']}`  \n**Role:** {soc_user['role']}"
    )
    sb_col1, sb_col2 = st.sidebar.columns(2)
    if sb_col1.button("Log out", help="Sign out and record a LOGOUT event in audit_logs."):
        log_audit_event(
            username=soc_user["username"],
            role=soc_user["role"],
            action="LOGOUT",
            target=soc_user["username"],
            details="Signed out of local SOC session",
        )
        st.session_state.pop("soc_user", None)
        st.session_state.pop("_logged_uploads", None)
        st.session_state.pop("_last_viewed_finding_id", None)
        st.rerun()

    if sb_col2.button(
        "Start Guided Tour",
        help="Start a 5-step interactive walkthrough of the dashboard and audit workflow.",
    ):
        st.session_state["tour_active"] = True
        st.session_state["tour_step"] = 0
        st.rerun()

    st.sidebar.divider()

    # Sidebar uploads and detection rules (EXACT labels & defaults preserved)
    log_file = st.sidebar.file_uploader(
        "DNS log (CSV)",
        type=["csv"],
        help="Required UTF-8 CSV with timestamp, client_ip, queried_domain, query_type, response_code.",
    )
    indicator_file = st.sidebar.file_uploader(
        "Indicator list (CSV)",
        type=["csv"],
        help=(
            "Required UTF-8 CSV with indicator column and optional description, source, "
            "confidence, severity, date columns. Defanged domains supported."
        ),
    )
    allowlist_file = st.sidebar.file_uploader(
        "Allowlist (CSV, optional)",
        type=["csv"],
        help="Optional UTF-8 CSV with domain column. Suppresses behavioral alerts only; flags conflicts on indicator hits.",
    )

    use_suffix = st.sidebar.toggle(
        "Match subdomains of indicators",
        value=True,
        help="Flag dot-boundary subdomains of indicators as suffix matches.",
    )
    freq_threshold = int(
        st.sidebar.number_input(
            "Repeated queries",
            min_value=2,
            value=5,
            step=1,
            help="Minimum repeated queries for one domain by one client within the time window.",
        )
    )
    sub_threshold = int(
        st.sidebar.number_input(
            "Different subdomains",
            min_value=2,
            value=5,
            step=1,
            help="Minimum distinct subdomains of one parent domain queried by one client within the window.",
        )
    )
    window_minutes = int(
        st.sidebar.number_input(
            "Time window (minutes)",
            min_value=1,
            value=1,
            step=1,
            help="Sliding window duration in minutes for behavioral burst rules.",
        )
    )

    # Compact Dynamic Theme Engine controls placed below existing sidebar controls
    st.sidebar.divider()
    render_theme_controls()

    # Deduplicated FILE_UPLOAD audit tracking
    track_file_upload_audit(soc_user, "dns_log", "DNS log (CSV)", log_file)
    track_file_upload_audit(soc_user, "indicators", "Indicator list (CSV)", indicator_file)
    track_file_upload_audit(soc_user, "allowlist", "Allowlist (CSV, optional)", allowlist_file)

    render_guided_tour()
    render_legend_expander()

    bundle, state, err_msg = run_detection_pipeline(
        log_file=log_file,
        indicator_file=indicator_file,
        allowlist_file=allowlist_file,
        use_suffix=use_suffix,
        freq_threshold=freq_threshold,
        sub_threshold=sub_threshold,
        window_minutes=window_minutes,
    )

    tab_triage, tab_analytics, tab_perf, tab_audit = st.tabs(
        [
            "1. Alert Triage",
            "2. Traffic Analytics",
            "3. Performance & Benchmarks",
            "4. SOC Manager Audit Log",
        ]
    )

    with tab_triage:
        if state == "empty_upload":
            st.info("Upload a DNS log and an indicator file to start.")
        elif state == "load_error":
            st.error(err_msg)
        elif state == "no_valid_rows":
            st.error("No valid rows found in the uploaded DNS log.")
            if not bundle["log_errors"].empty:
                st.subheader("Rejected rows")
                st.dataframe(bundle["log_errors"][["row_no", "reason"]], hide_index=True)
        else:
            render_alert_triage_tab(soc_user, bundle)

    with tab_analytics:
        if state == "ok":
            render_traffic_analytics_tab(bundle, use_suffix=use_suffix)
        else:
            st.info("Upload a valid DNS log and indicator file to view traffic analytics.")

    with tab_perf:
        render_performance_tab()

    with tab_audit:
        render_audit_log_section(soc_user)


if __name__ == "__main__":
    main()
