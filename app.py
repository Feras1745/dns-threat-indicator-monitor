"""Streamlit dashboard for offline DNS threat indicator and behavioral log review."""
import pandas as pd
import streamlit as st

from dns_monitor import FINDING_COLUMNS
from dns_monitor.export import summary_report, to_csv
from dns_monitor.frequency import detect_frequency
from dns_monitor.loaders import ERROR_COLUMNS, load_allowlist, load_indicators, load_logs
from dns_monitor.matching import add_priority, apply_allowlist, find_domain_match, match_indicators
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

TOUR_STEPS = [
    (
        "Step 1 of 5: Upload DNS Logs, Indicators, and Optional Allowlist",
        "Use the left sidebar to upload a UTF-8 DNS log CSV and an indicator list CSV "
        "(such as the sample files in `data/`). You can also attach an optional allowlist "
        "CSV to suppress known-benign behavioral bursts, and tune detection thresholds.",
    ),
    (
        "Step 2 of 5: Read Summary Metrics & Check Rejected Rows",
        "Inspect the 7 summary metric cards at the top of the triage dashboard. Compare "
        "`Valid rows` against `Rejected rows` and expand the rejected rows table to review "
        "malformed timestamps, IPs, or domain names with exact CSV line numbers.",
    ),
    (
        "Step 3 of 5: Color-Coded Triage Priority & Multi-Criteria Filters",
        "Findings are sorted High (red) -> Medium (amber) -> Low (blue) and then by time. "
        "Combine the `Client`, `Domain contains`, `Match status`, `Response code`, and "
        "`Review status` filters to focus on unreviewed high-risk alerts first.",
    ),
    (
        "Step 4 of 5: Inspect Supporting Log Lines & Save Audited Reviews",
        "Under `Review a finding`, inspect the color-coded priority banner, plain-English "
        "explanation, and exact supporting log lines. Set a `Status` and `Analyst note` "
        "and click `Save review`—both your review and an immutable `SAVE_REVIEW` audit "
        "entry are persisted locally in `reviews.db`.",
    ),
    (
        "Step 5 of 5: Charts, Safe Exports, and SOC Manager Audit Log",
        "Review the Top 10 queried domains and Queries-per-Minute charts, export "
        "formula-safe `findings.csv` or defanged `summary.md` reports, and open the "
        "`SOC Manager Audit Log` tab to filter or export analyst activity across the team.",
    ),
]


def style_priority_cell(value):
    """Return CSS style string for a finding priority cell."""
    return PRIORITY_STYLES.get(value, "")


def style_status_cell(value):
    """Return CSS style string for a review status cell."""
    return STATUS_STYLES.get(value, "")


def style_findings_table(table):
    """Apply triage color coding to priority and status columns without clickable links."""
    return (
        table.style.map(style_priority_cell, subset=["priority"]).map(
            style_status_cell, subset=["status"]
        )
    )


def format_audited_note(note, username):
    """Prefix non-empty analyst notes with [username] if not already prefixed."""
    raw = "" if note is None else str(note).strip()
    prefix = f"[{username}] "
    if not raw:
        return ""
    if raw.startswith(prefix) or raw == f"[{username}]":
        return raw
    return f"{prefix}{raw}"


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
    """Render a collapsible plain-English legend of detection rules and priority levels."""
    with st.expander("How to read this dashboard & detection rules"):
        st.markdown(
            """
**Detection Rules & Priority Levels**
- **`exact` (`High` — soft red):** Cleaned queried domain equals a cleaned indicator (for example, `bad[.]test` matches `bad[.]test`).
- **`suffix` (`Medium` — soft amber):** Queried domain is a dot-boundary subdomain of an indicator (for example, `a[.]bad[.]test` matches `bad[.]test`, while `notbad[.]test` and `bad[.]test[.]example` do **not**). The longest matching indicator wins.
- **`many_subdomains` (`Medium` — soft amber):** One client IP queries at least *N* distinct subdomains of the same parent domain within the configured time window.
- **`frequency` (`Low` — soft blue):** One client IP repeats queries for the exact same domain at least *N* times within the configured time window.

**Allowlist Scope & Triage Reminder**
- An optional allowlist suppresses noisy behavioral findings (`frequency` and `many_subdomains`) only—it **never** suppresses `exact` or `suffix` indicator matches.
- **Findings are warnings for review. They are not proof of compromise.** Always inspect supporting log rows before classifying an alert.
"""
        )


def render_priority_banner(finding):
    """Display a colored triage callout banner above the plain-text finding explanation."""
    summary_line = (
        f"Priority: {finding['priority']}  |  "
        f"Method: {finding['method']}  |  "
        f"Status: {finding['status']}"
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


def render_triage_dashboard(
    soc_user,
    log_file,
    indicator_file,
    allowlist_file,
    use_suffix,
    freq_threshold,
    sub_threshold,
    window_minutes,
):
    """Render the main DNS threat triage workflow."""
    if log_file is None or indicator_file is None:
        st.info("Upload a DNS log and an indicator file to start.")
        return

    try:
        logs, log_errors = load_logs(log_file)
        indicators, indicator_errors = load_indicators(indicator_file)
        if allowlist_file is not None:
            allowlist, allowlist_errors = load_allowlist(allowlist_file)
        else:
            allowlist = set()
            allowlist_errors = pd.DataFrame(columns=ERROR_COLUMNS)
    except ValueError as exc:
        st.error(str(exc))
        return

    for _, err in indicator_errors.iterrows():
        st.warning(f"Skipped indicator row {err['row_no']}: {err['reason']}")
    for _, err in allowlist_errors.iterrows():
        st.warning(f"Skipped allowlist row {err['row_no']}: {err['reason']}")

    if logs.empty:
        st.error("No valid rows found in the uploaded DNS log.")
        if not log_errors.empty:
            st.subheader("Rejected rows")
            st.dataframe(log_errors[["row_no", "reason"]], hide_index=True)
        return

    # Detection pipeline
    indicator_findings = match_indicators(logs, indicators, use_suffix=use_suffix)
    frequency_findings = detect_frequency(
        logs, threshold=freq_threshold, window_minutes=window_minutes
    )
    subdomain_findings = detect_many_subdomains(
        logs, threshold=sub_threshold, window_minutes=window_minutes
    )

    non_empty = [
        frame
        for frame in (indicator_findings, frequency_findings, subdomain_findings)
        if not frame.empty
    ]
    if non_empty:
        combined = pd.concat(non_empty, ignore_index=True)
    else:
        combined = pd.DataFrame(columns=FINDING_COLUMNS)

    kept, removed = apply_allowlist(combined, allowlist)
    findings = add_priority(kept)
    findings = add_reviews(findings)

    # Summary metrics with tooltips
    metric_cols = st.columns(7)
    metric_cols[0].metric(
        "Valid rows",
        len(logs),
        help="Log rows passing timestamp, IP address, domain, query type, and response code validation.",
    )
    metric_cols[1].metric(
        "Rejected rows",
        len(log_errors),
        help="Malformed log lines skipped during import and listed with exact CSV row numbers.",
    )
    metric_cols[2].metric(
        "Exact",
        int((findings["method"] == "exact").sum()),
        help="High-priority alerts where the cleaned domain exactly matches an indicator.",
    )
    metric_cols[3].metric(
        "Suffix",
        int((findings["method"] == "suffix").sum()),
        help="Medium-priority alerts matching an indicator on a dot boundary (subdomain hit).",
    )
    metric_cols[4].metric(
        "Frequency",
        int((findings["method"] == "frequency").sum()),
        help="Low-priority bursts of repeated queries for one domain by one client within the window.",
    )
    metric_cols[5].metric(
        "Many subdomains",
        int((findings["method"] == "many_subdomains").sum()),
        help="Medium-priority bursts of distinct subdomains under one parent domain by one client.",
    )
    metric_cols[6].metric(
        "Removed by allowlist",
        len(removed),
        help="Behavioral findings suppressed by the allowlist. Exact and suffix hits are never removed.",
    )

    if not log_errors.empty:
        with st.expander(f"Rejected rows ({len(log_errors)})", expanded=True):
            st.dataframe(log_errors[["row_no", "reason"]], hide_index=True)

    # Interactive filters (combined with AND; empty selection shows all)
    st.subheader("Findings")
    filter_cols = st.columns(5)
    client_options = sorted(findings["client_ip"].unique()) if not findings.empty else []
    method_options = ["exact", "suffix", "frequency", "many_subdomains"]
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

    selected_clients = filter_cols[0].multiselect(
        "Client",
        options=client_options,
        help="Filter findings by source client IP address.",
    )
    domain_search = filter_cols[1].text_input(
        "Domain contains",
        value="",
        help="Case-insensitive literal substring search on cleaned domain names.",
    )
    selected_methods = filter_cols[2].multiselect(
        "Match status",
        options=method_options,
        help="Filter by detection rule (exact, suffix, frequency, many_subdomains).",
    )
    selected_rcodes = filter_cols[3].multiselect(
        "Response code",
        options=rcode_options,
        help="Filter by DNS response code (splits multi-code bursts on ';').",
    )
    selected_reviews = filter_cols[4].multiselect(
        "Review status",
        options=STATUSES,
        help="Filter by analyst triage status.",
    )

    shown = findings.copy()
    if selected_clients:
        shown = shown[shown["client_ip"].isin(selected_clients)]
    if domain_search.strip():
        needle = domain_search.strip().lower()
        shown = shown[shown["domain"].str.contains(needle, regex=False)]
    if selected_methods:
        shown = shown[shown["method"].isin(selected_methods)]
    if selected_rcodes:
        shown = shown[
            shown["response_code"].apply(
                lambda val: any(code in selected_rcodes for code in str(val).split(";"))
            )
        ]
    if selected_reviews:
        shown = shown[shown["status"].isin(selected_reviews)]

    shown = shown.reset_index(drop=True)
    st.dataframe(
        style_findings_table(shown[FINDINGS_TABLE_COLUMNS]),
        hide_index=True,
    )

    export_count = len(shown)
    dl_col1, dl_col2 = st.columns(2)
    dl_col1.download_button(
        "Download findings (CSV)",
        data=to_csv(shown),
        file_name="findings.csv",
        mime="text/csv",
        help="Download filtered findings CSV with spreadsheet formula-injection escaping.",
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
        data=summary_report(shown),
        file_name="summary.md",
        mime="text/markdown",
        help="Download Markdown triage summary with defanged ([.]) domains.",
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

    # Analyst review section (hidden when filtered findings are empty)
    if not shown.empty:
        st.subheader("Review a finding")
        finding_lookup = {row["finding_id"]: row for _, row in shown.iterrows()}

        def format_finding(fid):
            item = finding_lookup[fid]
            return (
                f"[{item['priority']}] {item['method']} | {item['client_ip']} | "
                f"{item['domain']} | rows {item['row_numbers']} ({item['status']})"
            )

        selected_id = st.selectbox(
            "Finding",
            options=list(shown["finding_id"]),
            format_func=format_finding,
            help="Select a finding to view its explanation, supporting log rows, and review controls.",
        )
        current = finding_lookup[selected_id]

        # Deduplicated VIEW_FINDING audit logging when switching findings
        if st.session_state.get("_last_viewed_finding_id") != selected_id:
            defanged_domain = str(current["domain"]).replace(".", "[.]")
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

        render_priority_banner(current)
        st.text(current["explanation"])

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

        status_index = (
            STATUSES.index(current["status"]) if current["status"] in STATUSES else 0
        )
        chosen_status = st.selectbox(
            "Status",
            options=STATUSES,
            index=status_index,
            key=f"status_{selected_id}",
            help="Persist triage status locally in reviews.db.",
        )
        analyst_note = st.text_input(
            "Analyst note",
            value=current["note"],
            key=f"note_{selected_id}",
            help="Optional investigation note stored in reviews.db and the SOC audit log.",
        )

        if st.button("Save review"):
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

    # Visual overview & full validated log table
    st.subheader("Top 10 Queried Domains")
    top_domains = logs["clean_domain"].value_counts().head(10)
    st.bar_chart(top_domains)

    st.subheader("Queries per Minute")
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
        help="Required UTF-8 CSV with indicator column (and optional description). Defanged domains supported.",
    )
    allowlist_file = st.sidebar.file_uploader(
        "Allowlist (CSV, optional)",
        type=["csv"],
        help="Optional UTF-8 CSV with domain column. Suppresses behavioral alerts only, never indicator hits.",
    )

    use_suffix = st.sidebar.toggle(
        "Match subdomains of indicators",
        value=True,
        help="Flag dot-boundary subdomains of indicators as Medium-priority suffix findings.",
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

    # Deduplicated FILE_UPLOAD audit tracking
    track_file_upload_audit(soc_user, "dns_log", "DNS log (CSV)", log_file)
    track_file_upload_audit(soc_user, "indicators", "Indicator list (CSV)", indicator_file)
    track_file_upload_audit(soc_user, "allowlist", "Allowlist (CSV, optional)", allowlist_file)

    render_guided_tour()
    render_legend_expander()

    tab_triage, tab_audit = st.tabs(
        ["Threat Triage Dashboard", "SOC Manager Audit Log"]
    )

    with tab_triage:
        render_triage_dashboard(
            soc_user=soc_user,
            log_file=log_file,
            indicator_file=indicator_file,
            allowlist_file=allowlist_file,
            use_suffix=use_suffix,
            freq_threshold=freq_threshold,
            sub_threshold=sub_threshold,
            window_minutes=window_minutes,
        )

    with tab_audit:
        render_audit_log_section(soc_user)


if __name__ == "__main__":
    main()
