"""Streamlit dashboard for offline DNS threat indicator and behavioral log review."""
import pandas as pd
import streamlit as st

from dns_monitor import FINDING_COLUMNS
from dns_monitor.export import summary_report, to_csv
from dns_monitor.frequency import detect_frequency
from dns_monitor.loaders import ERROR_COLUMNS, load_allowlist, load_indicators, load_logs
from dns_monitor.matching import add_priority, apply_allowlist, find_domain_match, match_indicators
from dns_monitor.reviews import STATUSES, add_reviews, save_review
from dns_monitor.subdomains import detect_many_subdomains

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


def main():
    st.set_page_config(page_title="DNS Threat Indicator Monitoring Tool", layout="wide")
    st.title("DNS Threat Indicator Monitoring Tool")
    st.caption("Offline review of DNS logs. Findings are warnings, not proof.")

    # Sidebar uploads and detection rules
    log_file = st.sidebar.file_uploader("DNS log (CSV)", type=["csv"])
    indicator_file = st.sidebar.file_uploader("Indicator list (CSV)", type=["csv"])
    allowlist_file = st.sidebar.file_uploader("Allowlist (CSV, optional)", type=["csv"])

    use_suffix = st.sidebar.toggle("Match subdomains of indicators", value=True)
    freq_threshold = int(
        st.sidebar.number_input("Repeated queries", min_value=2, value=5, step=1)
    )
    sub_threshold = int(
        st.sidebar.number_input("Different subdomains", min_value=2, value=5, step=1)
    )
    window_minutes = int(
        st.sidebar.number_input("Time window (minutes)", min_value=1, value=1, step=1)
    )

    if log_file is None or indicator_file is None:
        st.info("Upload a DNS log and an indicator file to start.")
        st.stop()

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
        st.stop()

    for _, err in indicator_errors.iterrows():
        st.warning(f"Skipped indicator row {err['row_no']}: {err['reason']}")
    for _, err in allowlist_errors.iterrows():
        st.warning(f"Skipped allowlist row {err['row_no']}: {err['reason']}")

    if logs.empty:
        st.error("No valid rows found in the uploaded DNS log.")
        if not log_errors.empty:
            st.subheader("Rejected rows")
            st.dataframe(log_errors[["row_no", "reason"]], hide_index=True)
        st.stop()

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

    # Summary metrics
    metric_cols = st.columns(7)
    metric_cols[0].metric("Valid rows", len(logs))
    metric_cols[1].metric("Rejected rows", len(log_errors))
    metric_cols[2].metric("Exact", int((findings["method"] == "exact").sum()))
    metric_cols[3].metric("Suffix", int((findings["method"] == "suffix").sum()))
    metric_cols[4].metric("Frequency", int((findings["method"] == "frequency").sum()))
    metric_cols[5].metric(
        "Many subdomains", int((findings["method"] == "many_subdomains").sum())
    )
    metric_cols[6].metric("Removed by allowlist", len(removed))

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

    selected_clients = filter_cols[0].multiselect("Client", options=client_options)
    domain_search = filter_cols[1].text_input("Domain contains", value="")
    selected_methods = filter_cols[2].multiselect("Match status", options=method_options)
    selected_rcodes = filter_cols[3].multiselect("Response code", options=rcode_options)
    selected_reviews = filter_cols[4].multiselect("Review status", options=STATUSES)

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
    st.dataframe(shown[FINDINGS_TABLE_COLUMNS], hide_index=True)

    dl_col1, dl_col2 = st.columns(2)
    dl_col1.download_button(
        "Download findings (CSV)",
        data=to_csv(shown),
        file_name="findings.csv",
        mime="text/csv",
    )
    dl_col2.download_button(
        "Download summary",
        data=summary_report(shown),
        file_name="summary.md",
        mime="text/markdown",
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
        )
        current = finding_lookup[selected_id]

        st.text(current["explanation"])

        row_nums = {
            int(num)
            for num in str(current["row_numbers"]).split(";")
            if num.strip().isdigit()
        }
        supporting_logs = logs[logs["row_no"].isin(row_nums)]
        st.dataframe(supporting_logs, hide_index=True)

        status_index = (
            STATUSES.index(current["status"]) if current["status"] in STATUSES else 0
        )
        chosen_status = st.selectbox(
            "Status",
            options=STATUSES,
            index=status_index,
            key=f"status_{selected_id}",
        )
        analyst_note = st.text_input(
            "Analyst note",
            value=current["note"],
            key=f"note_{selected_id}",
        )

        if st.button("Save review"):
            save_review(selected_id, chosen_status, analyst_note)
            st.session_state["review_saved_flag"] = True
            st.rerun()

    # Visual overview & full validated log table
    st.subheader("Top 10 Queried Domains")
    top_domains = logs["clean_domain"].value_counts().head(10)
    st.bar_chart(top_domains)

    st.subheader("Queries per Minute")
    selected_domain = st.selectbox(
        "Domain", options=sorted(logs["clean_domain"].unique())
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


if __name__ == "__main__":
    main()
