"""Dashboard that checks DNS logs against a local list of suspicious domains. Works offline."""
import pandas as pd
import streamlit as st

from dns_monitor import users
from dns_monitor.charts import busiest_clients, queries_per_device, response_code_counts
from dns_monitor.export import summary_report, to_csv
from dns_monitor.loaders import load_allowlist, load_indicators, load_logs
from dns_monitor.matching import find_domain_match
from dns_monitor.evaluation import (importance_table, load_results, overall_table, performance_table,
                                    run_default_evaluation, save_results, scenario_table)
from dns_monitor.model import default_cv_limit
from dns_monitor.pipeline import ENGINES, find_everything, intel_age_days
from dns_monitor.reviews import STATUSES, save_review

FINDINGS_TABLE_COLUMNS = [
    "priority", "method", "client_ip", "domain", "timestamp",
    "indicator", "source", "confidence", "count", "row_numbers", "response_code", "status",
]
METHODS = ["exact", "suffix", "frequency", "many_subdomains", "beaconing"]
MAX_COLOURED_ROWS = 2000

COUNT_HELP = {
    "Valid rows": "Log rows that passed every check.",
    "Rejected rows": "Broken rows that were skipped. See the list below.",
    "Exact": "The domain is on the indicator list.",
    "Suffix": "The domain is under a listed domain.",
    "Frequency": "The same domain asked many times in a short time.",
    "Many subdomains": "Many different names under one parent in a short time.",
    "Beaconing": "A domain asked at very regular times, like a machine on a timer.",
    "Removed by allowlist": "Counting findings hidden by the allowlist.",
}

COLOURS = {
    "High": "#5c1a1a",
    "Medium": "#5c3d1a",
    "Low": "#1a3a5c",
    "Confirmed suspicious": "#5c1a1a",
    "Benign": "#1a4d2e",
    "Needs review": "#374151",
}

TOUR_STEPS = [
    ("Load the files", "Use the sidebar to upload a DNS log and an indicator list. "
     "The allowlist is optional. Sample files are in the data folder."),
    ("Check the counts", "The numbers at the top show how many rows were read, how many "
     "were rejected and how many findings each rule made."),
    ("Filter the findings", "Findings are sorted High, Medium, Low. Use the filters to "
     "narrow them by client, domain, rule, response code or review status."),
    ("Review a finding", "Pick a finding, read why it appeared and open Why this priority? "
     "to see the steps of the decision tree. Check its log lines. "
     "Choose a status, write a note and press Save review."),
    ("See how well it works", "The Evaluation tab compares the fixed rules with the decision tree "
     "on made-up data. It shows the scores, the false alarms and the speed."),
    ("Export and record", "Download the findings or a summary. The Activity log tab shows "
     "who signed in, saved reviews and exported files."),
]


def style_findings(table):
    """Colour the priority and status cells. Very large tables stay plain."""
    if len(table) > MAX_COLOURED_ROWS:
        return table
    def colour(value):
        return f"background-color: {COLOURS[value]}; color: white" if value in COLOURS else ""
    return table.style.map(colour, subset=["priority", "status"])


def log(action, target="", details=""):
    users.log_action(st.session_state["user"], action, target, details)


def log_once(slot, value, action, details, key=None):
    """Streamlit reruns the page often, so only log when the value changes."""
    key = key or value
    if st.session_state.get(slot) != key:
        st.session_state[slot] = key
        log(action, value, details)


# ---------------------------------------------------------------- sign in
def sign_in(user):
    st.session_state.clear()
    st.session_state["user"] = user
    log("LOGIN", user["username"])
    st.rerun()


def login_page():
    first_time = not users.has_accounts()
    st.subheader("Create the manager account" if first_time else "Sign in")
    if first_time:
        st.write(f"This is the first run. Choose a password of at least "
                 f"{users.MIN_PASSWORD_LENGTH} characters.")

    with st.form("login"):
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        pressed = st.form_submit_button("Create account" if first_time else "Sign in")

    if pressed:
        try:
            if first_time:
                user = users.create_first_manager(username, password)
            else:
                user = users.check_login(username, password)
        except ValueError as error:
            st.error(str(error))
        else:
            if user:
                sign_in(user)
            users.log_action({"username": username.strip().lower()[:30], "role": "unknown"},
                             "LOGIN_FAILED")
            st.error("Wrong username or password.")


# ---------------------------------------------------------------- sidebar and help
def sidebar():
    user = st.session_state["user"]
    bar = st.sidebar
    bar.write(f"Signed in as **{user['username']}** ({user['role']})")
    if bar.button("Log out"):
        log("LOGOUT", user["username"])
        st.session_state.clear()
        st.rerun()
    if bar.button("Start Guided Tour"):
        st.session_state["tour_step"] = 0
    bar.divider()

    return {
        "log_file": bar.file_uploader("DNS log (CSV)", type="csv"),
        "indicator_file": bar.file_uploader("Indicator list (CSV)", type="csv"),
        "allowlist_file": bar.file_uploader("Allowlist (CSV, optional)", type="csv"),
        "use_suffix": bar.toggle("Match subdomains of indicators", value=True,
                                 help="Also flag names under an indicator, like a.bad.test."),
        "repeats": int(bar.number_input("Repeated queries", min_value=2, value=5,
                                        help="Same domain from one client.")),
        "subdomains": int(bar.number_input("Different subdomains", min_value=2, value=5,
                                           help="Different names under one parent domain.")),
        "minutes": int(bar.number_input("Time window (minutes)", min_value=1, value=1,
                                        help="Used by the two counting rules.")),
        "cv_limit": float(bar.number_input(
            "Beaconing: regularity limit (CV)", min_value=0.0, value=default_cv_limit(), step=0.05,
            help="CV is the spread of the gaps between queries, divided by their average. "
                 "A low CV means very regular timing. A domain is flagged at or below this limit. "
                 "The starting value is the one chosen when the tree was trained.")),
        "engine": bar.selectbox(
            "Priority method", ENGINES,
            help="Decision tree: the tree sets the priority and shows its steps. "
                 "Fixed rules: the old fixed list (exact High, suffix Medium, and so on)."),
    }


def show_tour():
    step = st.session_state.get("tour_step")
    if step is None:
        return

    def go(new_step):
        st.session_state["tour_step"] = new_step

    title, text = TOUR_STEPS[step]
    with st.container(border=True):
        st.markdown(f"**Step {step + 1} of {len(TOUR_STEPS)}: {title}**")
        st.write(text)
        back, forward, close = st.columns(3)
        back.button("Previous", disabled=step == 0, on_click=go, args=(step - 1,))
        forward.button("Next", disabled=step == len(TOUR_STEPS) - 1, on_click=go, args=(step + 1,))
        close.button("Exit Tour", on_click=go, args=(None,))


def show_help():
    with st.expander("How to read this dashboard"):
        st.markdown(
            "| Rule | Priority | Meaning |\n"
            "|---|---|---|\n"
            "| exact | High | The domain is on the indicator list |\n"
            "| suffix | Medium | The domain is under a listed domain |\n"
            "| many_subdomains | Medium | Many different names under one parent in a short time |\n"
            "| beaconing | Medium | One domain asked at very regular times (low CV) |\n"
            "| frequency | Low | The same domain asked many times in a short time |\n\n"
            "The priority column in this table is the starting point for the fixed rules. "
            "With the decision tree, the tree sets the priority and shows each step it took. "
            "An indicator match is never ranked below its fixed priority.\n\n"
            "The allowlist hides only the behaviour rules (frequency, many_subdomains and beaconing). "
            "It never hides an indicator match. "
            "A finding is a warning to check, not proof of compromise."
        )


# ---------------------------------------------------------------- dashboard
def show_counts(logs, errors, findings, removed):
    file_counts = {"Valid rows": len(logs), "Rejected rows": len(errors),
                   "Removed by allowlist": len(removed)}
    rule_counts = {label: int((findings["method"] == method).sum()) for label, method
                   in zip(["Exact", "Suffix", "Frequency", "Many subdomains", "Beaconing"], METHODS)}

    # Two rows of cards, so the names are never cut off.
    for counts in (file_counts, rule_counts):
        for column, (label, number) in zip(st.columns(len(counts) if len(counts) > 4 else 4), counts.items()):
            column.metric(label, number, help=COUNT_HELP[label])

    if not errors.empty:
        with st.expander(f"Rejected rows ({len(errors)})", expanded=True):
            st.dataframe(errors, hide_index=True)


def filter_findings(findings):
    """Show the filters. An empty filter means show everything."""
    codes = sorted({code for cell in findings["response_code"] for code in cell.split(";")})
    columns = st.columns(5)
    clients = columns[0].multiselect("Client", sorted(findings["client_ip"].unique()),
                                     help="The computer that asked.")
    text = columns[1].text_input("Domain contains", help="Any part of a domain name.").strip().lower()
    methods = columns[2].multiselect("Match status", METHODS, help="Which rule made the finding.")
    wanted_codes = columns[3].multiselect("Response code", codes, help="The DNS answer, like NXDOMAIN.")
    statuses = columns[4].multiselect("Review status", STATUSES, help="What the analyst decided.")

    shown = findings
    if clients:
        shown = shown[shown["client_ip"].isin(clients)]
    if text:
        shown = shown[shown["domain"].str.contains(text, regex=False)]
    if methods:
        shown = shown[shown["method"].isin(methods)]
    if wanted_codes:
        shown = shown[shown["response_code"].apply(
            lambda cell: any(code in wanted_codes for code in cell.split(";")))]
    if statuses:
        shown = shown[shown["status"].isin(statuses)]
    return shown


def show_downloads(shown):
    left, right = st.columns(2)
    count = f"{len(shown)} finding(s)"
    left.download_button("Download findings (CSV)", to_csv(shown), "findings.csv",
                         on_click=log, args=("EXPORT_CSV", "findings.csv", count))
    right.download_button("Download summary", summary_report(shown), "summary.md",
                          on_click=log, args=("EXPORT_SUMMARY", "summary.md", count))


def show_why(finding, logs):
    """Explain the priority: the tree steps, a what-if hint and the threat intelligence."""
    with st.expander("Why this priority?", expanded=True):
        st.write(finding["xai_path"])
        steps = pd.DataFrame(finding["xai_nodes"])
        if not steps.empty:
            st.dataframe(steps[["node", "decision", "alt_branch"]], hide_index=True,
                         column_config={"node": "Step", "decision": "This finding",
                                        "alt_branch": "Other branch"})
        if finding["counterfactual"]:
            st.caption(finding["counterfactual"])
        if finding["source"]:
            st.write(f"Threat intelligence: source **{finding['source']}**, "
                     f"confidence **{finding['confidence']}**, severity **{finding['severity']}**"
                     + (f", dated {finding['date']}." if finding["date"] else "."))
            age = intel_age_days(finding["date"], logs)
            if age is not None:
                st.caption(f"The indicator was {age} day(s) old on the day of the last query in this log."
                           if age >= 0 else "The indicator is dated after the last query in this log. "
                           "It is shown for information only. It does not change the priority.")


def review_finding(shown, logs):
    st.subheader("Review a finding")
    rows = {row["finding_id"]: row for _, row in shown.iterrows()}

    def label(finding_id):
        row = rows[finding_id]
        numbers = row["row_numbers"].split(";")
        # A big burst can have thousands of lines, so only say how many there are.
        lines = (f"rows {row['row_numbers']}" if len(numbers) <= 6
                 else f"{len(numbers)} rows, starting at row {numbers[0]}")
        return f"{row['priority']} | {row['method']} | {row['client_ip']} | {row['domain']} | {lines}"

    chosen = st.selectbox("Finding", list(rows), format_func=label)
    finding = rows[chosen]
    log_once("viewed", chosen, "VIEW_FINDING", finding["method"])

    st.text(finding["explanation"])
    show_why(finding, logs)
    line_numbers = [int(number) for number in finding["row_numbers"].split(";")]
    st.dataframe(logs[logs["row_no"].isin(line_numbers)], hide_index=True)

    # Each finding has its own keys, so one finding never shows another one's note.
    status = st.selectbox("Status", STATUSES, index=STATUSES.index(finding["status"]),
                          key=f"status_{chosen}")
    note = st.text_input("Analyst note", value=finding["note"], key=f"note_{chosen}")
    if st.button("Save review"):
        save_review(chosen, status, note)
        log("SAVE_REVIEW", chosen, f"status={status}; note={note}")
        st.session_state["saved"] = True
        st.rerun()


def show_charts(logs, indicators, use_suffix):
    st.subheader("Top 10 Queried Domains")
    top = logs["clean_domain"].value_counts().head(10).rename_axis("domain").reset_index(name="queries")
    st.bar_chart(top, x="domain", y="queries", sort="-queries")

    st.subheader("Queries per Minute")
    domain = st.selectbox("Domain", top["domain"])
    times = logs.loc[logs["clean_domain"] == domain, "timestamp"]
    st.bar_chart(times.dt.strftime("%Y-%m-%d %H:%M").value_counts().sort_index())

    st.subheader("Queries per Device")
    devices = st.multiselect("Devices (empty means all)", sorted(logs["client_ip"].unique()),
                             default=busiest_clients(logs),
                             help="Starts with the 3 busiest devices. Add or remove devices to compare.")
    timeline = queries_per_device(logs, devices)
    if timeline.empty:
        st.info("No queries for these devices.")
    else:
        st.line_chart(timeline)

    st.subheader("Response Codes")
    st.bar_chart(response_code_counts(logs), x="response_code", y="queries", sort="-queries")

    st.subheader("All Valid Log Rows")
    names = dict.fromkeys(indicators["clean_indicator"], "")
    rows = logs.copy()
    rows["match_status"] = [
        find_domain_match(domain, names, use_suffix=use_suffix)[0] or "not matched"
        for domain in rows["clean_domain"]
    ]
    st.dataframe(rows, hide_index=True)


def dashboard(settings):
    if not settings["log_file"] or not settings["indicator_file"]:
        st.info("Upload a DNS log and an indicator file to start.")
        return

    try:
        logs, log_errors = load_logs(settings["log_file"])
        indicators, indicator_errors = load_indicators(settings["indicator_file"])
        allowlist, allowlist_errors = set(), pd.DataFrame()
        if settings["allowlist_file"]:
            allowlist, allowlist_errors = load_allowlist(settings["allowlist_file"])
    except ValueError as error:
        st.error(str(error))
        return

    # Text from a file goes in a table, so it can never turn into a link or an image.
    for kind, errors in (("indicator", indicator_errors), ("allowlist", allowlist_errors)):
        if not errors.empty:
            st.warning(f"Skipped {len(errors)} {kind} row(s):")
            st.dataframe(errors, hide_index=True)

    for name in ("log_file", "indicator_file", "allowlist_file"):
        if settings[name]:
            file = settings[name]
            log_once(name, file.name, "FILE_UPLOAD", name.replace("_", " "),
                     key=getattr(file, "file_id", None))

    if logs.empty:
        st.error("No valid rows found in the DNS log.")
        st.dataframe(log_errors, hide_index=True)
        return

    findings, removed = find_everything(logs, indicators, allowlist, settings)
    show_counts(logs, log_errors, findings, removed)

    st.subheader("Findings")
    if findings.empty:
        st.info("No findings. Nothing in this log matched an indicator or passed a threshold.")
    else:
        shown = filter_findings(findings)
        if st.session_state.pop("saved", False):
            st.success("Review saved")
        if shown.empty:
            st.info("No findings match these filters.")
        else:
            # A fixed width keeps a long list of rows from pushing the other columns away.
            st.dataframe(style_findings(shown[FINDINGS_TABLE_COLUMNS]), hide_index=True,
                         column_config={"row_numbers": st.column_config.TextColumn(width=110),
                                        "source": st.column_config.TextColumn(width=170)})
            show_downloads(shown)
            review_finding(shown, logs)

    show_charts(logs, indicators, settings["use_suffix"])


# ---------------------------------------------------------------- evaluation
def evaluation_tab():
    st.subheader("How well does it work?")
    st.write("This compares the old fixed rules with the decision tree. The test uses synthetic "
             "(fake) data only. Devices are split at random into 70% for training and 30% for testing, "
             "and the test devices are never used for training. The split is repeated, so you see an "
             "average and its spread.")

    if st.button("Run the evaluation again (about one minute)"):
        try:
            with st.spinner("Making a new fake benchmark, training the tree and testing it..."):
                results = run_default_evaluation()
            save_results(results)
            log("RUN_EVALUATION", "eval_results.json", f"{results['metadata']['dns_rows']} rows")
            st.success("Evaluation finished. These numbers come from this run.")
        except (ValueError, OSError) as error:
            st.error(f"The evaluation could not finish: {error}")

    results = load_results()
    if results is None:
        st.info("No results yet. Press the button above, or run: python scripts/evaluate.py")
        return

    meta = results["metadata"]
    st.caption(f"Made on {meta['generated_on']} from {meta['dns_rows']:,} fake DNS rows, {meta['devices']} devices "
               f"and {meta['entities']:,} labelled device-domain pairs ({meta['malicious_entities']} malicious). "
               f"Splits: {len(meta['split_seeds'])}. The CV limit was chosen on training devices only "
               f"({meta['cv_cut_off_mean']:.2f} on average).")
    st.markdown("**Overall results on the test devices** (mean +- standard deviation over the splits)")
    st.dataframe(overall_table(results), hide_index=True)
    st.markdown("**Results for each scenario**")
    st.dataframe(scenario_table(results), hide_index=True)
    left, right = st.columns(2)
    with left:
        st.markdown("**Which signals the tree uses**")
        st.bar_chart(importance_table(results).set_index("Signal"))
    with right:
        st.markdown("**Speed and memory**")
        st.dataframe(performance_table(results), hide_index=True)
    st.caption("These scores describe this fake benchmark, which was made on purpose with harmless "
               "look-alikes and hidden attacks. They do not predict results on real networks.")


# ---------------------------------------------------------------- activity log
def activity_tab():
    user = st.session_state["user"]
    table = users.load_activity()

    if user["role"] != "SOC Manager":
        st.write("Your latest actions. A SOC Manager can see everyone's.")
        st.dataframe(users.filter_activity(table, [user["username"]]).head(25), hide_index=True)
        return

    left, middle, right = st.columns(3)
    names = left.multiselect("Filter by Analyst", sorted(table["username"].unique()))
    actions = middle.multiselect("Filter by Action type", sorted(table["action"].unique()))
    word = right.text_input("Keyword search")
    shown = users.filter_activity(table, names, actions, word)
    st.dataframe(shown, hide_index=True)
    st.download_button("Download activity log (CSV)", to_csv(shown), "activity_log.csv",
                       on_click=log, args=("EXPORT_ACTIVITY", "activity_log.csv"))

    st.subheader("Add an account")
    with st.form("add_account", clear_on_submit=True):
        username = st.text_input("New username")
        password = st.text_input("New password", type="password")
        role = st.selectbox("Role", users.ROLES)
        if st.form_submit_button("Add account"):
            try:
                created = users.create_account(username, password, role)
            except ValueError as error:
                st.error(str(error))
            else:
                log("ACCOUNT_CREATED", created["username"], created["role"])
                st.success(f"Account {created['username']} added.")


def main():
    st.set_page_config(page_title="DNS Threat Indicator Monitoring Tool", layout="wide")
    st.title("DNS Threat Indicator Monitoring Tool")
    st.caption("Offline review of DNS logs. Findings are warnings, not proof.")

    if "user" not in st.session_state:
        login_page()
        return

    settings = sidebar()
    show_tour()
    show_help()
    triage, evaluation, activity = st.tabs(["Dashboard", "Evaluation", "Activity log"])
    with triage:
        dashboard(settings)
    with evaluation:
        evaluation_tab()
    with activity:
        activity_tab()


if __name__ == "__main__":
    main()
