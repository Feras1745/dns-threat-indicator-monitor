"""Dashboard that checks DNS logs against a local list of suspicious domains. Works offline."""
import json
from pathlib import Path

import pandas as pd
import streamlit as st

from dns_monitor import tunnelling, users
from dns_monitor.charts import (busiest_clients, queries_per_device, response_code_counts,
                                tree_picture)
from dns_monitor.evaluation import (importance_table, load_results, overall_table, performance_table,
                                    run_default_evaluation, save_results, scenario_table)
from dns_monitor.export import summary_report, to_csv
from dns_monitor.loaders import load_allowlist, load_indicators, load_logs
from dns_monitor.matching import find_domain_match
from dns_monitor.model import default_cv_limit
from dns_monitor.pipeline import ENGINES, find_everything, intel_age_days
from dns_monitor.reviews import STATUSES, save_review

FINDINGS_TABLE_COLUMNS = [
    "priority", "method", "ai_flag", "client_ip", "domain", "timestamp",
    "indicator", "source", "confidence", "count", "row_numbers", "response_code", "status",
]
METHODS = ["exact", "suffix", "frequency", "many_subdomains", "beaconing", "ai_tunnelling"]
MAX_COLOURED_ROWS = 2000

# What the screen calls each rule. The short codes stay the same in the data and the exports.
METHOD_NAMES = {
    "exact": "Listed domain",
    "suffix": "Listed sub-name",
    "frequency": "Repeated name",
    "many_subdomains": "Many names",
    "beaconing": "Timer pattern",
    "ai_tunnelling": "AI tunnelling",
}
TUNNEL_RESULTS = Path(__file__).resolve().parent / "data" / "tunnel_results.json"

COUNT_HELP = {
    "Good rows": "Log rows that are correct and were checked.",
    "Bad rows": "Broken rows that were skipped. See the list below.",
    "Listed domain": "The name is on the list of bad domains.",
    "Listed sub-name": "The name ends with a listed domain, like a.bad.test.",
    "Repeated name": "The same name was asked many times in a short time.",
    "Many names": "Many different names under one domain in a short time.",
    "Timer pattern": "A name was asked at very regular times, like a timer (beaconing).",
    "AI tunnelling": "The AI thinks data may be hidden inside these names.",
    "Hidden (safe list)": "Warnings hidden because the domain is on your safe list.",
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
    ("Load the files", "On the left, upload a DNS log and a list of bad domains. "
     "The safe list is optional. Sample files are in the data folder."),
    ("Check the counts", "The numbers at the top show how many rows were read, how many "
     "were skipped and how many warnings each rule made."),
    ("Filter the warnings", "The most urgent warnings come first: High, Medium, Low. "
     "Use the filters to show only what you need."),
    ("Check one warning", "Pick a warning and read why it appeared. Look at its log lines. "
     "Choose a status, write a note and press Save review."),
    ("See how well it works", "The Evaluation tab shows the test results on made-up data."),
    ("Save and record", "Download the warnings or a summary. The Activity log tab shows "
     "who did what."),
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
        "indicator_file": bar.file_uploader("List of bad domains (CSV)", type="csv"),
        "allowlist_file": bar.file_uploader("Safe list (CSV, optional)", type="csv"),
        "use_suffix": bar.toggle("Also check names under listed domains", value=True,
                                 help="If bad.test is listed, also warn about a.bad.test."),
        "repeats": int(bar.number_input("Repeated name: how many times", min_value=2, value=5,
                                        help="The same name asked by one device.")),
        "subdomains": int(bar.number_input("Many names: how many", min_value=2, value=5,
                                           help="Different names under one domain.")),
        "minutes": int(bar.number_input("Time window (minutes)", min_value=1, value=1,
                                        help="Used by the two counting rules above.")),
        "cv_limit": float(bar.number_input(
            "Timer pattern: limit (CV)", min_value=0.0, value=default_cv_limit(), step=0.05,
            help="CV shows how uneven the waiting times are. Small means very regular. "
                 "A name is flagged at or below this number.")),
        "engine": bar.selectbox(
            "How to set High, Medium, Low", ENGINES,
            help="Random forest: 101 small decision trees vote. Decision tree: one tree decides. "
                 "Fixed rules: each rule always gets the same level."),
        "tunnel_ai": bar.toggle(
            "AI tunnelling detector", value=True,
            help="Looks for data hidden inside names, even when it is sent slowly. "
                 "It learned from made-up data."),
        "tunnel_model": bar.selectbox(
            "AI tunnelling model", list(tunnelling.MODEL_PATHS),
            help="Random forest: 101 small decision trees vote. Decision tree: one tree decides."),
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
    with st.expander("How to read this screen"):
        st.markdown(
            "| Rule | Level | What it means |\n"
            "|---|---|---|\n"
            "| Listed domain | High | The name is on the list of bad domains |\n"
            "| Listed sub-name | Medium | The name ends with a listed domain |\n"
            "| Many names | Medium | Many different names under one domain, fast |\n"
            "| Timer pattern | Medium | One name asked at very regular times |\n"
            "| Repeated name | Low | The same name asked many times, fast |\n"
            "| AI tunnelling | Medium | Data may be hidden inside the names |\n\n"
            "These are the fixed levels. With the random forest or the decision tree, the model "
            "sets the level and shows the reason. A listed domain never gets a lower level than "
            "the one above. "
            "The safe list can hide warnings about behaviour, but never a listed domain. "
            "A warning is something to check. It is not proof of an attack."
        )


# ---------------------------------------------------------------- dashboard
def ai_flagged(findings):
    """True for every finding the AI tunnelling detector flagged."""
    if "ai_flag" not in findings.columns:
        return pd.Series(False, index=findings.index)
    return findings["ai_flag"] == "yes"


def show_counts(logs, errors, findings, removed):
    file_counts = {"Good rows": len(logs), "Bad rows": len(errors),
                   "Hidden (safe list)": len(removed)}
    rule_counts = {METHOD_NAMES[method]: int((findings["method"] == method).sum())
                   for method in METHODS if method != "ai_tunnelling"}
    if "ai_flag" in findings.columns:
        rule_counts["AI tunnelling"] = int(ai_flagged(findings).sum())

    # Two rows of cards, so the names are never cut off.
    for counts in (file_counts, rule_counts):
        for column, (label, number) in zip(st.columns(len(counts) if len(counts) > 4 else 4), counts.items()):
            column.metric(label, number, help=COUNT_HELP[label])

    if not errors.empty:
        with st.expander(f"Bad rows ({len(errors)})", expanded=True):
            st.dataframe(errors, hide_index=True)


def filter_findings(findings):
    """Show the filters. An empty filter means show everything."""
    codes = sorted({code for cell in findings["response_code"] for code in cell.split(";")})
    columns = st.columns(5)
    clients = columns[0].multiselect("Device", sorted(findings["client_ip"].unique()),
                                     help="The computer that asked.")
    text = columns[1].text_input("Name contains", help="Any part of a domain name.").strip().lower()
    methods = columns[2].multiselect("Found by", METHODS, format_func=METHOD_NAMES.get,
                                     help="Which rule made the warning.")
    wanted_codes = columns[3].multiselect("DNS answer", codes, help="For example NXDOMAIN: no such name.")
    statuses = columns[4].multiselect("Status", STATUSES, help="What the reviewer decided.")

    shown = findings
    if clients:
        shown = shown[shown["client_ip"].isin(clients)]
    if text:
        shown = shown[shown["domain"].str.contains(text, regex=False)]
    if methods:
        wanted = shown["method"].isin(methods)
        if "ai_tunnelling" in methods:
            wanted = wanted | ai_flagged(shown)
        shown = shown[wanted]
    if wanted_codes:
        shown = shown[shown["response_code"].apply(
            lambda cell: any(code in wanted_codes for code in cell.split(";")))]
    if statuses:
        shown = shown[shown["status"].isin(statuses)]
    return shown


def show_downloads(shown):
    left, right = st.columns(2)
    count = f"{len(shown)} warning(s)"
    left.download_button("Download warnings (CSV)", to_csv(shown), "findings.csv",
                         on_click=log, args=("EXPORT_CSV", "findings.csv", count))
    right.download_button("Download summary", summary_report(shown), "summary.md",
                          on_click=log, args=("EXPORT_SUMMARY", "summary.md", count))


def show_why(finding, logs):
    """Explain the priority: the model's reason, a what-if hint and the threat intelligence."""
    with st.expander("Why this level?", expanded=True):
        st.write(finding["xai_path"])
        steps = pd.DataFrame(finding["xai_nodes"])
        if not steps.empty:
            st.dataframe(steps[["node", "decision", "alt_branch"]], hide_index=True,
                         column_config={"node": "Step", "decision": "Answer here",
                                        "alt_branch": "Other answer"})
        if finding["counterfactual"]:
            st.caption(finding["counterfactual"])
        if finding["source"]:
            # The source is text from a file. st.text keeps it plain: no links, no pictures.
            st.text(f"About this bad domain: source {finding['source']}, "
                    f"trust {finding['confidence']}, danger {finding['severity']}"
                    + (f", dated {finding['date']}." if finding["date"] else "."))
            age = intel_age_days(finding["date"], logs)
            if age is not None:
                st.caption(f"This entry was {age} day(s) old on the last day of the log."
                           if age >= 0 else "This entry is newer than the log. "
                           "This does not change the level.")


def show_ai(details, logs, kind):
    """Explain an AI tunnelling warning: the clues, the tree path, a what-if and a chart."""
    with st.expander("Why did the AI flag this?", expanded=True):
        clues = details["clues"]
        used = details["used_clues"]
        for column, name in zip(st.columns(len(used)), used):
            number = f"{clues[name]:.0f}" if name == "name_count" else f"{clues[name]:.2f}"
            column.metric(tunnelling.CLUE_NAMES[name], number)

        votes, total = details["votes"]
        one_tree = total == 1
        if one_tree:
            st.write("**The decision tree** says this is tunnelling.")
        else:
            st.write(f"**{votes} of {total} trees** said this is tunnelling. The majority wins.")
        st.caption(details["what_if"])

        number = details["example_tree"]
        st.markdown("**The questions the tree asked**" if one_tree else
                    f"**The questions one tree asked (tree {number + 1}, as an example)**")
        st.dataframe(pd.DataFrame(details["steps"]), hide_index=True,
                     column_config={"step": "Question", "answer": "Answer here",
                                    "other_branch": "Other answer"})
        tree = tunnelling.load_model(tunnelling.MODEL_PATHS[kind])[0].trees[number]
        st.graphviz_chart(tree_picture(tree, details["steps"], tunnelling.CLUE_NAMES))

        st.markdown("**Some of the names (shown as text, never opened)**")
        st.code("\n".join(details["examples"]), language=None)

        st.markdown(f"**Hidden text sent to `{details['parent']}` during the day**")
        totals = tunnelling.hidden_characters_over_time(logs, details["client_ip"], details["parent"],
                                                        details["day"])
        st.line_chart(totals, x="time", y="hidden characters")
        st.caption("The line counts the hidden letters. If it keeps going up, data may be "
                   "leaving, even when each name looks small.")


def review_finding(shown, logs, tunnel_model):
    st.subheader("Check a warning")
    rows = {row["finding_id"]: row for _, row in shown.iterrows()}

    def label(finding_id):
        row = rows[finding_id]
        numbers = row["row_numbers"].split(";")
        # A big burst can have thousands of lines, so only say how many there are.
        lines = (f"rows {row['row_numbers']}" if len(numbers) <= 6
                 else f"{len(numbers)} rows, starting at row {numbers[0]}")
        return (f"{row['priority']} | {METHOD_NAMES.get(row['method'], row['method'])} | "
                f"{row['client_ip']} | {row['domain']} | {lines}")

    chosen = st.selectbox("Warning", list(rows), format_func=label)
    finding = rows[chosen]
    log_once("viewed", chosen, "VIEW_FINDING", finding["method"])

    st.text(finding["explanation"])
    if isinstance(finding.get("ai_details"), dict):
        show_ai(finding["ai_details"], logs, tunnel_model)
    show_why(finding, logs)
    line_numbers = [int(number) for number in finding["row_numbers"].split(";")]
    st.dataframe(logs[logs["row_no"].isin(line_numbers)], hide_index=True)

    # Each finding has its own keys, so one finding never shows another one's note.
    status = st.selectbox("Status", STATUSES, index=STATUSES.index(finding["status"]),
                          key=f"status_{chosen}")
    note = st.text_input("Your note", value=finding["note"], key=f"note_{chosen}")
    if st.button("Save review"):
        save_review(chosen, status, note)
        log("SAVE_REVIEW", chosen, f"status={status}; note={note}")
        st.session_state["saved"] = True
        st.rerun()


def show_charts(logs, indicators, use_suffix):
    st.subheader("Top 10 most asked names")
    top = logs["clean_domain"].value_counts().head(10).rename_axis("domain").reset_index(name="queries")
    st.bar_chart(top, x="domain", y="queries", sort="-queries")

    st.subheader("Questions per minute for one name")
    domain = st.selectbox("Name", top["domain"])
    times = logs.loc[logs["clean_domain"] == domain, "timestamp"]
    st.bar_chart(times.dt.strftime("%Y-%m-%d %H:%M").value_counts().sort_index())

    st.subheader("Questions per device")
    devices = st.multiselect("Devices (empty means all)", sorted(logs["client_ip"].unique()),
                             default=busiest_clients(logs),
                             help="Shows the 3 busiest devices first. You can add or remove devices.")
    timeline = queries_per_device(logs, devices)
    if timeline.empty:
        st.info("These devices asked nothing.")
    else:
        st.line_chart(timeline)

    st.subheader("DNS answers")
    st.bar_chart(response_code_counts(logs), x="response_code", y="queries", sort="-queries")

    st.subheader("All good log rows")
    names = dict.fromkeys(indicators["clean_indicator"], "")
    rows = logs.copy()
    rows["match_status"] = [
        find_domain_match(domain, names, use_suffix=use_suffix)[0] or "not matched"
        for domain in rows["clean_domain"]
    ]
    st.dataframe(rows, hide_index=True)


def dashboard(settings):
    if not settings["log_file"] or not settings["indicator_file"]:
        st.info("Upload a DNS log and a list of bad domains to start.")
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
    for kind, errors in (("bad-domain list", indicator_errors), ("safe-list", allowlist_errors)):
        if not errors.empty:
            st.warning(f"Skipped {len(errors)} broken {kind} row(s):")
            st.dataframe(errors, hide_index=True)

    for name in ("log_file", "indicator_file", "allowlist_file"):
        if settings[name]:
            file = settings[name]
            log_once(name, file.name, "FILE_UPLOAD", name.replace("_", " "),
                     key=getattr(file, "file_id", None))

    if logs.empty:
        st.error("The DNS log has no good rows.")
        st.dataframe(log_errors, hide_index=True)
        return

    try:
        findings, removed = find_everything(logs, indicators, allowlist, settings)
    except ValueError as error:
        st.error(str(error))
        return
    show_counts(logs, log_errors, findings, removed)

    st.subheader("Warnings")
    if findings.empty:
        st.info("No warnings. Nothing in this log broke a rule.")
    else:
        shown = filter_findings(findings)
        if st.session_state.pop("saved", False):
            st.success("Review saved")
        if shown.empty:
            st.info("No warnings match these filters.")
        else:
            # A fixed width keeps a long list of rows from pushing the other columns away.
            columns = [name for name in FINDINGS_TABLE_COLUMNS if name in shown.columns]
            table = shown[columns].assign(method=shown["method"].map(METHOD_NAMES))
            st.dataframe(style_findings(table), hide_index=True,
                         column_config={"ai_flag": "AI check",
                                        "priority": st.column_config.TextColumn("level", width="small"),
                                        "method": "found by", "client_ip": "device",
                                        "domain": "name", "timestamp": "time",
                                        "indicator": "listed domain", "confidence": "trust",
                                        "row_numbers": st.column_config.TextColumn("log rows", width=110),
                                        "source": st.column_config.TextColumn(width=170)})
            show_downloads(shown)
            review_finding(shown, logs, settings["tunnel_model"])

    show_charts(logs, indicators, settings["use_suffix"])


# ---------------------------------------------------------------- evaluation
def tunnelling_results():
    """Show the saved test of the AI tunnelling detector (made by train_tunnel_model.py)."""
    try:
        results = json.loads(TUNNEL_RESULTS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        st.info("No tunnelling results yet. Run: python scripts/train_tunnel_model.py")
        return
    names = {"old_rule": "Old 'many names' rule", "daily_count": "Just counting names per day",
             "single_tree": "AI: one decision tree", "ai_alone": "AI: random forest",
             "app_old_rule_plus_ai": "The app: old rule + random forest"}
    rows = []
    for key, name in names.items():
        value = results["final"][key]
        rows.append({"Method": name,
                     "Attacks caught": f"{value['tp']} of {value['tp'] + value['fn']}",
                     "Caught (recall)": f"{value['recall']:.1%}",
                     "Right warnings (precision)": f"{value['precision']:.1%}",
                     "False alarms per 100 safe": f"{value['false_alarms_per_100_safe']:.1f}"})
    st.subheader("AI tunnelling detector")
    st.write(f"Tested on {results['final_groups']} made-up cases (one device and one domain each). "
             f"{results['final_attack_groups']} of them were attacks. The AI never saw these cases "
             "before.")
    st.dataframe(pd.DataFrame(rows), hide_index=True)
    st.caption("Weak points: the random forest misses hidden pieces of 8 letters or less, and most pieces of "
               "11 to 13 letters (up to 15 if they use only 0-9 and a-f). It missed every attack in "
               "the first test data of this project (8-letter pieces). So the old rules stay on.")


def evaluation_tab():
    tunnelling_results()
    st.subheader("How well does it work?")
    st.write("This compares the three ways to set High, Medium, Low: fixed rules, one decision "
             "tree and a random forest. 70% of made-up devices are used to teach the models and "
             "30% to test them. This is done several times, and you see the average.")

    if st.button("Run the test again (about two minutes)"):
        try:
            with st.spinner("Making new data, teaching the models and testing them..."):
                results = run_default_evaluation()
            save_results(results)
            log("RUN_EVALUATION", "eval_results.json", f"{results['metadata']['dns_rows']} rows")
            st.success("Test finished. These numbers come from this run.")
        except (ValueError, OSError) as error:
            st.error(f"The test could not finish: {error}")

    results = load_results()
    if results is None:
        st.info("No results yet. Press the button above, or run: python scripts/evaluate.py")
        return

    meta = results["metadata"]
    st.caption(f"Made on {meta['generated_on']}: {meta['dns_rows']:,} made-up DNS rows, "
               f"{meta['devices']} devices, {meta['entities']:,} device and domain pairs "
               f"({meta['malicious_entities']} are attacks). Tested {len(meta['split_seeds'])} times. "
               f"The timer limit (CV) was chosen from the teaching data only "
               f"({meta['cv_cut_off_mean']:.2f} on average).")
    st.markdown("**Results on the test devices** (average +- spread)")
    st.dataframe(overall_table(results), hide_index=True)
    st.markdown("**Results for each type of traffic**")
    st.dataframe(scenario_table(results), hide_index=True)
    left, right = st.columns(2)
    with left:
        st.markdown("**Which clues the models use most**")
        shares = importance_table(results)
        for model in ("Decision tree", "Random forest"):
            shares[model] = shares[model].map("{:.0%}".format)
        st.dataframe(shares.rename(columns={"Signal": "Clue"}), hide_index=True)
    with right:
        st.markdown("**Speed and memory**")
        st.dataframe(performance_table(results), hide_index=True)
    st.caption("These scores are only for this made-up data. They do not tell how the tool would "
               "do on a real network.")


# ---------------------------------------------------------------- activity log
def activity_tab():
    user = st.session_state["user"]
    table = users.load_activity()

    if user["role"] != "SOC Manager":
        st.write("Your last actions. A SOC Manager can see everyone's.")
        st.dataframe(users.filter_activity(table, [user["username"]]).head(25), hide_index=True)
        return

    left, middle, right = st.columns(3)
    names = left.multiselect("User", sorted(table["username"].unique()))
    actions = middle.multiselect("Action", sorted(table["action"].unique()))
    word = right.text_input("Search")
    shown = users.filter_activity(table, names, actions, word)
    st.dataframe(shown, hide_index=True)
    st.download_button("Download activity log (CSV)", to_csv(shown), "activity_log.csv",
                       on_click=log, args=("EXPORT_ACTIVITY", "activity_log.csv"))

    st.subheader("Add an account")
    added = st.session_state.pop("added_account", None)
    if added:
        st.success(f"Account {added} added.")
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
                st.session_state["added_account"] = created["username"]
                st.rerun()      # so the log above shows the new line at once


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
