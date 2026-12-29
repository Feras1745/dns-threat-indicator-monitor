# DNS Threat Indicator Monitoring Tool

CyberOps Project 7. A dashboard that checks exported DNS logs against a local list of
suspicious domains. It also looks for odd query patterns, explains each priority and works offline.
It never contacts any domain.

A finding is a warning to check. It is not proof of compromise.

All data in this project is made up. There is no real network data.

## Team

| Member | ID | Part |
|---|---|---|
| Feras Rajaee Askar (leader) | 24101839 | Planning, `frequency.py`, `subdomains.py`, version 2 plan and evaluation |
| Adam Nabil Tadros | 24100159 | `loaders.py`, `matching.py`, `reviews.py`, `users.py`, `app.py` |
| Aly Wael Azzam | 24101185 | `export.py`, report |

Phase one also had a fourth member, Abdelrahman Ahab. He wrote `cleaning.py`, the first sample files
and the first manual tests. See [his notes](docs/notes/abdelrahman.md).

## Built with

| Tool | Used for |
|---|---|
| Python 3.10 or newer | The whole program |
| Streamlit | The dashboard |
| pandas | Reading and filtering the tables |
| SQLite (built into Python) | Saved reviews, accounts and the activity log |
| Jinja2 | Colouring the findings table |
| pytest | Automated tests |

There is no machine-learning library. The decision tree and the random forest are plain Python.

## Install and run

You need Python 3.10 or newer. Install once while online. The app then runs offline.

Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

macOS: use `python3 -m venv .venv` and `source .venv/bin/activate`.

If PowerShell refuses to run the activate script, skip it and run these two commands:

```powershell
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m streamlit run app.py
```

The app opens at `http://localhost:8501`.

## Signing in

There are no default passwords.

1. On the first run, create the manager account and choose a password of 8 characters or more.
2. The manager adds other accounts in the **Activity log** tab.
3. A Tier 1 Analyst sees their own activity. A SOC Manager sees everyone's and can export it.
4. Failed sign-ins are recorded in the activity log.

Passwords are stored as salted PBKDF2 hashes in `reviews.db`, which is not uploaded to GitHub.

## How to use it

1. In the sidebar, upload a **DNS log** and a **List of bad domains**. The **Safe list** is optional.
2. Read the counts and the bad rows.
3. Filter the warnings and pick one under **Check a warning**.
4. Open **Why this level?** to see the steps behind High, Medium or Low. For an AI warning, **Why did the AI
   flag this?** shows the clues, the questions, the names and a chart.
5. Choose a status, write a note and press **Save review**.
6. Press **Download warnings (CSV)** or **Download summary**.

In the sidebar you can also switch **Also check names under listed domains** off, change the limits and the time
window, change **Timer pattern: limit (CV)**, choose **How to set High, Medium, Low** and switch the
**AI tunnelling detector** off. **Start Guided Tour** walks through the screen.

The app has three tabs: **Dashboard**, **Evaluation** and **Activity log**.

Sample files are in `data/`. All of them are made up.

With the sample files `dns_log_sample.csv` and `indicators.csv` and the default settings, the app shows
5 warnings: `bad.test` (High), `a.bad.test` (High), `repeat.example` for Repeated name and for Timer pattern
(Low), and `slow.example` for Timer pattern (Low).

## Input files

All files are CSV, saved as UTF-8.

| File | Column | Meaning |
|---|---|---|
| DNS log | `timestamp` | Time as `YYYY-MM-DD HH:MM:SS`, years 1970 to 2100 |
| DNS log | `client_ip` | Address of the computer that asked |
| DNS log | `queried_domain` | Domain that was asked for |
| DNS log | `query_type` | Record type, for example `A` |
| DNS log | `response_code` | Answer, for example `NOERROR` or `NXDOMAIN` |
| Indicator list | `indicator` | Suspicious domain with at least one dot. `bad[.]test` is accepted |
| Indicator list | `description` | Optional note |
| Indicator list | `source`, `confidence`, `severity`, `date` | Optional threat intelligence. Confidence and severity are `Low`, `Medium` or `High`. The date is `YYYY-MM-DD` |
| Allowlist | `domain` | Trusted domain |

On screen the indicator list is called **List of bad domains** and the allowlist is called **Safe list**.

Broken rows are skipped and listed with their line number. Empty lines are ignored.

In the DNS log, the parts before the main domain may hold symbols, because real captures sometimes have them.
The list of bad domains and the safe list are checked strictly.

## Detection rules

| Code name (in the CSV) | Name on screen | Meaning | Default |
|---|---|---|---|
| exact | Listed domain | The domain is on the indicator list | always on |
| suffix | Listed sub-name | The domain is under a listed domain, split at dots | on |
| many_subdomains | Many names | One client asks for many names under one parent | 5 in 1 minute |
| frequency | Repeated name | One client asks for the same domain many times | 5 in 1 minute |
| beaconing | Timer pattern | One client asks for a domain at very regular times, like a program on a timer | at least 5 queries, CV of the gaps at or below the limit |
| ai_tunnelling | AI tunnelling | Data may be hidden inside the names ([see below](#ai-tunnelling-detector)) | on |

`a.bad.test` matches `bad.test`. `notbad.test` and `bad.test.example` do not.

**Beaconing and CV.** The gaps between the queries are measured. The coefficient of variation (CV) is the
standard deviation of the gaps divided by their mean. A CV near 0 means the queries come at an almost fixed
rhythm. The default limit is 0.25. It comes from the saved model. In the evaluation, the limit is chosen on the training devices only.

The allowlist hides only the behaviour rules (frequency, many_subdomains, beaconing and ai_tunnelling). It
never hides an indicator match.

The full rules, with examples, are in [the design page](docs/plan/design.md#detection-rules).

## Priority

Every finding gets High, Medium or Low. You choose the method in the sidebar.

| Method | How it decides |
|---|---|
| Random forest (default) | 101 small decision trees read 7 signals about the finding and vote. The level with the most votes wins |
| Decision tree | One small tree reads the same 7 signals and decides alone |
| Fixed rules | The rule decides: exact High, suffix Medium, many_subdomains Medium, beaconing Medium, frequency Low |

With the forest or the tree, a safety floor keeps an `exact` match at High or above and a `suffix` match at
Medium or above. Both are plain Python, depth 4. The 7 signals are: exact match, suffix match, repeated count,
different subdomains, CV of the gaps, indicator confidence and the share of NXDOMAIN answers. Each tree of
the forest learns from its own random sample and looks at 3 of the 7 signals at each question.

**Why this level?** shows the reason for the chosen finding: the votes of the forest and the questions of one
tree as an example, or all the steps of the single tree. A hint says what would lower the level. It also
shows the indicator's source, confidence, severity and date when the list has them.

## Evaluation tab

The tab compares the fixed rules, the decision tree and the random forest on a **synthetic benchmark**: 120
fake devices and about 50,800 fake DNS rows, with harmless look-alikes and hidden attacks. Devices are split
70% for training and 30% for testing, five times with different seeds, and the test devices are never used
for training.

The numbers are saved in `data/eval_results.json` and come from a real run. Press the button in the tab, or
run `python scripts/evaluate.py`, to make them again. Only the speed numbers change between runs.

| On the test devices (mean of 5 splits) | Fixed rules | Decision tree | Random forest |
|---|---|---|---|
| Accuracy | 92.8% | 97.9% | 98.0% |
| Precision | 45.5% | 92.9% | 100.0% |
| Recall | 89.4% | 70.5% | 66.4% |
| False alarms per split | 38.4 | 2.0 | 0.0 |

The tree and the forest give far fewer false alarms than the fixed rules but miss more real attacks. The
forest is not clearly better than one tree here: it had no false alarms, but it caught fewer attacks (recall
66.4% against 70.5%). If missing an attack matters more than a false alarm, choose **Decision tree**. The
scores describe this fake benchmark. They do not predict results on real networks.

## Our additions

The brief asks for matching, one frequency check, review and export. We added these. The allowlist and the
charts are the brief's optional extensions; the others are our own ideas.

| Addition | Why it helps | Checked by |
|---|---|---|
| AI tunnelling detector | Finds data hidden in names that is sent slowly, and shows why | `test_tunnelling.py` |
| Many subdomains rule | Finds new names that a repeat count misses, as in DNS tunnelling | Test 14, `test_subdomains.py` |
| Beaconing rule with CV | Finds slow, regular queries that the repeat count misses | Tests 21 and 22, `test_beaconing.py` |
| Random forest or decision tree, with a safety floor | Fewer false alarms than fixed rules, with a reason you can read | Tests 23 and 24, `test_random_forest.py`, `test_decision_tree.py` |
| Threat intelligence fields | Shows the source, confidence and age of an indicator | Test 24, `test_loaders.py`, `test_pipeline.py` |
| Evaluation on fake data | Honest scores with a spread, not one lucky number | Test 25, `test_evaluation.py`, `test_benchmark.py` |
| Sign-in, two roles and an activity log | Shows who reviewed and exported what | Tests 18 and 20, `test_users.py` |
| High, Medium and Low priority | The most urgent findings come first | Test 15, `test_matching.py` |
| Trusted domain list (allowlist), optional extension in the brief | Fewer false alarms, without hiding listed domains | Test 11, `test_matching.py` |
| Query charts, optional extension in the brief | Shows bursts and devices at a glance | Test 13, `test_charts.py` |
| Indicators written like `bad[.]test` | Lists can be shared without clickable domains | Test 17, `test_cleaning.py` |
| Safe CSV and summary | No spreadsheet formulas and no clickable domains | Test 16, `test_export.py` |

## Safety

- No DNS lookups or web requests.
- Only fake data: `.test` and `.example` domains and documentation IP addresses.
- Domains are never links, and the summary writes them as `bad[.]test`.
- CSV exports stop spreadsheet formulas from running.

## AI tunnelling detector

Attackers can hide data inside domain names and send it out slowly (DNS tunnelling). This
detector looks at all the names one device asked under one domain in one day. It checks three
clues: how many names, how long the hidden text is, and how random it looks. A **random forest**
of 101 small decision trees then votes, and the majority wins. Each tree learns from its own random
sample of the examples and picks one random clue at each question. It only adds warnings. In the sidebar you
can switch it off, or let one decision tree decide instead (**AI tunnelling model**).

```
python scripts/make_tunnel_demo.py      # small demo files in data/tunnel_demo
python scripts/train_tunnel_model.py    # teach, compare and save data/tunnel_results.json
streamlit run app.py                    # load data/tunnel_demo/dns_log.csv and indicators.csv
```

The forest was compared with one decision tree on the same made-up data. Its settings were chosen on
the development data only.

| New cases the models did not learn from | One tree | Random forest |
|---|---|---|
| 602 cases, 165 attacks | 158 found, 2 false alarms | 162 found, 1 false alarm |
| 643 other cases, 145 attacks, made after the settings were fixed | 141 found, 6 false alarms | 141 found, 5 false alarms |

The gain is small, and on the second set the two are almost the same. The forest is harder to
explain: the screen shows the vote and the questions of one tree as an example.
It learned from made-up data only. It misses hidden pieces of 8 letters or less, and most pieces of
11 to 13 letters (up to 15 if they use only 0-9 and a-f). So the other rules stay on. These numbers do
not tell how it would do on a real network.

## Tests

```
python -m pytest
```

There are 214 automated tests. The manual results (25 of 26 tests passed, test 12 needs a second computer),
screenshots and a backup video are in `docs/test-results/`. Earlier manual runs are kept there as history.
The backup video was recorded before the AI detector and the random forest.
The check of the current version with the network switched off is in
[`offline-check-v2.md`](docs/test-results/offline-check-v2.md).

The **Windows and macOS check** on the Actions tab runs the tests and a short app check on both systems.

## Folders

```
app.py            dashboard
dns_monitor/      loading, cleaning, matching, counting rules, beaconing, decision tree, random forest,
                  AI tunnelling detector, evaluation, reviews, users, export
scripts/          make the benchmark, train the models, run the evaluation, make the presentation data
data/             sample files, saved results (eval_results.json), the saved models (model/)
data/final_data/  larger made-up files for the presentation
tests/            automated tests
docs/             plan, notes, test results, final report and screenshots
.github/          the Windows and macOS check
```

## Limitations

- It reads saved files, not live traffic.
- The sign-in protects the app, not the database file. Someone with access to the computer can edit or delete `reviews.db`.
- There is no lock after repeated wrong passwords.
- A trusted name covers only that exact name, not the names under it.
- A review of a counting finding shows "Needs review" again if new limits change its log lines.
- Start the app from the project folder, because `reviews.db` is created in the folder you start it from.
- The subdomain rule knows only a short list of two-part endings such as `co.uk` and `edu.eg`.
- The subdomain rule skips reverse lookups (`.arpa`), so data hidden in them would be missed.
- Normal software, such as updaters, can trigger the counting rules, so every finding needs a person to check it.
- The forest and the tree miss more real attacks than the fixed rules (recall 66.4% and 70.5% against 89.4%
  on the benchmark). The safety floor still keeps every listed-domain match at High or Medium.
- The scores come from fake data that we made ourselves. They are not proof of how the tool works on a real network.
- Timestamps must use the format `YYYY-MM-DD HH:MM:SS`. Other formats are rejected, with their line number.
