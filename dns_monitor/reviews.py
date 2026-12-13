"""Saves the analyst's decision for each finding in a local SQLite database."""
import sqlite3
from contextlib import closing
from datetime import datetime

STATUSES = ["Needs review", "Confirmed suspicious", "Benign"]


def _run(db_path, sql, values=()):
    """Run one SQL command and return the rows. Creates the table if needed."""
    with closing(sqlite3.connect(str(db_path))) as conn, conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS reviews "
            "(finding_id TEXT PRIMARY KEY, status TEXT, note TEXT, reviewed_at TEXT)"
        )
        return conn.execute(sql, values).fetchall()


def save_review(finding_id, status, note, db_path="reviews.db"):
    """Save a decision. Saving the same finding again replaces the old one."""
    if status not in STATUSES:
        raise ValueError(f"Invalid review status '{status}'.")
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    # The ? marks keep the text as data, so it can never run as SQL.
    _run(db_path, "INSERT OR REPLACE INTO reviews VALUES (?, ?, ?, ?)",
         (finding_id, status, note or "", now))


def add_reviews(findings, db_path="reviews.db"):
    """Return a copy of the findings with status, note and reviewed_at."""
    rows = _run(db_path, "SELECT finding_id, status, note, reviewed_at FROM reviews")
    saved = {row[0]: row[1:] for row in rows}
    entries = [saved.get(fid, ("Needs review", "", "")) for fid in findings["finding_id"]]

    result = findings.copy()
    result["status"] = [entry[0] for entry in entries]
    result["note"] = [entry[1] for entry in entries]
    result["reviewed_at"] = [entry[2] for entry in entries]
    return result
