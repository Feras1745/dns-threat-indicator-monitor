"""SQLite storage for analyst review status and notes on findings."""
from datetime import datetime
import sqlite3

import pandas as pd

STATUSES = ["Needs review", "Confirmed suspicious", "Benign"]

CREATE_REVIEWS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS reviews (
    finding_id TEXT PRIMARY KEY,
    status TEXT,
    note TEXT,
    reviewed_at TEXT
)
"""


def _open_db(db_path):
    """Open the SQLite database and ensure the reviews table exists."""
    conn = sqlite3.connect(str(db_path))
    conn.execute(CREATE_REVIEWS_TABLE_SQL)
    conn.commit()
    return conn


def save_review(finding_id, status, note, db_path="reviews.db"):
    """Insert or update an analyst review record using parameterized SQL."""
    if status not in STATUSES:
        raise ValueError(f"Invalid review status '{status}'. Allowed: {', '.join(STATUSES)}.")

    reviewed_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    clean_note = "" if note is None else str(note)

    conn = _open_db(db_path)
    try:
        conn.execute(
            """
            INSERT OR REPLACE INTO reviews (finding_id, status, note, reviewed_at)
            VALUES (?, ?, ?, ?)
            """,
            (str(finding_id), status, clean_note, reviewed_at),
        )
        conn.commit()
    finally:
        conn.close()


def add_reviews(findings, db_path="reviews.db"):
    """Return a copy of findings enriched with status, note, and reviewed_at."""
    conn = _open_db(db_path)
    try:
        rows = conn.execute(
            "SELECT finding_id, status, note, reviewed_at FROM reviews"
        ).fetchall()
    finally:
        conn.close()

    saved = {
        finding_id: (status, note if note is not None else "", reviewed_at if reviewed_at is not None else "")
        for finding_id, status, note, reviewed_at in rows
    }

    result = findings.copy()
    if result.empty:
        result["status"] = pd.Series(dtype=str)
        result["note"] = pd.Series(dtype=str)
        result["reviewed_at"] = pd.Series(dtype=str)
        return result

    default_entry = ("Needs review", "", "")
    entries = [saved.get(str(fid), default_entry) for fid in result["finding_id"]]
    result["status"] = [entry[0] for entry in entries]
    result["note"] = [entry[1] for entry in entries]
    result["reviewed_at"] = [entry[2] for entry in entries]
    return result
