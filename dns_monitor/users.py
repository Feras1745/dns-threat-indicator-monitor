"""Sign-in accounts and the activity log, kept in the local database.

No password is written in the code. The first person creates the manager
account, and only a manager can add more accounts.
"""
import hashlib
import hmac
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime

import pandas as pd

ROLES = ["Tier 1 Analyst", "SOC Manager"]
MIN_PASSWORD_LENGTH = 8
ACTIVITY_COLUMNS = ["timestamp", "username", "role", "action", "target", "details"]


def _run(db_path, sql, values=()):
    """Run one SQL command and return the rows. Creates the tables if needed."""
    with closing(sqlite3.connect(str(db_path))) as conn, conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS accounts "
            "(username TEXT PRIMARY KEY, salt TEXT, password_hash TEXT, role TEXT)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS activity (id INTEGER PRIMARY KEY, timestamp TEXT, "
            "username TEXT, role TEXT, action TEXT, target TEXT, details TEXT)"
        )
        return conn.execute(sql, values).fetchall()


def _hash(password, salt):
    """Turn a password into a salted hash. The password itself is never stored."""
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000).hex()


def has_accounts(db_path="reviews.db"):
    return bool(_run(db_path, "SELECT 1 FROM accounts LIMIT 1"))


def create_account(username, password, role, db_path="reviews.db"):
    """Create an account and return it. Raise ValueError if something is wrong."""
    username = username.strip().lower()
    if not 3 <= len(username) <= 30 or not username.isalnum():
        raise ValueError("Username must be 3 to 30 letters or numbers.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    if role not in ROLES:
        raise ValueError("Unknown role.")
    if _run(db_path, "SELECT 1 FROM accounts WHERE username = ?", (username,)):
        raise ValueError("That username already exists.")

    salt = secrets.token_hex(16)
    _run(db_path, "INSERT INTO accounts VALUES (?, ?, ?, ?)",
         (username, salt, _hash(password, salt), role))
    return {"username": username, "role": role}


def create_first_manager(username, password, db_path="reviews.db"):
    """Only works while there are no accounts at all."""
    if has_accounts(db_path):
        raise ValueError("An account already exists. Please sign in.")
    return create_account(username, password, "SOC Manager", db_path)


def check_login(username, password, db_path="reviews.db"):
    """Return the user if the password is right, otherwise None."""
    rows = _run(db_path, "SELECT username, salt, password_hash, role FROM accounts "
                "WHERE username = ?", (username.strip().lower(),))
    if not rows:
        return None
    name, salt, saved_hash, role = rows[0]
    if not hmac.compare_digest(_hash(password, salt), saved_hash):
        return None
    return {"username": name, "role": role}


def log_action(user, action, target="", details="", db_path="reviews.db"):
    """Write one line to the activity log."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    _run(db_path, "INSERT INTO activity (timestamp, username, role, action, target, details) "
         "VALUES (?, ?, ?, ?, ?, ?)",
         (now, user["username"], user["role"], action, target, details))


def load_activity(db_path="reviews.db"):
    """Return the activity log, newest first."""
    rows = _run(db_path, "SELECT timestamp, username, role, action, target, details "
                "FROM activity ORDER BY id DESC")
    return pd.DataFrame(rows, columns=ACTIVITY_COLUMNS)


def filter_activity(table, usernames=(), actions=(), word=""):
    """Keep the rows that match every filter that is filled in."""
    if usernames:
        table = table[table["username"].isin(usernames)]
    if actions:
        table = table[table["action"].isin(actions)]
    if word.strip():
        text = table.astype(str).agg(" ".join, axis=1).str.lower()
        table = table[text.str.contains(word.strip().lower(), regex=False)]
    return table.reset_index(drop=True)
