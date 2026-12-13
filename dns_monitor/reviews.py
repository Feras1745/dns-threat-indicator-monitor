"""SQLite storage for analyst reviews, local offline SOC authentication, and audit logs."""
from datetime import datetime
import hashlib
import hmac
import secrets
import sqlite3

import pandas as pd

STATUSES = ["Needs review", "Confirmed suspicious", "Benign"]
ROLES = ["Tier 1 Analyst", "SOC Manager"]
AUDIT_COLUMNS = ["id", "timestamp", "username", "role", "action", "target", "details"]

PBKDF2_ITERATIONS = 120_000
ALLOWED_USER_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789_-.")
DEMO_ACCOUNTS = (
    ("analyst", "soc-demo-2026", "Tier 1 Analyst"),
    ("manager", "soc-lead-2026", "SOC Manager"),
)

CREATE_REVIEWS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS reviews (
    finding_id TEXT PRIMARY KEY,
    status TEXT,
    note TEXT,
    reviewed_at TEXT
)
"""

CREATE_USERS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL
)
"""

CREATE_AUDIT_LOGS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    username TEXT,
    role TEXT,
    action TEXT,
    target TEXT,
    details TEXT
)
"""


def _open_db(db_path):
    """Open the SQLite database and ensure core tables exist."""
    conn = sqlite3.connect(str(db_path))
    conn.execute(CREATE_REVIEWS_TABLE_SQL)
    conn.execute(CREATE_USERS_TABLE_SQL)
    conn.execute(CREATE_AUDIT_LOGS_TABLE_SQL)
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
        finding_id: (
            status,
            note if note is not None else "",
            reviewed_at if reviewed_at is not None else "",
        )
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


def _hash_password(password, salt_hex):
    """Compute a hex PBKDF2-HMAC-SHA256 password hash using Python stdlib."""
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        PBKDF2_ITERATIONS,
    )
    return digest.hex()


def init_auth_db(db_path="reviews.db"):
    """Ensure users and audit_logs tables exist and seed fictional demo accounts."""
    conn = _open_db(db_path)
    try:
        created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        for username, password, role in DEMO_ACCOUNTS:
            exists = conn.execute(
                "SELECT 1 FROM users WHERE username = ?", (username,)
            ).fetchone()
            if exists is None:
                salt_hex = secrets.token_hex(16)
                pwd_hash = _hash_password(password, salt_hex)
                conn.execute(
                    """
                    INSERT INTO users (username, salt, password_hash, role, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (username, salt_hex, pwd_hash, role, created_at),
                )
        conn.commit()
    finally:
        conn.close()


def authenticate_user(username, password, db_path="reviews.db"):
    """Validate credentials against local SQLite users table; return user dict or None."""
    if not isinstance(username, str) or not isinstance(password, str):
        return None
    clean_user = username.strip().lower()
    if not clean_user or not password:
        return None

    init_auth_db(db_path)
    conn = _open_db(db_path)
    try:
        row = conn.execute(
            "SELECT username, salt, password_hash, role FROM users WHERE username = ?",
            (clean_user,),
        ).fetchone()
    finally:
        conn.close()

    if row is None:
        return None

    stored_user, salt_hex, stored_hash, role = row
    candidate = _hash_password(password, salt_hex)
    if not hmac.compare_digest(candidate, stored_hash):
        return None

    return {"username": stored_user, "role": role}


def create_user_account(username, password, role="Tier 1 Analyst", db_path="reviews.db"):
    """Create a new local analyst or SOC manager account in SQLite."""
    clean_user = (username or "").strip().lower()
    if len(clean_user) < 3 or len(clean_user) > 32:
        raise ValueError("Username must be between 3 and 32 characters.")
    if any(ch not in ALLOWED_USER_CHARS for ch in clean_user):
        raise ValueError("Username may only contain lowercase letters, digits, '.', '_', or '-'.")
    if not password or len(password) < 6:
        raise ValueError("Password must be at least 6 characters.")
    if role not in ROLES:
        raise ValueError(f"Invalid role '{role}'. Allowed: {', '.join(ROLES)}.")

    init_auth_db(db_path)
    salt_hex = secrets.token_hex(16)
    pwd_hash = _hash_password(password, salt_hex)
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn = _open_db(db_path)
    try:
        exists = conn.execute(
            "SELECT 1 FROM users WHERE username = ?", (clean_user,)
        ).fetchone()
        if exists is not None:
            raise ValueError(f"Account '{clean_user}' already exists.")
        conn.execute(
            """
            INSERT INTO users (username, salt, password_hash, role, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (clean_user, salt_hex, pwd_hash, role, created_at),
        )
        conn.commit()
    finally:
        conn.close()

    return {"username": clean_user, "role": role}


def log_audit_event(username, role, action, target="", details="", db_path="reviews.db"):
    """Record an analyst or manager action in the SQLite audit_logs table."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = _open_db(db_path)
    try:
        conn.execute(
            """
            INSERT INTO audit_logs (timestamp, username, role, action, target, details)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                "" if username is None else str(username),
                "" if role is None else str(role),
                "" if action is None else str(action),
                "" if target is None else str(target),
                "" if details is None else str(details),
            ),
        )
        conn.commit()
    finally:
        conn.close()


def load_audit_logs(username=None, action=None, keyword=None, db_path="reviews.db"):
    """Load audit_logs ordered newest first, with optional user, action, and keyword filters."""
    conn = _open_db(db_path)
    try:
        rows = conn.execute(
            """
            SELECT id, timestamp, username, role, action, target, details
            FROM audit_logs
            ORDER BY id DESC
            """
        ).fetchall()
    finally:
        conn.close()

    df = pd.DataFrame(rows, columns=AUDIT_COLUMNS)
    if df.empty:
        return df

    if username:
        allowed_users = {username} if isinstance(username, str) else set(username)
        if allowed_users:
            df = df[df["username"].isin(allowed_users)]

    if action:
        allowed_actions = {action} if isinstance(action, str) else set(action)
        if allowed_actions:
            df = df[df["action"].isin(allowed_actions)]

    if keyword and str(keyword).strip():
        needle = str(keyword).strip().lower()
        searchable = (
            df["timestamp"].astype(str)
            + " "
            + df["username"].astype(str)
            + " "
            + df["role"].astype(str)
            + " "
            + df["action"].astype(str)
            + " "
            + df["target"].astype(str)
            + " "
            + df["details"].astype(str)
        ).str.lower()
        df = df[searchable.str.contains(needle, regex=False)]

    return df.reset_index(drop=True)
