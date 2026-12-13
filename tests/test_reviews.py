from datetime import datetime

import pandas as pd
import pytest

from app import FINDINGS_TABLE_COLUMNS, TOUR_STEPS, format_audited_note, style_findings_table
from dns_monitor import FINDING_COLUMNS
from dns_monitor.export import to_csv
from dns_monitor.reviews import (
    AUDIT_COLUMNS,
    STATUSES,
    add_reviews,
    authenticate_user,
    create_user_account,
    init_auth_db,
    load_audit_logs,
    log_audit_event,
    save_review,
)


def make_findings():
    return pd.DataFrame(
        [
            {
                "finding_id": "exact|192.0.2.10|bad.test|2026-12-01 10:00:05|3",
                "method": "exact",
                "client_ip": "192.0.2.10",
                "domain": "bad.test",
                "timestamp": pd.Timestamp("2026-12-01 10:00:05"),
                "indicator": "bad.test",
                "count": 1,
                "row_numbers": "3",
                "response_code": "NXDOMAIN",
                "explanation": "Exact match. Review needed; this is not proof of compromise.",
            }
        ],
        columns=FINDING_COLUMNS,
    )


def test_unreviewed_defaults_to_needs_review(tmp_path):
    db_file = tmp_path / "reviews.db"
    original = make_findings()
    enriched = add_reviews(original, db_path=db_file)

    assert "status" not in original.columns
    assert enriched.loc[0, "status"] == "Needs review"
    assert enriched.loc[0, "note"] == ""
    assert enriched.loc[0, "reviewed_at"] == ""


def test_save_load_and_overwrite_keeps_newest(tmp_path):
    db_file = tmp_path / "reviews.db"
    findings = make_findings()
    fid = findings.loc[0, "finding_id"]

    save_review(fid, "Confirmed suspicious", "Initial triage", db_path=db_file)
    first = add_reviews(findings, db_path=db_file)
    assert first.loc[0, "status"] == "Confirmed suspicious"
    assert first.loc[0, "note"] == "Initial triage"
    datetime.strptime(first.loc[0, "reviewed_at"], "%Y-%m-%d %H:%M:%S")

    save_review(fid, "Benign", "Verified internal lab traffic", db_path=db_file)
    second = add_reviews(findings, db_path=db_file)
    assert second.loc[0, "status"] == "Benign"
    assert second.loc[0, "note"] == "Verified internal lab traffic"


def test_note_with_quotes_kept_verbatim(tmp_path):
    db_file = tmp_path / "reviews.db"
    findings = make_findings()
    fid = findings.loc[0, "finding_id"]
    tricky_note = """Analyst O'Connor wrote: "benign test"; '-- DROP TABLE reviews;"""

    save_review(fid, STATUSES[2], tricky_note, db_path=db_file)
    loaded = add_reviews(findings, db_path=db_file)
    assert loaded.loc[0, "note"] == tricky_note


def test_unknown_status_raises_value_error(tmp_path):
    db_file = tmp_path / "reviews.db"
    with pytest.raises(ValueError, match="Invalid review status"):
        save_review("fid-1", "Confirmed hacked", "bad status", db_path=db_file)


def test_seeded_demo_accounts_and_pbkdf2_authentication(tmp_path):
    db_file = tmp_path / "reviews.db"
    init_auth_db(db_file)

    analyst = authenticate_user("analyst", "soc-demo-2026", db_path=db_file)
    assert analyst == {"username": "analyst", "role": "Tier 1 Analyst"}

    manager = authenticate_user("MANAGER", "soc-lead-2026", db_path=db_file)
    assert manager == {"username": "manager", "role": "SOC Manager"}

    assert authenticate_user("analyst", "wrong-pass", db_path=db_file) is None
    assert authenticate_user("nobody", "soc-demo-2026", db_path=db_file) is None


def test_create_user_account_roles_and_validation(tmp_path):
    db_file = tmp_path / "reviews.db"
    new_mgr = create_user_account(
        "adam_mgr", "secure-pass-123", role="SOC Manager", db_path=db_file
    )
    assert new_mgr == {"username": "adam_mgr", "role": "SOC Manager"}
    assert authenticate_user("adam_mgr", "secure-pass-123", db_path=db_file) == new_mgr

    with pytest.raises(ValueError, match="already exists"):
        create_user_account("adam_mgr", "secure-pass-123", db_path=db_file)

    with pytest.raises(ValueError, match="at least 6"):
        create_user_account("short_pw", "12345", db_path=db_file)

    with pytest.raises(ValueError, match="Invalid role"):
        create_user_account("bad_role", "secure-pass-123", role="Admin", db_path=db_file)


def test_audit_log_recording_ordering_and_filtering(tmp_path):
    db_file = tmp_path / "reviews.db"

    empty = load_audit_logs(db_path=db_file)
    assert empty.empty
    assert list(empty.columns) == AUDIT_COLUMNS

    log_audit_event(
        "analyst",
        "Tier 1 Analyst",
        "LOGIN",
        target="analyst",
        details="Signed in",
        db_path=db_file,
    )
    log_audit_event(
        "analyst",
        "Tier 1 Analyst",
        "VIEW_FINDING",
        target="exact|192.0.2.10|bad.test|2026-12-01 10:00:05|3",
        details="Inspected exact finding for bad[.]test",
        db_path=db_file,
    )
    log_audit_event(
        "manager",
        "SOC Manager",
        "SAVE_REVIEW",
        target="exact|192.0.2.10|bad.test|2026-12-01 10:00:05|3",
        details="=cmd_injection_attempt",
        db_path=db_file,
    )

    all_events = load_audit_logs(db_path=db_file)
    assert len(all_events) == 3
    assert list(all_events.columns) == AUDIT_COLUMNS
    # Newest event first
    assert list(all_events["action"]) == ["SAVE_REVIEW", "VIEW_FINDING", "LOGIN"]
    datetime.strptime(all_events.loc[0, "timestamp"], "%Y-%m-%d %H:%M:%S")

    analyst_only = load_audit_logs(username="analyst", db_path=db_file)
    assert list(analyst_only["username"]) == ["analyst", "analyst"]

    views_only = load_audit_logs(action=["VIEW_FINDING"], db_path=db_file)
    assert len(views_only) == 1
    assert views_only.loc[0, "action"] == "VIEW_FINDING"

    keyword_hits = load_audit_logs(keyword="BAD[.]TEST", db_path=db_file)
    assert len(keyword_hits) == 1

    # Formula-safe CSV export escapes dangerous prefixes in audit details
    audit_csv = to_csv(all_events)
    assert "'=cmd_injection_attempt" in audit_csv


def test_triage_styling_audited_note_and_tour():
    assert format_audited_note("Investigated host", "analyst") == "[analyst] Investigated host"
    assert (
        format_audited_note("[analyst] Investigated host", "analyst")
        == "[analyst] Investigated host"
    )
    assert format_audited_note("   ", "analyst") == ""
    assert len(TOUR_STEPS) == 5

    table = pd.DataFrame(
        [
            {
                "priority": "High",
                "method": "exact",
                "client_ip": "192.0.2.10",
                "domain": "bad.test",
                "timestamp": pd.Timestamp("2026-12-01 10:00:05"),
                "indicator": "bad.test",
                "count": 1,
                "row_numbers": "3",
                "response_code": "NXDOMAIN",
                "status": "Confirmed suspicious",
            }
        ],
        columns=FINDINGS_TABLE_COLUMNS,
    )
    html = style_findings_table(table).to_html()
    assert "#5c1a1a" in html
    assert "<a " not in html
