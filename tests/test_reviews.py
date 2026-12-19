from datetime import datetime

import pandas as pd
import pytest

from app import (
    FINDINGS_TABLE_COLUMNS,
    TOUR_STEPS,
    attach_threat_intel,
    build_xai_steps,
    format_audited_note,
    load_evaluation_table,
    render_xai_svg,
    style_findings_table,
    translate_finding_for_soc,
)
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


def test_attach_threat_intel_xai_svg_and_eval_loader(tmp_path):
    findings = make_findings()
    findings["priority"] = "High"
    indicators = pd.DataFrame(
        [
            {
                "indicator": "bad.test",
                "clean_indicator": "bad.test",
                "description": "Test C2",
                "source": "https://urlhaus.abuse.ch",
                "confidence": "High",
                "severity": "High",
                "date": "2026-12-19",
            }
        ]
    )
    enriched = attach_threat_intel(findings, indicators)
    assert enriched.loc[0, "source"] == "hxxps://urlhaus[.]abuse[.]ch"
    assert enriched.loc[0, "confidence"] == "High"
    assert enriched.loc[0, "severity"] == "High"
    assert enriched.loc[0, "date"] == "2026-12-19"

    # Deterministic fallback XAI path + inline SVG safety
    steps = build_xai_steps(enriched.iloc[0])
    assert len(steps) == 4
    svg_html = render_xai_svg(enriched.iloc[0], steps)
    assert "<svg " in svg_html
    assert "http://" not in svg_html
    assert "https://" not in svg_html
    assert "<a " not in svg_html

    # Explicit xai_path from future decision_tree.py
    custom_steps = build_xai_steps({"xai_path": "entropy > 3.8 -> nxdomain_ratio > 0.7 -> High"})
    assert len(custom_steps) == 3

    # Live Performance & Evaluation loader (missing vs valid JSON)
    missing_df, missing_err = load_evaluation_table(tmp_path / "missing_eval.json")
    assert missing_df is None
    assert missing_err is None

    eval_file = tmp_path / "eval_results.json"
    eval_file.write_text(
        '{"before": {"F1": 0.71, "FPR": 0.12}, "after": {"F1": 0.91, "FPR": 0.03}}',
        encoding="utf-8",
    )
    eval_df, eval_err = load_evaluation_table(eval_file)
    assert eval_err is None
    assert list(eval_df.columns) == ["Metric", "Before", "After"]
    assert list(eval_df["Metric"]) == ["F1", "FPR"]


def test_plain_english_translator_and_allowlist_conflict_styling():
    beacon_brief = translate_finding_for_soc(
        {
            "method": "beaconing",
            "client_ip": "192.0.2.22",
            "domain": "heartbeat-sync.test",
            "count": 14,
            "response_code": "NOERROR",
        },
        feature_row={"inter_arrival_cv": 0.04, "nxdomain_ratio": 0.0},
    )
    assert "96% robotic" in beacon_brief["why_flagged"]
    assert "heartbeat-sync[.]test" in beacon_brief["what_happened"]
    assert "wristwatch" in beacon_brief["how_attack_works"]

    conflict_brief = translate_finding_for_soc(
        {
            "method": "exact",
            "client_ip": "192.0.2.15",
            "domain": "shadow-c2.test",
            "indicator": "shadow-c2.test",
            "count": 1,
            "response_code": "NXDOMAIN",
            "source": "Offline ThreatFox Feed",
            "confidence": "High",
            "in_allowlist": True,
        }
    )
    assert "poisoned" in conflict_brief["next_steps"]

    table = pd.DataFrame(
        [
            {
                "priority": "High",
                "method": "exact",
                "client_ip": "192.0.2.15",
                "domain": "shadow-c2.test",
                "timestamp": pd.Timestamp("2026-12-15 09:52:00"),
                "indicator": "shadow-c2.test",
                "count": 1,
                "row_numbers": "10",
                "response_code": "NXDOMAIN",
                "status": "Needs review",
                "allowlist_status": "⚠️ Conflict: In Allowlist",
            }
        ]
    )
    html = style_findings_table(table).to_html()
    assert "#9a3412" in html
    assert "<a " not in html
