from datetime import datetime

import pandas as pd
import pytest

from dns_monitor import FINDING_COLUMNS
from dns_monitor.reviews import STATUSES, add_reviews, save_review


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
