from datetime import datetime

import pandas as pd
import pytest

from app import FINDINGS_TABLE_COLUMNS, style_findings
from dns_monitor.reviews import add_reviews, save_review

FINDING_ID = "exact|192.0.2.10|bad.test|2026-12-01 10:00:05|3"


def findings():
    return pd.DataFrame({"finding_id": [FINDING_ID]})


def test_new_finding_needs_review(tmp_path):
    result = add_reviews(findings(), db_path=tmp_path / "reviews.db")
    assert result.loc[0, "status"] == "Needs review"
    assert result.loc[0, "note"] == ""


def test_newest_decision_is_kept(tmp_path):
    db = tmp_path / "reviews.db"
    save_review(FINDING_ID, "Confirmed suspicious", "first", db_path=db)
    save_review(FINDING_ID, "Benign", "second", db_path=db)
    result = add_reviews(findings(), db_path=db)
    assert result.loc[0, "status"] == "Benign"
    assert result.loc[0, "note"] == "second"
    datetime.strptime(result.loc[0, "reviewed_at"], "%Y-%m-%d %H:%M:%S")


def test_quotes_in_a_note_are_kept(tmp_path):
    db = tmp_path / "reviews.db"
    note = "O'Connor said \"ok\"; DROP TABLE reviews;"
    save_review(FINDING_ID, "Benign", note, db_path=db)
    assert add_reviews(findings(), db_path=db).loc[0, "note"] == note


def test_unknown_status_is_refused(tmp_path):
    with pytest.raises(ValueError):
        save_review(FINDING_ID, "Hacked", "", db_path=tmp_path / "reviews.db")


def test_table_is_coloured_and_has_no_links():
    row = dict.fromkeys(FINDINGS_TABLE_COLUMNS, "bad.test")
    row.update(priority="High", status="Needs review")
    html = style_findings(pd.DataFrame([row])).to_html()
    assert "#5c1a1a" in html
    assert "<a " not in html
