import secrets

import pytest

from dns_monitor import users
from dns_monitor.export import to_csv

# Made fresh on every run, so no password is stored in the code.
PASSWORD = secrets.token_urlsafe(12)


def test_first_manager_can_only_be_created_once(tmp_path):
    db = tmp_path / "reviews.db"
    assert not users.has_accounts(db)
    assert users.create_first_manager("Feras", PASSWORD, db)["role"] == "SOC Manager"
    with pytest.raises(ValueError):
        users.create_first_manager("intruder", PASSWORD, db)


def test_right_and_wrong_password(tmp_path):
    db = tmp_path / "reviews.db"
    users.create_first_manager("feras", PASSWORD, db)
    assert users.check_login("FERAS", PASSWORD, db)["username"] == "feras"
    assert users.check_login("feras", PASSWORD + "x", db) is None
    assert users.check_login("nobody", PASSWORD, db) is None


def test_password_is_not_stored(tmp_path):
    db = tmp_path / "reviews.db"
    users.create_first_manager("feras", PASSWORD, db)
    assert PASSWORD.encode() not in db.read_bytes()


@pytest.mark.parametrize("name, password, role", [
    ("ab", PASSWORD, "Tier 1 Analyst"),
    ("bad name", PASSWORD, "Tier 1 Analyst"),
    ("adam", "short", "Tier 1 Analyst"),
    ("adam", PASSWORD, "Admin"),
], ids=["short name", "space in name", "short password", "unknown role"])
def test_bad_account_details_are_refused(tmp_path, name, password, role):
    with pytest.raises(ValueError):
        users.create_account(name, password, role, tmp_path / "reviews.db")


def test_same_username_twice_is_refused(tmp_path):
    db = tmp_path / "reviews.db"
    users.create_account("adam", PASSWORD, "Tier 1 Analyst", db)
    with pytest.raises(ValueError):
        users.create_account("Adam", PASSWORD, "SOC Manager", db)


def test_activity_log_is_newest_first_and_can_be_filtered(tmp_path):
    db = tmp_path / "reviews.db"
    analyst = {"username": "adam", "role": "Tier 1 Analyst"}
    manager = {"username": "feras", "role": "SOC Manager"}
    users.log_action(analyst, "LOGIN", db_path=db)
    users.log_action(manager, "SAVE_REVIEW", "finding", "=HYPERLINK(1)", db_path=db)
    table = users.load_activity(db)
    assert list(table["action"]) == ["SAVE_REVIEW", "LOGIN"]
    assert len(users.filter_activity(table, ["adam"])) == 1
    assert len(users.filter_activity(table, actions=["LOGIN"])) == 1
    assert len(users.filter_activity(table, word="hyperlink")) == 1
    # A spreadsheet must not run text from the log as a formula.
    assert "'=HYPERLINK(1)" in to_csv(table)
