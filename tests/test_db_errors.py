"""Database error handling — transactions, constraint violations, error page

register() checks whether a username exists, then INSERTs it. If another
request registers the same username between that check and the INSERT
(two people submitting at once), the database's UNIQUE constraint rejects
the INSERT with an IntegrityError. The app should catch it, roll back, and
show the normal "Username already taken." error, not crash with a 500.

The race is reproduced deterministically: the password-hashing step, which
runs between the check and the INSERT, is patched to first commit a
competing registration for the same username.
"""

import sqlite3

import pytest

import app as app_module
from tests.conftest import register, register_and_login, create_issue, open_db


def _simulate_concurrent_registration(monkeypatch, username):
    real_hash = app_module.generate_password_hash

    def hash_after_competing_insert(password, **kwargs):
        db = open_db()
        db.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, 'other-request')",
            (username,),
        )
        db.commit()
        db.close()
        return real_hash(password, **kwargs)

    monkeypatch.setattr(app_module, 'generate_password_hash', hash_after_competing_insert)


def test_concurrent_duplicate_username_is_handled_gracefully(client, monkeypatch):
    _simulate_concurrent_registration(monkeypatch, 'alice')

    resp = register(client, username='alice')

    assert resp.status_code == 200
    assert b'Username already taken.' in resp.data
    db = open_db()
    count = db.execute("SELECT COUNT(*) FROM users WHERE username = 'alice'").fetchone()[0]
    db.close()
    assert count == 1
    with client.session_transaction() as sess:
        assert 'user_id' not in sess


# ---------------------------------------------------------------------------
# db_transaction(): commit on success, roll back on failure
# ---------------------------------------------------------------------------

def _user_count():
    db = open_db()
    count = db.execute('SELECT COUNT(*) FROM users').fetchone()[0]
    db.close()
    return count


def test_transaction_commits_on_success(client):
    with app_module.app.app_context():
        with app_module.db_transaction() as db:
            db.execute("INSERT INTO users (username, password_hash) VALUES ('t', 'h')")
    assert _user_count() == 1


def test_transaction_rolls_back_every_write_on_failure(client):
    """A failure part-way through must not leave the earlier writes behind."""
    with app_module.app.app_context():
        try:
            with app_module.db_transaction() as db:
                db.execute("INSERT INTO users (username, password_hash) VALUES ('a', 'h')")
                db.execute("INSERT INTO users (username, password_hash) VALUES ('a', 'h')")
        except sqlite3.IntegrityError:
            pass
    assert _user_count() == 0


def test_transaction_reraises_the_original_error(client):
    with app_module.app.app_context():
        with pytest.raises(sqlite3.IntegrityError):
            with app_module.db_transaction() as db:
                db.execute("INSERT INTO issues (title) VALUES ('missing required columns')")


# ---------------------------------------------------------------------------
# App-wide handler for database errors not handled in a route
# ---------------------------------------------------------------------------

def _submit_issue_after_account_deleted(client):
    """The account disappears while its session is still active, so the new
    issue's user_id violates the foreign key."""
    register_and_login(client)
    db = open_db()
    db.execute("DELETE FROM users WHERE username = 'alice'")
    db.commit()
    db.close()
    return create_issue(client)


def test_unhandled_database_error_returns_friendly_500(client):
    resp = _submit_issue_after_account_deleted(client)
    assert resp.status_code == 500
    assert b'Something Went Wrong' in resp.data


def test_database_error_page_hides_internal_details(client):
    resp = _submit_issue_after_account_deleted(client)
    for leak in (b'Traceback', b'IntegrityError', b'FOREIGN KEY', b'sqlite3'):
        assert leak not in resp.data


def test_failed_write_leaves_no_partial_record(client):
    _submit_issue_after_account_deleted(client)
    db = open_db()
    count = db.execute('SELECT COUNT(*) FROM issues').fetchone()[0]
    db.close()
    assert count == 0


def test_database_unavailable_returns_friendly_500(client, monkeypatch):
    """The connection itself fails (e.g. file locked or missing), so there is
    nothing to roll back; the handler must still respond cleanly."""
    register_and_login(client)

    def unavailable():
        raise sqlite3.OperationalError('unable to open database file')

    monkeypatch.setattr(app_module, 'get_db', unavailable)
    resp = client.get('/dashboard')
    assert resp.status_code == 500
    assert b'Something Went Wrong' in resp.data
