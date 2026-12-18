"""Database schema constraints (defence in depth)

The app validates input in Python, but the SQLite schema must also reject
bad data written directly, so a future code path cannot bypass validation.
"""

import sqlite3

import pytest

from tests.conftest import open_db

NOW = '2026-01-01T00:00:00+00:00'


def _insert_user(db, username='alice'):
    db.execute("INSERT INTO users (username, password_hash) VALUES (?, 'hash')", (username,))
    return db.execute('SELECT id FROM users WHERE username = ?', (username,)).fetchone()['id']


def _insert_issue(db, user_id, severity='Low', status='Open'):
    db.execute(
        'INSERT INTO issues (title, description, severity, status, user_id, created_at, updated_at)'
        ' VALUES (?, ?, ?, ?, ?, ?, ?)',
        ('t', 'd', severity, status, user_id, NOW, NOW),
    )


class TestSchemaConstraints:

    def test_duplicate_username_rejected_by_schema(self, client):
        db = open_db()
        _insert_user(db)
        with pytest.raises(sqlite3.IntegrityError):
            _insert_user(db)
        db.close()

    def test_invalid_severity_rejected_by_check_constraint(self, client):
        db = open_db()
        uid = _insert_user(db)
        with pytest.raises(sqlite3.IntegrityError):
            _insert_issue(db, uid, severity='Critical')
        db.close()

    def test_invalid_status_rejected_by_check_constraint(self, client):
        db = open_db()
        uid = _insert_user(db)
        with pytest.raises(sqlite3.IntegrityError):
            _insert_issue(db, uid, status='Archived')
        db.close()

    def test_issue_for_nonexistent_user_rejected(self, client):
        db = open_db()
        db.execute('PRAGMA foreign_keys = ON')
        with pytest.raises(sqlite3.IntegrityError):
            _insert_issue(db, user_id=999)
        db.close()

    def test_deleting_user_cascades_to_their_issues(self, client):
        db = open_db()
        db.execute('PRAGMA foreign_keys = ON')
        uid = _insert_user(db)
        _insert_issue(db, uid)
        db.execute('DELETE FROM users WHERE id = ?', (uid,))
        count = db.execute('SELECT COUNT(*) FROM issues').fetchone()[0]
        db.close()
        assert count == 0
