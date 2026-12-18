"""Input edge cases — boundaries, unusual characters, and error feedback

Complements test_validation.py with boundary values and inputs that must
be stored and displayed faithfully.
"""

from tests.conftest import register, register_and_login, create_issue, open_db


class TestRegistrationBoundaries:

    def test_password_exactly_8_chars_accepted(self, client):
        resp = register(client, password='Exactly8')
        assert resp.status_code == 302

    def test_password_7_chars_rejected(self, client):
        resp = register(client, password='Seven77')
        assert b'at least 8 characters' in resp.data

    def test_username_exactly_50_chars_accepted(self, client):
        resp = register(client, username='u' * 50)
        assert resp.status_code == 302

    def test_whitespace_only_username_rejected(self, client):
        resp = register(client, username='   ')
        assert b'Username is required.' in resp.data

    def test_failed_registration_keeps_entered_username(self, client):
        resp = register(client, username='keepme', password='short')
        assert b'value="keepme"' in resp.data

    def test_failed_registration_creates_no_user(self, client):
        register(client, password='short')
        db = open_db()
        count = db.execute('SELECT COUNT(*) FROM users').fetchone()[0]
        db.close()
        assert count == 0


class TestIssueInputEdgeCases:

    def test_missing_severity_field_rejected(self, client):
        register_and_login(client)
        resp = client.post('/issues/new', data={
            'title': 'T', 'description': 'D', 'status': 'Open',
        })
        assert b'Severity must be one of' in resp.data

    def test_severity_is_case_sensitive(self, client):
        register_and_login(client)
        resp = create_issue(client, severity='high')
        assert b'Severity must be one of' in resp.data

    def test_multiple_errors_reported_together(self, client):
        register_and_login(client)
        resp = create_issue(client, title='', description='', severity='Bad')
        assert b'Title is required.' in resp.data
        assert b'Description is required.' in resp.data
        assert b'Severity must be one of' in resp.data

    def test_unicode_content_stored_and_displayed(self, client):
        register_and_login(client)
        create_issue(client, title='Café façade 日本語 ✅')
        resp = client.get('/issues/1')
        assert 'Café façade 日本語 ✅'.encode() in resp.data

    def test_multiline_description_preserved(self, client):
        register_and_login(client)
        create_issue(client, description='Line one\nLine two')
        db = open_db()
        desc = db.execute('SELECT description FROM issues WHERE id = 1').fetchone()[0]
        db.close()
        assert desc == 'Line one\nLine two'

    def test_rejected_issue_is_not_stored(self, client):
        register_and_login(client)
        create_issue(client, severity='Critical')
        db = open_db()
        count = db.execute('SELECT COUNT(*) FROM issues').fetchone()[0]
        db.close()
        assert count == 0
