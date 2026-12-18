"""Functional tests — issue create / read / update / delete

Verifies the core issue lifecycle works for the owning user: entries are
stored correctly, shown on the right pages, updated and removed.
"""

from tests.conftest import register_and_login, create_issue, open_db


def _issue_row(issue_id=1):
    db = open_db()
    row = db.execute('SELECT * FROM issues WHERE id = ?', (issue_id,)).fetchone()
    db.close()
    return row


class TestCreateIssue:

    def test_new_issue_form_renders(self, client):
        register_and_login(client)
        resp = client.get('/issues/new')
        assert resp.status_code == 200
        assert b'name="title"' in resp.data

    def test_created_issue_is_stored_with_all_fields(self, client):
        register_and_login(client)
        create_issue(client, title='Login slow', description='Takes 10s',
                     severity='High', status='In Progress')
        row = _issue_row()
        assert (row['title'], row['description'], row['severity'], row['status']) == \
            ('Login slow', 'Takes 10s', 'High', 'In Progress')

    def test_created_issue_belongs_to_creator(self, client):
        register_and_login(client)
        create_issue(client)
        db = open_db()
        user_id = db.execute("SELECT id FROM users WHERE username = 'alice'").fetchone()['id']
        db.close()
        assert _issue_row()['user_id'] == user_id

    def test_created_issue_has_timestamps(self, client):
        register_and_login(client)
        create_issue(client)
        row = _issue_row()
        assert row['created_at'] and row['updated_at']

    def test_title_and_description_whitespace_is_trimmed(self, client):
        register_and_login(client)
        create_issue(client, title='  Padded title  ', description='  Padded body  ')
        row = _issue_row()
        assert row['title'] == 'Padded title'
        assert row['description'] == 'Padded body'

    def test_create_shows_success_message(self, client):
        register_and_login(client)
        resp = create_issue(client, follow_redirects=True)
        assert b'Issue created.' in resp.data

    def test_created_issue_appears_on_dashboard(self, client):
        register_and_login(client)
        create_issue(client, title='Visible on dashboard')
        resp = client.get('/dashboard')
        assert b'Visible on dashboard' in resp.data


class TestViewIssue:

    def test_owner_can_view_issue_detail(self, client):
        register_and_login(client)
        create_issue(client, title='Detail title', description='Detail body')
        resp = client.get('/issues/1')
        assert resp.status_code == 200
        assert b'Detail title' in resp.data
        assert b'Detail body' in resp.data


class TestEditIssue:

    def test_edit_form_prefills_existing_values(self, client):
        register_and_login(client)
        create_issue(client, title='Original title')
        resp = client.get('/issues/1/edit')
        assert resp.status_code == 200
        assert b'Original title' in resp.data

    def test_edit_updates_issue_in_database(self, client):
        register_and_login(client)
        create_issue(client)
        client.post('/issues/1/edit', data={
            'title': 'Updated', 'description': 'New body',
            'severity': 'Low', 'status': 'Closed',
        })
        row = _issue_row()
        assert (row['title'], row['severity'], row['status']) == ('Updated', 'Low', 'Closed')

    def test_edit_redirects_to_detail_page(self, client):
        register_and_login(client)
        create_issue(client)
        resp = client.post('/issues/1/edit', data={
            'title': 'Updated', 'description': 'Body',
            'severity': 'Low', 'status': 'Open',
        })
        assert resp.status_code == 302
        assert resp.headers['Location'].endswith('/issues/1')

    def test_edit_changes_updated_at_but_not_created_at(self, client):
        register_and_login(client)
        create_issue(client)
        before = _issue_row()
        client.post('/issues/1/edit', data={
            'title': 'Updated', 'description': 'Body',
            'severity': 'Low', 'status': 'Open',
        })
        after = _issue_row()
        assert after['created_at'] == before['created_at']
        assert after['updated_at'] >= before['updated_at']

    def test_invalid_edit_leaves_issue_unchanged(self, client):
        register_and_login(client)
        create_issue(client, title='Keep me')
        client.post('/issues/1/edit', data={
            'title': '', 'description': 'Body',
            'severity': 'Low', 'status': 'Open',
        })
        assert _issue_row()['title'] == 'Keep me'


class TestDeleteIssue:

    def test_owner_can_delete_issue(self, client):
        register_and_login(client)
        create_issue(client)
        resp = client.post('/issues/1/delete')
        assert resp.status_code == 302
        assert _issue_row() is None

    def test_delete_shows_success_message(self, client):
        register_and_login(client)
        create_issue(client)
        resp = client.post('/issues/1/delete', follow_redirects=True)
        assert b'Issue deleted.' in resp.data

    def test_delete_only_removes_targeted_issue(self, client):
        register_and_login(client)
        create_issue(client, title='First')
        create_issue(client, title='Second')
        client.post('/issues/1/delete')
        assert _issue_row(1) is None
        assert _issue_row(2)['title'] == 'Second'
