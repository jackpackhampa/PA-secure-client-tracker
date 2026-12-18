"""Functional tests — dashboard listing and filters

Verifies the dashboard lists only the user's own issues and that the
severity/status filters work, including tampered filter values.
"""

from tests.conftest import register_and_login, create_issue


def _seed(client):
    register_and_login(client)
    create_issue(client, title='LowOpen', severity='Low', status='Open')
    create_issue(client, title='HighOpen', severity='High', status='Open')
    create_issue(client, title='HighClosed', severity='High', status='Closed')
    create_issue(client, title='MediumProgress', severity='Medium', status='In Progress')


class TestDashboardListing:

    def test_empty_dashboard_shows_empty_state(self, client):
        register_and_login(client)
        resp = client.get('/dashboard')
        assert b'No issues found.' in resp.data

    def test_dashboard_lists_all_own_issues_without_filter(self, client):
        _seed(client)
        resp = client.get('/dashboard')
        for title in (b'LowOpen', b'HighOpen', b'HighClosed', b'MediumProgress'):
            assert title in resp.data

    def test_dashboard_shows_logged_in_username(self, client):
        register_and_login(client, 'dashboard_user', 'Password123')
        resp = client.get('/dashboard')
        assert b'dashboard_user' in resp.data


class TestDashboardFilters:

    def test_filter_by_severity(self, client):
        _seed(client)
        resp = client.get('/dashboard?severity=High')
        assert b'HighOpen' in resp.data and b'HighClosed' in resp.data
        assert b'LowOpen' not in resp.data

    def test_filter_by_status(self, client):
        _seed(client)
        resp = client.get('/dashboard?status=Closed')
        assert b'HighClosed' in resp.data
        assert b'HighOpen' not in resp.data

    def test_filter_by_in_progress_status(self, client):
        _seed(client)
        resp = client.get('/dashboard?status=In+Progress')
        assert b'MediumProgress' in resp.data
        assert b'LowOpen' not in resp.data

    def test_combined_severity_and_status_filter(self, client):
        _seed(client)
        resp = client.get('/dashboard?severity=High&status=Open')
        assert b'HighOpen' in resp.data
        assert b'HighClosed' not in resp.data
        assert b'LowOpen' not in resp.data

    def test_filter_with_no_matches_shows_empty_state(self, client):
        _seed(client)
        resp = client.get('/dashboard?severity=Low&status=Closed')
        assert b'No issues found.' in resp.data

    def test_invalid_filter_value_is_ignored(self, client):
        _seed(client)
        resp = client.get('/dashboard?severity=Critical')
        assert resp.status_code == 200
        assert b'LowOpen' in resp.data and b'HighOpen' in resp.data

    def test_sql_payload_in_filter_is_ignored(self, client):
        _seed(client)
        resp = client.get("/dashboard?severity=High' OR '1'='1")
        assert resp.status_code == 200
        assert b'LowOpen' in resp.data  # treated as "no filter", not as SQL
