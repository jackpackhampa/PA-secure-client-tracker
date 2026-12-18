"""Routing and error handling

Verifies root redirects, custom error pages, HTTP method restrictions, and
that missing issues are not distinguishable from other users' issues.
"""

from tests.conftest import register_and_login


class TestRootRedirect:

    def test_root_redirects_anonymous_user_to_login(self, client):
        resp = client.get('/')
        assert resp.status_code == 302
        assert resp.headers['Location'].endswith('/login')

    def test_root_redirects_logged_in_user_to_dashboard(self, client):
        register_and_login(client)
        resp = client.get('/')
        assert resp.headers['Location'].endswith('/dashboard')


class TestErrorPages:

    def test_unknown_route_returns_custom_404(self, client):
        resp = client.get('/does-not-exist')
        assert resp.status_code == 404
        assert b'Page Not Found' in resp.data

    def test_forbidden_returns_custom_403_page(self, client):
        register_and_login(client)
        resp = client.get('/issues/999')
        assert b'Access Denied' in resp.data

    def test_nonexistent_issue_returns_403_not_404(self, client):
        """Missing and other-user issues look identical, preventing ID enumeration."""
        register_and_login(client)
        assert client.get('/issues/999').status_code == 403
        assert client.post('/issues/999/delete').status_code == 403


class TestMethodRestrictions:

    def test_delete_via_get_not_allowed(self, client):
        register_and_login(client)
        resp = client.get('/issues/1/delete')
        assert resp.status_code == 405

    def test_non_integer_issue_id_returns_404(self, client):
        register_and_login(client)
        resp = client.get('/issues/abc')
        assert resp.status_code == 404
