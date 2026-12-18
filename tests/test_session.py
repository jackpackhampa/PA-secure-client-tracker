"""OWASP A07 — Identification and Authentication Failures (session handling)

Verifies registration/login session behaviour, redirects for already
logged-in users, and session cookie hardening that is already in place.
"""

from tests.conftest import register, login, register_and_login


class TestRegistrationFlow:

    def test_register_page_renders(self, client):
        resp = client.get('/register')
        assert resp.status_code == 200
        assert b'name="password"' in resp.data

    def test_successful_registration_logs_user_in(self, client):
        resp = register(client)
        assert resp.status_code == 302
        assert resp.headers['Location'].endswith('/dashboard')
        with client.session_transaction() as sess:
            assert sess.get('username') == 'alice'

    def test_registered_username_is_trimmed(self, client):
        register(client, username='  spaced  ')
        with client.session_transaction() as sess:
            assert sess.get('username') == 'spaced'

    def test_logged_in_user_visiting_register_is_redirected(self, client):
        register_and_login(client)
        resp = client.get('/register')
        assert resp.status_code == 302
        assert resp.headers['Location'].endswith('/dashboard')


class TestLoginFlow:

    def test_login_page_renders(self, client):
        resp = client.get('/login')
        assert resp.status_code == 200
        assert b'name="username"' in resp.data

    def test_logged_in_user_visiting_login_is_redirected(self, client):
        register_and_login(client)
        resp = client.get('/login')
        assert resp.status_code == 302
        assert resp.headers['Location'].endswith('/dashboard')

    def test_failed_login_does_not_create_session(self, client):
        register(client)
        client.post('/logout')
        login(client, password='WrongPassword1')
        with client.session_transaction() as sess:
            assert 'user_id' not in sess

    def test_username_is_case_sensitive(self, client):
        register(client, username='Alice')
        client.post('/logout')
        resp = login(client, username='alice')
        assert b'Invalid username or password.' in resp.data


class TestSessionLifecycle:

    def test_login_replaces_previous_session_data(self, client):
        """Session fixation guard: login clears any pre-existing session keys."""
        register(client)
        client.post('/logout')
        with client.session_transaction() as sess:
            sess['planted'] = 'attacker-value'
        login(client)
        with client.session_transaction() as sess:
            assert 'planted' not in sess

    def test_session_cookie_is_httponly(self, client):
        resp = register(client)
        cookie = next(c for c in resp.headers.getlist('Set-Cookie')
                      if c.startswith('session='))
        assert 'HttpOnly' in cookie
