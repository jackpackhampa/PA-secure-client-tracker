"""Security hardening — regression tests for previously identified gaps

Each test began as an expected failure (xfail) documenting a missing
control. The controls are now implemented in app.py, so these tests guard
against the gaps reopening:

- A05 clickjacking:     X-Frame-Options: DENY + CSP frame-ancestors 'none'
- A05 MIME sniffing:    X-Content-Type-Options: nosniff
- A01/CSRF logout:      /logout is POST-only with a CSRF token
- A07 brute force:      429 after 10 failed logins per IP+username in 15 min
- A04 resource abuse:   title <= 200 chars, description <= 5000 chars
"""

from tests.conftest import register, register_and_login, create_issue, open_db


# A05 — clickjacking
def test_responses_forbid_framing(client):
    resp = client.get('/login')
    csp = resp.headers.get('Content-Security-Policy', '')
    assert resp.headers.get('X-Frame-Options') in ('DENY', 'SAMEORIGIN') \
        or 'frame-ancestors' in csp


# A05 — MIME sniffing
def test_responses_set_nosniff(client):
    resp = client.get('/login')
    assert resp.headers.get('X-Content-Type-Options') == 'nosniff'


# A01/CSRF — logout must not be triggerable by a link or image
def test_logout_requires_post(client):
    register_and_login(client)
    resp = client.get('/logout')
    assert resp.status_code == 405


# A07 — brute-force protection
def test_repeated_failed_logins_are_throttled(client):
    register(client)
    client.post('/logout')
    for _ in range(10):
        client.post('/login', data={'username': 'alice', 'password': 'WrongPassword1'})
    resp = client.post('/login', data={'username': 'alice', 'password': 'WrongPassword1'})
    assert resp.status_code == 429


# A04 — input size limits
def test_oversized_title_rejected(client):
    register_and_login(client)
    create_issue(client, title='A' * 10_000)
    db = open_db()
    count = db.execute('SELECT COUNT(*) FROM issues').fetchone()[0]
    db.close()
    assert count == 0


def test_title_at_max_length_accepted(client):
    register_and_login(client)
    resp = create_issue(client, title='A' * 200)
    assert resp.status_code == 302


def test_oversized_description_rejected(client):
    register_and_login(client)
    resp = create_issue(client, description='D' * 5001)
    assert b'Description must be 5000 characters or fewer.' in resp.data


def test_throttled_login_rejects_even_correct_password(client):
    register(client)
    client.post('/logout')
    for _ in range(10):
        client.post('/login', data={'username': 'alice', 'password': 'WrongPassword1'})
    resp = client.post('/login', data={'username': 'alice', 'password': 'Password123'})
    assert resp.status_code == 429
    with client.session_transaction() as sess:
        assert 'user_id' not in sess


def test_successful_login_resets_failed_attempt_count(client):
    register(client)
    client.post('/logout')
    for _ in range(9):
        client.post('/login', data={'username': 'alice', 'password': 'WrongPassword1'})
    client.post('/login', data={'username': 'alice', 'password': 'Password123'})
    client.post('/logout')
    for _ in range(9):
        resp = client.post('/login', data={'username': 'alice', 'password': 'WrongPassword1'})
    assert resp.status_code == 200


def test_throttle_expires_after_window(client, monkeypatch):
    import app as app_module
    register(client)
    client.post('/logout')
    for _ in range(10):
        client.post('/login', data={'username': 'alice', 'password': 'WrongPassword1'})
    later = app_module.time.monotonic() + app_module.FAILED_LOGIN_WINDOW_SECONDS + 1
    monkeypatch.setattr(app_module.time, 'monotonic', lambda: later)
    resp = client.post('/login', data={'username': 'alice', 'password': 'Password123'})
    assert resp.status_code == 302


def test_logout_via_post_ends_session(client):
    register_and_login(client)
    resp = client.post('/logout')
    assert resp.status_code == 302
    assert client.get('/dashboard').status_code == 302
