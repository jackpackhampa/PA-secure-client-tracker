"""Known security gaps — expected failures (xfail)

Each test describes a control the app does NOT implement yet. They are
marked xfail(strict=True) so the suite (and CI deploy) stays green while
the gaps are documented:

- today they fail, and pytest reports them as "xfailed";
- once a gap is fixed the test passes, strict=True turns that into a
  failure, prompting you to remove the marker so it becomes a normal test.
"""

import pytest

from tests.conftest import register, register_and_login, create_issue, open_db


@pytest.mark.xfail(strict=True,
                   reason='A05: no X-Frame-Options / CSP frame-ancestors header (clickjacking)')
def test_responses_forbid_framing(client):
    resp = client.get('/login')
    csp = resp.headers.get('Content-Security-Policy', '')
    assert resp.headers.get('X-Frame-Options') in ('DENY', 'SAMEORIGIN') \
        or 'frame-ancestors' in csp


@pytest.mark.xfail(strict=True, reason='A05: no X-Content-Type-Options: nosniff header')
def test_responses_set_nosniff(client):
    resp = client.get('/login')
    assert resp.headers.get('X-Content-Type-Options') == 'nosniff'


@pytest.mark.xfail(strict=True,
                   reason='A01/CSRF: /logout accepts GET, so any page can log users out')
def test_logout_requires_post(client):
    register_and_login(client)
    resp = client.get('/logout')
    assert resp.status_code == 405


@pytest.mark.xfail(strict=True, reason='A07: no rate limiting or lockout on repeated failed logins')
def test_repeated_failed_logins_are_throttled(client):
    register(client)
    client.get('/logout')
    for _ in range(10):
        client.post('/login', data={'username': 'alice', 'password': 'WrongPassword1'})
    resp = client.post('/login', data={'username': 'alice', 'password': 'WrongPassword1'})
    assert resp.status_code == 429


@pytest.mark.xfail(strict=True, reason='A04: no maximum length on issue title (storage abuse)')
def test_oversized_title_rejected(client):
    register_and_login(client)
    create_issue(client, title='A' * 10_000)
    db = open_db()
    count = db.execute('SELECT COUNT(*) FROM issues').fetchone()[0]
    db.close()
    assert count == 0
