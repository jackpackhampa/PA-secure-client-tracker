"""Flask CLI — `flask init-db` creates the schema."""

from app import app
from tests.conftest import open_db


def test_init_db_command_creates_tables(client):
    result = app.test_cli_runner().invoke(args=['init-db'])
    assert 'Database initialised.' in result.output
    db = open_db()
    tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    db.close()
    assert {'users', 'issues'} <= tables
