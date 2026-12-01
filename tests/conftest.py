import os
import re

import pytest
from sqlalchemy import make_url
from fastapi.testclient import TestClient

from printscan import security
from printscan.config import load_config
from printscan.database import build_url, db, make_engine
from printscan.install import install
from printscan.main import create_app
from printscan.models import Base

# Set to a SQLAlchemy URL (e.g. postgresql+psycopg://user:pw@host/printscan_test)
# to run the suite against a real server instead of SQLite. The database must
# exist; every test drops and recreates the tables in it.
TEST_DATABASE_URL = os.environ.get("PRINTSCAN_TEST_DATABASE_URL", "").strip()

ADMIN_PASSWORD = "admin-password-123"


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
    monkeypatch.setenv("PRINTSCAN_CONFIG", str(tmp_path / "config.json"))
    monkeypatch.delenv("PRINTSCAN_DATABASE_URL", raising=False)
    monkeypatch.setattr(security, "PBKDF2_ITERATIONS", 1000)
    yield
    db.dispose()


@pytest.fixture
def fresh_client():
    """App that has not been installed yet (setup wizard mode)."""
    with TestClient(create_app()) as client:
        yield client


def _db_type(url: str) -> str:
    backend = make_url(url).get_backend_name()
    return {"postgresql": "postgres", "mysql": "mysql", "mssql": "mssql"}.get(backend, "sqlite")


@pytest.fixture
def app(tmp_path):
    if TEST_DATABASE_URL:
        engine = make_engine(TEST_DATABASE_URL)
        Base.metadata.drop_all(engine)
        engine.dispose()
        install(TEST_DATABASE_URL, _db_type(TEST_DATABASE_URL), "admin", ADMIN_PASSWORD)
    else:
        url = build_url("sqlite", sqlite_path=str(tmp_path / "test.db"))
        install(url, "sqlite", "admin", ADMIN_PASSWORD)
    return create_app(load_config())


@pytest.fixture
def client(app):
    with TestClient(app) as client:
        yield client


def csrf(client, path="/login"):
    html = client.get(path).text
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def login(client, username="admin", password=ADMIN_PASSWORD):
    token = csrf(client)
    resp = client.post("/login", data={"username": username, "password": password,
                                       "csrf_token": token, "next": "/"},
                       follow_redirects=False)
    assert resp.status_code == 303, resp.text
    return csrf(client, "/account")


@pytest.fixture
def admin_client(client):
    client.csrf = login(client)
    return client
