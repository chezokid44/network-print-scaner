import json

from printscan.config import config_path
from printscan.database import BACKENDS, build_url

from .conftest import csrf


def test_unconfigured_app_redirects_to_setup(fresh_client):
    resp = fresh_client.get("/printers", follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"] == "/setup"
    assert fresh_client.get("/healthz").json()["configured"] is False


def test_setup_requires_code(fresh_client, tmp_path):
    token = csrf(fresh_client, "/setup")
    resp = fresh_client.post("/setup", data={
        "csrf_token": token, "setup_code": "WRONG", "db_type": "sqlite",
        "sqlite_path": str(tmp_path / "x.db"), "admin_username": "admin",
        "admin_password": "long-enough-pw", "admin_password_confirm": "long-enough-pw",
        "action": "install"})
    assert resp.status_code == 400
    assert "Setup code is wrong" in resp.text
    assert not config_path().exists()


def test_setup_wizard_installs_sqlite_and_logs_in(fresh_client, tmp_path):
    code = fresh_client.app.state.setup_token
    token = csrf(fresh_client, "/setup")
    form = {"csrf_token": token, "setup_code": code, "db_type": "sqlite",
            "sqlite_path": str(tmp_path / "wiz.db"), "admin_username": "boss",
            "admin_password": "long-enough-pw", "admin_password_confirm": "long-enough-pw"}

    resp = fresh_client.post("/setup", data={**form, "action": "test"})
    assert "Connection works" in resp.text

    resp = fresh_client.post("/setup", data={**form, "action": "install"}, follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"] == "/login"

    cfg = json.loads(config_path().read_text())
    assert cfg["db_type"] == "sqlite" and cfg["encryption_key"]
    # Setup is closed once installed.
    assert fresh_client.get("/setup").status_code == 404

    token = csrf(fresh_client, "/login")
    resp = fresh_client.post("/login", data={"username": "boss", "password": "long-enough-pw",
                                             "csrf_token": token}, follow_redirects=False)
    assert resp.status_code == 303
    dash = fresh_client.get("/")
    assert "Reachability check" in dash.text  # default scan jobs were seeded


def test_setup_reports_bad_database(fresh_client):
    code = fresh_client.app.state.setup_token
    token = csrf(fresh_client, "/setup")
    resp = fresh_client.post("/setup", data={
        "csrf_token": token, "setup_code": code, "db_type": "postgres", "host": "127.0.0.1",
        "port": "1", "database": "nope", "username": "u", "password": "p",
        "action": "test"})
    assert "Connection failed" in resp.text


def test_build_url_for_each_backend():
    assert str(build_url("sqlite", sqlite_path="a.db")) == "sqlite:///a.db"
    pg = build_url("postgres", host="db", database="ps", username="u", password="p@ss")
    assert pg.drivername == "postgresql+psycopg" and pg.port == 5432 and pg.password == "p@ss"
    my = build_url("mysql", host="db", database="ps", username="u", password="p")
    assert my.drivername == "mysql+pymysql" and my.query["charset"] == "utf8mb4"
    ms = build_url("mssql", host="db", database="ps", username="u", password="p",
                   trust_server_certificate=True)
    assert ms.drivername == "mssql+pyodbc" and ms.port == 1433
    assert ms.query["TrustServerCertificate"] == "yes"
    assert set(BACKENDS) == {"sqlite", "postgres", "mysql", "mssql"}
