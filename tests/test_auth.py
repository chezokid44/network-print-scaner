from .conftest import ADMIN_PASSWORD, csrf, login


def test_pages_need_login(client):
    resp = client.get("/printers", follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/login?next=/printers")


def test_wrong_password_rejected(client):
    token = csrf(client)
    resp = client.post("/login", data={"username": "admin", "password": "nope",
                                       "csrf_token": token})
    assert resp.status_code == 401


def test_login_requires_csrf(client):
    client.get("/login")
    resp = client.post("/login", data={"username": "admin", "password": ADMIN_PASSWORD})
    assert resp.status_code == 400


def test_open_redirect_blocked(client):
    token = csrf(client)
    resp = client.post("/login", data={"username": "admin", "password": ADMIN_PASSWORD,
                                       "csrf_token": token, "next": "//evil.example"},
                       follow_redirects=False)
    assert resp.headers["location"] == "/"


def _make_user(admin_client, username, role):
    resp = admin_client.post("/admin/users/new", data={
        "csrf_token": admin_client.csrf, "username": username, "role": role,
        "password": "user-password-1"}, follow_redirects=False)
    assert resp.status_code == 303, resp.text


def test_roles(admin_client):
    _make_user(admin_client, "eng", "engineer")
    _make_user(admin_client, "view", "viewer")
    admin_client.post("/logout", data={"csrf_token": admin_client.csrf})

    login(admin_client, "eng", "user-password-1")
    assert admin_client.get("/printers/new").status_code == 200
    assert admin_client.get("/admin/users").status_code == 403
    token = csrf(admin_client, "/account")
    admin_client.post("/logout", data={"csrf_token": token})

    login(admin_client, "view", "user-password-1")
    assert admin_client.get("/printers").status_code == 200
    assert admin_client.get("/printers/new").status_code == 403
    assert admin_client.get("/printers/export.csv").status_code == 200


def test_last_admin_cannot_be_demoted(admin_client):
    resp = admin_client.post("/admin/users/1", data={
        "csrf_token": admin_client.csrf, "role": "viewer", "is_active": "1"})
    assert resp.status_code == 400
    assert "at least one active admin" in resp.text
