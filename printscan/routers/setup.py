"""First-run install wizard: choose a database, create tables, add the first admin."""

from __future__ import annotations

import hmac

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse

from ..database import BACKENDS, DEFAULT_ODBC_DRIVER, build_url, db, test_connection
from ..install import InstallError, friendly_db_error, install
from ..security import csrf_valid
from ..web import flash, render

router = APIRouter(prefix="/setup", include_in_schema=False)

FIELDS = ("db_type", "host", "port", "database", "username", "sqlite_path",
          "odbc_driver", "trust_server_certificate", "admin_username")


def _defaults() -> dict:
    return {
        "db_type": "sqlite",
        "host": "",
        "port": "",
        "database": "printscan",
        "username": "",
        "sqlite_path": "instance/printscan.db",
        "odbc_driver": DEFAULT_ODBC_DRIVER,
        "trust_server_certificate": "",
        "admin_username": "admin",
    }


def _guard(request: Request) -> None:
    if db.ready:
        raise HTTPException(status_code=404, detail="Already set up.")


def _page(request: Request, form: dict, error: str | None = None, ok: str | None = None,
          status_code: int = 200):
    return render(request, "setup/wizard.html", form=form, backends=BACKENDS,
                  error=error, ok=ok, status_code=status_code)


@router.get("")
def setup_form(request: Request):
    _guard(request)
    return _page(request, _defaults())


@router.post("")
async def setup_submit(request: Request):
    _guard(request)
    data = await request.form()
    form = _defaults() | {k: str(data.get(k, "")).strip() for k in FIELDS if k in data}
    if "trust_server_certificate" not in data:
        form["trust_server_certificate"] = ""

    if not csrf_valid(request.session, data.get("csrf_token")):
        return _page(request, form, error="Form expired, please try again.", status_code=400)

    token = str(data.get("setup_code", "")).strip().upper()
    expected = request.app.state.setup_token or ""
    if not expected or not hmac.compare_digest(token, expected):
        return _page(request, form, status_code=400,
                     error="Setup code is wrong. It is printed in the server console when the "
                     "app starts.")

    if form["db_type"] not in BACKENDS:
        return _page(request, form, error="Pick a database type.", status_code=400)

    try:
        port = int(form["port"]) if form["port"] else None
    except ValueError:
        return _page(request, form, error="Port must be a number.", status_code=400)

    if form["db_type"] != "sqlite" and not (form["host"] and form["database"]):
        return _page(request, form, error="Server host and database name are required.",
                     status_code=400)

    url = build_url(
        form["db_type"],
        host=form["host"],
        port=port,
        database=form["database"],
        username=form["username"],
        password=str(data.get("password", "")),
        sqlite_path=form["sqlite_path"] or "instance/printscan.db",
        odbc_driver=form["odbc_driver"],
        trust_server_certificate=bool(form["trust_server_certificate"]),
    )

    if data.get("action") == "test":
        try:
            test_connection(url)
        except Exception as exc:  # noqa: BLE001
            return _page(request, form, error=f"Connection failed: {friendly_db_error(exc)}")
        return _page(request, form, ok="Connection works. Now set the admin account and install.")

    admin_password = str(data.get("admin_password", ""))
    if admin_password != str(data.get("admin_password_confirm", "")):
        return _page(request, form, error="Admin passwords do not match.", status_code=400)

    try:
        cfg = install(url, form["db_type"], form["admin_username"], admin_password,
                      secret_key=request.app.state.pending_secret_key)
    except InstallError as exc:
        return _page(request, form, error=str(exc), status_code=400)

    db.configure(cfg.database_url)
    request.app.state.config = cfg
    request.app.state.setup_token = None
    flash(request, "Install complete. Sign in with the admin account you just created.", "success")
    return RedirectResponse("/login", status_code=303)
