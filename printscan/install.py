"""Install logic shared by the web setup wizard and the CLI."""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.engine import URL
from sqlalchemy.orm import Session

from .config import AppConfig, save_config
from .database import create_schema, make_engine, test_connection
from .models import ROLE_ADMIN, User
from .security import hash_password, password_problem
from .seed import seed_defaults


class InstallError(Exception):
    pass


def friendly_db_error(exc: Exception) -> str:
    msg = str(exc).splitlines()[0] if str(exc) else exc.__class__.__name__
    if isinstance(exc, ModuleNotFoundError) or "No module named" in msg:
        return (
            f"The database driver is not installed ({msg}). Install it with "
            "pip install 'printscan[postgres]', '[mysql]' or '[mssql]' and restart."
        )
    return msg


def install(
    url: URL | str,
    db_type: str,
    admin_username: str,
    admin_password: str,
    *,
    secret_key: str | None = None,
) -> AppConfig:
    """Create tables, seed defaults, create the first admin and write config."""
    admin_username = admin_username.strip()
    if not admin_username:
        raise InstallError("Admin username is required.")
    problem = password_problem(admin_password)
    if problem:
        raise InstallError(problem)

    url_str = url.render_as_string(hide_password=False) if isinstance(url, URL) else url
    try:
        test_connection(url_str)
    except Exception as exc:  # noqa: BLE001 - shown to the installer
        raise InstallError(f"Could not connect to the database: {friendly_db_error(exc)}") from exc

    engine = make_engine(url_str)
    try:
        create_schema(engine)
        with Session(engine) as session:
            seed_defaults(session)
            admin_count = session.scalar(
                select(func.count()).select_from(User).where(User.role == ROLE_ADMIN)
            )
            existing = session.scalar(select(User).where(User.username == admin_username))
            if existing is None:
                session.add(
                    User(
                        username=admin_username,
                        full_name="Administrator",
                        password_hash=hash_password(admin_password),
                        role=ROLE_ADMIN,
                    )
                )
            elif admin_count == 0 or existing.role == ROLE_ADMIN:
                # Re-running install against an existing database: reset this admin.
                existing.password_hash = hash_password(admin_password)
                existing.role = ROLE_ADMIN
                existing.is_active = True
            else:
                raise InstallError(f"User '{admin_username}' already exists and is not an admin.")
            session.commit()
    finally:
        engine.dispose()

    cfg = AppConfig.new(url_str, db_type)
    if secret_key:
        cfg.secret_key = secret_key
    save_config(cfg)
    return cfg
