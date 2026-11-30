"""Command line: ``printscan serve``, ``printscan init`` (headless install), ``printscan create-user``."""

from __future__ import annotations

import argparse
import getpass
import sys

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import config_path, load_config
from .database import BACKENDS, build_url, make_engine
from .install import InstallError, install
from .models import ROLES, User
from .security import hash_password, password_problem


def _serve(args) -> int:
    import uvicorn

    uvicorn.run("printscan.main:create_app", factory=True, host=args.host, port=args.port)
    return 0


def _init(args) -> int:
    if load_config() and not args.force:
        print(f"Already installed ({config_path()}). Use --force to reinstall.", file=sys.stderr)
        return 1
    if args.url:
        url = args.url
    else:
        password = args.db_password
        if args.db_type != "sqlite" and password is None:
            password = getpass.getpass("Database password: ")
        url = build_url(args.db_type, host=args.host, port=args.port, database=args.database,
                        username=args.username, password=password or "",
                        sqlite_path=args.sqlite_path,
                        trust_server_certificate=args.trust_server_certificate)
    admin_password = args.admin_password or getpass.getpass("Admin password: ")
    try:
        install(url, args.db_type, args.admin_username, admin_password)
    except InstallError as exc:
        print(f"Install failed: {exc}", file=sys.stderr)
        return 1
    print(f"Installed. Config written to {config_path()}. Start with: printscan serve")
    return 0


def _create_user(args) -> int:
    cfg = load_config()
    if cfg is None:
        print("Not installed yet. Run printscan init or open /setup first.", file=sys.stderr)
        return 1
    password = args.password or getpass.getpass("Password: ")
    problem = password_problem(password)
    if problem:
        print(problem, file=sys.stderr)
        return 1
    engine = make_engine(cfg.database_url)
    with Session(engine) as session:
        user = session.scalar(select(User).where(User.username == args.username))
        if user is None:
            user = User(username=args.username)
            session.add(user)
        user.role = args.role
        user.is_active = True
        user.password_hash = hash_password(password)
        session.commit()
    engine.dispose()
    print(f"User {args.username} saved with role {args.role}.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="printscan")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("serve", help="Run the web portal")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8000)
    p.set_defaults(func=_serve)

    p = sub.add_parser("init", help="Install without the web wizard")
    p.add_argument("--db-type", choices=list(BACKENDS), default="sqlite")
    p.add_argument("--url", help="Full SQLAlchemy URL (overrides the fields below)")
    p.add_argument("--host", default="")
    p.add_argument("--port", type=int)
    p.add_argument("--database", default="printscan")
    p.add_argument("--username", default="")
    p.add_argument("--db-password")
    p.add_argument("--sqlite-path", default="instance/printscan.db")
    p.add_argument("--trust-server-certificate", action="store_true")
    p.add_argument("--admin-username", default="admin")
    p.add_argument("--admin-password")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=_init)

    p = sub.add_parser("create-user", help="Add a user or reset their password")
    p.add_argument("username")
    p.add_argument("--role", choices=ROLES, default="admin")
    p.add_argument("--password")
    p.set_defaults(func=_create_user)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
