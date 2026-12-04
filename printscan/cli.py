"""Command line: ``printscan serve``, ``printscan init`` (headless install),
``printscan create-user``, ``printscan scan`` and ``printscan scheduler``."""

from __future__ import annotations

import argparse
import getpass
import logging
import os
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

    from .main import SCHEDULER_ENV

    os.environ[SCHEDULER_ENV] = "0" if args.no_scheduler else "1"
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


def _scan(args) -> int:
    from .database import db
    from .ip_utils import normalise_ip
    from .models import Printer, ScanJob, ScanRun
    from .scanner import engine, scheduler

    cfg = load_config()
    if cfg is None:
        print("Not installed yet. Run printscan init or open /setup first.", file=sys.stderr)
        return 1
    db.configure(cfg.database_url)
    try:
        if args.due:
            run_ids = scheduler.run_due(cfg.encryption_key)
            with db.SessionLocal() as session:
                for run_id in run_ids:
                    run = session.get(ScanRun, run_id)
                    print(f"{run.job.name if run.job else 'Scan'}: {run.message}")
            if not run_ids:
                print("No scan parts are due.")
            return 0
        with db.SessionLocal() as session:
            printer_ids = None
            job = None
            if args.job:
                job = session.scalar(select(ScanJob).where(ScanJob.key == args.job))
                if job is None:
                    print(f"No scan part called {args.job}.", file=sys.stderr)
                    return 1
            if args.ip:
                printer_ids = []
                for raw in args.ip:
                    try:
                        ip = normalise_ip(raw)
                    except ValueError:
                        ip = raw.strip()
                    pid = session.scalar(select(Printer.id).where(Printer.ip_address == ip))
                    if pid is None:
                        print(f"{raw} is not in the inventory.", file=sys.stderr)
                        return 1
                    printer_ids.append(pid)
            elif args.pending:
                printer_ids = list(session.scalars(select(Printer.id).where(
                    Printer.status == "pending",
                    Printer.enabled == True)))  # noqa: E712 (SQL Server rejects "IS 1")
                if not printer_ids:
                    print("No pending printers.")
                    return 0
            try:
                run = engine.create_run(session, "command line", printer_ids, job=job)
            except engine.ScanBusy as exc:
                print(exc, file=sys.stderr)
                return 1
            run_id, total = run.id, run.printers_total
        print(f"Scanning {total} printer{'s' if total != 1 else ''}...", flush=True)
        engine.execute_run(run_id, cfg.encryption_key, printer_ids)
        with db.SessionLocal() as session:
            run = session.get(ScanRun, run_id)
            print(run.message)
            return 0 if run.status == engine.RUN_DONE else 1
    finally:
        db.dispose()


def _scheduler(args) -> int:
    from .database import db
    from .scanner.scheduler import Scheduler

    cfg = load_config()
    if cfg is None:
        print("Not installed yet. Run printscan init or open /setup first.", file=sys.stderr)
        return 1
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    db.configure(cfg.database_url)
    print("Running scan schedules. Press Ctrl+C to stop.", flush=True)
    try:
        Scheduler(lambda: cfg.encryption_key).run_forever()
    except KeyboardInterrupt:
        pass
    finally:
        db.dispose()
    return 0


def main(argv: list[str] | None = None) -> int:
    from .models import SCAN_JOB_KEYS

    parser = argparse.ArgumentParser(prog="printscan")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("serve", help="Run the web portal")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--no-scheduler", action="store_true",
                   help="Don't run the scan schedules in the portal (use when "
                        "printscan scheduler runs as its own service)")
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

    p = sub.add_parser("scan", help="Scan printers now (all enabled printers by default)")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--ip", action="append", help="Scan only this IP (repeatable)")
    group.add_argument("--pending", action="store_true",
                       help="Scan only printers not scanned yet")
    group.add_argument("--due", action="store_true",
                       help="Run the scan parts whose schedule is due, then exit (for cron)")
    p.add_argument("--job", choices=SCAN_JOB_KEYS,
                   help="Run only this part of the scan (default: the whole scan)")
    p.set_defaults(func=_scan)

    p = sub.add_parser("scheduler", help="Run the scan schedules without the web portal")
    p.set_defaults(func=_scheduler)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
