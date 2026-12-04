"""Database engine handling for SQL Server, PostgreSQL, MySQL and SQLite."""

from __future__ import annotations

import logging
from collections.abc import Iterator
from dataclasses import dataclass

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    pass


@dataclass(frozen=True)
class Backend:
    key: str
    label: str
    driver: str
    default_port: int | None
    pip_extra: str | None


BACKENDS: dict[str, Backend] = {
    "sqlite": Backend("sqlite", "SQLite (single file, good for trials)", "sqlite", None, None),
    "postgres": Backend("postgres", "PostgreSQL", "postgresql+psycopg", 5432, "postgres"),
    "mysql": Backend("mysql", "MySQL / MariaDB", "mysql+pymysql", 3306, "mysql"),
    "mssql": Backend("mssql", "Microsoft SQL Server", "mssql+pyodbc", 1433, "mssql"),
}

DEFAULT_ODBC_DRIVER = "ODBC Driver 18 for SQL Server"


def build_url(
    db_type: str,
    *,
    host: str = "",
    port: int | None = None,
    database: str = "",
    username: str = "",
    password: str = "",
    sqlite_path: str = "instance/printscan.db",
    odbc_driver: str = DEFAULT_ODBC_DRIVER,
    trust_server_certificate: bool = False,
) -> URL:
    """Build a SQLAlchemy URL from the fields the setup wizard collects."""
    if db_type not in BACKENDS:
        raise ValueError(f"Unsupported database type: {db_type}")
    backend = BACKENDS[db_type]
    if db_type == "sqlite":
        return URL.create("sqlite", database=sqlite_path)

    query: dict[str, str] = {}
    if db_type == "mysql":
        query["charset"] = "utf8mb4"
    if db_type == "mssql":
        query["driver"] = odbc_driver or DEFAULT_ODBC_DRIVER
        if trust_server_certificate:
            query["TrustServerCertificate"] = "yes"
    return URL.create(
        backend.driver,
        username=username or None,
        password=password or None,
        host=host or None,
        port=port or backend.default_port,
        database=database or None,
        query=query,
    )


def make_engine(url: str | URL) -> Engine:
    url = make_url(url)
    kwargs: dict = {"pool_pre_ping": True, "future": True}
    if url.get_backend_name() == "sqlite":
        kwargs["connect_args"] = {"check_same_thread": False}
    engine = create_engine(url, **kwargs)
    if url.get_backend_name() == "sqlite":

        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_conn, _record):  # pragma: no cover - trivial
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

    return engine


def test_connection(url: str | URL) -> None:
    """Raise if the database cannot be reached."""
    engine = make_engine(url)
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    finally:
        engine.dispose()


def create_schema(engine: Engine) -> None:
    from . import models  # noqa: F401  (register tables)

    Base.metadata.create_all(engine)
    # create_all skips tables that already exist, so add any index a later
    # version declared on an existing table (e.g. scan_step_results.run_id).
    for table in Base.metadata.sorted_tables:
        for index in table.indexes:
            try:
                index.create(engine, checkfirst=True)
            except Exception as exc:  # an index is an optimisation; never block startup
                logging.getLogger("printscan").warning("Could not create index %s: %s",
                                                       index.name, exc)


class Database:
    """Holds the engine once the app is configured.

    The app can start unconfigured (setup wizard mode), so the engine is
    created lazily rather than at import time.
    """

    def __init__(self) -> None:
        self.engine: Engine | None = None
        self.SessionLocal: sessionmaker[Session] | None = None

    @property
    def ready(self) -> bool:
        return self.engine is not None

    def configure(self, url: str | URL) -> None:
        self.dispose()
        self.engine = make_engine(url)
        self.SessionLocal = sessionmaker(bind=self.engine, expire_on_commit=False)

    def dispose(self) -> None:
        if self.engine is not None:
            self.engine.dispose()
        self.engine = None
        self.SessionLocal = None

    def session(self) -> Iterator[Session]:
        if self.SessionLocal is None:
            raise RuntimeError("Database is not configured")
        with self.SessionLocal() as session:
            yield session


db = Database()
