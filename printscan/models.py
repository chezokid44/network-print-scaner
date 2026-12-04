"""Database schema.

Portable across SQL Server, PostgreSQL, MySQL and SQLite: only bounded
``String`` columns are indexed or unique, enums are stored as short strings,
and timestamps are naive UTC.

Tables: users, manufacturers, app_settings, printers, sites,
site_discovery_runs, and for the scan engine scan_runs, scan_step_results,
printer_supplies and printer_counters. scan_jobs holds the per-part
schedules that ``scanner/scheduler.py`` runs.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


# --- Roles -----------------------------------------------------------------

ROLE_ADMIN = "admin"
ROLE_ENGINEER = "engineer"
ROLE_VIEWER = "viewer"
ROLES = (ROLE_ADMIN, ROLE_ENGINEER, ROLE_VIEWER)

# --- Printer status ----------------------------------------------------------

STATUS_PENDING = "pending"      # added, not scanned yet
STATUS_ONLINE = "online"        # SNMP data collected
STATUS_PARTIAL = "partial"      # reachable, only IPP details collected
STATUS_FAILED = "failed"        # neither IPP (631) nor 9100 answered
PRINTER_STATUSES = (STATUS_PENDING, STATUS_ONLINE, STATUS_PARTIAL, STATUS_FAILED)

# --- Scheduled scan jobs (scan_jobs.key) -------------------------------------

JOB_REACHABILITY = "reachability"   # ping + IPP/9100; full scan for pending/failed printers
JOB_INVENTORY = "inventory"         # the whole scan
JOB_SUPPLIES = "supplies"           # supply levels only
JOB_COUNTERS = "counters"           # page counters only
SCAN_JOB_KEYS = (JOB_REACHABILITY, JOB_INVENTORY, JOB_SUPPLIES, JOB_COUNTERS)

# --- Scan steps, in pipeline order ------------------------------------------

STEP_PING = "ping"
STEP_IPP_PORT = "ipp_port"
STEP_RAW_PORT = "port_9100"
STEP_MANUFACTURER = "manufacturer"
STEP_SNMP_V3 = "snmp_v3"
STEP_SNMP_V2 = "snmp_v2"
STEP_IPP_DETAILS = "ipp_details"
SCAN_STEPS = (
    STEP_PING,
    STEP_IPP_PORT,
    STEP_RAW_PORT,
    STEP_MANUFACTURER,
    STEP_SNMP_V3,
    STEP_SNMP_V2,
    STEP_IPP_DETAILS,
)

# --- SNMP v3 options --------------------------------------------------------

SNMP_SECURITY_LEVELS = ("noAuthNoPriv", "authNoPriv", "authPriv")
SNMP_AUTH_PROTOCOLS = ("MD5", "SHA", "SHA224", "SHA256", "SHA384", "SHA512")
SNMP_PRIV_PROTOCOLS = ("DES", "3DES", "AES128", "AES192", "AES256")


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(100), unique=True, index=True)
    full_name: Mapped[str | None] = mapped_column(String(200))
    email: Mapped[str | None] = mapped_column(String(255))
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default=ROLE_ENGINEER)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime)

    @property
    def is_admin(self) -> bool:
        return self.role == ROLE_ADMIN

    @property
    def can_edit_printers(self) -> bool:
        return self.role in (ROLE_ADMIN, ROLE_ENGINEER)


class Manufacturer(Base):
    """A printer make and the SNMP credentials used for it.

    ``match_patterns`` is a comma separated list of case-insensitive strings
    looked for in the IPP ``printer-make-and-model`` (or SNMP sysDescr) to
    work out which manufacturer a printer belongs to.

    Secrets (``*_enc`` columns) are Fernet-encrypted; see ``security.py``.
    """

    __tablename__ = "manufacturers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    match_patterns: Mapped[str] = mapped_column(String(500), default="")
    notes: Mapped[str | None] = mapped_column(Text)

    # SNMP v3
    snmp_v3_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    snmp_v3_username: Mapped[str | None] = mapped_column(String(100))
    snmp_v3_security_level: Mapped[str] = mapped_column(String(20), default="authPriv")
    snmp_v3_auth_protocol: Mapped[str | None] = mapped_column(String(10))
    snmp_v3_auth_key_enc: Mapped[str | None] = mapped_column(Text)
    snmp_v3_priv_protocol: Mapped[str | None] = mapped_column(String(10))
    snmp_v3_priv_key_enc: Mapped[str | None] = mapped_column(Text)
    snmp_v3_context: Mapped[str | None] = mapped_column(String(100))

    # Optional per-make override of the global SNMP v2c community
    snmp_v2_community_enc: Mapped[str | None] = mapped_column(Text)

    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)

    printers: Mapped[list["Printer"]] = relationship(back_populates="manufacturer")

    def patterns(self) -> list[str]:
        return [p.strip().lower() for p in (self.match_patterns or "").split(",") if p.strip()]


class AppSetting(Base):
    """Key/value settings (e.g. the global SNMP v2c community, timeouts)."""

    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[str | None] = mapped_column(Text)
    is_secret: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class Site(Base):
    """A site, shown as a folder in the portal.

    Printers belong to a site by name (``printers.site``) so existing
    installs need no column change. ``subnets`` holds one CIDR per line, used
    by admin-only subnet discovery.
    """

    __tablename__ = "sites"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True, index=True)
    description: Mapped[str | None] = mapped_column(Text)
    subnets: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)

    def subnet_list(self) -> list[str]:
        return [s.strip() for s in (self.subnets or "").splitlines() if s.strip()]


DISCOVERY_RUNNING = "running"
DISCOVERY_DONE = "done"
DISCOVERY_FAILED = "failed"


class SiteDiscoveryRun(Base):
    """One admin-started sweep of a site's subnets for printers."""

    __tablename__ = "site_discovery_runs"
    __table_args__ = (Index("ix_discovery_site_time", "site_id", "started_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    site_id: Mapped[int] = mapped_column(ForeignKey("sites.id", ondelete="CASCADE"))
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime)
    status: Mapped[str] = mapped_column(String(20), default=DISCOVERY_RUNNING)
    triggered_by: Mapped[str | None] = mapped_column(String(100))
    subnets: Mapped[str | None] = mapped_column(Text)
    hosts_total: Mapped[int] = mapped_column(Integer, default=0)
    found: Mapped[int] = mapped_column(Integer, default=0)
    added: Mapped[int] = mapped_column(Integer, default=0)
    message: Mapped[str | None] = mapped_column(Text)


class Printer(Base):
    __tablename__ = "printers"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip_address: Mapped[str] = mapped_column(String(45), unique=True, index=True)
    hostname: Mapped[str | None] = mapped_column(String(255))
    location: Mapped[str | None] = mapped_column(String(255))
    site: Mapped[str | None] = mapped_column(String(100), index=True)
    asset_tag: Mapped[str | None] = mapped_column(String(100))
    notes: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)

    # Filled in by the scanner
    manufacturer_id: Mapped[int | None] = mapped_column(
        ForeignKey("manufacturers.id", ondelete="SET NULL")
    )
    make_and_model: Mapped[str | None] = mapped_column(String(255))
    model: Mapped[str | None] = mapped_column(String(255))
    serial_number: Mapped[str | None] = mapped_column(String(100), index=True)
    mac_address: Mapped[str | None] = mapped_column(String(17))
    firmware: Mapped[str | None] = mapped_column(String(255))
    sys_name: Mapped[str | None] = mapped_column(String(255))
    sys_location: Mapped[str | None] = mapped_column(String(255))
    total_page_count: Mapped[int | None] = mapped_column(Integer)

    status: Mapped[str] = mapped_column(String(20), default=STATUS_PENDING, index=True)
    status_detail: Mapped[str | None] = mapped_column(Text)
    ping_ok: Mapped[bool | None] = mapped_column(Boolean)
    ipp_ok: Mapped[bool | None] = mapped_column(Boolean)
    port_9100_ok: Mapped[bool | None] = mapped_column(Boolean)
    snmp_version: Mapped[str | None] = mapped_column(String(10))  # "v3", "v2c" or None
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime)

    added_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)

    manufacturer: Mapped[Manufacturer | None] = relationship(back_populates="printers")
    added_by: Mapped[User | None] = relationship()
    supplies: Mapped[list["PrinterSupply"]] = relationship(
        back_populates="printer", cascade="all, delete-orphan"
    )


class ScanJob(Base):
    """One separately schedulable part of the scan (e.g. reachability every
    15 minutes, full SNMP inventory once a day)."""

    __tablename__ = "scan_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key: Mapped[str] = mapped_column(String(50), unique=True)
    name: Mapped[str] = mapped_column(String(100))
    description: Mapped[str | None] = mapped_column(Text)
    interval_minutes: Mapped[int] = mapped_column(Integer, default=1440)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime)


class ScanRun(Base):
    __tablename__ = "scan_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    job_id: Mapped[int | None] = mapped_column(ForeignKey("scan_jobs.id", ondelete="SET NULL"))
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime)
    status: Mapped[str] = mapped_column(String(20), default="running")
    triggered_by: Mapped[str | None] = mapped_column(String(100))  # "schedule" or a username
    printers_total: Mapped[int] = mapped_column(Integer, default=0)
    printers_ok: Mapped[int] = mapped_column(Integer, default=0)
    printers_failed: Mapped[int] = mapped_column(Integer, default=0)
    message: Mapped[str | None] = mapped_column(Text)

    job: Mapped[ScanJob | None] = relationship()


class ScanStepResult(Base):
    """Outcome of one pipeline step for one printer, so failures can be
    reported with detail (e.g. "ping timed out", "SNMP v3 auth failed")."""

    __tablename__ = "scan_step_results"
    __table_args__ = (Index("ix_step_printer_time", "printer_id", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int | None] = mapped_column(ForeignKey("scan_runs.id", ondelete="CASCADE"),
                                               index=True)
    printer_id: Mapped[int] = mapped_column(ForeignKey("printers.id", ondelete="CASCADE"))
    step: Mapped[str] = mapped_column(String(30))
    success: Mapped[bool] = mapped_column(Boolean)
    detail: Mapped[str | None] = mapped_column(Text)
    duration_ms: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class PrinterSupply(Base):
    __tablename__ = "printer_supplies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    printer_id: Mapped[int] = mapped_column(
        ForeignKey("printers.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(255))
    supply_type: Mapped[str | None] = mapped_column(String(50))  # toner, drum, waste...
    colour: Mapped[str | None] = mapped_column(String(50))
    level: Mapped[int | None] = mapped_column(Integer)
    max_capacity: Mapped[int | None] = mapped_column(Integer)
    percent: Mapped[int | None] = mapped_column(Integer)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)

    printer: Mapped[Printer] = relationship(back_populates="supplies")


class PrinterCounter(Base):
    """Page count history for usage reports."""

    __tablename__ = "printer_counters"
    __table_args__ = (Index("ix_counter_printer_time", "printer_id", "recorded_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    printer_id: Mapped[int] = mapped_column(ForeignKey("printers.id", ondelete="CASCADE"))
    recorded_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    total_pages: Mapped[int | None] = mapped_column(Integer)
    mono_pages: Mapped[int | None] = mapped_column(Integer)
    colour_pages: Mapped[int | None] = mapped_column(Integer)
