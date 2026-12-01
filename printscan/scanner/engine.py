"""Scan engine: runs the per-printer pipeline over the inventory and saves results.

A *scan run* covers every enabled printer (or a chosen few, for "Scan now").
Printers are scanned concurrently, up to the ``scan_concurrency`` setting, and
each printer's result is saved as soon as it finishes: the printer's status
and details, one ``scan_step_results`` row per step, supply levels and a page
counter reading.

Runs can be started from the portal (admins: all printers; engineers: one
printer) or with ``printscan scan`` from cron / Windows Task Scheduler. The
built-in per-job scheduler comes in the next step and will call
``start_scan``/``execute_run`` the same way.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from datetime import timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..database import db
from ..models import (
    STATUS_FAILED,
    STATUS_ONLINE,
    STATUS_PARTIAL,
    AppSetting,
    Manufacturer,
    Printer,
    PrinterCounter,
    PrinterSupply,
    ScanRun,
    ScanStepResult,
    utcnow,
)
from ..security import SecretBox
from .pipeline import MakeProfile, ScanOutcome, ScanSettings, ScanTarget, Tools, scan_printer
from .snmp import V3Credentials

log = logging.getLogger("printscan.scan")

RUN_RUNNING = "running"
RUN_DONE = "done"
RUN_FAILED = "failed"

# A run still "running" after this long was cut off by a restart.
STALE_AFTER = timedelta(hours=6)


class ScanBusy(Exception):
    pass


# --- Settings -----------------------------------------------------------------

def _setting(rows: dict[str, AppSetting], key: str, default: float) -> float:
    row = rows.get(key)
    try:
        return float(row.value) if row and row.value else default
    except ValueError:
        return default


def load_settings(session: Session, box: SecretBox) -> ScanSettings:
    """Timeouts and decrypted SNMP credentials for a run."""
    rows = {s.key: s for s in session.scalars(select(AppSetting))}

    def decrypt(token: str | None, what: str) -> str | None:
        try:
            return box.decrypt(token)
        except ValueError:
            log.warning("Could not decrypt %s; re-enter it in the portal", what)
            return None

    community_row = rows.get("snmp_v2_community")
    settings = ScanSettings(
        ping_timeout=_setting(rows, "ping_timeout_seconds", 1),
        port_timeout=_setting(rows, "port_timeout_seconds", 2),
        ipp_timeout=_setting(rows, "ipp_timeout_seconds", 5),
        snmp_timeout=_setting(rows, "snmp_timeout_seconds", 2),
        snmp_retries=int(_setting(rows, "snmp_retries", 1)),
        v2_community=decrypt(community_row.value if community_row else None,
                             "the global SNMP v2c community"),
    )
    for m in session.scalars(select(Manufacturer).order_by(Manufacturer.id)):
        v3 = None
        if m.snmp_v3_enabled and m.snmp_v3_username:
            v3 = V3Credentials(
                username=m.snmp_v3_username,
                security_level=m.snmp_v3_security_level or "authPriv",
                auth_protocol=m.snmp_v3_auth_protocol,
                auth_key=decrypt(m.snmp_v3_auth_key_enc, f"{m.name} SNMP v3 auth password"),
                priv_protocol=m.snmp_v3_priv_protocol,
                priv_key=decrypt(m.snmp_v3_priv_key_enc, f"{m.name} SNMP v3 privacy password"),
                context=m.snmp_v3_context,
            )
        settings.makes.append(MakeProfile(
            id=m.id, name=m.name, patterns=m.patterns(), v3=v3,
            v2_community=decrypt(m.snmp_v2_community_enc, f"{m.name} SNMP v2c community"),
        ))
    return settings


# --- Runs ---------------------------------------------------------------------

def running_run(session: Session) -> ScanRun | None:
    """The in-progress full scan, if any; one left over from a restart is closed."""
    run = session.scalar(select(ScanRun).where(
        ScanRun.status == RUN_RUNNING, ScanRun.printers_total != 1
    ).order_by(ScanRun.started_at.desc()))
    if run and utcnow() - run.started_at > STALE_AFTER:
        run.status = RUN_FAILED
        run.finished_at = utcnow()
        run.message = "Interrupted (the scanner was restarted or the run stalled)."
        session.commit()
        return None
    return run


def _target_query(printer_ids: list[int] | None):
    stmt = select(Printer.id, Printer.ip_address, Printer.manufacturer_id)
    if printer_ids is None:
        # == True, not is_(True): SQL Server rejects "IS 1".
        return stmt.where(Printer.enabled == True)  # noqa: E712
    return stmt.where(Printer.id.in_(printer_ids))


def create_run(session: Session, triggered_by: str,
               printer_ids: list[int] | None = None) -> ScanRun:
    """Record a new run. ``printer_ids=None`` means every enabled printer."""
    if printer_ids is None and running_run(session):
        raise ScanBusy("A full scan is already running.")
    total = len(session.execute(_target_query(printer_ids)).all())
    if total == 0:
        raise ScanBusy("There are no printers to scan." if printer_ids is None
                       else "That printer no longer exists.")
    run = ScanRun(triggered_by=triggered_by, status=RUN_RUNNING, printers_total=total)
    session.add(run)
    session.commit()
    return run


def execute_run(run_id: int, encryption_key: str, printer_ids: list[int] | None = None,
                tools: Tools | None = None) -> None:
    """Scan the run's printers and save the results. Blocks until done."""
    if db.SessionLocal is None:
        return
    with db.SessionLocal() as session:
        run = session.get(ScanRun, run_id)
        if run is None:
            return
        try:
            settings = load_settings(session, SecretBox(encryption_key))
            targets = [ScanTarget(pid, ip, mid) for pid, ip, mid
                       in session.execute(_target_query(printer_ids)).all()]
            concurrency = int(_setting({s.key: s for s in session.scalars(select(AppSetting))},
                                       "scan_concurrency", 50))
            counts = asyncio.run(_scan_all(session, run, targets, settings, tools, concurrency))
            run.status = RUN_DONE
            run.message = (f"Scanned {len(targets)} printer{'s' if len(targets) != 1 else ''}: "
                           f"{counts[STATUS_ONLINE]} online, {counts[STATUS_PARTIAL]} partial "
                           f"(IPP only), {counts[STATUS_FAILED]} failed.")
            prune_history(session)
        except Exception as exc:
            log.exception("Scan run %s failed", run_id)
            session.rollback()
            run = session.get(ScanRun, run_id)
            run.status = RUN_FAILED
            run.message = f"Scan run failed: {exc}"
        run.finished_at = utcnow()
        session.commit()


async def _scan_all(session: Session, run: ScanRun, targets: list[ScanTarget],
                    settings: ScanSettings, tools: Tools | None,
                    concurrency: int) -> dict[str, int]:
    sem = asyncio.Semaphore(max(1, concurrency))
    counts = {STATUS_ONLINE: 0, STATUS_PARTIAL: 0, STATUS_FAILED: 0}

    async def one(target: ScanTarget) -> ScanOutcome:
        async with sem:
            try:
                return await scan_printer(target, settings, tools)
            except Exception as exc:  # never let one printer stop the run
                log.exception("Scanning %s failed", target.ip)
                out = ScanOutcome(printer_id=target.printer_id, ip=target.ip)
                out.status_detail = f"Scan error: {exc.__class__.__name__}: {exc}"
                return out

    for finished in asyncio.as_completed([one(t) for t in targets]):
        outcome = await finished
        record_outcome(session, run, outcome)
        counts[outcome.status] = counts.get(outcome.status, 0) + 1
        if outcome.status == STATUS_FAILED:
            run.printers_failed += 1
        else:
            run.printers_ok += 1
        session.commit()
    return counts


def record_outcome(session: Session, run: ScanRun | None, out: ScanOutcome) -> None:
    printer = session.get(Printer, out.printer_id)
    if printer is None:  # deleted while the scan ran
        return
    now = utcnow()
    for s in out.steps:
        session.add(ScanStepResult(run_id=run.id if run else None, printer_id=printer.id,
                                   step=s.step, success=s.success, detail=s.detail,
                                   duration_ms=s.duration_ms, created_at=now))
    printer.status = out.status
    printer.status_detail = out.status_detail or None
    printer.ping_ok = out.ping_ok
    printer.ipp_ok = out.ipp_ok
    printer.port_9100_ok = out.port_9100_ok
    printer.snmp_version = out.snmp_version
    printer.last_scan_at = now
    if out.status != STATUS_FAILED:
        printer.last_success_at = now
    if out.manufacturer_id:
        printer.manufacturer_id = out.manufacturer_id
    for attr, limit in (("make_and_model", 255), ("model", 255), ("serial_number", 100),
                        ("mac_address", 17), ("firmware", 255), ("sys_name", 255),
                        ("sys_location", 255)):
        value = getattr(out, attr)
        if value:
            setattr(printer, attr, value[:limit])
    if not printer.hostname and out.sys_name:
        printer.hostname = out.sys_name[:255]
    if out.page_count is not None:
        printer.total_page_count = out.page_count
        session.add(PrinterCounter(printer_id=printer.id, recorded_at=now,
                                   total_pages=out.page_count))
    if out.supplies is not None:
        printer.supplies.clear()
        for s in out.supplies:
            printer.supplies.append(PrinterSupply(
                name=s.name[:255], supply_type=(s.supply_type or None) and s.supply_type[:50],
                colour=s.colour, level=s.level, max_capacity=s.max_capacity,
                percent=s.percent, updated_at=now))


def prune_history(session: Session) -> None:
    """Delete step results and runs older than ``scan_history_days``."""
    row = session.get(AppSetting, "scan_history_days")
    try:
        days = int(row.value) if row and row.value else 30
    except ValueError:
        days = 30
    cutoff = utcnow() - timedelta(days=max(1, days))
    session.execute(delete(ScanStepResult).where(ScanStepResult.created_at < cutoff))
    old_runs = select(ScanRun.id).where(ScanRun.started_at < cutoff,
                                        ScanRun.status != RUN_RUNNING)
    session.execute(delete(ScanStepResult).where(ScanStepResult.run_id.in_(old_runs)))
    session.execute(delete(ScanRun).where(ScanRun.started_at < cutoff,
                                          ScanRun.status != RUN_RUNNING))


# --- Starting runs ----------------------------------------------------------------

def _launch_in_thread(run_id: int, encryption_key: str, printer_ids: list[int] | None) -> None:
    threading.Thread(target=execute_run, args=(run_id, encryption_key, printer_ids),
                     name=f"scan-{run_id}", daemon=True).start()


# Swapped out in tests to run inline.
launcher = _launch_in_thread


def start_scan(session: Session, encryption_key: str, triggered_by: str,
               printer_ids: list[int] | None = None) -> ScanRun:
    """Create a run and scan it in the background."""
    run = create_run(session, triggered_by, printer_ids)
    launcher(run.id, encryption_key, printer_ids)
    return run
