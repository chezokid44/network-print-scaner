"""Admin-only subnet discovery.

Sweeps every address in a site's subnets for an open IPP (631) or raw print
(9100) port and adds each responder to the inventory under that site. Ping is
deliberately not used: many non-printers answer ping, while those two ports
are almost always printers on a typical estate.

This only finds printers. The scheduled scan engine (ping, IPP/9100, SNMP)
does the full check afterwards; newly found printers start as ``pending``.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..database import db
from ..ip_utils import MAX_DISCOVERY_HOSTS, subnet_hosts
from ..models import (
    DISCOVERY_DONE,
    DISCOVERY_FAILED,
    DISCOVERY_RUNNING,
    STATUS_PENDING,
    AppSetting,
    Printer,
    Site,
    SiteDiscoveryRun,
    utcnow,
)
from .probe import IPP_PORT, RAW_PRINT_PORT, sweep

log = logging.getLogger("printscan.discovery")

STALE_AFTER = timedelta(hours=1)


class DiscoveryError(Exception):
    pass


def _int_setting(session: Session, key: str, default: int) -> int:
    row = session.get(AppSetting, key)
    try:
        return int(row.value) if row and row.value else default
    except ValueError:
        return default


def running_run(session: Session, site_id: int) -> SiteDiscoveryRun | None:
    """The site's in-progress run; runs left over from a restart are closed."""
    run = session.scalar(
        select(SiteDiscoveryRun)
        .where(SiteDiscoveryRun.site_id == site_id, SiteDiscoveryRun.status == DISCOVERY_RUNNING)
        .order_by(SiteDiscoveryRun.started_at.desc())
    )
    if run and utcnow() - run.started_at > STALE_AFTER:
        run.status = DISCOVERY_FAILED
        run.finished_at = utcnow()
        run.message = "Interrupted (the portal was restarted or the sweep stalled)."
        session.commit()
        return None
    return run


def create_run(session: Session, site: Site, username: str) -> SiteDiscoveryRun:
    subnets = site.subnet_list()
    if not subnets:
        raise DiscoveryError("Add at least one subnet to the site before discovering printers.")
    if running_run(session, site.id):
        raise DiscoveryError("A discovery sweep is already running for this site.")
    hosts = subnet_hosts(subnets)
    if len(hosts) > MAX_DISCOVERY_HOSTS:
        raise DiscoveryError(f"The site's subnets cover {len(hosts):,} addresses; "
                             f"discovery is limited to {MAX_DISCOVERY_HOSTS:,} per run.")
    run = SiteDiscoveryRun(site_id=site.id, triggered_by=username, subnets="\n".join(subnets),
                           hosts_total=len(hosts), status=DISCOVERY_RUNNING)
    session.add(run)
    session.commit()
    return run


def run_discovery(run_id: int) -> None:
    """Do the sweep for a run created by ``create_run`` and record the result."""
    if db.SessionLocal is None:
        return
    with db.SessionLocal() as session:
        run = session.get(SiteDiscoveryRun, run_id)
        site = session.get(Site, run.site_id) if run else None
        if run is None or site is None:
            return
        try:
            hosts = subnet_hosts((run.subnets or "").splitlines())
            timeout = _int_setting(session, "discovery_timeout_seconds", 1)
            concurrency = _int_setting(session, "discovery_concurrency", 256)
            found = asyncio.run(sweep(hosts, timeout, concurrency))
            _record(session, run, site, found)
        except Exception as exc:  # report anything unexpected on the run itself
            log.exception("Discovery run %s failed", run_id)
            session.rollback()
            run.status = DISCOVERY_FAILED
            run.message = f"Discovery failed: {exc}"
        run.finished_at = utcnow()
        session.commit()


def _record(session: Session, run: SiteDiscoveryRun, site: Site, found: dict) -> None:
    # Load all printers rather than a huge IN (...) (SQL Server caps parameters at 2100).
    existing = {p.ip_address: p for p in session.scalars(select(Printer))} if found else {}
    added = moved = 0
    already_elsewhere = []
    for ip, ports in found.items():
        ipp = ports.get(IPP_PORT)
        raw = ports.get(RAW_PRINT_PORT)
        open_ports = [str(p) for p, r in sorted(ports.items()) if r.open]
        printer = existing.get(ip)
        if printer is None:
            session.add(Printer(
                ip_address=ip, site=site.name, status=STATUS_PENDING,
                ipp_ok=ipp.open if ipp else None,
                port_9100_ok=raw.open if raw else None,
                status_detail=f"Found by subnet discovery (port {', '.join(open_ports)} open). "
                              "Waiting for the first full scan.",
            ))
            added += 1
        elif not printer.site:
            printer.site = site.name
            moved += 1
        elif printer.site != site.name:
            already_elsewhere.append(f"{ip} ({printer.site})")
    run.found = len(found)
    run.added = added
    parts = [f"Swept {run.hosts_total:,} addresses: {len(found)} answered on IPP or 9100, "
             f"{added} new printer{'s' if added != 1 else ''} added."]
    if moved:
        parts.append(f"{moved} existing printer{'s' if moved != 1 else ''} with no site "
                     "moved into this site.")
    if already_elsewhere:
        parts.append("Already listed under another site: " + ", ".join(already_elsewhere[:20])
                     + (" and more." if len(already_elsewhere) > 20 else "."))
    run.message = " ".join(parts)
    run.status = DISCOVERY_DONE


def _launch_in_thread(run_id: int) -> None:
    threading.Thread(target=run_discovery, args=(run_id,), name=f"discovery-{run_id}",
                     daemon=True).start()


# Swapped out in tests to run the sweep inline.
launcher = _launch_in_thread


def start_discovery(session: Session, site: Site, username: str) -> SiteDiscoveryRun:
    run = create_run(session, site, username)
    launcher(run.id)
    return run
