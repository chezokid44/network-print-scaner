"""Built-in scheduler: runs each part of the scan (``scan_jobs``) on its own interval.

Every ``TICK_SECONDS`` the scheduler looks for enabled jobs whose
``next_run_at`` has passed and runs them one after another, oldest due first,
through the scan engine (``engine.create_run`` + ``engine.execute_run``). Only
one scan runs at a time, so a job that comes due while another scan is running
waits for the next tick rather than overlapping it.

What each job does is in ``pipeline.py``. A newly added printer is pending,
and the next reachability run (every 15 minutes by default) gives it the whole
scan, so engineers see results within one reachability interval.

Where it runs:

* inside the portal (``printscan serve``, the default), in a background thread;
* on its own with ``printscan scheduler`` (e.g. as a separate service);
* or once per call with ``printscan scan --due`` from cron / Task Scheduler.

Running more than one of these is safe: a job is *claimed* by moving its
``next_run_at`` forward with a conditional UPDATE, so only one process runs
each due job.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..database import db
from ..models import AppSetting, ScanJob, ScanRun, utcnow
from . import engine

log = logging.getLogger("printscan.scheduler")

TICK_SECONDS = 30
HEARTBEAT_KEY = "scheduler_heartbeat"
# The admin page warns when the scheduler hasn't checked in for this long
# (and no scan is running, since a run holds up the next check).
HEARTBEAT_STALE = timedelta(minutes=5)


def _now() -> datetime:
    # Whole seconds: every database stores these exactly.
    return utcnow().replace(microsecond=0)


def plan(session: Session, now: datetime | None = None) -> list[ScanJob]:
    """Enabled jobs that are due, oldest first. Jobs with no ``next_run_at``
    (new install, or the interval was just changed) get one first: the last
    run plus the interval, or now if they have never run."""
    now = now or _now()
    jobs = session.scalars(select(ScanJob).where(ScanJob.enabled == True)  # noqa: E712
                           .order_by(ScanJob.id)).all()
    changed = False
    for job in jobs:
        if job.next_run_at is None:
            job.next_run_at = (job.last_run_at + timedelta(minutes=job.interval_minutes)
                               if job.last_run_at else now).replace(microsecond=0)
            changed = True
    if changed:
        session.commit()
    due = [j for j in jobs if j.next_run_at <= now]
    return sorted(due, key=lambda j: (j.next_run_at, j.interval_minutes))


def claim(session: Session, job: ScanJob, now: datetime | None = None) -> bool:
    """Move the job's next run forward. False if another process got there first."""
    now = now or _now()
    result = session.execute(
        update(ScanJob)
        .where(ScanJob.id == job.id, ScanJob.next_run_at <= now)
        .values(last_run_at=now,
                next_run_at=now + timedelta(minutes=max(1, job.interval_minutes)))
        .execution_options(synchronize_session=False))
    session.commit()
    session.refresh(job)
    return result.rowcount == 1


def heartbeat(session: Session) -> None:
    row = session.get(AppSetting, HEARTBEAT_KEY)
    if row is None:
        row = AppSetting(key=HEARTBEAT_KEY)
        session.add(row)
    row.value = _now().isoformat()
    session.commit()


def last_heartbeat(session: Session) -> datetime | None:
    row = session.get(AppSetting, HEARTBEAT_KEY)
    try:
        return datetime.fromisoformat(row.value) if row and row.value else None
    except ValueError:
        return None


def run_due(encryption_key: str, now: datetime | None = None) -> list[int]:
    """Run every due job once, one after another. Returns the scan run ids."""
    if db.SessionLocal is None:
        return []
    run_ids: list[int] = []
    with db.SessionLocal() as session:
        heartbeat(session)
        for job in plan(session, now):
            if engine.running_run(session):
                log.info("A scan is running; %s waits for the next check", job.key)
                break
            if not claim(session, job, now):
                continue
            try:
                run = engine.create_run(session, "schedule", job=job)
            except engine.ScanBusy as exc:
                log.info("Skipped %s: %s", job.key, exc)
                continue
            run_ids.append(run.id)
            log.info("Running %s (run %s, %s printers)", job.key, run.id, run.printers_total)
            engine.execute_run(run.id, encryption_key)
            session.expire_all()
            heartbeat(session)
    return run_ids


def start_job_now(session: Session, encryption_key: str, job: ScanJob,
                  triggered_by: str) -> ScanRun:
    """Run one job now in the background ("Run now" on the Schedules page).
    Its regular schedule is left as it is."""
    run = engine.create_run(session, triggered_by, job=job)
    job.last_run_at = _now()
    session.commit()
    engine.launcher(run.id, encryption_key, None)
    return run


class Scheduler:
    """Background thread calling ``run_due`` every ``tick`` seconds."""

    def __init__(self, encryption_key: Callable[[], str | None], tick: float = TICK_SECONDS):
        self._key = encryption_key
        self._tick = tick
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, name="scan-scheduler",
                                            daemon=True)
            self._thread.start()
            log.info("Scan scheduler started (checks every %ss)", self._tick)

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def run_forever(self) -> None:
        self._loop()

    def _loop(self) -> None:
        while not self._stop.is_set():
            key = self._key()
            if key and db.ready:  # not installed yet: wait for the setup wizard
                try:
                    run_due(key)
                except Exception:  # keep scheduling after a database hiccup
                    log.exception("Scheduler check failed")
            self._stop.wait(self._tick)
