"""Per-job scan schedules: what each job scans and saves, and the scheduler itself."""

import asyncio
from datetime import timedelta

import pytest
from sqlalchemy import func, select

from printscan import cli
from printscan.config import load_config
from printscan.database import db
from printscan.models import (
    AppSetting,
    Printer,
    PrinterCounter,
    PrinterSupply,
    ScanJob,
    ScanRun,
    ScanStepResult,
)
from printscan.scanner import engine, scheduler, snmp
from printscan.scanner.pipeline import ScanSettings, ScanTarget, scan_printer

from .test_scan_engine import RecordingTools, _add, _set_community
from .test_scanner_pipeline import HP, KYOCERA, SHARP, FakeTools


class JobTools(RecordingTools):
    """Records what each SNMP query was asked to read."""

    def __init__(self):
        super().__init__()
        self.reads = []

    async def snmp(self, ip, auth, timeout, retries, what=snmp.READ_ALL):
        self.reads.append(what)
        info = await super().snmp(ip, auth, timeout, retries)
        if what != snmp.READ_ALL:
            info.mac_address = None
        if what == snmp.READ_COUNTERS:
            info.supplies = []
        return info


@pytest.fixture
def tools(monkeypatch):
    t = JobTools()
    real = engine.execute_run

    def execute(run_id, key, printer_ids=None):
        real(run_id, key, printer_ids, tools=t)

    monkeypatch.setattr(engine, "execute_run", execute)
    monkeypatch.setattr(engine, "launcher", execute)
    return t


def _scan(job, status, tools):
    settings = ScanSettings(v2_community="public", makes=[HP, SHARP, KYOCERA])
    return asyncio.run(scan_printer(ScanTarget(7, "10.0.0.7", 1, status), settings, tools, job))


def _job(session, key):
    return session.scalar(select(ScanJob).where(ScanJob.key == key))


def _run_job(key):
    with db.SessionLocal() as s:
        run = engine.create_run(s, "schedule", job=_job(s, key))
        run_id = run.id
    engine.execute_run(run_id, load_config().encryption_key)
    with db.SessionLocal() as s:
        return s.get(ScanRun, run_id).message


# --- What each job scans ------------------------------------------------------

def test_reachability_checks_known_printer_only_up_to_the_ports():
    t = FakeTools(ping=False)
    out = _scan("reachability", "online", t)
    assert t.calls == ["ping", "ports"]
    assert out.job == "reachability" and out.status == "online"
    assert [s.step for s in out.steps] == ["ping", "ipp_port", "port_9100"]


def test_reachability_gives_new_and_failed_printers_the_full_scan():
    for status in ("pending", "failed"):
        t = FakeTools()
        out = _scan("reachability", status, t)
        assert out.job == "inventory" and out.status == "online"
        assert t.calls[:3] == ["ping", "ports", "ipp"]


def test_supplies_and_counters_skip_ping_and_read_only_what_they_need():
    t = JobTools()
    out = _scan("supplies", "online", t)
    assert "ping" not in t.calls and t.reads == [snmp.READ_SUPPLIES]
    assert out.supplies and out.mac_address is None
    t = JobTools()
    out = _scan("counters", "partial", t)
    assert t.reads == [snmp.READ_COUNTERS] and out.page_count == 1234


# --- What each job saves ------------------------------------------------------

def test_reachability_run_keeps_status_fails_dead_printers_and_scans_new_ones(admin_client,
                                                                             tools):
    _set_community()
    ids = _add("10.0.0.5", "10.0.0.99", "10.0.0.6")
    with db.SessionLocal() as s:
        for ip in ("10.0.0.5", "10.0.0.99"):
            p = s.get(Printer, ids[ip])
            p.status, p.serial_number = "online", "OLD"
            p.supplies.append(PrinterSupply(name="Old toner", percent=5))
        s.commit()

    msg = _run_job("reachability")
    assert msg == ("Checked 3 printers: 2 reachable, 1 failed. 1 new or failed printer got "
                   "the full scan (1 online, 0 partial).")
    with db.SessionLocal() as s:
        known = s.get(Printer, ids["10.0.0.5"])
        assert known.status == "online" and known.serial_number == "OLD"
        assert [x.name for x in known.supplies] == ["Old toner"]
        assert known.ipp_ok and known.last_scan_at and known.last_success_at
        dead = s.get(Printer, ids["10.0.0.99"])
        assert dead.status == "failed" and "No answer on IPP (631)" in dead.status_detail
        new = s.get(Printer, ids["10.0.0.6"])
        assert new.status == "online" and new.serial_number == "SNMP-SERIAL"
        run = s.scalar(select(ScanRun))
        assert run.job.key == "reachability" and run.triggered_by == "schedule"


def test_supplies_and_counters_runs_save_only_their_part(admin_client, tools):
    _set_community()
    ids = _add("10.0.0.5", "10.0.0.6")
    with db.SessionLocal() as s:
        p = s.get(Printer, ids["10.0.0.5"])
        p.status, p.status_detail, p.serial_number = "partial", "kept", "OLD"
        s.commit()  # 10.0.0.6 stays pending, so these jobs leave it alone

    assert _run_job("supplies") == "Read supply levels from 1 of 1 printer; 0 gave none."
    assert _run_job("counters") == "Read page counters from 1 of 1 printer; 0 gave none."
    with db.SessionLocal() as s:
        p = s.get(Printer, ids["10.0.0.5"])
        assert (p.status, p.status_detail, p.serial_number) == ("partial", "kept", "OLD")
        assert [x.name for x in p.supplies] == ["Black Cartridge"]
        assert p.total_page_count == 1234
        assert s.scalar(select(func.count()).select_from(PrinterCounter)) == 1
        assert s.get(Printer, ids["10.0.0.6"]).status == "pending"
        assert s.scalar(select(func.count()).select_from(ScanStepResult).where(
            ScanStepResult.step == "ping")) == 0
    assert tools.reads == [snmp.READ_SUPPLIES, snmp.READ_COUNTERS]


def test_supplies_job_with_nothing_online_is_refused(admin_client, tools):
    _add("10.0.0.5")
    with db.SessionLocal() as s, pytest.raises(engine.ScanBusy, match="online or partial"):
        engine.create_run(s, "schedule", job=_job(s, "supplies"))


# --- The scheduler ---------------------------------------------------------------

def test_scheduler_runs_due_jobs_then_each_on_its_own_interval(admin_client, tools):
    _set_community()
    _add("10.0.0.5")
    key = load_config().encryption_key
    start = scheduler._now()

    # Fresh install: every part is due straight away; reachability (shortest
    # interval) runs first so the new printer is online for supplies/counters.
    ids = scheduler.run_due(key, start)
    with db.SessionLocal() as s:
        runs = [s.get(ScanRun, i) for i in ids]
        assert [r.job.key for r in runs] == ["reachability", "supplies", "inventory", "counters"]
        assert all(r.status == "done" for r in runs)
        assert s.scalar(select(Printer.status)) == "online"
        jobs = {j.key: j for j in s.scalars(select(ScanJob))}
        assert jobs["reachability"].next_run_at == start + timedelta(minutes=15)
        assert jobs["inventory"].next_run_at == start + timedelta(days=1)
        assert s.get(AppSetting, scheduler.HEARTBEAT_KEY).value

    assert scheduler.run_due(key, start + timedelta(minutes=1)) == []
    ids = scheduler.run_due(key, start + timedelta(minutes=16))
    with db.SessionLocal() as s:
        assert [s.get(ScanRun, i).job.key for i in ids] == ["reachability"]
    ids = scheduler.run_due(key, start + timedelta(minutes=61))
    with db.SessionLocal() as s:
        assert sorted(s.get(ScanRun, i).job.key for i in ids) == ["reachability", "supplies"]


def test_scheduler_skips_disabled_jobs_and_waits_for_a_running_scan(admin_client, tools):
    _add("10.0.0.5")
    key = load_config().encryption_key
    with db.SessionLocal() as s:
        for j in s.scalars(select(ScanJob)):
            j.enabled = j.key == "inventory"
        s.add(ScanRun(status="running", printers_total=5, triggered_by="admin"))
        s.commit()
    assert scheduler.run_due(key) == []
    with db.SessionLocal() as s:
        s.scalar(select(ScanRun)).status = "done"
        s.commit()
    ids = scheduler.run_due(key)
    with db.SessionLocal() as s:
        assert [s.get(ScanRun, i).job.key for i in ids] == ["inventory"]


def test_a_due_job_is_claimed_only_once(admin_client):
    now = scheduler._now()
    with db.SessionLocal() as a, db.SessionLocal() as b:
        scheduler.plan(a, now)
        job_a, job_b = _job(a, "inventory"), _job(b, "inventory")
        assert scheduler.claim(a, job_a, now) is True
        assert scheduler.claim(b, job_b, now) is False


def test_scheduler_thread_runs_and_stops(admin_client, tools):
    _add("10.0.0.5")
    sched = scheduler.Scheduler(lambda: load_config().encryption_key, tick=0.05)
    sched.start()
    try:
        for _ in range(200):
            with db.SessionLocal() as s:
                if s.scalar(select(func.count()).select_from(ScanRun)) >= 1:
                    break
            asyncio.run(asyncio.sleep(0.02))
    finally:
        sched.stop()
    with db.SessionLocal() as s:
        assert s.scalar(select(func.count()).select_from(ScanRun)) >= 1


# --- Portal and command line ------------------------------------------------------

def test_schedules_page_run_now_and_interval_change(admin_client, tools):
    _add("10.0.0.5")
    page = admin_client.get("/admin/schedules").text
    assert "The scheduler has not checked in yet" in page and "Run now" in page

    with db.SessionLocal() as s:
        job_id = _job(s, "reachability").id
        _job(s, "reachability").next_run_at = scheduler._now() + timedelta(minutes=10)
        s.commit()
    resp = admin_client.post(f"/admin/schedules/{job_id}/run",
                             data={"csrf_token": admin_client.csrf})
    assert "Reachability check started for 1 printer" in resp.text
    assert "Checked 1 printer" in resp.text  # last result column
    resp = admin_client.post(f"/admin/schedules/{_job_id('supplies')}/run",
                             data={"csrf_token": admin_client.csrf})
    assert "Supply levels started for 1 printer" in resp.text  # now online

    with db.SessionLocal() as s:
        job = s.get(ScanJob, job_id)
        assert job.next_run_at is not None  # Run now leaves the schedule alone
        jobs = s.scalars(select(ScanJob).order_by(ScanJob.id)).all()
    form = {"csrf_token": admin_client.csrf}
    for j in jobs:
        form[f"interval_{j.id}"] = "30" if j.id == job_id else str(j.interval_minutes)
        form[f"enabled_{j.id}"] = "1"
    admin_client.post("/admin/schedules", data=form)
    with db.SessionLocal() as s:
        job = s.get(ScanJob, job_id)
        assert job.interval_minutes == 30 and job.next_run_at is None

    scheduler.run_due(load_config().encryption_key)
    page = admin_client.get("/admin/schedules").text
    assert "Scheduler last checked" in page
    assert "Reachability check" in admin_client.get("/scans").text


def _job_id(key):
    with db.SessionLocal() as s:
        return _job(s, key).id


def test_cli_due_and_job(app, tools, capsys):
    _add("10.0.0.5")
    assert cli.main(["scan", "--job", "reachability"]) == 0
    assert "Checked 1 printer: 1 reachable" in capsys.readouterr().out
    assert cli.main(["scan", "--due"]) == 0
    out = capsys.readouterr().out
    assert "Reachability check: Checked 1 printer" in out and "Page counters:" in out
    assert cli.main(["scan", "--due"]) == 0
    assert "No scan parts are due." in capsys.readouterr().out


def test_interrupted_run_stops_blocking_after_15_idle_minutes(admin_client):
    pid = _add("10.0.0.5")["10.0.0.5"]
    now = scheduler._now()
    with db.SessionLocal() as s:
        run = ScanRun(status="running", printers_total=5, started_at=now - timedelta(minutes=40))
        s.add(run)
        s.flush()
        s.add(ScanStepResult(run_id=run.id, printer_id=pid, step="ping", success=True,
                             created_at=now - timedelta(minutes=2)))
        s.commit()
        assert engine.running_run(s) is not None  # still saving results: busy
        s.execute(ScanStepResult.__table__.update().values(
            created_at=now - timedelta(minutes=20)))
        s.commit()
        assert engine.running_run(s) is None
        assert "Interrupted" in s.get(ScanRun, run.id).message


def test_upgrade_adds_the_new_index(tmp_path):
    from sqlalchemy import inspect

    from printscan.database import create_schema, make_engine
    eng = make_engine(f"sqlite:///{tmp_path / 'old.db'}")
    create_schema(eng)
    with eng.begin() as conn:
        conn.exec_driver_sql("DROP INDEX ix_scan_step_results_run_id")
    create_schema(eng)
    names = {i["name"] for i in inspect(eng).get_indexes("scan_step_results")}
    assert "ix_scan_step_results_run_id" in names
    eng.dispose()
