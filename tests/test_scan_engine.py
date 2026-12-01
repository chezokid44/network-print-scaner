"""Scan engine: saving results, runs, and the portal / CLI entry points."""

from datetime import timedelta

import pytest
from sqlalchemy import func, select

from printscan import cli
from printscan.database import db
from printscan.models import (
    Manufacturer,
    Printer,
    PrinterCounter,
    PrinterSupply,
    ScanRun,
    ScanStepResult,
    User,
    utcnow,
)
from printscan.scanner import engine, snmp
from printscan.security import hash_password

from .conftest import login
from .test_scanner_pipeline import FakeTools


class RecordingTools(FakeTools):
    """FakeTools whose behaviour depends on the IP, recording the SNMP credentials used."""

    def __init__(self):
        super().__init__()
        self.auth_seen = []

    async def ports(self, ip, timeout):
        self.ipp_open = self.raw_open = not ip.endswith(".99")
        return await super().ports(ip, timeout)

    async def snmp(self, ip, auth, timeout, retries):
        self.auth_seen.append(auth)
        return await super().snmp(ip, auth, timeout, retries)


@pytest.fixture
def tools(monkeypatch):
    t = RecordingTools()

    def inline(run_id, key, printer_ids):
        engine.execute_run(run_id, key, printer_ids, tools=t)

    monkeypatch.setattr(engine, "launcher", inline)
    return t


def _set_hp_v3(client):
    with db.SessionLocal() as s:
        mid = s.scalar(select(Manufacturer.id).where(Manufacturer.name == "HP"))
    resp = client.post(f"/admin/manufacturers/{mid}", data={
        "csrf_token": client.csrf, "name": "HP", "match_patterns": "hp, laserjet",
        "snmp_v3_enabled": "1", "snmp_v3_username": "hpscan",
        "snmp_v3_security_level": "authPriv", "snmp_v3_auth_protocol": "SHA256",
        "snmp_v3_priv_protocol": "AES256", "snmp_v3_auth_key": "auth-secret-1",
        "snmp_v3_priv_key": "priv-secret-1"}, follow_redirects=False)
    assert resp.status_code == 303
    return mid


def _set_community(value="public"):
    from printscan.config import load_config
    from printscan.models import AppSetting
    from printscan.security import SecretBox
    with db.SessionLocal() as s:
        row = s.get(AppSetting, "snmp_v2_community")
        row.value = SecretBox(load_config().encryption_key).encrypt(value)
        s.commit()


def _add(*ips, enabled=True):
    with db.SessionLocal() as s:
        for ip in ips:
            s.add(Printer(ip_address=ip, enabled=enabled))
        s.commit()
        return {p.ip_address: p.id for p in s.scalars(select(Printer))}


def test_scan_all_saves_results(admin_client, tools):
    hp_id = _set_hp_v3(admin_client)
    ids = _add("10.0.0.5", "10.0.0.99")
    _add("10.0.0.50", enabled=False)

    resp = admin_client.post("/scans/run", data={"csrf_token": admin_client.csrf},
                             follow_redirects=False)
    assert resp.status_code == 303

    # Decrypted v3 settings for HP reached SNMP.
    v3 = [a for a in tools.auth_seen if isinstance(a, snmp.V3Credentials)][0]
    assert (v3.username, v3.auth_key, v3.priv_key, v3.auth_protocol, v3.priv_protocol) == (
        "hpscan", "auth-secret-1", "priv-secret-1", "SHA256", "AES256")

    with db.SessionLocal() as s:
        run = s.scalar(select(ScanRun))
        assert run.status == "done" and run.printers_total == 2
        assert run.printers_ok == 1 and run.printers_failed == 1
        assert "1 online, 0 partial (IPP only), 1 failed" in run.message

        ok = s.get(Printer, ids["10.0.0.5"])
        assert ok.status == "online" and ok.snmp_version == "v3"
        assert ok.manufacturer_id == hp_id
        assert ok.serial_number == "SNMP-SERIAL" and ok.mac_address == "AA:BB:CC:DD:EE:FF"
        assert ok.hostname == "NPI123"  # filled from sysName because it was blank
        assert ok.total_page_count == 1234 and ok.last_success_at is not None
        assert [x.name for x in ok.supplies] == ["Black Cartridge"]
        assert s.scalar(select(func.count()).select_from(PrinterCounter)) == 1
        steps = s.scalars(select(ScanStepResult.step).where(
            ScanStepResult.printer_id == ok.id).order_by(ScanStepResult.id)).all()
        assert steps == ["ping", "ipp_port", "port_9100", "manufacturer", "snmp_v3"]

        bad = s.get(Printer, ids["10.0.0.99"])
        assert bad.status == "failed" and "No answer on IPP (631)" in bad.status_detail
        assert bad.last_success_at is None

        disabled = s.scalar(select(Printer).where(Printer.ip_address == "10.0.0.50"))
        assert disabled.status == "pending"

    page = admin_client.get("/scans").text
    assert "1 online" in page
    detail = admin_client.get(f"/printers/{ids['10.0.0.99']}").text
    assert "No answer on IPP (631)" in detail and "2. Port 9100" in detail


def test_rescan_replaces_supplies_and_keeps_known_values(admin_client, tools):
    _set_community()
    pid = _add("10.0.0.5")["10.0.0.5"]
    admin_client.post(f"/printers/{pid}/scan", data={"csrf_token": admin_client.csrf})
    tools.snmp_ok = ()  # second scan: SNMP fails, IPP only
    admin_client.post(f"/printers/{pid}/scan", data={"csrf_token": admin_client.csrf})
    with db.SessionLocal() as s:
        p = s.get(Printer, pid)
        assert p.status == "partial"
        assert p.mac_address == "AA:BB:CC:DD:EE:FF"  # from the earlier SNMP scan
        assert [x.name for x in p.supplies] == ["Black Toner"]
        assert s.scalar(select(func.count()).select_from(PrinterSupply)) == 1
        assert s.scalar(select(func.count()).select_from(ScanRun)) == 2


def test_engineer_can_scan_one_viewer_cannot(client, tools):
    _set_community()
    pid = _add("10.0.0.5")["10.0.0.5"]
    with db.SessionLocal() as s:
        s.add_all([User(username="eng", role="engineer", password_hash=hash_password("eng-password-1")),
                   User(username="view", role="viewer", password_hash=hash_password("view-password-1"))])
        s.commit()
    token = login(client, "view", "view-password-1")
    assert client.post(f"/printers/{pid}/scan", data={"csrf_token": token}).status_code == 403
    assert "Scan now" not in client.get(f"/printers/{pid}").text
    client.post("/logout", data={"csrf_token": token})

    token = login(client, "eng", "eng-password-1")
    assert client.post("/scans/run", data={"csrf_token": token}).status_code == 403
    resp = client.post(f"/printers/{pid}/scan", data={"csrf_token": token}, follow_redirects=False)
    assert resp.status_code == 303
    with db.SessionLocal() as s:
        assert s.get(Printer, pid).status == "online"
        assert s.scalar(select(ScanRun.triggered_by)) == "eng"


def test_full_scan_refused_while_one_runs(admin_client, tools):
    _add("10.0.0.5", "10.0.0.6")
    with db.SessionLocal() as s:
        s.add(ScanRun(status="running", printers_total=2, triggered_by="x"))
        s.commit()
    resp = admin_client.post("/scans/run", data={"csrf_token": admin_client.csrf})
    assert "already running" in resp.text
    # A stale run is closed and no longer blocks.
    with db.SessionLocal() as s:
        run = s.scalar(select(ScanRun))
        run.started_at = utcnow() - timedelta(hours=7)
        s.commit()
    resp = admin_client.post("/scans/run", data={"csrf_token": admin_client.csrf})
    assert "Scan started for 2 printers" in resp.text


def test_old_history_is_pruned(admin_client, tools):
    pid = _add("10.0.0.5")["10.0.0.5"]
    with db.SessionLocal() as s:
        old = utcnow() - timedelta(days=40)
        run = ScanRun(status="done", printers_total=1, started_at=old)
        s.add(run)
        s.flush()
        s.add(ScanStepResult(run_id=run.id, printer_id=pid, step="ping", success=True,
                             created_at=old))
        s.commit()
    admin_client.post("/scans/run", data={"csrf_token": admin_client.csrf})
    with db.SessionLocal() as s:
        assert s.scalar(select(func.count()).select_from(ScanRun)) == 1
        assert s.scalar(select(func.count()).select_from(ScanStepResult).where(
            ScanStepResult.created_at < utcnow() - timedelta(days=30))) == 0


def test_cli_scan(app, monkeypatch, capsys):
    tools = RecordingTools()
    real = engine.execute_run
    monkeypatch.setattr(engine, "execute_run",
                        lambda run_id, key, ids=None: real(run_id, key, ids, tools=tools))
    _add("10.0.0.5", "10.0.0.99")
    assert cli.main(["scan", "--ip", "10.0.0.5"]) == 0
    # No v3 settings and no community yet: reachable, IPP details only.
    assert "Scanned 1 printer: 0 online, 1 partial" in capsys.readouterr().out
    assert tools.auth_seen == []
    assert cli.main(["scan", "--pending"]) == 0
    assert "1 failed" in capsys.readouterr().out
    assert cli.main(["scan", "--ip", "10.9.9.9"]) == 1
