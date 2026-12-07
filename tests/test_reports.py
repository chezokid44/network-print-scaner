"""Step 4: inventory and reports."""

import csv
import io
from datetime import datetime, timedelta

from sqlalchemy import select

from printscan import reports
from printscan.database import db
from printscan.models import (
    Manufacturer,
    Printer,
    PrinterCounter,
    PrinterSupply,
    User,
    utcnow,
)
from printscan.security import hash_password

from .conftest import login


def _seed():
    now = utcnow()
    with db.SessionLocal() as s:
        hp = s.scalar(select(Manufacturer).where(Manufacturer.name == "HP"))
        printers = {
            "ok": Printer(ip_address="10.0.0.2", hostname="HQ-OK", site="HQ", status="online",
                          manufacturer=hp, make_and_model="HP LaserJet M507",
                          snmp_version="v3", last_success_at=now),
            "failed": Printer(ip_address="10.0.0.10", hostname="HQ-DEAD", site="HQ",
                              status="failed", status_detail="Neither 631 nor 9100 answered",
                              manufacturer=hp, make_and_model="HP LaserJet M507",
                              last_success_at=now - timedelta(days=3, hours=1)),
            "stale": Printer(ip_address="10.1.0.5", hostname="DC-STALE", site="DC",
                             status="partial", make_and_model="Brother HL-L6400",
                             last_success_at=now - timedelta(days=10)),
            "new": Printer(ip_address="10.1.0.6", site="DC", created_at=now - timedelta(hours=2)),
            "fresh": Printer(ip_address="10.1.0.7", site="DC"),
            "off": Printer(ip_address="10.2.0.1", status="failed", enabled=False),
        }
        s.add_all(printers.values())
        s.flush()
        p = printers["ok"]
        p.supplies = [
            PrinterSupply(name="Black toner", supply_type="toner", percent=5),
            PrinterSupply(name="Drum", supply_type="drum", percent=60),
            PrinterSupply(name="Waste", supply_type="waste", percent=None),
        ]
        printers["stale"].supplies = [PrinterSupply(name="Toner", percent=18)]
        start = datetime(2026, 11, 1)
        # Baseline before the period, readings inside it (with a reset), one after.
        for at, pages in ((start - timedelta(days=5), 900), (start - timedelta(days=1), 1000),
                          (start + timedelta(days=1), 1100), (start + timedelta(days=2), 50),
                          (start + timedelta(days=3), 80), (start + timedelta(days=40), 9999)):
            s.add(PrinterCounter(printer_id=p.id, recorded_at=at, total_pages=pages))
        # No baseline: period starts at the first reading inside it.
        for at, pages in ((start + timedelta(days=2), 500), (start + timedelta(days=9), 750)):
            s.add(PrinterCounter(printer_id=printers["stale"].id, recorded_at=at,
                                 total_pages=pages))
        # Only one reading: not enough to work out pages.
        s.add(PrinterCounter(printer_id=printers["failed"].id, recorded_at=start + timedelta(days=1),
                             total_pages=10))
        s.commit()


def test_pages_between():
    assert reports.pages_between([100, 150, 150, 200]) == (100, False)
    assert reports.pages_between([1000, 1100, 50, 80]) == (130, True)
    assert reports.pages_between([5]) == (0, False)


def test_inventory_summary(client):
    _seed()
    with db.SessionLocal() as s:
        summary = reports.inventory_summary(s)
        assert summary.total == 6
        assert summary.by_status == {"pending": 2, "online": 1, "partial": 1, "failed": 2}
        assert [(r.name, r.total) for r in summary.sites] == [
            ("DC", 3), ("HQ", 2), (reports.NO_SITE, 1)]
        assert summary.manufacturers[0].name == "HP" and summary.manufacturers[0].total == 2
        assert summary.manufacturers[-1].name == reports.UNKNOWN
        assert summary.models[0].name == "HP LaserJet M507"
        assert summary.models[0].by_status["failed"] == 1
        assert summary.disabled == 1
        assert dict(summary.snmp) == {"v3": 1, "none": 5}

        assert reports.inventory_summary(s, "HQ").total == 2
        assert reports.inventory_summary(s, reports.NO_SITE).total == 1


def test_attention(client):
    _seed()
    with db.SessionLocal() as s:
        rows = reports.attention(s, stale_days=7)
        got = [(r.printer.ip_address, r.reason) for r in rows]
        # Disabled printers and printers added under an hour ago are left out.
        assert got == [("10.0.0.10", reports.REASON_FAILED),
                       ("10.1.0.5", reports.REASON_STALE),
                       ("10.1.0.6", reports.REASON_PENDING)]
        assert rows[0].days_since_success == 3
        stale = [r.printer.ip_address for r in reports.attention(s, stale_days=30)]
        assert "10.1.0.5" not in stale
        assert [r.printer.ip_address for r in reports.attention(s, "HQ")] == ["10.0.0.10"]


def test_low_supplies(client):
    _seed()
    with db.SessionLocal() as s:
        rows = reports.low_supplies(s, threshold=20)
        assert [(r.printer.ip_address, r.supply.name, r.supply.percent) for r in rows] == [
            ("10.0.0.2", "Black toner", 5), ("10.1.0.5", "Toner", 18)]
        assert len(reports.low_supplies(s, threshold=10)) == 1
        assert len(reports.low_supplies(s, "DC", threshold=100)) == 1
        # Unknown levels are never listed.
        assert len(reports.low_supplies(s, threshold=100)) == 3


def test_page_usage(client):
    _seed()
    start, end = datetime(2026, 11, 1), datetime(2026, 12, 1)
    with db.SessionLocal() as s:
        usage = reports.page_usage(s, start, end)
        by_ip = {r.printer.ip_address: r for r in usage.rows}
        ok = by_ip["10.0.0.2"]
        # Baseline 1000 (last reading before start), +100, reset to 50 (skipped), +30.
        assert (ok.pages, ok.first_count, ok.last_count, ok.reset) == (130, 1000, 80, True)
        assert by_ip["10.1.0.5"].pages == 250
        assert by_ip["10.0.0.10"].pages is None and by_ip["10.0.0.10"].readings == 1
        assert by_ip["10.2.0.1"].readings == 0
        assert usage.total_pages == 380
        assert usage.by_site == [("DC", 250, 1), ("HQ", 130, 1)]
        assert usage.rows[0].printer.ip_address == "10.1.0.5"  # most pages first
        assert reports.page_usage(s, start, end, "HQ").total_pages == 130


def test_report_pages_and_csv(admin_client):
    _seed()
    page = admin_client.get("/reports")
    assert page.status_code == 200 and "Need attention" in page.text

    page = admin_client.get("/reports/inventory")
    assert "HP LaserJet M507" in page.text and "By site" in page.text
    assert "By site" not in admin_client.get("/reports/inventory?site=HQ").text

    page = admin_client.get("/reports/attention?days=7")
    assert "HQ-DEAD" in page.text and "DC-STALE" in page.text
    assert "Neither 631 nor 9100 answered" in page.text

    page = admin_client.get("/reports/supplies?percent=20")
    assert "Black toner" in page.text and "Drum" not in page.text

    page = admin_client.get("/reports/usage?start=2026-11-01&end=2026-11-30")
    assert "380" in page.text and "Not enough readings" in page.text

    resp = admin_client.get("/reports/usage.csv?start=2026-11-01&end=2026-11-30")
    assert resp.headers["content-type"].startswith("text/csv")
    rows = list(csv.DictReader(io.StringIO(resp.text)))
    assert {r["ip_address"]: r["pages"] for r in rows}["10.0.0.2"] == "130"

    rows = list(csv.DictReader(io.StringIO(
        admin_client.get("/reports/supplies.csv?percent=20").text)))
    assert [r["supply"] for r in rows] == ["Black toner", "Toner"]

    rows = list(csv.DictReader(io.StringIO(admin_client.get("/reports/attention.csv").text)))
    assert [r["reason"] for r in rows] == ["Failed", "Not reached recently", "Never scanned"]

    rows = list(csv.DictReader(io.StringIO(
        admin_client.get("/reports/inventory.csv?group=site").text)))
    assert rows[0]["site"] == "DC" and rows[0]["total"] == "3"

    # Bad input falls back to defaults instead of erroring.
    assert admin_client.get("/reports/usage?start=nonsense&end=2026-01-01").status_code == 200
    assert admin_client.get("/reports/supplies?percent=500").status_code == 200

    dash = admin_client.get("/")
    assert "Need attention" in dash.text


def test_viewer_can_see_reports(client):
    with db.SessionLocal() as s:
        s.add(User(username="viewer", password_hash=hash_password("viewer-password-1"),
                   role="viewer"))
        s.commit()
    login(client, "viewer", "viewer-password-1")
    for path in ("/reports", "/reports/inventory", "/reports/attention", "/reports/supplies",
                 "/reports/usage", "/reports/usage.csv"):
        assert client.get(path).status_code == 200, path


def test_reports_need_login(client):
    resp = client.get("/reports/supplies", follow_redirects=False)
    assert resp.status_code == 303 and "/login" in resp.headers["location"]
