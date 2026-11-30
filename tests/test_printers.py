import io

from sqlalchemy import select

from printscan.database import db
from printscan.ip_utils import normalise_ip, parse_printer_csv
from printscan.models import Printer

import pytest


def test_normalise_ip():
    assert normalise_ip(" 10.0.0.5 ") == "10.0.0.5"
    assert normalise_ip("10.0.1.255") == "10.0.1.255"
    for bad in ("", "10.0.0", "printer01", "0.0.0.0", "127.0.0.1", "224.0.0.1"):
        with pytest.raises(ValueError):
            normalise_ip(bad)


def test_add_printer_and_duplicate(admin_client):
    resp = admin_client.post("/printers/new", data={
        "csrf_token": admin_client.csrf, "ip_address": "10.1.2.3", "hostname": "PRN-01",
        "location": "Floor 1", "site": "HQ"}, follow_redirects=False)
    assert resp.status_code == 303
    detail = admin_client.get(resp.headers["location"])
    assert "PRN-01" in detail.text and "pending" in detail.text

    resp = admin_client.post("/printers/new", data={
        "csrf_token": admin_client.csrf, "ip_address": "10.1.2.3"})
    assert resp.status_code == 400 and "already in the inventory" in resp.text

    resp = admin_client.post("/printers/new", data={
        "csrf_token": admin_client.csrf, "ip_address": "not-an-ip"})
    assert resp.status_code == 400


def test_csv_parse_variants():
    r = parse_printer_csv(b"\xef\xbb\xbfIP,Hostname,Site\n10.0.0.1,a,HQ\n10.0.0.1,b,HQ\nbad,c,HQ\n")
    assert [row.ip_address for row in r.rows] == ["10.0.0.1"]
    assert r.rows[0].values == {"hostname": "a", "site": "HQ"}
    assert any("more than once" in e for e in r.errors)
    assert any("Line 4" in e for e in r.errors)

    r = parse_printer_csv(b"10.0.0.1\n10.0.0.2\n")
    assert [row.ip_address for row in r.rows] == ["10.0.0.1", "10.0.0.2"]

    r = parse_printer_csv(b"name,where\nx,y\n")
    assert r.errors and not r.rows


def test_csv_import(admin_client):
    admin_client.post("/printers/new", data={"csrf_token": admin_client.csrf,
                                             "ip_address": "10.0.0.1"})
    body = b"ip_address,hostname,location,site\n10.0.0.1,dup,,\n10.0.0.2,P2,Floor 2,HQ\n10.0.0.3,P3,,DC\nxx,,,\n"
    resp = admin_client.post("/printers/import", data={"csrf_token": admin_client.csrf},
                             files={"file": ("p.csv", io.BytesIO(body), "text/csv")})
    assert resp.status_code == 200
    assert "<strong>2</strong> added" in resp.text
    assert "<strong>1</strong> already" in resp.text
    with db.SessionLocal() as s:
        ips = sorted(s.scalars(select(Printer.ip_address)))
    assert ips == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]

    listing = admin_client.get("/printers?site=DC")
    assert "10.0.0.3" in listing.text and "10.0.0.2" not in listing.text


def test_export_csv_escapes_formulas(admin_client):
    admin_client.post("/printers/new", data={"csrf_token": admin_client.csrf,
                                             "ip_address": "10.0.0.9", "hostname": "=cmd()"})
    resp = admin_client.get("/printers/export.csv")
    assert resp.headers["content-type"].startswith("text/csv")
    assert "'=cmd()" in resp.text


def test_edit_and_delete(admin_client):
    resp = admin_client.post("/printers/new", data={"csrf_token": admin_client.csrf,
                                                    "ip_address": "10.0.0.20"},
                             follow_redirects=False)
    pid = resp.headers["location"].split("added=")[1]
    resp = admin_client.post(f"/printers/{pid}/edit", data={
        "csrf_token": admin_client.csrf, "ip_address": "10.0.0.21", "location": "Moved"},
        follow_redirects=False)
    assert resp.status_code == 303
    with db.SessionLocal() as s:
        p = s.get(Printer, int(pid))
        assert p.ip_address == "10.0.0.21" and p.location == "Moved" and p.enabled is False
    resp = admin_client.post(f"/printers/{pid}/delete", data={"csrf_token": admin_client.csrf},
                             follow_redirects=False)
    assert resp.status_code == 303
    assert admin_client.get(f"/printers/{pid}").status_code == 404


def test_ip_sort_key_is_numeric():
    from printscan.ip_utils import ip_sort_key
    ips = ["10.0.0.10", "10.0.0.2", "9.255.0.1", "10.0.1.1", "fe80::1"]
    assert sorted(ips, key=ip_sort_key) == ["9.255.0.1", "10.0.0.2", "10.0.0.10", "10.0.1.1", "fe80::1"]


def test_list_sorted_numerically_and_new_ip_highlighted(admin_client):
    for ip in ("10.0.0.10", "10.0.0.2", "10.0.0.100"):
        admin_client.post("/printers/new", data={"csrf_token": admin_client.csrf, "ip_address": ip})
    resp = admin_client.post("/printers/new", data={"csrf_token": admin_client.csrf,
                                                    "ip_address": "10.0.0.9"},
                             follow_redirects=False)
    assert resp.headers["location"].startswith("/printers?added=")
    html = admin_client.get(resp.headers["location"]).text
    order = [html.index(f">{ip}<") for ip in ("10.0.0.2", "10.0.0.9", "10.0.0.10", "10.0.0.100")]
    assert order == sorted(order)
    assert 'class="just-added"' in html and "10.0.0.9 added" in html

    export = admin_client.get("/printers/export.csv").text.splitlines()[1:]
    assert [line.split(",")[0] for line in export] == ["10.0.0.2", "10.0.0.9", "10.0.0.10", "10.0.0.100"]


def test_added_printer_opens_its_page(admin_client):
    from printscan.routers import printers as mod
    for i in range(1, 56):
        admin_client.post("/printers/new", data={"csrf_token": admin_client.csrf,
                                                 "ip_address": f"10.0.1.{i}"})
    resp = admin_client.post("/printers/new", data={"csrf_token": admin_client.csrf,
                                                    "ip_address": "10.0.2.1"},
                             follow_redirects=False)
    html = admin_client.get(resp.headers["location"]).text
    assert f"Page 2 of 2" in html and 'class="just-added"' in html
    assert mod.PAGE_SIZE == 50
