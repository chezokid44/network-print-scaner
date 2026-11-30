import asyncio
import time

import pytest
from sqlalchemy import select

from printscan.database import db
from printscan.ip_utils import parse_subnets, subnet_hosts
from printscan.models import Printer, Site, SiteDiscoveryRun
from printscan.scanner import discovery, probe
from printscan.scanner.probe import PortResult

from .conftest import csrf, login


def test_parse_subnets():
    nets, errors = parse_subnets("10.1.2.7/24\n10.1.1.0/24, 10.1.2.0/24\n10.9.9.9\n")
    assert nets == ["10.1.1.0/24", "10.1.2.0/24", "10.9.9.9/32"] and errors == []
    _, errors = parse_subnets("10.0.0.0/8\nnope\nfe80::/120")
    assert len(errors) == 3 and "too large" in errors[0]


def test_subnet_hosts_skip_network_and_broadcast():
    hosts = subnet_hosts(["10.0.0.0/30", "10.0.0.0/31", "10.0.0.5/32"])
    assert hosts == ["10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.5"]
    assert len(subnet_hosts(["192.168.1.0/24"])) == 254


def test_probe_and_sweep_against_local_listener():
    async def scenario():
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            open_res = await probe.probe_port("127.0.0.1", port, 1)
            found = await probe.sweep(["127.0.0.1", "127.0.0.2"], 1, 10, ports=(port,))
        closed = await probe.probe_port("127.0.0.1", port, 1)
        return open_res, closed, found

    open_res, closed, found = asyncio.run(scenario())
    assert open_res.open and open_res.detail == "open"
    assert not closed.open
    assert list(found) == ["127.0.0.1"]


def test_sweep_is_bounded_and_concurrent(monkeypatch):
    active = peak = 0

    async def fake_probe(ip, port, timeout):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.01)
        active -= 1
        return PortResult(ip, port, ip.endswith(".7") and port == 9100, "x", 10)

    monkeypatch.setattr(probe, "probe_port", fake_probe)
    start = time.monotonic()
    found = asyncio.run(probe.sweep(subnet_hosts(["10.0.0.0/24"]), 1, 64))
    assert peak == 64
    assert time.monotonic() - start < 2  # 508 probes of 10ms, 64 at a time
    assert list(found) == ["10.0.0.7"]
    assert found["10.0.0.7"][9100].open and not found["10.0.0.7"][631].open


def _site(admin_client, name="HQ", subnets="10.5.0.0/29"):
    resp = admin_client.post("/sites/new", data={"csrf_token": admin_client.csrf, "name": name,
                                                 "subnets": subnets}, follow_redirects=False)
    assert resp.status_code == 303, resp.text
    return int(resp.headers["location"].rsplit("/", 1)[1])


def test_sites_as_folders_with_status_dots(admin_client):
    sid = _site(admin_client)
    admin_client.post("/printers/new", data={"csrf_token": admin_client.csrf,
                                             "ip_address": "10.5.0.10", "site": "HQ"})
    admin_client.post("/printers/new", data={"csrf_token": admin_client.csrf,
                                             "ip_address": "10.5.0.2", "site": "HQ"})
    admin_client.post("/printers/new", data={"csrf_token": admin_client.csrf,
                                             "ip_address": "10.6.0.1", "site": "Depot"})
    admin_client.post("/printers/new", data={"csrf_token": admin_client.csrf,
                                             "ip_address": "10.7.0.1"})
    with db.SessionLocal() as s:
        s.scalar(select(Printer).where(Printer.ip_address == "10.5.0.10")).status = "failed"
        s.commit()

    folders = admin_client.get("/sites").text
    # A site typed on a printer becomes a folder too, and unassigned printers get one.
    assert ">HQ<" in folders and ">Depot<" in folders and "No site" in folders

    html = admin_client.get(f"/sites/{sid}").text
    assert html.index(">10.5.0.2<") < html.index(">10.5.0.10<")
    assert 'class="dot failed"' in html and 'class="dot pending"' in html
    assert "10.6.0.1" not in html and "Discover printers on subnets" in html
    assert "10.7.0.1" in admin_client.get("/sites/none").text


def test_site_validation_and_rename_moves_printers(admin_client):
    resp = admin_client.post("/sites/new", data={"csrf_token": admin_client.csrf,
                                                 "name": "Big", "subnets": "10.0.0.0/16"})
    assert resp.status_code == 400 and "too large" in resp.text
    sid = _site(admin_client)
    resp = admin_client.post("/sites/new", data={"csrf_token": admin_client.csrf, "name": "HQ"})
    assert resp.status_code == 400 and "already a site" in resp.text

    admin_client.post("/printers/new", data={"csrf_token": admin_client.csrf,
                                             "ip_address": "10.5.0.3", "site": "HQ"})
    resp = admin_client.post(f"/sites/{sid}/edit", data={
        "csrf_token": admin_client.csrf, "name": "Head office",
        "subnets": "10.5.0.0/24\n10.5.1.0/24"}, follow_redirects=False)
    assert resp.status_code == 303
    with db.SessionLocal() as s:
        assert s.scalar(select(Printer.site)) == "Head office"
        assert s.get(Site, sid).subnet_list() == ["10.5.0.0/24", "10.5.1.0/24"]

    admin_client.post(f"/sites/{sid}/delete", data={"csrf_token": admin_client.csrf})
    with db.SessionLocal() as s:
        assert s.scalar(select(Printer.site)) is None and s.get(Site, sid) is None


def test_discovery_adds_printers_under_site(admin_client, monkeypatch):
    sid = _site(admin_client, subnets="10.5.0.0/29")
    admin_client.post("/printers/new", data={"csrf_token": admin_client.csrf,
                                             "ip_address": "10.5.0.3"})          # no site yet
    admin_client.post("/printers/new", data={"csrf_token": admin_client.csrf,
                                             "ip_address": "10.5.0.4", "site": "Other"})

    seen = {}

    async def fake_sweep(ips, timeout, concurrency, ports=probe.PRINTER_PORTS):
        seen.update(ips=ips, timeout=timeout, concurrency=concurrency)
        answer = {"10.5.0.1": (631, 9100), "10.5.0.3": (9100,), "10.5.0.4": (631,),
                  "10.5.0.6": (9100,)}
        return {ip: {p: PortResult(ip, p, p in open_, "open" if p in open_ else "refused", 5)
                     for p in ports}
                for ip, open_ in answer.items()}

    monkeypatch.setattr(discovery, "sweep", fake_sweep)
    monkeypatch.setattr(discovery, "launcher", discovery.run_discovery)  # run inline

    resp = admin_client.post(f"/sites/{sid}/discover", data={"csrf_token": admin_client.csrf},
                             follow_redirects=False)
    assert resp.status_code == 303
    assert seen["ips"] == [f"10.5.0.{i}" for i in range(1, 7)]
    assert seen["timeout"] == 1 and seen["concurrency"] == 256

    with db.SessionLocal() as s:
        by_ip = {p.ip_address: p for p in s.scalars(select(Printer))}
        run = s.scalar(select(SiteDiscoveryRun))
    assert by_ip["10.5.0.1"].site == "HQ" and by_ip["10.5.0.1"].status == "pending"
    assert by_ip["10.5.0.1"].ipp_ok and by_ip["10.5.0.1"].port_9100_ok
    assert by_ip["10.5.0.6"].ipp_ok is False and by_ip["10.5.0.6"].port_9100_ok
    assert by_ip["10.5.0.3"].site == "HQ"       # unassigned printer moved in
    assert by_ip["10.5.0.4"].site == "Other"    # left where it was
    assert run.status == "done" and run.found == 4 and run.added == 2
    assert "10.5.0.4 (Other)" in run.message

    html = admin_client.get(f"/sites/{sid}").text
    assert "Discovery history" in html and "10.5.0.6" in html


def test_discovery_needs_subnets_and_one_at_a_time(admin_client, monkeypatch):
    sid = _site(admin_client, subnets="")
    admin_client.post(f"/sites/{sid}/discover", data={"csrf_token": admin_client.csrf})
    with db.SessionLocal() as s:
        assert s.scalar(select(SiteDiscoveryRun)) is None

    started = []
    monkeypatch.setattr(discovery, "launcher", started.append)
    sid2 = _site(admin_client, name="Depot", subnets="10.8.0.0/30")
    admin_client.post(f"/sites/{sid2}/discover", data={"csrf_token": admin_client.csrf})
    html = admin_client.post(f"/sites/{sid2}/discover",
                             data={"csrf_token": admin_client.csrf}).text
    assert len(started) == 1 and "already running" in html
    assert 'http-equiv="refresh"' in html


@pytest.mark.parametrize("role", ["engineer", "viewer"])
def test_only_admins_manage_sites_and_discover(admin_client, role):
    sid = _site(admin_client)
    admin_client.post("/admin/users/new", data={
        "csrf_token": admin_client.csrf, "username": "u1", "role": role,
        "password": "user-password-1"})
    admin_client.post("/logout", data={"csrf_token": admin_client.csrf})
    login(admin_client, "u1", "user-password-1")
    token = csrf(admin_client, "/account")

    assert admin_client.get("/sites").status_code == 200
    html = admin_client.get(f"/sites/{sid}").text
    assert "Discover printers" not in html and "Edit site" not in html
    assert admin_client.post(f"/sites/{sid}/discover",
                             data={"csrf_token": token}).status_code == 403
    assert admin_client.get("/sites/new").status_code == 403
    assert admin_client.post(f"/sites/{sid}/delete",
                             data={"csrf_token": token}).status_code == 403
