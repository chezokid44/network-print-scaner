from sqlalchemy import select

from printscan.config import load_config
from printscan.database import db
from printscan.models import AppSetting, Manufacturer, ScanJob
from printscan.security import SecretBox


def _hp(session):
    return session.scalar(select(Manufacturer).where(Manufacturer.name == "HP"))


def test_manufacturer_snmp_v3_secrets_encrypted(admin_client):
    with db.SessionLocal() as s:
        mid = _hp(s).id
    form = {"csrf_token": admin_client.csrf, "name": "HP", "match_patterns": "hp, laserjet",
            "snmp_v3_enabled": "1", "snmp_v3_username": "scanner",
            "snmp_v3_security_level": "authPriv", "snmp_v3_auth_protocol": "SHA256",
            "snmp_v3_priv_protocol": "AES128", "snmp_v3_auth_key": "auth-secret-1",
            "snmp_v3_priv_key": "priv-secret-1", "snmp_v2_community": "hp-community"}
    resp = admin_client.post(f"/admin/manufacturers/{mid}", data=form, follow_redirects=False)
    assert resp.status_code == 303, resp.text

    box = SecretBox(load_config().encryption_key)
    with db.SessionLocal() as s:
        m = _hp(s)
        assert m.snmp_v3_auth_key_enc != "auth-secret-1"
        assert box.decrypt(m.snmp_v3_auth_key_enc) == "auth-secret-1"
        assert box.decrypt(m.snmp_v3_priv_key_enc) == "priv-secret-1"
        assert box.decrypt(m.snmp_v2_community_enc) == "hp-community"

    page = admin_client.get(f"/admin/manufacturers/{mid}").text
    assert "auth-secret-1" not in page and "Saved, leave blank to keep" in page

    # Blank keeps existing secrets.
    form.update(snmp_v3_auth_key="", snmp_v3_priv_key="", snmp_v2_community="")
    admin_client.post(f"/admin/manufacturers/{mid}", data=form)
    with db.SessionLocal() as s:
        assert box.decrypt(_hp(s).snmp_v3_auth_key_enc) == "auth-secret-1"


def test_v3_requires_keys(admin_client):
    resp = admin_client.post("/admin/manufacturers/new", data={
        "csrf_token": admin_client.csrf, "name": "Acme", "snmp_v3_enabled": "1",
        "snmp_v3_username": "u", "snmp_v3_security_level": "authPriv",
        "snmp_v3_auth_protocol": "SHA", "snmp_v3_priv_protocol": "AES128"})
    assert resp.status_code == 400 and "auth password is required" in resp.text


def test_global_snmp_settings(admin_client):
    resp = admin_client.post("/admin/snmp", data={
        "csrf_token": admin_client.csrf, "snmp_v2_community": "estate-ro",
        "snmp_timeout_seconds": "3", "snmp_retries": "1", "ping_timeout_seconds": "1",
        "port_timeout_seconds": "2", "scan_concurrency": "40"}, follow_redirects=False)
    assert resp.status_code == 303
    box = SecretBox(load_config().encryption_key)
    with db.SessionLocal() as s:
        settings = {r.key: r.value for r in s.scalars(select(AppSetting))}
    assert box.decrypt(settings["snmp_v2_community"]) == "estate-ro"
    assert settings["snmp_timeout_seconds"] == "3"
    assert "estate-ro" not in admin_client.get("/admin/snmp").text


def test_schedules(admin_client):
    with db.SessionLocal() as s:
        jobs = {j.key: j.id for j in s.scalars(select(ScanJob))}
    assert set(jobs) == {"reachability", "inventory", "supplies", "counters"}
    data = {"csrf_token": admin_client.csrf}
    for key, jid in jobs.items():
        data[f"interval_{jid}"] = "30" if key == "reachability" else "1440"
        if key != "counters":
            data[f"enabled_{jid}"] = "1"
    resp = admin_client.post("/admin/schedules", data=data, follow_redirects=False)
    assert resp.status_code == 303
    with db.SessionLocal() as s:
        by_key = {j.key: j for j in s.scalars(select(ScanJob))}
    assert by_key["reachability"].interval_minutes == 30
    assert by_key["counters"].enabled is False

    data[f"interval_{jobs['supplies']}"] = "1"
    assert admin_client.post("/admin/schedules", data=data).status_code == 400
