"""The per-printer scan order, with the network calls faked."""

import asyncio

from printscan.models import STATUS_FAILED, STATUS_ONLINE, STATUS_PARTIAL
from printscan.scanner import ipp, snmp
from printscan.scanner.pipeline import (
    MakeProfile,
    ScanSettings,
    ScanTarget,
    Tools,
    match_make,
    scan_printer,
)
from printscan.scanner.ping import PingResult, ping_command, reply_ok
from printscan.scanner.probe import IPP_PORT, RAW_PRINT_PORT, PortResult

V3 = snmp.V3Credentials("hpuser", "authPriv", "SHA", "authpass123", "AES128", "privpass123")
HP = MakeProfile(1, "HP", ["hp", "hewlett-packard", "laserjet"], v3=V3)
SHARP = MakeProfile(2, "Sharp", ["sharp"])
KYOCERA = MakeProfile(3, "Kyocera", ["kyocera", "ecosys"], v2_community="kyo-community")


class FakeTools(Tools):
    def __init__(self, ping=True, ipp_open=True, raw_open=True, ipp_info="HP LaserJet M507",
                 snmp_ok=("v3", "v2c")):
        self.ping_ok, self.ipp_open, self.raw_open = ping, ipp_open, raw_open
        self.ipp_info, self.snmp_ok = ipp_info, snmp_ok
        self.calls = []

    async def ping(self, ip, timeout):
        self.calls.append("ping")
        return PingResult(self.ping_ok, "reply in 1 ms" if self.ping_ok else "no reply within 1s", 1)

    async def ports(self, ip, timeout):
        self.calls.append("ports")
        return {
            IPP_PORT: PortResult(ip, IPP_PORT, self.ipp_open,
                                 "open" if self.ipp_open else "connection refused", 2),
            RAW_PRINT_PORT: PortResult(ip, RAW_PRINT_PORT, self.raw_open,
                                       "open" if self.raw_open else "no answer within 2s", 2),
        }

    async def ipp(self, ip, timeout):
        self.calls.append("ipp")
        if self.ipp_info is None:
            raise ipp.IppError("IPP gave no printer attributes (http /ipp/print: HTTP 404)")
        return ipp.IppInfo(url="http://x/ipp/print", make_and_model=self.ipp_info,
                           serial_number="IPP-SERIAL", firmware="1.0",
                           supplies=[ipp.IppSupply("Black Toner", 40, "toner-cartridge", "black")])

    async def snmp(self, ip, auth, timeout, retries):
        version = "v3" if isinstance(auth, snmp.V3Credentials) else "v2c"
        self.calls.append(f"snmp_{version}:{auth.username if version == 'v3' else auth}")
        if version not in self.snmp_ok:
            raise snmp.SnmpError(f"no SNMP {version} reply")
        return snmp.SnmpInfo(version=version, sys_descr="HP ETHERNET MULTI-ENVIRONMENT",
                             sys_name="NPI123", model="HP LaserJet M507", serial_number="SNMP-SERIAL",
                             mac_address="AA:BB:CC:DD:EE:FF", page_count=1234,
                             supplies=[snmp.SnmpSupply("Black Cartridge", "toner", 50, 100, 50,
                                                       "black")])


def run(tools, settings=None, known=None):
    settings = settings or ScanSettings(v2_community="public", makes=[HP, SHARP, KYOCERA])
    return asyncio.run(scan_printer(ScanTarget(7, "10.0.0.7", known), settings, tools))


def steps(out):
    return [(s.step, s.success) for s in out.steps]


def test_no_ports_marks_failed_with_details():
    tools = FakeTools(ping=False, ipp_open=False, raw_open=False)
    out = run(tools)
    assert out.status == STATUS_FAILED
    assert "connection refused" in out.status_detail and "no answer within 2s" in out.status_detail
    assert "Ping: no reply" in out.status_detail
    assert steps(out) == [("ping", False), ("ipp_port", False), ("port_9100", False)]
    assert tools.calls == ["ping", "ports"]


def test_failed_ping_does_not_stop_the_scan():
    out = run(FakeTools(ping=False))
    assert out.ping_ok is False
    assert "carrying on" in out.steps[0].detail
    assert out.status == STATUS_ONLINE


def test_ipp_make_then_snmp_v3():
    tools = FakeTools()
    out = run(tools)
    assert tools.calls == ["ping", "ports", "ipp", "snmp_v3:hpuser"]
    assert out.status == STATUS_ONLINE and out.snmp_version == "v3"
    assert out.manufacturer_id == HP.id
    assert steps(out) == [("ping", True), ("ipp_port", True), ("port_9100", True),
                          ("manufacturer", True), ("snmp_v3", True)]
    # SNMP values win over IPP ones; IPP fills gaps.
    assert out.serial_number == "SNMP-SERIAL"
    assert out.firmware == "1.0"
    assert out.mac_address == "AA:BB:CC:DD:EE:FF"
    assert out.page_count == 1234
    assert [s.name for s in out.supplies] == ["Black Cartridge"]


def test_v3_failure_falls_back_to_v2c():
    tools = FakeTools(snmp_ok=("v2c",))
    out = run(tools)
    assert tools.calls[-2:] == ["snmp_v3:hpuser", "snmp_v2c:public"]
    assert out.status == STATUS_ONLINE and out.snmp_version == "v2c"
    assert ("snmp_v3", False) in steps(out) and ("snmp_v2", True) in steps(out)


def test_make_community_overrides_global():
    tools = FakeTools(ipp_info="KYOCERA ECOSYS P3155dn", snmp_ok=("v2c",))
    out = run(tools)
    assert tools.calls[-1] == "snmp_v2c:kyo-community"
    assert "not set up for Kyocera" in out.steps[4].detail
    assert out.manufacturer_id == KYOCERA.id


def test_both_snmp_fail_keeps_ipp_details_as_partial():
    tools = FakeTools(snmp_ok=())
    out = run(tools)
    assert out.status == STATUS_PARTIAL
    assert out.steps[-1].step == "ipp_details" and out.steps[-1].success
    assert out.serial_number == "IPP-SERIAL"
    assert [s.name for s in out.supplies] == ["Black Toner"]
    assert "SNMP v3: no SNMP v3 reply" in out.status_detail
    assert "SNMP v2c: no SNMP v2c reply" in out.status_detail
    assert out.snmp_version is None


def test_only_9100_open_and_no_snmp():
    tools = FakeTools(ipp_open=False, snmp_ok=())
    out = run(tools)
    assert "ipp" not in tools.calls
    assert out.status == STATUS_PARTIAL
    assert "Reachable on 9100" in out.status_detail
    assert steps(out)[-1] == ("ipp_details", False)
    assert ("snmp_v3", False) in steps(out)
    assert "manufacturer unknown" in out.steps[4].detail


def test_unknown_make_uses_last_known_manufacturer_for_v3():
    tools = FakeTools(ipp_open=False)
    out = run(tools, known=HP.id)
    assert "snmp_v3:hpuser" in tools.calls
    assert "using HP from the last scan" in out.steps[3].detail
    assert out.snmp_version == "v3"


def test_v2c_sysdescr_identifies_make_when_ipp_could_not():
    tools = FakeTools(ipp_open=False, snmp_ok=("v2c",))
    out = run(tools)
    assert out.manufacturer_id == HP.id
    assert out.make_and_model == "HP LaserJet M507"


def test_no_community_is_reported_as_skipped():
    tools = FakeTools(snmp_ok=())
    out = run(tools, settings=ScanSettings(makes=[HP]))
    assert out.steps[5].detail == "Skipped: no SNMP v2c community is set"


def test_ipp_error_is_recorded_on_manufacturer_step():
    tools = FakeTools(ipp_info=None, snmp_ok=())
    out = run(tools)
    assert out.steps[3].step == "manufacturer" and not out.steps[3].success
    assert "HTTP 404" in out.steps[3].detail
    assert out.status == STATUS_PARTIAL


def test_match_make_uses_whole_words_and_earliest_match():
    makes = [HP, SHARP, KYOCERA]
    assert match_make("SHARP MX-3071", makes) is SHARP          # not HP via "sHarP"
    assert match_make("Hewlett-Packard LaserJet 400", makes) is HP
    assert match_make("Generic PCL printer", makes) is None
    assert match_make(None, makes) is None


def test_ping_command_per_platform():
    assert ping_command("ping", "10.0.0.1", 1, "win32") == ["ping", "-n", "1", "-w", "1000", "10.0.0.1"]
    assert ping_command("ping", "10.0.0.1", 1.5, "linux") == ["ping", "-c", "1", "-W", "2", "10.0.0.1"]
    assert ping_command("ping", "10.0.0.1", 1, "darwin") == ["ping", "-c", "1", "-W", "1000", "10.0.0.1"]
    assert reply_ok(0, "Reply from 10.0.0.9: Destination host unreachable.", "win32") is False
    assert reply_ok(0, "Reply from 10.0.0.1: bytes=32 time<1ms TTL=64", "win32") is True
    assert reply_ok(1, "", "linux") is False


def test_supply_percent():
    assert snmp.supply_percent(50, 200) == 25
    assert snmp.supply_percent(-3, 100) is None
    assert snmp.supply_percent(10, -2) is None


def test_snmp_timeout_is_reported():
    async def go():
        return await snmp.query("127.0.0.1", "public", 0.5, 0, port=9)  # nothing listens
    try:
        asyncio.run(go())
    except snmp.SnmpError as exc:
        assert "no SNMP v2c reply" in str(exc)
    else:
        raise AssertionError("expected SnmpError")
