"""The per-printer scan, in the order the estate needs.

1. **Ping.** Logged either way; a failed ping never stops the scan because
   many printers ignore ping.
2. **IPP (631) and raw print (9100).** If neither port answers, the printer is
   marked *failed* with the reasons and the scan stops there.
3. **Identify and query.** Read the make over IPP and match it to a
   manufacturer, try **SNMP v3** with that manufacturer's settings, fall back
   to **SNMP v2c** (the manufacturer's community, else the global one) and if
   both fail keep what IPP provided.

Each scheduled job (``scan_jobs``) runs some or all of this:

* ``inventory``: the whole sequence above, saving everything.
* ``reachability``: steps 1 and 2 only. A printer that is still pending, or
  was failed, gets the whole sequence instead so it gets a real status as soon
  as it can be reached; that is how a newly added IP is picked up on the next
  scheduled run.
* ``supplies`` and ``counters``: steps 2 and 3 (no ping), with SNMP reading
  only what that job needs. They never change a printer's status.

This module does no database work. ``scan_printer`` takes plain data and a
``Tools`` object (the network calls) so tests can swap in fakes; the engine
(``engine.py``) loads printers and settings and saves the ``ScanOutcome``.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

from ..models import (
    JOB_COUNTERS,
    JOB_INVENTORY,
    JOB_REACHABILITY,
    JOB_SUPPLIES,
    STATUS_FAILED,
    STATUS_ONLINE,
    STATUS_PARTIAL,
    STATUS_PENDING,
    STEP_IPP_DETAILS,
    STEP_IPP_PORT,
    STEP_MANUFACTURER,
    STEP_PING,
    STEP_RAW_PORT,
    STEP_SNMP_V2,
    STEP_SNMP_V3,
)
from . import ipp as ipp_mod
from . import ping as ping_mod
from . import probe
from . import snmp as snmp_mod


@dataclass
class MakeProfile:
    """A manufacturer with its decrypted SNMP settings."""
    id: int
    name: str
    patterns: list[str]
    v3: snmp_mod.V3Credentials | None = None
    v2_community: str | None = None


@dataclass
class ScanSettings:
    ping_timeout: float = 1
    port_timeout: float = 2
    ipp_timeout: float = 5
    snmp_timeout: float = 2
    snmp_retries: int = 1
    v2_community: str | None = None
    makes: list[MakeProfile] = field(default_factory=list)

    def make_by_id(self, make_id: int | None) -> MakeProfile | None:
        return next((m for m in self.makes if m.id == make_id), None)


@dataclass
class ScanTarget:
    printer_id: int
    ip: str
    known_manufacturer_id: int | None = None
    status: str | None = None          # the printer's status before this scan


@dataclass
class StepOutcome:
    step: str
    success: bool
    detail: str
    duration_ms: int | None = None


@dataclass
class Supply:
    name: str
    percent: int | None
    supply_type: str | None = None
    colour: str | None = None
    level: int | None = None
    max_capacity: int | None = None


@dataclass
class ScanOutcome:
    printer_id: int
    ip: str
    job: str = JOB_INVENTORY           # what was scanned, so the engine saves only that
    status: str = STATUS_FAILED
    status_detail: str = ""
    steps: list[StepOutcome] = field(default_factory=list)
    ping_ok: bool | None = None
    ipp_ok: bool | None = None
    port_9100_ok: bool | None = None
    manufacturer_id: int | None = None
    snmp_version: str | None = None
    # Inventory fields; None means "not learned this time" and keeps the old value.
    make_and_model: str | None = None
    model: str | None = None
    serial_number: str | None = None
    mac_address: str | None = None
    firmware: str | None = None
    sys_name: str | None = None
    sys_location: str | None = None
    page_count: int | None = None
    supplies: list[Supply] | None = None

    def add(self, step: str, success: bool, detail: str, duration_ms: int | None = None) -> None:
        self.steps.append(StepOutcome(step, success, detail, duration_ms))


class Tools:
    """The network calls the scan makes. Tests replace these."""

    async def ping(self, ip: str, timeout: float) -> ping_mod.PingResult:
        return await ping_mod.ping(ip, timeout)

    async def ports(self, ip: str, timeout: float) -> dict[int, probe.PortResult]:
        return await probe.probe_printer_ports(ip, timeout)

    async def ipp(self, ip: str, timeout: float) -> ipp_mod.IppInfo:
        return await ipp_mod.get_printer_attributes(ip, timeout)

    async def snmp(self, ip: str, auth, timeout: float, retries: int,
                   what: str = snmp_mod.READ_ALL) -> snmp_mod.SnmpInfo:
        return await snmp_mod.query(ip, auth, timeout, retries, what=what)


def match_make(text: str | None, makes: list[MakeProfile]) -> MakeProfile | None:
    """The manufacturer whose pattern appears first in ``text``, matching whole
    words so that "hp" does not match "Sharp"."""
    if not text:
        return None
    lowered = text.lower()
    best: tuple[int, int, MakeProfile] | None = None
    for make in makes:
        for pattern in make.patterns:
            m = re.search(r"(?<![a-z0-9])" + re.escape(pattern) + r"(?![a-z0-9])", lowered)
            if m and (best is None or (m.start(), -len(pattern)) < best[:2]):
                best = (m.start(), -len(pattern), make)
    return best[2] if best else None


def _ms(start: float) -> int:
    return int((time.monotonic() - start) * 1000)


# What SNMP reads for each job.
SNMP_READS = {JOB_INVENTORY: snmp_mod.READ_ALL, JOB_SUPPLIES: snmp_mod.READ_SUPPLIES,
              JOB_COUNTERS: snmp_mod.READ_COUNTERS}


async def scan_printer(target: ScanTarget, settings: ScanSettings,
                       tools: Tools | None = None, job: str = JOB_INVENTORY) -> ScanOutcome:
    tools = tools or Tools()
    if job == JOB_REACHABILITY and target.status in (None, STATUS_PENDING, STATUS_FAILED):
        job = JOB_INVENTORY  # new or failed printer: give it the whole scan
    out = ScanOutcome(printer_id=target.printer_id, ip=target.ip, job=job)
    ip = target.ip

    # 1. Ping: record it, never stop on it. The supply and counter jobs skip
    # it: they only run for printers that were reachable last time.
    ping = None
    if job in (JOB_INVENTORY, JOB_REACHABILITY):
        ping = await tools.ping(ip, settings.ping_timeout)
        out.ping_ok = ping.ok
        out.add(STEP_PING, ping.ok, ping.detail if ping.ok
                else f"{ping.detail}; carrying on to the IPP/9100 check", ping.duration_ms)

    # 2. IPP (631) and raw print (9100).
    ports = await tools.ports(ip, settings.port_timeout)
    ipp_port = ports.get(probe.IPP_PORT)
    raw_port = ports.get(probe.RAW_PRINT_PORT)
    out.ipp_ok = bool(ipp_port and ipp_port.open)
    out.port_9100_ok = bool(raw_port and raw_port.open)
    for step, result in ((STEP_IPP_PORT, ipp_port), (STEP_RAW_PORT, raw_port)):
        if result is not None:
            out.add(step, result.open, result.detail, result.duration_ms)
    if not out.ipp_ok and not out.port_9100_ok:
        out.status = STATUS_FAILED
        out.status_detail = (
            f"No answer on IPP (631): {ipp_port.detail if ipp_port else 'not checked'}; "
            f"port 9100: {raw_port.detail if raw_port else 'not checked'}."
            + (f" Ping: {ping.detail}." if ping else ""))
        return out
    if job == JOB_REACHABILITY:
        out.status = target.status  # reachable: keep the status the last inventory set
        return out

    # 3a. Manufacturer from IPP.
    ipp_info: ipp_mod.IppInfo | None = None
    ipp_problem = None
    make: MakeProfile | None = None
    start = time.monotonic()
    if out.ipp_ok:
        try:
            ipp_info = await tools.ipp(ip, settings.ipp_timeout)
        except ipp_mod.IppError as exc:
            ipp_problem = str(exc)
        except Exception as exc:  # anything odd from a printer's web server
            ipp_problem = f"IPP request failed: {exc.__class__.__name__}: {exc}"
    else:
        ipp_problem = "IPP port 631 is closed, so the make can't be read over IPP"
    if ipp_info is not None:
        text = " ".join(filter(None, (ipp_info.make_and_model, ipp_info.manufacturer_hint)))
        make = match_make(text, settings.makes)
        if make:
            out.add(STEP_MANUFACTURER, True, f"{make.name} (IPP reports "
                    f"\"{ipp_info.make_and_model or ipp_info.manufacturer_hint}\")", _ms(start))
        else:
            out.add(STEP_MANUFACTURER, False,
                    f"IPP reports \"{text or 'no make or model'}\", which matches no manufacturer "
                    "pattern (add one under Manufacturers & SNMP)", _ms(start))
    else:
        known = settings.make_by_id(target.known_manufacturer_id)
        if known:
            make = known
            out.add(STEP_MANUFACTURER, False,
                    f"{ipp_problem}; using {known.name} from the last scan", _ms(start))
        else:
            out.add(STEP_MANUFACTURER, False, f"{ipp_problem}; make unknown", _ms(start))
    if make:
        out.manufacturer_id = make.id

    # 3b. SNMP v3 with the make's settings.
    snmp_info: snmp_mod.SnmpInfo | None = None
    if make is None:
        out.add(STEP_SNMP_V3, False, "Skipped: manufacturer unknown, so no SNMP v3 settings to use")
    elif make.v3 is None:
        out.add(STEP_SNMP_V3, False, f"Skipped: SNMP v3 is not set up for {make.name}")
    else:
        snmp_info = await _try_snmp(out, tools, ip, make.v3, settings, STEP_SNMP_V3,
                                    SNMP_READS[job])

    # 3c. SNMP v2c fallback.
    if snmp_info is None:
        community = (make.v2_community if make and make.v2_community else settings.v2_community)
        if not community:
            out.add(STEP_SNMP_V2, False, "Skipped: no SNMP v2c community is set")
        else:
            snmp_info = await _try_snmp(out, tools, ip, community, settings, STEP_SNMP_V2,
                                        SNMP_READS[job])
            if snmp_info and make is None:
                make = match_make(snmp_info.sys_descr, settings.makes)
                if make:
                    out.manufacturer_id = make.id

    if ipp_info is not None:
        _merge_ipp(out, ipp_info)
    if snmp_info is not None:
        _merge_snmp(out, snmp_info)
        out.status = STATUS_ONLINE
        out.snmp_version = snmp_info.version
        out.status_detail = ""
        return out

    # 3d. Both SNMP versions failed: keep what IPP gave.
    out.status = STATUS_PARTIAL
    if ipp_info is not None:
        out.add(STEP_IPP_DETAILS, True, f"Collected from IPP: {ipp_info.summary()}")
        out.status_detail = ("SNMP v3 and v2c both failed; details below come from IPP only. "
                             f"{_snmp_reasons(out)}")
    else:
        out.add(STEP_IPP_DETAILS, False, ipp_problem or "No IPP details")
        open_ports = [p for p, ok in (("IPP 631", out.ipp_ok), ("9100", out.port_9100_ok)) if ok]
        out.status_detail = (f"Reachable on {' and '.join(open_ports)}, but SNMP v3 and v2c "
                             f"failed and IPP gave no details. {_snmp_reasons(out)}")
    return out


async def _try_snmp(out: ScanOutcome, tools: Tools, ip: str, auth, settings: ScanSettings,
                    step: str, what: str) -> snmp_mod.SnmpInfo | None:
    start = time.monotonic()
    try:
        if what == snmp_mod.READ_ALL:  # keeps simple fakes (no "what") working
            info = await tools.snmp(ip, auth, settings.snmp_timeout, settings.snmp_retries)
        else:
            info = await tools.snmp(ip, auth, settings.snmp_timeout, settings.snmp_retries,
                                    what=what)
    except snmp_mod.SnmpError as exc:
        out.add(step, False, str(exc), _ms(start))
        return None
    except Exception as exc:
        out.add(step, False, f"SNMP failed: {exc.__class__.__name__}: {exc}", _ms(start))
        return None
    out.add(step, True, f"Read {info.summary()}", _ms(start))
    return info


def _snmp_reasons(out: ScanOutcome) -> str:
    labels = {STEP_SNMP_V3: "SNMP v3", STEP_SNMP_V2: "SNMP v2c"}
    reasons = [f"{labels[s.step]}: {s.detail}" for s in out.steps if s.step in labels]
    return " ".join(r if r.endswith(".") else r + "." for r in reasons)


def _merge_ipp(out: ScanOutcome, info: ipp_mod.IppInfo) -> None:
    out.make_and_model = info.make_and_model or out.make_and_model
    out.serial_number = info.serial_number or out.serial_number
    out.firmware = info.firmware or out.firmware
    out.sys_location = info.location or out.sys_location
    if info.page_count is not None:
        out.page_count = info.page_count
    if info.supplies:
        out.supplies = [Supply(name=s.name, percent=s.percent, supply_type=s.supply_type,
                               colour=s.colour) for s in info.supplies]


def _merge_snmp(out: ScanOutcome, info: snmp_mod.SnmpInfo) -> None:
    """SNMP wins over IPP where both have a value."""
    out.model = info.model or out.model
    if not out.make_and_model:
        out.make_and_model = info.model or info.sys_descr
    out.serial_number = info.serial_number or out.serial_number
    out.firmware = info.firmware or out.firmware
    out.mac_address = info.mac_address or out.mac_address
    out.sys_name = info.sys_name or out.sys_name
    out.sys_location = info.sys_location or out.sys_location
    if info.page_count is not None:
        out.page_count = info.page_count
    if info.supplies:
        out.supplies = [Supply(name=s.name, percent=s.percent, supply_type=s.supply_type,
                               colour=s.colour, level=s.level, max_capacity=s.max_capacity)
                        for s in info.supplies]
