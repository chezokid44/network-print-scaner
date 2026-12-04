"""SNMP queries for printer inventory (pysnmp, asyncio).

``query`` reads the system group, model, serial, firmware, MAC address, page
count and supply levels using standard MIBs (SNMPv2-MIB, HOST-RESOURCES-MIB,
Printer-MIB, ENTITY-MIB, IF-MIB) so it works across makes. It raises
``SnmpError`` with a readable reason (timeout, unknown user, wrong password,
...) when the agent will not answer with the given credentials.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    Udp6TransportTarget,
    UsmUserData,
    get_cmd,
    walk_cmd,
)
from pysnmp.hlapi.v3arch.asyncio import auth as _auth
from pysnmp.proto.rfc1905 import EndOfMibView, NoSuchInstance, NoSuchObject

AUTH_PROTOCOLS = {
    "MD5": _auth.USM_AUTH_HMAC96_MD5,
    "SHA": _auth.USM_AUTH_HMAC96_SHA,
    "SHA224": _auth.USM_AUTH_HMAC128_SHA224,
    "SHA256": _auth.USM_AUTH_HMAC192_SHA256,
    "SHA384": _auth.USM_AUTH_HMAC256_SHA384,
    "SHA512": _auth.USM_AUTH_HMAC384_SHA512,
}
PRIV_PROTOCOLS = {
    "DES": _auth.USM_PRIV_CBC56_DES,
    "3DES": _auth.USM_PRIV_CBC168_3DES,
    "AES128": _auth.USM_PRIV_CFB128_AES,
    "AES192": _auth.USM_PRIV_CFB192_AES,
    "AES256": _auth.USM_PRIV_CFB256_AES,
}

SYS_DESCR = "1.3.6.1.2.1.1.1.0"
SYS_NAME = "1.3.6.1.2.1.1.5.0"
SYS_LOCATION = "1.3.6.1.2.1.1.6.0"
HR_DEVICE_DESCR = "1.3.6.1.2.1.25.3.2.1.3.1"
PRT_SERIAL = "1.3.6.1.2.1.43.5.1.1.17.1"
PRT_LIFE_COUNT = "1.3.6.1.2.1.43.10.2.1.4.1.1"
ENT_FIRMWARE = "1.3.6.1.2.1.47.1.1.1.1.9.1"
ENT_SERIAL = "1.3.6.1.2.1.47.1.1.1.1.11.1"
ENT_MODEL = "1.3.6.1.2.1.47.1.1.1.1.13.1"
SCALARS = (SYS_DESCR, SYS_NAME, SYS_LOCATION, HR_DEVICE_DESCR, PRT_SERIAL, PRT_LIFE_COUNT,
           ENT_FIRMWARE, ENT_SERIAL, ENT_MODEL)

IF_PHYS_ADDRESS = "1.3.6.1.2.1.2.2.1.6"
SUPPLY_TYPE = "1.3.6.1.2.1.43.11.1.1.5"
SUPPLY_DESCR = "1.3.6.1.2.1.43.11.1.1.6"
SUPPLY_MAX = "1.3.6.1.2.1.43.11.1.1.8"
SUPPLY_LEVEL = "1.3.6.1.2.1.43.11.1.1.9"

# Printer-MIB PrtMarkerSuppliesTypeTC (the common ones)
SUPPLY_TYPES = {3: "toner", 4: "waste toner", 5: "ink", 6: "ink", 7: "waste ink", 8: "opc",
                9: "drum", 10: "developer", 12: "fuser oil", 15: "fuser", 20: "transfer unit",
                21: "toner", 22: "fuser"}


# What ``query`` reads beyond the system group, model, serial and page count.
READ_ALL = "all"            # plus MAC address and supply levels
READ_SUPPLIES = "supplies"  # plus supply levels
READ_COUNTERS = "counters"  # nothing more


class SnmpError(Exception):
    pass


@dataclass
class V3Credentials:
    username: str
    security_level: str = "authPriv"          # noAuthNoPriv, authNoPriv, authPriv
    auth_protocol: str | None = "SHA"
    auth_key: str | None = None
    priv_protocol: str | None = "AES128"
    priv_key: str | None = None
    context: str | None = None


@dataclass
class SnmpSupply:
    name: str
    supply_type: str | None
    level: int | None
    max_capacity: int | None
    percent: int | None
    colour: str | None


@dataclass
class SnmpInfo:
    version: str                       # "v3" or "v2c"
    sys_descr: str | None = None
    sys_name: str | None = None
    sys_location: str | None = None
    model: str | None = None
    serial_number: str | None = None
    firmware: str | None = None
    mac_address: str | None = None
    page_count: int | None = None
    supplies: list[SnmpSupply] = field(default_factory=list)
    duration_ms: int = 0

    def summary(self) -> str:
        got = [label for label, value in (
            ("model", self.model), ("serial", self.serial_number), ("MAC", self.mac_address),
            ("firmware", self.firmware), ("page count", self.page_count),
        ) if value not in (None, "")]
        if self.supplies:
            got.append(f"{len(self.supplies)} supply level{'s' if len(self.supplies) != 1 else ''}")
        return ", ".join(got) if got else "system details only"


def usm_user(creds: V3Credentials) -> UsmUserData:
    level = creds.security_level
    kwargs = {}
    if level in ("authNoPriv", "authPriv"):
        if not creds.auth_key:
            raise SnmpError("SNMP v3 settings have no auth password")
        kwargs["authKey"] = creds.auth_key
        kwargs["authProtocol"] = AUTH_PROTOCOLS.get(creds.auth_protocol or "SHA",
                                                    _auth.USM_AUTH_HMAC96_SHA)
    if level == "authPriv":
        if not creds.priv_key:
            raise SnmpError("SNMP v3 settings have no privacy password")
        kwargs["privKey"] = creds.priv_key
        kwargs["privProtocol"] = PRIV_PROTOCOLS.get(creds.priv_protocol or "AES128",
                                                    _auth.USM_PRIV_CFB128_AES)
    return UsmUserData(creds.username, **kwargs)


def _missing(value) -> bool:
    return value is None or isinstance(value, (NoSuchObject, NoSuchInstance, EndOfMibView))


def _str(value) -> str | None:
    if _missing(value):
        return None
    try:
        raw = bytes(value)
    except (TypeError, ValueError):
        raw = str(value).encode()
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", raw.decode("utf-8", "replace")).strip()
    return text or None


def _int(value) -> int | None:
    if _missing(value):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _mac(value) -> str | None:
    if _missing(value):
        return None
    try:
        raw = bytes(value)
    except (TypeError, ValueError):
        return None
    if len(raw) != 6 or raw == b"\x00" * 6:
        return None
    return ":".join(f"{b:02X}" for b in raw)


def _colour(name: str) -> str | None:
    lowered = name.lower()
    for c in ("black", "cyan", "magenta", "yellow"):
        if c in lowered:
            return c
    return None


def supply_percent(level: int | None, max_capacity: int | None) -> int | None:
    # Printer-MIB: -1 other, -2 unknown, -3 "some remaining"; max -1/-2 likewise.
    if level is None or max_capacity is None or level < 0 or max_capacity <= 0:
        return None
    return max(0, min(100, round(level * 100 / max_capacity)))


def _error_text(error_indication, version: str) -> str:
    text = str(error_indication)
    lowered = text.lower()
    if "timeout" in lowered or "no snmp response" in lowered:
        if version == "v3":
            return ("no SNMP v3 reply (SNMP v3 is off on the printer, or the privacy "
                    "password or protocol is wrong, which printers silently ignore)")
        return "no SNMP v2c reply (SNMP is off, or the community is wrong)"
    if "unknown usm user" in lowered or "unknown user" in lowered or "unknownusername" in lowered:
        return "the printer does not know this SNMP v3 username"
    if "digest" in lowered or "wrongdigest" in lowered:
        return "SNMP v3 auth password or protocol is wrong"
    if "decryption" in lowered:
        return "SNMP v3 privacy password or protocol is wrong"
    if "unsupportedseclevel" in lowered or "unsupported security level" in lowered:
        return "the printer does not support this SNMP v3 security level"
    return text


async def query(ip: str, auth: V3Credentials | str, timeout: float, retries: int,
                port: int = 161, what: str = READ_ALL) -> SnmpInfo:
    """Read inventory from ``ip``. ``auth`` is v3 credentials or a v2c community.
    ``what`` skips the MAC and supply table walks a job doesn't need."""
    start = time.monotonic()
    if isinstance(auth, V3Credentials):
        auth_data = usm_user(auth)
        context = ContextData(contextName=auth.context or "")
        version = "v3"
    else:
        auth_data = CommunityData(auth, mpModel=1)
        context = ContextData()
        version = "v2c"

    engine = SnmpEngine()
    try:
        target_cls = Udp6TransportTarget if ":" in ip else UdpTransportTarget
        try:
            target = await target_cls.create((ip, port), timeout=timeout, retries=retries)
        except Exception as exc:  # pysnmp raises PySnmpError for bad addresses
            raise SnmpError(f"bad address: {exc}") from exc

        err, status, index, binds = await get_cmd(
            engine, auth_data, target, context,
            *(ObjectType(ObjectIdentity(oid)) for oid in SCALARS), lookupMib=False)
        if err:
            raise SnmpError(_error_text(err, version))
        if status:
            # Some agents reject the whole GET if one OID is unknown: retry the
            # system group alone so a working agent is not reported as failed.
            err, status, index, binds = await get_cmd(
                engine, auth_data, target, context,
                *(ObjectType(ObjectIdentity(oid)) for oid in (SYS_DESCR, SYS_NAME, SYS_LOCATION)),
                lookupMib=False)
            if err:
                raise SnmpError(_error_text(err, version))
            if status:
                raise SnmpError(f"SNMP error: {status.prettyPrint()}")
        values = {str(name): value for name, value in binds}
        info = SnmpInfo(version=version)
        info.sys_descr = _str(values.get(SYS_DESCR))
        if info.sys_descr is None and _missing(values.get(SYS_NAME)):
            raise SnmpError("the agent answered but returned no system details")
        info.sys_name = _str(values.get(SYS_NAME))
        info.sys_location = _str(values.get(SYS_LOCATION))
        info.model = _str(values.get(ENT_MODEL)) or _str(values.get(HR_DEVICE_DESCR))
        info.serial_number = _str(values.get(PRT_SERIAL)) or _str(values.get(ENT_SERIAL))
        info.firmware = _str(values.get(ENT_FIRMWARE))
        count = _int(values.get(PRT_LIFE_COUNT))
        info.page_count = count if count is not None and count >= 0 else None

        if what == READ_ALL:
            info.mac_address = await _first_mac(engine, auth_data, target, context)
        if what in (READ_ALL, READ_SUPPLIES):
            info.supplies = await _supplies(engine, auth_data, target, context)
        info.duration_ms = int((time.monotonic() - start) * 1000)
        return info
    finally:
        engine.close_dispatcher()


async def _walk(engine, auth_data, target, context, oid: str, max_rows: int = 64) -> dict[str, object]:
    out: dict[str, object] = {}
    async for err, status, _index, binds in walk_cmd(
            engine, auth_data, target, context, ObjectType(ObjectIdentity(oid)),
            lookupMib=False, lexicographicMode=False, maxRows=max_rows):
        if err or status:
            break
        for name, value in binds:
            name = str(name)
            if not name.startswith(oid + "."):
                return out
            out[name[len(oid) + 1:]] = value
    return out


async def _first_mac(engine, auth_data, target, context) -> str | None:
    for _idx, value in sorted((await _walk(engine, auth_data, target, context,
                                           IF_PHYS_ADDRESS, 16)).items(),
                              key=lambda kv: [int(p) for p in kv[0].split(".") if p.isdigit()]):
        mac = _mac(value)
        if mac:
            return mac
    return None


async def _supplies(engine, auth_data, target, context) -> list[SnmpSupply]:
    descr = await _walk(engine, auth_data, target, context, SUPPLY_DESCR)
    if not descr:
        return []
    types = await _walk(engine, auth_data, target, context, SUPPLY_TYPE)
    maxes = await _walk(engine, auth_data, target, context, SUPPLY_MAX)
    levels = await _walk(engine, auth_data, target, context, SUPPLY_LEVEL)
    supplies = []
    for idx in sorted(descr, key=lambda k: [int(p) for p in k.split(".") if p.isdigit()]):
        name = _str(descr[idx])
        if not name:
            continue
        level, max_cap = _int(levels.get(idx)), _int(maxes.get(idx))
        supplies.append(SnmpSupply(
            name=name[:255],
            supply_type=SUPPLY_TYPES.get(_int(types.get(idx)) or 0),
            level=level, max_capacity=max_cap,
            percent=supply_percent(level, max_cap),
            colour=_colour(name),
        ))
    return supplies
