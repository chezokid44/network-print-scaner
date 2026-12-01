"""Minimal IPP client: one Get-Printer-Attributes request.

Used by the scan engine to read the manufacturer before choosing SNMP
settings, and as the fallback source of details when SNMP fails. Only the
parts of RFC 8010 needed to send that request and read the reply are here.

Printers publish IPP on port 631 at different paths, and some only accept
TLS on it, so ``get_printer_attributes`` tries a short list of common paths
over plain HTTP first, then HTTPS. Printer certificates are almost always
self-signed, so HTTPS does not verify them: the request only reads public
status information and sends nothing secret.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field

import httpx

IPP_PATHS = ("/ipp/print", "/ipp", "/", "/ipp/printer", "/printer")

OP_GET_PRINTER_ATTRIBUTES = 0x000B

# Delimiter tags
TAG_OPERATION = 0x01
TAG_END = 0x03
# Value tags
TAG_INTEGER = 0x21
TAG_BOOLEAN = 0x22
TAG_ENUM = 0x23
TAG_OCTET_STRING = 0x30
TAG_TEXT_WITH_LANG = 0x35
TAG_NAME_WITH_LANG = 0x36
TAG_BEGIN_COLLECTION = 0x34
TAG_END_COLLECTION = 0x37
TAG_TEXT = 0x41
TAG_NAME = 0x42
TAG_KEYWORD = 0x44
TAG_URI = 0x45
TAG_CHARSET = 0x47
TAG_LANGUAGE = 0x48
TAG_MEMBER_NAME = 0x4A

STRING_TAGS = {TAG_OCTET_STRING, TAG_TEXT, TAG_NAME, TAG_KEYWORD, TAG_URI, 0x46, TAG_CHARSET,
               TAG_LANGUAGE, 0x49, TAG_MEMBER_NAME}

PRINTER_STATES = {3: "idle", 4: "printing", 5: "stopped"}


class IppError(Exception):
    pass


# --- Encoding / decoding ------------------------------------------------------

def _attr(tag: int, name: str, value: str) -> bytes:
    n, v = name.encode(), value.encode()
    return struct.pack(">BH", tag, len(n)) + n + struct.pack(">H", len(v)) + v


def encode_get_printer_attributes(printer_uri: str, request_id: int = 1) -> bytes:
    return b"".join([
        struct.pack(">BBHI", 1, 1, OP_GET_PRINTER_ATTRIBUTES, request_id),
        bytes([TAG_OPERATION]),
        _attr(TAG_CHARSET, "attributes-charset", "utf-8"),
        _attr(TAG_LANGUAGE, "attributes-natural-language", "en"),
        _attr(TAG_URI, "printer-uri", printer_uri),
        _attr(TAG_KEYWORD, "requested-attributes", "all"),
        bytes([TAG_END]),
    ])


def _decode_value(tag: int, raw: bytes):
    if tag in (TAG_INTEGER, TAG_ENUM) and len(raw) == 4:
        return struct.unpack(">i", raw)[0]
    if tag == TAG_BOOLEAN and len(raw) == 1:
        return raw != b"\x00"
    if tag in (TAG_TEXT_WITH_LANG, TAG_NAME_WITH_LANG) and len(raw) >= 4:
        lang_len = struct.unpack(">H", raw[:2])[0]
        rest = raw[2 + lang_len:]
        text_len = struct.unpack(">H", rest[:2])[0]
        return rest[2:2 + text_len].decode("utf-8", "replace")
    if tag in STRING_TAGS:
        return raw.decode("utf-8", "replace")
    if 0x10 <= tag <= 0x1F:  # out-of-band: unknown, no-value, unsupported
        return None
    return raw  # dateTime, resolution, range: not used by the scanner


def decode_response(data: bytes) -> tuple[int, dict[str, list]]:
    """Return ``(status_code, {attribute name: [values]})`` for printer and
    operation attributes. Collection values are skipped."""
    if len(data) < 8:
        raise IppError("IPP reply too short")
    status = struct.unpack(">H", data[2:4])[0]
    attrs: dict[str, list] = {}
    pos, depth, last = 8, 0, None
    while pos < len(data):
        tag = data[pos]
        pos += 1
        if tag == TAG_END:
            break
        if tag < 0x10:  # start of a new attribute group
            continue
        if pos + 2 > len(data):
            raise IppError("IPP reply truncated")
        name_len = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
        name = data[pos:pos + name_len].decode("utf-8", "replace")
        pos += name_len
        value_len = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
        raw = data[pos:pos + value_len]
        pos += value_len
        if tag == TAG_BEGIN_COLLECTION:
            if depth == 0 and name:
                last = name
                attrs.setdefault(name, [])
            depth += 1
            continue
        if tag == TAG_END_COLLECTION:
            depth = max(0, depth - 1)
            continue
        if depth:
            continue
        if name:
            last = name
            attrs.setdefault(name, [])
        if last is None:
            continue
        value = _decode_value(tag, raw)
        if value is not None:
            attrs[last].append(value)
    return status, attrs


# --- What the scanner keeps -----------------------------------------------------

@dataclass
class IppSupply:
    name: str
    percent: int | None
    supply_type: str | None = None
    colour: str | None = None


@dataclass
class IppInfo:
    url: str
    make_and_model: str | None = None
    manufacturer_hint: str | None = None   # from printer-device-id MFG
    serial_number: str | None = None
    firmware: str | None = None
    location: str | None = None
    info: str | None = None
    state: str | None = None
    state_reasons: list[str] = field(default_factory=list)
    page_count: int | None = None
    supplies: list[IppSupply] = field(default_factory=list)

    def summary(self) -> str:
        got = [label for label, value in (
            ("model", self.make_and_model), ("serial", self.serial_number),
            ("firmware", self.firmware), ("page count", self.page_count),
        ) if value not in (None, "")]
        if self.supplies:
            got.append(f"{len(self.supplies)} supply level{'s' if len(self.supplies) != 1 else ''}")
        return ", ".join(got) if got else "no details"


def parse_device_id(device_id: str) -> dict[str, str]:
    """IEEE 1284 device id: ``MFG:HP;MDL:LaserJet M507;SN:ABC123;``."""
    out = {}
    for part in device_id.split(";"):
        if ":" in part:
            key, value = part.split(":", 1)
            out[key.strip().upper()] = value.strip()
    return out


def _first(attrs: dict, name: str):
    values = attrs.get(name) or []
    return values[0] if values else None


def _text(value) -> str | None:
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if value is None:
        return None
    value = str(value).strip().strip("\x00").strip()
    return value or None


def _colour(name: str, ipp_colour: str | None) -> str | None:
    lowered = name.lower()
    for c in ("black", "cyan", "magenta", "yellow"):
        if c in lowered:
            return c
    if ipp_colour and re.fullmatch(r"#[0-9A-Fa-f]{6}", ipp_colour):
        return {"#000000": "black", "#00FFFF": "cyan", "#FF00FF": "magenta",
                "#FFFF00": "yellow"}.get(ipp_colour.upper())
    return None


def info_from_attributes(url: str, attrs: dict[str, list]) -> IppInfo:
    info = IppInfo(url=url)
    device_id = parse_device_id(_text(_first(attrs, "printer-device-id")) or "")
    info.make_and_model = (_text(_first(attrs, "printer-make-and-model"))
                           or _text(" ".join(filter(None, (device_id.get("MFG") or device_id.get("MANUFACTURER"),
                                                           device_id.get("MDL") or device_id.get("MODEL"))))))
    info.manufacturer_hint = device_id.get("MFG") or device_id.get("MANUFACTURER")
    info.serial_number = (_text(_first(attrs, "printer-serial-number"))
                          or device_id.get("SN") or device_id.get("SERN") or None)
    firmware = [t for t in (_text(v) for v in attrs.get("printer-firmware-string-version", [])) if t]
    if not firmware:
        firmware = [t for t in (_text(v) for v in attrs.get("printer-firmware-version", []))
                    if t and t.isprintable()]
    info.firmware = ", ".join(firmware) or None
    info.location = _text(_first(attrs, "printer-location"))
    info.info = _text(_first(attrs, "printer-info"))
    state = _first(attrs, "printer-state")
    info.state = PRINTER_STATES.get(state) if isinstance(state, int) else None
    info.state_reasons = [r for r in (_text(v) for v in attrs.get("printer-state-reasons", []))
                          if r and r != "none"]
    count = _first(attrs, "printer-impressions-completed")
    info.page_count = count if isinstance(count, int) and count >= 0 else None

    names = attrs.get("marker-names", [])
    levels = attrs.get("marker-levels", [])
    types = attrs.get("marker-types", [])
    colours = attrs.get("marker-colors", [])
    for i, name in enumerate(names):
        name = _text(name)
        if not name:
            continue
        level = levels[i] if i < len(levels) and isinstance(levels[i], int) else None
        info.supplies.append(IppSupply(
            name=name[:255],
            percent=level if level is not None and 0 <= level <= 100 else None,
            supply_type=_text(types[i])[:50] if i < len(types) and _text(types[i]) else None,
            colour=_colour(name, _text(colours[i]) if i < len(colours) else None),
        ))
    return info


# --- Network -------------------------------------------------------------------

async def get_printer_attributes(ip: str, timeout: float, port: int = 631,
                                 paths: tuple[str, ...] = IPP_PATHS) -> IppInfo:
    """Ask the printer for its attributes, trying common paths over HTTP then HTTPS."""
    host = f"[{ip}]" if ":" in ip else ip
    problems: list[str] = []
    for scheme in ("http", "https"):
        # trust_env=False: never send printer traffic through an HTTP(S)_PROXY.
        async with httpx.AsyncClient(timeout=timeout, verify=False, trust_env=False) as client:
            for path in paths:
                url = f"{scheme}://{host}:{port}{path}"
                body = encode_get_printer_attributes(f"ipp://{host}:{port}{path}")
                try:
                    resp = await client.post(url, content=body,
                                             headers={"Content-Type": "application/ipp"})
                except httpx.TimeoutException:
                    problems.append(f"{scheme} {path}: no reply within {timeout:g}s")
                    break  # the same host won't answer other paths either
                except httpx.HTTPError as exc:
                    problems.append(f"{scheme} {path}: {exc.__class__.__name__}")
                    break
                if resp.status_code == 426 or (scheme == "http" and resp.status_code == 400
                                               and "https" in resp.text[:500].lower()):
                    problems.append(f"{scheme}: printer wants TLS")
                    break
                if resp.status_code != 200 or not resp.headers.get(
                        "content-type", "").startswith("application/ipp"):
                    problems.append(f"{scheme} {path}: HTTP {resp.status_code}")
                    continue
                try:
                    status, attrs = decode_response(resp.content)
                except (IppError, struct.error, IndexError) as exc:
                    problems.append(f"{scheme} {path}: unreadable IPP reply ({exc})")
                    continue
                if status >= 0x0400:
                    problems.append(f"{scheme} {path}: IPP status 0x{status:04x}")
                    continue
                return info_from_attributes(url, attrs)
    raise IppError("IPP gave no printer attributes (" + "; ".join(problems) + ")")
