"""Validation of printer IP addresses and CSV imports."""

from __future__ import annotations

import csv
import io
import ipaddress
from dataclasses import dataclass, field


def normalise_ip(raw: str) -> str:
    """Return the canonical form of an IP address or raise ValueError."""
    value = (raw or "").strip()
    if not value:
        raise ValueError("IP address is required.")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(f"'{value}' is not a valid IP address.") from None
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback:
        raise ValueError(f"'{value}' cannot be used as a printer address.")
    return str(ip)


def ip_sort_key(value: str) -> tuple[int, int, str]:
    """Numeric sort key: IPv4 before IPv6, then by address value."""
    try:
        ip = ipaddress.ip_address(value)
        return (ip.version, int(ip), "")
    except ValueError:
        return (99, 0, value or "")


IMPORT_COLUMNS = ("ip_address", "hostname", "location", "site", "asset_tag", "notes")
IP_HEADER_ALIASES = ("ip_address", "ip", "ip address", "ipaddress", "address")


@dataclass
class CsvRow:
    line: int
    ip_address: str
    values: dict[str, str]


@dataclass
class CsvParseResult:
    rows: list[CsvRow] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def parse_printer_csv(data: bytes, *, max_rows: int = 5000) -> CsvParseResult:
    result = CsvParseResult()
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        result.errors.append("File must be UTF-8 encoded CSV.")
        return result

    reader = csv.reader(io.StringIO(text))
    try:
        header = next(reader)
    except StopIteration:
        result.errors.append("File is empty.")
        return result

    header_map = [h.strip().lower() for h in header]
    has_header = True
    ip_col = next((i for i, h in enumerate(header_map) if h in IP_HEADER_ALIASES), None)
    if ip_col is None:
        if header and _looks_like_ip(header[0]):
            # No header row: columns are taken in the template's order.
            has_header = False
            ip_col = 0
            header_map = list(IMPORT_COLUMNS)
            reader = csv.reader(io.StringIO(text))
        else:
            result.errors.append(
                "Could not find an IP address column. Use a header such as 'ip_address'."
            )
            return result
    else:
        header_map = ["ip_address" if i == ip_col else h for i, h in enumerate(header_map)]

    seen: set[str] = set()
    for line_no, row in enumerate(reader, start=2 if has_header else 1):
        if not row or all(not c.strip() for c in row):
            continue
        if len(result.rows) >= max_rows:
            result.errors.append(f"Only the first {max_rows} rows were read.")
            break
        raw_ip = row[ip_col] if ip_col < len(row) else ""
        try:
            ip = normalise_ip(raw_ip)
        except ValueError as exc:
            result.errors.append(f"Line {line_no}: {exc}")
            continue
        if ip in seen:
            result.errors.append(f"Line {line_no}: {ip} appears more than once in the file.")
            continue
        seen.add(ip)
        values = {}
        for idx, name in enumerate(header_map):
            if name in IMPORT_COLUMNS and name != "ip_address" and idx < len(row):
                cleaned = row[idx].strip()
                if cleaned:
                    values[name] = cleaned[:255]
        result.rows.append(CsvRow(line=line_no, ip_address=ip, values=values))
    return result


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False



# --- Site subnets --------------------------------------------------------------

MIN_SUBNET_PREFIX = 20      # largest subnet discovery will sweep: /20 = 4,094 hosts
MAX_SITE_SUBNETS = 32
MAX_DISCOVERY_HOSTS = 16384


def parse_subnets(raw: str) -> tuple[list[str], list[str]]:
    """Parse subnets typed one per line (or comma separated) into CIDRs.

    Returns ``(subnets, errors)``. A bare address becomes a /32 and host bits
    are dropped (10.1.2.7/24 -> 10.1.2.0/24). Only IPv4 is accepted because
    discovery sweeps every address in the range.
    """
    subnets: list[str] = []
    errors: list[str] = []
    for item in (raw or "").replace(",", "\n").splitlines():
        item = item.strip()
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            errors.append(f"'{item}' is not a valid subnet (use e.g. 10.1.2.0/24).")
            continue
        if net.version != 4:
            errors.append(f"{item}: only IPv4 subnets can be swept.")
            continue
        if net.prefixlen < MIN_SUBNET_PREFIX:
            errors.append(f"{net} is too large to sweep; split it into /{MIN_SUBNET_PREFIX} "
                          "or smaller subnets.")
            continue
        if str(net) not in subnets:
            subnets.append(str(net))
    if len(subnets) > MAX_SITE_SUBNETS:
        errors.append(f"A site can have at most {MAX_SITE_SUBNETS} subnets.")
    return sorted(subnets, key=lambda s: ip_sort_key(s.split("/")[0])), errors


def subnet_hosts(subnets: list[str]) -> list[str]:
    """Every usable host address in the subnets, de-duplicated, in IP order."""
    seen: set[int] = set()
    hosts: list[ipaddress.IPv4Address] = []
    for s in subnets:
        for ip in ipaddress.ip_network(s, strict=False).hosts():
            if int(ip) not in seen and not (ip.is_loopback or ip.is_multicast
                                            or ip.is_unspecified):
                seen.add(int(ip))
                hosts.append(ip)
    return [str(ip) for ip in sorted(hosts)]
