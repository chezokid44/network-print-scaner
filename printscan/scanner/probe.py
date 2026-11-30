"""TCP port probes shared by subnet discovery and the scan engine.

A probe only opens and closes a TCP connection; nothing is sent to the
device. The scan engine's IPP (631) / raw print (9100) step and the
admin-only subnet discovery both use these helpers.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass

IPP_PORT = 631
RAW_PRINT_PORT = 9100
PRINTER_PORTS = (IPP_PORT, RAW_PRINT_PORT)


@dataclass(frozen=True)
class PortResult:
    ip: str
    port: int
    open: bool
    detail: str
    duration_ms: int


async def probe_port(ip: str, port: int, timeout: float) -> PortResult:
    """Try a TCP connection to ``ip:port`` and report whether it opened."""
    start = time.monotonic()
    writer = None
    try:
        _reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        ok, detail = True, "open"
    except asyncio.TimeoutError:
        ok, detail = False, f"no answer within {timeout:g}s"
    except ConnectionRefusedError:
        ok, detail = False, "connection refused"
    except OSError as exc:
        ok, detail = False, exc.strerror or exc.__class__.__name__
    finally:
        if writer is not None:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 1)
            except (OSError, asyncio.TimeoutError):
                pass
    return PortResult(ip, port, ok, detail, int((time.monotonic() - start) * 1000))


async def probe_printer_ports(ip: str, timeout: float,
                              ports: tuple[int, ...] = PRINTER_PORTS) -> dict[int, PortResult]:
    """Probe IPP and raw print ports of one address at the same time."""
    results = await asyncio.gather(*(probe_port(ip, p, timeout) for p in ports))
    return {r.port: r for r in results}


async def sweep(ips: list[str], timeout: float, concurrency: int,
                ports: tuple[int, ...] = PRINTER_PORTS) -> dict[str, dict[int, PortResult]]:
    """Probe ``ports`` on every address, at most ``concurrency`` connections at once.

    Returns only the addresses where at least one port was open.
    """
    sem = asyncio.Semaphore(max(1, concurrency))

    async def one(ip: str, port: int) -> PortResult:
        async with sem:
            return await probe_port(ip, port, timeout)

    results = await asyncio.gather(*(one(ip, p) for ip in ips for p in ports))
    found: dict[str, dict[int, PortResult]] = {}
    for r in results:
        if r.open:
            found.setdefault(r.ip, {})
    for r in results:
        if r.ip in found:
            found[r.ip][r.port] = r
    return found
