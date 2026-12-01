"""ICMP ping using the operating system's ``ping`` command.

Raw ICMP sockets need administrator rights, so the scanner runs the system
``ping`` (one echo request) instead. Works on Windows, Linux and macOS.
"""

from __future__ import annotations

import asyncio
import math
import re
import shutil
import sys
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class PingResult:
    ok: bool
    detail: str
    duration_ms: int


def ping_command(exe: str, ip: str, timeout: float, platform: str = sys.platform) -> list[str]:
    ip_version = ["-6"] if ":" in ip else []
    if platform.startswith("win"):
        return [exe, *ip_version, "-n", "1", "-w", str(int(timeout * 1000)), ip]
    if platform == "darwin":
        return [exe, "-c", "1", "-W", str(int(timeout * 1000)), ip]
    return [exe, *ip_version, "-c", "1", "-W", str(max(1, math.ceil(timeout))), ip]


def reply_ok(returncode: int, output: str, platform: str = sys.platform) -> bool:
    if returncode != 0:
        return False
    # Windows returns 0 for "Destination host unreachable" from a router;
    # only a line with TTL= is a real reply.
    return "TTL=" in output.upper() if platform.startswith("win") else True


async def ping(ip: str, timeout: float) -> PingResult:
    start = time.monotonic()
    exe = shutil.which("ping")
    if exe is None:
        return PingResult(False, "ping command not found on the scan server", 0)
    try:
        proc = await asyncio.create_subprocess_exec(
            *ping_command(exe, ip, timeout),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout + 3)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            out = b""
        output = out.decode("utf-8", "replace")
        ok = reply_ok(proc.returncode if proc.returncode is not None else 1, output)
    except OSError as exc:
        return PingResult(False, f"could not run ping: {exc}", 0)
    ms = int((time.monotonic() - start) * 1000)
    if ok:
        match = re.search(r"time[=<]\s*([\d.]+)\s*ms", output, re.IGNORECASE)
        return PingResult(True, f"reply in {match.group(1)} ms" if match else "reply", ms)
    return PingResult(False, f"no reply within {timeout:g}s", ms)
