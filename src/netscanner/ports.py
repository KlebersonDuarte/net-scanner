from __future__ import annotations

import asyncio
import contextlib

from .models import PortResult, PortState
from .services import TOP_100_PORTS, fingerprint

BANNER_BYTES = 512


def parse_ports(spec: str) -> list[int]:
    """Parse a port spec: ``top100``, a range ``1-1024``, or a list ``22,80,443``."""
    value = spec.strip().lower()
    if value == "top100":
        return list(TOP_100_PORTS)

    ports: set[int] = set()
    for chunk in value.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_s, end_s = chunk.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(chunk))

    invalid = [p for p in ports if not 1 <= p <= 65535]
    if invalid:
        raise ValueError(f"Ports out of range (1-65535): {sorted(invalid)}")
    if not ports:
        raise ValueError(f"No ports parsed from spec: {spec!r}")
    return sorted(ports)


async def _grab_banner(reader: asyncio.StreamReader, timeout: float) -> str | None:
    try:
        data = await asyncio.wait_for(reader.read(BANNER_BYTES), timeout=timeout)
    except (TimeoutError, OSError):
        return None
    if not data:
        return None
    return data.decode("latin-1", errors="replace").strip() or None


async def scan_port(
    host: str,
    port: int,
    *,
    timeout: float,
    grab: bool = True,
) -> PortResult:
    """Connect-scan a single port, distinguishing closed (refused) from filtered (timeout)."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
    except TimeoutError:
        return PortResult(port=port, state=PortState.FILTERED)
    except ConnectionRefusedError:
        return PortResult(port=port, state=PortState.CLOSED)
    except OSError:
        return PortResult(port=port, state=PortState.FILTERED)

    banner = await _grab_banner(reader, timeout) if grab else None
    writer.close()
    with contextlib.suppress(OSError):
        await writer.wait_closed()

    service = fingerprint(port, banner)
    return PortResult(port=port, state=PortState.OPEN, banner=banner, service=service)


async def scan_ports(
    host: str,
    ports: list[int],
    *,
    timeout: float,
    semaphore: asyncio.Semaphore,
    grab: bool = True,
) -> list[PortResult]:
    async def _bounded(port: int) -> PortResult:
        async with semaphore:
            return await scan_port(host, port, timeout=timeout, grab=grab)

    results = await asyncio.gather(*(_bounded(p) for p in ports))
    return sorted(results, key=lambda r: r.port)
