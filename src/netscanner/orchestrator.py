from __future__ import annotations

import asyncio
import time

from .discovery import discover_hosts
from .models import Host, ScanResult
from .ports import scan_ports
from .scope import Target, ensure_allowed, enumerate_hosts


async def run_scan(
    target: Target,
    ports: list[int],
    *,
    timeout: float,
    concurrency: int,
    allow_public: bool,
    ping: bool = True,
    max_hosts: int = 1024,
    grab: bool = True,
) -> ScanResult:
    ensure_allowed(target, allow_public)
    addresses = enumerate_hosts(target, max_hosts=max_hosts)

    semaphore = asyncio.Semaphore(concurrency)
    started = time.perf_counter()

    if ping and len(addresses) > 1:
        status = await discover_hosts(addresses, timeout=timeout, semaphore=semaphore)
    else:
        status = {addr: True for addr in addresses}

    async def _scan_host(address: str) -> Host:
        host = Host(address=address, up=status.get(address, False))
        if host.up:
            host.ports = await scan_ports(
                address, ports, timeout=timeout, semaphore=semaphore, grab=grab
            )
        return host

    hosts = await asyncio.gather(*(_scan_host(addr) for addr in addresses))
    duration = time.perf_counter() - started
    return ScanResult(target=target.raw, hosts=list(hosts), duration=duration)
