from __future__ import annotations

import asyncio
import contextlib

# Ports probed for host discovery. Raw ICMP needs admin on Windows, so a host
# is considered up if any of these common TCP ports accepts or refuses a
# connection (both prove the host answered).
DISCOVERY_PORTS: tuple[int, ...] = (80, 443, 22, 445, 3389, 53)


async def _probe(host: str, port: int, timeout: float) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    except ConnectionRefusedError:
        return True  # refused means something is listening on the stack
    except (TimeoutError, OSError):
        return False
    writer.close()
    with contextlib.suppress(OSError):
        await writer.wait_closed()
    return True


async def is_host_up(
    host: str,
    *,
    timeout: float,
    ports: tuple[int, ...] = DISCOVERY_PORTS,
) -> bool:
    tasks = [asyncio.create_task(_probe(host, port, timeout)) for port in ports]
    try:
        for coro in asyncio.as_completed(tasks):
            if await coro:
                return True
        return False
    finally:
        for task in tasks:
            task.cancel()


async def discover_hosts(
    hosts: list[str],
    *,
    timeout: float,
    semaphore: asyncio.Semaphore,
) -> dict[str, bool]:
    async def _bounded(host: str) -> tuple[str, bool]:
        async with semaphore:
            return host, await is_host_up(host, timeout=timeout)

    results = await asyncio.gather(*(_bounded(h) for h in hosts))
    return dict(results)
