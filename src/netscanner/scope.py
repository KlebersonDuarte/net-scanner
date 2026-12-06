from __future__ import annotations

import ipaddress
from collections.abc import Iterator
from dataclasses import dataclass

DEFAULT_MAX_HOSTS = 1024


class ScopeError(ValueError):
    """Raised when a target is invalid or disallowed by the scope guard."""


@dataclass(slots=True)
class Target:
    raw: str
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None
    hostname: str | None
    is_private: bool

    @property
    def is_cidr(self) -> bool:
        return self.network is not None and self.network.num_addresses > 1


def _looks_like_ip_or_cidr(value: str) -> bool:
    return all(ch.isdigit() or ch in ".:/" for ch in value)


def parse_target(raw: str) -> Target:
    value = raw.strip()
    if not value:
        raise ScopeError("Empty target")

    if "/" in value or _looks_like_ip_or_cidr(value):
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ScopeError(f"Invalid IP or CIDR: {raw}") from exc
        return Target(
            raw=raw,
            network=network,
            hostname=None,
            is_private=network.is_private,
        )

    # Treat as a hostname; classification happens after resolution elsewhere,
    # so a bare name is considered public by default for the scope guard.
    return Target(raw=raw, network=None, hostname=value, is_private=False)


def enumerate_hosts(target: Target, max_hosts: int = DEFAULT_MAX_HOSTS) -> list[str]:
    if target.network is None:
        if target.hostname is None:
            raise ScopeError(f"Target has no resolvable address: {target.raw}")
        return [target.hostname]

    addresses = list(_iter_network(target.network))
    if len(addresses) > max_hosts:
        raise ScopeError(
            f"Target {target.raw} expands to {len(addresses)} hosts, "
            f"above the limit of {max_hosts}. Narrow the range or raise --max-hosts."
        )
    return [str(a) for a in addresses]


def _iter_network(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> Iterator[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if network.num_addresses == 1:
        yield network.network_address
    else:
        yield from network.hosts()


def ensure_allowed(target: Target, allow_public: bool) -> None:
    if target.is_private or allow_public:
        return
    if target.network is not None:
        raise ScopeError(
            f"Refusing to scan public range {target.raw}. "
            "Pass --allow-public only for hosts you are authorized to test."
        )
    raise ScopeError(
        f"Refusing to scan hostname '{target.raw}' which may resolve to a public address. "
        "Pass --allow-public only for hosts you are authorized to test."
    )
