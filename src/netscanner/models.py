from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class PortState(StrEnum):
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


@dataclass(slots=True)
class ServiceInfo:
    name: str
    product: str | None = None
    version: str | None = None

    def describe(self) -> str:
        parts = [self.name]
        if self.product:
            parts.append(self.product)
        if self.version:
            parts.append(self.version)
        return " ".join(parts)


@dataclass(slots=True)
class PortResult:
    port: int
    state: PortState
    banner: str | None = None
    service: ServiceInfo | None = None

    @property
    def is_open(self) -> bool:
        return self.state is PortState.OPEN


@dataclass(slots=True)
class Host:
    address: str
    up: bool = False
    ports: list[PortResult] = field(default_factory=list)

    @property
    def open_ports(self) -> list[PortResult]:
        return [p for p in self.ports if p.is_open]


@dataclass(slots=True)
class ScanResult:
    target: str
    hosts: list[Host] = field(default_factory=list)
    duration: float = 0.0

    @property
    def hosts_up(self) -> list[Host]:
        return [h for h in self.hosts if h.up]

    @property
    def total_open_ports(self) -> int:
        return sum(len(h.open_ports) for h in self.hosts)
