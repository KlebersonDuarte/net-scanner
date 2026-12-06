from __future__ import annotations

import csv
import json
from pathlib import Path

from ..models import ScanResult


def to_dict(result: ScanResult) -> dict:
    return {
        "target": result.target,
        "duration": round(result.duration, 4),
        "hosts": [
            {
                "address": host.address,
                "up": host.up,
                "ports": [
                    {
                        "port": p.port,
                        "state": p.state.value,
                        "service": p.service.name if p.service else None,
                        "product": p.service.product if p.service else None,
                        "version": p.service.version if p.service else None,
                        "banner": p.banner,
                    }
                    for p in host.ports
                ],
            }
            for host in result.hosts
        ],
    }


def export_json(result: ScanResult, path: str | Path) -> None:
    payload = to_dict(result)
    Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")


CSV_FIELDS = ("host", "up", "port", "state", "service", "product", "version", "banner")


def export_csv(result: ScanResult, path: str | Path) -> None:
    with Path(path).open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(CSV_FIELDS)
        for host in result.hosts:
            if not host.ports:
                writer.writerow([host.address, host.up, "", "", "", "", "", ""])
                continue
            for p in host.ports:
                writer.writerow(
                    [
                        host.address,
                        host.up,
                        p.port,
                        p.state.value,
                        p.service.name if p.service else "",
                        p.service.product if p.service else "",
                        p.service.version if p.service else "",
                        (p.banner or "").replace("\n", " "),
                    ]
                )
