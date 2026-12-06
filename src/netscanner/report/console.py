from __future__ import annotations

from rich.console import Console
from rich.table import Table

from ..models import PortState, ScanResult

_STATE_STYLE = {
    PortState.OPEN: "bold green",
    PortState.CLOSED: "dim",
    PortState.FILTERED: "yellow",
}


def render(
    result: ScanResult, console: Console | None = None, *, show_closed: bool = False
) -> None:
    console = console or Console()
    hosts_up = result.hosts_up

    if not hosts_up:
        console.print(f"[yellow]No hosts up for target[/] {result.target}")
        _render_summary(result, console)
        return

    for host in hosts_up:
        table = Table(title=f"Host {host.address}", title_justify="left", expand=False)
        table.add_column("Port", justify="right", style="cyan")
        table.add_column("State")
        table.add_column("Service")
        table.add_column("Banner", overflow="fold")

        rows = host.ports if show_closed else host.open_ports
        if not rows:
            console.print(f"[dim]Host {host.address}: no open ports[/]")
            continue

        for port in rows:
            service = port.service.describe() if port.service else ""
            banner = (port.banner or "").replace("\n", " ")[:60]
            table.add_row(
                str(port.port),
                f"[{_STATE_STYLE[port.state]}]{port.state.value}[/]",
                service,
                banner,
            )
        console.print(table)

    _render_summary(result, console)


def _render_summary(result: ScanResult, console: Console) -> None:
    console.print(
        f"[bold]Scanned[/] {len(result.hosts)} host(s), "
        f"{len(result.hosts_up)} up, "
        f"{result.total_open_ports} open port(s) "
        f"in {result.duration:.2f}s"
    )
