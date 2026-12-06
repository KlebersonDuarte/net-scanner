from __future__ import annotations

import asyncio
from typing import Annotated

import typer
from rich.console import Console

from . import __version__
from .orchestrator import run_scan
from .ports import parse_ports
from .report import console as console_report
from .report.exporters import export_csv, export_json
from .scope import ScopeError, parse_target

app = typer.Typer(
    add_completion=False,
    help="NetScanner: async network discovery and port scanner.",
    no_args_is_help=True,
)
console = Console()
err_console = Console(stderr=True)


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"netscanner {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    _version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    """Async network discovery and port scanner."""


@app.command()
def scan(
    target: Annotated[str, typer.Argument(help="Single IP/host or CIDR, e.g. 192.168.1.0/24.")],
    ports: Annotated[
        str, typer.Option("--ports", "-p", help="top100, a range (1-1024), or a list (22,80,443).")
    ] = "top100",
    timeout: Annotated[
        float, typer.Option("--timeout", "-t", help="Per-connection timeout in seconds.")
    ] = 1.0,
    concurrency: Annotated[
        int, typer.Option("--concurrency", "-c", help="Max concurrent connections.")
    ] = 200,
    ping: Annotated[
        bool, typer.Option("--ping/--no-ping", help="Discover live hosts before scanning.")
    ] = True,
    allow_public: Annotated[
        bool, typer.Option("--allow-public", help="Permit scanning public ranges you own.")
    ] = False,
    max_hosts: Annotated[
        int, typer.Option("--max-hosts", help="Maximum hosts a CIDR may expand to.")
    ] = 1024,
    json_out: Annotated[
        str | None, typer.Option("--json", help="Write results to a JSON file.")
    ] = None,
    csv_out: Annotated[
        str | None, typer.Option("--csv", help="Write results to a CSV file.")
    ] = None,
    show_closed: Annotated[
        bool, typer.Option("--show-closed", help="Include closed/filtered ports in output.")
    ] = False,
) -> None:
    """Scan a host or subnet for live hosts and open ports."""
    try:
        parsed_target = parse_target(target)
        port_list = parse_ports(ports)
    except (ScopeError, ValueError) as exc:
        err_console.print(f"[red]Error:[/] {exc}")
        raise typer.Exit(code=2) from exc

    try:
        result = asyncio.run(
            run_scan(
                parsed_target,
                port_list,
                timeout=timeout,
                concurrency=concurrency,
                allow_public=allow_public,
                ping=ping,
                max_hosts=max_hosts,
            )
        )
    except ScopeError as exc:
        err_console.print(f"[red]Scope error:[/] {exc}")
        raise typer.Exit(code=2) from exc

    console_report.render(result, console, show_closed=show_closed)

    if json_out:
        export_json(result, json_out)
        console.print(f"[green]JSON written to[/] {json_out}")
    if csv_out:
        export_csv(result, csv_out)
        console.print(f"[green]CSV written to[/] {csv_out}")


if __name__ == "__main__":
    app()
