# netscanner

An asynchronous network discovery and port scanner for a single host or a
whole subnet. It finds live hosts, connect-scans their ports, identifies common
services from the port and banner, and prints a console table or exports JSON
and CSV.

> **Authorized use only.** `netscanner` opens real connections to the targets
> you give it. Only scan hosts and networks you own or have explicit written
> permission to test. By default it refuses public ranges; `--allow-public` is
> an explicit statement that you are authorized to scan the given target.

## What it does

- **Host discovery** — before scanning a subnet it probes a few common TCP
  ports; a host that accepts or refuses a connection is considered up. (Raw
  ICMP needs admin privileges, so TCP probing keeps the tool usable without
  elevation.)
- **Port scanning** — asynchronous TCP connect scan, bounded by a concurrency
  semaphore. It distinguishes `open`, `closed` (connection refused) and
  `filtered` (timeout).
- **Service identification** — maps well-known ports to service names and
  refines the guess with the banner grabbed from the open port.
- **Scope guard** — private ranges are allowed by default; public ranges and
  bare hostnames require `--allow-public`, and a CIDR that expands beyond
  `--max-hosts` is rejected.
- **Reports** — a Rich console table, plus optional JSON and CSV exports.

## Install

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e .
```

## Usage

```powershell
netscanner scan 192.168.1.10
netscanner scan 192.168.1.0/24 --ports 22,80,443
netscanner scan 10.0.0.5 --ports 1-1024 --json report.json --csv report.csv
```

Options:

| Option | Default | Description |
|--------|---------|-------------|
| `--ports`, `-p` | `top100` | `top100`, a range (`1-1024`), or a list (`22,80,443`). |
| `--timeout`, `-t` | `1.0` | Per-connection timeout, in seconds. |
| `--concurrency`, `-c` | `200` | Maximum number of concurrent connections. |
| `--ping/--no-ping` | on | Discover live hosts before scanning a subnet. |
| `--allow-public` | off | Permit scanning public ranges you are authorized to test. |
| `--max-hosts` | `1024` | Maximum number of hosts a CIDR may expand to. |
| `--json` | — | Also write a JSON report to this path. |
| `--csv` | — | Also write a CSV report to this path. |
| `--show-closed` | off | Include closed/filtered ports in the output. |

## How it works

```text
CLI (Typer)
   │
   ▼ run_scan (async orchestration)
   ├── enumerate_hosts   expand a CIDR, enforce the scope guard and --max-hosts
   ├── discover_hosts    TCP probe common ports to find live hosts
   └── scan_ports        connect scan + banner grab, bounded by a semaphore
   │
   ▼ reporters
   console (Rich) · JSON · CSV
```

Every host probe and every port scan runs as a coroutine; a single shared
semaphore bounds the total number of concurrent connections so a wide subnet
scan does not open thousands of sockets at once.

## Development

```powershell
pip install -e ".[dev]"
pytest
ruff check .
ruff format --check .
```

## License

MIT — see [LICENSE](LICENSE).
