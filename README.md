# ScanPilot

A small Python CLI that wraps Nmap for **explicitly authorized labs and assessments**. ScanPilot runs a full TCP port scan, performs lightweight service detection on confirmed open ports, and optionally checks a configurable number of common UDP ports. It keeps Nmap's normal, grepable and XML output for review.

ScanPilot is intentionally an orchestration and evidence tool, not an exploitation framework. It does not run vulnerability scripts, brute-force credentials, or automatically exploit findings.

## Requirements

- Python 3.10 or later
- Nmap installed and available on `PATH`
- Root/raw-socket privileges may be needed for UDP scans

## Install for development

From the project directory:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

On Windows, activate with `.venv\Scripts\Activate.ps1`.

Alternatively, run from a checkout without installing:

```bash
PYTHONPATH=src python -m scanpilot --help
```

### Install and run with uv

Install the project into its local `.venv` and run the CLI:

```bash
uv sync
uv run scanpilot --help
uv run python -m unittest discover -s tests -v
```

To install the command in uv's tool environment instead:

```bash
uv tool install .
scanpilot --help
```

## Usage

Every scan requires an explicit authorization acknowledgement. Targets must be individual IP addresses or hostnames; CIDR ranges are deliberately rejected in this first version. Use a target file for multiple explicitly scoped hosts.

```bash
scanpilot --authorized 192.0.2.10
scanpilot --authorized app.example.test --udp
scanpilot --authorized -iL targets.txt --jobs 2 --timeout 1200
scanpilot --authorized -iL targets.txt --udp --udp-top-ports 100
```

Target-list files accept one IP address or hostname per line. Blank lines and lines beginning with `#` are ignored; inline comments are supported. Invalid entries stop the run rather than being silently skipped.

### Options

| Option | Default | Description |
| --- | --- | --- |
| `--authorized` | Required | Confirm that every target is in scope and authorized. |
| `-iL`, `--targets-file` | — | Read targets from a file instead of one positional target. |
| `--udp` | Off | Run an additional UDP scan. |
| `--udp-top-ports` | `100` | UDP port count when enabled: `20`, `100` or `1000`. |
| `--jobs` | `1` | Maximum simultaneous targets, from `1` to `4`. |
| `--timeout` | `1200` seconds | Per-Nmap-command timeout. |
| `--timing` | `3` | Nmap timing template: `2`, `3` or `4`. |
| `--output-dir` | `scans` | Parent directory for timestamped evidence. |
| `--nmap` | `nmap` | Nmap executable name or path. |
| `--version` | — | Show ScanPilot version. |

Example for a lab where UDP coverage is required:

```bash
sudo scanpilot --authorized -iL lab-targets.txt --udp --timing 3
```

Keep the target list and assessment scope together. Use `--jobs 1` and a conservative timing template when scan impact or service stability is a concern. Full TCP scans and UDP scans can take a long time; test the workflow on an authorized lab before relying on it in a time-limited assessment.

## Scan workflow

For each target, ScanPilot:

1. Runs a full TCP connect scan (`-sT -p-`) without relying on host-discovery probes (`-Pn`).
2. Reads Nmap XML and runs lightweight version detection only on TCP ports reported `open`.
3. If `--udp` is enabled, scans the selected common UDP ports and follows up only on UDP ports reported `open`.
4. Reports `open|filtered` UDP ports separately as ambiguous, not confirmed open.

It does not use Nmap's default scripts, `-A`, vulnerability scripts, exploit code or credential guessing. Nmap command output is saved to a per-target log; process failures and timeouts are surfaced in the console.

Each run creates a timestamped output folder:

```text
scans/
└── scanpilot-<UTC timestamp>/
    └── <target>/
        ├── tcp-ports.nmap
        ├── tcp-ports.gnmap
        ├── tcp-ports.xml
        ├── tcp-services.nmap
        ├── tcp-services.gnmap
        ├── tcp-services.xml
        └── scanpilot.log
```

UDP output files are added when UDP scanning is enabled; service-detection files are produced only when open ports are found.

## Development and tests

The tests use Python's standard library and do not require Nmap:

```bash
python -m unittest discover -s tests -v
```

## Safety and limitations

- Only use ScanPilot against systems you own or are explicitly authorized to assess. The authorization flag is an acknowledgement, not scope validation.
- This version accepts individual IP addresses and hostnames, not CIDR ranges. It does not resolve hostnames itself; Nmap resolves names during scanning.
- `-Pn` avoids incorrectly skipping hosts that block discovery probes, but can spend time scanning unavailable hosts.
- A full TCP scan can be slow. The default timeout applies to each Nmap command; a target with multiple scan phases may take longer than one timeout interval.
- UDP `open|filtered` is inconclusive. A clean or incomplete scan does not establish that a host is secure.
- Version detection sends protocol probes. Use it only within scope and consider operational impact.
- UDP scans may require elevated privileges. Errors are retained in the per-target log and reported rather than silently treated as success.

## License

MIT. See [LICENSE](LICENSE).
