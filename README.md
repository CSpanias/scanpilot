# ScanPilot

A small Python CLI that wraps Nmap for **explicitly authorized labs and assessments**. ScanPilot runs a full TCP port scan, optionally checks a configurable number of common UDP ports, and follows up with default scripts and service detection on confirmed open ports. It keeps Nmap's normal, grepable and XML output for review.

ScanPilot is intentionally an orchestration and evidence tool, not an exploitation framework. It does not run vulnerability scripts, brute-force credentials, or automatically exploit findings.

## Requirements

- Python 3.10 or later
- [uv](https://docs.astral.sh/uv/)
- Nmap installed and available on `PATH`
- Root/raw-socket privileges may be needed for UDP scans
- Optional: ffuf and a web-content wordlist, for prompted web enumeration
- For service checks: `whatweb`, `showmount`, `rpcinfo`, `dig`, `smbclient` and `redis-cli` as applicable

## Installation

```bash
uv tool install git+https://github.com/CSpanias/scanpilot
scanpilot --help
```

## Usage

Targets must be individual IP addresses or hostnames; CIDR ranges are deliberately rejected in this first version. Use a target file for multiple explicitly scoped hosts, and only scan systems you are authorized to assess.

```bash
scanpilot 192.0.2.10
scanpilot app.example.test --udp
scanpilot -iL targets.txt --jobs 2 --timeout 1200
scanpilot -iL targets.txt --udp --udp-top-ports 100
```

Target-list files accept one IP address or hostname per line. Blank lines and lines beginning with `#` are ignored; inline comments are supported. Invalid entries stop the run rather than being silently skipped.

### Options

| Option | Default | Description |
| --- | --- | --- |
| `-iL`, `--targets-file` | — | Read targets from a file instead of one positional target. |
| `--udp` | Off | Scan the top 100 UDP ports by default, not all ports. |
| `--udp-top-ports` | `100` | UDP port count when enabled: `20`, `100` or `1000`. |
| `--jobs` | `1` | Maximum simultaneous targets, from `1` to `4`. |
| `--timeout` | `1200` seconds | Per-Nmap-command timeout. |
| `--timing` | `3` | Nmap timing template: `2`, `3` or `4`. |
| `--output-dir` | `scans` | Parent directory for timestamped evidence. |
| `--nmap` | `nmap` | Nmap executable name or path. |
| `--wordlist` | SecLists `raft-medium-directories-lowercase.txt` | Wordlist for optional ffuf scans. |
| `--version` | — | Show ScanPilot version. |

Example for a lab where UDP coverage is required:

```bash
sudo scanpilot -iL lab-targets.txt --udp --timing 3
```

Keep the target list and assessment scope together. Use `--jobs 1` and a conservative timing template when scan impact or service stability is a concern. Full TCP scans and UDP scans can take a long time; test the workflow on an authorized lab before relying on it in a time-limited assessment.

## Scan workflow

For each target, ScanPilot:

1. Checks host availability with Nmap host discovery (`-sn`). If no probe receives a response, warns and continues rather than assuming the host is down.
2. Runs a full TCP connect scan (`-sT -p-`) with `-Pn`, including when discovery receives no response. Open or closed TCP ports provide a later response indication.
3. Reads Nmap XML and runs default scripts and version detection (`-sC -sV`) only on TCP ports reported `open`.
4. If `--udp` is enabled, scans the selected common UDP ports and runs `-sC -sV` only on UDP ports reported `open`.
5. Reports `open|filtered` UDP ports separately as ambiguous, not confirmed open.
6. Runs unauthenticated service checks and displays their results.
7. After scanning, prompts to run ffuf for each HTTP or HTTPS service identified by Nmap.

The terminal shows per-target scan phases and concise results for each port, with an overall progress bar in interactive terminals. Checks include WhatWeb technology fingerprints; FTP logins using `anonymous` and, if rejected, `ftp`; NFS exports; registered RPC services; DNS root SOA queries; anonymous SMB shares; and unauthenticated Redis PING. NFS and RPC checks run once per host. SSH and database logins requiring credentials, FTPS and unsupported services are reported as skipped. Full tool output is saved in `service-checks.txt` in the target's evidence folder. Missing tools, failures, timeouts and unrecognized output are reported explicitly and result in a nonzero exit status.

When accepted, ffuf uses `-ac -c -ic -recursion -recursion-depth 3` and saves JSON results in the target's evidence folder. The default wordlist is `/usr/share/seclists/Discovery/Web-Content/raft-medium-directories-lowercase.txt`; use `--wordlist` to select another file. If the wordlist is missing, ScanPilot asks for another path or lets you skip that ffuf scan. ffuf is optional and is never launched without confirmation. Prompts are skipped with a warning when input or output is non-interactive.

Each run creates a folder named after the target or input filename, followed by a UTC timestamp to the nearest second. Runs with the same name and timestamp get a numeric suffix to avoid overwriting evidence.

```text
scans/
└── 192.0.2.10_20261205-153319/
    └── <target>/
        ├── tcp-ports.nmap
        ├── tcp-ports.gnmap
        ├── tcp-ports.xml
        ├── tcp-services.nmap
        ├── tcp-services.gnmap
        ├── tcp-services.xml
        ├── service-checks.txt
        ├── host-discovery.xml
        └── scanpilot.log
```

For an input list named `targets.txt`, the run folder is named like `targets.txt_20261205-153319`.

UDP output files are added when UDP scanning is enabled; service-detection files are produced only when open ports are found.

## Safety and limitations

- Only use ScanPilot against systems you own or are explicitly authorized to assess. The tool does not verify authorization or scope.
- This version accepts individual IP addresses and hostnames, not CIDR ranges. It does not resolve hostnames itself; Nmap resolves names during scanning.
- Nmap host discovery uses available probes, including TCP and, depending on privileges and network, ICMP or local-link discovery. A response may come from an intermediary; no response does not prove a host is down. Discovery is limited to 30 seconds or `--timeout` if shorter. Discovery errors are reported and produce a nonzero exit status, but the port scan is still attempted.
- `-Pn` avoids incorrectly skipping hosts that block discovery probes, but can spend time scanning unavailable hosts.
- A full TCP scan can be slow. The default timeout applies to each Nmap command; a target with multiple scan phases may take longer than one timeout interval.
- UDP `open|filtered` is inconclusive. A clean or incomplete scan does not establish that a host is secure.
- Version detection and default scripts send probes and may affect services. Use them only within scope and consider operational impact.
- Service checks make additional connections, including FTP and SMB anonymous login attempts. Each check has a maximum timeout of 15 seconds per operation, or `--timeout` if shorter.
- WhatWeb uses aggression level one and does not follow redirects, so it only fingerprints the detected URL.
- NFS export listing requires the mount service and may not work with NFSv4-only servers. An accepted Redis PING does not imply other commands are permitted.
- Recursive web enumeration generates additional requests; verify the target and permitted scope before accepting an ffuf prompt.
- UDP scans may require elevated privileges. Errors are retained in the per-target log and reported rather than silently treated as success.
