# ScanPilot

A small Python CLI that wraps Nmap for **explicitly authorized labs and assessments**. ScanPilot runs a full TCP port scan, optionally checks a configurable number of common UDP ports, and follows up with default scripts and service detection on confirmed open ports. It keeps Nmap's normal, grepable and XML output for review.

ScanPilot is an orchestration and evidence tool, not a general-purpose exploitation framework. It does not run vulnerability scripts or brute-force credentials. NFS inspection can use the export owner's numeric identity to test access.

## Requirements

- Python 3.10 or later
- [uv](https://docs.astral.sh/uv/)
- Nmap installed and available on `PATH` when a fresh scan is needed
- Root/raw-socket privileges may be needed for UDP scans
- With `--check`: Fierce for DNS enumeration when a domain is available, plus ffuf and a web-content wordlist for web enumeration
- For service checks: `whatweb`, `showmount`, `rpcinfo`, `dig`, `smbclient`, `redis-cli` and GNU `wget` as applicable
- NFS export inspection requires Linux, root or non-interactive sudo, and NFS client tools (`mount.nfs`, `mount`, `umount`, `ls` and `stat`)

## Installation

```bash
uv tool install git+https://github.com/CSpanias/scanpilot
scanpilot --help
```

## Usage

Targets must be individual IP addresses or hostnames; CIDR ranges are deliberately rejected in this first version. Use a target file for multiple explicitly scoped hosts, and only scan systems you are authorized to assess.

**`--check` runs follow-ups without prompting**, including recursive ffuf, DNS enumeration, FTP downloads without a size or total time limit, and NFS mounts that may be read-write and retained. Fierce can contact other DNS servers and nearby addresses. Verify that every action and domain is authorized before use.

```bash
scanpilot 192.0.2.10
scanpilot app.example.test --udp
scanpilot app.example.test --check
scanpilot -iL targets.txt --jobs 2 --timeout 1200
scanpilot -iL targets.txt --udp --udp-top-ports 100
```

Target-list files accept one IP address or hostname per line. Blank lines and lines beginning with `#` are ignored; inline comments are supported. Invalid entries stop the run rather than being silently skipped.

Run `scanpilot --help` for grouped options, defaults and examples. Terminal output uses the same coloured status markers and section headings as the other assessment tools; redirected output remains readable without terminal formatting.

### Options

| Option | Default | Description |
| --- | --- | --- |
| `-iL`, `--targets-file` | — | Read targets from a file instead of one positional target. |
| `--check` | Off | Automatically reuse complete saved scans and run applicable checks and follow-ups without prompts. |
| `--fresh` | Off | Run fresh Nmap scans rather than reusing saved results. |
| `--ftp-retry-anonymous` | Off | With `--check`, retry anonymous FTP when Nmap did not confirm it. |
| `--dns-domain` | None | Explicit domain for automatic DNS enumeration on each detected DNS target. |
| `--udp` | Off | Scan the top 100 UDP ports by default, not all ports. |
| `--udp-top-ports` | `100` | UDP port count when enabled: `20`, `100` or `1000`. |
| `--jobs` | `1` | Maximum concurrent target scans or check jobs, from `1` to `4`; higher values increase load. |
| `--timeout` | `1200` seconds | Maximum time per Nmap command, not per target. Host discovery is capped at 30 seconds and service checks at 15 seconds. |
| `--timing` | `3` | Nmap timing template: `2` is slower, `3` is normal and `4` is faster and more aggressive. |
| `--output-dir` | `scans` | Parent directory for the timestamped run folder containing scan evidence. |
| `--nmap` | `nmap` | Nmap executable name or path. |
| `--wordlist` | SecLists `DirBuster-2007_directory-list-2.3-medium.txt` | Wordlist used for ffuf scans. |
| `--version` | — | Show ScanPilot version. |

Example for a lab where UDP coverage is required:

```bash
sudo scanpilot -iL lab-targets.txt --udp --timing 3
```

Keep the target list and assessment scope together. Use `--jobs 1` and a conservative timing template when scan impact or service stability is a concern. Full TCP scans and UDP scans can take a long time; test the workflow on an authorized lab before relying on it in a time-limited assessment.

## Scan workflow

For each target, ScanPilot:

1. Checks host availability with Nmap host discovery (`-sn`). If no probe receives a response, warns and continues rather than assuming the host is down.
2. Runs a full TCP connect scan (`-sT -p-`) with `-Pn`, including when discovery receives no response. Open or closed TCP ports provide a later response indication. Immediately displays confirmed open ports and any unverified Nmap port-based service hints.
3. Runs default scripts and version detection (`-sC -sV`) only on TCP ports reported `open`, then displays detected services, version information and concise script output. Open ports and service results are displayed in tables; port 111 and low-priority Windows RPC, NetBIOS, and HTTPAPI ports are omitted from the tables with a note pointing to the Nmap evidence. Duplicate version headers, routine timestamps and SSH host-key fingerprints are omitted from the terminal; certificate names and validity, SMB details and clock skew are summarized. Full script output is preserved in the Nmap evidence.
4. If `--udp` is enabled, scans the selected common UDP ports, immediately displays the results, then runs `-sC -sV` only on UDP ports reported `open` and displays the results.
5. Reports `open|filtered` UDP ports separately as ambiguous, not confirmed open. Port 111 is omitted from the tables for both protocols.
6. With `--check`, runs applicable service checks, DNS enumeration and ffuf automatically, sharing the `--jobs` limit.
7. Runs follow-ups when earlier results reveal them, such as FTP listings and downloads, NFS exports and mounts, or discovered subdomains that already resolve to the scanned target.

By default, ScanPilot stops after port scanning and service detection. Pass `--check` to run additional checks and follow-ups automatically, including in non-interactive runs. Jobs share the `--jobs` limit. The terminal shows per-target scan phases and concise results. Interactive progress bars show Nmap's reported percentage for its current scan task, not an estimate of the entire target; phases without a percentage remain indeterminate. Multiple targets also have a separate processed-target counter. A red dot marks information found automatically, a green check marks a negative result, and a yellow exclamation mark indicates a skipped or failed check requiring attention. Checks include WhatWeb technology fingerprints, FTP access, NFS exports, registered RPC services, DNS root SOA queries, SMB share listing with an empty username and password, and unauthenticated Redis PING. SMB is checked separately on each detected SMB TCP port; the server may map empty credentials to a guest account. NFS and RPC checks run once per host. SSH and database logins requiring credentials, FTPS and unsupported services are omitted from the additional-checks display and recorded as skipped in `service-checks.txt`. Full tool output is saved in that file in the target's evidence folder. Missing tools, failures, timeouts and unrecognized output are reported explicitly and result in a nonzero exit status.

Identical successful SMB summaries on ports 139 and 445 are displayed only for port 445; both checks remain in the evidence. Different results and errors remain visible.

FTP directory listings are formatted as tables with names, sizes and permissions when available; unrecognized formats are shown without guessing. When Nmap results were displayed during the current run, duplicate FTP login and HTTP fingerprint information is omitted from the additional-checks output. New findings, changed results and errors remain visible, and the complete checks are saved in `service-checks.txt`. Reused scans retain their own additional-check output because their Nmap tables are not displayed again.

When DNS is detected on port 53, `--check` automatically attempts a direct zone transfer and Fierce enumeration. `--dns-domain` takes precedence; otherwise, the first certificate common name or DNS subject alternative name is used, or the target hostname if it is a fully qualified domain name. Certificate names are unverified hints and may not be authorized zones. If no domain is available, both checks are skipped with a warning; supply `--dns-domain` to run them. ScanPilot runs `dig` to attempt a direct TCP zone transfer against the scanned IP, even if only UDP DNS was detected; its output is saved in `axfr-<domain>.txt`. Fierce uses the target as its initial DNS resolver, attempts a zone transfer against the discovered authoritative server, and performs broader DNS enumeration, including reverse lookups of nearby IP addresses. Fierce may contact other DNS servers and names, so verify they are in scope. Fierce uses TCP for DNS queries when only TCP port 53 was detected. Nonstandard DNS ports are skipped. Fierce output is saved in `fierce-<domain>.txt`. The direct transfer is limited to 15 seconds or `--timeout` if shorter; Fierce is limited by `--timeout`. Errors and inconclusive transfers are reported explicitly.

For each in-domain subdomain in a completed direct zone transfer's A or AAAA records or a Fierce `Found:` line, ScanPilot runs ffuf on the original target's eligible web ports only if the hostname already resolves exclusively to the scanned target IP. It does not modify the system hosts file. Names that do not resolve to that IP are reported and skipped. If the scan did not record an IP for a hostname target, ScanPilot skips direct AXFR and subdomain web enumeration rather than guessing. Subdomain evidence is kept separately under `subdomains/<hostname>/` in the target's run folder. Other record types and Fierce's zone-transfer output are not automatically added.

With `--check`, ScanPilot searches the current `--output-dir` for the newest complete scan for each target and automatically reuses it. Pass `--fresh` to run Nmap again. With `--udp`, the saved scan must also cover at least the requested number of UDP ports; without `--udp`, only its TCP results are used. Invalid or incomplete saved results are reported and skipped. Reused results may be stale, and checks still make new connections. The new run keeps its own check evidence and a `scan-source.txt` pointing to the original evidence; the original scan is not overwritten. Nmap is not required if all targets reuse saved results.

With `--check`, when Nmap cannot identify an open service, ScanPilot tries its existing checks for standard FTP (21/tcp), DNS (53/tcp and udp), HTTP (80, 8008 and 8080/tcp), HTTPS (443 and 8443/tcp), RPC (111/tcp and udp), SMB (139 and 445/tcp), NFS (2049/tcp and udp) and Redis (6379/tcp) ports. These are labelled as unconfirmed port hints, not fingerprints; a positively identified service takes precedence. HTTP port hints run the technology check but do not trigger ffuf. Successful SMB2 host scripts also provide host-level SMB evidence, but do not identify which port responded.

When `rpcinfo` reports an NFS or mountd RPC program, ScanPilot also checks NFS exports even if Nmap identified the port as another RPC service. Exports, listings and mount paths are grouped beneath a detected NFS or mountd port, or a matching NFS RPC registration. They remain labelled as host-level results and are shown separately when no suitable port is available.

For an open TCP port that Nmap labels `ftp` only from its port table, a successful `ftp-anon` script result also triggers the FTP check. ScanPilot labels this as script evidence. Other table-only guesses are not treated as confirmed services.

With `--check`, ScanPilot reuses a positive Nmap `ftp-anon` result and a complete listing instead of repeating them. If Nmap did not confirm anonymous access, ScanPilot tries the `ftp` username and reports anonymous access as inconclusive. Use `--ftp-retry-anonymous` to retry it. Successful logins trigger a fresh listing when needed and an automatic recursive download with GNU `wget` into `ftp-<port>` in the target's evidence folder. Downloads have **no size cap or total time limit** and can take a long time or exhaust disk space. Per-connection timeouts still apply. A separate download log and the download result are preserved as evidence; partial downloads and errors are reported. Symbolic links to files are retrieved; `wget` does not recursively traverse symbolic links to directories.

With `--check` on Linux, ScanPilot automatically mounts listed NFS exports under that target's evidence directory. It uses non-interactive sudo when necessary and reports an error if root or non-interactive sudo is unavailable. It tries a read-write mount first, then read-only if mounting read-write fails. A read-write mount request does not guarantee write access: server-side export and file permissions still apply. Mounts use `nosuid`, `nodev` and `noexec`; read-write mounts use hard NFS semantics and may block if the server becomes unavailable. ScanPilot tries the default NFS version and then 4.2, 4.1, 4.0 and 3.

ScanPilot lists each export's top-level entries. If listing as root fails and the export's numeric owner is visible and nonzero, it retries as that UID and GID without creating an account. Root squash cannot be determined reliably from a failed listing, and the visible owner may not be the identity needed for access.

For retained mounts, ScanPilot checks whether the invoking user can read the entire export. If not, it attempts to copy the entire tree into the evidence directory using root or the export's numeric owner, then makes the local copy accessible to the invoking user. **Copies have no size or total time limit** and can take a long time or exhaust disk space. Symlinks are copied as links without following them; special files cause an explicit failure. Original ownership, permissions and other metadata are not preserved, and a changing export is not a snapshot. After a successful copy, ScanPilot unmounts and removes only its local mount directory, leaving the remote export unchanged. If checking or copying fails, it reports any partial copy and retains the mount. If no copy is needed, the mount remains active. Retained mounts and unmount commands are displayed; cleanup failures are reported for manual intervention.

ffuf runs automatically with `-ac -ic -recursion -recursion-depth 3` and saves JSON results and a separate output log in the target's evidence folder. It shares the `--jobs` limit with other checks. ScanPilot displays each URL, response status and size, and reports request errors when ffuf records them. The default wordlist is `/usr/share/seclists/Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt`; use `--wordlist` to change it. A missing wordlist is reported as an error without blocking other checks.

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
        ├── ftp-21/
        ├── ftp-21-download.log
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
- With `--check`, service checks make additional connections, including FTP and SMB anonymous login attempts. Most operations have a timeout of 15 seconds, or `--timeout` if shorter. FTP downloads have per-connection timeouts but no total duration or size limit.
- WhatWeb uses aggression level one and does not follow redirects, so it only fingerprints the detected URL.
- NFS export listing requires the mount service and may not work with NFSv4-only servers. An accepted Redis PING does not imply other commands are permitted.
- With `--check`, recursive web enumeration runs without prompting and generates additional requests; verify the target and permitted scope before running it.
- UDP scans may require elevated privileges. Errors are retained in the per-target log and reported rather than silently treated as success.
