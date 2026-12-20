import argparse
import concurrent.futures
import datetime as dt
import ipaddress
import json
import os
import queue
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path
from textwrap import dedent
from typing import Callable, Literal

from rich.console import Console, Group
from rich.padding import Padding
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.text import Text
from rich.table import Table
from rich_argparse import RawDescriptionRichHelpFormatter

from . import __version__
from .scanner import (
    DetectedService,
    HostDiscovery,
    NmapScript,
    PortDiscovery,
    ScanError,
    ScanResult,
    ServiceDetection,
    ServiceObservation,
    WebService,
    _web_url,
    load_saved_scan,
    scan_target,
    target_directory_name,
)
from .reporting import summarize_service
from .followups import FollowupFailures, FollowupPlan, FollowupScheduler, collect_followups
from .service_checks import (
    ServiceCheck, ServiceCheckPlanItem, _command_check, _ftp_download, _nfs_exports,
    _nfs_mount_check, _rpc_rows, execute_service_check, plan_service_check_followups,
    plan_service_checks, run_service_checks,
)
from .targets import TargetError, load_targets, validate_target

_HOSTS_PATH = Path("/etc/hosts")


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scanpilot",
        description="Scan authorised targets and collect service evidence.",
        formatter_class=RawDescriptionRichHelpFormatter,
        epilog=dedent("""\
            Examples:
              scanpilot 192.0.2.10
              scanpilot app.example.test --udp
              scanpilot app.example.test --check
              scanpilot -iL targets.txt --jobs 2
              scanpilot -iL targets.txt --udp --udp-top-ports 100
        """),
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}",
        help="Show the installed version and exit",
    )
    targets = parser.add_mutually_exclusive_group(required=True)
    targets.add_argument("target", nargs="?", help="Single IP address or hostname")
    targets.add_argument(
        "-iL", "--targets-file", type=Path,
        help="File containing one target per line, instead of a positional target",
    )
    scan = parser.add_argument_group("scan options")
    scan.add_argument("--udp", action="store_true", help="Also scan selected UDP ports")
    scan.add_argument(
        "--check", action="store_true",
        help="Run applicable service checks after service detection; offer to reuse a previous scan interactively",
    )
    scan.add_argument(
        "--udp-top-ports",
        type=int,
        choices=(20, 100, 1000),
        default=100,
        help="Common UDP ports to check when --udp is enabled (default: 100)",
    )
    scan.add_argument(
        "--jobs", type=_positive_int, choices=range(1, 5), default=1,
        help="Maximum concurrent target scans or approved checks; higher values increase load (default: 1)",
    )
    scan.add_argument(
        "--timeout", type=_positive_int, default=1200, metavar="SECONDS",
        help=(
            "Maximum seconds per Nmap command, not per target; host discovery is capped at "
            "30 seconds and service checks at 15 (default: 1200)"
        ),
    )
    scan.add_argument(
        "--timing", type=int, choices=(2, 3, 4), default=3,
        help="Nmap timing template: 2 is slower, 3 is normal, 4 is faster and more aggressive (default: 3)",
    )
    output = parser.add_argument_group("output and tools")
    output.add_argument(
        "--output-dir", type=Path, default=Path("scans"), metavar="DIR",
        help="Parent directory for a timestamped run folder containing scan evidence (default: scans)",
    )
    output.add_argument("--nmap", default="nmap", help="Nmap executable or path (default: nmap)")
    output.add_argument(
        "--wordlist",
        type=Path,
        default=Path("/usr/share/seclists/Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt"),
        help="Wordlist for optional ffuf scans (default: SecLists DirBuster medium)",
    )
    return parser


def _print_section(console: Console, title: str) -> None:
    console.print(Text(f"\n[{title}]\n", style="bold cyan"))


def _prompt_input(console: Console, prompt: str) -> str:
    try:
        return console.input(Text(prompt))
    finally:
        console.print()


def _approve(prompt: str, console: Console, errors: Console) -> bool:
    if not sys.stdin.isatty() or not console.is_terminal:
        errors.print(Text.assemble(("[!]", "yellow"), f" {prompt}: skipped (non-interactive)."))
        return False
    while True:
        try:
            answer = _prompt_input(console, f"{prompt}? [y/N]: ").strip().lower()
        except EOFError as exc:
            raise ScanError("Input ended while requesting check approval") from exc
        if answer in {"", "n", "no"}:
            console.print(Text(f"Skipped: {prompt}", style="dim"))
            return False
        if answer in {"y", "yes"}:
            return True
        console.print(Text("Please enter y or n.", style="yellow"))


def _get_targets(args: argparse.Namespace) -> list[str]:
    if args.target is not None:
        return [validate_target(args.target)]
    return load_targets(args.targets_file)


def _new_run_directory(base: Path, label: str) -> Path:
    timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    name = f"{target_directory_name(label)}_{timestamp}"
    base.mkdir(parents=True, exist_ok=True)
    suffix = 1
    while True:
        run_directory = base / (name if suffix == 1 else f"{name}_{suffix}")
        try:
            run_directory.mkdir(exist_ok=False)
            return run_directory
        except FileExistsError:
            suffix += 1


def _choose_saved_scans(
    targets: list[str], args: argparse.Namespace, console: Console, errors: Console
) -> dict[str, ScanResult]:
    if not args.check or not sys.stdin.isatty() or not console.is_terminal:
        return {}
    if not args.output_dir.exists():
        return {}
    try:
        runs = []
        for path in args.output_dir.iterdir():
            match = re.search(r"_(\d{8}-\d{6})(?:_(\d+))?$", path.name)
            if path.is_dir() and match:
                runs.append((match.group(1), int(match.group(2) or 1), path))
        runs.sort(key=lambda item: (item[0], item[1]), reverse=True)
    except OSError as exc:
        raise ScanError(f"Cannot search previous scans in {args.output_dir}: {exc}") from exc

    selected: dict[str, ScanResult] = {}
    for target in targets:
        for _, _, run in runs:
            directory = run / target_directory_name(target)
            if not directory.is_dir() or (directory / "scan-source.txt").is_file():
                continue
            try:
                saved = load_saved_scan(target, directory, args.udp, args.udp_top_ports)
            except ScanError as exc:
                errors.print(Text.assemble(("[!]", "yellow"), f" Cannot reuse {directory}: {exc}"))
                continue
            console.print(Text(
                f"Saved scan for {target}: {directory} "
                "(results may be stale; checks make new connections)."
            ))
            while True:
                try:
                    answer = console.input(Text("Use these results for checks? [Y/n]: ")).strip().lower()
                except EOFError as exc:
                    raise ScanError("Input ended while choosing whether to reuse scan results") from exc
                if answer in {"", "y", "yes", "n", "no"}:
                    break
                console.print(Text("Please enter y or n.", style="yellow"))
            if answer in {"", "y", "yes"}:
                selected[target] = saved
            break
    return selected


def _reuse_scan(saved: ScanResult, run_directory: Path, udp: bool) -> ScanResult:
    directory = run_directory / target_directory_name(saved.target)
    try:
        directory.mkdir(parents=True, exist_ok=False)
        (directory / "scan-source.txt").write_text(
            f"Target: {saved.target}\nSaved scan evidence: {saved.directory.resolve()}\n"
            f"Protocols: {'TCP and UDP' if udp else 'TCP'}\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise ScanError(f"Cannot record saved scan source in {directory}: {exc}") from exc
    return replace(saved, directory=directory)


def _scan_one(
    target: str,
    args: argparse.Namespace,
    run_directory: Path,
    on_phase: Callable[[str], None],
    on_progress: Callable[[str, float], None] | None,
    on_discovery: Callable[[HostDiscovery], None],
    on_ports: Callable[[PortDiscovery], None],
    on_services: Callable[[ServiceDetection], None],
) -> ScanResult:
    return scan_target(
        target=target,
        directory=run_directory / target_directory_name(target),
        timing=args.timing,
        timeout=args.timeout,
        udp=args.udp,
        udp_top_ports=args.udp_top_ports,
        nmap=args.nmap,
        on_phase=on_phase,
        on_progress=on_progress,
        on_discovery=on_discovery,
        on_ports=on_ports,
        on_services=on_services,
    )


def _compact_output(value: str, limit: int = 240) -> str:
    safe = "".join(
        char if char.isprintable() or char.isspace() else f"\\x{ord(char):02x}"
        for char in value
    )
    text = " ".join(safe.split())
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _is_low_priority_table_port(service: DetectedService) -> bool:
    if service.port == 111:
        return True
    if service.protocol != "tcp":
        return False
    if service.port in {135, 139, 47001}:
        return True
    return 49152 <= service.port <= 65535 and service.name in {"msrpc", "unknown"}


def _print_ports(target: str, discovery: PortDiscovery, console: Console) -> None:
    protocol = discovery.protocol.upper()
    title = f"{protocol} Port Discovery" if discovery.ambiguous else f"{protocol} Open Ports"
    heading = Text(f"\n[{target} | {title}]\n", style="bold cyan")
    if discovery.services:
        description = Text("Service names are unverified Nmap port-based hints.", style="dim")
    else:
        description = Text(f"No confirmed open {protocol} ports.")

    if not discovery.services and not discovery.ambiguous:
        console.print(Group(heading, description))
        return

    table = Table()
    table.add_column("Port", style="cyan")
    table.add_column("State")
    table.add_column("Service")
    hidden_count = 0
    for item in discovery.services:
        service = item.service
        if _is_low_priority_table_port(service):
            hidden_count += 1
            continue
        table.add_row(
            f"{service.port}/{service.protocol}", Text("open", style="green"),
            Text(_compact_output(service.name)),
        )
    for port in discovery.ambiguous:
        if port == 111:
            hidden_count += 1
            continue
        table.add_row(f"{port}/udp", Text("open|filtered (ambiguous)", style="yellow"), "-")
    parts = [heading, description, table]
    if hidden_count:
        parts.append(Text(
            f"Not all ports are shown ({hidden_count} low-priority ports omitted); "
            f"see {discovery.protocol}-ports.nmap for full details.",
            style="dim",
        ))
    console.print(Group(*parts))


def _script_summary(script: NmapScript, version: str = "") -> str | None:
    output = script.output.strip()
    if script.name == "ssh-hostkey":
        return None
    if re.search(r"(?im)^[ \t]*ERROR(?:\b|:)", output):
        return output
    if script.name == "http-server-header" and len(output.splitlines()) == 1:
        header_tokens = set(re.findall(r"[a-z0-9.]+", output.lower()))
        version_tokens = set(re.findall(r"[a-z0-9.]+", version.lower()))
        if header_tokens and header_tokens <= version_tokens:
            return None
    if script.name == "dns-nsid":
        match = re.fullmatch(r"bind\.version:\s*(\S+)", output, re.IGNORECASE)
        detected = re.search(r"\b\d[\w.+~-]*", version)
        if match and detected:
            reported, known = match.group(1).lower(), detected.group().lower()
            if reported == known or reported.startswith(f"{known}-"):
                return None
    if script.name == "ssl-date" and output == "TLS randomness does not represent time":
        return None
    if script.name == "tls-alpn" and output == "http/1.1":
        return None
    if script.name == "ssl-cert":
        parts = []
        common_name = re.search(r"\bcommonName=([^/\r\n,]+)", output, re.IGNORECASE)
        if common_name:
            parts.append(f"CN: {_compact_output(common_name.group(1), 80)}")
        for label in ("Not valid before", "Not valid after"):
            match = re.search(rf"\b{label}:\s*(\S+)", output, re.IGNORECASE)
            if match:
                parts.append(f"{label}: {match.group(1)}")
        names = re.findall(r"\bDNS:([^,\s]+)", output, re.IGNORECASE)
        if names:
            parts.append(f"DNS: {_compact_output(', '.join(names), 80)}")
        if parts:
            return "; ".join(parts)
    if script.name == "clock-skew":
        mean = re.search(r"\bmean:\s*([^,\r\n]+)", output, re.IGNORECASE)
        deviation = re.search(r"\bdeviation:\s*([^,\r\n]+)", output, re.IGNORECASE)
        if mean:
            return f"Mean: {mean.group(1).strip()}" + (
                f"; deviation: {deviation.group(1).strip()}" if deviation else ""
            )
    if script.name == "smb-security-mode":
        parts = []
        for key, label in (
            ("account_used", "Account"),
            ("authentication_level", "Authentication"),
            ("message_signing", "Signing"),
        ):
            match = re.search(rf"(?im)^[ \t]*{key}:[ \t]*([^\r\n]+)", output)
            if match:
                parts.append(f"{label}: {match.group(1).strip()}")
        if parts:
            return "; ".join(parts)
    if script.name == "nbstat":
        parts = []
        for key in ("NetBIOS name", "NetBIOS user", "NetBIOS MAC"):
            match = re.search(rf"(?i)\b{key}:[ \t]*([^,\r\n]+)", output)
            if match:
                value = match.group(1).strip()
                if value and not value.lower().startswith("<unknown>"):
                    parts.append(f"{key}: {value}")
        if parts:
            return "; ".join(parts)
    if script.name == "smb-os-discovery":
        parts = []
        computer_name = None
        for key in ("OS", "Computer name", "Domain name", "FQDN"):
            match = re.search(rf"(?im)^[ \t]*{key}:[ \t]*([^\r\n]*)", output)
            if match:
                value = match.group(1).strip().strip("\x00").strip()
                if value and value.lower() != "<unknown>":
                    if key == "FQDN" and computer_name and value.casefold() == computer_name.casefold():
                        continue
                    parts.append(f"{key}: {value}")
                    if key == "Computer name":
                        computer_name = value
        if parts:
            return "; ".join(parts)
    if script.name == "smb2-time":
        lines = output.splitlines()
        if lines and all(re.fullmatch(
            r"\s*(?:date|start_date):\s*(?:\d{4}-\d\d-\d\dT\S+|N/A)\s*", line,
            re.IGNORECASE,
        ) for line in lines):
            return None
    return output


def _ftp_listing_rows(lines: list[str]) -> Table:
    table = Table(show_header=True, box=None, padding=(0, 2, 0, 0))
    table.add_column("Name")
    table.add_column("Size", justify="right")
    table.add_column("Permissions")
    for line in lines:
        writable = line.endswith(" [NSE: writeable]")
        line = line.removesuffix(" [NSE: writeable]")
        windows = re.fullmatch(
            r"\s*\d{2}-\d{2}-\d{2,4}\s+\d{1,2}:\d{2}(?:AM|PM)\s+(<DIR>|\d+)\s+(.+)",
            line, re.IGNORECASE,
        )
        unix = re.fullmatch(
            r"\s*([bcdlps-][rwxStTs-]{9}[+@.]?)\s+\d+\s+\S+\s+\S+\s+(\d+)\s+"
            r"\S+\s+\S+\s+\S+\s+(.+)", line,
        )
        if windows:
            size, name = windows.groups()
            table.add_row(Text(_compact_output(name)), "dir" if size.upper() == "<DIR>" else size, "-")
        elif unix:
            permissions, size, name = unix.groups()
            table.add_row(Text(_compact_output(name)), size, permissions + (" (NSE: writable)" if writable else ""))
        else:
            table.add_row(Text(_compact_output(line)), "-", "NSE: writable" if writable else "-")
    return table


def _ftp_nse_lines(script: NmapScript) -> list[str] | None:
    lines = script.output.splitlines()
    if not lines or not lines[0].startswith("Anonymous FTP login allowed"):
        return None
    return [
        line for line in lines[1:]
        if line.strip() and not line.startswith(("Only ", "Can't get directory listing:"))
    ]


def _print_services(target: str, detection: ServiceDetection, console: Console) -> None:
    protocol = detection.protocol.upper()
    heading = Text(f"\n[{target} | {protocol} Version and Default Scripts]\n", style="bold cyan")
    table = Table()
    table.add_column("Port", style="cyan")
    table.add_column("Service / Script")
    table.add_column("Version / Output", max_width=100, overflow="fold")
    hidden_count = 0
    for item in detection.services:
        service = item.service
        if _is_low_priority_table_port(service):
            hidden_count += 1
            continue
        name = _compact_output(service.name)
        if service.tls:
            name += " (TLS)"
        if service.smb_host_evidence:
            name += " (SMB host evidence; port unconfirmed)"
        elif service.ftp_script_evidence:
            name += " (FTP script evidence)"
        elif service.port_guess:
            name += " (standard port hint; unconfirmed)"
        elif item.guessed:
            name += " (port-based guess)"
        table.add_row(
            f"{service.port}/{service.protocol}", Text(name),
            Text(_compact_output(item.version) or "-"),
        )
        for script in item.scripts:
            ftp_lines = _ftp_nse_lines(script) if script.name == "ftp-anon" else None
            if ftp_lines is not None:
                listing = _ftp_listing_rows(ftp_lines[:20]) if ftp_lines else None
                extras = [
                    _compact_output(line) for line in script.output.splitlines()[1:]
                    if line.startswith(("Only ", "Can't get directory listing:"))
                ]
                if len(ftp_lines) > 20:
                    extras.append("More entries in Nmap evidence")
                parts = [Text(_compact_output(script.output.splitlines()[0]))]
                if listing is not None:
                    parts.append(listing)
                parts.extend(Text(extra) for extra in extras)
                table.add_row("", Text("Script: ftp-anon"), Group(*parts))
                continue
            summary = _script_summary(script, item.version)
            if summary is None:
                continue
            table.add_row(
                "", Text(f"Script: {_compact_output(script.name)}"),
                Text(_compact_output(summary) or "(no output)"),
            )
    for port in detection.missing_ports:
        if port == 111:
            hidden_count += 1
            continue
        table.add_row(
            f"{port}/{detection.protocol}", "-",
            Text("Not reported open in service scan", style="yellow"),
        )
    for script in detection.host_scripts:
        summary = _script_summary(script)
        if summary is None:
            continue
        table.add_row(
            "Host", Text(f"Script: {_compact_output(script.name)}"),
            Text(_compact_output(summary) or "(no output)"),
        )
    notes = [
        Text(
            f"Script output may be abbreviated, summarized or omitted; full output: "
            f"{detection.protocol}-services.nmap / .xml",
            style="dim",
        )
    ]
    if hidden_count:
        notes.append(Text(
            f"Not all ports are shown ({hidden_count} low-priority ports omitted); "
            f"see {detection.protocol}-ports.nmap and "
            f"{detection.protocol}-services.nmap for full details.",
            style="dim",
        ))
    console.print(Group(heading, table, *notes))


def _print_result(result: ScanResult, console: Console) -> None:
    console.print()
    console.print(Text.assemble(("[*]", "cyan"), f" Evidence: {result.directory}"))


def _print_nfs_exports(
    checks: tuple[ServiceCheck, ...],
    console: Console,
    errors: Console,
    heading: str,
    indent: int = 0,
) -> bool:
    check = next(item for item in checks if item.service == "NFS")
    exports = _nfs_exports(check.details) if check.status == "success" else None
    status = check.status
    detail = ""
    parse_error = status == "success" and exports is None
    if parse_error:
        status, detail = "error", "Could not interpret tool output; see service-checks.txt"
    elif status != "success":
        _, detail = summarize_service(DetectedService(0, "tcp", "nfs"), checks)
    elif not exports:
        status, detail = "negative", "No exports listed"

    symbols = {
        "success": ("●", "red"), "negative": ("✔", "green"),
        "skipped": ("!", "yellow"), "error": ("!", "yellow"),
    }

    def line(text: str, level: int, state: str | None = None) -> None:
        safe = "".join(char if char.isprintable() else f"\\x{ord(char):02x}" for char in text)
        destination = errors if state == "error" else console
        if state is None:
            rendered = Text(safe)
        else:
            symbol, style = symbols[state]
            rendered = Text.assemble((symbol, style), f" {safe}")
        destination.print(Padding(rendered, (0, 0, 0, level), expand=False))

    line(f"{heading}{': ' + detail if detail else ''}", indent, status)
    if not exports:
        return parse_error
    mounts = [item for item in checks if item.service == "NFS mount"]
    matched: set[str] = set()
    for export, clients in exports:
        client_text = (
            f" {clients}" if clients.startswith("(") and clients.endswith(")")
            else f" ({clients})" if clients else ""
        )
        mount = next((item for item in mounts if item.action == f"Inspecting {export}"), None)
        if mount is not None:
            matched.add(mount.action)
        line(f"{export}{client_text}", indent + 2, mount.status if mount else "success")
        if mount is None:
            continue
        if mount.nfs_files is not None:
            line(f"Files: {', '.join(mount.nfs_files) if mount.nfs_files else 'empty'}", indent + 4)
            if mount.nfs_context:
                line(f"Access: {mount.nfs_context}", indent + 4)
            if mount.status == "error":
                line(f"Details: {mount.summary or mount.details}", indent + 4, "error")
        else:
            message = (mount.summary or mount.details).removeprefix(f"{export}: ")
            line(f"Details: {message}", indent + 4, "error" if mount.status == "error" else None)
        if mount.mountpoint and mount.nfs_mount_mode:
            mode = "read-write requested; server permissions apply" if mount.nfs_mount_mode == "rw" else "read-only"
            line(f"Mounted: {mount.mountpoint} ({mode})", indent + 4)
            line(f"Unmount: sudo umount -- {shlex.quote(mount.mountpoint)}", indent + 4)
        if mount.nfs_copy_path:
            line(f"Copied: {mount.nfs_copy_path}", indent + 4)
            if not mount.mountpoint:
                line("Original mount unmounted after copy", indent + 4)
    for mount in mounts:
        if mount.action not in matched:
            line(mount.summary or mount.details, indent + 2, mount.status)
    return parse_error


def _print_checks(
    result: ScanResult,
    timeout: int,
    console: Console,
    errors: Console,
    on_start: Callable[[str, str], None],
    mount_check: Callable[[str, str, int], ServiceCheck] | None = None,
    before_output: Callable[[], None] = lambda: None,
    pending_ftp: list[tuple[ScanResult, ServiceCheck]] | None = None,
    prepared_checks: list[ServiceCheck] | None = None,
) -> int:
    checks = (
        prepared_checks if prepared_checks is not None
        else run_service_checks(result, min(timeout, 15), on_start, lambda _: None, mount_check)
    )
    if pending_ftp is not None:
        pending_ftp.extend(
            (result, check) for check in checks
            if check.status == "success" and check.username is not None
            and check.service.startswith("FTP ")
        )
    before_output()
    failures = sum(check.status == "error" for check in checks)
    if checks:
        evidence = result.directory / "service-checks.txt"
        try:
            hints = [
                f"Service identification: {service.port}/{service.protocol} {service.name} "
                "(standard port hint; unconfirmed)"
                for service in result.services if service.port_guess
            ]
            evidence.write_text(
                "\n\n".join(
                    hints + [
                    f"{check.service}: {check.action} [{check.status}]\n{check.details}"
                    for check in checks
                    ]
                ) + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            errors.print(Text.assemble(("[-]", "red"), f" Cannot write {evidence}: {exc}"))
            failures += 1

    detected = {(service.port, service.protocol): service for service in result.services}
    observations = {
        (item.service.port, item.service.protocol): item for item in result.displayed_services
        if not _is_low_priority_table_port(item.service)
    }
    parse_errors: set[str] = set()
    ports: list[tuple[int, Literal["tcp", "udp"]]] = [(port, "tcp") for port in result.tcp_open] + [
        (port, "udp") for port in result.udp_open
    ]
    has_nfs = any(check.service == "NFS" for check in checks)
    nfs_parent = next(
        (key for key in ports if key in detected and detected[key].name == "nfs"), None
    ) if has_nfs else None
    rpc = next((check for check in checks if check.service == "RPC" and check.status == "success"), None)
    rows = _rpc_rows(rpc.details) if rpc is not None else None
    if has_nfs and nfs_parent is None and rows is not None:
        nfs_parent = next((
            key for key in ports
            if key in detected and detected[key].name in {"rpcbind", "nlockmgr", "mountd"}
            and any(program == "100003" and port == key[0] and protocol in {key[1], key[1] + "6"}
                    for program, _, protocol, port, _ in rows)
        ), None)
    if has_nfs and nfs_parent is None:
        nfs_parent = next(
            (key for key in ports if key in detected and detected[key].name == "mountd"), None
        )
    nfs_shown = False
    displayed = 0
    duplicates_hidden = False
    smb_139 = detected.get((139, "tcp"))
    smb_445 = detected.get((445, "tcp"))
    duplicate_smb = False
    if (
        smb_139 is not None and smb_445 is not None
        and (139, "tcp") in ports and (445, "tcp") in ports
        and smb_139.name in {"microsoft-ds", "netbios-ssn"}
        and smb_445.name in {"microsoft-ds", "netbios-ssn"}
        and (smb_139.port_guess, smb_139.smb_host_evidence)
        == (smb_445.port_guess, smb_445.smb_host_evidence)
    ):
        first = summarize_service(smb_139, checks)
        second = summarize_service(smb_445, checks)
        duplicate_smb = first == second and first[0] in {"success", "negative"}
    for port, protocol in ports:
        service = detected.get((port, protocol), DetectedService(port, protocol, "unknown"))
        if (port, protocol) == (139, "tcp") and duplicate_smb:
            continue
        if service.name == "nfs" and (port, protocol) != nfs_parent:
            continue
        if (port, protocol) == nfs_parent and (
            service.name == "nfs" or (
                service.name == "mountd" and not any(check.service == "RPC" for check in checks)
            )
        ):
            port_label = f"{port}/{protocol}"
            hint = " (standard port hint; service unconfirmed)" if service.port_guess else ""
            if _print_nfs_exports(
                checks, console, errors, f"{port_label:<11} {service.name:<12} NFS exports (host){hint}"
            ):
                parse_errors.add("NFS")
            nfs_shown = True
            displayed += 1
            continue
        if service.name == "nfs":
            labels = {"NFS"}
        elif service.name in {"rpcbind", "nlockmgr", "mountd"}:
            labels = {"RPC", "NFS"} if service.name == "mountd" else {"RPC"}
        else:
            labels = {f"{service.name.upper()} {port}/{protocol}"}
        if service.name == "ftps" or not any(
            check.service in labels and check.action not in {"Login", "Service check"}
            for check in checks
        ):
            continue
        observation = observations.get((port, protocol))
        if service.name == "ftp":
            login = next((check for check in checks if check.service == f"FTP {port}/tcp"), None)
            listing = next((check for check in checks if check.service == f"FTP listing {port}/tcp"), None)
            if login is not None and login.status == "success":
                script = next((
                    script for script in observation.scripts
                    if script.name == "ftp-anon" and _ftp_nse_lines(script) is not None
                ), None) if observation else None
                duplicate_login = (
                    script is not None and login.username == "anonymous"
                )
                if not duplicate_login:
                    console.print(Text.assemble(
                        ("●", "red"), f" {port}/tcp      ftp          {_compact_output(login.details)}"
                    ))
                    displayed += 1
                else:
                    duplicates_hidden = True
                if listing is not None and listing.status == "success":
                    lines = [] if listing.details == "Empty directory." else listing.details.splitlines()
                    console.print(Text.assemble(
                        ("●", "red"), f" {port}/tcp      ftp          Top-level listing:"
                    ))
                    if lines:
                        console.print(Padding(_ftp_listing_rows(lines[:20]), (0, 0, 0, 2), expand=False))
                        if len(lines) > 20:
                            console.print(Text(f"  {len(lines) - 20} more FTP entries; see service-checks.txt"))
                    else:
                        console.print(Text("  FTP directory is empty."))
                    displayed += 1
                elif listing is not None:
                    errors.print(Text.assemble(
                        ("!", "yellow"), f" {port}/tcp      ftp          {_compact_output(listing.summary or listing.details)}"
                    ))
                    displayed += 1
                continue
        status, details = summarize_service(service, checks, observation)
        if service.name.startswith("http") and status == "success" and details == "No additional technologies identified":
            duplicates_hidden = True
            continue
        if status == "error" and details.startswith("Could not interpret tool output"):
            if service.name == "nfs" or (
                service.name == "mountd" and not any(check.service == "RPC" for check in checks)
            ):
                key = "NFS"
            elif service.name in {"rpcbind", "nlockmgr", "mountd"}:
                key = "RPC"
            else:
                key = f"{service.name} {port}/{protocol}"
            parse_errors.add(key)
        details = "".join(
            char if char.isprintable() else f"\\x{ord(char):02x}" for char in details
        )
        symbol, style = {
            "success": ("●", "red"),
            "negative": ("✔", "green"),
            "skipped": ("!", "yellow"),
            "error": ("!", "yellow"),
        }[status]
        destination = errors if status == "error" else console
        port_label = f"{port}/{protocol}"
        if service.smb_host_evidence:
            details = f"SMB host-script evidence; port unconfirmed. {details}"
        elif service.ftp_script_evidence:
            details = f"FTP script evidence. {details}"
        elif service.port_guess:
            details = f"Standard port hint; service unconfirmed. {details}"
        destination.print(Text.assemble(
            (symbol, style), f" {port_label:<11} {service.name:<12} {details}"
        ))
        if (port, protocol) == nfs_parent:
            if _print_nfs_exports(checks, console, errors, "NFS exports (host)", 2):
                parse_errors.add("NFS")
            nfs_shown = True
        displayed += 1
    if not nfs_shown and has_nfs:
        if _print_nfs_exports(checks, console, errors, "NFS (host)  Exports"):
            parse_errors.add("NFS")
        displayed += 1
    if not displayed:
        message = (
            "No new additional check findings; see service-checks.txt for full results."
            if duplicates_hidden else "No additional automated checks for detected ports."
        )
        console.print(Text(message, style="dim"))
    failures += len(parse_errors)
    return failures


def _fierce_subdomains(
    output: str, domain: str
) -> tuple[tuple[tuple[str, str], ...], tuple[str, ...]]:
    found: dict[str, str] = {}
    rejected = []
    for line in output.splitlines():
        if not line.startswith("Found:"):
            continue
        match = re.fullmatch(r"Found:\s+([^\s()]+)\s+\(([^()\s]+)\)\s*", line)
        if match is None:
            rejected.append(line)
            continue
        try:
            name = validate_target(match.group(1)).lower()
            address = str(ipaddress.ip_address(match.group(2)))
        except (TargetError, ValueError):
            rejected.append(line)
            continue
        if not name.endswith("." + domain.lower()):
            rejected.append(line)
        elif name not in found:
            found[name] = address
    return tuple(found.items()), tuple(rejected)


def _axfr_subdomains(
    output: str, domain: str
) -> tuple[tuple[tuple[str, str], ...], tuple[str, ...]]:
    records: list[list[str]] = []
    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        fields = line.split()
        if len(fields) < 5 or not fields[1].isdigit() or fields[2].upper() != "IN":
            raise ScanError(f"Unrecognized AXFR record: {_compact_output(line)}")
        records.append(fields)
    footer = re.search(r"(?m)^;;\s*XFR size:\s*(\d+)\s+records\b", output)
    if footer is None or len(records) < 2 or int(footer.group(1)) != len(records):
        raise ScanError("AXFR output does not show a complete transfer")
    first, last = records[0], records[-1]
    if (
        first[0].rstrip(".").lower() != domain.lower()
        or last[0].rstrip(".").lower() != domain.lower()
        or first[3].upper() != "SOA" or last[3].upper() != "SOA"
        or len(first) != 11 or len(last) != 11
        or not all(part.isdigit() for part in first[6:11])
        or [part.lower() for part in first[4:]] != [part.lower() for part in last[4:]]
    ):
        raise ScanError("AXFR output has missing or inconsistent opening and closing SOA records")
    found: dict[str, str] = {}
    rejected = []
    for record in records[1:-1]:
        kind = record[3].upper()
        if kind not in {"A", "AAAA"}:
            continue
        if len(record) != 5:
            raise ScanError(f"Invalid AXFR address record: {_compact_output(' '.join(record))}")
        try:
            address = ipaddress.ip_address(record[4])
        except ValueError as exc:
            raise ScanError(f"Invalid AXFR address record: {_compact_output(' '.join(record))}") from exc
        if (kind == "A") != (address.version == 4):
            raise ScanError(f"Invalid AXFR address type: {_compact_output(' '.join(record))}")
        try:
            name = validate_target(record[0]).lower()
        except TargetError:
            rejected.append(" ".join(record))
            continue
        if name == domain.lower():
            continue
        if not name.endswith("." + domain.lower()):
            rejected.append(" ".join(record))
        elif name not in found:
            found[name] = str(address)
    return tuple(found.items()), tuple(rejected)


def _direct_axfr(
    result: ScanResult, server: str, domain: str, timeout: int, console: Console, errors: Console
) -> tuple[tuple[tuple[str, str], ...], int]:
    console.print(Text.assemble(
        ("[*]", "cyan"), f" {result.target}: Checking {domain} zone transfer directly against {server}"
    ))
    check = _command_check(
        "DNS", "Direct zone transfer", "dig",
        ["-r", f"@{server}", "-p", "53", domain, "AXFR", "+tries=1"], min(timeout, 15),
    )
    evidence = result.directory / f"axfr-{domain}.txt"
    try:
        evidence.write_text(
            f"Target: {result.target}\nDNS server: {server}\nDomain: {domain}\n"
            f"Status: {check.status}\n\n{check.details}\n", encoding="utf-8",
        )
    except OSError as exc:
        errors.print(Text.assemble(("[-]", "red"), f" Cannot write {evidence}: {exc}"))
        return (), 1
    status = re.search(
        r"(?im)^;;\s*->>HEADER<<-.*\bstatus:\s*(REFUSED|NOTAUTH|NXDOMAIN)\b",
        check.details,
    )
    if status:
        console.print(Text.assemble(
            ("✔", "green"), f" {domain}: Direct zone transfer not completed ({status.group(1).upper()}); evidence: {evidence}"
        ))
        return (), 0
    if check.status != "success":
        errors.print(Text.assemble(
            ("[-]", "red"), f" {domain}: Direct zone transfer failed or was inconclusive: "
            f"{_compact_output(check.details)}; evidence: {evidence}"
        ))
        return (), 1
    try:
        subdomains, rejected = _axfr_subdomains(check.details, domain)
    except ScanError as exc:
        errors.print(Text.assemble(
            ("[-]", "red"), f" {domain}: {exc}; evidence: {evidence}"
        ))
        return (), 1
    for line in rejected:
        errors.print(Text.assemble(
            ("[!]", "yellow"), f" Ignoring invalid or out-of-domain AXFR hostname: {_compact_output(line)}"
        ))
    console.print(Text.assemble(
        ("●", "red"), f" {domain}: Direct zone transfer succeeded; "
        f"{len(subdomains)} subdomain(s) found; evidence: {evidence}"
    ))
    return subdomains, 0


def _hosts_content() -> str:
    try:
        return _HOSTS_PATH.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ScanError(f"Cannot read {_HOSTS_PATH}: {exc}") from exc


def _host_addresses(content: str, hostname: str) -> set[str]:
    addresses = set()
    for line in content.splitlines():
        fields = line.partition("#")[0].split()
        if len(fields) >= 2 and hostname in {name.rstrip(".").lower() for name in fields[1:]}:
            try:
                addresses.add(str(ipaddress.ip_address(fields[0])))
            except ValueError:
                addresses.add(fields[0])
    return addresses


def _add_hosts_entry(hostname: str, address: str, original: str) -> None:
    if _hosts_content() != original:
        raise ScanError(f"{_HOSTS_PATH} changed while awaiting confirmation; no entry was added")
    entry = ("" if not original or original.endswith("\n") else "\n") + f"{address}\t{hostname}\n"
    try:
        with _HOSTS_PATH.open("a", encoding="utf-8", newline="\n") as hosts:
            hosts.write(entry)
    except PermissionError:
        sudo, tee = shutil.which("sudo"), shutil.which("tee")
        if sudo is None or tee is None:
            raise ScanError(f"Cannot write {_HOSTS_PATH}; sudo and tee are required")
        try:
            completed = subprocess.run(
                [sudo, "--", tee, "-a", str(_HOSTS_PATH)], input=entry,
                text=True, capture_output=True, check=False,
            )
        except OSError as exc:
            raise ScanError(f"Cannot update {_HOSTS_PATH}: {exc}") from exc
        if completed.returncode:
            raise ScanError(
                f"Cannot update {_HOSTS_PATH}: sudo exited with status {completed.returncode}"
                + (f": {completed.stderr.strip()}" if completed.stderr.strip() else "")
            )
    except OSError as exc:
        raise ScanError(f"Cannot update {_HOSTS_PATH}: {exc}") from exc


def _prepare_subdomains(
    result: ScanResult, server: str, subdomains: tuple[tuple[str, str], ...],
    pending: list[ScanResult], console: Console, errors: Console,
) -> int:
    if not subdomains:
        return 0
    if sys.platform != "linux":
        errors.print(Text.assemble(
            ("[!]", "yellow"), " Adding discovered subdomains to /etc/hosts is supported on Linux only."
        ))
        return 0
    failures = 0
    for hostname, reported in subdomains:
        try:
            address = str(ipaddress.ip_address(server))
            if "%" in address:
                raise ScanError(f"Scoped IPv6 address cannot be added to {_HOSTS_PATH}: {address}")
            content = _hosts_content()
            existing = _host_addresses(content, hostname)
            if existing and existing != {address}:
                raise ScanError(
                    f"{hostname} already has conflicting {_HOSTS_PATH} entries: {', '.join(sorted(existing))}"
                )
            console.print(Text(
                f"DNS found {hostname} at {reported}; scanned target address: {address}."
            ))
            action = (
                f"Use existing {hostname} -> {address} entry for web enumeration"
                if existing else
                f"Add {hostname} -> {address} permanently to {_HOSTS_PATH} (may require sudo)"
            )
            while True:
                console.print()
                try:
                    answer = _prompt_input(console, f"{action}? [y/N]: ").strip().lower()
                except EOFError as exc:
                    raise ScanError("Input ended while confirming a hosts entry") from exc
                if answer in {"", "n", "no", "y", "yes"}:
                    break
                console.print(Text("Please enter y or n.", style="yellow"))
            if answer not in {"y", "yes"}:
                continue
            if not existing:
                _add_hosts_entry(hostname, address, content)
                console.print(Text.assemble(("[+]", "green"), f" Added {hostname} -> {address} to {_HOSTS_PATH}"))
            current = _host_addresses(_hosts_content(), hostname)
            if current != {address}:
                raise ScanError(f"Cannot verify a unique {hostname} -> {address} entry in {_HOSTS_PATH}")
            try:
                resolved = {
                    str(ipaddress.ip_address(item[4][0]))
                    for item in socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
                }
            except (OSError, ValueError) as exc:
                raise ScanError(f"Cannot verify resolution of {hostname}: {exc}") from exc
            if resolved != {address}:
                raise ScanError(f"{hostname} resolves to {', '.join(sorted(resolved)) or 'no address'}, not only {address}")
            if not any(service.port not in {5985, 5986, 47001} for service in result.web_services):
                console.print(Text.assemble(
                    ("[!]", "yellow"), f" {hostname}: No detected HTTP or HTTPS port eligible for ffuf."
                ))
            pending.append(replace(
                result, target=hostname, directory=result.directory / "subdomains" / hostname,
            ))
        except (ScanError, ValueError) as exc:
            errors.print(Text.assemble(("[-]", "red"), f" {exc}; web enumeration skipped."))
            failures += 1
    return failures


@dataclass(frozen=True)
class _DNSJob:
    result: ScanResult
    domain: str
    kind: Literal["axfr", "fierce"]
    server: str
    tcp: bool


def _plan_dns_jobs(
    results: list[ScanResult], console: Console, errors: Console
) -> list[_DNSJob]:
    jobs = []
    for result in results:
        dns = [service for service in result.services if service.name == "domain" and service.port == 53]
        if not dns:
            if any(service.name == "domain" for service in result.services):
                errors.print(Text.assemble(
                    ("[!]", "yellow"), f" {result.target}: DNS enumeration supports port 53 only; skipped."
                ))
            continue
        server = result.scanned_address
        if server is None:
            try:
                server = str(ipaddress.ip_address(result.target))
            except ValueError:
                errors.print(Text.assemble(
                    ("[!]", "yellow"), f" {result.target}: Scanned IP unavailable; "
                    "direct AXFR and subdomain web enumeration skipped."
                ))
        console.print(Text(
            f"{result.target}: Direct AXFR uses TCP port 53. Fierce can query other DNS servers "
            "and perform nearby reverse lookups; use only authorized domains."
        ))
        axfr = server is not None and _approve(
            f"{result.target}: Attempt direct DNS zone transfer", console, errors
        )
        fierce = _approve(f"{result.target}: Run Fierce DNS enumeration", console, errors)
        if not axfr and not fierce:
            continue
        suggestion = result.certificate_domains[0] if result.certificate_domains else None
        if result.certificate_domains:
            console.print(Text(
                f"Certificate domain hints: {', '.join(result.certificate_domains)} (not verified DNS zones)."
            ))
        while True:
            try:
                prompt = (
                    f"Domain for DNS enumeration on {result.target} [{suggestion}] (Enter to use, - to skip): "
                    if suggestion else f"Domain for DNS enumeration on {result.target} (Enter to skip): "
                )
                domain = _prompt_input(console, prompt).strip()
            except EOFError as exc:
                raise ScanError("Input ended while selecting DNS domain") from exc
            if domain == "-" or (not domain and suggestion is None):
                console.print(Text(f"Skipped: DNS enumeration for {result.target}", style="dim"))
                break
            domain = domain or suggestion or ""
            try:
                domain = validate_target(domain)
                try:
                    ipaddress.ip_address(domain)
                except ValueError:
                    pass
                else:
                    raise TargetError("Enter a domain name, not an IP address")
            except TargetError as exc:
                errors.print(Text.assemble(("[!]", "yellow"), f" Invalid domain: {exc}"))
                continue
            tcp = not any(service.protocol == "udp" for service in dns)
            if axfr:
                jobs.append(_DNSJob(result, domain, "axfr", server or result.target, tcp))
            if fierce:
                jobs.append(_DNSJob(result, domain, "fierce", server or result.target, tcp))
            break
    return jobs


def _execute_dns_job(
    job: _DNSJob, timeout: int, console: Console, errors: Console
) -> tuple[tuple[tuple[str, str], ...], int]:
    if job.kind == "axfr":
        return _direct_axfr(job.result, job.server, job.domain, timeout, console, errors)
    try:
        try:
            server = str(ipaddress.ip_address(job.server))
        except ValueError:
            addresses = socket.getaddrinfo(job.server, None, type=socket.SOCK_DGRAM)
            server = str(ipaddress.ip_address(addresses[0][4][0]))
    except (OSError, IndexError, ValueError) as exc:
        errors.print(Text.assemble(
            ("[-]", "red"), f" {job.result.target}: Cannot resolve DNS server address: {exc}"
        ))
        return (), 1
    args = ["--domain", job.domain, "--dns-servers", server]
    if job.tcp:
        args.append("--tcp")
    console.print(Text.assemble(
        ("[*]", "cyan"), f" {job.result.target}: Running Fierce for {job.domain} via {server}"
    ))
    check = _command_check("DNS", "Fierce enumeration", "fierce", args, timeout)
    evidence = job.result.directory / f"fierce-{job.domain}.txt"
    try:
        evidence.write_text(
            f"Target: {job.result.target}\nDNS server: {server}\nDomain: {job.domain}\n"
            f"Status: {check.status}\n\n{check.details}\n", encoding="utf-8"
        )
    except OSError as exc:
        errors.print(Text.assemble(("[-]", "red"), f" Cannot write {evidence}: {exc}"))
        return (), 1
    if check.status != "success":
        errors.print(Text.assemble(
            ("[-]", "red"), f" {job.result.target}: {_compact_output(check.details)}; evidence: {evidence}"
        ))
        return (), 1
    zone = re.search(r"^Zone:\s*(success|failure)\s*$", check.details, re.MULTILINE)
    if zone is None:
        errors.print(Text.assemble(
            ("[-]", "red"), f" {job.result.target}: Unrecognized Fierce output; evidence: {evidence}"
        ))
        return (), 1
    found, rejected = _fierce_subdomains(check.details, job.domain)
    for line in rejected:
        errors.print(Text.assemble(
            ("[!]", "yellow"), f" Ignoring invalid or out-of-domain Fierce result: {_compact_output(line)}"
        ))
    console.print(Text.assemble(
        ("●", "red") if zone.group(1) == "success" or found else ("!", "yellow"),
        f" {job.domain}: Fierce reports zone transfer {zone.group(1)}; "
        f"{len(found)} subdomain(s) found; evidence: {evidence}",
    ))
    return found, 0


def _prompt_fierce(
    results: list[ScanResult], timeout: int, console: Console, errors: Console,
    pending_subdomains: list[ScanResult] | None = None,
) -> int:
    targets = [
        (result, [service for service in result.services if service.name == "domain"])
        for result in results
    ]
    targets = [(result, services) for result, services in targets if services]
    if not targets:
        return 0
    _print_section(console, "Optional DNS Enumeration")
    if not sys.stdin.isatty() or not console.is_terminal:
        errors.print(Text.assemble(
            ("[!]", "yellow"), " Fierce DNS enumeration skipped in non-interactive mode."
        ))
        return 0
    failures = 0
    for result, services in targets:
        eligible = [service for service in services if service.port == 53]
        if not eligible:
            errors.print(Text.assemble(
                ("[!]", "yellow"),
                f" {result.target}: Fierce supports DNS port 53 only; enumeration skipped.",
            ))
            continue
        console.print(Text(
            f"{result.target}: Direct AXFR connects to the scanned host on TCP port 53. "
            "Fierce may query discovered authoritative servers and "
            "perform broader DNS enumeration, including nearby IP reverse lookups. "
            "Only use an authorized domain."
        ))
        suggestion = result.certificate_domains[0] if result.certificate_domains else None
        if result.certificate_domains:
            console.print(Text(
                f"Certificate domain hints: {', '.join(result.certificate_domains)} "
                "(not verified DNS zones)."
            ))
        while True:
            try:
                prompt = (
                    f"Domain for Fierce on {result.target} [{suggestion}] "
                    "(Enter to use, - to skip): " if suggestion else
                    f"Domain for Fierce on {result.target} (Enter to skip): "
                )
                console.print()
                domain = _prompt_input(console, prompt).strip()
            except EOFError:
                errors.print(Text.assemble(("[-]", "red"), " Input ended; DNS enumeration skipped."))
                return failures + 1
            if domain == "-" or (not domain and suggestion is None):
                domain = ""
                break
            if not domain:
                domain = suggestion or ""
            try:
                domain = validate_target(domain)
                try:
                    ipaddress.ip_address(domain)
                except ValueError:
                    pass
                else:
                    raise TargetError("Enter a domain name, not an IP address")
            except TargetError as exc:
                errors.print(Text.assemble(("[!]", "yellow"), f" Invalid domain: {exc}"))
                continue
            break
        if not domain:
            continue
        try:
            if result.scanned_address is not None:
                server = result.scanned_address
            else:
                addresses = socket.getaddrinfo(result.target, None, type=socket.SOCK_DGRAM)
                server = addresses[0][4][0]
        except (OSError, IndexError) as exc:
            errors.print(Text.assemble(
                ("[-]", "red"), f" {result.target}: Cannot resolve DNS server address: {exc}"
            ))
            failures += 1
            continue
        scanned_address = result.scanned_address
        if scanned_address is None:
            try:
                scanned_address = str(ipaddress.ip_address(result.target))
            except ValueError:
                errors.print(Text.assemble(
                    ("[!]", "yellow"), f" {result.target}: Scanned IP is unavailable in Nmap evidence; "
                    "direct AXFR and subdomain web enumeration skipped."
                ))
        direct_subdomains: tuple[tuple[str, str], ...] = ()
        if scanned_address is not None:
            direct_subdomains, direct_failures = _direct_axfr(
                result, scanned_address, domain, timeout, console, errors,
            )
            failures += direct_failures
        args = ["--domain", domain, "--dns-servers", server]
        if not any(service.protocol == "udp" for service in eligible):
            args.append("--tcp")
        console.print(Text.assemble(
            ("[*]", "cyan"), f" {result.target}: Running Fierce for {domain} via {server}"
        ))
        check = _command_check("DNS", "Fierce enumeration", "fierce", args, timeout)
        evidence = result.directory / f"fierce-{domain}.txt"
        fierce_subdomains: tuple[tuple[str, str], ...] = ()
        try:
            evidence.write_text(
                f"Target: {result.target}\nDNS server: {server}\nDomain: {domain}\n"
                f"Status: {check.status}\n\n{check.details}\n", encoding="utf-8"
            )
        except OSError as exc:
            errors.print(Text.assemble(("[-]", "red"), f" Cannot write {evidence}: {exc}"))
            failures += 1
        else:
            if check.status == "error":
                errors.print(Text.assemble(
                    ("[-]", "red"), f" {result.target}: {_compact_output(check.details)}; evidence: {evidence}"
                ))
                failures += 1
            else:
                zone = re.search(r"^Zone:\s*(success|failure)\s*$", check.details, re.MULTILINE)
                if zone is None:
                    errors.print(Text.assemble(
                        ("[-]", "red"), f" {result.target}: Unrecognized Fierce output; evidence: {evidence}"
                    ))
                    failures += 1
                else:
                    found = len(re.findall(r"^Found:", check.details, re.MULTILINE))
                    console.print(Text.assemble(
                        ("●", "red") if zone.group(1) == "success" or found else ("!", "yellow"),
                        f" {domain}: Fierce reports zone transfer {zone.group(1)}; "
                        f"{found} subdomain(s) found; evidence: {evidence}",
                    ))
                    fierce_subdomains, rejected = _fierce_subdomains(check.details, domain)
                    for line in rejected:
                        errors.print(Text.assemble(
                            ("[!]", "yellow"),
                            f" Ignoring invalid or out-of-domain Fierce result: {_compact_output(line)}",
                        ))
        if pending_subdomains is not None and scanned_address is not None:
            merged = dict(direct_subdomains)
            for name, address in fierce_subdomains:
                merged.setdefault(name, address)
            failures += _prepare_subdomains(
                result, scanned_address, tuple(merged.items()), pending_subdomains, console, errors,
            )
    return failures


def _prompt_ftp_downloads(
    pending: list[tuple[ScanResult, ServiceCheck]], timeout: int,
    console: Console, errors: Console,
) -> int:
    if not pending:
        return 0
    _print_section(console, "Optional FTP Downloads")
    if not sys.stdin.isatty() or not console.is_terminal:
        errors.print(Text.assemble(
            ("[!]", "yellow"), " FTP download prompts skipped in non-interactive mode."
        ))
        return 0
    failures = 0
    for result, login in pending:
        port = int(login.service.split()[1].split("/")[0])
        while True:
            try:
                answer = console.input(Text(
                    f"Download all accessible FTP files from {result.target}:{port} "
                    "(no total time or size limit)? [y/N]: "
                )).strip().lower()
            except EOFError:
                errors.print(Text.assemble(("[-]", "red"), " Input ended; FTP downloads skipped."))
                return failures + 1
            if answer in {"", "n", "no", "y", "yes"}:
                break
            console.print(Text("Please enter y or n.", style="yellow"))
        if answer not in {"y", "yes"}:
            continue
        console.print(Text.assemble(
            ("[*]", "cyan"), f" Downloading FTP files from {result.target}:{port}"
        ))
        if login.username is None:
            raise ValueError("FTP download requires a successful login identity")
        check = _ftp_download(result.target, port, login.username, result.directory, min(timeout, 15))
        if check.status == "error":
            failures += 1
        destination = errors if check.status == "error" else console
        destination.print(Text.assemble(
            ("[-]", "red") if check.status == "error" else ("[+]", "green"),
            f" {_compact_output(check.summary or check.details, 1000)}",
        ))
        try:
            with (result.directory / "service-checks.txt").open("a", encoding="utf-8") as evidence:
                evidence.write(f"\n{check.service}: {check.action} [{check.status}]\n{check.details}\n")
        except OSError as exc:
            failures += 1
            errors.print(Text.assemble(("[-]", "red"), f" Cannot save FTP download evidence: {exc}"))
    return failures


def _nfs_inspector(
    console: Console,
    pause: Callable[[], None],
    resume: Callable[[], None],
    evidence_directory: Path,
    *,
    preapproved: bool = False,
) -> Callable[[str, str, int], ServiceCheck]:
    permissions: dict[str, bool] = {}

    def inspect(target: str, export: str, timeout: int) -> ServiceCheck:
        if sys.platform != "linux":
            return _nfs_mount_check(target, export, timeout)
        root = os.geteuid() == 0
        label, action = "NFS mount", f"Inspecting {export}"
        if not preapproved and (not sys.stdin.isatty() or not console.is_terminal):
            if root:
                return _nfs_mount_check(target, export, timeout)
            message = f"{export}: sudo requires an interactive terminal; run as root to inspect"
            return ServiceCheck(label, action, "error", message, message)
        sudo = shutil.which("sudo") if not root else None
        if not root and sudo is None:
            message = f"{export}: sudo not found; run as root to inspect"
            return ServiceCheck(label, action, "error", message, message)
        if preapproved:
            permissions[target] = True
        elif target not in permissions:
            pause()
            try:
                while True:
                    try:
                        answer = console.input(Text(
                            f"{'Use sudo to mount' if not root else 'Mount'} and retain NFS exports on "
                            f"{target} (try read-write, then read-only; copy restricted exports "
                            "without a size limit)? [y/N]: "
                        )).strip().lower()
                    except EOFError:
                        message = f"{export}: input ended; sudo inspection skipped"
                        return ServiceCheck(label, action, "error", message, message)
                    if answer in {"", "n", "no", "y", "yes"}:
                        break
                    console.print(Text("Please enter y or n.", style="yellow"))
                if answer in {"y", "yes"} and sudo is not None:
                    try:
                        authenticated = subprocess.run([sudo, "-v"], check=False)
                    except OSError as exc:
                        message = f"{export}: sudo authentication failed: {exc}"
                        return ServiceCheck(label, action, "error", message, message)
                    if authenticated.returncode:
                        message = f"{export}: sudo authentication failed (exit {authenticated.returncode})"
                        return ServiceCheck(label, action, "error", message, message)
                permissions[target] = answer in {"y", "yes"}
            finally:
                resume()
        if not permissions[target]:
            message = f"{export}: NFS mount declined"
            return ServiceCheck(label, action, "skipped", message, message)

        directory: Path | None = None
        try:
            prefix = re.sub(r"[^A-Za-z0-9._-]", "_", export.strip("/"))[:40] or "root"
            directory = Path(tempfile.mkdtemp(prefix=f"nfs-{prefix}-", dir=evidence_directory))
            directory = directory.resolve()
            mountpoint = directory / "mount"
            mountpoint.mkdir()
        except OSError as exc:
            message = f"{export}: cannot create mount point in {evidence_directory}: {exc}"
            if directory is not None:
                try:
                    directory.rmdir()
                except OSError as cleanup_error:
                    message += f"; cleanup failed for {directory}: {cleanup_error}"
            return ServiceCheck(label, action, "error", message, message)

        def finish(check: ServiceCheck) -> ServiceCheck:
            if check.mountpoint == str(mountpoint):
                return check
            try:
                if mountpoint.exists():
                    mountpoint.rmdir()
                if directory.exists():
                    directory.rmdir()
            except OSError as exc:
                message = (
                    f"{check.summary or check.details}; mount point may remain at {mountpoint}: {exc}. "
                    "Check it before removing or unmounting."
                )
                return replace(check, status="error", details=f"{check.details}\n{message}", summary=message)
            return check

        caller = (os.getuid(), os.getgid(), tuple(os.getgroups()))
        if root:
            return finish(_nfs_mount_check(target, export, timeout, mountpoint, caller))

        script = (
            "import dataclasses, json, sys; "
            "from pathlib import Path; "
            "from scanpilot.service_checks import _nfs_mount_check; "
            "print(json.dumps(dataclasses.asdict(_nfs_mount_check(sys.argv[1], sys.argv[2], "
            "int(sys.argv[3]), Path(sys.argv[4]), "
            "(int(sys.argv[5]), int(sys.argv[6]), tuple(json.loads(sys.argv[7])))))))"
        )
        try:
            completed = subprocess.run(
                [sudo, "-n", "--", sys.executable, "-c", script, target, export, str(timeout), str(mountpoint),
                 str(caller[0]), str(caller[1]), json.dumps(caller[2])],
                capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
            )
        except OSError as exc:
            message = f"{export}: sudo inspection failed: {exc}"
            return finish(ServiceCheck(label, action, "error", message, message))
        if completed.returncode:
            detail = completed.stderr.strip() or f"exit {completed.returncode}"
            message = f"{export}: sudo inspection failed: {detail}"
            return finish(ServiceCheck(label, action, "error", message, message))
        try:
            data = json.loads(completed.stdout)
            if (
                not isinstance(data, dict)
                or data.get("service") != label
                or data.get("action") != action
                or data.get("status") not in {"success", "negative", "skipped", "error"}
                or not isinstance(data.get("details"), str)
                or not isinstance(data.get("summary"), str)
                or data.get("mountpoint") not in {None, str(mountpoint)}
                or (
                    data.get("nfs_files") is not None
                    and (
                        not isinstance(data["nfs_files"], list)
                        or not all(isinstance(item, str) for item in data["nfs_files"])
                    )
                )
                or (data.get("nfs_context") is not None and not isinstance(data["nfs_context"], str))
                or data.get("nfs_mount_mode") not in {None, "rw", "ro"}
                or (data.get("nfs_copy_path") is not None and not isinstance(data["nfs_copy_path"], str))
            ):
                raise ValueError("unexpected response")
            return finish(ServiceCheck(
                label, action, data["status"], data["details"], data["summary"],
                mountpoint=data.get("mountpoint"),
                nfs_files=tuple(data["nfs_files"]) if data.get("nfs_files") is not None else None,
                nfs_context=data.get("nfs_context"), nfs_mount_mode=data.get("nfs_mount_mode"),
                nfs_copy_path=data.get("nfs_copy_path"),
            ))
        except (ValueError, TypeError) as exc:
            message = f"{export}: invalid sudo inspection response: {exc}"
            return finish(ServiceCheck(label, action, "error", message, message))

    return inspect


def _run_ffuf(result: ScanResult, service: WebService, wordlist: Path) -> Path:
    ffuf = shutil.which("ffuf")
    if ffuf is None:
        raise ScanError("ffuf executable not found on PATH")
    if not wordlist.is_file():
        raise ScanError(f"ffuf wordlist not found: {wordlist}; use --wordlist to select one")
    output = result.directory / f"ffuf-{service.scheme}-{service.port}.json"
    log = result.directory / f"ffuf-{service.scheme}-{service.port}.log"
    command = [
        ffuf, "-u", f"{_web_url(result.target, service)}/FUZZ", "-w", str(wordlist),
        "-ac", "-ic", "-recursion", "-recursion-depth", "3", "-o", str(output),
        "-of", "json",
    ]
    try:
        result.directory.mkdir(parents=True, exist_ok=True)
        with log.open("w", encoding="utf-8") as evidence:
            completed = subprocess.run(command, stdout=evidence, stderr=subprocess.STDOUT, check=False)
    except OSError as exc:
        raise ScanError(f"Unable to run ffuf: {exc}") from exc
    if completed.returncode != 0:
        raise ScanError(
            f"ffuf exited with status {completed.returncode} "
            f"for {_web_url(result.target, service)}; see {log}"
        )
    return output


def _ffuf_results(output: Path) -> list[tuple[str, int, int]]:
    try:
        data = json.loads(output.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ValueError("missing results list")
        results = []
        for item in data["results"]:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("url"), str)
                or type(item.get("status")) is not int
                or type(item.get("length")) is not int
            ):
                raise ValueError("invalid result entry")
            results.append((item["url"], item["status"], item["length"]))
        return results
    except (OSError, UnicodeError, ValueError) as exc:
        raise ScanError(f"Cannot read ffuf results {output}: {exc}") from exc


def _ffuf_request_errors(output: Path) -> int:
    log = output.with_suffix(".log")
    try:
        errors = 0
        with log.open(encoding="utf-8", errors="replace") as evidence:
            for line in evidence:
                for match in re.finditer(r":: Errors:\s*(\d+)\s*::", line):
                    errors = int(match.group(1))
        return errors
    except OSError as exc:
        raise ScanError(f"Cannot read ffuf log {log}: {exc}") from exc


def _prompt_ffuf(results: list[ScanResult], wordlist: Path, console: Console, errors: Console) -> int:
    web_targets = [
        (result, service)
        for result in results
        for service in result.web_services
        if service.port not in {5985, 5986, 47001}
    ]
    if not web_targets:
        return 0
    _print_section(console, "Web Enumeration")
    if not sys.stdin.isatty() or not console.is_terminal:
        errors.print(
            Text.assemble(
                ("[!]", "yellow"),
                " Web services detected; ffuf prompts skipped in non-interactive mode.",
            )
        )
        return 0

    failures = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        pending: dict[concurrent.futures.Future[Path], tuple[ScanResult, WebService]] = {}
        for result, service in web_targets:
            url = _web_url(result.target, service)
            while True:
                try:
                    answer = _prompt_input(console, f"Run ffuf against {url}? [y/N]: ").strip().lower()
                except EOFError:
                    errors.print(Text.assemble(("[-]", "red"), " Input ended; remaining ffuf prompts skipped."))
                    failures += 1
                    answer = None
                    break
                if answer in {"", "n", "no", "y", "yes"}:
                    break
                console.print(Text("Please enter y or n.", style="yellow"))
                console.print()
            if answer is None:
                break
            if answer not in {"y", "yes"}:
                continue
            selected = wordlist
            while True:
                try:
                    path = _prompt_input(console,
                        f"Wordlist [{selected}] (Enter to use, path to change, - to skip): "
                    ).strip()
                except EOFError:
                    errors.print(Text.assemble(("[-]", "red"), " Input ended; remaining ffuf prompts skipped."))
                    failures += 1
                    path = None
                    break
                if path == "-":
                    console.print(Text.assemble(("[!]", "yellow"), " ffuf scan skipped."))
                    console.print()
                    break
                if path:
                    try:
                        selected = Path(path).expanduser()
                    except (RuntimeError, ValueError) as exc:
                        errors.print(Text.assemble(("[-]", "red"), f" Invalid wordlist path: {exc}"))
                        console.print()
                        continue
                if selected.is_file():
                    pending[executor.submit(_run_ffuf, result, service, selected)] = (result, service)
                    console.print(Text.assemble(("[*]", "cyan"), f" ffuf queued for {url}"))
                    console.print()
                    break
                errors.print(Text.assemble(("[!]", "yellow"), f" Wordlist not found: {selected}"))
                console.print()
            if path is None:
                break

        for future in concurrent.futures.as_completed(pending):
            result, service = pending[future]
            url = _web_url(result.target, service)
            try:
                output = future.result()
                matches = _ffuf_results(output)
                request_errors = _ffuf_request_errors(output)
            except ScanError as exc:
                failures += 1
                errors.print(Text.assemble(("!", "yellow"), f" {url}: {exc}"))
                continue
            symbol, style = (
                ("!", "yellow") if request_errors else
                ("●", "red") if matches else ("✔", "green")
            )
            if request_errors:
                failures += 1
            warning = f"; {request_errors} request error(s), see {output.with_suffix('.log')}" if request_errors else ""
            console.print(Text.assemble(
                (symbol, style), f" {url} ffuf: {len(matches)} result(s); evidence: {output}{warning}"
            ))
            for match_url, status, length in matches:
                safe_url = "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in match_url)
                console.print(Text(f"  {safe_url} [{status}] {length} bytes"))
    return failures


def _run_check_stages(
    results: list[ScanResult], timeout: int, jobs: int, wordlist: Path,
    console: Console, errors: Console,
) -> tuple[int, int, int, int]:
    """Collect each stage's approvals before submitting any work in that stage."""
    by_target = {result.target: result for result in results}
    items = [item for result in results for item in plan_service_checks(result)]
    planned = list(items)
    completed: list[tuple[ServiceCheckPlanItem, ServiceCheck]] = []
    if sys.stdin.isatty() and console.is_terminal and (
        any(item.kind != "skipped" for item in items)
        or any(result.web_services for result in results)
    ):
        _print_section(console, "Check Permissions")
    dns_jobs = _plan_dns_jobs(results, console, errors)
    web_results = results
    downloads: list[tuple[ScanResult, ServiceCheck]] = []
    offered_downloads: set[tuple[str, str]] = set()
    dns_failures = 0
    prompt_failures = 0
    input_ended = False
    batches = []
    deferred_ffuf: FollowupPlan | None = None
    initial_stage = True

    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as executor:
        scheduler = FollowupScheduler(
            executor, console, errors, run_ffuf=_run_ffuf, download_ftp=_ftp_download,
            parse_ffuf=_ffuf_results, ffuf_request_errors=_ffuf_request_errors,
        )
        while items or dns_jobs or web_results or downloads:
            approved = []
            for item in items:
                if item.kind == "skipped":
                    completed.append((item, execute_service_check(item, min(timeout, 15))))
                    continue
                label = f"{item.target}: {item.label} - {item.action}"
                if item.kind == "nfs-mount":
                    label += " (retain mount, try read-write, copy restricted files without size limit)"
                try:
                    accepted = not input_ended and _approve(label, console, errors)
                except ScanError as exc:
                    errors.print(Text.assemble(("[-]", "red"), f" {exc}; remaining approvals skipped."))
                    prompt_failures += 1
                    input_ended = True
                    accepted = False
                if accepted:
                    approved.append(item)
                else:
                    completed.append((item, ServiceCheck(item.label, item.action, "skipped", "Check declined or unavailable without a terminal.")))

            followup_plan = (
                FollowupPlan((), (), timeout, FollowupFailures(0, 0)) if input_ended
                else collect_followups(web_results, downloads, wordlist, timeout, console, errors)
            )
            if initial_stage and any(item.kind == "ftp-login" for item in approved):
                deferred_ffuf = followup_plan
                followup_plan = FollowupPlan((), (), timeout, FollowupFailures(0, 0))
            elif deferred_ffuf is not None:
                followup_plan = FollowupPlan(
                    deferred_ffuf.ffuf + followup_plan.ffuf,
                    deferred_ffuf.ftp + followup_plan.ftp,
                    timeout,
                    FollowupFailures(
                        deferred_ffuf.failures.ffuf + followup_plan.failures.ffuf,
                        deferred_ffuf.failures.ftp + followup_plan.failures.ftp,
                    ),
                )
                deferred_ffuf = None
            initial_stage = False
            mounts = [item for item in approved if item.kind == "nfs-mount"]
            if mounts and sys.platform == "linux" and os.geteuid() != 0:
                sudo = shutil.which("sudo")
                if sudo is None:
                    message = "sudo not found; cannot inspect NFS exports"
                else:
                    try:
                        authentication = subprocess.run([sudo, "-v"], check=False)
                    except OSError as exc:
                        message = f"sudo authentication failed: {exc}"
                    else:
                        message = (
                            f"sudo authentication failed (exit {authentication.returncode})"
                            if authentication.returncode else ""
                        )
                if message:
                    errors.print(Text.assemble(("[-]", "red"), f" {message}"))
                    for item in mounts:
                        completed.append((item, ServiceCheck(item.label, item.action, "error", message, message)))
                    approved = [item for item in approved if item.kind != "nfs-mount"]

            service_futures = {}
            if approved:
                console.print(Text.assemble(
                    ("[*]", "cyan"), f" Running {len(approved)} approved service check(s)."
                ))
            for item in approved:
                if item.kind == "nfs-mount":
                    inspector = _nfs_inspector(
                        console, lambda: None, lambda: None, by_target[item.target].directory,
                        preapproved=True,
                    )
                    future = executor.submit(inspector, item.target, item.export, min(timeout, 15))
                else:
                    future = executor.submit(execute_service_check, item, min(timeout, 15))
                service_futures[future] = item
            dns_futures = {
                executor.submit(_execute_dns_job, job, timeout, console, errors): job for job in dns_jobs
            }
            batch = scheduler.submit(followup_plan)
            batches.append(batch)
            concurrent.futures.wait([*service_futures, *dns_futures])
            for future, item in service_futures.items():
                completed.append((item, future.result()))
            discovered: dict[tuple[str, str], list[tuple[str, str]]] = {}
            for future, job in dns_futures.items():
                subdomains, failures = future.result()
                dns_failures += failures
                discovered.setdefault((job.result.target, job.domain), []).extend(subdomains)

            web_results = []
            for (target, domain), subdomains in discovered.items():
                if subdomains:
                    unique = dict(subdomains)
                    server = by_target[target].scanned_address or target
                    try:
                        ipaddress.ip_address(server)
                    except ValueError:
                        continue
                    dns_failures += _prepare_subdomains(
                        by_target[target], server, tuple(unique.items()), web_results, console, errors,
                    )
            dns_jobs = []
            downloads = []
            for item, check in completed:
                if item.kind == "ftp-login" and check.status == "success" and check.username:
                    key = (item.target, item.label)
                    if key not in offered_downloads:
                        offered_downloads.add(key)
                        console.print(Text.assemble(
                            ("[+]", "green"),
                            f" {item.target}: FTP login accepted as {check.username}; choose follow-ups.",
                        ))
                        downloads.append((by_target[item.target], check))
            items = list(plan_service_check_followups(completed, planned))
            planned.extend(items)
            if deferred_ffuf is not None and not (items or web_results or downloads):
                web_results = []
                batch = scheduler.submit(deferred_ffuf)
                batches.append(batch)
                deferred_ffuf = None

        check_failures = prompt_failures
        for result in results:
            _print_section(console, f"{result.target} | Additional Service Checks")
            checks = [check for item, check in completed if item.target == result.target]
            check_failures += _print_checks(
                result, timeout, console, errors, lambda *_: None, prepared_checks=checks,
            )
        ffuf_failures = ftp_failures = 0
        for batch in batches:
            outcome = scheduler.finish(batch)
            ffuf_failures += outcome.ffuf
            ftp_failures += outcome.ftp
    return check_failures, dns_failures, ffuf_failures, ftp_failures


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    console = Console()
    errors = Console(stderr=True)
    try:
        targets = _get_targets(args)
        saved_scans = _choose_saved_scans(targets, args, console, errors)
        if len(saved_scans) != len(targets):
            nmap_path = shutil.which(args.nmap)
            if nmap_path is None:
                raise ScanError(f"Nmap executable not found: {args.nmap}")
            args.nmap = nmap_path
        label = targets[0] if args.target is not None else args.targets_file.name
        run_directory = _new_run_directory(args.output_dir, label)
    except (TargetError, ScanError, OSError, ValueError) as exc:
        errors.print(Text.assemble(("[-]", "red"), f" {exc}"))
        return 2

    console.print(Text(f"ScanPilot {__version__}", style="bold cyan"))
    if args.udp and os.name != "nt":
        console.print()
        errors.print(
            Text.assemble(
                ("[!]", "yellow"),
                " UDP scanning may require root or raw-socket privileges; "
                "Nmap errors will be recorded in each target's scanpilot.log.",
            )
        )
    _print_section(console, "Scan Configuration")
    console.print(Text.assemble(("[*]", "cyan"), f" {len(targets)} target(s)"))
    console.print(Text.assemble(("[*]", "cyan"), f" Evidence directory: {run_directory}"))
    _print_section(console, "Scan Progress")
    failures = 0
    check_failures = 0
    discovery_errors: queue.SimpleQueue[str] = queue.SimpleQueue()
    completed_results: list[ScanResult] = []
    with Progress(
        SpinnerColumn(),
        TextColumn("{task.description}", style="cyan", markup=False),
        BarColumn(),
        TextColumn("{task.fields[status]}", markup=False),
        TimeElapsedColumn(),
        console=console,
        transient=True,
        disable=not console.is_terminal,
    ) as progress, concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as executor:
        total_task = (
            progress.add_task("Targets processed", total=len(targets), status=f"0/{len(targets)}")
            if len(targets) > 1 else None
        )
        target_tasks = {
            target: progress.add_task(target, total=None, start=False, visible=False, status="")
            for target in targets
        }
        phases: dict[str, str] = {}
        processed_count = 0

        def announce(target: str, phase: str) -> None:
            label = phase[:1].upper() + phase[1:]
            phases[target] = label
            progress.reset(
                target_tasks[target], total=None, visible=True,
                description=f"{target}: {label}", status="waiting for Nmap",
            )
            if phase in {"TCP service detection", "UDP service detection"}:
                console.print()
            console.print(Text.assemble(("[*]", "cyan"), f" {target}: {label}"))

        def scan_progress(target: str, stage: str, percent: float) -> None:
            progress.update(
                target_tasks[target], total=100, completed=percent,
                description=f"{target}: {phases[target]} ({stage})",
                status=f"{percent:.2f}%", refresh=True,
            )

        def discovery_result(target: str, result: HostDiscovery) -> None:
            if result.error:
                discovery_errors.put(target)
                errors.print(Text.assemble(
                    ("[!]", "yellow"),
                    f" {target}: Host discovery failed: {result.reason}; scanning with -Pn anyway",
                ))
            elif result.responsive:
                reason = f" ({result.reason})" if result.reason else ""
                message = (
                    "TCP scan received a response"
                    if result.source == "tcp-scan"
                    else "Host discovery reports responsive"
                )
                console.print(Text.assemble(
                    ("[+]", "green"), f" {target}: {message}{reason}"
                ))
            else:
                errors.print(Text.assemble(
                    ("[!]", "yellow"),
                    f" {target}: No discovery response; scanning with -Pn anyway",
                ))

        futures = {}
        for target in targets:
            if target in saved_scans:
                future = executor.submit(_reuse_scan, saved_scans[target], run_directory, args.udp)
            else:
                future = executor.submit(
                    _scan_one,
                    target,
                    args,
                    run_directory,
                    lambda phase, target=target: announce(target, phase),
                    (lambda stage, percent, target=target: scan_progress(target, stage, percent))
                    if console.is_terminal else None,
                    lambda result, target=target: discovery_result(target, result),
                    lambda result, target=target: _print_ports(target, result, console),
                    lambda result, target=target: _print_services(target, result, console),
                )
            futures[future] = target
        for future in concurrent.futures.as_completed(futures):
            target = futures[future]
            try:
                result = future.result()
                _print_result(result, console)
                if args.check:
                    completed_results.append(result)
            except ScanError as exc:
                failures += 1
                errors.print(Text.assemble(("[-]", "red"), f" {target}: {exc}"))
            finally:
                progress.update(target_tasks[target], visible=False)
                processed_count += 1
                if total_task is not None:
                    progress.update(total_task, advance=1, status=f"{processed_count}/{len(targets)}")

    dns_failures = ffuf_failures = ftp_failures = 0
    if args.check:
        try:
            check_failures, dns_failures, ffuf_failures, ftp_failures = _run_check_stages(
                completed_results, args.timeout, args.jobs, args.wordlist, console, errors,
            )
        except ScanError as exc:
            check_failures += 1
            errors.print(Text.assemble(("[-]", "red"), f" {exc}"))
    discovery_error_count = discovery_errors.qsize()
    has_errors = failures or discovery_error_count or check_failures or dns_failures or ffuf_failures or ftp_failures
    style = "yellow" if has_errors else "green"
    summary = f" Finished: {len(targets) - failures} completed, {failures} failed."
    if discovery_error_count:
        summary += f" Discovery errors: {discovery_error_count}."
    if check_failures:
        summary += f" Service check errors: {check_failures}."
    if dns_failures:
        summary += f" DNS enumeration errors: {dns_failures}."
    if ffuf_failures:
        summary += f" ffuf failures: {ffuf_failures}."
    if ftp_failures:
        summary += f" FTP download errors: {ftp_failures}."
    _print_section(console, "Scan Summary")
    console.print(
        Text.assemble(
            ("[!]" if has_errors else "[+]", style),
            summary,
        )
    )
    return 1 if has_errors else 0
