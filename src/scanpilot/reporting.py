import re
from typing import Literal

from .scanner import DetectedService, ServiceObservation
from .service_checks import ServiceCheck, _nfs_exports, _rpc_rows

Status = Literal["success", "negative", "skipped", "error"]


def _whatweb_summary(output: str, observation: ServiceObservation | None = None) -> str | None:
    output = output.removeprefix("Technology fingerprint:\n")
    first_line = output.splitlines()[0] if output.splitlines() else ""
    match = re.match(r"^\S+\s+\[([^]]+)\]\s*(.*)$", first_line)
    if not match:
        return None
    status, plugins = match.groups()
    parts: list[str] = []
    depth = 0
    start = 0
    for index, char in enumerate(plugins):
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth < 0:
                return None
        elif char == "," and depth == 0:
            parts.append(plugins[start:index].strip())
            start = index + 1
    if depth:
        return None
    parts.append(plugins[start:].strip())
    technologies: list[str] = []
    duplicate_count = 0
    for part in filter(None, parts):
        plugin = re.fullmatch(r"([^\[\]]+)((?:\[[^\[\]]*\])*)", part)
        if not plugin:
            return None
        name, values = plugin.groups()
        if name.strip().lower() in {"country", "ip", "title", "cookies"}:
            continue
        items = re.findall(r"\[([^\[\]]*)\]", values)
        if observation is not None:
            scripts = {script.name: script.output.strip() for script in observation.scripts}
            normalize = lambda text: re.sub(r"[^a-z0-9]", "", text.lower())
            header = scripts.get("http-server-header", "")
            version = normalize(observation.version)
            if (
                name.strip().lower() == "httpserver" and header
                and len(items) == 1 and normalize(items[0]) == normalize(header)
            ) or (
                name.strip().lower() != "httpserver" and len(items) == 1
                and normalize(name.strip()) and normalize(items[0])
                and normalize(name.strip()) in version
                and re.search(rf"(?<![\d.]){re.escape(items[0])}(?![\d.])", observation.version, re.IGNORECASE)
            ) or (
                not items and name.strip().lower() == scripts.get("http-title", "").lower()
            ):
                duplicate_count += 1
                continue
        technologies.append(f"{name.strip()}: {'; '.join(items)}" if items else name.strip())
    summary = (
        "; ".join(technologies) if technologies else
        "No additional technologies identified" if duplicate_count else
        f"No technologies identified ({status})"
    )
    if len(output.splitlines()) > 1:
        summary += "; additional output in evidence"
    return summary


def _nfs_summary(output: str) -> str | None:
    exports = _nfs_exports(output)
    if exports is None:
        return None
    entries = [
        f"{path} {clients}" if clients.startswith("(") and clients.endswith(")")
        else f"{path} ({clients})" if clients else path
        for path, clients in exports
    ]
    return f"Exports: {', '.join(entries)}" if entries else "No exports listed"


def _rpc_summary(output: str, service: DetectedService) -> str | None:
    parsed = _rpc_rows(output)
    if parsed is None:
        return None
    rows = [(version, protocol, port, name) for _, version, protocol, port, name in parsed]
    if service.name == "rpcbind":
        names = list(dict.fromkeys(row[3] for row in rows if row[3] != "-"))
        return f"RPC services: {', '.join(names)}" if names else "No RPC services listed"
    versions = list(dict.fromkeys(
        version for version, protocol, port, _ in rows
        if port == service.port and protocol in {service.protocol, service.protocol + "6"}
    ))
    return f"RPC versions: {', '.join(versions)}" if versions else "Port not listed by rpcinfo"


def _dns_summary(output: str) -> str | None:
    status = re.search(r"\bstatus:\s*([A-Z]+)", output)
    if not status:
        return None
    records = [line.strip() for line in output.splitlines() if line.strip() and not line.lstrip().startswith(";")]
    return f"SOA: {'; '.join(records)}" if records else f"No SOA answer ({status.group(1)})"


def _smb_summary(output: str) -> str | None:
    lines = output.splitlines()
    header = next((i for i, line in enumerate(lines) if re.match(r"^\s*Sharename\s+Type\s+Comment\s*$", line)), None)
    if header is None:
        return None
    shares = []
    separator_seen = False
    for line in lines[header + 1:]:
        stripped = line.strip()
        if not stripped:
            if separator_seen:
                break
            continue
        if separator_seen and stripped in {
            "Reconnecting with SMB1 for workgroup listing.",
            "SMB1 disabled -- no workgroup available",
        }:
            break
        if re.match(r"^-+\s+-+", stripped):
            separator_seen = True
            continue
        if not separator_seen:
            return None
        share = re.match(r"^(.+?)\s+(Disk|IPC|Printer|Device)(?:\s+.*)?$", stripped, re.IGNORECASE)
        if not share:
            return None
        shares.append(f"{share.group(1)} ({share.group(2)})")
    if not separator_seen:
        return None
    return f"Shares: {', '.join(shares)}" if shares else "No shares listed"


def summarize_service(
    service: DetectedService, checks: tuple[ServiceCheck, ...],
    observation: ServiceObservation | None = None,
) -> tuple[Status, str]:
    name = service.name
    if name == "nfs":
        label = "NFS"
    elif name in {"rpcbind", "nlockmgr", "mountd"}:
        label = "RPC"
    elif name == "ftps":
        label = f"FTP {service.port}/{service.protocol}"
    else:
        label = f"{name.upper()} {service.port}/{service.protocol}"
    check = next((item for item in checks if item.service == label), None)
    host_exports = False
    if check is None and name == "mountd":
        check = next((item for item in checks if item.service == "NFS"), None)
        host_exports = check is not None
    if check is None:
        return "skipped", "No port-specific check; see Nmap output"
    if check.status == "negative" and name == "ftp":
        return "negative", "Anonymous login rejected (anonymous, ftp)"
    if check.status != "success":
        lines = [line.strip() for line in check.details.splitlines() if line.strip()]
        details = "; ".join(lines[:2]) or "No details; see evidence"
        if name in {"microsoft-ds", "netbios-ssn"}:
            details = f"SMB share listing with empty username and password: {details}"
        return check.status, details
    if name == "ftp":
        download = next(
            (item for item in checks if item.service == f"FTP download {service.port}/tcp"), None
        )
        if download is not None:
            return download.status, f"{check.details} {download.summary or download.details}"
        listing = next(
            (item for item in checks if item.service == f"FTP listing {service.port}/tcp"), None
        )
        if listing is not None:
            return listing.status, f"{check.details} {listing.summary or listing.details}"
    if name.startswith("http"):
        summary = _whatweb_summary(check.details, observation)
    elif name == "nfs" or host_exports:
        summary = _nfs_summary(check.details)
    elif name in {"rpcbind", "nlockmgr", "mountd"}:
        summary = _rpc_summary(check.details, service)
    elif name == "domain":
        summary = _dns_summary(check.details)
    elif name in {"microsoft-ds", "netbios-ssn"}:
        summary = _smb_summary(check.details)
    else:
        return check.status, check.details
    if summary is None:
        if name in {"microsoft-ds", "netbios-ssn"}:
            return "error", (
                "Could not interpret tool output for SMB share listing with empty username "
                "and password; see service-checks.txt"
            )
        return "error", "Could not interpret tool output; see service-checks.txt"
    if name in {"microsoft-ds", "netbios-ssn"}:
        status = "negative" if summary == "No shares listed" else "success"
        return status, f"SMB share listing with empty username and password: {summary}"
    if name == "nfs" or host_exports:
        mount_checks = [item for item in checks if item.service == "NFS mount"]
        if mount_checks:
            summary += "; " + "; ".join(item.summary or item.details for item in mount_checks)
            if any(item.status == "error" for item in mount_checks):
                return "error", summary
            if any(item.status == "skipped" for item in mount_checks):
                return "skipped", summary
    if host_exports:
        summary = f"Host {summary[:1].lower()}{summary[1:]}"
    if summary.startswith((
        "No technologies identified", "No RPC services listed", "Port not listed by rpcinfo",
        "No SOA answer", "No shares listed", "No exports listed", "Host no exports listed",
    )):
        return "negative", summary
    return "success", summary
