import ipaddress
import re
import shlex
import shutil
import subprocess
import threading
import xml.etree.ElementTree as ET
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable, Literal

from .targets import TargetError, validate_target


class ScanError(RuntimeError):
    """Raised when an Nmap phase cannot be completed reliably."""


@dataclass(frozen=True)
class HostDiscovery:
    responsive: bool
    reason: str | None = None
    source: Literal["discovery", "tcp-scan"] = "discovery"
    error: bool = False


@dataclass(frozen=True)
class WebService:
    port: int
    scheme: Literal["http", "https"]


@dataclass(frozen=True)
class DetectedService:
    port: int
    protocol: Literal["tcp", "udp"]
    name: str
    tls: bool = False
    smb_host_evidence: bool = False
    ftp_script_evidence: bool = False
    port_guess: bool = False


@dataclass(frozen=True)
class NmapScript:
    name: str
    output: str


@dataclass(frozen=True)
class ServiceObservation:
    service: DetectedService
    version: str = ""
    scripts: tuple[NmapScript, ...] = ()
    guessed: bool = False


@dataclass(frozen=True)
class PortDiscovery:
    protocol: Literal["tcp", "udp"]
    services: tuple[ServiceObservation, ...]
    ambiguous: tuple[int, ...] = ()


@dataclass(frozen=True)
class ServiceDetection:
    protocol: Literal["tcp", "udp"]
    services: tuple[ServiceObservation, ...]
    host_scripts: tuple[NmapScript, ...] = ()
    missing_ports: tuple[int, ...] = ()


@dataclass(frozen=True)
class ScanResult:
    target: str
    directory: Path
    tcp_open: tuple[int, ...]
    udp_open: tuple[int, ...]
    udp_ambiguous: tuple[int, ...]
    web_services: tuple[WebService, ...] = ()
    services: tuple[DetectedService, ...] = ()
    certificate_domains: tuple[str, ...] = ()
    scanned_address: str | None = None
    displayed_services: tuple[ServiceObservation, ...] = ()
    observations: tuple[ServiceObservation, ...] = ()


def _web_url(target: str, service: WebService) -> str:
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        host = target
    else:
        host = f"[{target.replace('%', '%25')}]" if address.version == 6 else target
    return f"{service.scheme}://{host}:{service.port}"


def target_directory_name(target: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", target)


def _no_dns_args(target: str) -> list[str]:
    try:
        ipaddress.ip_address(target)
    except ValueError:
        return []
    return ["-n"]


def _ipv6_args(target: str) -> list[str]:
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        return []
    return ["-6"] if address.version == 6 else []


def _read_host_discovery(xml_path: Path) -> HostDiscovery:
    try:
        root = ET.parse(xml_path).getroot()
    except (OSError, ET.ParseError) as exc:
        raise ScanError(f"Cannot read Nmap XML output {xml_path}: {exc}") from exc

    counts = root.find("./runstats/hosts")
    try:
        if counts is None:
            raise ValueError("missing host counts")
        up = int(counts.attrib["up"])
        down = int(counts.attrib["down"])
        total = int(counts.attrib["total"])
        if up < 0 or down < 0 or total < 1 or up + down != total:
            raise ValueError("invalid host counts")
    except (KeyError, ValueError) as exc:
        raise ScanError(
            f"Cannot determine host discovery result from {xml_path}: {exc}"
        ) from exc

    statuses = root.findall("./host/status")
    responsive = [status for status in statuses if status.get("state") == "up"]
    if up:
        if len(responsive) != up:
            raise ScanError(f"Inconsistent host discovery result in {xml_path}")
        return HostDiscovery(True, responsive[0].get("reason"))
    if responsive:
        raise ScanError(f"Inconsistent host discovery result in {xml_path}")
    return HostDiscovery(False)


def _read_ports(xml_path: Path, protocol: str) -> tuple[tuple[int, ...], tuple[int, ...]]:
    try:
        root = ET.parse(xml_path).getroot()
    except (OSError, ET.ParseError) as exc:
        raise ScanError(f"Cannot read Nmap XML output {xml_path}: {exc}") from exc

    open_ports: set[int] = set()
    ambiguous_ports: set[int] = set()
    for port in root.findall(f".//port[@protocol='{protocol}']"):
        state = port.find("state")
        if state is None:
            continue
        try:
            port_number = int(port.attrib["portid"])
        except (KeyError, ValueError) as exc:
            raise ScanError(f"Invalid port entry in Nmap XML output {xml_path}") from exc
        if state.get("state") == "open":
            open_ports.add(port_number)
        elif state.get("state") == "open|filtered":
            ambiguous_ports.add(port_number)
    return tuple(sorted(open_ports)), tuple(sorted(ambiguous_ports))


def _read_scanned_address(xml_path: Path) -> str | None:
    try:
        root = ET.parse(xml_path).getroot()
    except (OSError, ET.ParseError) as exc:
        raise ScanError(f"Cannot read Nmap XML output {xml_path}: {exc}") from exc
    for address in root.findall("./host/address"):
        if address.get("addrtype") not in {"ipv4", "ipv6"}:
            continue
        try:
            return str(ipaddress.ip_address(address.attrib["addr"]))
        except (KeyError, ValueError) as exc:
            raise ScanError(f"Invalid scanned address in Nmap XML output {xml_path}") from exc
    return None


def _tcp_response_reason(xml_path: Path, open_ports: tuple[int, ...]) -> str | None:
    if open_ports:
        return f"TCP port {open_ports[0]} open"
    try:
        root = ET.parse(xml_path).getroot()
    except (OSError, ET.ParseError) as exc:
        raise ScanError(f"Cannot read Nmap XML output {xml_path}: {exc}") from exc
    if root.find(".//port[@protocol='tcp']/state[@state='closed']") is not None:
        return "closed TCP port"
    for ports in root.findall(".//extraports[@state='closed']"):
        try:
            count = int(ports.attrib["count"])
            if count < 0:
                raise ValueError("negative count")
            if count:
                return "closed TCP ports"
        except (KeyError, ValueError) as exc:
            raise ScanError(f"Invalid closed port count in Nmap XML output {xml_path}") from exc
    return None


def _read_services(
    xml_path: Path, protocol: Literal["tcp", "udp"]
) -> tuple[DetectedService, ...]:
    try:
        root = ET.parse(xml_path).getroot()
    except (OSError, ET.ParseError) as exc:
        raise ScanError(f"Cannot read Nmap XML output {xml_path}: {exc}") from exc

    hints = {
        ("tcp", 21): ("ftp", False),
        ("tcp", 53): ("domain", False),
        ("udp", 53): ("domain", False),
        ("tcp", 80): ("http", False),
        ("tcp", 111): ("rpcbind", False),
        ("udp", 111): ("rpcbind", False),
        ("tcp", 139): ("netbios-ssn", False),
        ("tcp", 443): ("https", True),
        ("tcp", 445): ("microsoft-ds", False),
        ("tcp", 2049): ("nfs", False),
        ("udp", 2049): ("nfs", False),
        ("tcp", 6379): ("redis", False),
        ("tcp", 8008): ("http", False),
        ("tcp", 8080): ("http", False),
        ("tcp", 8443): ("https", True),
    }
    smb_evidence = protocol == "tcp" and _has_smb_host_evidence(root)
    services: set[DetectedService] = set()
    for port in root.findall(f".//port[@protocol='{protocol}']"):
        state = port.find("state")
        service = port.find("service")
        if state is None or state.get("state") != "open":
            continue
        name = "unknown"
        tls = False
        if service is not None:
            if service.get("method") != "table":
                name = service.get("name", "").lower() or "unknown"
            tls = service.get("tunnel") == "ssl"
        ftp_script_evidence = (
            protocol == "tcp" and service is not None
            and service.get("method") == "table"
            and service.get("name", "").lower() == "ftp"
            and any(
                script.get("output", "").startswith("Anonymous FTP login allowed")
                for script in port.findall("./script[@id='ftp-anon']")
            )
        )
        if ftp_script_evidence:
            name = "ftp"
        try:
            port_number = int(port.attrib["portid"])
        except (KeyError, ValueError) as exc:
            raise ScanError(f"Invalid port entry in Nmap XML output {xml_path}") from exc
        smb_host_evidence = name == "unknown" and port_number == 445 and smb_evidence
        hint = hints.get((protocol, port_number)) if name == "unknown" else None
        if hint is not None:
            name, hint_tls = hint
            tls = tls or hint_tls
        services.add(DetectedService(
            port_number, protocol, name, tls, smb_host_evidence=smb_host_evidence,
            ftp_script_evidence=ftp_script_evidence,
            port_guess=hint is not None and not smb_host_evidence,
        ))
    return tuple(sorted(services, key=lambda service: (service.port, service.name, service.tls)))


def _has_smb_host_evidence(root: ET.Element) -> bool:
    for script in root.findall("./host/hostscript/script"):
        if script.get("id") == "smb2-time":
            if any(
                re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", (elem.text or "").strip())
                for elem in script.findall("./elem[@key='date']")
            ):
                return True
        if script.get("id") == "smb2-security-mode":
            for table in script.findall("./table"):
                if not re.fullmatch(r"\d+:\d+:\d+", table.get("key", "")):
                    continue
                if any(
                    (elem.text or "").strip().startswith("Message signing ")
                    for elem in table.findall("./elem")
                ):
                    return True
    return False


def _read_observations(
    xml_path: Path, protocol: Literal["tcp", "udp"]
) -> tuple[tuple[ServiceObservation, ...], tuple[NmapScript, ...]]:
    try:
        root = ET.parse(xml_path).getroot()
    except (OSError, ET.ParseError) as exc:
        raise ScanError(f"Cannot read Nmap XML output {xml_path}: {exc}") from exc

    def scripts(element: ET.Element, path: str) -> tuple[NmapScript, ...]:
        return tuple(
            NmapScript(script.get("id", "unknown"), script.get("output", ""))
            for script in element.findall(path)
        )

    observations: list[ServiceObservation] = []
    for port in root.findall(f".//port[@protocol='{protocol}']"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        try:
            port_number = int(port.attrib["portid"])
        except (KeyError, ValueError) as exc:
            raise ScanError(f"Invalid port entry in Nmap XML output {xml_path}") from exc
        service = port.find("service")
        name = (service.get("name", "").lower() or "unknown") if service is not None else "unknown"
        tls = service is not None and service.get("tunnel") == "ssl"
        guessed = service is not None and service.get("method") == "table"
        version = ""
        if service is not None:
            version = " ".join(
                value for key in ("product", "version", "extrainfo")
                if (value := service.get(key))
            )
        observations.append(ServiceObservation(
            DetectedService(port_number, protocol, name, tls),
            version, scripts(port, "./script"), guessed,
        ))
    return (
        tuple(sorted(observations, key=lambda observation: observation.service.port)),
        scripts(root, "./host/hostscript/script"),
    )


def _web_services(services: tuple[DetectedService, ...]) -> tuple[WebService, ...]:
    web: set[WebService] = set()
    for service in services:
        if service.protocol != "tcp" or not service.name.startswith("http") or service.port_guess:
            continue
        scheme: Literal["http", "https"] = (
            "https" if service.tls or service.name.startswith("https") else "http"
        )
        web.add(WebService(service.port, scheme))
    return tuple(sorted(web, key=lambda service: (service.port, service.scheme)))


def _certificate_domains(xml_path: Path) -> tuple[str, ...]:
    try:
        root = ET.parse(xml_path).getroot()
    except (OSError, ET.ParseError) as exc:
        raise ScanError(f"Cannot read Nmap XML output {xml_path}: {exc}") from exc
    domains: list[str] = []
    for script in root.findall(".//port/script[@id='ssl-cert']"):
        for match in re.finditer(
            r"(?i)(?:commonName=|DNS:)\s*(?:\*\.)?([a-z0-9][a-z0-9.-]*)",
            script.get("output", ""),
        ):
            try:
                domain = validate_target(match.group(1).rstrip(".")).lower()
                try:
                    ipaddress.ip_address(domain)
                except ValueError:
                    pass
                else:
                    continue
            except TargetError:
                continue
            if "." in domain and domain not in domains:
                domains.append(domain)
    return tuple(domains)


def load_saved_scan(
    target: str, directory: Path, udp: bool, udp_top_ports: int
) -> ScanResult:
    def validate_xml(
        path: Path, protocol: str, minimum_ports: int = 0,
        expected_ports: tuple[int, ...] | None = None,
    ) -> None:
        try:
            root = ET.parse(path).getroot()
        except (OSError, ET.ParseError) as exc:
            raise ScanError(f"Cannot read saved Nmap XML {path}: {exc}") from exc
        args = root.get("args", "").rsplit(maxsplit=1)
        finished = root.find("./runstats/finished")
        scaninfo = root.find(f"./scaninfo[@protocol='{protocol}']")
        if (
            root.tag != "nmaprun" or not args or args[-1] != target
            or finished is None or finished.get("exit") != "success"
            or len(root.findall("./host")) != 1 or scaninfo is None
        ):
            raise ScanError(f"Saved Nmap XML is incomplete or does not match {target}: {path}")
        try:
            count = int(scaninfo.attrib["numservices"])
        except (KeyError, ValueError) as exc:
            raise ScanError(f"Invalid scan coverage in {path}") from exc
        if count < minimum_ports:
            raise ScanError(f"Insufficient scan coverage in {path}")
        if expected_ports is not None:
            if not {"-sC", "-sV"}.issubset(root.get("args", "").split()):
                raise ScanError(f"Saved service scan lacks scripts or version detection: {path}")
            scanned: set[int] = set()
            for entry in scaninfo.get("services", "").split(","):
                match = re.fullmatch(r"(\d+)(?:-(\d+))?", entry)
                if match is None:
                    raise ScanError(f"Invalid service scan coverage in {path}")
                start = int(match.group(1))
                end = int(match.group(2) or start)
                if start < 1 or end > 65535 or start > end:
                    raise ScanError(f"Invalid service scan coverage in {path}")
                scanned.update(range(start, end + 1))
            if scanned != set(expected_ports) or count != len(scanned):
                raise ScanError(f"Service scan ports do not match discovery in {path}")

    validate_xml(directory / "tcp-ports.xml", "tcp", 65535)
    tcp_open, _ = _read_ports(directory / "tcp-ports.xml", "tcp")
    tcp_services: tuple[DetectedService, ...] = ()
    tcp_observations: tuple[ServiceObservation, ...] = ()
    if tcp_open:
        validate_xml(directory / "tcp-services.xml", "tcp", len(tcp_open), tcp_open)
        tcp_services = _read_services(directory / "tcp-services.xml", "tcp")
        tcp_observations, _ = _read_observations(directory / "tcp-services.xml", "tcp")

    udp_open: tuple[int, ...] = ()
    udp_ambiguous: tuple[int, ...] = ()
    udp_services: tuple[DetectedService, ...] = ()
    udp_observations: tuple[ServiceObservation, ...] = ()
    if udp:
        validate_xml(directory / "udp-ports.xml", "udp", udp_top_ports)
        udp_open, udp_ambiguous = _read_ports(directory / "udp-ports.xml", "udp")
        if udp_open:
            validate_xml(directory / "udp-services.xml", "udp", len(udp_open), udp_open)
            udp_services = _read_services(directory / "udp-services.xml", "udp")
            udp_observations, _ = _read_observations(directory / "udp-services.xml", "udp")

    return ScanResult(
        target=target,
        directory=directory,
        tcp_open=tcp_open,
        udp_open=udp_open,
        udp_ambiguous=udp_ambiguous,
        web_services=_web_services(tcp_services),
        services=(*tcp_services, *udp_services),
        certificate_domains=_certificate_domains(directory / "tcp-services.xml") if tcp_open else (),
        scanned_address=_read_scanned_address(directory / "tcp-ports.xml"),
        observations=(*tcp_observations, *udp_observations),
    )


def _run_nmap(
    *,
    nmap: str,
    args: list[str],
    target: str,
    output_base: Path,
    timeout: int,
    log_path: Path,
    phase: str,
    on_phase: Callable[[str], None] | None,
    on_progress: Callable[[str, float], None] | None = None,
) -> None:
    if on_phase is not None:
        on_phase(phase)
    stats_args = ["--stats-every", "2s"] if on_progress is not None else []
    command = [nmap, *_ipv6_args(target), *args, *stats_args, "-oA", str(output_base), target]
    with log_path.open("a", encoding="utf-8") as log:
        log.write(f"\n### {phase}\n$ {shlex.join(command)}\n")
        log.flush()
        stop = threading.Event()
        monitor_errors: list[OSError] = []
        monitor: threading.Thread | None = None
        if on_progress is not None:
            offset = log.tell()

            def follow_progress() -> None:
                try:
                    with log_path.open("r", encoding="utf-8", errors="replace", newline="") as stream:
                        stream.seek(offset)
                        pending = ""
                        while True:
                            pending += stream.read()
                            lines = re.split(r"[\r\n]", pending)
                            pending = lines.pop()
                            if stop.is_set():
                                lines.append(pending)
                            for line in lines:
                                match = re.match(
                                    r"^\s*(.+?) Timing: About\s+(\d+(?:\.\d+)?)% done(?:;|$)",
                                    line,
                                )
                                if match:
                                    percent = float(match.group(2))
                                    if 0 <= percent <= 100:
                                        on_progress(match.group(1).strip(), percent)
                            if stop.is_set():
                                break
                            stop.wait(0.25)
                except OSError as exc:
                    monitor_errors.append(exc)

            monitor = threading.Thread(target=follow_progress)
            monitor.start()
        try:
            completed = subprocess.run(
                command,
                stdout=log,
                stderr=subprocess.STDOUT,
                check=False,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            log.write(f"\nScanPilot: {phase} exceeded timeout of {timeout} seconds.\n")
            raise ScanError(
                f"{phase} timed out after {timeout} seconds; see {log_path}"
            ) from exc
        except OSError as exc:
            raise ScanError(f"Unable to run Nmap for {phase}: {exc}") from exc
        finally:
            try:
                log.flush()
            finally:
                stop.set()
                if monitor is not None:
                    monitor.join()

        if monitor_errors:
            raise ScanError(f"Cannot read Nmap progress from {log_path}: {monitor_errors[0]}")

        if completed.returncode != 0:
            raise ScanError(
                f"{phase} exited with status {completed.returncode}; see {log_path}"
            )


def _service_scan(
    *,
    nmap: str,
    target: str,
    ports: tuple[int, ...],
    protocol: str,
    directory: Path,
    timing: int,
    timeout: int,
    log_path: Path,
    on_phase: Callable[[str], None] | None,
    on_progress: Callable[[str, float], None] | None,
) -> None:
    if not ports:
        return
    port_list = ",".join(str(port) for port in ports)
    args = [
        "-sC",
        "-sV",
        "-Pn",
        f"-T{timing}",
        "--reason",
        "-p",
        port_list,
    ]
    args[3:3] = _no_dns_args(target)
    if protocol == "udp":
        args.insert(0, "-sU")
    _run_nmap(
        nmap=nmap,
        args=args,
        target=target,
        output_base=directory / f"{protocol}-services",
        timeout=timeout,
        log_path=log_path,
        phase=f"{protocol.upper()} service detection",
        on_phase=on_phase,
        on_progress=on_progress,
    )


def scan_target(
    *,
    target: str,
    directory: Path,
    timing: int,
    timeout: int,
    udp: bool,
    udp_top_ports: int,
    nmap: str = "nmap",
    on_phase: Callable[[str], None] | None = None,
    on_progress: Callable[[str, float], None] | None = None,
    on_discovery: Callable[[HostDiscovery], None] | None = None,
    on_ports: Callable[[PortDiscovery], None] | None = None,
    on_services: Callable[[ServiceDetection], None] | None = None,
) -> ScanResult:
    nmap_path = shutil.which(nmap)
    if nmap_path is None:
        raise ScanError(f"Nmap executable not found: {nmap}")

    directory.mkdir(parents=True, exist_ok=True)
    log_path = directory / "scanpilot.log"
    try:
        _run_nmap(
            nmap=nmap_path,
            args=["-sn", *_no_dns_args(target), "--reason", "--max-retries", "1"],
            target=target,
            output_base=directory / "host-discovery",
            timeout=min(timeout, 30),
            log_path=log_path,
            phase="host discovery",
            on_phase=on_phase,
            on_progress=on_progress,
        )
        discovery = _read_host_discovery(directory / "host-discovery.xml")
    except ScanError as exc:
        with log_path.open("a", encoding="utf-8") as log:
            log.write(f"\nScanPilot: host discovery failed: {exc}; continuing with -Pn.\n")
        discovery = HostDiscovery(False, str(exc), error=True)
    if on_discovery is not None:
        on_discovery(discovery)

    tcp_args = [
        "-sT",
        "-Pn",
        f"-T{timing}",
        "--max-retries",
        "2",
        "--reason",
        "-p-",
    ]
    tcp_args[2:2] = _no_dns_args(target)
    _run_nmap(
        nmap=nmap_path,
        args=tcp_args,
        target=target,
        output_base=directory / "tcp-ports",
        timeout=timeout,
        log_path=log_path,
        phase="full TCP port scan",
        on_phase=on_phase,
        on_progress=on_progress,
    )
    tcp_open, _ = _read_ports(directory / "tcp-ports.xml", "tcp")
    if on_ports is not None:
        observations, _ = _read_observations(directory / "tcp-ports.xml", "tcp")
        on_ports(PortDiscovery("tcp", observations))
    if not discovery.responsive:
        reason = _tcp_response_reason(directory / "tcp-ports.xml", tcp_open)
        if reason and on_discovery is not None:
            on_discovery(HostDiscovery(True, reason, "tcp-scan"))
    _service_scan(
        nmap=nmap_path,
        target=target,
        ports=tcp_open,
        protocol="tcp",
        directory=directory,
        timing=timing,
        timeout=timeout,
        log_path=log_path,
        on_phase=on_phase,
        on_progress=on_progress,
    )
    tcp_services = _read_services(directory / "tcp-services.xml", "tcp") if tcp_open else ()
    tcp_observations, tcp_scripts = (
        _read_observations(directory / "tcp-services.xml", "tcp") if tcp_open else ((), ())
    )
    displayed_services: list[ServiceObservation] = []
    if tcp_open and on_services is not None:
        observations, scripts = tcp_observations, tcp_scripts
        inferred = {
            service.port: service for service in tcp_services
            if service.smb_host_evidence or service.ftp_script_evidence or service.port_guess
        }
        observations = tuple(
            replace(item, service=inferred[item.service.port]) if item.service.port in inferred else item
            for item in observations
        )
        observed_ports = {item.service.port for item in observations}
        missing = tuple(port for port in tcp_open if port not in observed_ports)
        on_services(ServiceDetection("tcp", observations, scripts, missing))
        displayed_services.extend(observations)
    web_services = _web_services(tcp_services)

    udp_open: tuple[int, ...] = ()
    udp_ambiguous: tuple[int, ...] = ()
    udp_services: tuple[DetectedService, ...] = ()
    udp_observations: tuple[ServiceObservation, ...] = ()
    if udp:
        udp_args = [
            "-sU",
            "-Pn",
            f"-T{timing}",
            "--max-retries",
            "1",
            "--top-ports",
            str(udp_top_ports),
            "--reason",
        ]
        udp_args[2:2] = _no_dns_args(target)
        _run_nmap(
            nmap=nmap_path,
            args=udp_args,
            target=target,
            output_base=directory / "udp-ports",
            timeout=timeout,
            log_path=log_path,
            phase=f"top {udp_top_ports} UDP port scan",
            on_phase=on_phase,
            on_progress=on_progress,
        )
        udp_open, udp_ambiguous = _read_ports(directory / "udp-ports.xml", "udp")
        if on_ports is not None:
            observations, _ = _read_observations(directory / "udp-ports.xml", "udp")
            on_ports(PortDiscovery("udp", observations, udp_ambiguous))
        _service_scan(
            nmap=nmap_path,
            target=target,
            ports=udp_open,
            protocol="udp",
            directory=directory,
            timing=timing,
            timeout=timeout,
            log_path=log_path,
            on_phase=on_phase,
            on_progress=on_progress,
        )
        if udp_open:
            udp_services = _read_services(directory / "udp-services.xml", "udp")
            udp_observations, udp_scripts = _read_observations(directory / "udp-services.xml", "udp")
            if on_services is not None:
                observations, scripts = udp_observations, udp_scripts
                inferred = {service.port: service for service in udp_services if service.port_guess}
                observations = tuple(
                    replace(item, service=inferred[item.service.port]) if item.service.port in inferred else item
                    for item in observations
                )
                observed_ports = {item.service.port for item in observations}
                missing = tuple(port for port in udp_open if port not in observed_ports)
                on_services(ServiceDetection("udp", observations, scripts, missing))
                displayed_services.extend(observations)

    return ScanResult(
        target=target,
        directory=directory,
        tcp_open=tcp_open,
        udp_open=udp_open,
        udp_ambiguous=udp_ambiguous,
        web_services=web_services,
        services=(*tcp_services, *udp_services),
        certificate_domains=_certificate_domains(directory / "tcp-services.xml") if tcp_open else (),
        scanned_address=_read_scanned_address(directory / "tcp-ports.xml"),
        displayed_services=tuple(displayed_services),
        observations=(*tcp_observations, *udp_observations),
    )
