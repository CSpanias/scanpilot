import ftplib
import shutil
import subprocess
from dataclasses import dataclass
from typing import Callable, Literal

from .scanner import DetectedService, ScanResult, WebService, _web_url


@dataclass(frozen=True)
class ServiceCheck:
    service: str
    action: str
    status: Literal["success", "negative", "skipped", "error"]
    details: str


def _ftp_check(target: str, service: DetectedService, timeout: int) -> ServiceCheck:
    label = f"FTP {service.port}/tcp"
    action = "Checking anonymous login"
    if service.tls or service.name == "ftps":
        return ServiceCheck(label, action, "skipped", "FTPS requires a TLS-capable client.")

    denied: list[str] = []
    for username in ("anonymous", "ftp"):
        client = ftplib.FTP()
        try:
            client.connect(target, service.port, timeout=timeout)
            client.login(username, "anonymous@")
        except ftplib.error_perm as exc:
            if not str(exc).startswith("530"):
                return ServiceCheck(label, action, "error", f"{username}: {exc}")
            denied.append(f"{username}: {exc}")
        except (ftplib.Error, OSError, EOFError, UnicodeError) as exc:
            return ServiceCheck(label, action, "error", f"{username}: {exc}")
        else:
            return ServiceCheck(label, action, "success", f"Login accepted for {username}.")
        finally:
            client.close()
    return ServiceCheck(label, action, "negative", "\n".join(denied))


def _command_check(
    label: str, action: str, program: str, args: list[str], timeout: int
) -> ServiceCheck:
    executable = shutil.which(program)
    if executable is None:
        return ServiceCheck(label, action, "error", f"{program} not found on PATH.")
    try:
        result = subprocess.run(
            [executable, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return ServiceCheck(label, action, "error", f"{program} timed out after {timeout} seconds.")
    except OSError as exc:
        return ServiceCheck(label, action, "error", f"Unable to run {program}: {exc}")

    output = "\n".join(part.strip() for part in (result.stdout, result.stderr) if part.strip())
    if result.returncode:
        return ServiceCheck(
            label, action, "error",
            f"{program} exited with status {result.returncode}." + (f"\n{output}" if output else ""),
        )
    if not result.stdout.strip():
        return ServiceCheck(label, action, "error", output or f"{program} returned no output.")
    return ServiceCheck(label, action, "success", output)


def run_service_checks(
    result: ScanResult,
    timeout: int,
    on_start: Callable[[str, str], None],
    on_result: Callable[[ServiceCheck], None],
) -> tuple[ServiceCheck, ...]:
    checks: list[ServiceCheck] = []
    host_checks: set[str] = set()

    def record(check: ServiceCheck) -> None:
        checks.append(check)
        on_result(check)

    for service in result.services:
        name, port, protocol = service.name, service.port, service.protocol
        label = f"{name.upper()} {port}/{protocol}"
        if protocol == "tcp" and name.startswith("http"):
            action = "Identifying web technologies"
            scheme: Literal["http", "https"] = (
                "https" if service.tls or name.startswith("https") else "http"
            )
            url = _web_url(result.target, WebService(port, scheme))
            on_start(label, action)
            check = _command_check(
                label, action, "whatweb",
                ["--color=never", "--follow-redirect=never", "-a", "1", url], timeout,
            )
            if check.status == "success":
                check = ServiceCheck(label, action, "success", f"Technology fingerprint:\n{check.details}")
            record(check)
        elif protocol == "tcp" and name in {"ftp", "ftps"}:
            on_start(label, "Checking anonymous login")
            record(_ftp_check(result.target, service, timeout))
        elif name in {"nfs", "mountd"}:
            if "nfs" in host_checks:
                continue
            host_checks.add("nfs")
            label, action = "NFS", "Listing exports"
            on_start(label, action)
            record(_command_check(label, action, "showmount", ["-e", result.target], timeout))
        elif name in {"rpcbind", "nlockmgr"}:
            if "rpc" in host_checks:
                continue
            host_checks.add("rpc")
            label, action = "RPC", "Listing registered RPC services"
            on_start(label, action)
            record(_command_check(label, action, "rpcinfo", ["-p", result.target], timeout))
        elif name == "domain":
            action = "Querying root SOA"
            on_start(label, action)
            args = [f"@{result.target}", "-p", str(port), ".", "SOA", "+noall", "+comments", "+answer", "+tries=1"]
            if protocol == "tcp":
                args.append("+tcp")
            record(_command_check(label, action, "dig", args, timeout))
        elif protocol == "tcp" and name in {"microsoft-ds", "netbios-ssn"}:
            action = "Listing anonymous SMB shares"
            on_start(label, action)
            record(_command_check(
                label, action, "smbclient",
                ["-L", result.target, "-N", "-p", str(port)], timeout,
            ))
        elif protocol == "tcp" and name == "redis":
            action = "Checking Redis PING without authentication"
            on_start(label, action)
            args = ["-h", result.target, "-p", str(port)]
            if service.tls:
                args.append("--tls")
            args.append("PING")
            check = _command_check(label, action, "redis-cli", args, timeout)
            if check.status == "success":
                if check.details.strip() == "PONG":
                    check = ServiceCheck(label, action, "success", "PING accepted without authentication.")
                else:
                    check = ServiceCheck(label, action, "negative", check.details)
            record(check)
        elif protocol == "tcp" and name in {"ssh", "mysql", "postgresql", "postgres"}:
            record(ServiceCheck(label, "Login", "skipped", "Credentials required; see Nmap output."))
        else:
            record(ServiceCheck(label, "Service check", "skipped", "No automated check; see Nmap output."))
    return tuple(checks)
