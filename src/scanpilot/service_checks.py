import ftplib
import os
import re
import signal
import shlex
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Literal

from .scanner import DetectedService, ScanResult, WebService, _web_url


@dataclass(frozen=True)
class ServiceCheck:
    """Check result; ftp_password is the accepted credential for subsequent FTP actions."""

    service: str
    action: str
    status: Literal["success", "negative", "skipped", "error"]
    details: str
    summary: str | None = None
    username: str | None = None
    mountpoint: str | None = None
    nfs_files: tuple[str, ...] | None = None
    nfs_context: str | None = None
    nfs_mount_mode: Literal["rw", "ro"] | None = None
    nfs_copy_path: str | None = None
    nmap_evidence: bool = False
    ftp_password: str | None = field(default=None, repr=False)


def _nfs_exports(output: str) -> list[tuple[str, str]] | None:
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not lines or not re.match(r"^Export list for .+:$", lines[0], re.IGNORECASE):
        return None
    exports = []
    for line in lines[1:]:
        fields = line.split(maxsplit=1)
        if not fields[0].startswith("/") or any(ord(char) < 32 for char in fields[0]):
            return None
        exports.append((fields[0], fields[1] if len(fields) == 2 else ""))
    return exports


def _rpc_rows(output: str) -> list[tuple[str, str, str, int, str]] | None:
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not lines or not re.match(r"^program\s+vers\s+proto\s+port\s+service\b", lines[0]):
        return None
    rows = []
    for line in lines[1:]:
        fields = line.split()
        if (
            len(fields) not in {4, 5} or not fields[0].isdigit()
            or not fields[1].isdigit() or not fields[3].isdigit()
        ):
            return None
        rows.append((
            fields[0], fields[1], fields[2], int(fields[3]),
            fields[4] if len(fields) == 5 else f"program {fields[0]}",
        ))
    return rows


def _nfs_command(
    args: list[str], timeout: int | None, uid: int | None = None, gid: int | None = None,
    *, groups: tuple[int, ...] = (), pass_fds: tuple[int, ...] = (),
) -> subprocess.CompletedProcess[str]:
    identity = {} if uid is None else {"user": uid, "group": gid, "extra_groups": groups}
    process = subprocess.Popen(
        args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        encoding="utf-8", errors="replace", start_new_session=True, pass_fds=pass_fds, **identity,
    )
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.communicate()
        raise
    return subprocess.CompletedProcess(args, process.returncode, stdout, stderr)


_NFS_TREE_SCRIPT = """
import os, shutil, stat, sys

def walk(source, destination):
    with os.scandir(source) as entries:
        for entry in entries:
            name = entry.name
            mode = entry.stat(follow_symlinks=False).st_mode
            if stat.S_ISLNK(mode):
                if destination is not None:
                    os.symlink(os.readlink(name, dir_fd=source), name, dir_fd=destination)
            elif stat.S_ISDIR(mode):
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=source)
                try:
                    if destination is None:
                        walk(child, None)
                    else:
                        os.mkdir(name, 0o700, dir_fd=destination)
                        target = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=destination)
                        try:
                            walk(child, target)
                        finally:
                            os.close(target)
                finally:
                    os.close(child)
            elif stat.S_ISREG(mode):
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=source)
                try:
                    before = os.fstat(fd)
                    if not stat.S_ISREG(before.st_mode):
                        raise OSError("file changed type during copy: " + name)
                    if destination is not None:
                        target = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                         0o700 if before.st_mode & 0o111 else 0o600, dir_fd=destination)
                        with os.fdopen(target, "wb") as output, os.fdopen(os.dup(fd), "rb") as input_file:
                            shutil.copyfileobj(input_file, output)
                        after = os.fstat(fd)
                        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                            raise OSError("file changed during copy: " + name)
                finally:
                    os.close(fd)
            else:
                raise OSError("unsupported special file: " + name)

try:
    os.umask(0o077)
    source = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    destination = int(sys.argv[2]) if len(sys.argv) > 2 else None
    try:
        walk(source, destination)
    finally:
        os.close(source)
except PermissionError as exc:
    print(str(exc), file=sys.stderr)
    sys.exit(13)
except OSError as exc:
    print(str(exc), file=sys.stderr)
    sys.exit(1)
"""


def _nfs_chown_copy(directory_fd: int, uid: int, gid: int) -> None:
    with os.scandir(directory_fd) as entries:
        for entry in entries:
            if entry.is_dir(follow_symlinks=False):
                child = os.open(
                    entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory_fd,
                )
                try:
                    _nfs_chown_copy(child, uid, gid)
                finally:
                    os.close(child)
            else:
                os.chown(entry.name, uid, gid, dir_fd=directory_fd, follow_symlinks=False)
    os.fchown(directory_fd, uid, gid)


def _nfs_copy_if_restricted(
    mountpoint: Path, uid: int, gid: int, groups: tuple[int, ...],
) -> tuple[str | None, str | None, str]:
    python = shutil.which("python3", path="/usr/bin:/bin")
    if python is None:
        return None, "System python3 is required to check NFS access.", ""
    command = [python, "-c", _NFS_TREE_SCRIPT]
    caller = _nfs_command([*command, str(mountpoint)], None, uid=uid, gid=gid, groups=groups)
    if caller.returncode == 0:
        return None, None, "Local user can read the export."
    if caller.returncode != 13:
        return None, f"Could not check local access: {caller.stderr.strip()}", caller.stderr

    source_fd = os.open(mountpoint, os.O_PATH | os.O_DIRECTORY)
    copy_path: Path | None = None
    target_fd: int | None = None
    try:
        source = f"/proc/self/fd/{source_fd}/."
        root = _nfs_command([*command, source], None, pass_fds=(source_fd,))
        copy_uid: int | None = None
        copy_gid: int | None = None
        if root.returncode:
            if root.returncode != 13:
                return None, f"Could not check privileged access: {root.stderr.strip()}", root.stderr
            owner = _nfs_command(["stat", "-c", "%u %g", "--", str(mountpoint)], 15)
            match = re.fullmatch(r"\s*(\d+)\s+(\d+)\s*", owner.stdout)
            if owner.returncode != 0 or not match:
                return None, "Cannot determine an export owner for copying.", owner.stderr
            copy_uid, copy_gid = (int(value) for value in match.groups())
            if copy_uid == 0 or copy_uid >= 2**32 - 1 or copy_gid >= 2**32 - 1:
                return None, "Export owner is not usable for copying.", owner.stdout
            owner_check = _nfs_command(
                [*command, source], None, uid=copy_uid, gid=copy_gid, pass_fds=(source_fd,),
            )
            if owner_check.returncode:
                return None, f"Export owner cannot read the complete export: {owner_check.stderr.strip()}", owner_check.stderr
        copy_path = Path(tempfile.mkdtemp(prefix=f"{mountpoint.parent.name}-copy-", dir=mountpoint.parent.parent))
        target_fd = os.open(copy_path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        os.fchmod(target_fd, 0o700)
        if copy_uid is not None and copy_gid is not None:
            os.fchown(target_fd, copy_uid, copy_gid)
        copied = _nfs_command(
            [*command, source, str(target_fd)], None, uid=copy_uid, gid=copy_gid,
            pass_fds=(source_fd, target_fd),
        )
        _nfs_chown_copy(target_fd, uid, gid)
        if copied.returncode:
            return None, f"Copy incomplete at {copy_path}: {copied.stderr.strip()}", copied.stderr
        return str(copy_path), None, f"Local access restricted; copied export to {copy_path}."
    except OSError as exc:
        location = f" Partial copy: {copy_path}." if copy_path is not None else ""
        return None, f"Could not copy NFS export: {exc}.{location}", str(exc)
    finally:
        if target_fd is not None:
            os.close(target_fd)
        os.close(source_fd)


def _nfs_is_mounted(directory: Path) -> bool:
    escaped = str(directory).replace("\\", "\\134").replace(" ", "\\040").replace(
        "\t", "\\011"
    ).replace("\n", "\\012")
    with open("/proc/self/mountinfo", encoding="utf-8") as mountinfo:
        return any(len(fields := line.split()) > 4 and fields[4] == escaped for line in mountinfo)


def _nfs_mount_check(
    target: str, export: str, timeout: int, mountpoint: Path | None = None,
    caller: tuple[int, int, tuple[int, ...]] | None = None,
) -> ServiceCheck:
    label, action = "NFS mount", f"Inspecting {export}"
    retain = mountpoint is not None
    if sys.platform != "linux" or os.geteuid() != 0:
        message = f"{export}: NFS mount requires Linux and root privileges"
        return ServiceCheck(label, action, "error", message, message)
    missing = [program for program in ("mount", "umount", "ls", "stat") if not shutil.which(program)]
    if missing:
        message = f"{export}: required tools not found: {', '.join(missing)}"
        return ServiceCheck(label, action, "error", message, message)

    evidence: list[str] = []
    summary = f"{export}: mount failed"
    status: Literal["success", "negative", "skipped", "error"] = "error"
    directory: Path | None = mountpoint.parent if mountpoint is not None else None
    retained_mountpoint: str | None = None
    nfs_files: tuple[str, ...] | None = None
    nfs_context: str | None = None
    nfs_mount_mode: Literal["rw", "ro"] | None = None
    nfs_copy_path: str | None = None
    mounted = False
    may_cleanup = not retain
    try:
        if mountpoint is None:
            directory = Path(tempfile.mkdtemp(prefix="scanpilot-nfs-"))
            mountpoint = directory / "mount"
            mountpoint.mkdir()
        elif (
            not mountpoint.is_dir() or mountpoint.is_symlink()
            or _nfs_is_mounted(mountpoint) or any(mountpoint.iterdir())
        ):
            raise ValueError(f"mount point is not an unused directory: {mountpoint}")
        may_cleanup = True
        source = f"[{target}]:{export}" if ":" in target else f"{target}:{export}"
        mounted_version = "default"
        mounted_mode = "ro"
        stop_mounting = False
        for mode in (("rw", "ro") if retain else ("ro",)):
            options = f"{mode},nosuid,nodev,noexec,{'hard' if mode == 'rw' else 'soft'},timeo=10,retrans=2,retry=0"
            for version in (None, "4.2", "4.1", "4.0", "3"):
                option = options + (f",vers={version}" if version else "")
                command = ["mount", "-t", "nfs", "-o", option, "--", source, str(mountpoint)]
                try:
                    result = _nfs_command(command, timeout)
                    evidence.append(
                        f"Mount {mode} {version or 'default'}: exit {result.returncode}\n"
                        f"{result.stdout}{result.stderr}".rstrip()
                    )
                except subprocess.TimeoutExpired:
                    evidence.append(f"Mount {mode} {version or 'default'} timed out after {timeout} seconds.")
                    summary = f"{export}: mount timed out; see evidence"
                    stop_mounting = True
                    break
                if result.returncode == 0:
                    mounted = True
                    mounted_version = version or "default"
                    mounted_mode = mode
                    break
                summary = f"{export}: mount failed; see evidence"
                if _nfs_is_mounted(mountpoint):
                    evidence.append("Mount command failed but the mount point is active.")
                    stop_mounting = True
                    break
            if mounted or stop_mounting:
                break
        if mounted:
            listing = _nfs_command(["ls", "-1Ab", "--", str(mountpoint)], timeout)
            evidence.append(f"Root listing: exit {listing.returncode}\n{listing.stdout}{listing.stderr}".rstrip())
            identity = "root"
            if listing.returncode:
                owner = _nfs_command(["stat", "-c", "%u %g", "--", str(mountpoint)], timeout)
                evidence.append(f"Export owner: exit {owner.returncode}\n{owner.stdout}{owner.stderr}".rstrip())
                match = re.fullmatch(r"\s*(\d+)\s+(\d+)\s*", owner.stdout)
                if owner.returncode == 0 and match and int(match.group(1)) != 0:
                    uid, gid = (int(value) for value in match.groups())
                    if uid >= 2**32 - 1 or gid >= 2**32 - 1:
                        raise ValueError(f"invalid numeric owner UID {uid}, GID {gid}")
                    identity = f"UID {uid}, GID {gid}"
                    if retain:
                        original_mode = directory.stat().st_mode & 0o777
                        directory.chmod(0o711)
                        try:
                            listing = _nfs_command(
                                ["ls", "-1Ab", "--", str(mountpoint)], timeout, uid=uid, gid=gid
                            )
                        finally:
                            directory.chmod(original_mode)
                    else:
                        os.chown(directory, uid, gid)
                        directory.chmod(0o500)
                        listing = _nfs_command(
                            ["ls", "-1Ab", "--", str(mountpoint)], timeout, uid=uid, gid=gid
                        )
                    evidence.append(
                        f"Listing as {identity}: exit {listing.returncode}\n"
                        f"{listing.stdout}{listing.stderr}".rstrip()
                    )
            if listing.returncode == 0:
                files = listing.stdout.splitlines()
                nfs_files = tuple(files)
                nfs_context = f"{identity}; NFS {mounted_version}"
                summary = (
                    f"{export}: {'files: ' + ', '.join(files) if files else 'empty'} "
                    f"({identity}; NFS {mounted_version})"
                )
                status = "success"
            else:
                summary = f"{export}: mounted, but listing failed ({identity}); see evidence"
            if retain and caller is not None:
                nfs_copy_path, copy_error, copy_evidence = _nfs_copy_if_restricted(mountpoint, *caller)
                evidence.append(f"NFS local access and copy: {copy_evidence}")
                if copy_error:
                    status = "error"
                    summary += f"; {copy_error}"
                elif nfs_copy_path:
                    summary += f"; copied to {nfs_copy_path}"
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        status = "error"
        evidence.append(f"NFS inspection failed: {exc}")
        summary = f"{export}: inspection failed: {exc}"
    finally:
        if directory is not None and may_cleanup:
            try:
                if retain and mounted and mountpoint is not None and nfs_copy_path is None:
                    mode = "read-write requested; server permissions apply" if mounted_mode == "rw" else "read-only"
                    retained_mountpoint = str(mountpoint)
                    nfs_mount_mode = mounted_mode
                    summary += f"; mounted at {mountpoint} ({mode}); unmount: sudo umount -- {shlex.quote(str(mountpoint))}"
                elif mountpoint is not None and _nfs_is_mounted(mountpoint):
                    try:
                        unmount = _nfs_command(["umount", "--", str(mountpoint)], timeout)
                        evidence.append(
                            f"Unmount: exit {unmount.returncode}\n{unmount.stdout}{unmount.stderr}".rstrip()
                        )
                    except subprocess.TimeoutExpired:
                        evidence.append(f"Unmount timed out after {timeout} seconds.")
                    if _nfs_is_mounted(mountpoint):
                        status = "error"
                        summary += f"; unmount failed, mount remains at {mountpoint}"
                        retained_mountpoint = str(mountpoint)
                        if retain and mounted:
                            nfs_mount_mode = mounted_mode
                        mountpoint = None
                if mountpoint is not None and not (retain and mounted and nfs_copy_path is None):
                    directory.chmod(0o700)
                    if mountpoint.exists():
                        mountpoint.rmdir()
                    directory.rmdir()
            except OSError as exc:
                status = "error"
                summary += f"; cleanup failed for {directory}: {exc}"
                evidence.append(f"Cleanup failed: {exc}")
    evidence.append(f"Result: {summary}")
    return ServiceCheck(
        label, action, status, "\n".join(evidence), summary, mountpoint=retained_mountpoint,
        nfs_files=nfs_files, nfs_context=nfs_context, nfs_mount_mode=nfs_mount_mode,
        nfs_copy_path=nfs_copy_path,
    )


def _ftp_check(
    target: str, service: DetectedService, timeout: int, retry_ftp_anonymous: bool = False,
) -> ServiceCheck:
    label = f"FTP {service.port}/tcp"
    action = "Checking FTP login"
    if service.tls or service.name == "ftps":
        return ServiceCheck(label, action, "skipped", "FTPS requires a TLS-capable client.")

    denied: list[str] = []
    for username in (("anonymous", "ftp") if retry_ftp_anonymous else ("ftp",)):
        client = ftplib.FTP()
        try:
            client.connect(target, service.port, timeout=timeout)
        except (ftplib.Error, OSError, EOFError, UnicodeError) as exc:
            client.close()
            return ServiceCheck(label, action, "error", "\n".join([*denied, f"{username}: {exc}"]))
        try:
            client.login(username, "anonymous@")
        except ftplib.error_perm as exc:
            if not str(exc).startswith("530"):
                return ServiceCheck(label, action, "error", "\n".join([*denied, f"{username}: {exc}"]))
            denied.append(f"{username}: {exc}")
        except (ftplib.Error, OSError, EOFError, UnicodeError) as exc:
            return ServiceCheck(label, action, "error", "\n".join([*denied, f"{username}: {exc}"]))
        else:
            return ServiceCheck(
                label, action, "success",
                "\n".join([*denied, f"Login accepted for {username}."]),
                username=username, ftp_password="anonymous@",
            )
        finally:
            client.close()
    if not retry_ftp_anonymous:
        return ServiceCheck(
            label, action, "skipped",
            "\n".join(denied) + "\nAnonymous login inconclusive; anonymous was not retried.",
        )
    return ServiceCheck(label, action, "negative", "\n".join(denied))


def _ftp_listing(
    target: str, port: int, username: str, timeout: int, password: str = "anonymous@",
) -> ServiceCheck:
    label, action = f"FTP listing {port}/tcp", "Listing top-level entries"
    client = ftplib.FTP()
    lines: list[str] = []
    try:
        client.connect(target, port, timeout=timeout)
        client.login(username, password)
        client.retrlines("LIST", lines.append)
    except (ftplib.Error, OSError, EOFError, UnicodeError) as exc:
        message = f"FTP listing failed: {exc}"
        details = message + ("\nPartial listing:\n" + "\n".join(lines) if lines else "")
        return ServiceCheck(label, action, "error", details, message)
    finally:
        client.close()
    summary = "Top-level listing: " + ("; ".join(lines[:5]) if lines else "empty")
    if len(lines) > 5:
        summary += f"; {len(lines) - 5} more entries; see service-checks.txt"
    return ServiceCheck(label, action, "success", "\n".join(lines) or "Empty directory.", summary)


def _ftp_download(
    target: str, port: int, username: str, directory: Path, timeout: int,
    password: str = "anonymous@",
) -> ServiceCheck:
    label, action = f"FTP download {port}/tcp", "Downloading files"
    executable = shutil.which("wget")
    if executable is None:
        message = "FTP download failed: wget not found on PATH"
        return ServiceCheck(label, action, "error", message, message)
    destination = directory / f"ftp-{port}"
    log_path = directory / f"ftp-{port}-download.log"
    host = f"[{target}]" if ":" in target else target
    command = [
        executable, "--no-config", "--retr-symlinks", "--recursive", "--level=0",
        "--no-parent", "--no-host-directories",
        "--no-verbose", f"--timeout={timeout}", "--tries=1",
        f"--directory-prefix={destination}", f"--ftp-user={username}",
        f"--ftp-password={password}", f"ftp://{host}:{port}/",
    ]
    try:
        destination.mkdir()
        with log_path.open("w", encoding="utf-8") as log:
            result = subprocess.run(
                command, stdout=log, stderr=subprocess.STDOUT, text=True, check=False
            )
    except OSError as exc:
        message = f"FTP download failed: {exc}; files may be in {destination}"
        return ServiceCheck(label, action, "error", message, message)
    if result.returncode:
        message = (
            f"FTP download incomplete (wget exit {result.returncode}); "
            f"partial files: {destination}; log: {log_path}"
        )
        return ServiceCheck(label, action, "error", message, message)
    message = f"FTP files downloaded to {destination}"
    return ServiceCheck(label, action, "success", f"{message}\nLog: {log_path}", message)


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


ServiceCheckKind = Literal[
    "ftp-login", "ftp-listing", "http-whatweb", "dns-soa", "smb-shares",
    "redis-ping", "rpc-list", "nfs-exports", "nfs-mount", "skipped",
]


@dataclass(frozen=True)
class FtpNseEvidence:
    """Historical Nmap output and, when demonstrably available, its complete listing."""

    output: str
    listing: tuple[str, ...] | None


def _ftp_nse_evidence(result: ScanResult, service: DetectedService) -> FtpNseEvidence | None:
    for observation in result.observations:
        observed = observation.service
        if (observed.protocol, observed.port) != (service.protocol, service.port) or observed.tls:
            continue
        for script in observation.scripts:
            lines = script.output.splitlines()
            if (
                script.name != "ftp-anon" or not lines
                or not re.fullmatch(r"Anonymous FTP login allowed \(FTP code 230\)", lines[0])
            ):
                continue
            listing = lines[1:]
            # A header alone can mean an empty listing, maxlist=0, or a failed LIST.
            complete = bool(listing) and all(
                line.strip() and not line.startswith(("Only ", "Can't get directory listing:"))
                for line in listing
            )
            return FtpNseEvidence(script.output, tuple(listing) if complete else None)
    return None


@dataclass(frozen=True)
class ServiceCheckPlanItem:
    """One action; cached FTP evidence is historical and may be stale."""

    kind: ServiceCheckKind
    target: str
    label: str
    action: str
    service: DetectedService | None = None
    username: str | None = None
    export: str | None = None
    details: str | None = None
    ftp_evidence: FtpNseEvidence | None = None
    retry_ftp_anonymous: bool = False
    ftp_password: str | None = field(default=None, repr=False)

    @property
    def key(self) -> tuple[object, ...]:
        """Stable identity for deduplicating plans, including across stages."""
        if self.kind in {"rpc-list", "nfs-exports"}:
            return (self.kind, self.target)
        if self.kind == "nfs-mount":
            return (self.kind, self.target, self.export)
        if self.service is None:
            raise ValueError(f"{self.kind} requires a service")
        key: tuple[object, ...] = (
            self.kind, self.target, self.service.port, self.service.protocol,
        )
        return key + (self.service.name,) if self.kind == "skipped" else key


def plan_service_checks(
    result: ScanResult, retry_ftp_anonymous: bool = False,
) -> tuple[ServiceCheckPlanItem, ...]:
    """Plan without network access; cached Nmap evidence may be stale.

    Retry anonymous only on explicit request and only when Nmap did not confirm it.
    """
    items: list[ServiceCheckPlanItem] = []
    seen: set[tuple[object, ...]] = set()
    for service in result.services:
        name, port, protocol = service.name, service.port, service.protocol
        label = f"{name.upper()} {port}/{protocol}"
        details = None
        ftp_evidence = None
        if protocol == "tcp" and name.startswith("http"):
            kind, action = "http-whatweb", "Identifying web technologies"
        elif protocol == "tcp" and (name == "ftps" or (name == "ftp" and service.tls)):
            kind, label, action = "skipped", f"FTP {port}/tcp", "Checking FTP login"
            details = "FTPS requires a TLS-capable client."
        elif protocol == "tcp" and name == "ftp":
            kind, label, action = "ftp-login", f"FTP {port}/tcp", "Checking FTP login"
            ftp_evidence = _ftp_nse_evidence(result, service)
        elif name in {"nfs", "mountd"}:
            kind, label, action = "nfs-exports", "NFS", "Listing exports"
        elif name in {"rpcbind", "nlockmgr"}:
            kind, label, action = "rpc-list", "RPC", "Listing registered RPC services"
        elif name == "domain":
            kind, action = "dns-soa", "Querying root SOA"
        elif protocol == "tcp" and name in {"microsoft-ds", "netbios-ssn"}:
            kind, action = "smb-shares", "Listing SMB shares with an empty username and password"
            if service.smb_host_evidence:
                action += " (SMB host-script evidence; port unconfirmed)"
        elif protocol == "tcp" and name == "redis":
            kind, action = "redis-ping", "Checking Redis PING without authentication"
        else:
            kind = "skipped"
            if protocol == "tcp" and name in {"ssh", "mysql", "postgresql", "postgres"}:
                action, details = "Login", "Credentials required; see Nmap output."
            else:
                action, details = "Service check", "No automated check; see Nmap output."
        item = ServiceCheckPlanItem(
            kind, result.target, label, action, service, details=details,
            ftp_evidence=ftp_evidence, retry_ftp_anonymous=retry_ftp_anonymous,
        )
        if item.key not in seen:
            items.append(item)
            seen.add(item.key)
    return tuple(items)


def plan_service_check_followups(
    completed: Iterable[tuple[ServiceCheckPlanItem, ServiceCheck]],
    planned: Iterable[ServiceCheckPlanItem],
) -> tuple[ServiceCheckPlanItem, ...]:
    """Plan, but do not execute, follow-ups to successful actions.

    Pass all previously planned items in ``planned`` to avoid proposing them
    again. Pair each result with the
    exact item that produced it; malformed and failed results have no follow-up.
    """
    completed = tuple(completed)
    seen = {item.key for item in planned}
    seen.update(item.key for item, _ in completed)
    followups: list[ServiceCheckPlanItem] = []
    for item, check in completed:
        if (
            check.status != "success" or check.service != item.label
            or check.action != item.action
        ):
            continue
        candidates: list[ServiceCheckPlanItem] = []
        if item.kind == "ftp-login" and item.service is not None and check.username:
            candidates.append(ServiceCheckPlanItem(
                "ftp-listing", item.target, f"FTP listing {item.service.port}/tcp",
                "Listing top-level entries", item.service, username=check.username,
                ftp_evidence=item.ftp_evidence if check.username == "anonymous" else None,
                ftp_password=check.ftp_password,
            ))
        elif item.kind == "rpc-list":
            rows = _rpc_rows(check.details)
            if rows is not None and any(row[0] in {"100003", "100005"} for row in rows):
                candidates.append(ServiceCheckPlanItem(
                    "nfs-exports", item.target, "NFS", "Listing exports",
                ))
        elif item.kind == "nfs-exports":
            exports = _nfs_exports(check.details)
            if exports is not None:
                candidates.extend(
                    ServiceCheckPlanItem(
                        "nfs-mount", item.target, "NFS mount", f"Inspecting {export}",
                        export=export,
                    )
                    for export, _ in exports
                )
        for candidate in candidates:
            if candidate.key not in seen:
                seen.add(candidate.key)
                followups.append(candidate)
    return tuple(followups)


def execute_service_check(item: ServiceCheckPlanItem, timeout: int) -> ServiceCheck:
    """Execute only the selected item, without prompting or scheduling follow-ups.

    Expected operational failures are returned as error checks by the existing
    helpers. Invalid or incomplete plan items raise ValueError; unexpected
    helper exceptions propagate to the caller.
    """
    kind, target, label, action, service = (
        item.kind, item.target, item.label, item.action, item.service
    )
    if kind == "skipped":
        if service is None or item.details is None:
            raise ValueError("skipped item requires a service and details")
        return ServiceCheck(label, action, "skipped", item.details)
    if kind == "rpc-list":
        return _command_check(label, action, "rpcinfo", ["-p", target], timeout)
    if kind == "nfs-exports":
        return _command_check(label, action, "showmount", ["-e", target], timeout)
    if kind == "nfs-mount":
        if not item.export:
            raise ValueError("nfs-mount requires an export")
        return _nfs_mount_check(target, item.export, timeout)
    if kind not in {"ftp-login", "ftp-listing", "http-whatweb", "dns-soa", "smb-shares", "redis-ping"}:
        raise ValueError(f"unknown service check kind: {kind}")
    if service is None:
        raise ValueError(f"{kind} requires a service")
    port = service.port
    if kind == "ftp-login":
        if service.tls or service.name == "ftps":
            return ServiceCheck(label, action, "skipped", "FTPS requires a TLS-capable client.")
        if item.ftp_evidence is not None:
            return ServiceCheck(
                label, action, "success",
                "Reused Nmap ftp-anon evidence (historical; may be stale):\n" + item.ftp_evidence.output,
                username="anonymous", ftp_password="IEUser@",
            )
        return _ftp_check(target, service, timeout, item.retry_ftp_anonymous)
    if kind == "ftp-listing":
        if not item.username:
            raise ValueError("ftp-listing requires a username")
        if service.tls or service.name == "ftps":
            return ServiceCheck(label, action, "skipped", "FTPS requires a TLS-capable client.")
        if (
            not service.tls and service.name == "ftp" and item.username == "anonymous"
            and item.ftp_evidence is not None and item.ftp_evidence.listing is not None
        ):
            lines = item.ftp_evidence.listing
            summary = "Top-level listing from Nmap (historical; may be stale): " + "; ".join(lines[:5])
            if len(lines) > 5:
                summary += f"; {len(lines) - 5} more entries; see service-checks.txt"
            return ServiceCheck(label, action, "success", "\n".join(lines), summary, nmap_evidence=True)
        if item.ftp_password is not None:
            return _ftp_listing(target, port, item.username, timeout, item.ftp_password)
        return _ftp_listing(target, port, item.username, timeout)
    if kind == "http-whatweb":
        scheme: Literal["http", "https"] = (
            "https" if service.tls or service.name.startswith("https") else "http"
        )
        url = _web_url(target, WebService(port, scheme))
        check = _command_check(
            label, action, "whatweb",
            ["--color=never", "--follow-redirect=never", "-a", "1", url], timeout,
        )
        if check.status == "success":
            return ServiceCheck(label, action, "success", f"Technology fingerprint:\n{check.details}")
        return check
    if kind == "dns-soa":
        args = [f"@{target}", "-p", str(port), ".", "SOA", "+noall", "+comments", "+answer", "+tries=1"]
        if service.protocol == "tcp":
            args.append("+tcp")
        return _command_check(label, action, "dig", args, timeout)
    if kind == "smb-shares":
        return _command_check(
            label, action, "smbclient", ["-L", target, "-U", "%", "-N", "-p", str(port)], timeout,
        )
    args = ["-h", target, "-p", str(port)]
    if service.tls:
        args.append("--tls")
    args.append("PING")
    check = _command_check(label, action, "redis-cli", args, timeout)
    if check.status == "success":
        if check.details.strip() == "PONG":
            return ServiceCheck(label, action, "success", "PING accepted without authentication.")
        return ServiceCheck(label, action, "negative", check.details)
    return check


def run_service_checks(
    result: ScanResult,
    timeout: int,
    on_start: Callable[[str, str], None],
    on_result: Callable[[ServiceCheck], None],
    mount_check: Callable[[str, str, int], ServiceCheck] | None = None,
    retry_ftp_anonymous: bool = False,
) -> tuple[ServiceCheck, ...]:
    checks: list[ServiceCheck] = []
    host_checks: set[str] = set()
    ftp_items = {
        item.key: item for item in plan_service_checks(result, retry_ftp_anonymous)
        if item.kind in {"ftp-login", "skipped"} and item.service is not None
        and item.service.name in {"ftp", "ftps"}
    }

    def record(check: ServiceCheck) -> None:
        checks.append(check)
        on_result(check)

    def check_nfs() -> None:
        if "nfs" in host_checks:
            return
        host_checks.add("nfs")
        label, action = "NFS", "Listing exports"
        on_start(label, action)
        check = _command_check(label, action, "showmount", ["-e", result.target], timeout)
        record(check)
        exports = _nfs_exports(check.details) if check.status == "success" else None
        if exports:
            for export, _ in exports:
                on_start(label, f"Inspecting and checking access to {export}")
                record((mount_check or _nfs_mount_check)(result.target, export, timeout))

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
            on_start(label, "Checking FTP login")
            kind = "skipped" if service.tls or name == "ftps" else "ftp-login"
            key = ServiceCheckPlanItem(kind, result.target, label, "", service).key
            item = ftp_items[key]
            check = execute_service_check(item, timeout)
            record(check)
            followups = plan_service_check_followups(((item, check),), (item,))
            for followup in followups:
                on_start(label, "Listing top-level entries")
                record(execute_service_check(followup, timeout))
        elif name in {"nfs", "mountd"}:
            check_nfs()
        elif name in {"rpcbind", "nlockmgr"}:
            if "rpc" in host_checks:
                continue
            host_checks.add("rpc")
            label, action = "RPC", "Listing registered RPC services"
            on_start(label, action)
            check = _command_check(label, action, "rpcinfo", ["-p", result.target], timeout)
            record(check)
            rows = _rpc_rows(check.details) if check.status == "success" else None
            if rows is not None and any(row[0] in {"100003", "100005"} for row in rows):
                check_nfs()
        elif name == "domain":
            action = "Querying root SOA"
            on_start(label, action)
            args = [f"@{result.target}", "-p", str(port), ".", "SOA", "+noall", "+comments", "+answer", "+tries=1"]
            if protocol == "tcp":
                args.append("+tcp")
            record(_command_check(label, action, "dig", args, timeout))
        elif protocol == "tcp" and name in {"microsoft-ds", "netbios-ssn"}:
            action = "Listing SMB shares with an empty username and password"
            if service.smb_host_evidence:
                action += " (SMB host-script evidence; port unconfirmed)"
            on_start(label, action)
            record(_command_check(
                label, action, "smbclient",
                ["-L", result.target, "-U", "%", "-N", "-p", str(port)], timeout,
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
