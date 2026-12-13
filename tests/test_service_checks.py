import ftplib
import io
import json
import os
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from rich.console import Console

from scanpilot.scanner import DetectedService, ScanResult
from scanpilot.cli import _nfs_inspector
from scanpilot.service_checks import (
    ServiceCheck, _command_check, _ftp_check, _ftp_download, _ftp_listing, _nfs_command,
    _nfs_copy_if_restricted, _nfs_mount_check,
    run_service_checks,
)


class ServiceCheckTests(unittest.TestCase):
    def test_rpc_registration_triggers_nfs_once_with_misidentified_port(self) -> None:
        services = (
            DetectedService(111, "tcp", "rpcbind"),
            DetectedService(2049, "tcp", "nlockmgr"),
            DetectedService(2049, "udp", "nfs"),
        )
        result = ScanResult("remote", Path("test"), (111, 2049), (2049,), (), (), services)
        rpc = (
            "program vers proto port service\n"
            "100000 4 tcp 111 portmapper\n"
            "100003 3 tcp 2049 nfs\n"
            "100005 3 tcp 2049 mountd\n"
        )
        calls = []

        def fake_command(label, action, program, args, timeout):
            calls.append(program)
            return ServiceCheck(label, action, "success", rpc if program == "rpcinfo" else
                                "Export list for remote:\n/site_backups (everyone)")

        inspection = ServiceCheck("NFS mount", "Inspecting /site_backups", "skipped", "declined")
        mount = MagicMock(return_value=inspection)
        with patch("scanpilot.service_checks._command_check", side_effect=fake_command):
            checks = run_service_checks(result, 10, lambda *_: None, lambda _: None, mount)
        self.assertEqual(calls, ["rpcinfo", "showmount"])
        self.assertEqual([check.service for check in checks], ["RPC", "NFS", "NFS mount"])
        mount.assert_called_once_with("remote", "/site_backups", 10)

    def test_rpc_nfs_fallback_requires_valid_successful_registration(self) -> None:
        result = ScanResult(
            "remote", Path("test"), (111,), (), (), (), (DetectedService(111, "tcp", "rpcbind"),)
        )
        header = "program vers proto port service\n"
        cases = (
            ("success", header + "100000 4 tcp 111 portmapper\n"),
            ("success", header + "100000 4 tcp 111 nfs\n"),
            ("success", header + "100003 3 tcp bad nfs\n"),
            ("error", header + "100003 3 tcp 2049 nfs\n"),
        )
        for status, output in cases:
            with self.subTest(status=status, output=output):
                with patch("scanpilot.service_checks._command_check") as run:
                    run.return_value = ServiceCheck("RPC", "Listing", status, output)
                    run_service_checks(result, 10, lambda *_: None, lambda _: None)
                    self.assertEqual(run.call_count, 1)

    def test_mountd_rpc_registration_without_name_triggers_nfs_once_in_either_order(self) -> None:
        rpc = "program vers proto port service\n100005 3 tcp 20048\n"
        for services in (
            (DetectedService(111, "tcp", "rpcbind"), DetectedService(20048, "tcp", "mountd")),
            (DetectedService(20048, "tcp", "mountd"), DetectedService(111, "tcp", "rpcbind")),
        ):
            result = ScanResult("remote", Path("test"), (111, 20048), (), (), (), services)
            with patch("scanpilot.service_checks._command_check") as run:
                run.side_effect = lambda label, action, program, args, timeout: ServiceCheck(
                    label, action, "success", rpc if program == "rpcinfo" else "Export list for remote:"
                )
                run_service_checks(result, 10, lambda *_: None, lambda _: None)
            self.assertEqual([call.args[2] for call in run.call_args_list].count("showmount"), 1)
            self.assertEqual([call.args[2] for call in run.call_args_list].count("rpcinfo"), 1)

    def test_hinted_smb_runs_check_on_445_without_host_evidence(self) -> None:
        service = DetectedService(445, "tcp", "microsoft-ds", port_guess=True)
        result = ScanResult("remote", Path("test"), (445,), (), (), (), (service,))
        with patch("scanpilot.service_checks._command_check") as run:
            run.return_value = ServiceCheck("MICROSOFT-DS 445/tcp", "Listing", "error", "denied")
            run_service_checks(result, 10, lambda *_: None, lambda _: None)
        self.assertEqual(run.call_args.args[2], "smbclient")
        self.assertEqual(run.call_args.args[3][-2:], ["-p", "445"])

    def test_ftp_lists_root_and_continues_without_downloading(self) -> None:
        client = MagicMock()
        client.retrlines.side_effect = lambda command, callback: [callback(f"entry-{i}") for i in range(8)]
        result = ScanResult(
            "192.0.2.10", Path("test"), (21, 22), (), (), (),
            (DetectedService(21, "tcp", "ftp"), DetectedService(22, "tcp", "ssh")),
        )
        login = ServiceCheck("FTP 21/tcp", "Login", "success", "accepted", username="ftp")
        with (
            patch("scanpilot.service_checks._ftp_check", return_value=login),
            patch("scanpilot.service_checks.ftplib.FTP", return_value=client),
            patch("scanpilot.service_checks._ftp_download") as download,
        ):
            checks = run_service_checks(result, 10, lambda *_: None, lambda _: None)
        download.assert_not_called()
        client.login.assert_called_once_with("ftp", "anonymous@")
        client.retrlines.assert_called_once()
        self.assertIn("entry-7", checks[1].details)
        self.assertNotIn("entry-7", checks[1].summary)
        self.assertIn("3 more entries", checks[1].summary)
        self.assertEqual(checks[-1].service, "SSH 22/tcp")
        client.close.assert_called_once()

    def test_ftp_listing_failure_is_explicit(self) -> None:
        client = MagicMock()
        client.retrlines.side_effect = ftplib.error_perm("550 denied")
        with patch("scanpilot.service_checks.ftplib.FTP", return_value=client):
            check = _ftp_listing("192.0.2.10", 21, "anonymous", 10)
        self.assertEqual(check.status, "error")
        self.assertIn("550 denied", check.details)
        client.close.assert_called_once()

    def test_smb_checks_each_port_with_empty_credentials(self) -> None:
        services = (
            DetectedService(139, "tcp", "netbios-ssn"),
            DetectedService(445, "tcp", "netbios-ssn"),
        )
        result = ScanResult("192.0.2.10", Path("test"), (139, 445), (), (), (), services)
        with patch("scanpilot.service_checks._command_check") as run:
            run.side_effect = lambda label, action, program, args, timeout: ServiceCheck(
                label, action, "success", "output"
            )
            checks = run_service_checks(result, 10, lambda *_: None, lambda _: None)
        self.assertEqual([check.service for check in checks], ["NETBIOS-SSN 139/tcp", "NETBIOS-SSN 445/tcp"])
        for port, call in zip((139, 445), run.call_args_list):
            self.assertEqual(call.args[2], "smbclient")
            self.assertEqual(call.args[3], ["-L", "192.0.2.10", "-U", "%", "-N", "-p", str(port)])

    def test_smb_host_evidence_triggers_port_445_check(self) -> None:
        service = DetectedService(445, "tcp", "microsoft-ds", smb_host_evidence=True)
        result = ScanResult("192.0.2.10", Path("test"), (445,), (), (), (), (service,))
        with patch("scanpilot.service_checks._command_check") as run:
            run.return_value = ServiceCheck("MICROSOFT-DS 445/tcp", "Listing", "error", "denied")
            run_service_checks(result, 10, lambda *_: None, lambda _: None)
        self.assertIn("port unconfirmed", run.call_args.args[1])
        self.assertEqual(run.call_args.args[3], ["-L", "192.0.2.10", "-U", "%", "-N", "-p", "445"])

    def test_ftp_tries_alternate_anonymous_username_after_rejection(self) -> None:
        first, second = MagicMock(), MagicMock()
        first.login.side_effect = ftplib.error_perm("530 Login incorrect")
        with patch("scanpilot.service_checks.ftplib.FTP", side_effect=[first, second]):
            check = _ftp_check("192.0.2.10", DetectedService(2121, "tcp", "ftp"), 10)

        self.assertEqual(check.status, "success")
        self.assertIn("ftp", check.details)
        self.assertEqual(check.username, "ftp")
        first.connect.assert_called_once_with("192.0.2.10", 2121, timeout=10)
        first.login.assert_called_once_with("anonymous", "anonymous@")
        second.login.assert_called_once_with("ftp", "anonymous@")
        first.close.assert_called_once()
        second.close.assert_called_once()

    def test_ftp_errors_and_tls_are_not_reported_as_denied(self) -> None:
        client = MagicMock()
        client.connect.side_effect = TimeoutError("timed out")
        with patch("scanpilot.service_checks.ftplib.FTP", return_value=client) as factory:
            check = _ftp_check("192.0.2.10", DetectedService(21, "tcp", "ftp"), 10)
            tls = _ftp_check("192.0.2.10", DetectedService(990, "tcp", "ftps", True), 10)
        self.assertEqual(check.status, "error")
        self.assertIn("timed out", check.details)
        self.assertEqual(tls.status, "skipped")
        factory.assert_called_once()

    def test_real_ftp_login_against_local_server(self) -> None:
        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                self.wfile.write(b"220 Test FTP server\r\n")
                while line := self.rfile.readline():
                    if line.startswith(b"USER "):
                        self.wfile.write(b"331 Password required\r\n")
                    elif line.startswith(b"PASS "):
                        self.wfile.write(b"230 Login successful\r\n")
                    else:
                        self.wfile.write(b"500 Unknown command\r\n")
                    self.wfile.flush()

        with socketserver.TCPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                check = _ftp_check(
                    "127.0.0.1", DetectedService(server.server_address[1], "tcp", "ftp"), 5
                )
            finally:
                server.shutdown()
                thread.join()
        self.assertEqual(check.status, "success")
        self.assertIn("anonymous", check.details)

    def test_ftp_download_uses_successful_identity_and_reports_partial_failure(self) -> None:
        with (
            tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp,
            patch("scanpilot.service_checks.shutil.which", return_value="wget"),
            patch("scanpilot.service_checks.subprocess.run") as run,
        ):
            run.return_value = subprocess.CompletedProcess([], 8)
            check = _ftp_download("2001:db8::1", 2121, "ftp", Path(temp), 15)
            command = run.call_args.args[0]
            self.assertIn("--ftp-user=ftp", command)
            self.assertIn("--ftp-password=anonymous@", command)
            self.assertIn("--level=0", command)
            self.assertEqual(command[-1], "ftp://[2001:db8::1]:2121/")
            self.assertTrue((Path(temp) / "ftp-2121").is_dir())
        self.assertEqual(check.status, "error")
        self.assertIn("incomplete", check.summary)
        self.assertIn("ftp-2121-download.log", check.summary)

    def test_ftp_download_skips_rejected_logins_and_reports_missing_wget(self) -> None:
        result = ScanResult(
            "192.0.2.10", Path("test"), (21,), (), (), (),
            (DetectedService(21, "tcp", "ftp"),),
        )
        denied = ServiceCheck("FTP 21/tcp", "Checking anonymous login", "negative", "denied")
        with (
            patch("scanpilot.service_checks._ftp_check", return_value=denied),
            patch("scanpilot.service_checks._ftp_download") as download,
        ):
            run_service_checks(result, 10, lambda *_: None, lambda _: None)
            download.assert_not_called()
        with patch("scanpilot.service_checks.shutil.which", return_value=None):
            check = _ftp_download("192.0.2.10", 21, "anonymous", Path("test"), 10)
        self.assertEqual(check.status, "error")
        self.assertIn("wget not found", check.summary)

    @unittest.skipUnless(shutil.which("wget"), "wget is required for this integration test")
    def test_real_recursive_ftp_download(self) -> None:
        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                directory = "/"
                passive = None

                def send(message):
                    self.wfile.write((message + "\r\n").encode())
                    self.wfile.flush()

                send("220 Test FTP server")
                try:
                    while line := self.rfile.readline():
                        command, _, arg = line.decode().strip().partition(" ")
                        if command == "USER":
                            send("331 Password required")
                        elif command == "PASS":
                            send("230 Login successful")
                        elif command == "SYST":
                            send("215 UNIX Type: L8")
                        elif command == "PWD":
                            send(f'257 "{directory}" is current directory')
                        elif command == "TYPE":
                            send("200 Type set")
                        elif command == "CWD":
                            directory = "/" if arg == "/" else "/" + arg.strip("/")
                            send("250 Directory changed")
                        elif command == "PASV":
                            passive = socket.socket()
                            passive.bind(("127.0.0.1", 0))
                            passive.listen(1)
                            port = passive.getsockname()[1]
                            send(f"227 Entering Passive Mode (127,0,0,1,{port // 256},{port % 256})")
                        elif command in {"LIST", "RETR"} and passive is not None:
                            send("150 Opening data connection")
                            connection, _ = passive.accept()
                            with connection:
                                if command == "LIST":
                                    body = (
                                        "drwxr-xr-x 1 ftp ftp 0 Jan 01 2024 nested\r\n"
                                        "-rw-r--r-- 1 ftp ftp 3 Jan 01 2024 top.txt\r\n"
                                        if directory == "/" else
                                        "-rw-r--r-- 1 ftp ftp 4 Jan 01 2024 deep.txt\r\n"
                                    )
                                    connection.sendall(body.encode())
                                else:
                                    connection.sendall(b"top" if arg == "top.txt" else b"deep")
                            passive.close()
                            passive = None
                            send("226 Transfer complete")
                        elif command == "SIZE":
                            send("213 3" if arg == "top.txt" else "213 4")
                        elif command == "MDTM":
                            send("550 No timestamp")
                        elif command == "QUIT":
                            send("221 Goodbye")
                            break
                        else:
                            send("502 Not implemented")
                finally:
                    if passive is not None:
                        passive.close()

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True
            allow_reuse_address = True

        with (
            tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp,
            Server(("127.0.0.1", 0), Handler) as server,
        ):
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                port = server.server_address[1]
                result = ScanResult(
                    "127.0.0.1", Path(temp), (port,), (), (), (),
                    (DetectedService(port, "tcp", "ftp"),),
                )
                check = _ftp_download("127.0.0.1", port, "anonymous", Path(temp), 5)
                self.assertEqual(check.status, "success", check.details)
                self.assertEqual((Path(temp) / f"ftp-{port}" / "top.txt").read_text(), "top")
                self.assertEqual((Path(temp) / f"ftp-{port}" / "nested" / "deep.txt").read_text(), "deep")
            finally:
                server.shutdown()
                thread.join()

    def test_host_checks_are_deduplicated_and_other_services_skipped(self) -> None:
        services = (
            DetectedService(111, "tcp", "rpcbind"),
            DetectedService(2049, "tcp", "nfs"),
            DetectedService(20048, "tcp", "mountd"),
            DetectedService(111, "udp", "rpcbind"),
            DetectedService(2049, "udp", "nfs"),
            DetectedService(22, "tcp", "ssh"),
            DetectedService(9999, "tcp", "unknown"),
            DetectedService(80, "tcp", "http"),
        )
        result = ScanResult("192.0.2.10", Path("test"), (), (), (), (), services)
        starts, rendered = [], []

        def fake_command(label, action, program, args, timeout):
            return ServiceCheck(label, action, "success", f"{program} {' '.join(args)}")

        with patch("scanpilot.service_checks._command_check", side_effect=fake_command) as run:
            checks = run_service_checks(result, 10, lambda *args: starts.append(args), rendered.append)

        self.assertEqual(
            [call.args[2] for call in run.call_args_list], ["rpcinfo", "showmount", "whatweb"]
        )
        self.assertEqual(len(starts), 3)
        self.assertEqual(checks, tuple(rendered))
        self.assertIn("showmount -e 192.0.2.10", checks[1].details)
        self.assertEqual(checks[2].status, "skipped")
        self.assertIn("Credentials required", checks[2].details)
        self.assertEqual(checks[3].status, "skipped")
        self.assertIn("Technology fingerprint:", checks[4].details)

    def test_whatweb_uses_detected_https_port_without_following_redirects(self) -> None:
        services = (DetectedService(8443, "tcp", "http", True),)
        result = ScanResult("2001:db8::1", Path("test"), (), (), (), (), services)
        with patch("scanpilot.service_checks._command_check") as run:
            run.return_value = ServiceCheck(
                "HTTP 8443/tcp", "Identifying web technologies", "success",
                "https://[2001:db8::1]:8443 [200 OK] HTTPServer[nginx], HTML5",
            )
            checks = run_service_checks(result, 10, lambda *_: None, lambda _: None)
        args = run.call_args.args[3]
        self.assertIn("--follow-redirect=never", args)
        self.assertIn("--color=never", args)
        self.assertEqual(args[-1], "https://[2001:db8::1]:8443")
        self.assertIn("HTTPServer[nginx]", checks[0].details)

    def test_empty_whatweb_output_is_an_error(self) -> None:
        result = ScanResult(
            "192.0.2.10", Path("test"), (), (), (), (),
            (DetectedService(80, "tcp", "http"),),
        )
        with (
            patch("scanpilot.service_checks.shutil.which", return_value="whatweb"),
            patch(
                "scanpilot.service_checks.subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""),
            ),
        ):
            checks = run_service_checks(result, 10, lambda *_: None, lambda _: None)
        self.assertEqual(checks[0].status, "error")
        self.assertIn("returned no output", checks[0].details)

    def test_dns_uses_observed_protocol_and_port(self) -> None:
        services = (DetectedService(5353, "tcp", "domain"), DetectedService(53, "udp", "domain"))
        result = ScanResult("192.0.2.10", Path("test"), (), (), (), (), services)
        with patch("scanpilot.service_checks._command_check") as run:
            run.side_effect = lambda label, action, program, args, timeout: ServiceCheck(
                label, action, "success", "answer"
            )
            run_service_checks(result, 10, lambda *_: None, lambda _: None)
        tcp_args, udp_args = (call.args[3] for call in run.call_args_list)
        self.assertIn("+tcp", tcp_args)
        self.assertIn("5353", tcp_args)
        self.assertNotIn("+tcp", udp_args)
        self.assertIn("53", udp_args)

    def test_missing_tool_and_timeout_are_errors(self) -> None:
        with patch("scanpilot.service_checks.shutil.which", return_value=None):
            missing = _command_check("NFS", "Listing exports", "showmount", [], 10)
        with (
            patch("scanpilot.service_checks.shutil.which", return_value="showmount"),
            patch("scanpilot.service_checks.subprocess.run", side_effect=subprocess.TimeoutExpired("showmount", 10)),
        ):
            timed_out = _command_check("NFS", "Listing exports", "showmount", [], 10)
        self.assertEqual(missing.status, "error")
        self.assertIn("not found", missing.details)
        self.assertEqual(timed_out.status, "error")
        self.assertIn("timed out", timed_out.details)

    def test_nfs_uses_export_owner_after_root_listing_fails_and_unmounts(self) -> None:
        results = [
            subprocess.CompletedProcess([], 1, "", "version unsupported"),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 2, "", "Permission denied"),
            subprocess.CompletedProcess([], 0, "1003 1003\n", ""),
            subprocess.CompletedProcess([], 0, "notes.txt\nprivate\n", ""),
            subprocess.CompletedProcess([], 0, "", ""),
        ]
        with (
            tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp,
            patch("scanpilot.service_checks.sys.platform", "linux"),
            patch("scanpilot.service_checks.os.geteuid", return_value=0, create=True),
            patch("scanpilot.service_checks.shutil.which", side_effect=lambda name: name),
            patch("scanpilot.service_checks.tempfile.tempdir", temp),
            patch("scanpilot.service_checks.os.chown", create=True),
            patch("scanpilot.service_checks._nfs_command", side_effect=results) as run,
            patch("scanpilot.service_checks._nfs_is_mounted", side_effect=[False, True, False]),
        ):
            check = _nfs_mount_check("192.0.2.10", "/share", 15)
            self.assertEqual(list(Path(temp).iterdir()), [])
        self.assertEqual(check.status, "success")
        self.assertIn("notes.txt, private (UID 1003, GID 1003; NFS 4.2)", check.summary)
        self.assertIn("Permission denied", check.details)
        self.assertIn("vers=4.2", run.call_args_list[1].args[0][4])
        self.assertIn("ro,nosuid,nodev,noexec", run.call_args_list[0].args[0][4])
        self.assertEqual(run.call_args_list[4].kwargs, {"uid": 1003, "gid": 1003})
        self.assertEqual(run.call_args_list[-1].args[0][0], "umount")

    def test_nfs_unmount_failure_reports_retained_mount(self) -> None:
        results = [
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "file.txt\n", ""),
            subprocess.CompletedProcess([], 1, "", "busy"),
        ]
        with (
            tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp,
            patch("scanpilot.service_checks.sys.platform", "linux"),
            patch("scanpilot.service_checks.os.geteuid", return_value=0, create=True),
            patch("scanpilot.service_checks.shutil.which", side_effect=lambda name: name),
            patch("scanpilot.service_checks.tempfile.tempdir", temp),
            patch("scanpilot.service_checks._nfs_command", side_effect=results),
            patch("scanpilot.service_checks._nfs_is_mounted", side_effect=[True, True]),
        ):
            check = _nfs_mount_check("192.0.2.10", "/share", 15)
            self.assertEqual(len(list(Path(temp).iterdir())), 1)
        self.assertEqual(check.status, "error")
        self.assertIn("unmount failed, mount remains at", check.summary)
        self.assertIn("busy", check.details)

    def test_nfs_retains_read_write_mount_and_reports_manual_unmount(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            directory = Path(temp) / "nfs-share"
            mountpoint = directory / "mount"
            mountpoint.mkdir(parents=True)
            with (
                patch("scanpilot.service_checks.sys.platform", "linux"),
                patch("scanpilot.service_checks.os.geteuid", return_value=0, create=True),
                patch("scanpilot.service_checks.shutil.which", side_effect=lambda name: name),
                patch("scanpilot.service_checks._nfs_command", side_effect=[
                    subprocess.CompletedProcess([], 0, "", ""),
                    subprocess.CompletedProcess([], 0, "file.txt\n", ""),
                ]) as run,
                patch("scanpilot.service_checks._nfs_is_mounted", return_value=False),
            ):
                check = _nfs_mount_check("remote", "/share", 15, mountpoint)
            self.assertTrue(mountpoint.exists())
        self.assertEqual(check.status, "success")
        self.assertIn("mounted at", check.summary)
        self.assertIn("read-write requested; server permissions apply", check.summary)
        self.assertIn("sudo umount --", check.summary)
        self.assertEqual(check.nfs_files, ("file.txt",))
        self.assertEqual(check.nfs_context, "root; NFS default")
        self.assertEqual(check.nfs_mount_mode, "rw")
        self.assertIn("rw,nosuid,nodev,noexec,hard", run.call_args_list[0].args[0][4])
        self.assertEqual(run.call_count, 2)

    def test_nfs_successful_copy_unmounts_only_the_local_mount(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            directory = Path(temp) / "nfs-share"
            mountpoint = directory / "mount"
            mountpoint.mkdir(parents=True)
            copy = Path(temp) / "nfs-share-copy"
            copy.mkdir()
            with (
                patch("scanpilot.service_checks.sys.platform", "linux"),
                patch("scanpilot.service_checks.os.geteuid", return_value=0, create=True),
                patch("scanpilot.service_checks.shutil.which", side_effect=lambda name: name),
                patch("scanpilot.service_checks._nfs_command", side_effect=[
                    subprocess.CompletedProcess([], 0, "", ""),
                    subprocess.CompletedProcess([], 0, "file.txt\n", ""),
                    subprocess.CompletedProcess([], 0, "", ""),
                ]) as run,
                patch("scanpilot.service_checks._nfs_copy_if_restricted",
                      return_value=(str(copy), None, "copied")) as copy_check,
                patch("scanpilot.service_checks._nfs_is_mounted", side_effect=[False, True, False]),
            ):
                check = _nfs_mount_check("remote", "/share", 15, mountpoint, (1000, 1000, (1000,)))
            self.assertFalse(directory.exists())
            self.assertTrue(copy.exists())
            copy_check.assert_called_once_with(mountpoint, 1000, 1000, (1000,))
        self.assertEqual(check.status, "success")
        self.assertEqual(check.nfs_copy_path, str(copy))
        self.assertIsNone(check.mountpoint)
        self.assertEqual(run.call_args_list[-1].args[0], ["umount", "--", str(mountpoint)])

    def test_nfs_failed_copy_keeps_mount_and_reports_partial_copy(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            mountpoint = Path(temp) / "nfs-share" / "mount"
            mountpoint.mkdir(parents=True)
            with (
                patch("scanpilot.service_checks.sys.platform", "linux"),
                patch("scanpilot.service_checks.os.geteuid", return_value=0, create=True),
                patch("scanpilot.service_checks.shutil.which", side_effect=lambda name: name),
                patch("scanpilot.service_checks._nfs_command", side_effect=[
                    subprocess.CompletedProcess([], 0, "", ""),
                    subprocess.CompletedProcess([], 0, "file.txt\n", ""),
                ]) as run,
                patch("scanpilot.service_checks._nfs_copy_if_restricted",
                      return_value=(None, "Copy incomplete at partial path", "denied")),
                patch("scanpilot.service_checks._nfs_is_mounted", return_value=False),
            ):
                check = _nfs_mount_check("remote", "/share", 15, mountpoint, (1000, 1000, ()))
            self.assertTrue(mountpoint.exists())
        self.assertEqual(check.status, "error")
        self.assertIn("Copy incomplete at partial path", check.summary)
        self.assertEqual(check.mountpoint, str(mountpoint))
        self.assertEqual(check.nfs_mount_mode, "rw")
        self.assertEqual(run.call_count, 2)

    def test_nfs_copy_unmount_failure_preserves_copy_and_mount(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            mountpoint = Path(temp) / "nfs-share" / "mount"
            mountpoint.mkdir(parents=True)
            copy = Path(temp) / "nfs-share-copy"
            copy.mkdir()
            with (
                patch("scanpilot.service_checks.sys.platform", "linux"),
                patch("scanpilot.service_checks.os.geteuid", return_value=0, create=True),
                patch("scanpilot.service_checks.shutil.which", side_effect=lambda name: name),
                patch("scanpilot.service_checks._nfs_command", side_effect=[
                    subprocess.CompletedProcess([], 0, "", ""),
                    subprocess.CompletedProcess([], 0, "file.txt\n", ""),
                    subprocess.CompletedProcess([], 1, "", "busy"),
                ]),
                patch("scanpilot.service_checks._nfs_copy_if_restricted",
                      return_value=(str(copy), None, "copied")),
                patch("scanpilot.service_checks._nfs_is_mounted", side_effect=[False, True, True]),
            ):
                check = _nfs_mount_check("remote", "/share", 15, mountpoint, (1000, 1000, ()))
            self.assertTrue(mountpoint.exists())
            self.assertTrue(copy.exists())
        self.assertEqual(check.status, "error")
        self.assertEqual(check.mountpoint, str(mountpoint))
        self.assertEqual(check.nfs_copy_path, str(copy))
        self.assertIn("unmount failed", check.summary)

    def test_nfs_access_probe_errors_do_not_report_success(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            mountpoint = Path(temp) / "nfs-share" / "mount"
            mountpoint.mkdir(parents=True)
            with (
                patch("scanpilot.service_checks.sys.platform", "linux"),
                patch("scanpilot.service_checks.os.geteuid", return_value=0, create=True),
                patch("scanpilot.service_checks.shutil.which", side_effect=lambda name: name),
                patch("scanpilot.service_checks._nfs_command", side_effect=[
                    subprocess.CompletedProcess([], 0, "", ""),
                    subprocess.CompletedProcess([], 0, "file.txt\n", ""),
                ]),
                patch("scanpilot.service_checks._nfs_copy_if_restricted",
                      side_effect=OSError("probe failed")),
                patch("scanpilot.service_checks._nfs_is_mounted", return_value=False),
            ):
                check = _nfs_mount_check("remote", "/share", 15, mountpoint, (1000, 1000, ()))
        self.assertEqual(check.status, "error")
        self.assertEqual(check.mountpoint, str(mountpoint))
        self.assertIn("probe failed", check.summary)

    def test_nfs_accessible_export_is_not_copied(self) -> None:
        with (
            patch("scanpilot.service_checks.shutil.which", return_value="python3"),
            patch("scanpilot.service_checks._nfs_command",
                  return_value=subprocess.CompletedProcess([], 0, "", "")) as run,
            patch("scanpilot.service_checks.tempfile.mkdtemp") as mkdir,
        ):
            copy, error, _ = _nfs_copy_if_restricted(Path("mount"), 1000, 1000, (1000, 42))
        self.assertIsNone(copy)
        self.assertIsNone(error)
        mkdir.assert_not_called()
        self.assertEqual(run.call_args.kwargs["groups"], (1000, 42))

    @unittest.skipUnless(sys.platform == "linux", "requires Linux file descriptor operations")
    def test_nfs_copy_produces_an_accessible_local_tree(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            mountpoint = Path(temp) / "nfs-share" / "mount"
            nested = mountpoint / "nested"
            nested.mkdir(parents=True)
            (mountpoint / ".hidden").write_bytes(b"hidden")
            (nested / "data.bin").write_bytes(b"content")
            (mountpoint / "link").symlink_to("nested/data.bin")
            real_command = _nfs_command

            def restricted_caller(args, timeout, uid=None, gid=None, **kwargs):
                if uid is not None:
                    return subprocess.CompletedProcess(args, 13, "", "permission denied")
                return real_command(args, timeout, **kwargs)

            with patch("scanpilot.service_checks._nfs_command", side_effect=restricted_caller):
                copy, error, _ = _nfs_copy_if_restricted(
                    mountpoint, os.getuid(), os.getgid(), tuple(os.getgroups()),
                )
            self.assertIsNone(error)
            self.assertIsNotNone(copy)
            self.assertEqual((Path(copy) / ".hidden").read_bytes(), b"hidden")
            self.assertEqual((Path(copy) / "nested" / "data.bin").read_bytes(), b"content")
            self.assertTrue((Path(copy) / "link").is_symlink())
            self.assertEqual(os.readlink(Path(copy) / "link"), "nested/data.bin")
            self.assertTrue((nested / "data.bin").exists())

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "requires Linux root")
    def test_nfs_copy_owner_fallback_uses_inherited_descriptors(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            mountpoint = Path(temp) / "nfs-share" / "mount"
            mountpoint.mkdir(parents=True)
            (mountpoint / "file").write_text("content", encoding="utf-8")
            owner = mountpoint.stat()
            if owner.st_uid == 0:
                self.skipTest("test filesystem needs a non-root owner")
            real_command = _nfs_command
            owner_calls = []

            def restricted_root(args, timeout, uid=None, gid=None, **kwargs):
                if uid == 0 or (uid is None and kwargs.get("pass_fds") and len(args) == 4):
                    return subprocess.CompletedProcess(args, 13, "", "permission denied")
                if uid == owner.st_uid:
                    owner_calls.append(kwargs.get("pass_fds"))
                return real_command(args, timeout, uid=uid, gid=gid, **kwargs)

            with patch("scanpilot.service_checks._nfs_command", side_effect=restricted_root):
                copy, error, _ = _nfs_copy_if_restricted(mountpoint, 0, 0, (0,))
            self.assertIsNone(error)
            self.assertIsNotNone(copy)
            self.assertEqual((Path(copy) / "file").read_text(encoding="utf-8"), "content")
            self.assertEqual(len(owner_calls), 2)
            self.assertEqual([len(fds) for fds in owner_calls], [1, 2])

    def test_nfs_retained_mount_falls_back_to_read_only(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            mountpoint = Path(temp) / "nfs-share" / "mount"
            mountpoint.mkdir(parents=True)
            with (
                patch("scanpilot.service_checks.sys.platform", "linux"),
                patch("scanpilot.service_checks.os.geteuid", return_value=0, create=True),
                patch("scanpilot.service_checks.shutil.which", side_effect=lambda name: name),
                patch("scanpilot.service_checks._nfs_command", side_effect=[
                    *[subprocess.CompletedProcess([], 1, "", "read-only") for _ in range(5)],
                    subprocess.CompletedProcess([], 0, "", ""),
                    subprocess.CompletedProcess([], 0, "", ""),
                ]) as run,
                patch("scanpilot.service_checks._nfs_is_mounted", return_value=False),
            ):
                check = _nfs_mount_check("remote", "/share", 15, mountpoint)
            self.assertTrue(mountpoint.exists())
        self.assertEqual(check.status, "success")
        self.assertIn("(read-only)", check.summary)
        self.assertIn("ro,nosuid,nodev,noexec", run.call_args_list[5].args[0][4])
        self.assertEqual(run.call_count, 7)

    def test_retained_mount_does_not_change_remote_ownership_for_owner_retry(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            directory = Path(temp) / "nfs-share"
            mountpoint = directory / "mount"
            mountpoint.mkdir(parents=True)
            directory.chmod(0o700)
            with (
                patch("scanpilot.service_checks.sys.platform", "linux"),
                patch("scanpilot.service_checks.os.geteuid", return_value=0, create=True),
                patch("scanpilot.service_checks.shutil.which", side_effect=lambda name: name),
                patch("scanpilot.service_checks.os.chown", create=True) as chown,
                patch("scanpilot.service_checks._nfs_command", side_effect=[
                    subprocess.CompletedProcess([], 0, "", ""),
                    subprocess.CompletedProcess([], 1, "", "denied"),
                    subprocess.CompletedProcess([], 0, "1003 1003\n", ""),
                    subprocess.CompletedProcess([], 0, "file.txt\n", ""),
                ]) as run,
                patch("scanpilot.service_checks._nfs_is_mounted", return_value=False),
            ):
                check = _nfs_mount_check("remote", "/share", 15, mountpoint)
            chown.assert_not_called()
            self.assertTrue(mountpoint.exists())
        self.assertEqual(check.status, "success")
        self.assertEqual(run.call_args_list[-1].kwargs, {"uid": 1003, "gid": 1003})
        self.assertIn("UID 1003", check.summary)

    def test_nfs_never_unmounts_an_existing_mountpoint(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            mountpoint = Path(temp) / "nfs-share" / "mount"
            mountpoint.mkdir(parents=True)
            with (
                patch("scanpilot.service_checks.sys.platform", "linux"),
                patch("scanpilot.service_checks.os.geteuid", return_value=0, create=True),
                patch("scanpilot.service_checks.shutil.which", side_effect=lambda name: name),
                patch("scanpilot.service_checks._nfs_command") as run,
                patch("scanpilot.service_checks._nfs_is_mounted", return_value=True),
            ):
                check = _nfs_mount_check("remote", "/share", 15, mountpoint)
            self.assertTrue(mountpoint.exists())
        self.assertEqual(check.status, "error")
        self.assertIn("not an unused directory", check.summary)
        run.assert_not_called()

    def test_nfs_never_mounts_over_existing_files(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            mountpoint = Path(temp) / "nfs-share" / "mount"
            mountpoint.mkdir(parents=True)
            (mountpoint / "existing.txt").write_text("keep", encoding="utf-8")
            with (
                patch("scanpilot.service_checks.sys.platform", "linux"),
                patch("scanpilot.service_checks.os.geteuid", return_value=0, create=True),
                patch("scanpilot.service_checks.shutil.which", side_effect=lambda name: name),
                patch("scanpilot.service_checks._nfs_command") as run,
                patch("scanpilot.service_checks._nfs_is_mounted", return_value=False),
            ):
                check = _nfs_mount_check("remote", "/share", 15, mountpoint)
            self.assertEqual((mountpoint / "existing.txt").read_text(encoding="utf-8"), "keep")
        self.assertEqual(check.status, "error")
        run.assert_not_called()

    def test_nfs_timeout_checks_for_and_cleans_up_an_active_mount(self) -> None:
        with (
            tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp,
            patch("scanpilot.service_checks.sys.platform", "linux"),
            patch("scanpilot.service_checks.os.geteuid", return_value=0, create=True),
            patch("scanpilot.service_checks.shutil.which", side_effect=lambda name: name),
            patch("scanpilot.service_checks.tempfile.tempdir", temp),
            patch("scanpilot.service_checks._nfs_command", side_effect=[
                subprocess.TimeoutExpired("mount", 15),
                subprocess.CompletedProcess([], 0, "", ""),
            ]) as run,
            patch("scanpilot.service_checks._nfs_is_mounted", side_effect=[True, False]),
        ):
            check = _nfs_mount_check("192.0.2.10", "/share", 15)
            self.assertEqual(list(Path(temp).iterdir()), [])
        self.assertEqual(check.status, "error")
        self.assertIn("timed out", check.details)
        self.assertEqual(run.call_args_list[-1].args[0][0], "umount")

    @unittest.skipUnless(os.name == "posix", "process groups require POSIX")
    def test_nfs_command_terminates_timed_out_process(self) -> None:
        with self.assertRaises(subprocess.TimeoutExpired):
            _nfs_command([sys.executable, "-c", "import time; time.sleep(10)"], 1)

    def test_nfs_listing_failure_does_not_claim_root_squash_or_success(self) -> None:
        results = [
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 2, "", "Permission denied"),
            subprocess.CompletedProcess([], 0, "0 0\n", ""),
            subprocess.CompletedProcess([], 0, "", ""),
        ]
        with (
            tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp,
            patch("scanpilot.service_checks.sys.platform", "linux"),
            patch("scanpilot.service_checks.os.geteuid", return_value=0, create=True),
            patch("scanpilot.service_checks.shutil.which", side_effect=lambda name: name),
            patch("scanpilot.service_checks.tempfile.tempdir", temp),
            patch("scanpilot.service_checks._nfs_command", side_effect=results) as run,
            patch("scanpilot.service_checks._nfs_is_mounted", side_effect=[True, False]),
        ):
            check = _nfs_mount_check("192.0.2.10", "/share", 15)
            self.assertEqual(list(Path(temp).iterdir()), [])
        self.assertEqual(check.status, "error")
        self.assertIn("listing failed (root)", check.summary)
        self.assertEqual(run.call_count, 4)

    def test_nfs_checks_each_export_only_once_and_skips_empty_list(self) -> None:
        services = (DetectedService(2049, "tcp", "nfs"), DetectedService(20048, "tcp", "mountd"))
        result = ScanResult("192.0.2.10", Path("test"), (), (), (), (), services)
        with (
            patch("scanpilot.service_checks._command_check") as showmount,
            patch("scanpilot.service_checks._nfs_mount_check") as inspect,
        ):
            showmount.return_value = ServiceCheck(
                "NFS", "Listing exports", "success", "Export list for host:\n/one *\n/two *"
            )
            inspect.side_effect = lambda target, path, timeout: ServiceCheck(
                "NFS mount", f"Inspecting {path}", "success", "files", f"{path}: empty"
            )
            checks = run_service_checks(result, 10, lambda *_: None, lambda _: None)
            self.assertEqual(inspect.call_count, 2)
            self.assertEqual(len(checks), 3)
            inspect.reset_mock()
            showmount.return_value = ServiceCheck("NFS", "Listing exports", "success", "Export list for host:")
            run_service_checks(result, 10, lambda *_: None, lambda _: None)
            inspect.assert_not_called()

    def test_nfs_requires_root(self) -> None:
        with (
            patch("scanpilot.service_checks.sys.platform", "linux"),
            patch("scanpilot.service_checks.os.geteuid", return_value=1000, create=True),
        ):
            check = _nfs_mount_check("192.0.2.10", "/share", 15)
        self.assertEqual(check.status, "error")
        self.assertIn("root privileges", check.summary)

    def test_nfs_sudo_authenticates_then_runs_privileged_inspection(self) -> None:
        console = Console(file=io.StringIO(), force_terminal=True)
        pause, resume = MagicMock(), MagicMock()
        data = {
            "service": "NFS mount", "action": "Inspecting /share",
            "status": "success", "details": "mount evidence", "summary": "/share: empty",
            "nfs_copy_path": "/evidence/copied",
        }
        with (
            tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp,
            patch("scanpilot.cli.sys.platform", "linux"),
            patch("scanpilot.cli.os.geteuid", return_value=1000, create=True),
            patch("scanpilot.cli.os.getuid", return_value=1000, create=True),
            patch("scanpilot.cli.os.getgid", return_value=1000, create=True),
            patch("scanpilot.cli.os.getgroups", return_value=[1000], create=True),
            patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
            patch("scanpilot.cli.shutil.which", return_value="/usr/bin/sudo"),
            patch.object(console, "input", return_value="yes"),
            patch("scanpilot.cli.subprocess.run", side_effect=[
                subprocess.CompletedProcess([], 0),
                subprocess.CompletedProcess([], 0, json.dumps(data), ""),
            ]) as run,
        ):
            check = _nfs_inspector(console, pause, resume, Path(temp))("192.0.2.10", "/share", 15)
        self.assertEqual(check.status, "success")
        self.assertEqual(check.details, "mount evidence")
        self.assertEqual(check.nfs_copy_path, "/evidence/copied")
        self.assertEqual(run.call_args_list[0].args[0], ["/usr/bin/sudo", "-v"])
        self.assertEqual(run.call_args_list[1].args[0][:4], ["/usr/bin/sudo", "-n", "--", sys.executable])
        self.assertEqual(run.call_args_list[1].args[0][-7:-4], ["192.0.2.10", "/share", "15"])
        self.assertIn("nfs-share-", run.call_args_list[1].args[0][-4])
        compile(run.call_args_list[1].args[0][5], "<sudo script>", "exec")
        pause.assert_called_once()
        resume.assert_called_once()

    def test_root_is_asked_before_retaining_a_mount(self) -> None:
        console = Console(file=io.StringIO(), force_terminal=True)

        def fake_mount(target, export, timeout, mountpoint, caller):
            return ServiceCheck(
                "NFS mount", f"Inspecting {export}", "success", "mounted",
                f"{export}: mounted at {mountpoint}", mountpoint=str(mountpoint),
            )

        with (
            tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp,
            patch("scanpilot.cli.sys.platform", "linux"),
            patch("scanpilot.cli.os.geteuid", return_value=0, create=True),
            patch("scanpilot.cli.os.getuid", return_value=0, create=True),
            patch("scanpilot.cli.os.getgid", return_value=0, create=True),
            patch("scanpilot.cli.os.getgroups", return_value=[0], create=True),
            patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
            patch.object(console, "input", return_value="y") as prompt,
            patch("scanpilot.cli._nfs_mount_check", side_effect=fake_mount) as mount,
        ):
            check = _nfs_inspector(console, lambda: None, lambda: None, Path(temp))(
                "remote", "/site_backups", 15
            )
            mountpoint = mount.call_args.args[3]
            self.assertEqual(mountpoint.parent.parent, Path(temp).resolve())
            self.assertTrue(mountpoint.is_dir())
        self.assertEqual(check.status, "success")
        self.assertIn("mounted at", check.summary)
        self.assertIn("read-write", str(prompt.call_args.args[0]))

    def test_sudo_retained_mount_is_left_under_evidence_directory(self) -> None:
        console = Console(file=io.StringIO(), force_terminal=True)

        def fake_sudo(command, **kwargs):
            if command[-1] == "-v":
                return subprocess.CompletedProcess(command, 0)
            mountpoint = command[-4]
            data = {
                "service": "NFS mount", "action": "Inspecting /share",
                "status": "success", "details": "mount evidence",
                "summary": f"/share: mounted at {mountpoint}; unmount: sudo umount -- {mountpoint}",
                "mountpoint": mountpoint,
                "nfs_files": ["file.txt", "a,b"],
                "nfs_context": "root; NFS default",
                "nfs_mount_mode": "rw",
            }
            return subprocess.CompletedProcess(command, 0, json.dumps(data), "")

        with (
            tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp,
            patch("scanpilot.cli.sys.platform", "linux"),
            patch("scanpilot.cli.os.geteuid", return_value=1000, create=True),
            patch("scanpilot.cli.os.getuid", return_value=1000, create=True),
            patch("scanpilot.cli.os.getgid", return_value=1000, create=True),
            patch("scanpilot.cli.os.getgroups", return_value=[1000], create=True),
            patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
            patch("scanpilot.cli.shutil.which", return_value="/usr/bin/sudo"),
            patch.object(console, "input", return_value="yes"),
            patch("scanpilot.cli.subprocess.run", side_effect=fake_sudo) as run,
        ):
            check = _nfs_inspector(console, lambda: None, lambda: None, Path(temp))(
                "remote", "/share", 15
            )
            mountpoint = Path(run.call_args.args[0][-4])
            self.assertEqual(mountpoint.parent.parent, Path(temp).resolve())
            self.assertTrue(mountpoint.is_dir())
            self.assertIn(str(mountpoint), check.summary)
            self.assertEqual(check.nfs_files, ("file.txt", "a,b"))
            self.assertEqual(check.nfs_context, "root; NFS default")
            self.assertEqual(check.nfs_mount_mode, "rw")
        self.assertEqual(check.status, "success")

    def test_nfs_sudo_declined_and_authentication_failed(self) -> None:
        console = Console(file=io.StringIO(), force_terminal=True)
        with (
            tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp,
            patch("scanpilot.cli.sys.platform", "linux"),
            patch("scanpilot.cli.os.geteuid", return_value=1000, create=True),
            patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
            patch("scanpilot.cli.shutil.which", return_value="/usr/bin/sudo"),
            patch.object(console, "input", side_effect=["n", "y"]),
            patch("scanpilot.cli.subprocess.run", return_value=subprocess.CompletedProcess([], 1)) as run,
        ):
            inspect = _nfs_inspector(console, lambda: None, lambda: None, Path(temp))
            declined = inspect("192.0.2.10", "/one", 15)
            also_declined = inspect("192.0.2.10", "/two", 15)
            failed = inspect("192.0.2.11", "/share", 15)
        self.assertEqual(declined.status, "skipped")
        self.assertEqual(also_declined.status, "skipped")
        self.assertEqual(failed.status, "error")
        self.assertIn("authentication failed", failed.details)
        self.assertEqual(run.call_count, 1)

    def test_nfs_sudo_is_not_attempted_without_terminal(self) -> None:
        with (
            tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp,
            patch("scanpilot.cli.sys.platform", "linux"),
            patch("scanpilot.cli.os.geteuid", return_value=1000, create=True),
            patch("scanpilot.cli.sys.stdin.isatty", return_value=False),
            patch("scanpilot.cli.subprocess.run") as run,
        ):
            check = _nfs_inspector(Console(file=io.StringIO()), lambda: None, lambda: None, Path(temp))(
                "192.0.2.10", "/share", 15
            )
        self.assertEqual(check.status, "error")
        self.assertIn("interactive terminal", check.summary)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
