import io
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from rich.console import Console

from scanpilot.cli import _print_checks, _print_result, _print_services
from scanpilot.reporting import summarize_service
from scanpilot.scanner import DetectedService, NmapScript, ScanResult, ServiceDetection, ServiceObservation
from scanpilot.service_checks import ServiceCheck


class ServiceOutputTests(unittest.TestCase):
    def test_cached_nmap_ftp_listing_is_hidden_only_when_already_displayed(self) -> None:
        service = DetectedService(21, "tcp", "ftp")
        observation = ServiceObservation(service, scripts=(
            NmapScript("ftp-anon", "Anonymous FTP login allowed (FTP code 230)\nexample.txt"),
        ))
        checks = (
            ServiceCheck("FTP 21/tcp", "Checking anonymous login", "success",
                         "Login accepted", username="anonymous"),
            ServiceCheck("FTP listing 21/tcp", "Listing top-level entries", "success",
                         "example.txt", nmap_evidence=True),
        )
        for displayed in (True, False):
            with self.subTest(displayed=displayed), tempfile.TemporaryDirectory(
                dir=Path(__file__).parent
            ) as temp:
                output = io.StringIO()
                result = ScanResult(
                    "host", Path(temp), (21,), (), (), (), (service,),
                    displayed_services=(observation,) if displayed else (),
                    observations=(observation,),
                )
                _print_checks(result, 15, Console(file=output), Console(file=io.StringIO()),
                              lambda *_: None, prepared_checks=checks)
                self.assertEqual("example.txt" in output.getvalue(), not displayed)
                self.assertIn("example.txt", (Path(temp) / "service-checks.txt").read_text())

    def test_devel_ftp_listing_is_shown_even_when_nmap_reported_it(self) -> None:
        listing = (
            "03-18-17  01:06AM       <DIR>          aspnet_client\n"
            "03-17-17  04:37PM                  689 iisstart.htm\n"
            "03-17-17  04:37PM               184946 welcome.png"
        )
        ftp = DetectedService(21, "tcp", "ftp")
        http = DetectedService(80, "tcp", "http")
        observations = (
            ServiceObservation(ftp, "Microsoft ftpd", (
                NmapScript("ftp-anon", "Anonymous FTP login allowed (FTP code 230)\n" + listing),
            )),
            ServiceObservation(http, "Microsoft IIS httpd 7.5", (
                NmapScript("http-server-header", "Microsoft-IIS/7.5"),
                NmapScript("http-title", "IIS7"),
            )),
        )
        checks = (
            ServiceCheck("FTP 21/tcp", "Checking anonymous login", "success",
                         "Login accepted for anonymous.", username="anonymous"),
            ServiceCheck("FTP listing 21/tcp", "Listing top-level entries", "success",
                         listing, "Top-level listing"),
            ServiceCheck(
                "HTTP 80/tcp", "Identifying web technologies", "success",
                "Technology fingerprint:\nhttp://devel:80 [200 OK] "
                "HTTPServer[Microsoft-IIS/7.5], Microsoft-IIS[7.5], Under Construction, X-Powered-By[ASP.NET]",
            ),
        )
        output = io.StringIO()
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult("devel", Path(temp_dir), (21, 80), (), (), (), (ftp, http),
                                displayed_services=observations)
            console = Console(file=output, width=200)
            _print_services("devel", ServiceDetection("tcp", observations), console)
            with patch("scanpilot.cli.run_service_checks", return_value=checks):
                failures = _print_checks(result, 15, console, Console(file=io.StringIO()), lambda *_: None)
            evidence = (Path(temp_dir) / "service-checks.txt").read_text(encoding="utf-8")
        text = output.getvalue()
        self.assertEqual(failures, 0)
        self.assertEqual(text.count("aspnet_client"), 2)
        self.assertEqual(text.count("iisstart.htm"), 2)
        self.assertIn("Name", text)
        self.assertIn("Permissions", text)
        self.assertIn("184946", text)
        additional = text.split("Script output may be", 1)[1]
        self.assertIn("Top-level listing:", additional)
        self.assertIn("aspnet_client", additional)
        self.assertNotIn("Login accepted", additional)
        self.assertNotIn("Microsoft-IIS", additional)
        self.assertIn("Under Construction", additional)
        self.assertIn("X-Powered-By: ASP.NET", additional)
        self.assertIn(listing, evidence)

    def test_ftp_listing_includes_unchanged_new_and_unrecognized_entries(self) -> None:
        service = DetectedService(21, "tcp", "ftp")
        old = "-rw-r--r-- 1 user group 10 Dec 20 2025 old.txt"
        new = "-rw-rw-rw- 1 user group 20 Dec 20 2025 new file.txt"
        observation = ServiceObservation(service, scripts=(
            NmapScript("ftp-anon", "Anonymous FTP login allowed (FTP code 230)\n" + old + " [NSE: writeable]"),
        ))
        checks = (
            ServiceCheck("FTP 21/tcp", "Checking anonymous login", "success", "accepted", username="anonymous"),
            ServiceCheck("FTP listing 21/tcp", "Listing top-level entries", "success",
                         old + "\n" + new + "\nproprietary listing"),
        )
        output = io.StringIO()
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult("host", Path(temp_dir), (21,), (), (), (), (service,),
                                displayed_services=(observation,))
            with patch("scanpilot.cli.run_service_checks", return_value=checks):
                _print_checks(result, 15, Console(file=output, width=160),
                              Console(file=io.StringIO()), lambda *_: None)
        text = output.getvalue()
        self.assertIn("old.txt", text)
        self.assertIn("new file.txt", text)
        self.assertIn("-rw-rw-rw-", text)
        self.assertIn("proprietary listing", text)

    def test_approved_empty_ftp_listing_is_shown_after_nmap_listing(self) -> None:
        service = DetectedService(21, "tcp", "ftp")
        observation = ServiceObservation(service, scripts=(
            NmapScript("ftp-anon", "Anonymous FTP login allowed (FTP code 230)\nold.txt"),
        ))
        checks = (
            ServiceCheck("FTP 21/tcp", "Checking anonymous login", "success", "accepted", username="anonymous"),
            ServiceCheck("FTP listing 21/tcp", "Listing top-level entries", "success", "Empty directory."),
        )
        output = io.StringIO()
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult("host", Path(temp_dir), (21,), (), (), (), (service,),
                                displayed_services=(observation,))
            _print_checks(
                result, 15, Console(file=output, width=160), Console(file=io.StringIO()),
                lambda *_: None, prepared_checks=list(checks),
            )
        self.assertIn("Top-level listing:", output.getvalue())
        self.assertIn("FTP directory is empty.", output.getvalue())

    def test_ftp_new_login_and_listing_errors_remain_visible(self) -> None:
        service = DetectedService(21, "tcp", "ftp")
        observation = ServiceObservation(service, scripts=(
            NmapScript("ftp-anon", "Anonymous FTP login allowed (FTP code 230)"),
        ))
        for username, status in (("ftp", "success"), ("anonymous", "error")):
            with self.subTest(username=username, status=status), tempfile.TemporaryDirectory(
                dir=Path(__file__).parent
            ) as temp_dir:
                checks = (
                    ServiceCheck("FTP 21/tcp", "Checking anonymous login", "success",
                                 f"Login accepted for {username}.", username=username),
                    ServiceCheck("FTP listing 21/tcp", "Listing", status,
                                 "permission denied" if status == "error" else "new entry"),
                )
                output, error = io.StringIO(), io.StringIO()
                result = ScanResult("host", Path(temp_dir), (21,), (), (), (), (service,),
                                    displayed_services=(observation,))
                with patch("scanpilot.cli.run_service_checks", return_value=checks):
                    _print_checks(result, 15, Console(file=output, width=160),
                                  Console(file=error, width=160), lambda *_: None)
                if status == "error":
                    self.assertIn("permission denied", error.getvalue())
                else:
                    self.assertIn("Login accepted for ftp", output.getvalue())
                    self.assertIn("new entry", output.getvalue())

    def test_nfs_copy_and_retained_mount_are_reported(self) -> None:
        checks = (
            ServiceCheck("NFS", "Listing", "success", "Export list for remote:\n/share *"),
            ServiceCheck(
                "NFS mount", "Inspecting /share", "error", "unmount failed",
                "/share: unmount failed", mountpoint="/evidence/mount",
                nfs_files=("file",), nfs_context="root; NFS default", nfs_mount_mode="rw",
                nfs_copy_path="/evidence/copy",
            ),
        )
        stdout, stderr = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult("remote", Path(temp_dir), (2049,), (), (), (),
                                (DetectedService(2049, "tcp", "nfs"),))
            with patch("scanpilot.cli.run_service_checks", return_value=checks):
                failures = _print_checks(
                    result, 15, Console(file=stdout, width=150),
                    Console(file=stderr, width=150), lambda *_: None,
                )
        self.assertEqual(failures, 1)
        self.assertIn("Copied: /evidence/copy", stdout.getvalue())
        self.assertIn("Mounted: /evidence/mount", stdout.getvalue())
        self.assertNotIn("Original mount unmounted", stdout.getvalue())
        self.assertIn("unmount failed", stderr.getvalue())

        stdout = io.StringIO()
        completed = replace(checks[1], status="success", mountpoint=None)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult("remote", Path(temp_dir), (2049,), (), (), (),
                                (DetectedService(2049, "tcp", "nfs"),))
            with patch("scanpilot.cli.run_service_checks", return_value=(checks[0], completed)):
                failures = _print_checks(
                    result, 15, Console(file=stdout, width=150),
                    Console(file=io.StringIO()), lambda *_: None,
                )
        self.assertEqual(failures, 0)
        self.assertIn("Copied: /evidence/copy", stdout.getvalue())
        self.assertIn("Original mount unmounted after copy", stdout.getvalue())

    def test_nfs_exports_are_grouped_with_separate_mount_and_unmount_lines(self) -> None:
        services = (DetectedService(2049, "tcp", "nlockmgr"),)
        path = "/home/kali/scans/remote/nfs-site_backups/mount"
        checks = (
            ServiceCheck("RPC", "Listing", "success", "program vers proto port service\n100003 3 tcp 2049 nfs"),
            ServiceCheck("NFS", "Listing", "success",
                         "Export list for remote:\n/site_backups (everyone)\n/other *"),
            ServiceCheck(
                "NFS mount", "Inspecting /site_backups", "success", "raw evidence",
                "original long summary", mountpoint=path,
                nfs_files=("App_Browsers", "Config", "Web.config"),
                nfs_context="root; NFS default", nfs_mount_mode="rw",
            ),
            ServiceCheck(
                "NFS mount", "Inspecting /other", "success", "other evidence",
                "/other: empty", mountpoint="/home/kali/nfs other/mount", nfs_files=(),
                nfs_context="root; NFS 4.2", nfs_mount_mode="ro",
            ),
        )
        stdout, stderr = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult("remote", Path(temp_dir), (2049,), (), (), (), services)
            with patch("scanpilot.cli.run_service_checks", return_value=checks):
                failures = _print_checks(
                    result, 15, Console(file=stdout, width=120),
                    Console(file=stderr, width=120), lambda *_: None,
                )
            evidence = (Path(temp_dir) / "service-checks.txt").read_text(encoding="utf-8")
        text = stdout.getvalue()
        self.assertEqual(failures, 0)
        self.assertEqual(stderr.getvalue(), "")
        self.assertIn("2049/tcp    nlockmgr     RPC versions: 3", text)
        self.assertIn("  ● NFS exports (host)", text)
        self.assertIn("    ● /site_backups (everyone)", text)
        self.assertIn("      Files: App_Browsers, Config, Web.config", text)
        self.assertIn("      Access: root; NFS default", text)
        self.assertIn(f"      Mounted: {path} (read-write requested; server permissions apply)", text)
        self.assertIn(f"      Unmount: sudo umount -- {path}", text)
        self.assertIn("    ● /other (*)\n      Files: empty", text)
        self.assertIn("Mounted: /home/kali/nfs other/mount (read-only)", text)
        self.assertIn("Unmount: sudo umount -- '/home/kali/nfs other/mount'", text)
        self.assertNotIn("original long summary", text)
        self.assertNotIn("NFS (host)  Exports", text)
        self.assertIn("raw evidence", evidence)
        self.assertTrue(all(not line.endswith(" ") for line in text.splitlines()))

    def test_nfs_remains_host_level_without_matching_nfs_rpc_registration(self) -> None:
        services = (DetectedService(2049, "tcp", "nlockmgr"),)
        checks = (
            ServiceCheck("RPC", "Listing", "success",
                         "program vers proto port service\n100021 3 tcp 2049 nlockmgr\n"
                         "100003 3 udp 2049 nfs"),
            ServiceCheck("NFS", "Listing", "success", "Export list for remote:\n/share *"),
        )
        output = io.StringIO()
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult("remote", Path(temp_dir), (2049,), (), (), (), services)
            with patch("scanpilot.cli.run_service_checks", return_value=checks):
                failures = _print_checks(
                    result, 15, Console(file=output, width=120),
                    Console(file=io.StringIO()), lambda *_: None,
                )
        self.assertEqual(failures, 0)
        self.assertIn("● NFS (host)  Exports", output.getvalue())
        self.assertNotIn("  ● NFS exports (host)", output.getvalue())

    def test_nfs_port_hint_remains_labelled_unconfirmed(self) -> None:
        service = DetectedService(2049, "tcp", "nfs", port_guess=True)
        check = ServiceCheck("NFS", "Listing", "success", "Export list for remote:\n/share *")
        output = io.StringIO()
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult("remote", Path(temp_dir), (2049,), (), (), (), (service,))
            with patch("scanpilot.cli.run_service_checks", return_value=(check,)):
                failures = _print_checks(
                    result, 15, Console(file=output, width=150),
                    Console(file=io.StringIO()), lambda *_: None,
                )
        self.assertEqual(failures, 0)
        self.assertIn("standard port hint; service unconfirmed", output.getvalue())
        self.assertIn("/share (*)", output.getvalue())

    def test_failed_nfs_listing_still_reports_retained_mount_and_error(self) -> None:
        path = "/home/kali/scans/target/nfs-share/mount"
        checks = (
            ServiceCheck("NFS", "Listing", "success", "Export list for remote:\n/share *"),
            ServiceCheck(
                "NFS mount", "Inspecting /share", "error", "listing denied",
                "/share: listing denied", mountpoint=path, nfs_mount_mode="rw",
            ),
        )
        stdout, stderr = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult("remote", Path(temp_dir), (2049,), (), (), (),
                                (DetectedService(2049, "tcp", "nfs"),))
            with patch("scanpilot.cli.run_service_checks", return_value=checks):
                failures = _print_checks(
                    result, 15, Console(file=stdout, width=150),
                    Console(file=stderr, width=150), lambda *_: None,
                )
        self.assertEqual(failures, 1)
        self.assertIn("listing denied", stderr.getvalue())
        self.assertIn(f"Mounted: {path}", stdout.getvalue())
        self.assertIn(f"Unmount: sudo umount -- {path}", stdout.getvalue())

    def test_port_hint_is_visible_and_saved_with_check_evidence(self) -> None:
        service = DetectedService(445, "tcp", "microsoft-ds", port_guess=True)
        check = ServiceCheck("MICROSOFT-DS 445/tcp", "Listing shares", "error", "access denied")
        output = io.StringIO()
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult("host", Path(temp_dir), (445,), (), (), (), (service,))
            with patch("scanpilot.cli.run_service_checks", return_value=(check,)):
                failures = _print_checks(
                    result, 15, Console(file=io.StringIO()), Console(file=output, width=200),
                    lambda *_: None,
                )
            evidence = (Path(temp_dir) / "service-checks.txt").read_text(encoding="utf-8")
        self.assertEqual(failures, 1)
        self.assertIn("Standard port hint; service unconfirmed", output.getvalue())
        self.assertIn("445/tcp microsoft-ds (standard port hint; unconfirmed)", evidence)

    def test_rpc_discovered_nfs_is_grouped_under_registered_port(self) -> None:
        services = (DetectedService(111, "tcp", "rpcbind"), DetectedService(2049, "tcp", "nlockmgr"))
        rpc = ServiceCheck(
            "RPC", "Listing registered RPC services", "success",
            "program vers proto port service\n100003 3 tcp 2049 nfs\n100005 3 tcp 2049 mountd",
        )
        for nfs in (
            ServiceCheck("NFS", "Listing exports", "success", "Export list for host:\n/site_backups (everyone)"),
            ServiceCheck("NFS", "Listing exports", "error", "showmount not found on PATH."),
            ServiceCheck("NFS", "Listing exports", "success", "unexpected output"),
        ):
            stdout, stderr = io.StringIO(), io.StringIO()
            with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
                result = ScanResult("host", Path(temp_dir), (111, 2049), (), (), (), services)
                with patch("scanpilot.cli.run_service_checks", return_value=(rpc, nfs)):
                    failures = _print_checks(
                        result, 15, Console(file=stdout, width=200),
                        Console(file=stderr, width=200), lambda *_: None,
                    )
            text = stdout.getvalue() + stderr.getvalue()
            self.assertIn("NFS exports (host)", text)
            self.assertIn("2049/tcp", text)
            if nfs.status == "error" or nfs.details == "unexpected output":
                self.assertEqual(failures, 1)
                self.assertIn("NFS exports (host)", stderr.getvalue())
            else:
                self.assertEqual(failures, 0)
                self.assertIn("/site_backups (everyone)", text)

    def test_rpc_discovered_nfs_mount_failure_is_reported_and_counted(self) -> None:
        services = (DetectedService(111, "tcp", "rpcbind"),)
        checks = (
            ServiceCheck("RPC", "Listing", "success", "program vers proto port service\n100003 3 tcp 2049 nfs"),
            ServiceCheck("NFS", "Listing", "success", "Export list for host:\n/share *"),
            ServiceCheck("NFS mount", "Inspecting /share", "error", "mount failed"),
        )
        errors = io.StringIO()
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult("host", Path(temp_dir), (111,), (), (), (), services)
            with patch("scanpilot.cli.run_service_checks", return_value=checks):
                failures = _print_checks(
                    result, 15, Console(file=io.StringIO()), Console(file=errors, width=200),
                    lambda *_: None,
                )
        self.assertEqual(failures, 1)
        self.assertIn("/share", errors.getvalue())
        self.assertIn("mount failed", errors.getvalue())

    def test_user_sample_renders_concise_per_port_results_and_keeps_raw_evidence(self) -> None:
        services = (
            DetectedService(21, "tcp", "ftp"),
            DetectedService(22, "tcp", "ssh"),
            DetectedService(80, "tcp", "http"),
            DetectedService(111, "tcp", "rpcbind"),
            DetectedService(2049, "tcp", "nfs"),
            DetectedService(34341, "tcp", "nlockmgr"),
            DetectedService(34794, "tcp", "mountd"),
        )
        whatweb = (
            "Technology fingerprint:\nhttp://10.129.159.221:80 [200 OK] "
            "Apache[2.4.18], Cookies[PHPSESSID], Country[RESERVED][ZZ], HTML5, "
            "HTTPServer[Ubuntu Linux][Apache/2.4.18 (Ubuntu)], IP[10.129.159.221], Title[Home]"
        )
        rpc = (
            "program vers proto   port  service\n"
            "100000 4 tcp 111 portmapper\n"
            "100000 3 tcp 111 portmapper\n"
            "100005 1 tcp 34794 mountd\n"
            "100003 2 tcp 2049 nfs\n"
            "100021 1 tcp 34341 nlockmgr\n"
            "100021 3 tcp 34341 nlockmgr\n"
            "100021 4 tcp 34341 nlockmgr"
        )
        checks = (
            ServiceCheck("FTP 21/tcp", "Checking anonymous login", "negative",
                         "anonymous: 530 Login incorrect.\nftp: 530 Login incorrect."),
            ServiceCheck("SSH 22/tcp", "Login", "skipped", "Credentials required; see Nmap output."),
            ServiceCheck("HTTP 80/tcp", "Identifying web technologies", "success", whatweb),
            ServiceCheck("RPC", "Listing registered RPC services", "success", rpc),
            ServiceCheck("NFS", "Listing exports", "success",
                         "Export list for 10.129.159.221:\n/mnt/share *"),
        )
        stdout, stderr = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            directory = Path(temp_dir)
            result = ScanResult(
                "10.129.159.221", directory, tuple(service.port for service in services),
                (), (), (), services,
            )
            console, errors = Console(file=stdout, width=200), Console(file=stderr, width=200)
            with patch("scanpilot.cli.run_service_checks", return_value=checks):
                _print_result(result, console)
                failures = _print_checks(result, 15, console, errors, lambda *_: None)
            evidence = (directory / "service-checks.txt").read_text(encoding="utf-8")

        text = stdout.getvalue()
        self.assertEqual(failures, 0)
        self.assertEqual(stderr.getvalue(), "")
        self.assertIn(f"{'21/tcp':<11} {'ftp':<12} Anonymous login rejected (anonymous, ftp)", text)
        self.assertIn("✔ 21/tcp", text)
        self.assertNotIn("22/tcp", text)
        self.assertIn("● 80/tcp", text)
        self.assertIn("● 111/tcp", text)
        self.assertIn(f"{'80/tcp':<11} {'http':<12} Apache: 2.4.18; HTML5; HTTPServer:", text)
        self.assertIn(f"{'111/tcp':<11} {'rpcbind':<12} RPC services: portmapper, mountd, nfs, nlockmgr", text)
        self.assertIn(f"{'2049/tcp':<11} {'nfs':<12} NFS exports (host)", text)
        self.assertIn("/mnt/share (*)", text)
        self.assertIn(f"{'34341/tcp':<11} {'nlockmgr':<12} RPC versions: 1, 3, 4", text)
        self.assertIn(f"{'34794/tcp':<11} {'mountd':<12} RPC versions: 1", text)
        self.assertNotIn("Country[RESERVED]", text)
        self.assertNotIn("100000 4 tcp 111", text)
        self.assertNotIn("530 Login incorrect", text)
        self.assertIn(whatweb, evidence)
        self.assertIn(rpc, evidence)
        self.assertIn("SSH 22/tcp", evidence)

    def test_no_automated_checks_are_reported_without_port_rows(self) -> None:
        output = io.StringIO()
        result = ScanResult("192.0.2.10", Path("test"), (1234,), (), (161,), (), ())
        failures = _print_checks(result, 10, Console(file=output), Console(file=io.StringIO()), lambda *_: None)
        self.assertEqual(failures, 0)
        self.assertNotIn("1234/tcp", output.getvalue())
        self.assertNotIn("161/udp", output.getvalue())
        self.assertIn("No additional automated checks for detected ports.", output.getvalue())

    def test_only_automated_checks_are_shown_and_skipped_entries_are_preserved(self) -> None:
        services = (
            DetectedService(21, "tcp", "ftp"),
            DetectedService(22, "tcp", "ssh"),
            DetectedService(135, "tcp", "msrpc"),
            DetectedService(445, "tcp", "microsoft-ds"),
            DetectedService(990, "tcp", "ftps", True),
            DetectedService(2049, "tcp", "nfs"),
        )
        checks = (
            ServiceCheck("FTP 21/tcp", "Checking anonymous login", "negative", "rejected"),
            ServiceCheck("SSH 22/tcp", "Login", "skipped", "Credentials required"),
            ServiceCheck("MSRPC 135/tcp", "Service check", "skipped", "No automated check"),
            ServiceCheck("MICROSOFT-DS 445/tcp", "Listing shares", "error", "access denied"),
            ServiceCheck("FTP 990/tcp", "Checking anonymous login", "skipped", "FTPS unsupported"),
            ServiceCheck("NFS", "Listing exports", "success", "Export list for host:\n/share *"),
            ServiceCheck("NFS mount", "Inspecting /share", "skipped", "sudo inspection declined"),
        )
        stdout, stderr = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult("host", Path(temp_dir), tuple(s.port for s in services), (), (161,), (), services)
            with patch("scanpilot.cli.run_service_checks", return_value=checks):
                failures = _print_checks(
                    result, 15, Console(file=stdout, width=200),
                    Console(file=stderr, width=200), lambda *_: None,
                )
            evidence = (Path(temp_dir) / "service-checks.txt").read_text(encoding="utf-8")
        self.assertEqual(failures, 1)
        self.assertIn("21/tcp", stdout.getvalue())
        self.assertIn("2049/tcp", stdout.getvalue())
        self.assertIn("sudo inspection declined", stdout.getvalue())
        self.assertIn("445/tcp", stderr.getvalue())
        self.assertIn("access denied", stderr.getvalue())
        for port in ("22/tcp", "135/tcp", "990/tcp", "161/udp"):
            self.assertNotIn(port, stdout.getvalue())
            self.assertNotIn(port, stderr.getvalue())
        self.assertIn("SSH 22/tcp", evidence)
        self.assertIn("MSRPC 135/tcp", evidence)
        self.assertIn("FTP 990/tcp", evidence)

    def test_mountd_only_shows_host_export_check_errors(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        services = (DetectedService(111, "tcp", "rpcbind"), DetectedService(20048, "tcp", "mountd"))
        checks = (
            ServiceCheck("RPC", "Listing registered RPC services", "success",
                         "program vers proto port service\n100005 3 tcp 20048 mountd"),
            ServiceCheck("NFS", "Listing exports", "error", "showmount not found on PATH."),
        )
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult("192.0.2.10", Path(temp_dir), (111, 20048), (), (), (), services)
            with patch("scanpilot.cli.run_service_checks", return_value=checks):
                failures = _print_checks(
                    result, 15, Console(file=stdout), Console(file=stderr), lambda *_: None
                )
        self.assertEqual(failures, 1)
        self.assertIn("NFS exports (host)", stderr.getvalue())
        self.assertIn("showmount not found", stderr.getvalue())

    def test_mountd_only_shows_exports_when_sudo_is_declined(self) -> None:
        output = io.StringIO()
        services = (DetectedService(20048, "tcp", "mountd"),)
        checks = (
            ServiceCheck("RPC", "Listing registered RPC services", "success",
                         "program vers proto port service\n100005 3 tcp 20048 mountd"),
            ServiceCheck("NFS", "Listing exports", "success", "Export list for host:\n/share *"),
            ServiceCheck("NFS mount", "Inspecting /share", "skipped", "sudo inspection declined"),
        )
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult("192.0.2.10", Path(temp_dir), (20048,), (), (), (), services)
            with patch("scanpilot.cli.run_service_checks", return_value=checks):
                failures = _print_checks(
                    result, 15, Console(file=output, width=200), Console(file=io.StringIO()), lambda *_: None
                )
        self.assertEqual(failures, 0)
        self.assertIn("20048/tcp", output.getvalue())
        self.assertIn("! /share (*)", output.getvalue())
        self.assertIn("sudo inspection declined", output.getvalue())

    def test_unparseable_output_is_not_reported_as_success(self) -> None:
        check = ServiceCheck("HTTP 80/tcp", "Identifying web technologies", "success", "unexpected")
        status, message = summarize_service(DetectedService(80, "tcp", "http"), (check,))
        self.assertEqual(status, "error")
        self.assertIn("service-checks.txt", message)

    def test_rpc_entries_without_service_names_are_retained(self) -> None:
        rpc = ServiceCheck("RPC", "Listing registered RPC services", "success",
                           "program vers proto port service\n100000 2 tcp 111 portmapper\n"
                           "123456 1 tcp 9876")
        status, message = summarize_service(DetectedService(111, "tcp", "rpcbind"), (rpc,))
        self.assertEqual(status, "success")
        self.assertIn("program 123456", message)

    def test_no_exports_and_host_level_mountd_preserve_path_case(self) -> None:
        service = DetectedService(20048, "tcp", "mountd")
        empty = ServiceCheck("NFS", "Listing exports", "success", "Export list for host:")
        self.assertEqual(summarize_service(service, (empty,)), ("negative", "Host no exports listed"))
        with_export = ServiceCheck("NFS", "Listing exports", "success", "Export list for host:\n/Share *")
        self.assertEqual(summarize_service(service, (with_export,)), ("success", "Host exports: /Share (*)"))
        malformed = ServiceCheck("NFS", "Listing exports", "success", "Export list for host:\nWarning: failed")
        self.assertEqual(summarize_service(service, (malformed,))[0], "error")

    def test_nfs_includes_concise_mount_results_and_propagates_errors(self) -> None:
        service = DetectedService(2049, "tcp", "nfs")
        exports = ServiceCheck("NFS", "Listing exports", "success", "Export list for host:\n/Share *")
        mount = ServiceCheck(
            "NFS mount", "Inspecting /Share", "success", "raw mount output",
            "/Share: files: note.txt (UID 1003, GID 1003)",
        )
        status, message = summarize_service(service, (exports, mount))
        self.assertEqual(status, "success")
        self.assertIn("/Share: files: note.txt (UID 1003, GID 1003)", message)
        self.assertNotIn("raw mount output", message)
        failure = ServiceCheck("NFS mount", "Inspecting /Share", "error", "raw error", "/Share: mount failed")
        self.assertEqual(summarize_service(service, (exports, failure))[0], "error")

    def test_ftp_includes_download_status(self) -> None:
        service = DetectedService(21, "tcp", "ftp")
        login = ServiceCheck("FTP 21/tcp", "Checking anonymous login", "success", "Login accepted for ftp.")
        download = ServiceCheck(
            "FTP download 21/tcp", "Downloading files", "success", "raw log",
            "FTP files downloaded to scans/ftp-21",
        )
        self.assertEqual(
            summarize_service(service, (login, download)),
            ("success", "Login accepted for ftp. FTP files downloaded to scans/ftp-21"),
        )
        failure = ServiceCheck(
            "FTP download 21/tcp", "Downloading files", "error", "raw error", "FTP download incomplete"
        )
        self.assertEqual(summarize_service(service, (login, failure))[0], "error")

    def test_ftp_includes_listing_without_losing_accepted_login_on_failure(self) -> None:
        service = DetectedService(21, "tcp", "ftp")
        login = ServiceCheck("FTP 21/tcp", "Login", "success", "Login accepted for ftp.")
        for status, summary in (
            ("success", "Top-level listing: pub; notes.txt"),
            ("error", "FTP listing failed: 550 denied"),
        ):
            listing = ServiceCheck("FTP listing 21/tcp", "Listing", status, "raw", summary)
            self.assertEqual(
                summarize_service(service, (login, listing)),
                (status, f"Login accepted for ftp. {summary}"),
            )

    def test_ftps_skip_and_empty_smb_share_list_are_not_misreported(self) -> None:
        ftps = ServiceCheck("FTP 990/tcp", "Checking anonymous login", "skipped",
                            "FTPS requires a TLS-capable client.")
        self.assertEqual(
            summarize_service(DetectedService(990, "tcp", "ftps", True), (ftps,)),
            ("skipped", "FTPS requires a TLS-capable client."),
        )
        smb = ServiceCheck(
            "MICROSOFT-DS 445/tcp", "Listing anonymous SMB shares", "success",
            "Sharename       Type      Comment\n---------       ----      -------\n\n"
            "Reconnecting with SMB1 for workgroup listing.",
        )
        self.assertEqual(
            summarize_service(DetectedService(445, "tcp", "microsoft-ds"), (smb,)),
            ("negative", "SMB share listing with empty username and password: No shares listed"),
        )

    def test_whatweb_values_with_commas_and_dns_and_smb_results(self) -> None:
        web = ServiceCheck(
            "HTTPS 443/tcp", "Identifying web technologies", "success",
            "Technology fingerprint:\nhttps://host:443 [200 OK] Framework[one,two], HTML5, IP[192.0.2.10]",
        )
        self.assertEqual(
            summarize_service(DetectedService(443, "tcp", "https"), (web,)),
            ("success", "Framework: one,two; HTML5"),
        )
        dns = ServiceCheck("DOMAIN 53/udp", "Querying root SOA", "success",
                           ";; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 1")
        self.assertEqual(
            summarize_service(DetectedService(53, "udp", "domain"), (dns,)),
            ("negative", "No SOA answer (REFUSED)"),
        )
        smb = ServiceCheck(
            "MICROSOFT-DS 445/tcp", "Listing anonymous SMB shares", "success",
            "\tSharename       Type      Comment\n\t---------       ----      -------\n"
            "\tpublic          Disk      Shared files\n\tIPC$            IPC       IPC Service\n\n"
            "SMB1 disabled -- no workgroup available",
        )
        self.assertEqual(
            summarize_service(DetectedService(445, "tcp", "microsoft-ds"), (smb,)),
            ("success", "SMB share listing with empty username and password: Shares: public (Disk), IPC$ (IPC)"),
        )

    def test_smb_port_results_remain_independent_and_report_attempt_method(self) -> None:
        services = (
            DetectedService(139, "tcp", "netbios-ssn"),
            DetectedService(445, "tcp", "netbios-ssn"),
        )
        checks = (
            ServiceCheck(
                "NETBIOS-SSN 139/tcp", "Listing shares", "success",
                "Sharename Type Comment\n--------- ---- -------\npublic Disk Files\n",
            ),
            ServiceCheck("NETBIOS-SSN 445/tcp", "Listing shares", "success", "unexpected output"),
        )
        stdout, stderr = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult("192.0.2.10", Path(temp_dir), (139, 445), (), (), (), services)
            with patch("scanpilot.cli.run_service_checks", return_value=checks):
                failures = _print_checks(
                    result, 15, Console(file=stdout, width=200),
                    Console(file=stderr, width=200), lambda *_: None,
                )
            evidence = (Path(temp_dir) / "service-checks.txt").read_text(encoding="utf-8")
        self.assertEqual(failures, 1)
        self.assertIn("139/tcp", stdout.getvalue())
        self.assertIn("empty username and password: Shares: public (Disk)", stdout.getvalue())
        self.assertIn("445/tcp", stderr.getvalue())
        self.assertIn("Could not interpret tool output", stderr.getvalue())
        self.assertIn("empty username and password", stderr.getvalue())
        self.assertIn("unexpected output", evidence)
        failure = ServiceCheck("NETBIOS-SSN 445/tcp", "Listing shares", "error", "access denied")
        status, message = summarize_service(services[1], (failure,))
        self.assertEqual(status, "error")
        self.assertIn("empty username and password: access denied", message)

    def test_smb_shares_followed_immediately_by_workgroup_messages(self) -> None:
        service = DetectedService(445, "tcp", "netbios-ssn")
        for footer in (
            "Reconnecting with SMB1 for workgroup listing.\nAnonymous login successful\n",
            "SMB1 disabled -- no workgroup available\n",
        ):
            check = ServiceCheck(
                "NETBIOS-SSN 445/tcp", "Listing shares", "success",
                "Anonymous login successful\n\n"
                "Sharename       Type      Comment\n---------       ----      -------\n"
                "print$          Disk      Printer Drivers\n"
                "tmp             Disk      oh noes!\n"
                "opt             Disk\n"
                "IPC$            IPC       IPC Service\n"
                "ADMIN$          IPC       IPC Service\n"
                f"{footer}\nServer Comment\n--------- -------\n",
            )
            status, details = summarize_service(service, (check,))
            self.assertEqual(status, "success")
            self.assertIn(
                "Shares: print$ (Disk), tmp (Disk), opt (Disk), IPC$ (IPC), ADMIN$ (IPC)",
                details,
            )
        malformed = ServiceCheck(
            "NETBIOS-SSN 445/tcp", "Listing shares", "success",
            "Sharename Type Comment\n--------- ---- -------\npublic Disk\nunexpected row\n",
        )
        self.assertEqual(summarize_service(service, (malformed,))[0], "error")


if __name__ == "__main__":
    unittest.main()
