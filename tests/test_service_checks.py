import ftplib
import socketserver
import subprocess
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from scanpilot.scanner import DetectedService, ScanResult
from scanpilot.service_checks import ServiceCheck, _command_check, _ftp_check, run_service_checks


class ServiceCheckTests(unittest.TestCase):
    def test_ftp_tries_alternate_anonymous_username_after_rejection(self) -> None:
        first, second = MagicMock(), MagicMock()
        first.login.side_effect = ftplib.error_perm("530 Login incorrect")
        with patch("scanpilot.service_checks.ftplib.FTP", side_effect=[first, second]):
            check = _ftp_check("192.0.2.10", DetectedService(2121, "tcp", "ftp"), 10)

        self.assertEqual(check.status, "success")
        self.assertIn("ftp", check.details)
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


if __name__ == "__main__":
    unittest.main()
