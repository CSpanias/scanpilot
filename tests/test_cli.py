import contextlib
import datetime as dt
import io
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from rich.console import Console

from scanpilot import __version__
from scanpilot.cli import (
    _add_hosts_entry, _axfr_subdomains, _build_parser, _direct_axfr, _execute_dns_job, _fierce_subdomains,
    _new_run_directory, _plan_dns_jobs, _prepare_subdomains, _run_check_stages,
    _print_checks, _print_ports, _print_services, _prompt_fierce, _prompt_ftp_downloads, main,
)
from scanpilot.scanner import (
    DetectedService, HostDiscovery, NmapScript, PortDiscovery, ScanError, ScanResult,
    ServiceDetection, ServiceObservation, WebService, load_saved_scan,
)
from scanpilot.service_checks import ServiceCheck


AXFR_OUTPUT = """\
; <<>> DiG <<>> axfr @10.129.1.107 friendzone.red
friendzone.red. 604800 IN SOA localhost. root.localhost. 2 604800 86400 2419200 604800
friendzone.red. 604800 IN AAAA ::1
friendzone.red. 604800 IN NS localhost.
friendzone.red. 604800 IN A 127.0.0.1
administrator1.friendzone.red. 604800 IN A 127.0.0.1
hr.friendzone.red. 604800 IN A 127.0.0.1
uploads.friendzone.red. 604800 IN A 127.0.0.1
friendzone.red. 604800 IN SOA localhost. root.localhost. 2 604800 86400 2419200 604800
;; XFR size: 8 records (messages 1, bytes 289)
"""


class DNSPlanningTests(unittest.TestCase):
    def test_dns_checks_use_certificate_domain_without_prompting_or_executing(self) -> None:
        console = Console(file=io.StringIO(), force_terminal=True, no_color=True)
        errors = Console(file=io.StringIO())
        result = ScanResult(
            "host", Path("evidence"), (53,), (), (),
            services=(DetectedService(53, "tcp", "domain"),),
            certificate_domains=("example.test",), scanned_address="192.0.2.1",
        )
        with (
            patch.object(console, "input", side_effect=AssertionError("unexpected prompt")),
            patch("scanpilot.cli._direct_axfr") as axfr,
            patch("scanpilot.cli._command_check") as fierce,
        ):
            jobs = _plan_dns_jobs([result], console, errors)
        self.assertEqual([(job.kind, job.domain, job.server) for job in jobs], [
            ("axfr", "example.test", "192.0.2.1"),
            ("fierce", "example.test", "192.0.2.1"),
        ])
        axfr.assert_not_called()
        fierce.assert_not_called()

    def test_dns_requires_domain_and_supports_explicit_override(self) -> None:
        console = Console(file=io.StringIO(), force_terminal=True, no_color=True)
        output = io.StringIO()
        result = ScanResult(
            "192.0.2.1", Path("evidence"), (53,), (), (),
            services=(DetectedService(53, "tcp", "domain"),),
        )
        with patch("scanpilot.cli.sys.stdin.isatty", return_value=False):
            self.assertEqual(_plan_dns_jobs([result], console, Console(file=output)), [])
            jobs = _plan_dns_jobs([result], console, Console(file=output), "example.test")
        self.assertIn("No DNS domain available", output.getvalue())
        self.assertEqual([job.kind for job in jobs], ["axfr", "fierce"])

    def test_fierce_remains_available_when_scan_has_no_ip(self) -> None:
        console = Console(file=io.StringIO(), force_terminal=True, no_color=True)
        errors = Console(file=io.StringIO())
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            result = ScanResult(
                "host", Path(temp), (53,), (), (),
                services=(DetectedService(53, "tcp", "domain"),),
            )
            with (
                patch.object(console, "input", side_effect=AssertionError("unexpected prompt")),
                patch("scanpilot.cli.socket.getaddrinfo", return_value=[(2, 2, 17, "", ("192.0.2.1", 0))]) as lookup,
                patch("scanpilot.cli._command_check", return_value=ServiceCheck(
                    "DNS", "Fierce enumeration", "success", "Zone: failure"
                )) as command,
            ):
                jobs = _plan_dns_jobs([result], console, errors, "example.test")
                self.assertEqual([job.kind for job in jobs], ["fierce"])
                lookup.assert_not_called()
                self.assertEqual(_execute_dns_job(jobs[0], 30, console, errors), ((), 0))
                self.assertIn("192.0.2.1", command.call_args.args[3])


class CheckStageTests(unittest.TestCase):
    def test_explicit_ftp_retry_reaches_planner(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            result = ScanResult("host", Path(temp), (), (), ())
            with patch("scanpilot.cli.plan_service_checks", return_value=()) as plan:
                _run_check_stages(
                    [result], 15, 1, Path(temp), Console(file=io.StringIO()), Console(file=io.StringIO()),
                    ftp_retry_anonymous=True,
                )
            plan.assert_called_once_with(result, retry_ftp_anonymous=True)

    def test_ftp_followups_do_not_wait_for_unrelated_dns(self) -> None:
        started = threading.Event()
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            result = ScanResult(
                "192.0.2.10", Path(temp), (21, 53), (), (), (),
                (DetectedService(21, "tcp", "ftp"), DetectedService(53, "tcp", "domain")),
            )

            def execute(item, timeout):
                if item.kind == "ftp-login":
                    return ServiceCheck(item.label, item.action, "success", "accepted", username="ftp")
                if item.kind == "ftp-listing":
                    return ServiceCheck(item.label, item.action, "success", "Empty directory.")
                return ServiceCheck(item.label, item.action, "skipped", "test skipped")

            def dns(*args):
                if not started.wait(5):
                    raise AssertionError("FTP follow-up waited for DNS")
                return (), 0

            def download(*args):
                started.set()
                return ServiceCheck("FTP download 21/tcp", "Downloading files", "success", "downloaded")

            with (
                patch("scanpilot.cli.execute_service_check", side_effect=execute),
                patch("scanpilot.cli._execute_dns_job", side_effect=dns),
                patch("scanpilot.cli._ftp_download", side_effect=download),
            ):
                failures = _run_check_stages(
                    [result], 15, 3, Path(temp), Console(file=io.StringIO()), Console(file=io.StringIO()),
                    dns_domain="example.test",
                )
        self.assertTrue(started.is_set())
        self.assertEqual(failures, (0, 0, 0, 0))

    def test_nfs_mounts_use_noninteractive_sudo_or_report_failure(self) -> None:
        for root, sudo_exit in ((True, None), (False, 0), (False, 1)):
            with self.subTest(root=root, sudo_exit=sudo_exit), tempfile.TemporaryDirectory(
                dir=Path(__file__).parent
            ) as temp:
                console = Console(file=io.StringIO(), force_terminal=True)
                error = io.StringIO()
                result = ScanResult(
                    "host", Path(temp), (2049,), (), (), (),
                    (DetectedService(2049, "tcp", "nfs"),),
                )
                exports = ServiceCheck("NFS", "Listing exports", "success", "Export list for host:\n/share *")
                mounted = ServiceCheck("NFS mount", "Inspecting /share", "success", "empty")
                inspector = MagicMock(return_value=mounted)
                with (
                    patch("scanpilot.cli.sys.platform", "linux"),
                    patch("scanpilot.cli.os.geteuid", return_value=0 if root else 1000, create=True),
                    patch("scanpilot.cli.shutil.which", return_value="sudo"),
                    patch.object(console, "input", side_effect=AssertionError("unexpected prompt")),
                    patch("scanpilot.cli.execute_service_check", return_value=exports),
                    patch("scanpilot.cli._nfs_inspector", return_value=inspector) as factory,
                    patch("scanpilot.cli.subprocess.run", return_value=subprocess.CompletedProcess(
                        [], sudo_exit or 0,
                    )) as run,
                ):
                    failures = _run_check_stages([result], 15, 2, Path(temp), console, Console(file=error))
                if root:
                    run.assert_not_called()
                else:
                    run.assert_called_once()
                    self.assertEqual(run.call_args.args[0], ["sudo", "-n", "-v"])
                    self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
                if sudo_exit == 1:
                    factory.assert_not_called()
                    self.assertGreater(failures[0], 0)
                    self.assertIn("non-interactive sudo", error.getvalue())
                else:
                    self.assertTrue(factory.call_args.kwargs["preapproved"])
                    inspector.assert_called_once_with("host", "/share", 15)
                    self.assertEqual(failures, (0, 0, 0, 0))

    def test_running_ffuf_does_not_block_new_service_followups(self) -> None:
        console = Console(file=io.StringIO(), force_terminal=True, no_color=True, width=200)
        ffuf_started = threading.Event()
        nfs_started = threading.Event()

        def check(item, timeout):
            if item.kind == "rpc-list":
                details = "program vers proto port service\n100003 3 tcp 2049 nfs"
            else:
                self.assertEqual(item.kind, "nfs-exports")
                self.assertTrue(ffuf_started.wait(5))
                nfs_started.set()
                details = "Export list for host:"
            return ServiceCheck(item.label, item.action, "success", details)

        def ffuf(*_):
            ffuf_started.set()
            self.assertTrue(nfs_started.wait(5))
            return root / "ffuf-http-80.json"

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            root = Path(temp)
            wordlist = root / "words"
            wordlist.write_text("test\n")
            result = ScanResult(
                "host", root, (111, 80), (), (), (WebService(80, "http"),),
                (DetectedService(111, "tcp", "rpcbind"),),
            )
            with (
                patch.object(console, "input", side_effect=AssertionError("unexpected prompt")),
                patch("scanpilot.cli.execute_service_check", side_effect=check),
                patch("scanpilot.cli._run_ffuf", side_effect=ffuf),
                patch("scanpilot.cli._ffuf_results", return_value=[]),
                patch("scanpilot.cli._ffuf_request_errors", return_value=0),
            ):
                self.assertEqual(
                    _run_check_stages([result], 30, 2, wordlist, console, Console(file=io.StringIO())),
                    (0, 0, 0, 0),
                )

    def test_rejected_ftp_login_does_not_prevent_ffuf_or_start_download(self) -> None:
        console = Console(file=io.StringIO(), force_terminal=True, no_color=True, width=200)
        events = []

        def check(item, timeout):
            events.append("login")
            return ServiceCheck(item.label, item.action, "negative", "530 login rejected")

        def ffuf(*_):
            events.append("ffuf")
            return root / "ffuf-http-80.json"

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            root = Path(temp)
            wordlist = root / "words"
            wordlist.write_text("test\n")
            result = ScanResult(
                "host", root, (21, 80), (), (), (WebService(80, "http"),),
                (DetectedService(21, "tcp", "ftp"),),
            )
            with (
                patch.object(console, "input", side_effect=AssertionError("unexpected prompt")),
                patch("scanpilot.cli.execute_service_check", side_effect=check),
                patch("scanpilot.cli._run_ffuf", side_effect=ffuf),
                patch("scanpilot.cli._ftp_download") as download,
                patch("scanpilot.cli._ffuf_results", return_value=[]),
                patch("scanpilot.cli._ffuf_request_errors", return_value=0),
            ):
                self.assertEqual(
                    _run_check_stages([result], 30, 2, wordlist, console, Console(file=io.StringIO())),
                    (0, 0, 0, 0),
                )
            download.assert_not_called()
        self.assertCountEqual(events, ["login", "ffuf"])

    def test_evidence_precedes_automatic_check_results(self) -> None:
        output = io.StringIO()
        console = Console(file=output, force_terminal=True, no_color=True, width=200)
        def scan(*, target, directory, **kwargs):
            directory.mkdir(parents=True)
            return ScanResult(
                target, directory, (21,), (), (),
                services=(DetectedService(21, "tcp", "ftp"),),
            )
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            with (
                patch("scanpilot.cli.Console", side_effect=[console, Console(file=io.StringIO())]),
                patch.object(console, "input", side_effect=AssertionError("unexpected prompt")),
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=scan),
                patch("scanpilot.cli.execute_service_check", return_value=ServiceCheck(
                    "FTP 21/tcp", "Checking anonymous login", "negative", "Login rejected"
                )),
            ):
                self.assertEqual(main(["192.0.2.10", "--check", "--output-dir", temp]), 0)
        text = output.getvalue()
        self.assertLess(text.index("[*] Evidence:"), text.index("[192.0.2.10 | Additional Service Checks]"))
        self.assertNotIn("[192.0.2.10]", text)

    def test_rpc_nfs_and_mount_run_after_their_dependencies(self) -> None:
        console = Console(file=io.StringIO(), force_terminal=True, no_color=True, width=200)
        errors = Console(file=io.StringIO(), width=200)
        events = []
        owner = threading.get_ident()

        def execute(item, timeout):
            events.append(("run", item.kind))
            if item.kind == "rpc-list":
                details = "program vers proto port service\n100003 3 tcp 2049 nfs"
            else:
                self.assertEqual(item.kind, "nfs-exports")
                details = "Export list for host:\n/share *"
            return ServiceCheck(item.label, item.action, "success", details)

        def inspect(target, export, timeout):
            self.assertNotEqual(threading.get_ident(), owner)
            events.append(("run", "nfs-mount"))
            return ServiceCheck("NFS mount", f"Inspecting {export}", "success", "inspected")

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            result = ScanResult(
                "host", Path(temp), (111,), (), (),
                services=(DetectedService(111, "tcp", "rpcbind"),),
            )
            with (
                patch.object(console, "input", side_effect=AssertionError("unexpected prompt")),
                patch("scanpilot.cli.execute_service_check", side_effect=execute),
                patch("scanpilot.cli._nfs_inspector", return_value=inspect),
            ):
                self.assertEqual(_run_check_stages([result], 30, 2, Path(temp), console, errors), (0, 0, 0, 0))
        self.assertEqual([kind for kind, _ in events], ["run"] * 3)
        self.assertEqual([value for kind, value in events if kind == "run"], [
            "rpc-list", "nfs-exports", "nfs-mount",
        ])

    def test_noninteractive_service_checks_run_without_prompting(self) -> None:
        output = io.StringIO()
        console = Console(file=io.StringIO(), force_terminal=True, no_color=True, width=200)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            result = ScanResult(
                "host", Path(temp), (21,), (), (),
                services=(DetectedService(21, "tcp", "ftp"),),
            )
            with (
                patch("scanpilot.cli.sys.stdin.isatty", return_value=False),
                patch.object(console, "input", side_effect=AssertionError("unexpected prompt")),
                patch("scanpilot.cli.execute_service_check", return_value=ServiceCheck(
                    "FTP 21/tcp", "Checking anonymous login", "negative", "Login rejected"
                )) as execute,
            ):
                self.assertEqual(
                    _run_check_stages([result], 30, 2, Path(temp), console, Console(file=output)),
                    (0, 0, 0, 0),
                )
            execute.assert_called_once()

    def test_ftp_retry_option_reaches_service_planner(self) -> None:
        console = Console(file=io.StringIO(), force_terminal=True, no_color=True, width=200)
        errors = io.StringIO()
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            result = ScanResult(
                "host", Path(temp), (21, 2121), (), (),
                services=(DetectedService(21, "tcp", "ftp"),),
            )
            with (
                patch.object(console, "input", side_effect=AssertionError("unexpected prompt")),
                patch("scanpilot.cli.execute_service_check", return_value=ServiceCheck(
                    "FTP 21/tcp", "Checking anonymous login", "negative", "Login rejected"
                )) as execute,
            ):
                self.assertEqual(
                    _run_check_stages(
                        [result], 30, 2, Path(temp), console, Console(file=errors),
                        ftp_retry_anonymous=True,
                    ),
                    (0, 0, 0, 0),
                )
            execute.assert_called_once()
            self.assertTrue(execute.call_args.args[0].retry_ftp_anonymous)
            self.assertIn("Login rejected", (Path(temp) / "service-checks.txt").read_text())


def _saved_xml(target: str, protocol: str, count: int, ports: str, services: str = "") -> str:
    options = "-sC -sV " if services else ""
    return (
        f'<nmaprun args="nmap {options}{target}"><scaninfo protocol="{protocol}" '
        f'numservices="{count}" services="{services}"/>'
        f'<host><ports>{ports}</ports></host>'
        '<runstats><finished exit="success"/></runstats></nmaprun>'
    )


def _saved_scan(base: Path, run: str, target: str = "192.0.2.10", udp: bool = False) -> Path:
    directory = base / run / target
    directory.mkdir(parents=True)
    tcp = '<port protocol="tcp" portid="80"><state state="open"/><service name="http" method="probed"/></port>'
    (directory / "tcp-ports.xml").write_text(_saved_xml(target, "tcp", 65535, tcp), encoding="utf-8")
    (directory / "tcp-services.xml").write_text(_saved_xml(target, "tcp", 1, tcp, "80"), encoding="utf-8")
    if udp:
        udp_ports = (
            '<port protocol="udp" portid="53"><state state="open"/><service name="domain" method="probed"/></port>'
            '<port protocol="udp" portid="161"><state state="open|filtered"/></port>'
        )
        (directory / "udp-ports.xml").write_text(_saved_xml(target, "udp", 100, udp_ports), encoding="utf-8")
        (directory / "udp-services.xml").write_text(_saved_xml(target, "udp", 1, udp_ports, "53"), encoding="utf-8")
    return directory


class SavedScanTests(unittest.TestCase):
    def test_loads_saved_services_and_enforces_requested_udp_coverage(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            directory = _saved_scan(Path(temp_dir), "run_20261205-120000", udp=True)
            result = load_saved_scan("192.0.2.10", directory, True, 100)
            self.assertEqual(result.tcp_open, (80,))
            self.assertEqual(result.udp_open, (53,))
            self.assertEqual(result.udp_ambiguous, (161,))
            self.assertEqual(result.web_services, (WebService(80, "http"),))
            self.assertIn(DetectedService(53, "udp", "domain"), result.services)
            self.assertEqual(load_saved_scan("192.0.2.10", directory, False, 100).udp_open, ())
            with self.assertRaisesRegex(ScanError, "Insufficient scan coverage"):
                load_saved_scan("192.0.2.10", directory, True, 1000)

    def test_loads_certificate_hints_from_reused_service_scan(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            directory = _saved_scan(Path(temp_dir), "run_20261205-120000")
            path = directory / "tcp-services.xml"
            xml = path.read_text(encoding="utf-8")
            xml = xml.replace("</port>", '<script id="ssl-cert" output="Subject: commonName=friendzone.red"/></port>')
            path.write_text(xml, encoding="utf-8")
            result = load_saved_scan("192.0.2.10", directory, False, 100)
            self.assertEqual(result.certificate_domains, ("friendzone.red",))

    def test_reused_scan_keeps_original_scanned_ip(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            directory = _saved_scan(Path(temp_dir), "run_20261205-120000")
            path = directory / "tcp-ports.xml"
            xml = path.read_text(encoding="utf-8").replace(
                "<host>", '<host><address addr="10.129.1.107" addrtype="ipv4"/>'
            )
            path.write_text(xml, encoding="utf-8")
            self.assertEqual(load_saved_scan("192.0.2.10", directory, False, 100).scanned_address, "10.129.1.107")

    def test_reused_scan_uses_certificate_name_for_fierce_without_prompt(self) -> None:
        console = Console(file=io.StringIO(), force_terminal=True, width=160)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            base = Path(temp_dir)
            wordlist = base / "words"
            wordlist.write_text("test\n")
            source = _saved_scan(base, "run_20261205-120000")
            for name in ("tcp-ports.xml", "tcp-services.xml"):
                path = source / name
                xml = path.read_text(encoding="utf-8").replace(
                    'portid="80"', 'portid="53"'
                ).replace('name="http"', 'name="domain"').replace(
                    'numservices="1" services="80"', 'numservices="2" services="53,443"'
                )
                cert = '<script id="ssl-cert" output="Subject: commonName=friendzone.red"/>' if name == "tcp-services.xml" else ""
                xml = xml.replace(
                    "</ports>", '<port protocol="tcp" portid="443"><state state="open"/>'
                    f'<service name="http"/>{cert}</port></ports>'
                )
                path.write_text(xml, encoding="utf-8")
            with (
                patch("scanpilot.cli.Console", side_effect=[console, Console(file=io.StringIO())]),
                patch.object(console, "input", side_effect=AssertionError("unexpected prompt")) as prompt,
                patch("scanpilot.cli.scan_target") as scan,
                patch("scanpilot.cli.execute_service_check", side_effect=lambda item, timeout: ServiceCheck(
                    item.label, item.action, "skipped", "test skipped",
                )),
                patch("scanpilot.cli.socket.getaddrinfo", return_value=[(2, 2, 17, "", ("192.0.2.10", 0))]),
                patch("scanpilot.cli._direct_axfr", return_value=((), 0)),
                patch("scanpilot.cli._command_check", return_value=ServiceCheck(
                    "DNS", "Fierce enumeration", "success", "Zone: success",
                )) as fierce,
                patch("scanpilot.cli._run_ffuf", return_value=base / "results.json"),
                patch("scanpilot.cli._ffuf_results", return_value=[]),
                patch("scanpilot.cli._ffuf_request_errors", return_value=0),
            ):
                code = main(["192.0.2.10", "--check", "--output-dir", str(base), "--wordlist", str(wordlist)])
            self.assertEqual(code, 0)
            scan.assert_not_called()
            prompt.assert_not_called()
            self.assertEqual(fierce.call_args.args[3][1], "friendzone.red")

    def test_rejects_missing_incomplete_and_wrong_target_xml(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            directory = _saved_scan(Path(temp_dir), "run_20261205-120000")
            service_xml = directory / "tcp-services.xml"
            original = service_xml.read_text(encoding="utf-8")
            for xml in (
                original.replace("192.0.2.10", "192.0.2.11"),
                original.replace('exit="success"', 'exit="error"'),
                original.replace('services="80"', 'services="81"'),
                original.replace("-sC ", ""),
                "<nmaprun>",
            ):
                service_xml.write_text(xml, encoding="utf-8")
                with self.subTest(xml=xml), self.assertRaises(ScanError):
                    load_saved_scan("192.0.2.10", directory, False, 100)
            service_xml.unlink()
            with self.assertRaises(ScanError):
                load_saved_scan("192.0.2.10", directory, False, 100)

    def test_default_reuses_latest_complete_scan_without_nmap_or_overwriting_evidence(self) -> None:
        output, error = io.StringIO(), io.StringIO()
        console = Console(file=output, force_terminal=True, width=160)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            base = Path(temp_dir)
            older = _saved_scan(base, "run_20261205-120000", udp=True)
            newest = _saved_scan(base, "run_20261205-130000", udp=True)
            invalid = _saved_scan(base, "run_20261205-140000", udp=True)
            (invalid / "udp-services.xml").unlink()
            (newest / "service-checks.txt").write_text("original evidence", encoding="utf-8")
            with (
                patch("scanpilot.cli.Console", side_effect=[console, Console(file=error)]),
                patch("scanpilot.cli.sys.stdin.isatty", return_value=False),
                patch.object(console, "input", side_effect=AssertionError("unexpected prompt")) as prompt,
                patch("scanpilot.cli.shutil.which", return_value=None) as which,
                patch("scanpilot.cli.scan_target") as scan,
                patch("scanpilot.cli._run_check_stages", return_value=(0, 0, 0, 0)) as checks,
            ):
                code = main(["192.0.2.10", "--check", "--udp", "--output-dir", str(base)])
            self.assertEqual(code, 0)
            which.assert_not_called()
            scan.assert_not_called()
            prompt.assert_not_called()
            result = checks.call_args.args[0][0]
            self.assertEqual(result.udp_open, (53,))
            self.assertEqual(result.web_services, (WebService(80, "http"),))
            self.assertIn(str(newest.resolve()), (result.directory / "scan-source.txt").read_text())
            self.assertEqual((newest / "service-checks.txt").read_text(), "original evidence")
            self.assertNotEqual(result.directory, older)
            self.assertIn("may be stale", output.getvalue())
            self.assertIn("Cannot reuse", error.getvalue())

    def test_fresh_option_runs_new_scan_without_prompting(self) -> None:
        for interactive in (True, False):
            with self.subTest(interactive=interactive), tempfile.TemporaryDirectory(
                dir=Path(__file__).parent
            ) as temp_dir:
                base = Path(temp_dir)
                _saved_scan(base, "run_20261205-120000")
                console = Console(file=io.StringIO(), force_terminal=interactive)

                def fake_scan(*, target, directory, **kwargs):
                    directory.mkdir(parents=True)
                    return ScanResult(target, directory, (), (), ())

                with (
                    patch("scanpilot.cli.Console", side_effect=[console, Console(file=io.StringIO())]),
                    patch("scanpilot.cli.sys.stdin.isatty", return_value=interactive),
                    patch.object(console, "input", side_effect=AssertionError("unexpected prompt")) as prompt,
                    patch("scanpilot.cli.shutil.which", return_value="nmap"),
                    patch("scanpilot.cli.scan_target", side_effect=fake_scan) as scan,
                    patch("scanpilot.cli.run_service_checks", return_value=()),
                    patch("scanpilot.cli._prompt_ffuf", return_value=0),
                    patch("scanpilot.cli._prompt_ftp_downloads", return_value=0),
                ):
                    code = main(["192.0.2.10", "--check", "--fresh", "--output-dir", str(base)])
                self.assertEqual(code, 0)
                prompt.assert_not_called()
                scan.assert_called_once()

    def test_multi_target_run_can_reuse_one_and_scan_another(self) -> None:
        console = Console(file=io.StringIO(), force_terminal=True, width=160)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            base = Path(temp_dir)
            _saved_scan(base, "run_20261205-120000")
            targets = base / "targets.txt"
            targets.write_text("192.0.2.10\n192.0.2.11\n", encoding="utf-8")

            def fake_scan(*, target, directory, **kwargs):
                directory.mkdir(parents=True)
                return ScanResult(target, directory, (), (), ())

            with (
                patch("scanpilot.cli.Console", side_effect=[console, Console(file=io.StringIO())]),
                patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
                patch.object(console, "input", return_value=""),
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=fake_scan) as scan,
                patch("scanpilot.cli._run_check_stages", return_value=(0, 0, 0, 0)) as checks,
            ):
                code = main(["-iL", str(targets), "--check", "--jobs", "2", "--output-dir", str(base)])
            self.assertEqual(code, 0)
            self.assertEqual(scan.call_args.kwargs["target"], "192.0.2.11")
            self.assertEqual({result.target for result in checks.call_args.args[0]}, {
                "192.0.2.10", "192.0.2.11",
            })


class ConsoleOutputTests(unittest.TestCase):
    def test_axfr_extracts_friendzone_address_records_and_deduplicates(self) -> None:
        output = AXFR_OUTPUT.replace(
            "uploads.friendzone.red. 604800 IN A 127.0.0.1",
            "uploads.friendzone.red. 604800 IN A 127.0.0.1\n"
            "hr.friendzone.red. 604800 IN AAAA ::1\n"
            "*.friendzone.red. 604800 IN A 127.0.0.1",
        ).replace("XFR size: 8 records", "XFR size: 10 records")
        found, rejected = _axfr_subdomains(output, "friendzone.red")
        self.assertEqual(found, (
            ("administrator1.friendzone.red", "127.0.0.1"),
            ("hr.friendzone.red", "127.0.0.1"),
            ("uploads.friendzone.red", "127.0.0.1"),
        ))
        self.assertEqual(len(rejected), 1)

    def test_axfr_rejects_incomplete_inconsistent_and_invalid_transfers(self) -> None:
        for output in (
            AXFR_OUTPUT.replace(";; XFR size: 8 records (messages 1, bytes 289)", ""),
            AXFR_OUTPUT.replace("localhost. root.localhost. 2 604800", "localhost. root.localhost. 3 604800", 1),
            AXFR_OUTPUT.replace("uploads.friendzone.red. 604800 IN A 127.0.0.1", "uploads.friendzone.red. 604800 IN A ::1"),
            AXFR_OUTPUT.replace("administrator1.friendzone.red. 604800 IN A 127.0.0.1", "malformed output"),
        ):
            with self.subTest(output=output), self.assertRaises(ScanError):
                _axfr_subdomains(output, "friendzone.red")

    def test_direct_axfr_invokes_dig_and_preserves_full_evidence(self) -> None:
        output, error = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult("friendzone", Path(temp_dir), (53,), (), ())
            with patch("scanpilot.cli._command_check", return_value=ServiceCheck(
                "DNS", "Direct zone transfer", "success", AXFR_OUTPUT,
            )) as command:
                found, failures = _direct_axfr(
                    result, "10.129.1.107", "friendzone.red", 1200, Console(file=output), Console(file=error)
                )
            command.assert_called_once_with(
                "DNS", "Direct zone transfer", "dig",
                ["-r", "@10.129.1.107", "-p", "53", "friendzone.red", "AXFR", "+tries=1"], 15,
            )
            self.assertEqual(len(found), 3)
            self.assertEqual(failures, 0)
            self.assertIn(AXFR_OUTPUT, (Path(temp_dir) / "axfr-friendzone.red.txt").read_text())
            self.assertIn("Direct zone transfer succeeded", output.getvalue())

    def test_direct_axfr_reports_refused_and_inconclusive_results(self) -> None:
        cases = (
            ("error", "dig exited with status 9.\n;; ->>HEADER<<- status: REFUSED", 0, "not completed"),
            ("error", "dig timed out after 15 seconds.", 1, "failed or was inconclusive"),
            ("success", "; Transfer failed.", 1, "complete transfer"),
            ("success", AXFR_OUTPUT.replace(";; XFR size:", ";; incomplete:"), 1, "complete transfer"),
        )
        for status, details, expected, message in cases:
            with self.subTest(status=status, details=details), tempfile.TemporaryDirectory(
                dir=Path(__file__).parent
            ) as temp_dir:
                output, error = io.StringIO(), io.StringIO()
                result = ScanResult("friendzone", Path(temp_dir), (53,), (), ())
                with patch("scanpilot.cli._command_check", return_value=ServiceCheck(
                    "DNS", "Direct zone transfer", status, details,
                )):
                    found, failures = _direct_axfr(
                        result, "10.129.1.107", "friendzone.red", 10, Console(file=output), Console(file=error)
                    )
                self.assertEqual(found, ())
                self.assertEqual(failures, expected)
                self.assertIn(message, " ".join((output.getvalue() + error.getvalue()).split()))
                self.assertIn(details, (Path(temp_dir) / "axfr-friendzone.red.txt").read_text())

    def test_fierce_extracts_valid_in_domain_found_records(self) -> None:
        output = (
            "Found: hr.friendzone.red. (127.0.0.1)\n"
            "Found: HR.friendzone.red. (192.0.2.1)\n"
            "Found: nofriendzone.red. (192.0.2.1)\n"
            "Found: invalid.friendzone.red. (bad)\n"
            "Found: bad..friendzone.red. (192.0.2.2)\n"
            "Nearby:\n{'127.0.0.1': 'localhost.'}\n"
        )
        found, rejected = _fierce_subdomains(output, "friendzone.red")
        self.assertEqual(found, (("hr.friendzone.red", "127.0.0.1"),))
        self.assertEqual(len(rejected), 3)

    def test_subdomains_require_matching_resolution_without_hosts_changes(self) -> None:
        for resolved in ("10.129.1.107", "127.0.0.1"):
            with self.subTest(resolved=resolved), tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
                root = Path(temp_dir)
                hosts = root / "hosts"
                initial = "127.0.0.1 localhost\n"
                hosts.write_text(initial, encoding="utf-8")
                output, error = io.StringIO(), io.StringIO()
                console = Console(file=output, force_terminal=True, no_color=True, width=200)
                result = ScanResult("friendzone", root, (80,), (), (), (WebService(80, "http"),))
                pending = []
                with (
                    patch("scanpilot.cli._HOSTS_PATH", hosts),
                    patch.object(console, "input", side_effect=AssertionError("unexpected prompt")),
                    patch("scanpilot.cli.socket.getaddrinfo", return_value=[(2, 1, 6, "", (resolved, 0))]),
                ):
                    failures = _prepare_subdomains(
                        result, "10.129.1.107", (("hr.friendzone.red", "127.0.0.1"),),
                        pending, console, Console(file=error),
                    )
                self.assertEqual(failures, 0)
                self.assertEqual(hosts.read_text(), initial)
                self.assertEqual(len(pending), int(resolved == "10.129.1.107"))
                if pending:
                    self.assertEqual(pending[0].target, "hr.friendzone.red")
                    self.assertEqual(pending[0].directory, root / "subdomains" / "hr.friendzone.red")
                if resolved != "10.129.1.107":
                    self.assertIn("web enumeration skipped", " ".join(error.getvalue().split()))

    def test_hosts_file_change_during_confirmation_is_not_overwritten(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            hosts = Path(temp_dir) / "hosts"
            hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")
            with patch("scanpilot.cli._HOSTS_PATH", hosts), self.assertRaisesRegex(ScanError, "changed"):
                _add_hosts_entry("hr.friendzone.red", "10.129.1.107", "different")
            self.assertEqual(hosts.read_text(), "127.0.0.1 localhost\n")

    def test_hosts_append_uses_sudo_on_permission_failure_and_reports_failure(self) -> None:
        hosts = MagicMock()
        hosts.open.side_effect = PermissionError("access denied")
        for returncode in (0, 1):
            with (
                self.subTest(returncode=returncode),
                patch("scanpilot.cli._HOSTS_PATH", hosts),
                patch("scanpilot.cli._hosts_content", return_value="127.0.0.1 localhost\n"),
                patch("scanpilot.cli.shutil.which", side_effect=lambda program: program),
                patch("scanpilot.cli.subprocess.run", return_value=subprocess.CompletedProcess(
                    [], returncode, stdout="", stderr="denied" if returncode else "",
                )) as sudo,
            ):
                if returncode:
                    with self.assertRaisesRegex(ScanError, "denied"):
                        _add_hosts_entry("hr.friendzone.red", "10.129.1.107", "127.0.0.1 localhost\n")
                else:
                    _add_hosts_entry("hr.friendzone.red", "10.129.1.107", "127.0.0.1 localhost\n")
                self.assertEqual(sudo.call_args.args[0][:4], ["sudo", "--", "tee", "-a"])
                self.assertEqual(sudo.call_args.kwargs["input"], "10.129.1.107\thr.friendzone.red\n")

    def test_fierce_discovery_runs_ffuf_without_changing_hosts(self) -> None:
        output, error = io.StringIO(), io.StringIO()
        console = Console(file=output, force_terminal=True, no_color=True, width=200)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            root = Path(temp_dir)
            hosts = root / "hosts"
            hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")
            wordlist = root / "words.txt"
            wordlist.write_text("admin\n", encoding="utf-8")

            def fake_scan(*, target, directory, **kwargs):
                directory.mkdir(parents=True)
                return ScanResult(
                    target, directory, (53, 80), (), (), (WebService(80, "http"),),
                    (DetectedService(53, "tcp", "domain"),), ("friendzone.red",), "10.129.1.107",
                )

            def lookup(name, *args, **kwargs):
                return [(2, 1, 6, "", ("10.129.1.107", 0))]

            with (
                patch("scanpilot.cli.Console", side_effect=[console, Console(file=error)]),
                patch("scanpilot.cli._HOSTS_PATH", hosts),
                patch("scanpilot.cli.sys.platform", "linux"),
                patch.object(console, "input", side_effect=AssertionError("unexpected prompt")),
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=fake_scan),
                patch("scanpilot.cli.execute_service_check", side_effect=lambda item, timeout: ServiceCheck(
                    item.label, item.action, "skipped", "test skipped",
                )),
                patch("scanpilot.cli.socket.getaddrinfo", side_effect=lookup),
                patch("scanpilot.cli._direct_axfr", return_value=((), 0)),
                patch("scanpilot.cli._command_check", return_value=ServiceCheck(
                    "DNS", "Fierce enumeration", "success",
                    "Zone: failure\nFound: hr.friendzone.red. (127.0.0.1)\n",
                )),
                patch("scanpilot.cli._run_ffuf", return_value=root / "results.json") as ffuf,
                patch("scanpilot.cli._ffuf_results", return_value=[]),
                patch("scanpilot.cli._ffuf_request_errors", return_value=0),
            ):
                code = main(["friendzone", "--check", "--output-dir", str(root), "--wordlist", str(wordlist)])
            self.assertEqual(code, 0)
            self.assertEqual(hosts.read_text(), "127.0.0.1 localhost\n")
            self.assertEqual({call.args[0].target for call in ffuf.call_args_list}, {
                "friendzone", "hr.friendzone.red",
            })
            scanned = next(call.args[0] for call in ffuf.call_args_list if call.args[0].target.startswith("hr."))
            self.assertEqual(scanned.target, "hr.friendzone.red")
            self.assertEqual(scanned.directory.name, "hr.friendzone.red")
            self.assertTrue(all(call.args[1] == WebService(80, "http") for call in ffuf.call_args_list))

    def test_direct_axfr_and_fierce_merge_before_automatic_subdomain_ffuf(self) -> None:
        output, error = io.StringIO(), io.StringIO()
        console = Console(file=output, force_terminal=True, no_color=True, width=200)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            root = Path(temp_dir)
            hosts = root / "hosts"
            hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")
            wordlist = root / "words.txt"
            wordlist.write_text("admin\n", encoding="utf-8")

            def fake_scan(*, target, directory, **kwargs):
                directory.mkdir(parents=True)
                return ScanResult(
                    target, directory, (53, 80), (), (), (WebService(80, "http"),),
                    (DetectedService(53, "tcp", "domain"),), ("friendzone.red",), "10.129.1.107",
                )

            def check(label, action, program, args, timeout):
                details = AXFR_OUTPUT if program == "dig" else (
                    "Zone: failure\nFound: hr.friendzone.red. (127.0.0.1)\n"
                )
                return ServiceCheck(label, action, "success", details)

            with (
                patch("scanpilot.cli.Console", side_effect=[console, Console(file=error)]),
                patch("scanpilot.cli._HOSTS_PATH", hosts),
                patch("scanpilot.cli.sys.platform", "linux"),
                patch.object(console, "input", side_effect=AssertionError("unexpected prompt")),
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=fake_scan),
                patch("scanpilot.cli.execute_service_check", side_effect=lambda item, timeout: ServiceCheck(
                    item.label, item.action, "skipped", "test skipped",
                )),
                patch("scanpilot.cli.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("10.129.1.107", 0))]),
                patch("scanpilot.cli._command_check", side_effect=check) as command,
                patch("scanpilot.cli._run_ffuf", return_value=root / "results.json") as ffuf,
                patch("scanpilot.cli._ffuf_results", return_value=[]),
                patch("scanpilot.cli._ffuf_request_errors", return_value=0),
            ):
                code = main(["friendzone", "--check", "--output-dir", str(root), "--wordlist", str(wordlist)])
            self.assertEqual(code, 0)
            self.assertEqual([call.args[2] for call in command.call_args_list], ["dig", "fierce"])
            self.assertEqual(hosts.read_text(), "127.0.0.1 localhost\n")
            self.assertEqual(
                {call.args[0].target for call in ffuf.call_args_list},
                {"friendzone", "administrator1.friendzone.red", "hr.friendzone.red", "uploads.friendzone.red"},
            )
            self.assertIn("Direct zone transfer succeeded; 3 subdomain(s) found", output.getvalue())

    def test_dns_checks_run_independently_when_one_fails(self) -> None:
        for failing in ("dig", "fierce"):
            with self.subTest(failing=failing), tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
                console = Console(file=io.StringIO(), force_terminal=True, no_color=True, width=200)
                result = ScanResult(
                    "192.0.2.53", Path(temp_dir), (53,), (), (), (),
                    (DetectedService(53, "tcp", "domain"),), ("friendzone.red",),
                )
                pending = []

                def check(label, action, program, args, timeout):
                    if program == failing:
                        return ServiceCheck(label, action, "error", f"{program} not found")
                    details = AXFR_OUTPUT if program == "dig" else (
                        "Zone: failure\nFound: hr.friendzone.red. (127.0.0.1)\n"
                    )
                    return ServiceCheck(label, action, "success", details)

                with (
                    patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
                    patch.object(console, "input", return_value=""),
                    patch("scanpilot.cli.socket.getaddrinfo", return_value=[(2, 2, 17, "", ("192.0.2.53", 0))]),
                    patch("scanpilot.cli._command_check", side_effect=check) as command,
                    patch("scanpilot.cli._prepare_subdomains", return_value=0) as prepare,
                ):
                    failures = _prompt_fierce([result], 30, console, Console(file=io.StringIO()), pending)
                self.assertEqual(failures, 1)
                self.assertEqual([call.args[2] for call in command.call_args_list], ["dig", "fierce"])
                names = {name for name, _ in prepare.call_args.args[2]}
                self.assertIn("hr.friendzone.red", names)
                self.assertEqual(len(names), 1 if failing == "dig" else 3)

    def test_hostname_without_scanned_ip_does_not_modify_hosts(self) -> None:
        output, error = io.StringIO(), io.StringIO()
        console = Console(file=output, force_terminal=True, no_color=True, width=200)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult(
                "friendzone", Path(temp_dir), (53,), (), (), (),
                (DetectedService(53, "tcp", "domain"),), ("friendzone.red",),
            )
            pending = []
            with (
                patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
                patch.object(console, "input", return_value=""),
                patch("scanpilot.cli.socket.getaddrinfo", return_value=[(2, 2, 17, "", ("10.129.1.107", 0))]),
                patch("scanpilot.cli._prepare_subdomains") as prepare,
                patch("scanpilot.cli._command_check", return_value=ServiceCheck(
                    "DNS", "Fierce enumeration", "success", "Zone: failure\nFound: hr.friendzone.red. (127.0.0.1)",
                )),
            ):
                code = _prompt_fierce([result], 30, console, Console(file=error), pending)
            self.assertEqual(code, 0)
            prepare.assert_not_called()
            self.assertFalse(pending)
            self.assertIn("Scanned IP is unavailable", error.getvalue())

    def test_smb_duplicate_results_hide_139_only_when_both_match(self) -> None:
        services = (
            DetectedService(139, "tcp", "netbios-ssn"),
            DetectedService(445, "tcp", "microsoft-ds"),
        )
        shares = "Sharename       Type      Comment\n---------       ----      -------\npublic          Disk\n"
        for status, second_details, hidden in (
            ("success", shares, True),
            ("success", shares.replace("public", "private"), False),
            ("error", "connection refused", False),
        ):
            with self.subTest(status=status, details=second_details), tempfile.TemporaryDirectory(
                dir=Path(__file__).parent
            ) as temp_dir:
                stdout, stderr = io.StringIO(), io.StringIO()
                checks = (
                    ServiceCheck("NETBIOS-SSN 139/tcp", "Listing", "success", shares),
                    ServiceCheck("MICROSOFT-DS 445/tcp", "Listing", status, second_details),
                )
                result = ScanResult("host", Path(temp_dir), (139, 445), (), (), (), services)
                with patch("scanpilot.cli.run_service_checks", return_value=checks):
                    _print_checks(result, 10, Console(file=stdout), Console(file=stderr), lambda *_: None)
                self.assertEqual("139/tcp" not in stdout.getvalue(), hidden)
                self.assertIn("445/tcp", stdout.getvalue() + stderr.getvalue())
                evidence = (Path(temp_dir) / "service-checks.txt").read_text(encoding="utf-8")
                self.assertIn("NETBIOS-SSN 139/tcp", evidence)
                self.assertIn("MICROSOFT-DS 445/tcp", evidence)

    def test_smb_139_is_visible_when_445_was_not_open(self) -> None:
        output = io.StringIO()
        shares = "Sharename       Type      Comment\n---------       ----      -------\npublic          Disk\n"
        checks = (
            ServiceCheck("NETBIOS-SSN 139/tcp", "Listing", "success", shares),
            ServiceCheck("MICROSOFT-DS 445/tcp", "Listing", "success", shares),
        )
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult("host", Path(temp_dir), (139,), (), (), (), (
                DetectedService(139, "tcp", "netbios-ssn"),
                DetectedService(445, "tcp", "microsoft-ds"),
            ))
            with patch("scanpilot.cli.run_service_checks", return_value=checks):
                _print_checks(result, 10, Console(file=output), Console(file=io.StringIO()), lambda *_: None)
        self.assertIn("139/tcp", output.getvalue())

    def test_fierce_prompts_once_per_target_and_preserves_output(self) -> None:
        output = io.StringIO()
        console = Console(file=output, force_terminal=True, width=160)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult(
                "dns.example.test", Path(temp_dir), (53,), (53,), (), (),
                (DetectedService(53, "tcp", "domain"), DetectedService(53, "udp", "domain")),
            )
            details = "NS: ns.example.test\nSOA: ns.example.test\nZone: success\n{'@': 'record'}"
            with (
                patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
                patch.object(console, "input", side_effect=["192.0.2.1", "example.test"]) as prompt,
                patch("scanpilot.cli.socket.getaddrinfo", return_value=[(2, 2, 17, "", ("192.0.2.53", 0))]),
                patch("scanpilot.cli._command_check", return_value=ServiceCheck(
                    "DNS", "Fierce enumeration", "success", details,
                )) as command,
            ):
                failures = _prompt_fierce([result], 120, console, Console(file=io.StringIO()))
            self.assertEqual(failures, 0)
            self.assertEqual(prompt.call_count, 2)
            command.assert_called_once_with(
                "DNS", "Fierce enumeration", "fierce",
                ["--domain", "example.test", "--dns-servers", "192.0.2.53"], 120,
            )
            self.assertIn(details, (Path(temp_dir) / "fierce-example.test.txt").read_text())
            self.assertIn("zone transfer success", output.getvalue())

    def test_fierce_suggests_certificate_name_and_allows_skipping_or_replacement(self) -> None:
        for answer, expected in (("", "friendzone.red"), ("-", None), ("other.test", "other.test")):
            with self.subTest(answer=answer), tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
                console = Console(file=io.StringIO(), force_terminal=True, width=160)
                result = ScanResult(
                    "192.0.2.53", Path(temp_dir), (53,), (), (), (),
                    (DetectedService(53, "tcp", "domain"),), ("friendzone.red", "www.friendzone.red"),
                )
                with (
                    patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
                    patch.object(console, "input", return_value=answer) as prompt,
                    patch("scanpilot.cli.socket.getaddrinfo", return_value=[(2, 2, 17, "", ("192.0.2.53", 0))]),
                    patch("scanpilot.cli._direct_axfr", return_value=((), 0)),
                    patch("scanpilot.cli._command_check", return_value=ServiceCheck(
                        "DNS", "Fierce enumeration", "success", "Zone: failure\nFound: www.example (192.0.2.1)",
                    )) as command,
                ):
                    failures = _prompt_fierce([result], 30, console, Console(file=io.StringIO()))
                self.assertEqual(failures, 0)
                self.assertIn("[friendzone.red]", str(prompt.call_args.args[0]))
                self.assertEqual(command.call_count, int(expected is not None))
                if expected:
                    self.assertEqual(command.call_args.args[3][1], expected)

    def test_fierce_prompt_has_blank_lines_before_and_after(self) -> None:
        output = io.StringIO()
        console = Console(file=output, force_terminal=True, no_color=True, width=200)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult(
                "192.0.2.53", Path(temp_dir), (53,), (), (), (),
                (DetectedService(53, "tcp", "domain"),), ("friendzone.red",),
            )

            def answer(prompt):
                console.print(prompt)
                return ""

            with (
                patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
                patch.object(console, "input", side_effect=answer),
                patch("scanpilot.cli.socket.getaddrinfo", return_value=[(2, 2, 17, "", ("192.0.2.53", 0))]),
                patch("scanpilot.cli._direct_axfr", return_value=((), 0)),
                patch("scanpilot.cli._command_check", return_value=ServiceCheck(
                    "DNS", "Fierce enumeration", "success", "Zone: success",
                )),
            ):
                self.assertEqual(_prompt_fierce([result], 30, console, Console(file=io.StringIO())), 0)
        text = output.getvalue()
        self.assertIn("(not verified DNS zones).\n\nDomain for Fierce", text)
        self.assertIn("(Enter to use, - to skip): \n\n[*] 192.0.2.53:", text)

    def test_fierce_skip_and_failure_paths(self) -> None:
        for mode in ("noninteractive", "declined", "nonstandard", "failure", "unrecognized"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
                output, error = io.StringIO(), io.StringIO()
                console = Console(file=output, force_terminal=mode != "noninteractive")
                port = 5353 if mode == "nonstandard" else 53
                result = ScanResult(
                    "192.0.2.53", Path(temp_dir), (port,), (), (), (),
                    (DetectedService(port, "tcp", "domain"),),
                )
                check = ServiceCheck(
                    "DNS", "Fierce enumeration", "error" if mode == "failure" else "success",
                    "fierce not found" if mode == "failure" else "unexpected output",
                )
                with (
                    patch("scanpilot.cli.sys.stdin.isatty", return_value=mode != "noninteractive"),
                    patch.object(console, "input", return_value="" if mode == "declined" else "example.test") as prompt,
                    patch("scanpilot.cli.socket.getaddrinfo", return_value=[(2, 2, 17, "", ("192.0.2.53", 0))]),
                    patch("scanpilot.cli._direct_axfr", return_value=((), 0)),
                    patch("scanpilot.cli._command_check", return_value=check) as command,
                ):
                    failures = _prompt_fierce([result], 30, console, Console(file=error))
                expected_failure = mode in {"failure", "unrecognized"}
                self.assertEqual(failures, int(expected_failure))
                self.assertEqual(command.call_count, int(expected_failure))
                self.assertEqual(prompt.call_count, int(mode not in {"noninteractive", "nonstandard"}))
                if expected_failure:
                    self.assertIn("--tcp", command.call_args.args[3])
                    self.assertTrue((Path(temp_dir) / "fierce-example.test.txt").is_file())
                    self.assertIn("[-]", error.getvalue())

    def test_interactive_progress_shows_nmap_phase_and_real_percentage(self) -> None:
        output = io.StringIO()
        console = Console(file=output, force_terminal=True, width=160)

        def fake_scan(*, target, directory, on_phase, on_progress, **kwargs):
            directory.mkdir(parents=True)
            on_phase("full TCP port scan")
            on_progress("Connect Scan", 37.5)
            on_phase("TCP service detection")
            return ScanResult(target, directory, (), (), ())

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.cli.Console", side_effect=[console, Console(file=io.StringIO())]),
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=fake_scan),
                patch("scanpilot.cli._prompt_ffuf", return_value=0),
                patch("scanpilot.cli._prompt_ftp_downloads", return_value=0),
            ):
                code = main(["192.0.2.10", "--output-dir", temp_dir])
        text = output.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("192.0.2.10: Full TCP port scan (Connect Scan)", text)
        self.assertIn("37.50%", text)
        self.assertIn("waiting for Nmap", text)
        self.assertNotIn("Targets processed", text)

    def test_interactive_progress_tracks_concurrent_targets_separately(self) -> None:
        output = io.StringIO()
        console = Console(file=output, force_terminal=True, width=160)
        barrier = threading.Barrier(2)

        def fake_scan(*, target, directory, on_phase, on_progress, **kwargs):
            directory.mkdir(parents=True)
            on_phase("full TCP port scan")
            barrier.wait(timeout=5)
            on_progress("Connect Scan", 25 if target.endswith(".10") else 75)
            return ScanResult(target, directory, (), (), ())

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            target_file = Path(temp_dir) / "targets.txt"
            target_file.write_text("192.0.2.10\n192.0.2.11\n", encoding="utf-8")
            with (
                patch("scanpilot.cli.Console", side_effect=[console, Console(file=io.StringIO())]),
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=fake_scan),
                patch("scanpilot.cli._prompt_ffuf", return_value=0),
                patch("scanpilot.cli._prompt_ftp_downloads", return_value=0),
            ):
                code = main(["-iL", str(target_file), "--jobs", "2", "--output-dir", temp_dir])
        text = output.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("Targets processed", text)
        self.assertIn("192.0.2.10: Full TCP port scan (Connect Scan)", text)
        self.assertIn("192.0.2.11: Full TCP port scan (Connect Scan)", text)
        self.assertIn("25.00%", text)
        self.assertIn("75.00%", text)

    def test_smb_inference_is_labelled_in_version_table_and_check_results(self) -> None:
        service = DetectedService(445, "tcp", "microsoft-ds", smb_host_evidence=True)
        output = io.StringIO()
        console = Console(file=output, width=200)
        _print_services("host", ServiceDetection(
            "tcp", (ServiceObservation(service, guessed=True),),
        ), console)
        self.assertIn("SMB host evidence; port unconfirmed", output.getvalue())
        from scanpilot.cli import _print_checks
        errors = io.StringIO()
        check = ServiceCheck("MICROSOFT-DS 445/tcp", "Listing", "error", "access denied")
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            result = ScanResult("host", Path(temp_dir), (445,), (), (), (), (service,))
            with patch("scanpilot.cli.run_service_checks", return_value=(check,)):
                failures = _print_checks(result, 10, console, Console(file=errors, width=200), lambda *_: None)
        self.assertEqual(failures, 1)
        self.assertIn("SMB host-script evidence; port unconfirmed", errors.getvalue())
        self.assertIn("access denied", errors.getvalue())

    def test_low_priority_windows_ports_are_hidden_with_evidence_note(self) -> None:
        output = io.StringIO()
        console = Console(file=output, width=150)
        services = (
            ServiceObservation(DetectedService(22, "tcp", "ssh"), "OpenSSH"),
            ServiceObservation(DetectedService(135, "tcp", "msrpc"), "Windows RPC"),
            ServiceObservation(DetectedService(139, "tcp", "netbios-ssn"), "Samba"),
            ServiceObservation(DetectedService(47001, "tcp", "http"), "HTTPAPI"),
            ServiceObservation(DetectedService(49664, "tcp", "msrpc"), "Windows RPC"),
        )
        _print_ports("host", PortDiscovery("tcp", services), console)
        _print_services("host", ServiceDetection("tcp", services), console)
        text = output.getvalue()
        self.assertIn("22/tcp", text)
        self.assertNotIn("135/tcp", text)
        self.assertNotIn("139/tcp", text)
        self.assertNotIn("47001/tcp", text)
        self.assertNotIn("49664/tcp", text)
        self.assertIn("4 low-priority ports omitted", text)
        self.assertIn("tcp-ports.nmap", text)
        self.assertIn("tcp-services.nmap", text)

    def test_port_111_is_hidden_from_tcp_and_udp_tables(self) -> None:
        for protocol in ("tcp", "udp"):
            with self.subTest(protocol=protocol):
                output = io.StringIO()
                console = Console(file=output, width=150)
                services = (
                    ServiceObservation(DetectedService(111, protocol, "rpcbind"), "RPC"),
                    ServiceObservation(DetectedService(2049, protocol, "nfs"), "NFS"),
                )
                _print_ports("host", PortDiscovery(protocol, services), console)
                _print_services("host", ServiceDetection(protocol, services), console)
                text = output.getvalue()
                self.assertNotIn(f"111/{protocol}", text)
                self.assertIn(f"2049/{protocol}", text)
                self.assertIn("1 low-priority ports omitted", text)
                self.assertIn(f"{protocol}-ports.nmap", text)
                self.assertIn(f"{protocol}-services.nmap", text)

    def test_port_111_is_hidden_when_ambiguous_or_missing_from_service_results(self) -> None:
        output = io.StringIO()
        console = Console(file=output, width=150)
        _print_ports("host", PortDiscovery("udp", (), (111, 2049)), console)
        _print_services("host", ServiceDetection("tcp", (), missing_ports=(111, 2049)), console)
        text = output.getvalue()
        self.assertNotIn("111/udp", text)
        self.assertNotIn("111/tcp", text)
        self.assertIn("2049/udp", text)
        self.assertIn("2049/tcp", text)
        self.assertIn("udp-ports.nmap", text)
        self.assertIn("tcp-services.nmap", text)

    def test_version_table_hides_ssh_host_keys_but_keeps_other_script_results(self) -> None:
        output = io.StringIO()
        detection = ServiceDetection("tcp", (ServiceObservation(
            DetectedService(22, "tcp", "ssh"), "OpenSSH 8.2p1 Ubuntu",
            (NmapScript("ssh-hostkey", "3072 fa:80:a9:b2 (RSA)"),
             NmapScript("ssh-auth-methods", "Supported authentication: publickey,password")),
        ),))
        _print_services("cap", detection, Console(file=output, width=150))
        text = output.getvalue()
        self.assertIn("OpenSSH 8.2p1 Ubuntu", text)
        self.assertIn("ssh-auth-methods", text)
        self.assertNotIn("ssh-hostkey", text)
        self.assertNotIn("fa:80:a9:b2", text)
        self.assertEqual(detection.services[0].scripts[0].output, "3072 fa:80:a9:b2 (RSA)")

    def test_version_table_summarizes_friendzone_script_output(self) -> None:
        output = io.StringIO()
        services = (
            ServiceObservation(
                DetectedService(53, "tcp", "domain"), "ISC BIND 9.11.3-1ubuntu1.2 Ubuntu Linux",
                (NmapScript("dns-nsid", "bind.version: 9.11.3-1ubuntu1.2-Ubuntu"),),
            ),
            ServiceObservation(
                DetectedService(443, "tcp", "http", tls=True), "Apache httpd 2.4.29 (Ubuntu)",
                (
                    NmapScript("http-server-header", "Apache/2.4.29 (Ubuntu)"),
                    NmapScript("tls-alpn", "\n  http/1.1"),
                    NmapScript("ssl-date", "TLS randomness does not represent time"),
                    NmapScript(
                        "ssl-cert",
                        "Subject: commonName=friendzone.red/organizationName=CODERED\n"
                        "Subject Alternative Name: DNS:friendzone.red, DNS:*.friendzone.red\n"
                        "Not valid before: 2018-10-05T21:02:30\n"
                        "Not valid after: 2018-11-04T21:02:30",
                    ),
                    NmapScript("http-title", "404 Not Found"),
                ),
            ),
        )
        scripts = (
            NmapScript("clock-skew", "mean: -8h15m58s, deviation: 1h09m16s, median: -7h35m59s"),
            NmapScript(
                "smb-security-mode",
                "account_used: guest\nauthentication_level: user\n"
                "challenge_response: supported\nmessage_signing: disabled (dangerous, but default)",
            ),
            NmapScript("smb2-security-mode", "3:1:1:\n  Message signing enabled but not required"),
            NmapScript("smb2-time", "date: 2026-12-19T11:44:22\nstart_date: N/A"),
            NmapScript("nbstat", "NetBIOS name: FRIENDZONE, NetBIOS user: <unknown>, NetBIOS MAC: <unknown> (unknown)"),
            NmapScript(
                "smb-os-discovery",
                "OS: Windows 6.1 (Samba 4.7.6-Ubuntu)\nComputer name: friendzone\n"
                "Domain name: \x00\nFQDN: friendzone\nSystem time: 2026-12-19T13:44:22+02:00",
            ),
        )
        _print_services("friendzone", ServiceDetection("tcp", services, scripts), Console(file=output, width=220))
        text = output.getvalue()
        for expected in (
            "ISC BIND 9.11.3", "Apache httpd 2.4.29", "CN: friendzone.red",
            "*.friendzone.red", "2018-10-05T21:02:30", "2018-11-04T21:02:30",
            "404 Not Found", "-8h15m58s", "1h09m16s", "Signing: disabled",
            "Message signing enabled but not required", "OS: Windows 6.1", "Computer name: friendzone",
            "NetBIOS name: FRIENDZONE",
            "tcp-services.nmap / .xml",
        ):
            self.assertIn(expected, text)
        for omitted in (
            "Script: dns-nsid", "Script: http-server-header", "Script: tls-alpn",
            "Script: ssl-date", "Script: smb2-time", "organizationName=CODERED",
            "challenge_response", "System time:", "median:", "NetBIOS user: <unknown>", "FQDN: friendzone",
        ):
            self.assertNotIn(omitted, text)
        self.assertIn("organizationName=CODERED", services[1].scripts[3].output)

    def test_version_table_keeps_nonduplicate_and_unrecognized_script_output(self) -> None:
        output = io.StringIO()
        service = ServiceObservation(
            DetectedService(443, "tcp", "http"), "nginx 1.24",
            (
                NmapScript("http-server-header", "Apache/2.4.29 (Ubuntu)"),
                NmapScript("dns-nsid", "bind.version: 9.11\nid.server: dns1"),
                NmapScript("tls-alpn", "h2\nhttp/1.1"),
                NmapScript("ssl-cert", "ERROR: Script execution failed"),
            ),
        )
        scripts = (
            NmapScript("clock-skew", "Unable to calculate skew"),
            NmapScript("smb2-time", "ERROR: Script execution failed"),
        )
        _print_services("host", ServiceDetection("tcp", (service,), scripts), Console(file=output, width=200))
        text = output.getvalue()
        for expected in (
            "Apache/2.4.29", "id.server: dns1", "h2 http/1.1",
            "ERROR: Script execution failed", "Unable to calculate skew",
            "Script: smb2-time",
        ):
            self.assertIn(expected, text)

    def test_long_certificate_keeps_validity_visible(self) -> None:
        output = io.StringIO()
        names = ", ".join(f"DNS:host{i}.example.test" for i in range(50))
        cert = NmapScript(
            "ssl-cert", f"Subject: commonName=example.test\nSubject Alternative Name: {names}\n"
            "Not valid before: 2020-01-01T00:00:00\nNot valid after: 2021-01-01T00:00:00",
        )
        service = ServiceObservation(DetectedService(443, "tcp", "http"), scripts=(cert,))
        _print_services("host", ServiceDetection("tcp", (service,)), Console(file=output, width=220))
        self.assertIn("2020-01-01T00:00:00", output.getvalue())
        self.assertIn("2021-01-01T00:00:00", output.getvalue())
        self.assertIn("host0.example.test", output.getvalue())

    def test_complete_output_has_no_duplicate_blank_lines(self) -> None:
        output = io.StringIO()
        console = Console(file=output, force_terminal=False, width=120)
        service = DetectedService(21, "tcp", "ftp")

        def fake_scan(*, target, directory, on_phase, on_ports, on_services, **kwargs):
            directory.mkdir(parents=True)
            on_phase("full TCP port scan")
            on_ports(PortDiscovery("tcp", (ServiceObservation(service, guessed=True),)))
            on_phase("TCP service detection")
            on_services(ServiceDetection("tcp", (ServiceObservation(service, "FTP server"),)))
            return ScanResult(target, directory, (21,), (), (), (), (service,))

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.cli.Console", side_effect=[console, Console(file=io.StringIO())]),
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=fake_scan),
                patch("scanpilot.cli.execute_service_check", return_value=ServiceCheck(
                    "FTP 21/tcp", "Checking FTP login", "negative", "Rejected",
                )),
            ):
                code = main(["192.0.2.10", "--check", "--output-dir", temp_dir])
        text = output.getvalue()
        self.assertEqual(code, 0)
        self.assertNotIn("\n\n\n", text)
        self.assertIn("[192.0.2.10 | Additional Service Checks]\n\n", text)
        self.assertIn("\n\n[*] 192.0.2.10: TCP service detection", text)

    def test_service_checks_and_followups_are_skipped_by_default(self) -> None:
        stdout = io.StringIO()

        def fake_scan(*, target, directory, **kwargs):
            directory.mkdir(parents=True)
            return ScanResult(target, directory, (), (), ())

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=fake_scan),
                patch("scanpilot.cli._run_check_stages") as checks,
                contextlib.redirect_stdout(stdout),
            ):
                code = main(["192.0.2.10", "--output-dir", temp_dir])

        self.assertEqual(code, 0)
        checks.assert_not_called()
        self.assertNotIn("Additional Service Checks", stdout.getvalue())

    def test_ftp_downloads_require_interactive_confirmation_and_save_result(self) -> None:
        login = ServiceCheck("FTP 21/tcp", "Login", "success", "accepted", username="ftp")
        for interactive, answer, expected in ((False, "y", 0), (True, "n", 0), (True, "y", 1)):
            with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
                result = ScanResult("192.0.2.10", Path(temp_dir), (21,), (), ())
                console = Console(file=io.StringIO(), force_terminal=interactive)
                with (
                    patch("scanpilot.cli.sys.stdin.isatty", return_value=interactive),
                    patch.object(console, "input", return_value=answer),
                    patch("scanpilot.cli._ftp_download", return_value=ServiceCheck(
                        "FTP download 21/tcp", "Downloading files", "error", "partial files retained",
                    )) as download,
                ):
                    failures = _prompt_ftp_downloads(
                        [(result, login)], 1200, console, Console(file=io.StringIO())
                    )
                self.assertEqual(download.call_count, expected)
                self.assertEqual(failures, expected)
                if expected:
                    download.assert_called_once_with(result.target, 21, "ftp", result.directory, 15)
                    self.assertIn("partial files retained", (result.directory / "service-checks.txt").read_text())

    def test_service_ffuf_and_ftp_followups_run_automatically(self) -> None:
        console = Console(file=io.StringIO(), force_terminal=True, no_color=True, width=200)
        errors = Console(file=io.StringIO(), width=200)
        initial = threading.Barrier(2, timeout=5)
        followups = threading.Barrier(2, timeout=5)
        login = ServiceCheck(
            "FTP 21/tcp", "Checking FTP login", "success", "accepted", username="anonymous",
        )
        listing = ServiceCheck("FTP listing 21/tcp", "Listing top-level entries", "success", "file.txt")
        download = ServiceCheck("FTP download 21/tcp", "Downloading files", "success", "downloaded")
        def check(item, timeout):
            if item.kind == "ftp-login":
                initial.wait()
                return login
            self.assertEqual(item.kind, "ftp-listing")
            followups.wait()
            return listing

        def ffuf(*_):
            initial.wait()
            return root / "ffuf-http-80.json"

        def ftp(*_):
            followups.wait()
            return download

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            root = Path(temp_dir)
            wordlist = root / "words"
            wordlist.write_text("test\n")
            result = ScanResult(
                "host", root, (21, 80), (), (), (WebService(80, "http"),),
                (DetectedService(21, "tcp", "ftp"),),
                displayed_services=(ServiceObservation(
                    DetectedService(21, "tcp", "ftp"),
                    scripts=(NmapScript("ftp-anon", "Anonymous FTP login allowed\nfile.txt"),),
                ),),
            )
            with (
                patch.object(console, "input", side_effect=AssertionError("unexpected prompt")),
                patch("scanpilot.cli.execute_service_check", side_effect=check),
                patch("scanpilot.cli._run_ffuf", side_effect=ffuf),
                patch("scanpilot.cli._ftp_download", side_effect=ftp),
                patch("scanpilot.cli._ffuf_results", return_value=[]),
                patch("scanpilot.cli._ffuf_request_errors", return_value=0),
            ):
                self.assertEqual(_run_check_stages([result], 30, 2, wordlist, console, errors), (0, 0, 0, 0))
            evidence = (root / "service-checks.txt").read_text()
            self.assertIn("file.txt", evidence)
            self.assertIn("downloaded", evidence)
            self.assertIn("Top-level listing:", console.file.getvalue())
            self.assertIn("file.txt", console.file.getvalue())

    def test_discovery_and_nmap_results_are_visible_before_service_checks(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        service = DetectedService(21, "tcp", "ftp")

        def fake_scan(*, target, directory, on_phase, on_ports, on_services, **kwargs):
            on_phase("full TCP port scan")
            on_ports(PortDiscovery("tcp", (ServiceObservation(service, guessed=True),)))
            on_phase("TCP service detection")
            on_services(ServiceDetection(
                "tcp",
                (ServiceObservation(service, "vsftpd 3.0", (NmapScript("ftp-anon", "login allowed\npub"),)),),
                (NmapScript("host-info", "Linux"),),
            ))
            directory.mkdir(parents=True)
            return ScanResult(target, directory, (21,), (), (), (), (service,))

        def fake_checks(item, timeout):
            current = stdout.getvalue()
            self.assertLess(current.index("[192.0.2.10 | TCP Open Ports]"), current.index("TCP service detection"))
            self.assertLess(current.index("TCP service detection"), current.index("vsftpd 3.0"))
            self.assertIn("Script: ftp-anon", current)
            self.assertIn("login allowed pub", current)
            self.assertIn("Script: host-info", current)
            self.assertIn("Linux", current)
            self.assertIn("unverified Nmap port-based hints", current)
            self.assertIn("21/tcp", current)
            self.assertIn("Port", current)
            self.assertIn("State", current)
            self.assertIn("Service", current)
            self.assertIn("\n\n[*] 192.0.2.10: TCP service detection", current)
            return ServiceCheck(item.label, item.action, "negative", "Login rejected")

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=fake_scan),
                patch("scanpilot.cli._approve", return_value=True),
                patch("scanpilot.cli.execute_service_check", side_effect=fake_checks),
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
            ):
                code = main(["192.0.2.10", "--check", "--output-dir", temp_dir])
        self.assertEqual(code, 0)
        self.assertEqual(stderr.getvalue(), "")

    def test_discovery_reports_ambiguous_ports_and_abbreviates_unsafe_script_output(self) -> None:
        output = io.StringIO()
        console = Console(file=output, width=500)
        _print_ports("host", PortDiscovery("udp", (), (161,)), console)
        _print_services("host", ServiceDetection(
            "tcp",
            (ServiceObservation(
                DetectedService(80, "tcp", "http"), "",
                (NmapScript("example", "A" * 250 + "\x1b[31m"),), guessed=True,
            ),),
            missing_ports=(443,),
        ), console)
        text = output.getvalue()
        self.assertIn("No confirmed open UDP ports", text)
        self.assertIn("161/udp", text)
        self.assertIn("open|filtered (ambiguous)", text)
        self.assertIn("http (port-based guess)", text)
        self.assertIn("A" * 37 + "...", text)
        self.assertNotIn("A" * 250, text)
        self.assertNotIn("\x1b", text)
        self.assertIn("443/tcp", text)
        self.assertIn("Not reported open in service scan", text)
        self.assertIn("Script output may be abbreviated", text)

    def test_help_shows_grouped_options_defaults_and_examples(self) -> None:
        help_text = _build_parser().format_help()
        for expected in (
            "Scan Options:", "Output And Tools:", "Examples:",
            "--targets-file", "--check", "--udp-top-ports", "--jobs", "--timeout", "--timing",
            "--output-dir", "--nmap", "--wordlist", "--version",
            "default: 100", "default: 1200", "scanpilot 192.0.2.10",
        ):
            self.assertIn(expected, help_text)
        self.assertNotIn("\x1b[", help_text)

    def test_help_does_not_change_target_validation(self) -> None:
        parser = _build_parser()
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
            parser.parse_args([])
        self.assertEqual(exc.exception.code, 2)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
            parser.parse_args(["192.0.2.10", "-iL", "targets.txt"])
        self.assertEqual(exc.exception.code, 2)

    def test_help_explains_scan_controls(self) -> None:
        help_text = " ".join(_build_parser().format_help().split())
        for expected in (
            "concurrent target scans or checks", "higher values increase load",
            "Run service checks and follow-ups automatically",
            "per Nmap command, not per target", "host discovery is capped at 30 seconds",
            "service checks at 15", "2 is slower, 3 is normal",
            "4 is faster and more aggressive", "timestamped run folder containing scan evidence",
        ):
            self.assertIn(expected, help_text)

    def test_discovery_results_are_shown_before_port_scan(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()

        def fake_scan(*, target, directory, on_phase, on_discovery, **kwargs):
            on_phase("host discovery")
            on_discovery(HostDiscovery(False))
            on_phase("full TCP port scan")
            on_discovery(HostDiscovery(True, "closed TCP ports", "tcp-scan"))
            return ScanResult(target, directory, (), (), ())

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=fake_scan),
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
            ):
                code = main(["192.0.2.10", "--output-dir", temp_dir])

        self.assertEqual(code, 0)
        self.assertIn("192.0.2.10: Host discovery", stdout.getvalue())
        self.assertIn("192.0.2.10: No discovery response; scanning with -Pn anyway", stderr.getvalue())
        self.assertIn("192.0.2.10: Full TCP port scan", stdout.getvalue())
        self.assertIn("192.0.2.10: TCP scan received a response (closed TCP ports)", stdout.getvalue())

    def test_discovery_failure_is_reported_and_scan_can_complete(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()

        def fake_scan(*, target, directory, on_discovery, **kwargs):
            on_discovery(HostDiscovery(False, "discovery timed out", error=True))
            return ScanResult(target, directory, (), (), ())

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=fake_scan),
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
            ):
                code = main(["192.0.2.10", "--output-dir", temp_dir])
        self.assertEqual(code, 1)
        self.assertIn("Host discovery failed: discovery timed out", stderr.getvalue())
        self.assertRegex(stderr.getvalue(), r"scanning with -Pn\s+anyway")
        self.assertIn("1 completed, 0 failed. Discovery errors: 1.", stdout.getvalue())

    def test_detected_services_render_and_save_check_results(self) -> None:
        stdout = io.StringIO()

        def fake_scan(*, target, directory, **kwargs):
            directory.mkdir(parents=True)
            return ScanResult(
                target, directory, (21, 22), (), (), (),
                (DetectedService(21, "tcp", "ftp"), DetectedService(22, "tcp", "ssh")),
            )

        ftp = ServiceCheck("FTP 21/tcp", "Checking anonymous login", "success", "Login accepted.")
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=fake_scan),
                patch("scanpilot.cli._approve", return_value=True),
                patch("scanpilot.service_checks._ftp_check", return_value=ftp),
                contextlib.redirect_stdout(stdout),
            ):
                code = main(["192.0.2.10", "--check", "--output-dir", temp_dir])
            evidence = next(Path(temp_dir).iterdir()) / "192.0.2.10" / "service-checks.txt"
            self.assertIn("Login accepted.", evidence.read_text(encoding="utf-8"))

        self.assertEqual(code, 0)
        self.assertIn(f"{'21/tcp':<11} {'ftp':<12} Login accepted.", stdout.getvalue())
        self.assertNotIn(f"{'22/tcp':<11} {'ssh':<12} Credentials required", stdout.getvalue())

    def test_service_check_errors_are_reported_without_marking_scan_failed(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()

        def fake_scan(*, target, directory, **kwargs):
            directory.mkdir(parents=True)
            return ScanResult(
                target, directory, (2049,), (), (), (),
                (DetectedService(2049, "tcp", "nfs"),),
            )

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=fake_scan),
                patch("scanpilot.cli._approve", return_value=True),
                patch(
                    "scanpilot.service_checks._command_check",
                    return_value=ServiceCheck("NFS", "Listing exports", "error", "showmount not found"),
                ),
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
            ):
                code = main(["192.0.2.10", "--check", "--output-dir", temp_dir])
            evidence = next(Path(temp_dir).iterdir()) / "192.0.2.10" / "service-checks.txt"
            self.assertIn("showmount not found", evidence.read_text(encoding="utf-8"))
        self.assertEqual(code, 1)
        self.assertIn("showmount not found", stderr.getvalue())
        self.assertIn("1 completed, 0 failed. Service check errors: 1.", stdout.getvalue())

    def test_run_directory_names_and_collision_handling(self) -> None:
        now = dt.datetime(2026, 12, 5, 15, 33, 19, 358201, tzinfo=dt.timezone.utc)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with patch("scanpilot.cli.dt.datetime") as clock:
                clock.now.return_value = now
                base = Path(temp_dir)
                first = _new_run_directory(base, "192.0.2.10")
                second = _new_run_directory(base, "192.0.2.10")
                third = _new_run_directory(base, "targets.txt")
                ipv6 = _new_run_directory(base, "2001:db8::1")

            self.assertEqual(first.name, "192.0.2.10_20261205-153319")
            self.assertEqual(second.name, "192.0.2.10_20261205-153319_2")
            self.assertEqual(third.name, "targets.txt_20261205-153319")
            self.assertEqual(ipv6.name, "2001_db8__1_20261205-153319")
            self.assertTrue(all(path.is_dir() for path in (first, second, third, ipv6)))

    def test_redirected_output_shows_phase_results_and_summary(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()

        def fake_scan(*, target, directory, on_phase, **kwargs):
            on_phase("full TCP port scan")
            return ScanResult(target, directory, (22,), (), ())

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=fake_scan),
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
            ):
                code = main(["192.0.2.10", "--output-dir", temp_dir])
            run_directories = [
                path.name for path in Path(temp_dir).iterdir() if path.is_dir()
            ]

        self.assertEqual(code, 0)
        self.assertRegex(run_directories[0], r"^192\.0\.2\.10_\d{8}-\d{6}$")
        self.assertIn("192.0.2.10: Full TCP port scan", stdout.getvalue())
        self.assertNotIn("Additional Service Checks", stdout.getvalue())
        self.assertIn("1 completed, 0 failed", stdout.getvalue())
        self.assertTrue(stdout.getvalue().startswith(f"ScanPilot {__version__}\n\n[Scan Configuration]"))
        self.assertIn("[Scan Configuration]\n\n[*] 1 target(s)", stdout.getvalue())
        self.assertRegex(
            stdout.getvalue(), r"Evidence directory:[\s\S]*?\[Scan Progress\]\n\n\[\*\] 192\.0\.2\.10:"
        )
        self.assertIn("[*] Evidence:", stdout.getvalue())
        self.assertNotIn("[192.0.2.10]", stdout.getvalue())
        self.assertIn("[Scan Summary]\n\n[+] Finished:", stdout.getvalue())
        self.assertEqual(stderr.getvalue(), "")

    def test_udp_warning_follows_heading(self) -> None:
        output = io.StringIO()

        def fake_scan(*, target, directory, on_phase, **kwargs):
            for phase in (
                "full TCP port scan",
                "TCP service detection",
                "top 100 UDP port scan",
                "UDP service detection",
            ):
                on_phase(phase)
            return ScanResult(target, directory, (), (), ())

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.cli.os") as platform,
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=fake_scan),
                contextlib.redirect_stdout(output),
                contextlib.redirect_stderr(output),
            ):
                platform.name = "posix"
                code = main(["192.0.2.10", "--udp", "--output-dir", temp_dir])

        self.assertEqual(code, 0)
        self.assertTrue(
            output.getvalue().startswith(
                f"ScanPilot {__version__}\n\n[!] UDP scanning may require"
            )
        )
        self.assertRegex(output.getvalue(), r"scanpilot\.log\.[\s\S]*\[Scan Configuration\]\n\n\[\*\] 1 target\(s\)")
        for phase in (
            "Full TCP port scan",
            "TCP service detection",
            "Top 100 UDP port scan",
            "UDP service detection",
        ):
            self.assertIn(f"192.0.2.10: {phase}", output.getvalue())

    def test_failure_is_reported_on_stderr_and_returns_nonzero(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=ScanError("test failure")),
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
            ):
                code = main(["192.0.2.10", "--output-dir", temp_dir])

        self.assertEqual(code, 1)
        self.assertIn("192.0.2.10: test failure", stderr.getvalue())
        self.assertIn("0 completed, 1 failed", stdout.getvalue())

    def test_multiple_targets_show_their_own_phases(self) -> None:
        stdout = io.StringIO()

        def fake_scan(*, target, directory, on_phase, on_discovery, **kwargs):
            on_discovery(HostDiscovery(True, "syn-ack"))
            on_phase("full TCP port scan")
            return ScanResult(target, directory, (), (), ())

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            target_file = Path(temp_dir) / "targets.txt"
            target_file.write_text("192.0.2.10\n192.0.2.11\n", encoding="utf-8")
            with (
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=fake_scan),
                contextlib.redirect_stdout(stdout),
            ):
                code = main(["-iL", str(target_file), "--jobs", "2", "--output-dir", temp_dir])
            run_directories = [
                path.name for path in Path(temp_dir).iterdir() if path.is_dir()
            ]

        self.assertEqual(code, 0)
        self.assertRegex(run_directories[0], r"^targets\.txt_\d{8}-\d{6}$")
        self.assertIn("192.0.2.10: Full TCP port scan", stdout.getvalue())
        self.assertIn("192.0.2.11: Full TCP port scan", stdout.getvalue())
        self.assertIn("192.0.2.10: Host discovery reports responsive (syn-ack)", stdout.getvalue())
        self.assertIn("192.0.2.11: Host discovery reports responsive (syn-ack)", stdout.getvalue())
        self.assertIn("2 completed, 0 failed", stdout.getvalue())

    def test_interactive_terminal_renders_target_progress(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        console = Console(file=stdout, force_terminal=True, width=120)
        errors = Console(file=stderr, force_terminal=False)

        def fake_scan(*, target, directory, on_phase, **kwargs):
            on_phase("full TCP port scan")
            return ScanResult(target, directory, (), (), ())

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.cli.Console", side_effect=[console, errors]),
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=fake_scan),
            ):
                code = main(["192.0.2.10", "--output-dir", temp_dir])

        self.assertEqual(code, 0)
        self.assertIn("waiting for Nmap", stdout.getvalue())
        self.assertIn("192.0.2.10: Full TCP port scan", stdout.getvalue())
        self.assertEqual(stderr.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
