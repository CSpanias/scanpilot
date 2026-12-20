import tempfile
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from scanpilot.scanner import (
    DetectedService,
    HostDiscovery,
    ScanError,
    WebService,
    _no_dns_args,
    _certificate_domains,
    _read_host_discovery,
    _read_ports,
    _read_observations,
    _read_scanned_address,
    _read_services,
    _run_nmap,
    _tcp_response_reason,
    _web_services,
    load_saved_scan,
    scan_target,
    target_directory_name,
)


class NmapXmlTests(unittest.TestCase):
    def test_saved_scan_retains_script_observations_independent_of_display(self) -> None:
        from scanpilot.service_checks import execute_service_check, plan_service_checks

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            directory = Path(temp_dir)
            (directory / "tcp-ports.xml").write_text(
                '<nmaprun args="nmap remote"><scaninfo protocol="tcp" numservices="65535"/>'
                '<host><ports><port protocol="tcp" portid="21"><state state="open"/>'
                '</port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>',
                encoding="utf-8",
            )
            (directory / "tcp-services.xml").write_text(
                '<nmaprun args="nmap -sC -sV remote"><scaninfo protocol="tcp" numservices="1" services="21"/>'
                '<host><ports><port protocol="tcp" portid="21"><state state="open"/>'
                '<service name="ftp" method="probed"/><script id="ftp-anon" '
                'output="Anonymous FTP login allowed (FTP code 230)&#10;file"/>'
                '</port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>',
                encoding="utf-8",
            )
            result = load_saved_scan("remote", directory, False, 100)
            self.assertEqual(result.displayed_services, ())
            self.assertEqual(result.observations[0].scripts[0].output,
                             "Anonymous FTP login allowed (FTP code 230)\nfile")
            with patch("scanpilot.service_checks.ftplib.FTP") as client:
                check = execute_service_check(plan_service_checks(result)[0], 5)
            client.assert_not_called()
            self.assertEqual(check.username, "anonymous")

    def test_scan_retains_service_observations_without_display_callback(self) -> None:
        def fake_nmap(**kwargs):
            output = kwargs["output_base"]
            if output.name == "host-discovery":
                xml = '<nmaprun><runstats><hosts up="0" down="1" total="1"/></runstats></nmaprun>'
            else:
                script = ('<script id="ftp-anon" output="Anonymous FTP login allowed '
                          '(FTP code 230)&#10;file"/>') if output.name == "tcp-services" else ""
                xml = ('<nmaprun><host><ports><port protocol="tcp" portid="21">'
                       '<state state="open"/><service name="ftp" method="probed"/>'
                       f'{script}</port></ports></host></nmaprun>')
            output.with_suffix(".xml").write_text(xml, encoding="utf-8")

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (patch("scanpilot.scanner.shutil.which", return_value="nmap"),
                  patch("scanpilot.scanner._run_nmap", side_effect=fake_nmap)):
                result = scan_target(target="remote", directory=Path(temp_dir) / "target",
                                     timing=3, timeout=60, udp=False, udp_top_ports=100)
        self.assertEqual(result.displayed_services, ())
        self.assertEqual(result.observations[0].scripts[0].name, "ftp-anon")

    def test_reads_actual_scanned_ip_from_nmap_host(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            path = Path(temp_dir) / "tcp-ports.xml"
            path.write_text(
                '<nmaprun><host><address addr="00:11:22:33:44:55" addrtype="mac"/>'
                '<address addr="10.129.1.107" addrtype="ipv4"/></host></nmaprun>', encoding="utf-8"
            )
            self.assertEqual(_read_scanned_address(path), "10.129.1.107")
            path.write_text('<nmaprun><host/></nmaprun>', encoding="utf-8")
            self.assertIsNone(_read_scanned_address(path))
            path.write_text('<nmaprun><host><address addr="bad" addrtype="ipv4"/></host></nmaprun>', encoding="utf-8")
            with self.assertRaises(ScanError):
                _read_scanned_address(path)

    def test_extracts_only_valid_dns_certificate_hints(self) -> None:
        xml = """<nmaprun><host><ports>
          <port protocol="tcp" portid="443"><script id="ssl-cert"
            output="Subject: commonName=friendzone.red/organizationName=CODERED&#10;Subject Alternative Name: DNS:*.dev.friendzone.red, DNS:friendzone.red, DNS:192.0.2.1, DNS:bad..name"/>
          <script id="other" output="commonName=unrelated.test"/></port>
        </ports></host></nmaprun>"""
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            path = Path(temp_dir) / "tcp-services.xml"
            path.write_text(xml, encoding="utf-8")
            self.assertEqual(_certificate_domains(path), ("friendzone.red", "dev.friendzone.red"))

    def test_reads_responsive_and_unresponsive_host_discovery(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            xml_path = Path(temp_dir) / "host-discovery.xml"
            xml_path.write_text(
                '<nmaprun><host><status state="up" reason="syn-ack"/></host>'
                '<runstats><hosts up="1" down="0" total="1"/></runstats></nmaprun>',
                encoding="utf-8",
            )
            self.assertEqual(_read_host_discovery(xml_path), HostDiscovery(True, "syn-ack"))
            xml_path.write_text(
                '<nmaprun><runstats><hosts up="0" down="1" total="1"/></runstats></nmaprun>',
                encoding="utf-8",
            )
            self.assertEqual(_read_host_discovery(xml_path), HostDiscovery(False))

    def test_missing_and_inconsistent_discovery_results_are_errors(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            xml_path = Path(temp_dir) / "host-discovery.xml"
            for xml in (
                "<nmaprun/>",
                '<nmaprun><runstats><hosts up="0" down="0" total="0"/></runstats></nmaprun>',
                '<nmaprun><runstats><hosts up="1" down="0" total="1"/></runstats></nmaprun>',
            ):
                xml_path.write_text(xml, encoding="utf-8")
                with self.assertRaises(ScanError):
                    _read_host_discovery(xml_path)

    def test_tcp_scan_response_includes_open_and_closed_ports(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            xml_path = Path(temp_dir) / "tcp-ports.xml"
            xml_path.write_text(
                '<nmaprun><host><ports><extraports state="closed" count="65535"/>'
                '</ports></host></nmaprun>', encoding="utf-8"
            )
            self.assertEqual(_tcp_response_reason(xml_path, (22,)), "TCP port 22 open")
            self.assertEqual(_tcp_response_reason(xml_path, ()), "closed TCP ports")
            xml_path.write_text(
                '<nmaprun><host><ports><extraports state="filtered" count="65535"/>'
                '</ports></host></nmaprun>', encoding="utf-8"
            )
            self.assertIsNone(_tcp_response_reason(xml_path, ()))

    def test_extracts_open_and_ambiguous_ports(self) -> None:
        xml = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <ports>
      <port protocol="udp" portid="53"><state state="open"/></port>
      <port protocol="udp" portid="161"><state state="open|filtered"/></port>
      <port protocol="udp" portid="500"><state state="closed"/></port>
      <port protocol="tcp" portid="80"><state state="open"/></port>
    </ports>
  </host>
</nmaprun>"""
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            xml_path = Path(temp_dir) / "nmap.xml"
            xml_path.write_text(xml, encoding="utf-8")
            self.assertEqual(_read_ports(xml_path, "udp"), ((53,), (161,)))
            self.assertEqual(_read_ports(xml_path, "tcp"), ((80,), ()))

    def test_invalid_xml_is_reported(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            xml_path = Path(temp_dir) / "nmap.xml"
            xml_path.write_text("<nmaprun>", encoding="utf-8")
            with self.assertRaises(ScanError):
                _read_ports(xml_path, "tcp")

    def test_detects_http_and_https_from_open_tcp_services(self) -> None:
        xml = """<nmaprun><host><ports>
          <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
          <port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl"/></port>
          <port protocol="tcp" portid="8443"><state state="open"/><service name="https-alt"/></port>
          <port protocol="tcp" portid="8080"><state state="closed"/><service name="http"/></port>
          <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
          <port protocol="tcp" portid="8000"><state state="open"/><service name="http" method="table"/></port>
          <port protocol="tcp" portid="9000"><state state="open"/></port>
          <port protocol="udp" portid="8081"><state state="open"/><service name="http"/></port>
        </ports></host></nmaprun>"""
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            xml_path = Path(temp_dir) / "services.xml"
            xml_path.write_text(xml, encoding="utf-8")
            services = _read_services(xml_path, "tcp")
            self.assertEqual(
                _web_services(services),
                (WebService(80, "http"), WebService(443, "https"), WebService(8443, "https")),
            )
            self.assertIn(DetectedService(22, "tcp", "ssh"), services)
            self.assertNotIn(DetectedService(8080, "tcp", "http"), services)
            self.assertIn(DetectedService(8000, "tcp", "unknown"), services)
            self.assertIn(DetectedService(9000, "tcp", "unknown"), services)
            self.assertEqual(
                _read_services(xml_path, "udp"),
                (DetectedService(8081, "udp", "http"),),
            )

    def test_reads_version_and_script_output_without_treating_closed_ports_as_open(self) -> None:
        xml = """<nmaprun><host><ports>
          <port protocol="tcp" portid="21"><state state="open"/>
            <service name="ftp" product="vsftpd" version="3.0" extrainfo="Unix"/>
            <script id="ftp-anon" output="Anonymous FTP login allowed&#10;Files: pub"/>
          </port>
          <port protocol="tcp" portid="22"><state state="open"/>
            <service name="ssh" method="table"/></port>
          <port protocol="tcp" portid="23"><state state="closed"/><service name="telnet"/></port>
          </ports><hostscript><script id="smb-os-discovery" output="OS: Linux"/></hostscript>
        </host></nmaprun>"""
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            path = Path(temp_dir) / "services.xml"
            path.write_text(xml, encoding="utf-8")
            observations, host_scripts = _read_observations(path, "tcp")
        self.assertEqual([item.service.port for item in observations], [21, 22])
        self.assertEqual(observations[0].version, "vsftpd 3.0 Unix")
        self.assertEqual(observations[0].scripts[0].name, "ftp-anon")
        self.assertIn("Files: pub", observations[0].scripts[0].output)
        self.assertTrue(observations[1].guessed)
        self.assertEqual(host_scripts[0].name, "smb-os-discovery")

    def test_smb_host_evidence_supports_table_guessed_open_445_only(self) -> None:
        smb_time = '<script id="smb2-time"><elem key="date">2026-12-13T12:07:40</elem></script>'
        smb_security = (
            '<script id="smb2-security-mode"><table key="3:1:1">'
            '<elem>Message signing enabled but not required</elem></table></script>'
        )
        cases = (
            ("open", "microsoft-ds", "table", smb_time, True),
            ("open", "microsoft-ds", "table", smb_security, True),
            ("open", "microsoft-ds", "table", '<script id="smb2-time" output="ERROR"/>', False),
            ("open", "microsoft-ds", "table", '<script id="smb2-time"><elem key="date">ERROR</elem></script>', False),
            ("open", "microsoft-ds", "table", '<script id="smb2-security-mode" output="ERROR"/>', False),
            ("open", "microsoft-ds", "table", "", False),
            ("open", "http", "probed", smb_time, False),
            ("closed", "microsoft-ds", "table", smb_time, False),
        )
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            path = Path(temp_dir) / "services.xml"
            for state, name, method, script, expected in cases:
                with self.subTest(state=state, name=name, script=script):
                    path.write_text(
                        f'<nmaprun><host><ports><port protocol="tcp" portid="445">'
                        f'<state state="{state}"/><service name="{name}" method="{method}"/>'
                        f'</port></ports><hostscript>{script}</hostscript></host></nmaprun>',
                        encoding="utf-8",
                    )
                    services = _read_services(path, "tcp")
                    self.assertEqual(any(item.smb_host_evidence for item in services), expected)
                    if expected:
                        self.assertEqual(services[0].name, "microsoft-ds")
                    elif state == "open" and method == "table":
                        self.assertEqual(services[0].name, "microsoft-ds")
                        self.assertTrue(services[0].port_guess)
                    elif state == "open":
                        self.assertEqual(services[0].name, "http")

    def test_ftp_script_evidence_requires_success_and_does_not_override_probed_services(self) -> None:
        cases = (
            ("open", "ftp", "table", "Anonymous FTP login allowed (FTP code 230)", True),
            ("open", "ftp", "table", "Anonymous FTP login denied", False),
            ("open", "http", "probed", "Anonymous FTP login allowed", False),
            ("closed", "ftp", "table", "Anonymous FTP login allowed", False),
        )
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            path = Path(temp_dir) / "services.xml"
            for state, name, method, output, expected in cases:
                with self.subTest(state=state, name=name, output=output):
                    path.write_text(
                        f'<nmaprun><host><ports><port protocol="tcp" portid="21">'
                        f'<state state="{state}"/><service name="{name}" method="{method}"/>'
                        f'<script id="ftp-anon" output="{output}"/>'
                        '</port></ports></host></nmaprun>', encoding="utf-8",
                    )
                    services = _read_services(path, "tcp")
                    self.assertEqual(any(service.ftp_script_evidence for service in services), expected)
                    if expected:
                        self.assertEqual(services[0].name, "ftp")
                    elif state == "open" and method == "table":
                        self.assertEqual(services[0].name, "ftp")
                        self.assertTrue(services[0].port_guess)
                    elif state == "open":
                        self.assertEqual(services[0].name, "http")

    def test_standard_port_hints_respect_protocol_state_and_probed_services(self) -> None:
        cases = (
            ("tcp", 21, "ftp"), ("tcp", 53, "domain"), ("udp", 53, "domain"),
            ("tcp", 80, "http"), ("tcp", 111, "rpcbind"), ("udp", 111, "rpcbind"),
            ("tcp", 139, "netbios-ssn"), ("tcp", 443, "https"),
            ("tcp", 445, "microsoft-ds"), ("tcp", 2049, "nfs"),
            ("udp", 2049, "nfs"), ("tcp", 6379, "redis"),
            ("tcp", 8008, "http"), ("tcp", 8080, "http"), ("tcp", 8443, "https"),
        )
        ports = "".join(
            f'<port protocol="{proto}" portid="{port}"><state state="open"/>'
            '<service name="unknown" method="table"/></port>'
            for proto, port, _ in cases
        )
        ports += (
            '<port protocol="udp" portid="445"><state state="open"/></port>'
            '<port protocol="tcp" portid="9999"><state state="open"/></port>'
            '<port protocol="tcp" portid="80"><state state="closed"/></port>'
        )
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            path = Path(temp_dir) / "services.xml"
            path.write_text(f"<nmaprun><host><ports>{ports}</ports></host></nmaprun>", encoding="utf-8")
            services = _read_services(path, "tcp") + _read_services(path, "udp")
            for proto, port, name in cases:
                service = next(item for item in services if item.protocol == proto and item.port == port)
                self.assertEqual(service.name, name)
                self.assertTrue(service.port_guess)
                self.assertEqual(service.tls, port in {443, 8443})
            self.assertEqual(next(item for item in services if item.port == 9999).name, "unknown")
            self.assertEqual(next(item for item in services if item.protocol == "udp" and item.port == 445).name, "unknown")
            self.assertEqual(_web_services(services), ())
            path.write_text(
                '<nmaprun><host><ports><port protocol="tcp" portid="445">'
                '<state state="open"/><service name="http" method="probed"/>'
                '</port></ports></host></nmaprun>', encoding="utf-8",
            )
            self.assertEqual(_read_services(path, "tcp"), (DetectedService(445, "tcp", "http"),))

    def test_target_folder_name_is_safe(self) -> None:
        self.assertEqual(target_directory_name("2001:db8::1"), "2001_db8__1")

    def test_dns_lookup_is_disabled_only_for_ip_targets(self) -> None:
        self.assertEqual(_no_dns_args("192.0.2.10"), ["-n"])
        self.assertEqual(_no_dns_args("app.example.test"), [])


class ScanWorkflowTests(unittest.TestCase):
    def test_progress_is_read_from_a_running_subprocess(self) -> None:
        updates = []
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            _run_nmap(
                nmap=sys.executable,
                args=["-u", "-c",
                      "import time; print('Connect Scan Timing: About 25.00% done', flush=True); time.sleep(0.8)"],
                target="192.0.2.10", output_base=Path(temp_dir) / "scan", timeout=5,
                log_path=Path(temp_dir) / "scanpilot.log", phase="scan", on_phase=None,
                on_progress=lambda stage, percent: updates.append((stage, percent, time.monotonic())),
            )
            finished = time.monotonic()
        self.assertEqual([(stage, value) for stage, value, _ in updates], [("Connect Scan", 25.0)])
        self.assertGreater(finished - updates[0][2], 0.1)

    def test_nmap_progress_streams_before_process_exits_and_keeps_log(self) -> None:
        updates = []
        received = threading.Event()

        def fake_nmap(command, *, stdout, **kwargs):
            self.assertIn("--stats-every", command)
            stdout.write("Connect Scan Timing: About 0.50% done\n")
            stdout.flush()
            self.assertTrue(received.wait(3), "progress was not delivered while Nmap was running")
            stdout.write(
                "Connect Scan Timing: About 37.25% done; ETC: 12:00\n"
                "Connect Scan Timing: About 101.00% done\n"
                "not a timing line\n"
            )
            stdout.flush()
            return subprocess.CompletedProcess(command, 0)

        def progress(stage, percent):
            updates.append((stage, percent))
            received.set()

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            log = Path(temp_dir) / "scanpilot.log"
            with patch("scanpilot.scanner.subprocess.run", side_effect=fake_nmap):
                _run_nmap(
                    nmap="nmap", args=["-sT"], target="192.0.2.10",
                    output_base=Path(temp_dir) / "tcp-ports", timeout=10,
                    log_path=log, phase="full TCP port scan", on_phase=None, on_progress=progress,
                )
            self.assertIn("37.25% done", log.read_text(encoding="utf-8"))
        self.assertEqual(updates, [("Connect Scan", 0.5), ("Connect Scan", 37.25)])

    def test_nmap_progress_monitor_stops_on_timeout(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.scanner.subprocess.run", side_effect=subprocess.TimeoutExpired("nmap", 1)),
                self.assertRaisesRegex(ScanError, "timed out"),
            ):
                _run_nmap(
                    nmap="nmap", args=[], target="192.0.2.10",
                    output_base=Path(temp_dir) / "scan", timeout=1,
                    log_path=Path(temp_dir) / "scanpilot.log", phase="scan", on_phase=None,
                    on_progress=lambda *_: None,
                )

    def test_port_hints_reach_tcp_and_udp_version_callbacks(self) -> None:
        detections = []

        def fake_nmap(command, **_kwargs):
            output = Path(command[command.index("-oA") + 1])
            if "-sn" in command:
                xml = '<nmaprun><runstats><hosts up="0" down="1" total="1"/></runstats></nmaprun>'
            else:
                proto, port = ("udp", 53) if "-sU" in command else ("tcp", 445)
                xml = (
                    f'<nmaprun><host><ports><port protocol="{proto}" portid="{port}">'
                    '<state state="open"/><service name="unknown" method="table"/>'
                    '</port></ports></host></nmaprun>'
                )
            output.with_suffix(".xml").write_text(xml, encoding="utf-8")
            return subprocess.CompletedProcess(command, 0)

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.scanner.shutil.which", return_value="nmap"),
                patch("scanpilot.scanner.subprocess.run", side_effect=fake_nmap),
            ):
                result = scan_target(
                    target="192.0.2.10", directory=Path(temp_dir) / "target",
                    timing=3, timeout=60, udp=True, udp_top_ports=100,
                    on_services=detections.append,
                )
        self.assertEqual(
            result.services,
            (DetectedService(445, "tcp", "microsoft-ds", port_guess=True),
             DetectedService(53, "udp", "domain", port_guess=True)),
        )
        self.assertEqual([item.services[0].service for item in detections], list(result.services))
        self.assertEqual(result.displayed_services, tuple(item.services[0] for item in detections))

    def test_smb_host_evidence_reaches_results_and_version_callback(self) -> None:
        detections = []

        def fake_nmap(command, **_kwargs):
            output = Path(command[command.index("-oA") + 1])
            if "-sn" in command:
                xml = '<nmaprun><runstats><hosts up="0" down="1" total="1"/></runstats></nmaprun>'
            else:
                hostscript = (
                    '<hostscript><script id="smb2-time">'
                    '<elem key="date">2026-12-13T12:07:40</elem>'
                    '</script></hostscript>' if "-sC" in command else ""
                )
                xml = (
                    '<nmaprun><host><ports><port protocol="tcp" portid="445">'
                    '<state state="open"/><service name="microsoft-ds" method="table"/>'
                    f'</port></ports>{hostscript}</host></nmaprun>'
                )
            output.with_suffix(".xml").write_text(xml, encoding="utf-8")
            return subprocess.CompletedProcess(command, 0)

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.scanner.shutil.which", return_value="nmap"),
                patch("scanpilot.scanner.subprocess.run", side_effect=fake_nmap),
            ):
                result = scan_target(
                    target="192.0.2.10", directory=Path(temp_dir) / "target",
                    timing=3, timeout=60, udp=False, udp_top_ports=100,
                    on_services=detections.append,
                )
        self.assertEqual(result.services, (
            DetectedService(445, "tcp", "microsoft-ds", smb_host_evidence=True),
        ))
        self.assertTrue(detections[0].services[0].service.smb_host_evidence)
        self.assertEqual(detections[0].host_scripts[0].name, "smb2-time")

    def test_ports_are_reported_even_if_service_detection_fails(self) -> None:
        reports = []

        def fake_nmap(command, **_kwargs):
            output = Path(command[command.index("-oA") + 1])
            if "-sn" in command:
                xml = '<nmaprun><runstats><hosts up="0" down="1" total="1"/></runstats></nmaprun>'
            elif "-p-" in command:
                xml = (
                    '<nmaprun><host><ports><port protocol="tcp" portid="21">'
                    '<state state="open"/><service name="ftp" method="table"/>'
                    '</port></ports></host></nmaprun>'
                )
            else:
                return type("Completed", (), {"returncode": 1})()
            output.with_suffix(".xml").write_text(xml, encoding="utf-8")
            return type("Completed", (), {"returncode": 0})()

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.scanner.shutil.which", return_value="nmap"),
                patch("scanpilot.scanner.subprocess.run", side_effect=fake_nmap),
                self.assertRaises(ScanError),
            ):
                scan_target(
                    target="192.0.2.10", directory=Path(temp_dir) / "target",
                    timing=3, timeout=60, udp=False, udp_top_ports=100,
                    on_ports=reports.append,
                )
        self.assertEqual(reports[0].services[0].service.port, 21)
        self.assertEqual(reports[0].services[0].service.name, "ftp")

    def test_scans_only_confirmed_open_ports_in_followups(self) -> None:
        commands: list[list[str]] = []
        phases: list[str] = []
        discoveries: list[HostDiscovery] = []
        events = []

        def fake_nmap(command: list[str], **_kwargs: object):
            commands.append(command)
            output_base = Path(command[command.index("-oA") + 1])
            if "-sn" in command:
                xml = (
                    '<nmaprun><host><status state="up" reason="syn-ack"/></host>'
                    '<runstats><hosts up="1" down="0" total="1"/></runstats></nmaprun>'
                )
            elif "-p-" in command:
                xml = (
                    '<nmaprun><host><ports>'
                    '<port protocol="tcp" portid="22"><state state="open"/>'
                    '<service name="ssh" method="table"/></port>'
                    '<port protocol="tcp" portid="80"><state state="open"/></port>'
                    '</ports></host></nmaprun>'
                )
            elif "--top-ports" in command:
                xml = (
                    '<nmaprun><host><ports>'
                    '<port protocol="udp" portid="53"><state state="open"/></port>'
                    '<port protocol="udp" portid="161"><state state="open|filtered"/></port>'
                    '</ports></host></nmaprun>'
                )
            elif "-sC" in command and "-sU" not in command:
                xml = (
                    '<nmaprun><host><ports>'
                    '<port protocol="tcp" portid="22"><state state="open"/>'
                    '<service name="ssh"/></port>'
                    '<port protocol="tcp" portid="80"><state state="open"/>'
                    '<service name="http"/></port>'
                    '</ports></host></nmaprun>'
                )
            elif "-sC" in command and "-sU" in command:
                xml = (
                    '<nmaprun><host><ports>'
                    '<port protocol="udp" portid="53"><state state="open"/>'
                    '<service name="domain"/></port>'
                    '</ports></host></nmaprun>'
                )
            else:
                xml = "<nmaprun/>"
            output_base.with_suffix(".xml").write_text(xml, encoding="utf-8")

            class Completed:
                returncode = 0

            return Completed()

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.scanner.shutil.which", return_value="nmap"),
                patch("scanpilot.scanner.subprocess.run", side_effect=fake_nmap),
            ):
                result = scan_target(
                    target="192.0.2.10",
                    directory=Path(temp_dir) / "target",
                    timing=3,
                    timeout=60,
                    udp=True,
                    udp_top_ports=100,
                    on_phase=lambda phase: (phases.append(phase), events.append(phase)),
                    on_discovery=discoveries.append,
                    on_ports=lambda result: events.append(result),
                    on_services=lambda result: events.append(result),
                )

        self.assertEqual(result.tcp_open, (22, 80))
        self.assertEqual(result.udp_open, (53,))
        self.assertEqual(result.udp_ambiguous, (161,))
        self.assertEqual(result.web_services, (WebService(80, "http"),))
        self.assertEqual(
            result.services,
            (
                DetectedService(22, "tcp", "ssh"),
                DetectedService(80, "tcp", "http"),
                DetectedService(53, "udp", "domain"),
            ),
        )
        self.assertEqual(len(commands), 5)
        self.assertEqual(discoveries, [HostDiscovery(True, "syn-ack")])
        self.assertIn("-sn", commands[0])
        self.assertNotIn("-Pn", commands[0])
        self.assertIn("-Pn", commands[1])
        self.assertEqual(
            phases,
            [
                "host discovery",
                "full TCP port scan",
                "TCP service detection",
                "top 100 UDP port scan",
                "UDP service detection",
            ],
        )
        tcp_followup = commands[2]
        self.assertEqual(tcp_followup[tcp_followup.index("-p") + 1], "22,80")
        self.assertIn("-sC", tcp_followup)
        self.assertIn("-sV", tcp_followup)
        self.assertNotIn("--version-light", tcp_followup)
        udp_followup = commands[4]
        self.assertEqual(udp_followup[udp_followup.index("-p") + 1], "53")
        self.assertIn("-sU", udp_followup)
        self.assertIn("-sV", udp_followup)
        self.assertIn("-sC", udp_followup)
        self.assertNotIn("--version-light", udp_followup)
        tcp_ports = events[events.index("full TCP port scan") + 1]
        self.assertEqual(tcp_ports.services[0].service.name, "ssh")
        self.assertTrue(tcp_ports.services[0].guessed)
        self.assertLess(events.index(tcp_ports), events.index("TCP service detection"))
        tcp_details = events[events.index("TCP service detection") + 1]
        self.assertEqual(tcp_details.services[0].service.name, "ssh")
        self.assertLess(events.index(tcp_details), events.index("top 100 UDP port scan"))
        udp_ports = events[events.index("top 100 UDP port scan") + 1]
        self.assertEqual(udp_ports.ambiguous, (161,))
        self.assertLess(events.index(udp_ports), events.index("UDP service detection"))

    def test_unresponsive_host_still_gets_full_scan_with_pn(self) -> None:
        commands, discoveries = [], []

        def fake_nmap(command, **_kwargs):
            commands.append(command)
            output = Path(command[command.index("-oA") + 1])
            if "-sn" in command:
                xml = '<nmaprun><runstats><hosts up="0" down="1" total="1"/></runstats></nmaprun>'
            else:
                xml = "<nmaprun/>"
            output.with_suffix(".xml").write_text(xml, encoding="utf-8")
            return type("Completed", (), {"returncode": 0})()

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.scanner.shutil.which", return_value="nmap"),
                patch("scanpilot.scanner.subprocess.run", side_effect=fake_nmap),
            ):
                scan_target(
                    target="2001:db8::1",
                    directory=Path(temp_dir) / "target",
                    timing=3, timeout=60, udp=False, udp_top_ports=100,
                    on_discovery=discoveries.append,
                )

        self.assertEqual(discoveries, [HostDiscovery(False)])
        self.assertEqual(len(commands), 2)
        self.assertTrue(all("-6" in command for command in commands))
        self.assertIn("-Pn", commands[1])
        self.assertIn("-p-", commands[1])

    def test_unresponsive_discovery_reports_later_tcp_response(self) -> None:
        discoveries = []

        def fake_nmap(command, **_kwargs):
            output = Path(command[command.index("-oA") + 1])
            if "-sn" in command:
                xml = '<nmaprun><runstats><hosts up="0" down="1" total="1"/></runstats></nmaprun>'
            else:
                xml = '<nmaprun><host><ports><extraports state="closed" count="65535"/></ports></host></nmaprun>'
            output.with_suffix(".xml").write_text(xml, encoding="utf-8")
            return type("Completed", (), {"returncode": 0})()

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.scanner.shutil.which", return_value="nmap"),
                patch("scanpilot.scanner.subprocess.run", side_effect=fake_nmap),
            ):
                scan_target(
                    target="192.0.2.10", directory=Path(temp_dir) / "target",
                    timing=3, timeout=60, udp=False, udp_top_ports=100,
                    on_discovery=discoveries.append,
                )
        self.assertEqual(
            discoveries,
            [HostDiscovery(False), HostDiscovery(True, "closed TCP ports", "tcp-scan")],
        )

    def test_discovery_timeout_is_reported_but_port_scan_still_runs(self) -> None:
        commands, discoveries = [], []

        def fake_nmap(command, **_kwargs):
            commands.append(command)
            if "-sn" in command:
                raise subprocess.TimeoutExpired(command, 30)
            output = Path(command[command.index("-oA") + 1])
            output.with_suffix(".xml").write_text("<nmaprun/>", encoding="utf-8")
            return type("Completed", (), {"returncode": 0})()

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            with (
                patch("scanpilot.scanner.shutil.which", return_value="nmap"),
                patch("scanpilot.scanner.subprocess.run", side_effect=fake_nmap),
            ):
                scan_target(
                    target="192.0.2.10", directory=Path(temp_dir) / "target",
                    timing=3, timeout=60, udp=False, udp_top_ports=100,
                    on_discovery=discoveries.append,
                )
            log = (Path(temp_dir) / "target" / "scanpilot.log").read_text(encoding="utf-8")
            self.assertIn("host discovery failed", log)
        self.assertEqual(len(commands), 2)
        self.assertIn("-Pn", commands[1])
        self.assertTrue(discoveries[0].error)
        self.assertIn("timed out", discoveries[0].reason)


if __name__ == "__main__":
    unittest.main()
