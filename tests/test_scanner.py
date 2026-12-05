import tempfile
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from scanpilot.scanner import (
    DetectedService,
    HostDiscovery,
    ScanError,
    WebService,
    _no_dns_args,
    _read_host_discovery,
    _read_ports,
    _read_services,
    _tcp_response_reason,
    _web_services,
    scan_target,
    target_directory_name,
)


class NmapXmlTests(unittest.TestCase):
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

    def test_target_folder_name_is_safe(self) -> None:
        self.assertEqual(target_directory_name("2001:db8::1"), "2001_db8__1")

    def test_dns_lookup_is_disabled_only_for_ip_targets(self) -> None:
        self.assertEqual(_no_dns_args("192.0.2.10"), ["-n"])
        self.assertEqual(_no_dns_args("app.example.test"), [])


class ScanWorkflowTests(unittest.TestCase):
    def test_scans_only_confirmed_open_ports_in_followups(self) -> None:
        commands: list[list[str]] = []
        phases: list[str] = []
        discoveries: list[HostDiscovery] = []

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
                    '<port protocol="tcp" portid="22"><state state="open"/></port>'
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
                    on_phase=phases.append,
                    on_discovery=discoveries.append,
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
