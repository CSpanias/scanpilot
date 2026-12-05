import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scanpilot.scanner import (
    DetectedService,
    ScanError,
    WebService,
    _no_dns_args,
    _read_ports,
    _read_services,
    _web_services,
    scan_target,
    target_directory_name,
)


class NmapXmlTests(unittest.TestCase):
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

        def fake_nmap(command: list[str], **_kwargs: object):
            commands.append(command)
            output_base = Path(command[command.index("-oA") + 1])
            if "-p-" in command:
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
        self.assertEqual(len(commands), 4)
        self.assertEqual(
            phases,
            [
                "full TCP port scan",
                "TCP service detection",
                "top 100 UDP port scan",
                "UDP service detection",
            ],
        )
        tcp_followup = commands[1]
        self.assertEqual(tcp_followup[tcp_followup.index("-p") + 1], "22,80")
        self.assertIn("-sC", tcp_followup)
        self.assertIn("-sV", tcp_followup)
        self.assertNotIn("--version-light", tcp_followup)
        udp_followup = commands[3]
        self.assertEqual(udp_followup[udp_followup.index("-p") + 1], "53")
        self.assertIn("-sU", udp_followup)
        self.assertIn("-sV", udp_followup)
        self.assertIn("-sC", udp_followup)
        self.assertNotIn("--version-light", udp_followup)


if __name__ == "__main__":
    unittest.main()
