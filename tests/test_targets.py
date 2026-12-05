import tempfile
import unittest
from pathlib import Path

from scanpilot.cli import _build_parser
from scanpilot.targets import TargetError, load_targets, validate_target


class ValidateTargetTests(unittest.TestCase):
    def test_cli_does_not_require_authorization_acknowledgement_flag(self) -> None:
        args = _build_parser().parse_args(["192.0.2.10"])
        self.assertEqual(args.target, "192.0.2.10")

    def test_accepts_ip_addresses_and_hostnames(self) -> None:
        self.assertEqual(validate_target("192.0.2.10"), "192.0.2.10")
        self.assertEqual(validate_target("2001:db8::1"), "2001:db8::1")
        self.assertEqual(validate_target("app.example.test"), "app.example.test")

    def test_rejects_networks_and_nmap_option_injection(self) -> None:
        for target in (
            "192.0.2.0/24",
            "192.0.2.1-20",
            "-oN",
            "bad host",
            "example..test",
            "999.1.1.1",
        ):
            with self.subTest(target=target), self.assertRaises(TargetError):
                validate_target(target)

    def test_loads_comments_and_deduplicates(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            targets_file = Path(temp_dir) / "targets.txt"
            targets_file.write_text(
                "# lab targets\n192.0.2.10\napp.example.test # web\n192.0.2.10\n",
                encoding="utf-8",
            )
            self.assertEqual(
                load_targets(targets_file),
                ["192.0.2.10", "app.example.test"],
            )

    def test_invalid_line_reports_line_number(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            targets_file = Path(temp_dir) / "targets.txt"
            targets_file.write_text("192.0.2.10\n192.0.2.0/24\n", encoding="utf-8")
            with self.assertRaisesRegex(TargetError, "line 2"):
                load_targets(targets_file)


if __name__ == "__main__":
    unittest.main()
