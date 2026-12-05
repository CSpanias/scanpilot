import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rich.console import Console

from scanpilot.cli import main
from scanpilot.scanner import ScanError, ScanResult


class ConsoleOutputTests(unittest.TestCase):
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

        self.assertEqual(code, 0)
        self.assertIn("192.0.2.10: full TCP port scan", stdout.getvalue())
        self.assertIn("TCP open", stdout.getvalue())
        self.assertIn("22", stdout.getvalue())
        self.assertIn("1 completed, 0 failed", stdout.getvalue())
        self.assertEqual(stderr.getvalue(), "")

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

        def fake_scan(*, target, directory, on_phase, **kwargs):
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

        self.assertEqual(code, 0)
        self.assertIn("192.0.2.10: full TCP port scan", stdout.getvalue())
        self.assertIn("192.0.2.11: full TCP port scan", stdout.getvalue())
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
        self.assertIn("Targets", stdout.getvalue())
        self.assertIn("192.0.2.10: full TCP port scan", stdout.getvalue())
        self.assertEqual(stderr.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
