import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rich.console import Console

from scanpilot.cli import _build_parser, _prompt_ffuf, _run_ffuf, _web_url, main
from scanpilot.scanner import ScanError, ScanResult, WebService


class FfufTests(unittest.TestCase):
    def test_default_wordlist_is_raft_lowercase_directories(self) -> None:
        args = _build_parser().parse_args(["192.0.2.10"])
        self.assertEqual(
            args.wordlist,
            Path("/usr/share/seclists/Discovery/Web-Content/raft-medium-directories-lowercase.txt"),
        )

    def test_run_uses_requested_options_and_saves_json(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            directory = Path(temp_dir)
            wordlist = directory / "words.txt"
            wordlist.write_text("test\n", encoding="utf-8")
            result = ScanResult("192.0.2.10", directory, (443,), (), ())
            with (
                patch("scanpilot.cli.shutil.which", return_value="ffuf"),
                patch("scanpilot.cli.subprocess.run", return_value=subprocess.CompletedProcess([], 0)) as run,
            ):
                output = _run_ffuf(result, WebService(443, "https"), wordlist)

            command = run.call_args.args[0]
            self.assertEqual(command[command.index("-u") + 1], "https://192.0.2.10:443/FUZZ")
            self.assertEqual(command[command.index("-w") + 1], str(wordlist))
            for flag in ("-ac", "-c", "-ic", "-recursion"):
                self.assertIn(flag, command)
            self.assertEqual(command[command.index("-recursion-depth") + 1], "3")
            self.assertEqual(command[command.index("-o") + 1], str(output))
            self.assertEqual(command[command.index("-of") + 1], "json")
            self.assertEqual(output.name, "ffuf-https-443.json")

    def test_formats_ipv6_url(self) -> None:
        self.assertEqual(_web_url("2001:db8::1", WebService(80, "http")), "http://[2001:db8::1]:80")
        self.assertEqual(_web_url("fe80::1%eth0", WebService(80, "http")), "http://[fe80::1%25eth0]:80")

    def test_non_interactive_never_launches_ffuf(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        result = ScanResult("example.test", Path("test"), (80,), (), (), (WebService(80, "http"),))
        with (
            patch("scanpilot.cli.sys.stdin.isatty", return_value=False),
            patch("scanpilot.cli._run_ffuf") as run,
        ):
            failures = _prompt_ffuf(
                [result], Path("words"), Console(file=stdout), Console(file=stderr)
            )
        self.assertEqual(failures, 0)
        run.assert_not_called()
        self.assertIn("skipped in non-interactive mode", stderr.getvalue())

    def test_prompt_runs_only_for_accepted_services(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        result = ScanResult(
            "example.test", Path("test"), (80, 443), (), (),
            (WebService(80, "http"), WebService(443, "https")),
        )
        console = Console(file=stdout, force_terminal=True)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            wordlist = Path(temp_dir) / "words.txt"
            wordlist.write_text("test\n", encoding="utf-8")
            with (
                patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
                patch.object(console, "input", side_effect=["n", "yes"]),
                patch("scanpilot.cli._run_ffuf", return_value=Path("result.json")) as run,
            ):
                failures = _prompt_ffuf([result], wordlist, console, Console(file=stderr))
        self.assertEqual(failures, 0)
        run.assert_called_once_with(result, WebService(443, "https"), wordlist)
        self.assertIn("ffuf results", stdout.getvalue())

    def test_main_prompts_for_detected_web_service_after_scanning(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        console = Console(file=stdout, force_terminal=True, width=120)
        errors = Console(file=stderr, force_terminal=False)

        def fake_scan(*, target, directory, **kwargs):
            return ScanResult(target, directory, (80,), (), (), (WebService(80, "http"),))

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            wordlist = Path(temp_dir) / "words.txt"
            wordlist.write_text("test\n", encoding="utf-8")
            with (
                patch("scanpilot.cli.Console", side_effect=[console, errors]),
                patch("scanpilot.cli.shutil.which", return_value="nmap"),
                patch("scanpilot.cli.scan_target", side_effect=fake_scan),
                patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
                patch.object(console, "input", return_value="yes") as prompt,
                patch("scanpilot.cli._run_ffuf", return_value=Path("result.json")) as run,
            ):
                code = main(["192.0.2.10", "--output-dir", temp_dir, "--wordlist", str(wordlist)])

        self.assertEqual(code, 0)
        prompt.assert_called_once()
        run.assert_called_once()
        self.assertIn("http://192.0.2.10:80", str(prompt.call_args.args[0]))
        self.assertIn("Web services", stdout.getvalue())
        self.assertEqual(stderr.getvalue(), "")

    def test_ffuf_failures_are_reported(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        result = ScanResult("example.test", Path("test"), (80,), (), (), (WebService(80, "http"),))
        console = Console(file=stdout, force_terminal=True)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            wordlist = Path(temp_dir) / "words.txt"
            wordlist.write_text("test\n", encoding="utf-8")
            with (
                patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
                patch.object(console, "input", return_value="y"),
                patch("scanpilot.cli._run_ffuf", side_effect=ScanError("ffuf not found")),
            ):
                failures = _prompt_ffuf([result], wordlist, console, Console(file=stderr))
        self.assertEqual(failures, 1)
        self.assertIn("ffuf not found", stderr.getvalue())

    def test_prompts_for_missing_wordlist_and_reuses_replacement(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        services = (WebService(80, "http"), WebService(443, "https"))
        result = ScanResult("example.test", Path("test"), (80, 443), (), (), services)
        console = Console(file=stdout, force_terminal=True)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            wordlist = Path(temp_dir) / "words.txt"
            wordlist.write_text("test\n", encoding="utf-8")
            with (
                patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
                patch.object(console, "input", side_effect=["y", "missing-again", str(wordlist), "y"]),
                patch("scanpilot.cli._run_ffuf", return_value=Path("result.json")) as run,
            ):
                failures = _prompt_ffuf([result], Path("missing"), console, Console(file=stderr))
        self.assertEqual(failures, 0)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(run.call_args_list[0].args[2], wordlist)
        self.assertEqual(run.call_args_list[1].args[2], wordlist)
        self.assertIn("missing-again", stderr.getvalue())

    def test_missing_wordlist_can_be_skipped(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        result = ScanResult("example.test", Path("test"), (80,), (), (), (WebService(80, "http"),))
        console = Console(file=stdout, force_terminal=True)
        with (
            patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
            patch.object(console, "input", side_effect=["yes", ""]),
            patch("scanpilot.cli._run_ffuf") as run,
        ):
            failures = _prompt_ffuf([result], Path("missing"), console, Console(file=stderr))
        self.assertEqual(failures, 0)
        run.assert_not_called()
        self.assertIn("ffuf scan skipped", stdout.getvalue())

    def test_missing_wordlist_does_not_run_ffuf(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            directory = Path(temp_dir)
            result = ScanResult("example.test", directory, (80,), (), ())
            with (
                patch("scanpilot.cli.shutil.which", return_value="ffuf"),
                patch("scanpilot.cli.subprocess.run") as run,
                self.assertRaisesRegex(ScanError, "wordlist not found"),
            ):
                _run_ffuf(result, WebService(80, "http"), directory / "missing.txt")
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
