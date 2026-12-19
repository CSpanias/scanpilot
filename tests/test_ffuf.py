import io
import json
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from rich.console import Console

from scanpilot.cli import (
    _build_parser, _ffuf_request_errors, _ffuf_results, _prompt_ffuf, _run_ffuf, _web_url, main,
)
from scanpilot.scanner import ScanError, ScanResult, WebService


class FfufTests(unittest.TestCase):
    def test_web_heading_has_one_blank_line_before_first_prompt(self) -> None:
        output = io.StringIO()
        console = Console(file=output, force_terminal=True, no_color=True)
        result = ScanResult("cap", Path("test"), (80,), (), (), (WebService(80, "http"),))

        def answer(prompt):
            console.print(prompt, end="")
            console.print("n")
            return "n"

        with (
            patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
            patch.object(console, "input", side_effect=answer),
        ):
            failures = _prompt_ffuf([result], Path("words"), console, Console(file=io.StringIO()))
        text = output.getvalue()
        self.assertEqual(failures, 0)
        self.assertIn("\n\nRun ffuf against http://cap:80?", text)
        self.assertNotIn("\n\n\n", text)

    def test_prompts_and_queued_messages_have_blank_lines(self) -> None:
        output = io.StringIO()
        console = Console(file=output, force_terminal=True, no_color=True, width=200)
        result = ScanResult(
            "cap", Path("test"), (80, 443), (), (),
            (WebService(80, "http"), WebService(443, "https")),
        )
        responses = iter(("y", "", "n"))

        def answer(prompt):
            response = next(responses)
            console.print(prompt, end="")
            console.print(response)
            return response

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            wordlist = Path(temp_dir) / "words.txt"
            wordlist.write_text("test\n", encoding="utf-8")
            with (
                patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
                patch.object(console, "input", side_effect=answer),
                patch("scanpilot.cli._run_ffuf", return_value=Path("result.json")),
                patch("scanpilot.cli._ffuf_results", return_value=[]),
                patch("scanpilot.cli._ffuf_request_errors", return_value=0),
            ):
                failures = _prompt_ffuf([result], wordlist, console, Console(file=io.StringIO()))
        text = output.getvalue()
        self.assertEqual(failures, 0)
        self.assertIn("Run ffuf against http://cap:80? [y/N]: y\n\nWordlist [", text)
        self.assertIn("(Enter to use, path to change, - to skip): \n\n[*] ffuf queued", text)
        self.assertIn("ffuf queued for http://cap:80\n\nRun ffuf against https://cap:443?", text)
        self.assertNotIn("\n\n\n", text)

    def test_ffuf_skips_winrm_port_but_prompts_for_other_http_services(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        console = Console(file=stdout, force_terminal=True, no_color=True)
        result = ScanResult(
            "netmon", Path("test"), (80, 5985, 5986, 47001), (), (),
            (WebService(80, "http"), WebService(5985, "http"),
             WebService(5986, "https"), WebService(47001, "http")),
        )
        with (
            patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
            patch.object(console, "input", return_value="n") as prompt,
            patch("scanpilot.cli._run_ffuf") as run,
        ):
            failures = _prompt_ffuf([result], Path("words"), console, Console(file=stderr))
        self.assertEqual(failures, 0)
        prompt.assert_called_once()
        self.assertIn("http://netmon:80", str(prompt.call_args.args[0]))
        run.assert_not_called()

    def test_winrm_port_alone_does_not_prompt(self) -> None:
        console = Console(file=io.StringIO(), force_terminal=True)
        result = ScanResult("netmon", Path("test"), (5985,), (), (), (WebService(5985, "http"),))
        with patch.object(console, "input") as prompt:
            self.assertEqual(_prompt_ffuf([result], Path("words"), console, Console(file=io.StringIO())), 0)
        prompt.assert_not_called()

    def test_default_wordlist_is_dirbuster_medium(self) -> None:
        args = _build_parser().parse_args(["192.0.2.10"])
        self.assertEqual(
            args.wordlist,
            Path("/usr/share/seclists/Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt"),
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
            for flag in ("-ac", "-ic", "-recursion"):
                self.assertIn(flag, command)
            self.assertEqual(run.call_args.kwargs["stderr"], subprocess.STDOUT)
            self.assertEqual(command[command.index("-recursion-depth") + 1], "3")
            self.assertEqual(command[command.index("-o") + 1], str(output))
            self.assertEqual(command[command.index("-of") + 1], "json")
            self.assertEqual(output.name, "ffuf-https-443.json")

    def test_subdomain_evidence_does_not_overwrite_original_host_results(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            root = Path(temp_dir)
            wordlist = root / "words.txt"
            wordlist.write_text("test\n", encoding="utf-8")
            original_log = root / "ffuf-http-80.log"
            original_log.write_text("original evidence", encoding="utf-8")
            result = ScanResult("hr.friendzone.red", root / "subdomains" / "hr.friendzone.red", (80,), (), ())
            with (
                patch("scanpilot.cli.shutil.which", return_value="ffuf"),
                patch("scanpilot.cli.subprocess.run", return_value=subprocess.CompletedProcess([], 0)) as run,
            ):
                output = _run_ffuf(result, WebService(80, "http"), wordlist)
            self.assertEqual(original_log.read_text(encoding="utf-8"), "original evidence")
            self.assertTrue(output.parent.is_dir())
            self.assertIn("http://hr.friendzone.red:80/FUZZ", run.call_args.args[0])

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
        self.assertIn("[Web Enumeration]", stdout.getvalue())
        self.assertIn("skipped in non-interactive mode", stderr.getvalue())

    def test_prompt_runs_only_for_accepted_services(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        result = ScanResult(
            "example.test", Path("test"), (80, 443), (), (),
            (WebService(80, "http"), WebService(443, "https")),
        )
        console = Console(file=stdout, force_terminal=True, no_color=True)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            wordlist = Path(temp_dir) / "words.txt"
            wordlist.write_text("test\n", encoding="utf-8")
            with (
                patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
                patch.object(console, "input", side_effect=["n", "yes", ""]),
                patch("scanpilot.cli._run_ffuf", return_value=Path("result.json")) as run,
                patch("scanpilot.cli._ffuf_results", return_value=[("https://example.test:443/admin", 200, 123)]),
                patch("scanpilot.cli._ffuf_request_errors", return_value=0),
            ):
                failures = _prompt_ffuf([result], wordlist, console, Console(file=stderr))
        self.assertEqual(failures, 0)
        run.assert_called_once_with(result, WebService(443, "https"), wordlist)
        self.assertIn("● https://example.test:443 ffuf: 1 result(s)", stdout.getvalue())
        self.assertIn("https://example.test:443/admin [200] 123 bytes", stdout.getvalue())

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
                patch.object(console, "input", side_effect=["yes", ""]) as prompt,
                patch("scanpilot.cli._run_ffuf", return_value=Path("result.json")) as run,
                patch("scanpilot.cli._ffuf_results", return_value=[]),
                patch("scanpilot.cli._ffuf_request_errors", return_value=0),
            ):
                code = main([
                    "192.0.2.10", "--check", "--output-dir", temp_dir, "--wordlist", str(wordlist),
                ])

        self.assertEqual(code, 0)
        self.assertEqual(prompt.call_count, 2)
        run.assert_called_once()
        self.assertIn("http://192.0.2.10:80", str(prompt.call_args_list[0].args[0]))
        self.assertIn("ffuf: 0 result(s)", stdout.getvalue())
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
                patch.object(console, "input", side_effect=["y", ""]),
                patch("scanpilot.cli._run_ffuf", side_effect=ScanError("ffuf not found")),
            ):
                failures = _prompt_ffuf([result], wordlist, console, Console(file=stderr))
        self.assertEqual(failures, 1)
        self.assertIn("ffuf not found", stderr.getvalue())

    def test_prompts_for_missing_wordlist_and_uses_replacement(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        services = (WebService(80, "http"), WebService(443, "https"))
        result = ScanResult("example.test", Path("test"), (80, 443), (), (), services)
        console = Console(file=stdout, force_terminal=True)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            wordlist = Path(temp_dir) / "words.txt"
            wordlist.write_text("test\n", encoding="utf-8")
            with (
                patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
                patch.object(console, "input", side_effect=["y", "", "missing-again", str(wordlist), "y", str(wordlist)]),
                patch("scanpilot.cli._run_ffuf", return_value=Path("result.json")) as run,
                patch("scanpilot.cli._ffuf_results", return_value=[]),
                patch("scanpilot.cli._ffuf_request_errors", return_value=0),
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
            patch.object(console, "input", side_effect=["yes", "-"]),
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

    def test_ffuf_json_is_parsed_and_invalid_output_is_reported(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            output = Path(temp_dir) / "results.json"
            output.write_text(json.dumps({"results": [
                {"url": "https://example.test/admin", "status": 403, "length": 42}
            ]}), encoding="utf-8")
            self.assertEqual(_ffuf_results(output), [("https://example.test/admin", 403, 42)])
            output.write_text('{"results": [{}]}', encoding="utf-8")
            with self.assertRaisesRegex(ScanError, "invalid result entry"):
                _ffuf_results(output)

    def test_ffuf_request_errors_are_reported_with_results(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        console = Console(file=stdout, force_terminal=True, no_color=True)
        result = ScanResult("example.test", Path("test"), (80,), (), (), (WebService(80, "http"),))
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            wordlist = Path(temp_dir) / "words.txt"
            wordlist.write_text("test\n", encoding="utf-8")
            output = Path(temp_dir) / "ffuf-http-80.json"
            output.write_text(json.dumps({"results": [
                {"url": "http://example.test:80/admin", "status": 200, "length": 123}
            ]}), encoding="utf-8")
            output.with_suffix(".log").write_text(
                ":: Progress: [1/2] :: Errors: 0 ::\n:: Progress: [2/2] :: Errors: 1 ::\n",
                encoding="utf-8",
            )
            self.assertEqual(_ffuf_request_errors(output), 1)
            with (
                patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
                patch.object(console, "input", side_effect=["y", ""]),
                patch("scanpilot.cli._run_ffuf", return_value=output),
            ):
                failures = _prompt_ffuf([result], wordlist, console, Console(file=stderr))
        self.assertEqual(failures, 1)
        self.assertIn("! http://example.test:80 ffuf: 1 result(s)", stdout.getvalue())
        self.assertRegex(stdout.getvalue(), r"1 request\s+error\(s\)")
        self.assertIn("http://example.test:80/admin [200] 123 bytes", stdout.getvalue())

    def test_first_scan_runs_while_prompting_for_second(self) -> None:
        started = threading.Event()
        release = threading.Event()
        services = (WebService(80, "http"), WebService(443, "https"))
        result = ScanResult("example.test", Path("test"), (80, 443), (), (), services)
        console = Console(file=io.StringIO(), force_terminal=True)

        def fake_run(*args):
            started.set()
            if not release.wait(5):
                raise ScanError("second prompt was not reached")
            return Path("result.json")

        answers = iter(["y", "", "n"])

        def prompt(_):
            answer = next(answers)
            if answer == "n":
                self.assertTrue(started.wait(5))
                release.set()
            return answer

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp_dir:
            wordlist = Path(temp_dir) / "words.txt"
            wordlist.write_text("test\n", encoding="utf-8")
            with (
                patch("scanpilot.cli.sys.stdin.isatty", return_value=True),
                patch.object(console, "input", side_effect=prompt),
                patch("scanpilot.cli._run_ffuf", side_effect=fake_run),
                patch("scanpilot.cli._ffuf_results", return_value=[]),
                patch("scanpilot.cli._ffuf_request_errors", return_value=0),
            ):
                self.assertEqual(_prompt_ffuf([result], wordlist, console, Console(file=io.StringIO())), 0)


if __name__ == "__main__":
    unittest.main()
