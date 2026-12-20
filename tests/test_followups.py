import concurrent.futures
import io
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from rich.console import Console

from scanpilot.followups import FollowupFailures, FollowupScheduler, collect_followups, run_followups
from scanpilot.scanner import ScanError, ScanResult, WebService
from scanpilot.service_checks import ServiceCheck


class FollowupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.wordlist = self.root / "words"
        self.wordlist.write_text("test\n", encoding="utf-8")
        self.stdout, self.stderr = io.StringIO(), io.StringIO()
        self.console = Console(file=self.stdout, force_terminal=True, no_color=True, width=200)
        self.errors = Console(file=self.stderr, no_color=True, width=200)
        self.web = WebService(80, "http")
        self.result = ScanResult("example.test", self.root, (21, 80), (), (), (self.web,))
        self.login = ServiceCheck("FTP 21/tcp", "Login", "success", "accepted", username="ftp")
        self.download = ServiceCheck("FTP download 21/tcp", "Downloading files", "success", "raw details", "done")

    def run_followups(self, answers, *, results=None, pending=None, interactive=True, **kwargs):
        params = dict(
            run_ffuf=lambda *args: self.root / "ffuf-http-80.json",
            download_ftp=lambda *args: self.download,
            parse_ffuf=lambda output: [],
            ffuf_request_errors=lambda output: 0,
        )
        params.update(kwargs)
        with (
            patch("scanpilot.followups.sys.stdin.isatty", return_value=interactive),
            patch.object(self.console, "input", side_effect=answers),
        ):
            return run_followups(
                [self.result] if results is None else results,
                [(self.result, self.login)] if pending is None else pending,
                self.wordlist, 100, 2, self.console, self.errors, **params,
            )

    def test_all_prompts_before_shared_concurrent_execution_and_evidence(self):
        owner = threading.get_ident()
        answer_count = 0
        active = 0
        peak = 0
        started = set()
        lock = threading.Lock()
        barrier = threading.Barrier(2, timeout=5)
        evidence = self.root / "service-checks.txt"
        evidence.write_text("original\n", encoding="utf-8")

        def answer(prompt):
            nonlocal answer_count
            self.assertEqual(threading.get_ident(), owner)
            answer_count += 1
            return ("yes", "", "y")[answer_count - 1]

        def work(kind):
            nonlocal active, peak
            self.assertNotEqual(threading.get_ident(), owner)
            self.assertEqual(answer_count, 3)
            with lock:
                active += 1
                peak = max(peak, active)
                started.add(kind)
            barrier.wait()
            self.assertEqual(evidence.read_text(encoding="utf-8"), "original\n")
            with lock:
                active -= 1

        def ffuf(result, service, wordlist):
            work("ffuf")
            self.assertEqual((result, service, wordlist), (self.result, self.web, self.wordlist))
            return self.root / "ffuf-http-80.json"

        def ftp(target, port, username, directory, timeout):
            work("ftp")
            self.assertEqual((target, port, username, directory, timeout), ("example.test", 21, "ftp", self.root, 15))
            return self.download

        counts = self.run_followups(
            answer, run_ffuf=ffuf, download_ftp=ftp,
            parse_ffuf=lambda output: [("http://example.test/a\nb", 200, 3)],
            ffuf_request_errors=lambda output: 2,
        )
        self.assertEqual(counts, FollowupFailures(1, 0))
        self.assertEqual((peak, started), (2, {"ffuf", "ftp"}))
        self.assertIn("raw details", evidence.read_text(encoding="utf-8"))
        self.assertIn(r"http://example.test/a\x0ab [200] 3 bytes", self.stdout.getvalue())
        self.assertIn("2 request error(s)", self.stdout.getvalue())
        self.assertIn("evidence:", self.stdout.getvalue())

    def test_declined_noninteractive_and_winrm_skipped(self):
        calls = []
        run = lambda *args: calls.append(args)
        result = ScanResult("host", self.root, (80, 5985), (), (), (self.web, WebService(5985, "http")))
        self.assertEqual(self.run_followups(["", "n"], results=[result], run_ffuf=run, download_ftp=run), (0, 0))
        self.assertEqual(calls, [])
        self.assertIn("Skipped ffuf for http://host:80.", self.stdout.getvalue())
        self.assertIn("Skipped FTP download from example.test:21.", self.stdout.getvalue())
        self.assertEqual(self.run_followups([], interactive=False, run_ffuf=run, download_ftp=run), (0, 0))
        self.assertEqual(calls, [])
        self.assertIn("ffuf prompts skipped in non-interactive mode", self.stderr.getvalue())
        self.assertIn("FTP download prompts skipped in non-interactive mode", self.stderr.getvalue())

    def test_ftp_result_is_separated_from_preceding_output(self):
        displayed = threading.Event()
        def parse(output):
            displayed.set()
            return [("http://example.test/a", 200, 3)]
        def download(*args):
            self.assertTrue(displayed.wait(5))
            return self.download
        counts = self.run_followups(["y", "", "y"], parse_ffuf=parse, download_ftp=download)
        self.assertEqual(counts, (0, 0))
        self.assertIn("http://example.test/a [200] 3 bytes\n\n[+] done", self.stdout.getvalue())

    def test_wordlist_retry_change_and_skip(self):
        second = WebService(443, "https")
        result = ScanResult("host", self.root, (80, 443), (), (), (self.web, second))
        calls = []
        counts = self.run_followups(
            ["bad", "y", "missing", str(self.wordlist), "yes", "-", "n"],
            results=[result], run_ffuf=lambda *args: calls.append(args) or self.root / "out.json",
        )
        self.assertEqual(counts, (0, 0))
        self.assertEqual(calls, [(result, self.web, self.wordlist)])
        self.assertIn("Wordlist not found", self.stderr.getvalue())
        self.assertIn("ffuf scan skipped", self.stdout.getvalue())
        self.assertIn("Please enter y or n", self.stdout.getvalue())

    def test_eof_retains_approved_work_and_stops_all_other_prompts(self):
        calls = []
        def answer(prompt):
            if len(calls) == 2:
                raise EOFError
            calls.append(prompt)
            return ("y", "")[len(calls) - 1]
        second = ScanResult("other", self.root, (443,), (), (), (WebService(443, "https"),))
        ran = []
        counts = self.run_followups(
            answer, results=[self.result, second],
            run_ffuf=lambda *args: ran.append("ffuf") or self.root / "out.json",
            download_ftp=lambda *args: ran.append("ftp"),
        )
        self.assertEqual(counts, (1, 0))
        self.assertEqual(ran, ["ffuf"])
        self.assertIn("Input ended", self.stderr.getvalue())

    def test_failures_are_independent_and_failed_download_evidence_is_retained(self):
        second = ScanResult("other", self.root, (443,), (), (), (WebService(443, "https"),))
        failed = ServiceCheck("FTP download 21/tcp", "Downloading files", "error", "partial data")
        def ffuf(result, service, selected):
            if service.port == 80:
                raise ScanError("runner failed")
            return self.root / "broken.json"
        def parse(output):
            raise ValueError("bad output")
        counts = self.run_followups(
            ["y", "", "y", "", "y"], results=[self.result, second],
            run_ffuf=ffuf, parse_ffuf=parse, download_ftp=lambda *args: failed,
        )
        self.assertEqual(counts, (2, 1))
        self.assertIn("runner failed", self.stderr.getvalue())
        self.assertIn("bad output", self.stderr.getvalue())
        self.assertIn("partial data", (self.root / "service-checks.txt").read_text())

    def test_ftp_exceptions_and_evidence_write_failure_are_independent(self):
        other = ServiceCheck("FTP 2121/tcp", "Login", "success", "accepted", username="anonymous")
        absent = ScanResult("absent", self.root / "absent", (), (), ())
        def ftp(target, port, username, directory, timeout):
            if port == 21:
                raise OSError("download failed")
            return ServiceCheck("FTP download 2121/tcp", "Downloading files", "success", "ok")
        counts = self.run_followups(
            ["y", "y"], results=[], pending=[(self.result, self.login), (absent, other)], download_ftp=ftp,
        )
        self.assertEqual(counts, (0, 2))
        self.assertIn("download failed", self.stderr.getvalue())
        self.assertIn("Cannot save FTP download evidence", self.stderr.getvalue())

    def test_unexpected_errors_are_not_suppressed(self):
        def ffuf(*args):
            raise RuntimeError("unexpected failure")
        with self.assertRaisesRegex(RuntimeError, "unexpected failure"):
            self.run_followups(["y", ""], pending=[], run_ffuf=ffuf)

    def test_duplicate_evidence_and_invalid_login_are_not_executed(self):
        calls = []
        invalid = ServiceCheck("FTP 22/tcp", "Login", "success", "accepted")
        counts = self.run_followups(
            ["y", "", "y", "", "y", "y"],
            results=[self.result, self.result],
            pending=[(self.result, invalid), (self.result, self.login), (self.result, self.login)],
            run_ffuf=lambda *args: calls.append("ffuf") or self.root / "out.json",
            download_ftp=lambda *args: calls.append("ftp") or self.download,
        )
        self.assertEqual(counts, (1, 2))
        self.assertCountEqual(calls, ["ffuf", "ftp"])
        self.assertIn("duplicate evidence", self.stderr.getvalue().lower())

    def test_separate_stages_share_external_executor_and_deduplicate_across_plans(self):
        events = []
        barrier = threading.Barrier(2, timeout=5)

        def ffuf(result, service, wordlist):
            events.append(("ffuf", service.port))
            barrier.wait()
            return self.root / f"ffuf-{service.scheme}-{service.port}.json"

        def ftp(*args):
            events.append(("ftp", args[1]))
            barrier.wait()
            return self.download

        params = dict(
            run_ffuf=ffuf, download_ftp=ftp,
            parse_ffuf=lambda output: [], ffuf_request_errors=lambda output: 0,
        )
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            scheduler = FollowupScheduler(executor, self.console, self.errors, **params)
            with (
                patch("scanpilot.followups.sys.stdin.isatty", return_value=True),
                patch.object(self.console, "input", side_effect=["y", ""]),
            ):
                initial = collect_followups([self.result], [], self.wordlist, 100, self.console, self.errors)
            self.assertEqual(events, [])
            events.append(("service and DNS approvals", 0))
            batch = scheduler.submit(initial)
            other = executor.submit(lambda: (events.append(("service", 0)), barrier.wait()))
            self.assertEqual(scheduler.finish(batch), (0, 0))
            other.result()
            self.assertEqual(events[0], ("service and DNS approvals", 0))

            subdomain = ScanResult("sub.example.test", self.root, (443,), (), (), (WebService(443, "https"),))
            with (
                patch("scanpilot.followups.sys.stdin.isatty", return_value=True),
                patch.object(self.console, "input", side_effect=["y", "", "y"]),
            ):
                later = collect_followups([subdomain], [(self.result, self.login)], self.wordlist, 100, self.console, self.errors)
            self.assertNotIn(("ffuf", 443), events)
            batch = scheduler.submit(later)
            self.assertEqual(scheduler.finish(batch), (0, 0))
            self.assertIn(("ffuf", 443), events)
            self.assertIn(("ftp", 21), events)
            self.assertIn("raw details", (self.root / "service-checks.txt").read_text())

            duplicate = scheduler.submit(initial)
            self.assertEqual(scheduler.finish(duplicate), (1, 0))
            with self.assertRaises(ValueError):
                scheduler.finish(duplicate)

    def test_eof_during_ftp_preserves_earlier_approvals(self):
        calls = []
        other = ServiceCheck("FTP 2121/tcp", "Login", "success", "accepted", username="ftp")
        def answers(prompt):
            if calls:
                raise EOFError
            calls.append(prompt)
            return "y"
        downloaded = []
        counts = self.run_followups(
            answers, results=[], pending=[(self.result, self.login), (self.result, other)],
            download_ftp=lambda *args: downloaded.append(args[1]) or self.download,
        )
        self.assertEqual(counts, (0, 1))
        self.assertEqual(downloaded, [21])

    def test_shared_pool_caps_three_approved_jobs(self):
        lock = threading.Lock()
        barrier = threading.Barrier(2, timeout=5)
        active = started = peak = 0
        def work():
            nonlocal active, started, peak
            with lock:
                active += 1
                started += 1
                number = started
                peak = max(active, peak)
            if number <= 2:
                barrier.wait()
            with lock:
                active -= 1
        second = WebService(443, "https")
        result = ScanResult("host", self.root, (80, 443), (), (), (self.web, second))
        def ffuf(*args):
            work()
            return self.root / "output.json"
        def ftp(*args):
            work()
            return self.download
        counts = self.run_followups(
            ["y", "", "y", "", "y"], results=[result], run_ffuf=ffuf, download_ftp=ftp,
        )
        self.assertEqual(counts, (0, 0))
        self.assertEqual((started, peak), (3, 2))

    def test_multiple_ftp_evidence_entries_appended_on_caller_thread(self):
        owner = threading.get_ident()
        other = ServiceCheck("FTP 2121/tcp", "Login", "success", "accepted", username="ftp")
        real_open = Path.open
        append_threads = []
        def monitored_open(path, *args, **kwargs):
            if path.name == "service-checks.txt" and args and args[0] == "a":
                append_threads.append(threading.get_ident())
            return real_open(path, *args, **kwargs)
        def ftp(target, port, username, directory, timeout):
            return ServiceCheck(f"FTP download {port}/tcp", "Downloading files", "success", f"details {port}")
        with patch.object(Path, "open", monitored_open):
            counts = self.run_followups(
                ["y", "y"], results=[], pending=[(self.result, self.login), (self.result, other)],
                download_ftp=ftp,
            )
        self.assertEqual(counts, (0, 0))
        self.assertEqual(append_threads, [owner, owner])
        evidence = (self.root / "service-checks.txt").read_text()
        self.assertIn("details 21\n", evidence)
        self.assertIn("details 2121\n", evidence)


if __name__ == "__main__":
    unittest.main()
