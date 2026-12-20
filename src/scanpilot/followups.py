"""Approval-first scheduling for optional follow-up scans.

Call ``collect_followups`` during each approval stage, before starting that
stage's jobs. Create one ``FollowupScheduler`` with the caller's shared
executor and the CLI's ``_run_ffuf``, ``_ftp_download``, ``_ffuf_results`` and
``_ffuf_request_errors``. Submit each plan with ``scheduler.submit(plan)``;
call ``scheduler.finish(batch)`` on the caller thread after its futures finish.
This also permits the initial batch to share an executor with other job types.
"""

import concurrent.futures
import re
import sys
from pathlib import Path
from typing import Callable, NamedTuple, Sequence

from rich.console import Console
from rich.text import Text

from .scanner import ScanError, ScanResult, WebService, _web_url
from .service_checks import ServiceCheck


class FollowupFailures(NamedTuple):
    ffuf: int
    ftp: int


class FollowupPlan(NamedTuple):
    ffuf: tuple[tuple[ScanResult, WebService, Path], ...]
    ftp: tuple[tuple[ScanResult, int, str], ...]
    timeout: int
    failures: FollowupFailures


class FollowupBatch(NamedTuple):
    futures: dict[concurrent.futures.Future, tuple[str, ScanResult, WebService | int]]
    failures: FollowupFailures


def _section(console: Console, title: str) -> None:
    console.print(Text(f"\n[{title}]\n", style="bold cyan"))


def _input(console: Console, prompt: str) -> str:
    try:
        return console.input(Text(prompt))
    finally:
        console.print()


def _compact(value: str) -> str:
    safe = "".join(c if c.isprintable() or c.isspace() else f"\\x{ord(c):02x}" for c in value)
    text = " ".join(safe.split())
    return text if len(text) <= 1000 else text[:997] + "..."


def collect_followups(
    results: Sequence[ScanResult],
    pending_ftp: Sequence[tuple[ScanResult, ServiceCheck]],
    wordlist: Path,
    timeout: int,
    console: Console,
    errors: Console,
) -> FollowupPlan:
    """Collect approvals on the calling thread without submitting any work.

    EOF stops all remaining prompts but retains already approved jobs.  A
    non-interactive invocation reports skips.
    """
    web = [
        (result, service) for result in results for service in result.web_services
        if service.port not in {5985, 5986, 47001}
    ]
    interactive = sys.stdin.isatty() and console.is_terminal
    ffuf_failures = ftp_failures = 0
    ffuf_plan: list[tuple[ScanResult, WebService, Path]] = []
    ftp_plan: list[tuple[ScanResult, int, str]] = []
    # Existing runners derive filenames from these paths, so duplicates would
    # overwrite evidence even if they did not happen to run concurrently.
    evidence_paths: set[Path] = set()
    ended = False

    if web:
        _section(console, "Web Enumeration")
        if not interactive:
            errors.print(Text.assemble(
                ("[!]", "yellow"), " Web services detected; ffuf prompts skipped in non-interactive mode."
            ))
        else:
            for result, service in web:
                url = _web_url(result.target, service)
                try:
                    while True:
                        answer = _input(console, f"Run ffuf against {url}? [y/N]: ").strip().lower()
                        if answer in {"", "n", "no", "y", "yes"}:
                            break
                        console.print(Text("Please enter y or n.", style="yellow"))
                        console.print()
                    if answer not in {"y", "yes"}:
                        console.print(Text(f"Skipped ffuf for {url}.", style="dim"))
                        continue
                    selected = wordlist
                    while True:
                        path = _input(
                            console, f"Wordlist [{selected}] (Enter to use, path to change, - to skip): "
                        ).strip()
                        if path == "-":
                            console.print(Text.assemble(("[!]", "yellow"), " ffuf scan skipped."))
                            console.print()
                            break
                        if path:
                            try:
                                selected = Path(path).expanduser()
                            except (RuntimeError, ValueError) as exc:
                                errors.print(Text.assemble(("[-]", "red"), f" Invalid wordlist path: {exc}"))
                                console.print()
                                continue
                        if not selected.is_file():
                            errors.print(Text.assemble(("[!]", "yellow"), f" Wordlist not found: {selected}"))
                            console.print()
                            continue
                        evidence = (result.directory / f"ffuf-{service.scheme}-{service.port}.json").resolve()
                        if evidence in evidence_paths:
                            ffuf_failures += 1
                            errors.print(Text.assemble(("!", "yellow"), f" {url}: duplicate evidence path {evidence}; skipped."))
                        else:
                            evidence_paths.add(evidence)
                            ffuf_plan.append((result, service, selected))
                            console.print(Text.assemble(("[*]", "cyan"), f" ffuf approved for {url}"))
                        console.print()
                        break
                except EOFError:
                    errors.print(Text.assemble(("[-]", "red"), " Input ended; remaining follow-up prompts skipped."))
                    ffuf_failures += 1
                    ended = True
                    break

    if pending_ftp:
        _section(console, "Optional FTP Downloads")
        if not interactive:
            errors.print(Text.assemble(("[!]", "yellow"), " FTP download prompts skipped in non-interactive mode."))
        elif not ended:
            for result, login in pending_ftp:
                try:
                    match = re.fullmatch(r"FTP (\d+)/tcp", login.service)
                    port = int(match.group(1)) if match else 0
                    if login.status != "success" or not login.username or not 1 <= port <= 65535:
                        raise ValueError("FTP download requires a successful login identity and port")
                except ValueError as exc:
                    ftp_failures += 1
                    errors.print(Text.assemble(("[-]", "red"), f" Invalid FTP login: {exc}"))
                    continue
                try:
                    while True:
                        answer = _input(
                            console, f"Download all accessible FTP files from {result.target}:{port} "
                            "(no total time or size limit)? [y/N]: "
                        ).strip().lower()
                        if answer in {"", "n", "no", "y", "yes"}:
                            break
                        console.print(Text("Please enter y or n.", style="yellow"))
                except EOFError:
                    errors.print(Text.assemble(("[-]", "red"), " Input ended; FTP downloads skipped."))
                    ftp_failures += 1
                    break
                if answer not in {"y", "yes"}:
                    console.print(Text(f"Skipped FTP download from {result.target}:{port}.", style="dim"))
                    continue
                evidence = (result.directory / f"ftp-{port}-download.log").resolve()
                if evidence in evidence_paths:
                    ftp_failures += 1
                    errors.print(Text.assemble(("[-]", "red"), f" Duplicate FTP evidence path {evidence}; skipped."))
                    continue
                evidence_paths.add(evidence)
                ftp_plan.append((result, port, login.username))
                console.print(Text.assemble(("[*]", "cyan"), f" FTP download queued for {result.target}:{port}"))

    return FollowupPlan(tuple(ffuf_plan), tuple(ftp_plan), timeout, FollowupFailures(ffuf_failures, ftp_failures))


class FollowupScheduler:
    """Submit plans to a caller-owned executor; finish each batch exactly once."""

    def __init__(
        self,
        executor: concurrent.futures.Executor,
        console: Console,
        errors: Console,
        *,
        run_ffuf: Callable[[ScanResult, WebService, Path], Path],
        download_ftp: Callable[[str, int, str, Path, int], ServiceCheck],
        parse_ffuf: Callable[[Path], list[tuple[str, int, int]]],
        ffuf_request_errors: Callable[[Path], int],
    ) -> None:
        self.executor = executor
        self.console, self.errors = console, errors
        self.run_ffuf, self.download_ftp = run_ffuf, download_ftp
        self.parse_ffuf, self.ffuf_request_errors = parse_ffuf, ffuf_request_errors
        self._evidence_paths: set[Path] = set()
        self._batches: dict[int, FollowupBatch] = {}

    def submit(self, plan: FollowupPlan) -> FollowupBatch:
        """Submit a collected plan; use the same scheduler for all stages."""
        futures = {}
        ffuf_failures, ftp_failures = plan.failures
        for result, service, selected in plan.ffuf:
            path = (result.directory / f"ffuf-{service.scheme}-{service.port}.json").resolve()
            if path in self._evidence_paths:
                ffuf_failures += 1
                self.errors.print(Text.assemble(("!", "yellow"), f" Duplicate evidence path {path}; skipped."))
                continue
            self._evidence_paths.add(path)
            futures[self.executor.submit(self.run_ffuf, result, service, selected)] = ("ffuf", result, service)
        for result, port, username in plan.ftp:
            path = (result.directory / f"ftp-{port}-download.log").resolve()
            if path in self._evidence_paths:
                ftp_failures += 1
                self.errors.print(Text.assemble(("[-]", "red"), f" Duplicate FTP evidence path {path}; skipped."))
                continue
            self._evidence_paths.add(path)
            futures[self.executor.submit(
                self.download_ftp, result.target, port, username, result.directory, min(plan.timeout, 15)
            )] = ("ftp", result, port)
        batch = FollowupBatch(futures, FollowupFailures(ffuf_failures, ftp_failures))
        self._batches[id(batch)] = batch
        return batch

    def finish(self, batch: FollowupBatch) -> FollowupFailures:
        """Wait for a batch, render results and append FTP evidence on this thread."""
        if self._batches.get(id(batch)) is not batch:
            raise ValueError("batch is not pending in this scheduler")
        del self._batches[id(batch)]
        ffuf_failures, ftp_failures = batch.failures
        console, errors = self.console, self.errors
        ftp_completed: list[tuple[ScanResult, ServiceCheck]] = []
        for future in concurrent.futures.as_completed(batch.futures):
            kind, result, service = batch.futures[future]
            try:
                output = future.result()
                if kind == "ftp":
                    check = output
                    if not isinstance(check, ServiceCheck):
                        raise TypeError("FTP download did not return a ServiceCheck")
                    ftp_completed.append((result, check))
                    if check.status == "error":
                        ftp_failures += 1
                    destination = errors if check.status == "error" else console
                    destination.print()
                    destination.print(Text.assemble(
                        ("[-]", "red") if check.status == "error" else ("[+]", "green"),
                        f" {_compact(check.summary or check.details)}",
                    ))
                    continue
                url = _web_url(result.target, service)
                matches = self.parse_ffuf(output)
                request_errors = self.ffuf_request_errors(output)
                if request_errors:
                    ffuf_failures += 1
                symbol, style = (
                    ("!", "yellow") if request_errors else ("●", "red") if matches else ("✔", "green")
                )
                warning = f"; {request_errors} request error(s), see {output.with_suffix('.log')}" if request_errors else ""
                console.print(Text.assemble(
                    (symbol, style), f" {url} ffuf: {len(matches)} result(s); evidence: {output}{warning}"
                ))
                for match_url, status, length in matches:
                    safe_url = "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in match_url)
                    console.print(Text(f"  {safe_url} [{status}] {length} bytes"))
            except (ScanError, OSError, ValueError, TypeError) as exc:
                if kind == "ffuf":
                    ffuf_failures += 1
                    errors.print(Text.assemble(("!", "yellow"), f" {_web_url(result.target, service)}: {exc}"))
                else:
                    ftp_failures += 1
                    errors.print(Text.assemble(("[-]", "red"), f" FTP download {result.target}:{service}: {exc}"))

        for result, check in ftp_completed:
            try:
                with (result.directory / "service-checks.txt").open("a", encoding="utf-8") as evidence:
                    evidence.write(f"\n{check.service}: {check.action} [{check.status}]\n{check.details}\n")
            except OSError as exc:
                ftp_failures += 1
                errors.print(Text.assemble(("[-]", "red"), f" Cannot save FTP download evidence: {exc}"))
        return FollowupFailures(ffuf_failures, ftp_failures)


def run_followups(
    results: Sequence[ScanResult],
    pending_ftp: Sequence[tuple[ScanResult, ServiceCheck]],
    wordlist: Path,
    timeout: int,
    jobs: int,
    console: Console,
    errors: Console,
    *,
    run_ffuf: Callable[[ScanResult, WebService, Path], Path],
    download_ftp: Callable[[str, int, str, Path, int], ServiceCheck],
    parse_ffuf: Callable[[Path], list[tuple[str, int, int]]],
    ffuf_request_errors: Callable[[Path], int],
) -> FollowupFailures:
    """Convenience wrapper for a single stage with no other concurrent jobs."""
    if jobs < 1:
        raise ValueError("jobs must be at least 1")
    plan = collect_followups(results, pending_ftp, wordlist, timeout, console, errors)
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as executor:
        scheduler = FollowupScheduler(
            executor, console, errors, run_ffuf=run_ffuf, download_ftp=download_ftp,
            parse_ffuf=parse_ffuf, ffuf_request_errors=ffuf_request_errors,
        )
        return scheduler.finish(scheduler.submit(plan))
