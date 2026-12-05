import argparse
import concurrent.futures
import datetime as dt
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Callable

from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text

from . import __version__
from .scanner import (
    ScanError,
    ScanResult,
    WebService,
    _web_url,
    scan_target,
    target_directory_name,
)
from .service_checks import ServiceCheck, run_service_checks
from .targets import TargetError, load_targets, validate_target


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scanpilot",
        description="A cautious Nmap wrapper for authorized labs.",
        epilog="Only scan systems you are authorized to assess.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    targets = parser.add_mutually_exclusive_group(required=True)
    targets.add_argument("target", nargs="?", help="single IP address or hostname")
    targets.add_argument("-iL", "--targets-file", type=Path, help="one target per line")
    parser.add_argument("--udp", action="store_true", help="also scan selected UDP ports")
    parser.add_argument(
        "--udp-top-ports",
        type=int,
        choices=(20, 100, 1000),
        default=100,
        help="number of common UDP ports to check when --udp is enabled (default: 100)",
    )
    parser.add_argument("--jobs", type=_positive_int, choices=range(1, 5), default=1)
    parser.add_argument("--timeout", type=_positive_int, default=1200)
    parser.add_argument("--timing", type=int, choices=(2, 3, 4), default=3)
    parser.add_argument("--output-dir", type=Path, default=Path("scans"))
    parser.add_argument("--nmap", default="nmap", help="Nmap executable or path")
    parser.add_argument(
        "--wordlist",
        type=Path,
        default=Path("/usr/share/seclists/Discovery/Web-Content/raft-medium-directories-lowercase.txt"),
        help="wordlist for optional ffuf scans",
    )
    return parser


def _get_targets(args: argparse.Namespace) -> list[str]:
    if args.target is not None:
        return [validate_target(args.target)]
    return load_targets(args.targets_file)


def _new_run_directory(base: Path, label: str) -> Path:
    timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    name = f"{target_directory_name(label)}_{timestamp}"
    base.mkdir(parents=True, exist_ok=True)
    suffix = 1
    while True:
        run_directory = base / (name if suffix == 1 else f"{name}_{suffix}")
        try:
            run_directory.mkdir(exist_ok=False)
            return run_directory
        except FileExistsError:
            suffix += 1


def _scan_one(
    target: str,
    args: argparse.Namespace,
    run_directory: Path,
    on_phase: Callable[[str], None],
) -> ScanResult:
    return scan_target(
        target=target,
        directory=run_directory / target_directory_name(target),
        timing=args.timing,
        timeout=args.timeout,
        udp=args.udp,
        udp_top_ports=args.udp_top_ports,
        nmap=args.nmap,
        on_phase=on_phase,
    )


def _print_result(result: ScanResult, console: Console) -> None:
    tcp = ", ".join(map(str, result.tcp_open)) or "none"
    udp = ", ".join(map(str, result.udp_open)) or "none"
    ambiguous = ", ".join(map(str, result.udp_ambiguous)) or "none"
    table = Table(title=Text(result.target, style="bold cyan"), title_justify="left")
    table.add_column("Result", style="cyan")
    table.add_column("Details")
    table.add_row("TCP open", tcp)
    if result.udp_open or result.udp_ambiguous or (result.directory / "udp-ports.xml").exists():
        table.add_row("UDP open", udp)
        table.add_row("UDP open|filtered (ambiguous)", ambiguous)
    if result.web_services:
        table.add_row(
            "Web services",
            Text("\n".join(_web_url(result.target, service) for service in result.web_services)),
        )
    table.add_row("Evidence", Text(str(result.directory)))
    console.print()
    console.print(table)


def _print_checks(result: ScanResult, timeout: int, console: Console, errors: Console) -> int:
    if not result.services:
        return 0
    console.print()

    def announce(service: str, action: str) -> None:
        console.print(Text.assemble(("[*]", "cyan"), f" {result.target} {service}: {action}"))

    def display(check: ServiceCheck) -> None:
        symbol, style = {
            "success": ("[+]", "green"),
            "negative": ("[!]", "yellow"),
            "skipped": ("[!]", "yellow"),
            "error": ("[-]", "red"),
        }[check.status]
        details = "".join(
            char if char in "\n\t" or char.isprintable() else f"\\x{ord(char):02x}"
            for char in check.details
        )
        destination = errors if check.status == "error" else console
        destination.print(Text.assemble(
            (symbol, style), f" {result.target} {check.service}: {details}"
        ))

    checks = run_service_checks(result, min(timeout, 15), announce, display)
    if not checks:
        return 0
    failures = sum(check.status == "error" for check in checks)
    evidence = result.directory / "service-checks.txt"
    try:
        evidence.write_text(
            "\n\n".join(
                f"{check.service}: {check.action} [{check.status}]\n{check.details}"
                for check in checks
            ) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        errors.print(Text.assemble(("[-]", "red"), f" Cannot write {evidence}: {exc}"))
        failures += 1
    return failures


def _run_ffuf(result: ScanResult, service: WebService, wordlist: Path) -> Path:
    ffuf = shutil.which("ffuf")
    if ffuf is None:
        raise ScanError("ffuf executable not found on PATH")
    if not wordlist.is_file():
        raise ScanError(f"ffuf wordlist not found: {wordlist}; use --wordlist to select one")
    output = result.directory / f"ffuf-{service.scheme}-{service.port}.json"
    command = [
        ffuf, "-u", f"{_web_url(result.target, service)}/FUZZ", "-w", str(wordlist),
        "-ac", "-c", "-ic", "-recursion", "-recursion-depth", "3", "-o", str(output),
        "-of", "json",
    ]
    try:
        completed = subprocess.run(command, check=False)
    except OSError as exc:
        raise ScanError(f"Unable to run ffuf: {exc}") from exc
    if completed.returncode != 0:
        raise ScanError(
            f"ffuf exited with status {completed.returncode} "
            f"for {_web_url(result.target, service)}"
        )
    return output


def _prompt_ffuf(results: list[ScanResult], wordlist: Path, console: Console, errors: Console) -> int:
    web_targets = [
        (result, service)
        for result in results
        for service in result.web_services
    ]
    if not web_targets:
        return 0
    if not sys.stdin.isatty() or not console.is_terminal:
        errors.print(
            Text.assemble(
                ("[!]", "yellow"),
                " Web services detected; ffuf prompts skipped in non-interactive mode.",
            )
        )
        return 0

    failures = 0
    for result, service in web_targets:
        url = _web_url(result.target, service)
        while True:
            try:
                answer = console.input(Text(f"\nRun ffuf against {url}? [y/N]: ")).strip().lower()
            except EOFError:
                errors.print(
                    Text.assemble(("[-]", "red"), " Input ended; remaining ffuf prompts skipped.")
                )
                return failures + 1
            if answer in {"", "n", "no", "y", "yes"}:
                break
            console.print(Text("Please enter y or n.", style="yellow"))
        if answer not in {"y", "yes"}:
            continue
        while not wordlist.is_file():
            errors.print(Text.assemble(("[!]", "yellow"), f" Wordlist not found: {wordlist}"))
            try:
                path = console.input(Text("Wordlist path (leave blank to skip): ")).strip()
            except EOFError:
                errors.print(Text.assemble(("[-]", "red"), " Input ended; ffuf scan skipped."))
                return failures + 1
            if not path:
                console.print(Text.assemble(("[!]", "yellow"), " ffuf scan skipped."))
                break
            try:
                wordlist = Path(path).expanduser()
            except RuntimeError as exc:
                errors.print(Text.assemble(("[-]", "red"), f" Invalid wordlist path: {exc}"))
        if not wordlist.is_file():
            continue
        console.print(Text.assemble(("[*]", "cyan"), f" Running ffuf against {url}"))
        try:
            output = _run_ffuf(result, service, wordlist)
        except ScanError as exc:
            failures += 1
            errors.print(Text.assemble(("[-]", "red"), f" {exc}"))
        else:
            console.print(Text.assemble(("[+]", "green"), f" ffuf results: {output}"))
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    console = Console()
    errors = Console(stderr=True)
    try:
        targets = _get_targets(args)
        nmap_path = shutil.which(args.nmap)
        if nmap_path is None:
            raise ScanError(f"Nmap executable not found: {args.nmap}")
        args.nmap = nmap_path
        label = targets[0] if args.target is not None else args.targets_file.name
        run_directory = _new_run_directory(args.output_dir, label)
    except (TargetError, ScanError, OSError, ValueError) as exc:
        errors.print(Text.assemble(("[-]", "red"), f" {exc}"))
        return 2

    console.print(Text(f"ScanPilot {__version__}", style="bold cyan"))
    console.print()
    if args.udp and os.name != "nt":
        errors.print(
            Text.assemble(
                ("[!]", "yellow"),
                " UDP scanning may require root or raw-socket privileges; "
                "Nmap errors will be recorded in each target's scanpilot.log.",
            )
        )
        console.print()
    console.print(Text.assemble(("[*]", "cyan"), f" {len(targets)} target(s)"))
    console.print(Text.assemble(("[*]", "cyan"), f" Evidence directory: {run_directory}"))
    console.print()
    failures = 0
    check_failures = 0
    completed_results: list[ScanResult] = []
    with Progress(
        SpinnerColumn(),
        TextColumn("[cyan]Targets"),
        BarColumn(),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
        disable=not console.is_terminal,
    ) as progress, concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as executor:
        task = progress.add_task("Targets", total=len(targets))

        def announce(target: str, phase: str) -> None:
            label = phase[:1].upper() + phase[1:]
            console.print(Text.assemble(("[*]", "cyan"), f" {target}: {label}"))

        futures = {
            executor.submit(
                _scan_one,
                target,
                args,
                run_directory,
                lambda phase, target=target: announce(target, phase),
            ): target
            for target in targets
        }
        for future in concurrent.futures.as_completed(futures):
            target = futures[future]
            try:
                result = future.result()
                completed_results.append(result)
                _print_result(result, console)
                check_failures += _print_checks(result, args.timeout, console, errors)
            except ScanError as exc:
                failures += 1
                errors.print(Text.assemble(("[-]", "red"), f" {target}: {exc}"))
            finally:
                progress.advance(task)

    ffuf_failures = _prompt_ffuf(completed_results, args.wordlist, console, errors)
    style = "yellow" if failures or check_failures or ffuf_failures else "green"
    summary = f" Finished: {len(targets) - failures} completed, {failures} failed."
    if check_failures:
        summary += f" Service check errors: {check_failures}."
    if ffuf_failures:
        summary += f" ffuf failures: {ffuf_failures}."
    console.print()
    console.print(
        Text.assemble(
            ("[!]" if failures or check_failures or ffuf_failures else "[+]", style),
            summary,
        )
    )
    return 1 if failures or check_failures or ffuf_failures else 0
