import argparse
import concurrent.futures
import datetime as dt
import os
import shutil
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
from .scanner import ScanError, ScanResult, scan_target, target_directory_name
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
    table.add_row("Evidence", Text(str(result.directory)))
    console.print()
    console.print(table)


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

    if args.udp and os.name != "nt":
        errors.print(
            Text.assemble(
                ("[!]", "yellow"),
                " UDP scanning may require root or raw-socket privileges; "
                "Nmap errors will be recorded in each target's scanpilot.log.",
            )
        )

    console.print(Text(f"ScanPilot {__version__}", style="bold cyan"))
    console.print()
    console.print(Text.assemble(("[*]", "cyan"), f" {len(targets)} target(s)"))
    console.print(Text.assemble(("[*]", "cyan"), f" Evidence directory: {run_directory}"))
    console.print()
    failures = 0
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
            console.print(Text.assemble(("[*]", "cyan"), f" {target}: {phase}"))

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
                _print_result(future.result(), console)
            except ScanError as exc:
                failures += 1
                errors.print(Text.assemble(("[-]", "red"), f" {target}: {exc}"))
            finally:
                progress.advance(task)

    style = "yellow" if failures else "green"
    console.print()
    console.print(
        Text.assemble(
            ("[+]" if not failures else "[!]", style),
            f" Finished: {len(targets) - failures} completed, {failures} failed.",
        )
    )
    return 1 if failures else 0
