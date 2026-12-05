import argparse
import concurrent.futures
import datetime as dt
import os
import shutil
import sys
from pathlib import Path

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
        description="A cautious Nmap wrapper for explicitly authorized labs.",
        epilog="Only scan systems you are authorized to assess.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    targets = parser.add_mutually_exclusive_group(required=True)
    targets.add_argument("target", nargs="?", help="single IP address or hostname")
    targets.add_argument("-iL", "--targets-file", type=Path, help="one target per line")
    parser.add_argument(
        "--authorized",
        action="store_true",
        required=True,
        help="confirm you are authorized to scan every listed target",
    )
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


def _new_run_directory(base: Path) -> Path:
    timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    run_directory = base / f"scanpilot-{timestamp}"
    run_directory.mkdir(parents=True, exist_ok=False)
    return run_directory


def _scan_one(target: str, args: argparse.Namespace, run_directory: Path) -> ScanResult:
    return scan_target(
        target=target,
        directory=run_directory / target_directory_name(target),
        timing=args.timing,
        timeout=args.timeout,
        udp=args.udp,
        udp_top_ports=args.udp_top_ports,
        nmap=args.nmap,
    )


def _print_result(result: ScanResult) -> None:
    tcp = ", ".join(map(str, result.tcp_open)) or "none"
    udp = ", ".join(map(str, result.udp_open)) or "none"
    ambiguous = ", ".join(map(str, result.udp_ambiguous)) or "none"
    print(f"[OK] {result.target}")
    print(f"  TCP open: {tcp}")
    if result.udp_open or result.udp_ambiguous or (result.directory / "udp-ports.xml").exists():
        print(f"  UDP open: {udp}")
        print(f"  UDP open|filtered (ambiguous): {ambiguous}")
    print(f"  Evidence: {result.directory}")


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        targets = _get_targets(args)
        nmap_path = shutil.which(args.nmap)
        if nmap_path is None:
            raise ScanError(f"Nmap executable not found: {args.nmap}")
        args.nmap = nmap_path
        run_directory = _new_run_directory(args.output_dir)
    except (TargetError, ScanError, OSError, ValueError) as exc:
        print(f"scanpilot: error: {exc}", file=sys.stderr)
        return 2

    if args.udp and os.name != "nt":
        print(
            "Note: UDP scanning may require root or raw-socket privileges; "
            "Nmap errors will be recorded in each target's scanpilot.log.",
            file=sys.stderr,
        )

    print(f"ScanPilot {__version__}: {len(targets)} target(s)")
    print(f"Evidence directory: {run_directory}")
    failures = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as executor:
        futures = {
            executor.submit(_scan_one, target, args, run_directory): target
            for target in targets
        }
        for future in concurrent.futures.as_completed(futures):
            target = futures[future]
            try:
                _print_result(future.result())
            except ScanError as exc:
                failures += 1
                print(f"[FAILED] {target}: {exc}", file=sys.stderr)

    print(f"Finished: {len(targets) - failures} completed, {failures} failed.")
    return 1 if failures else 0
