import ipaddress
import re
from pathlib import Path

_HOST_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


class TargetError(ValueError):
    """Raised when a target is not a single IP address or hostname."""


def validate_target(target: str) -> str:
    value = target.strip()
    if not value or value.startswith("-") or any(char.isspace() for char in value):
        raise TargetError(f"Invalid target: {target!r}")

    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass

    if re.fullmatch(r"[0-9.]+", value) or re.fullmatch(
        r"(?:[0-9]+|[0-9]+-[0-9]+)(?:\.(?:[0-9]+|[0-9]+-[0-9]+)){3}",
        value,
    ):
        raise TargetError(f"Invalid IP address: {target!r}")

    hostname = value[:-1] if value.endswith(".") else value
    if len(hostname) > 253:
        raise TargetError(f"Invalid hostname: {target!r}")
    labels = hostname.split(".")
    if not labels or any(not _HOST_LABEL.fullmatch(label) for label in labels):
        raise TargetError(f"Invalid target: {target!r}")
    return hostname


def load_targets(target_file: Path) -> list[str]:
    try:
        lines = target_file.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise TargetError(f"Unable to read targets file {target_file}: {exc}") from exc

    targets: list[str] = []
    seen: set[str] = set()
    for line_number, line in enumerate(lines, start=1):
        candidate = line.partition("#")[0].strip()
        if not candidate:
            continue
        try:
            target = validate_target(candidate)
        except TargetError as exc:
            raise TargetError(
                f"Invalid target on line {line_number} of {target_file}: {exc}"
            ) from exc
        if target not in seen:
            seen.add(target)
            targets.append(target)

    if not targets:
        raise TargetError(f"No targets found in {target_file}")
    return targets
