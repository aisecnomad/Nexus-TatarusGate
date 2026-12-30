"""Report and enforce expiry deadlines on dated repository inputs (QL-13).

Scans the repository's dated security and engineering inputs using only the
Python 3.12 standard library (so it runs before pip installation in CI):

1. ``tools/ci/image-scan-exceptions.json`` — Trivy exception ``expires_at`` UTC timestamps.
2. ``osv-scanner.toml`` — ``[[IgnoredVulns]]`` ``ignoreUntil`` ISO dates.
3. ``deploy/distribution/policy/engineering/trust-roots.json`` — root and signer ``not_after`` epoch ms.
4. ``deploy/distribution/policy/engineering/verification.json`` — ``expires_at_ms`` epoch ms.

File reads reject symlinks (``O_NOFOLLOW``), non-regular files, and oversized payloads.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import errno
import json
import os
import stat
import sys
import tomllib
from pathlib import Path
from typing import Any

MAX_INPUT_BYTES = 1024 * 1024  # 1 MiB ceiling per metadata file


@dataclasses.dataclass(frozen=True)
class DatedInput:
    """One dated input extracted from repository configuration."""

    source: str
    label: str
    expires_at: dt.datetime


@dataclasses.dataclass(frozen=True)
class InputFinding:
    """Evaluation outcome for a single dated input."""

    source: str
    label: str
    expires_at: str
    days_remaining: float
    status: str  # "ok" | "warning" | "expired"


def _read_regular_file(path: Path, max_bytes: int = MAX_INPUT_BYTES) -> bytes:
    """Read a regular file without following symlinks and within a strict size cap."""
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"{path}: symlinks are refused") from exc
        raise ValueError(f"{path}: cannot open file ({exc.strerror})") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{path}: expected a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"{path}: file exceeds {max_bytes} byte limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{path}: file exceeds {max_bytes} byte limit")
            chunks.append(chunk)
        if total != st.st_size:
            raise ValueError(f"{path}: file changed while reading")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {token}")


def _load_json_object(path: Path) -> dict[str, Any]:
    raw = _read_regular_file(path).decode("utf-8")
    data = json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_json_constant,
    )
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a top-level JSON object")
    return data


def _parse_utc_timestamp(value: Any, context: str) -> dt.datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError(f"{context}: expected RFC 3339 UTC timestamp ending in 'Z'")
    parsed = dt.datetime.fromisoformat(value[:-1] + "+00:00")
    if parsed.tzinfo is None:
        raise ValueError(f"{context}: timestamp must include UTC timezone")
    return parsed.astimezone(dt.timezone.utc)


def _parse_epoch_ms(value: Any, context: str) -> dt.datetime:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{context}: expected positive integer epoch milliseconds")
    try:
        return dt.datetime.fromtimestamp(value / 1000.0, tz=dt.timezone.utc)
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError(f"{context}: invalid epoch millisecond value {value}") from exc


def _parse_iso_date_start_utc(value: Any, context: str) -> dt.datetime:
    if isinstance(value, dt.datetime):
        if value.tzinfo is None:
            raise ValueError(f"{context}: datetime must include timezone")
        return value.astimezone(dt.timezone.utc)
    if isinstance(value, dt.date):
        return dt.datetime(value.year, value.month, value.day, tzinfo=dt.timezone.utc)
    if isinstance(value, str):
        parsed = dt.date.fromisoformat(value)
        return dt.datetime(parsed.year, parsed.month, parsed.day, tzinfo=dt.timezone.utc)
    raise ValueError(f"{context}: expected ISO date or datetime")


def collect_dated_inputs(root: Path) -> list[DatedInput]:
    """Extract all known dated inputs relative to repository ``root``."""
    items: list[DatedInput] = []

    exc_path = root / "tools/ci/image-scan-exceptions.json"
    if exc_path.exists() or exc_path.is_symlink():
        doc = _load_json_object(exc_path)
        exceptions = doc.get("exceptions")
        if not isinstance(exceptions, list):
            raise ValueError(f"{exc_path}: 'exceptions' must be a list")
        for idx, entry in enumerate(exceptions):
            if not isinstance(entry, dict):
                raise ValueError(f"{exc_path}: exceptions[{idx}] must be an object")
            image = str(entry.get("image", "?"))
            cve = str(entry.get("cve", "?"))
            expires = _parse_utc_timestamp(
                entry.get("expires_at"), f"{exc_path}:exceptions[{idx}].expires_at"
            )
            items.append(
                DatedInput(
                    source="tools/ci/image-scan-exceptions.json",
                    label=f"{image}:{cve}",
                    expires_at=expires,
                )
            )

    osv_path = root / "osv-scanner.toml"
    if osv_path.exists() or osv_path.is_symlink():
        raw_toml = _read_regular_file(osv_path).decode("utf-8")
        toml_doc = tomllib.loads(raw_toml)
        ignored = toml_doc.get("IgnoredVulns", [])
        if not isinstance(ignored, list):
            raise ValueError(f"{osv_path}: 'IgnoredVulns' must be a list")
        for idx, entry in enumerate(ignored):
            if not isinstance(entry, dict):
                raise ValueError(f"{osv_path}: IgnoredVulns[{idx}] must be a table")
            vuln_id = str(entry.get("id", "?"))
            expires = _parse_iso_date_start_utc(
                entry.get("ignoreUntil"), f"{osv_path}:IgnoredVulns[{idx}].ignoreUntil"
            )
            items.append(
                DatedInput(
                    source="osv-scanner.toml",
                    label=vuln_id,
                    expires_at=expires,
                )
            )

    roots_path = root / "deploy/distribution/policy/engineering/trust-roots.json"
    if roots_path.exists() or roots_path.is_symlink():
        doc = _load_json_object(roots_path)
        for section, name_key in (("roots", "class"), ("signers", "subject")):
            entries = doc.get(section)
            if not isinstance(entries, list):
                raise ValueError(f"{roots_path}: '{section}' must be a list")
            for idx, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    raise ValueError(f"{roots_path}: {section}[{idx}] must be an object")
                label = f"{section}:{entry.get(name_key, idx)}"
                expires = _parse_epoch_ms(
                    entry.get("not_after"), f"{roots_path}:{section}[{idx}].not_after"
                )
                items.append(
                    DatedInput(
                        source="deploy/distribution/policy/engineering/trust-roots.json",
                        label=label,
                        expires_at=expires,
                    )
                )

    ver_path = root / "deploy/distribution/policy/engineering/verification.json"
    if ver_path.exists() or ver_path.is_symlink():
        doc = _load_json_object(ver_path)
        expires = _parse_epoch_ms(
            doc.get("expires_at_ms"), f"{ver_path}:expires_at_ms"
        )
        items.append(
            DatedInput(
                source="deploy/distribution/policy/engineering/verification.json",
                label="engineering-floor-publication",
                expires_at=expires,
            )
        )

    return items


def _evaluate_with_exact(
    items: list[DatedInput],
    as_of: dt.datetime,
    warn_days: int = 30,
) -> list[tuple[InputFinding, float]]:
    as_of_utc = as_of.astimezone(dt.timezone.utc)
    evaluated: list[tuple[InputFinding, float]] = []
    for item in items:
        delta_days = (item.expires_at - as_of_utc).total_seconds() / 86400.0
        if delta_days <= 0:
            status = "expired"
        elif delta_days <= warn_days:
            status = "warning"
        else:
            status = "ok"
        evaluated.append(
            (
                InputFinding(
                    source=item.source,
                    label=item.label,
                    expires_at=item.expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    days_remaining=round(delta_days, 2),
                    status=status,
                ),
                delta_days,
            )
        )
    return evaluated


def evaluate_inputs(
    items: list[DatedInput],
    as_of: dt.datetime,
    warn_days: int = 30,
) -> list[InputFinding]:
    """Classify each dated input relative to ``as_of``."""
    return [finding for finding, _ in _evaluate_with_exact(items, as_of, warn_days=warn_days)]


def _sanitize_for_terminal(text: str) -> str:
    return "".join(ch if 0x20 <= ord(ch) <= 0x7E and ch != "%" else "?" for ch in text)


def _escape_workflow_prop(text: str) -> str:
    return (
        _sanitize_for_terminal(text)
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check expiry dates of scan exceptions, OSV ignores, and dated engineering fixtures (QL-13)."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Repository root directory",
    )
    parser.add_argument(
        "--as-of",
        default=None,
        help="RFC 3339 UTC evaluation timestamp (default: current UTC time)",
    )
    parser.add_argument(
        "--warn-days",
        type=int,
        default=30,
        help="Warn when inputs expire within this many days (default: 30)",
    )
    parser.add_argument(
        "--fail-within-days",
        type=int,
        default=0,
        help="Exit non-zero when inputs expire within this many days (default: 0, expired only)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON report to stdout",
    )
    args = parser.parse_args(argv)

    if args.warn_days < 0 or args.fail_within_days < 0:
        print("error: day thresholds must be non-negative", file=sys.stderr)
        return 2

    try:
        as_of = (
            _parse_utc_timestamp(args.as_of, "--as-of")
            if args.as_of is not None
            else dt.datetime.now(tz=dt.timezone.utc)
        )
        items = collect_dated_inputs(args.root)
    except (ValueError, tomllib.TOMLDecodeError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        print(f"error: {_sanitize_for_terminal(str(exc))}", file=sys.stderr)
        return 2

    evaluated = _evaluate_with_exact(items, as_of, warn_days=args.warn_days)
    findings = [f for f, _ in evaluated]
    failing = [f for f, delta_days in evaluated if delta_days <= args.fail_within_days]
    warnings = [f for f in findings if f.status == "warning"]

    if args.json:
        print(
            json.dumps(
                {
                    "schema": "tatarus.expiring-inputs/v1",
                    "as_of": as_of.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "warn_days": args.warn_days,
                    "fail_within_days": args.fail_within_days,
                    "findings": [dataclasses.asdict(f) for f in findings],
                },
                indent=2,
            )
        )
    else:
        for f in findings:
            src = _escape_workflow_prop(f.source)
            lbl = _sanitize_for_terminal(f.label)
            if f.status == "expired":
                print(
                    f"::error file={src}::EXPIRED {lbl} at {f.expires_at} ({f.days_remaining:.1f}d)"
                )
            elif f.status == "warning":
                print(
                    f"::warning file={src}::EXPIRING SOON {lbl} at {f.expires_at} ({f.days_remaining:.1f}d remaining)"
                )
            else:
                print(f"ok {_sanitize_for_terminal(f.source)} {lbl} expires {f.expires_at} ({f.days_remaining:.1f}d remaining)")
        print(
            f"checked {len(findings)} dated input(s): {len(warnings)} warning(s), {len(failing)} failing"
        )

    return 1 if failing else 0


if __name__ == "__main__":
    raise SystemExit(main())
