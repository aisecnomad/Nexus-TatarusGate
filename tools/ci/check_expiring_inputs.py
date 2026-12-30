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
import re
import stat
import sys
import tomllib
from pathlib import Path
from typing import Any

MAX_INPUT_BYTES = 1024 * 1024  # 1 MiB ceiling per metadata file
_RFC3339_UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z$"
)
_ISO_DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")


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


def _open_root_dir(root: Path) -> int:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        return os.open(root, flags)
    except OSError as exc:
        raise ValueError(f"{root}: cannot open root directory ({exc.strerror})") from exc


def _read_regular_file(
    root: Path, rel_path: str, max_bytes: int = MAX_INPUT_BYTES
) -> bytes:
    """Read a repo-relative regular file by walking each component with O_NOFOLLOW."""
    parts = rel_path.split("/")
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"{rel_path}: invalid relative input path")
    dir_flags = os.O_RDONLY
    file_flags = os.O_RDONLY
    for flag_name, target in (
        ("O_DIRECTORY", "dir"),
        ("O_NOFOLLOW", "both"),
        ("O_CLOEXEC", "both"),
        ("O_NONBLOCK", "file"),
    ):
        val = getattr(os, flag_name, 0)
        if target in ("dir", "both"):
            dir_flags |= val
        if target in ("file", "both"):
            file_flags |= val
    dir_fd = _open_root_dir(root)
    fd = -1
    try:
        for segment in parts[:-1]:
            try:
                next_fd = os.open(segment, dir_flags, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(f"{rel_path}: symlinks are refused") from exc
                if exc.errno == errno.ENOTDIR:
                    try:
                        if stat.S_ISLNK(os.stat(segment, dir_fd=dir_fd, follow_symlinks=False).st_mode):
                            raise ValueError(f"{rel_path}: symlinks are refused") from exc
                    except OSError:
                        pass
                    raise ValueError(f"{rel_path}: expected a directory component") from exc
                if exc.errno == errno.ENOENT:
                    raise ValueError(f"{rel_path}: required input file is missing") from exc
                raise ValueError(f"{rel_path}: cannot open directory ({exc.strerror})") from exc
            os.close(dir_fd)
            dir_fd = next_fd
        try:
            fd = os.open(parts[-1], file_flags, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"{rel_path}: symlinks are refused") from exc
            if exc.errno == errno.ENOENT:
                raise ValueError(f"{rel_path}: required input file is missing") from exc
            raise ValueError(f"{rel_path}: cannot open file ({exc.strerror})") from exc
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{rel_path}: expected a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"{rel_path}: file exceeds {max_bytes} byte limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{rel_path}: file exceeds {max_bytes} byte limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dir_fd)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"disallowed JSON constant: {token}")


def _load_json_object(root: Path, rel_path: str) -> dict[str, Any]:
    raw = _read_regular_file(root, rel_path).decode("utf-8")
    data = json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_json_constant,
    )
    if not isinstance(data, dict):
        raise ValueError(f"{rel_path}: expected a top-level JSON object")
    return data


def _require_nonempty_str(value: Any, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{context}: expected a non-empty string")
    return value


def _parse_utc_timestamp(value: Any, context: str) -> dt.datetime:
    if not isinstance(value, str) or not _RFC3339_UTC_RE.fullmatch(value):
        raise ValueError(f"{context}: expected RFC 3339 UTC timestamp ending in 'Z'")
    base, _, frac = value[:-1].partition(".")
    if frac:
        # datetime.fromisoformat supports up to microsecond precision; truncate
        # sub-microsecond digits toward zero (fail-closed for expiry checks).
        normalized = f"{base}.{frac[:6].ljust(6, '0')}+00:00"
    else:
        normalized = f"{base}+00:00"
    parsed = dt.datetime.fromisoformat(normalized)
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
    if isinstance(value, str) and _ISO_DATE_RE.fullmatch(value):
        parsed = dt.date.fromisoformat(value)
        return dt.datetime(parsed.year, parsed.month, parsed.day, tzinfo=dt.timezone.utc)
    raise ValueError(f"{context}: expected ISO date or datetime")


def collect_dated_inputs(root: Path) -> list[DatedInput]:
    """Extract all required dated inputs relative to repository ``root``."""
    items: list[DatedInput] = []

    exc_rel = "tools/ci/image-scan-exceptions.json"
    doc = _load_json_object(root, exc_rel)
    exceptions = doc.get("exceptions")
    if not isinstance(exceptions, list):
        raise ValueError(f"{exc_rel}: 'exceptions' must be a list")
    for idx, entry in enumerate(exceptions):
        if not isinstance(entry, dict):
            raise ValueError(f"{exc_rel}: exceptions[{idx}] must be an object")
        image = _require_nonempty_str(entry.get("image"), f"{exc_rel}:exceptions[{idx}].image")
        cve = _require_nonempty_str(entry.get("cve"), f"{exc_rel}:exceptions[{idx}].cve")
        expires = _parse_utc_timestamp(
            entry.get("expires_at"), f"{exc_rel}:exceptions[{idx}].expires_at"
        )
        items.append(
            DatedInput(
                source=exc_rel,
                label=f"{image}:{cve}",
                expires_at=expires,
            )
        )

    osv_rel = "osv-scanner.toml"
    raw_toml = _read_regular_file(root, osv_rel).decode("utf-8")
    toml_doc = tomllib.loads(raw_toml)
    ignored = toml_doc.get("IgnoredVulns", [])
    if not isinstance(ignored, list):
        raise ValueError(f"{osv_rel}: 'IgnoredVulns' must be a list")
    for idx, entry in enumerate(ignored):
        if not isinstance(entry, dict):
            raise ValueError(f"{osv_rel}: IgnoredVulns[{idx}] must be a table")
        vuln_id = _require_nonempty_str(entry.get("id"), f"{osv_rel}:IgnoredVulns[{idx}].id")
        expires = _parse_iso_date_start_utc(
            entry.get("ignoreUntil"), f"{osv_rel}:IgnoredVulns[{idx}].ignoreUntil"
        )
        items.append(
            DatedInput(
                source=osv_rel,
                label=vuln_id,
                expires_at=expires,
            )
        )

    roots_rel = "deploy/distribution/policy/engineering/trust-roots.json"
    doc = _load_json_object(root, roots_rel)
    for section, name_key in (("roots", "class"), ("signers", "subject")):
        entries = doc.get(section)
        if not isinstance(entries, list) or not entries:
            raise ValueError(f"{roots_rel}: '{section}' must be a non-empty list")
        for idx, entry in enumerate(entries):
            if not isinstance(entry, dict):
                raise ValueError(f"{roots_rel}: {section}[{idx}] must be an object")
            name = _require_nonempty_str(
                entry.get(name_key), f"{roots_rel}:{section}[{idx}].{name_key}"
            )
            expires = _parse_epoch_ms(
                entry.get("not_after"), f"{roots_rel}:{section}[{idx}].not_after"
            )
            items.append(
                DatedInput(
                    source=roots_rel,
                    label=f"{section}:{name}",
                    expires_at=expires,
                )
            )

    ver_rel = "deploy/distribution/policy/engineering/verification.json"
    doc = _load_json_object(root, ver_rel)
    expires = _parse_epoch_ms(
        doc.get("expires_at_ms"), f"{ver_rel}:expires_at_ms"
    )
    items.append(
        DatedInput(
            source=ver_rel,
            label="engineering-floor-publication",
            expires_at=expires,
        )
    )

    return items


def evaluate_inputs_with_deltas(
    items: list[DatedInput],
    as_of: dt.datetime,
    warn_days: int = 30,
) -> list[tuple[InputFinding, float]]:
    """Classify each dated input relative to ``as_of`` and return unrounded day deltas."""
    as_of_utc = as_of.astimezone(dt.timezone.utc)
    results: list[tuple[InputFinding, float]] = []
    for item in items:
        delta_days = (item.expires_at - as_of_utc).total_seconds() / 86400.0
        if delta_days <= 0:
            status = "expired"
        elif delta_days <= warn_days:
            status = "warning"
        else:
            status = "ok"
        results.append(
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
    return results


def evaluate_inputs(
    items: list[DatedInput],
    as_of: dt.datetime,
    warn_days: int = 30,
) -> list[InputFinding]:
    """Classify each dated input relative to ``as_of``."""
    return [finding for finding, _ in evaluate_inputs_with_deltas(items, as_of, warn_days)]


def _sanitize_for_terminal(text: str) -> str:
    return "".join(ch if 0x20 <= ord(ch) <= 0x7E else "?" for ch in text)


def _escape_gha_property(text: str) -> str:
    return (
        _sanitize_for_terminal(text)
        .replace("%", "%25")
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
    except (
        ValueError,
        OSError,
        RecursionError,
        tomllib.TOMLDecodeError,
        json.JSONDecodeError,
        UnicodeDecodeError,
    ) as exc:
        print(f"error: {_sanitize_for_terminal(str(exc))}", file=sys.stderr)
        return 2

    evaluated = evaluate_inputs_with_deltas(items, as_of, warn_days=args.warn_days)
    findings = [f for f, _ in evaluated]
    failing = [f for f, delta in evaluated if delta <= args.fail_within_days]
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
            src = _escape_gha_property(f.source)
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
                print(
                    f"ok {_sanitize_for_terminal(f.source)} {lbl} expires {f.expires_at} ({f.days_remaining:.1f}d remaining)"
                )
        print(
            f"checked {len(findings)} dated input(s): {len(warnings)} warning(s), {len(failing)} failing"
        )

    return 1 if failing else 0


if __name__ == "__main__":
    raise SystemExit(main())
