#!/usr/bin/env python3
"""Report dated security and release inputs ahead of expiry (`QL-13`).

Inspects every repository artifact carrying an explicit expiry date:
  - ``deploy/distribution/policy/engineering/verification.json`` (``expires_at_ms``)
  - ``tools/ci/image-scan-exceptions.json`` (``exceptions[*].expires_at``)
  - ``osv-scanner.toml`` (``IgnoredVulns[*].ignoreUntil``)

All files are opened with ``O_NOFOLLOW | O_NONBLOCK | O_NOCTTY`` and verified via
``fstat`` to be bounded regular files. JSON files are parsed with duplicate-key
and non-finite-constant rejection; TOML files are parsed with standard-library
``tomllib``.

Usage:
    python3 tools/ci/check_dated_inputs.py --warn-days 30 --fail-days 0
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
import json
import os
from pathlib import Path
import stat
import sys
import tomllib
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
MAX_INPUT_BYTES = 4 * 1024 * 1024
EPOCHS_START = datetime(1970, 1, 1, tzinfo=timezone.utc)


class DatedInputError(ValueError):
    """Raised when a dated input file is missing, unsafe to open, or malformed."""


@dataclass(frozen=True)
class DatedEntry:
    source: str
    item: str
    expires_at: datetime
    status: str  # "ok", "warning", "failing"
    remaining_seconds: float

    @property
    def remaining_days(self) -> float:
        return self.remaining_seconds / 86400.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "item": self.item,
            "expires_at": _format_utc(self.expires_at),
            "status": self.status,
            "remaining_days": round(self.remaining_days, 3),
        }


def _sanitize_text(value: str) -> str:
    return "".join(" " if ord(ch) < 0x20 or ord(ch) == 0x7F else ch for ch in value)


def _format_utc(dt: datetime) -> str:
    utc = dt.astimezone(timezone.utc)
    if utc.microsecond:
        return utc.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return utc.isoformat(timespec="seconds").replace("+00:00", "Z")


def _read_regular_bytes(path: Path, max_bytes: int = MAX_INPUT_BYTES) -> bytes:
    text_path = os.fspath(path)
    if text_path.endswith(("/", "\\")):
        raise DatedInputError(f"{path}: trailing path separator is not allowed")

    flags = os.O_RDONLY
    for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_NOCTTY"):
        flags |= getattr(os, name, 0)

    try:
        fd = os.open(text_path, flags)
    except OSError as exc:
        raise DatedInputError(f"{path}: unable to open safely: {exc.strerror}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DatedInputError(f"{path}: not a regular file")
        if st.st_size > max_bytes:
            raise DatedInputError(
                f"{path}: size {st.st_size} exceeds limit {max_bytes} bytes"
            )
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)

    if len(data) > max_bytes:
        raise DatedInputError(f"{path}: file grew past limit {max_bytes} bytes while reading")
    return data


def _unique_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise DatedInputError(f"duplicate JSON key {key!r}")
        out[key] = value
    return out


def _reject_constant(token: str) -> Any:
    raise DatedInputError(f"invalid non-finite JSON constant {token!r}")


def _parse_strict_json(path: Path, raw: bytes) -> Any:
    try:
        text = raw.decode("utf-8")
        return json.loads(
            text,
            object_pairs_hook=_unique_object_pairs,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DatedInputError(f"{path}: invalid JSON: {exc}") from exc


def parse_utc_timestamp(value: Any, *, field_name: str, source: Path) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise DatedInputError(f"{source}: {field_name} must be a non-empty timestamp string")
    raw = value.strip()
    if raw.endswith(("Z", "z")):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise DatedInputError(f"{source}: invalid timestamp {field_name}={value!r}: {exc}") from exc
    if parsed.tzinfo is None:
        raise DatedInputError(f"{source}: timestamp {field_name}={value!r} must include timezone")
    return parsed.astimezone(timezone.utc)


def _load_engineering_verification(root: Path) -> list[tuple[str, str, datetime]]:
    rel = "deploy/distribution/policy/engineering/verification.json"
    path = root / rel
    doc = _parse_strict_json(path, _read_regular_bytes(path))
    if not isinstance(doc, dict):
        raise DatedInputError(f"{path}: expected JSON object")
    expires_ms = doc.get("expires_at_ms")
    if type(expires_ms) is not int or expires_ms <= 0:
        raise DatedInputError(f"{path}: expires_at_ms must be a positive integer")
    as_of_ms = doc.get("as_of_ms")
    if as_of_ms is not None and (type(as_of_ms) is not int or as_of_ms <= 0):
        raise DatedInputError(f"{path}: as_of_ms must be a positive integer when present")

    seconds, millis = divmod(expires_ms, 1000)
    expires_at = EPOCHS_START + timedelta(seconds=seconds, milliseconds=millis)
    return [(rel, "engineering-floor-issuer-and-signers", expires_at)]


def _load_image_scan_exceptions(root: Path) -> list[tuple[str, str, datetime]]:
    rel = "tools/ci/image-scan-exceptions.json"
    path = root / rel
    doc = _parse_strict_json(path, _read_regular_bytes(path))
    if not isinstance(doc, dict):
        raise DatedInputError(f"{path}: expected JSON object")
    if doc.get("schema") != "tatarusgate/image-scan-exceptions/v1":
        raise DatedInputError(f"{path}: unexpected schema {doc.get('schema')!r}")
    entries = doc.get("exceptions")
    if not isinstance(entries, list):
        raise DatedInputError(f"{path}: exceptions must be a list")

    parsed: list[tuple[str, str, datetime]] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise DatedInputError(f"{path}: exceptions[{idx}] must be an object")
        image = entry.get("image")
        cve = entry.get("cve")
        pkg = entry.get("package")
        for key, val in (("image", image), ("cve", cve), ("package", pkg)):
            if not isinstance(val, str) or not val.strip():
                raise DatedInputError(f"{path}: exceptions[{idx}].{key} must be a non-empty string")
        expires_at = parse_utc_timestamp(
            entry.get("expires_at"),
            field_name=f"exceptions[{idx}].expires_at",
            source=path,
        )
        label = f"{image.strip()}:{cve.strip()} ({pkg.strip()})"
        parsed.append((rel, label, expires_at))
    return parsed


def _load_osv_ignores(root: Path) -> list[tuple[str, str, datetime]]:
    rel = "osv-scanner.toml"
    path = root / rel
    raw = _read_regular_bytes(path)
    try:
        doc = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise DatedInputError(f"{path}: invalid TOML: {exc}") from exc

    ignored = doc.get("IgnoredVulns", [])
    if not isinstance(ignored, list):
        raise DatedInputError(f"{path}: IgnoredVulns must be an array of tables")

    parsed: list[tuple[str, str, datetime]] = []
    for idx, entry in enumerate(ignored):
        if not isinstance(entry, dict):
            raise DatedInputError(f"{path}: IgnoredVulns[{idx}] must be a table")
        vuln_id = entry.get("id")
        if not isinstance(vuln_id, str) or not vuln_id.strip():
            raise DatedInputError(f"{path}: IgnoredVulns[{idx}].id must be a non-empty string")
        until = entry.get("ignoreUntil")
        if isinstance(until, datetime):
            if until.tzinfo is None:
                raise DatedInputError(
                    f"{path}: IgnoredVulns[{idx}].ignoreUntil datetime must be timezone-aware"
                )
            expires_at = until.astimezone(timezone.utc)
        elif isinstance(until, date):
            expires_at = datetime(until.year, until.month, until.day, 0, 0, 0, tzinfo=timezone.utc)
        elif isinstance(until, str):
            raw_str = until.strip()
            if len(raw_str) == 10 and raw_str[4:5] == "-" and raw_str[7:8] == "-":
                try:
                    d = date.fromisoformat(raw_str)
                except ValueError as exc:
                    raise DatedInputError(
                        f"{path}: invalid IgnoredVulns[{idx}].ignoreUntil {until!r}: {exc}"
                    ) from exc
                expires_at = datetime(d.year, d.month, d.day, 0, 0, 0, tzinfo=timezone.utc)
            else:
                expires_at = parse_utc_timestamp(
                    raw_str,
                    field_name=f"IgnoredVulns[{idx}].ignoreUntil",
                    source=path,
                )
        else:
            raise DatedInputError(
                f"{path}: IgnoredVulns[{idx}].ignoreUntil is required and must be a TOML date/timestamp"
            )
        parsed.append((rel, vuln_id.strip(), expires_at))
    return parsed


def collect_dated_inputs(
    root: Path,
    *,
    as_of: datetime,
    warn_days: int = 30,
    fail_days: int = 0,
) -> dict[str, Any]:
    if warn_days < 0:
        raise DatedInputError("--warn-days must be non-negative")
    if fail_days < 0:
        raise DatedInputError("--fail-days must be non-negative")
    if as_of.tzinfo is None:
        raise DatedInputError("--as-of must include an explicit UTC offset or 'Z'")

    as_of_utc = as_of.astimezone(timezone.utc)
    fail_cutoff = timedelta(days=fail_days)
    warn_cutoff = timedelta(days=warn_days)

    raw_items: list[tuple[str, str, datetime]] = []
    raw_items.extend(_load_engineering_verification(root))
    raw_items.extend(_load_image_scan_exceptions(root))
    raw_items.extend(_load_osv_ignores(root))
    raw_items.sort(key=lambda item: (item[2], item[0], item[1]))

    entries: list[DatedEntry] = []
    for source, label, expires_at in raw_items:
        delta = expires_at - as_of_utc
        remaining_seconds = delta.total_seconds()
        if delta <= fail_cutoff:
            status = "failing"
        elif delta <= warn_cutoff:
            status = "warning"
        else:
            status = "ok"
        entries.append(
            DatedEntry(
                source=source,
                item=label,
                expires_at=expires_at,
                status=status,
                remaining_seconds=remaining_seconds,
            )
        )

    return {
        "schema": "tatarusgate/dated-inputs/v1",
        "as_of": _format_utc(as_of_utc),
        "warn_days": warn_days,
        "fail_days": fail_days,
        "entries": [entry.to_dict() for entry in entries],
        "expiring_soon": [entry.to_dict() for entry in entries if entry.status == "warning"],
        "failing": [entry.to_dict() for entry in entries if entry.status == "failing"],
    }


def _emit_human_report(report: dict[str, Any], *, github_annotations: bool) -> None:
    print(
        f"Dated inputs check at {report['as_of']} "
        f"(warn_days={report['warn_days']}, fail_days={report['fail_days']}): "
        f"{len(report['entries'])} entries, "
        f"{len(report['expiring_soon'])} warning(s), "
        f"{len(report['failing'])} failing"
    )
    for entry in report["entries"]:
        source = _sanitize_text(entry["source"])
        item = _sanitize_text(entry["item"])
        expires_at = _sanitize_text(entry["expires_at"])
        remaining_days = entry["remaining_days"]
        status = entry["status"]
        line = f"  [{status.upper()}] {source} :: {item} expires {expires_at} ({remaining_days:.1f}d remaining)"
        print(line)
        if github_annotations and status == "warning":
            print(
                f"::warning file={source},title=Dated input expiring soon::"
                f"{item} expires at {expires_at} ({remaining_days:.1f} days remaining)"
            )
        elif github_annotations and status == "failing":
            print(
                f"::error file={source},title=Dated input expired or within fail window::"
                f"{item} expires at {expires_at} ({remaining_days:.1f} days remaining)"
            )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="Repository root path")
    parser.add_argument(
        "--as-of",
        default=None,
        help="Evaluation timestamp (RFC 3339 UTC; defaults to current time)",
    )
    parser.add_argument(
        "--warn-days",
        type=int,
        default=30,
        help="Warn when a dated input expires within this many days (default: 30)",
    )
    parser.add_argument(
        "--fail-days",
        type=int,
        default=0,
        help="Fail when a dated input expires within this many days (default: 0)",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON report on stdout")
    parser.add_argument(
        "--github-annotations",
        action="store_true",
        default=os.environ.get("GITHUB_ACTIONS") == "true",
        help="Emit GitHub Actions ::warning / ::error workflow commands",
    )
    args = parser.parse_args(argv)

    try:
        as_of = (
            parse_utc_timestamp(args.as_of, field_name="--as-of", source=Path("<cli>"))
            if args.as_of is not None
            else datetime.now(timezone.utc)
        )
        report = collect_dated_inputs(
            args.root,
            as_of=as_of,
            warn_days=args.warn_days,
            fail_days=args.fail_days,
        )
    except DatedInputError as exc:
        msg = _sanitize_text(str(exc))
        if args.github_annotations:
            print(f"::error::{msg}", file=sys.stderr)
        else:
            print(f"error: {msg}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=False))
    else:
        _emit_human_report(report, github_annotations=args.github_annotations)

    return 1 if report["failing"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
