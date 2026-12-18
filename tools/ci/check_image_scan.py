#!/usr/bin/env python3
"""Bind complete Trivy vulnerability scans to engineering service and Envoy images and gate findings."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sys

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from reference_rig import read_measurement, require

DISTROLESS_BASE = (
    "gcr.io/distroless/cc-debian13:nonroot@"
    "sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd"
)
SERVICES = {
    "tatarus-connector",
    "tatarus-extproc-server",
    "tatarus-tokend",
    "tatarus-wald",
    "tatarusctl",
}
SEVERITIES = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
TRIVY_VERSION = "0.77.0"
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
IMAGE_PIN_RE = re.compile(r"[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}\Z")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}\Z")
MAX_EXCEPTION_WINDOW = timedelta(days=90)
SUPPRESSION_KEYS = (
    "ModifiedFindings",
    "ExperimentalModifiedFindings",
    "IgnoredVulnerabilities",
    "SuppressedVulnerabilities",
)


def timestamp(value: object) -> datetime:
    require(isinstance(value, str) and len(value) <= 64, "invalid scan timestamp")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(result.utcoffset() is not None, "scan timestamp must include timezone")
    return result


def require_no_suppressions(container: dict, context: str) -> None:
    for key in SUPPRESSION_KEYS:
        if key in container:
            value = container[key]
            require(
                value is None or (isinstance(value, list) and len(value) == 0),
                f"{context} contains suppressed/modified Trivy findings ({key})",
            )


def load_exceptions(
    exceptions_path: Path | None, now: datetime
) -> tuple[dict[tuple[str, str, str], dict], dict[tuple[str, str, str], dict], str | None]:
    if exceptions_path is None:
        return {}, {}, None
    doc, pin = read_measurement(exceptions_path, None)
    require(
        doc.get("schema") == "tatarusgate/image-scan-exceptions/v1",
        "invalid image scan exceptions schema",
    )
    entries = doc.get("exceptions")
    require(isinstance(entries, list), "exceptions must be a list")
    envoy_indexed: dict[tuple[str, str, str], dict] = {}
    base_indexed: dict[tuple[str, str, str], dict] = {}
    for entry in entries:
        require(isinstance(entry, dict), "exception entry must be an object")
        image = entry.get("image")
        cve = entry.get("cve")
        package = entry.get("package")
        severity = entry.get("severity")
        justification = entry.get("justification")
        expires_at = timestamp(entry.get("expires_at"))
        # Zero exceptions are permitted for first-party Cargo crates or CRITICAL findings;
        # only time-bounded HIGH exceptions on upstream Envoy or unfixed Debian distroless
        # base OS packages are allowed.
        require(
            image in {"envoy", "distroless-base"},
            "exceptions are permitted only for 'envoy' or 'distroless-base'",
        )
        require(isinstance(cve, str) and CVE_RE.fullmatch(cve) is not None, "invalid exception CVE")
        require(isinstance(package, str) and 0 < len(package) <= 128, "invalid exception package")
        require(severity == "HIGH", "only HIGH severity exceptions are permitted; CRITICAL never allowed")
        require(
            isinstance(justification, str) and len(justification.strip()) >= 16,
            "exception requires a substantive justification",
        )
        require(
            now < expires_at <= now + MAX_EXCEPTION_WINDOW,
            f"exception {cve} on {package} is expired or exceeds 90-day window",
        )
        key = (cve, package, severity)
        target = envoy_indexed if image == "envoy" else base_indexed
        require(key not in target, f"duplicate exception for {image} {key}")
        target[key] = entry
    return envoy_indexed, base_indexed, pin


def read_envoy_pin(values_path: Path) -> str:
    require(not values_path.is_symlink() and values_path.is_file(), "invalid envoy values.yaml path")
    parsed = yaml.safe_load(values_path.read_text(encoding="utf-8"))
    require(isinstance(parsed, dict), "invalid values.yaml root")
    images = parsed.get("images")
    require(isinstance(images, dict), "missing images map in values.yaml")
    envoy = images.get("envoy")
    require(
        isinstance(envoy, str) and IMAGE_PIN_RE.fullmatch(envoy) is not None,
        "images.envoy in values.yaml must be pinned by sha256 digest",
    )
    return envoy


def validate_database(database: Path, now: datetime) -> tuple[dict, str, datetime]:
    metadata, database_pin = read_measurement(database, None)
    require(metadata.get("Version") == 2, "unsupported vulnerability database")
    updated = timestamp(metadata.get("UpdatedAt"))
    require(
        now - timedelta(hours=48) <= updated <= now + timedelta(minutes=5),
        "vulnerability database is stale or from the future",
    )
    require(timestamp(metadata.get("NextUpdate")) > updated, "invalid database validity")
    return metadata, database_pin, updated


def validate_report_envelope(
    report: dict,
    updated: datetime,
    now: datetime,
    context: str,
) -> list[dict]:
    require(report.get("SchemaVersion") == 2, f"{context}: unsupported Trivy SchemaVersion")
    require(report.get("ArtifactType") == "container_image", f"{context}: unexpected ArtifactType")
    require(
        report.get("Trivy", {}).get("Version") == TRIVY_VERSION,
        f"{context}: Trivy.Version must be {TRIVY_VERSION}",
    )
    require_no_suppressions(report, context)
    created = timestamp(report.get("CreatedAt"))
    require(
        updated - timedelta(minutes=5) <= created <= now + timedelta(minutes=5)
        and created >= now - timedelta(hours=24),
        f"{context}: scan is stale or inconsistent with database",
    )
    results = report.get("Results")
    require(
        isinstance(results, list) and len(results) > 0 and all(isinstance(row, dict) for row in results),
        f"{context}: scan has no package results",
    )
    for row in results:
        require_no_suppressions(row, context)
    return results


def tally_findings(
    results: list[dict],
    exceptions: dict[tuple[str, str, str], dict] | None = None,
    *,
    os_pkgs_unfixed_only: bool = False,
) -> tuple[Counter[str], list[dict], bool]:
    counts: Counter[str] = Counter()
    applied_exceptions: list[dict] = []
    unexcepted_severe = False
    for result in results:
        result_class = result.get("Class")
        vulnerabilities = result.get("Vulnerabilities")
        if vulnerabilities is None:
            vulnerabilities = []
        require(isinstance(vulnerabilities, list), "invalid vulnerability list")
        for item in vulnerabilities:
            require(
                isinstance(item, dict)
                and item.get("Severity") in SEVERITIES
                and isinstance(item.get("VulnerabilityID"), str),
                "invalid finding",
            )
            severity = item["Severity"]
            cve = item["VulnerabilityID"]
            pkg = item.get("PkgName")
            counts[severity] += 1
            if severity in ("HIGH", "CRITICAL"):
                key = (cve, pkg if isinstance(pkg, str) else "", severity)
                fixed_version = item.get("FixedVersion")
                is_unfixed = fixed_version is None or (
                    isinstance(fixed_version, str) and fixed_version.strip() == ""
                )
                eligible = (
                    bool(exceptions)
                    and severity == "HIGH"
                    and key in exceptions
                    and (not os_pkgs_unfixed_only or (result_class == "os-pkgs" and is_unfixed))
                )
                if eligible and exceptions is not None:
                    applied_exceptions.append(
                        {
                            "cve": cve,
                            "package": pkg,
                            "severity": severity,
                            "expires_at": exceptions[key]["expires_at"],
                        }
                    )
                else:
                    unexcepted_severe = True
    return counts, applied_exceptions, not unexcepted_severe


def check_envoy_report(
    envoy_scan: Path,
    envoy_values: Path,
    envoy_manifest_digest: str | None,
    envoy_config_digest: str | None,
    exceptions: dict[tuple[str, str, str], dict],
    updated: datetime,
    now: datetime,
) -> tuple[dict, bool]:
    pinned_ref = read_envoy_pin(envoy_values)
    repo, _pinned_digest = pinned_ref.split("@", 1)
    report, pin = read_measurement(envoy_scan, None)
    results = validate_report_envelope(report, updated, now, "envoy")

    metadata = report.get("Metadata")
    require(isinstance(metadata, dict), "envoy: missing Metadata")
    image_id = metadata.get("ImageID")
    require(
        isinstance(image_id, str) and DIGEST_RE.fullmatch(image_id) is not None,
        "envoy: missing or invalid Metadata.ImageID",
    )
    if envoy_config_digest is not None:
        require(
            DIGEST_RE.fullmatch(envoy_config_digest) is not None,
            "invalid --envoy-config-digest",
        )
        require(
            image_id == envoy_config_digest,
            f"envoy: Metadata.ImageID ({image_id}) does not match expected config digest ({envoy_config_digest})",
        )
    repo_digests = metadata.get("RepoDigests") or []
    require(isinstance(repo_digests, list), "envoy: invalid Metadata.RepoDigests")
    allowed_refs = {pinned_ref}
    if envoy_manifest_digest is not None:
        require(
            DIGEST_RE.fullmatch(envoy_manifest_digest) is not None,
            "invalid --envoy-manifest-digest",
        )
        allowed_refs.add(f"{repo}@{envoy_manifest_digest}")
    artifact_name = report.get("ArtifactName")
    matched = any(ref in allowed_refs for ref in repo_digests) or (
        isinstance(artifact_name, str) and artifact_name in allowed_refs
    )
    require(
        matched or envoy_config_digest is not None,
        f"envoy: scan subject ({artifact_name!r}, {repo_digests!r}) does not match pinned {pinned_ref}",
    )

    os_results = [row for row in results if row.get("Class") == "os-pkgs" and row.get("Type") == "debian"]
    require(len(os_results) >= 1, "envoy: Debian OS package inventory was not scanned")

    counts, applied, safe = tally_findings(results, exceptions=exceptions)
    row = {
        "pinned_image": pinned_ref,
        "image_config_digest": image_id,
        "scan_sha256": pin,
        "findings": {key: counts[key] for key in sorted(SEVERITIES)},
        "applied_exceptions": applied,
        "no_unexcepted_high_or_critical": safe,
    }
    return row, safe


def check(
    distribution: Path,
    scans: Path,
    database: Path,
    now: datetime,
    *,
    envoy_scan: Path | None = None,
    envoy_values: Path | None = None,
    envoy_manifest_digest: str | None = None,
    envoy_config_digest: str | None = None,
    exceptions_path: Path | None = None,
) -> dict:
    manifest, distribution_pin = read_measurement(distribution / "distribution.json", None)
    metadata, database_pin, updated = validate_database(database, now)
    envoy_exceptions, base_exceptions, exceptions_pin = load_exceptions(exceptions_path, now)

    rows: dict[str, dict] = {}
    passed = True

    if manifest.get("schema") == "tatarusgate/engineering-distribution/v1":
        require(
            manifest.get("status") == "unsigned-unqualified"
            and set(manifest.get("images", {})) == SERVICES,
            "invalid engineering image inventory",
        )
        for service in sorted(SERVICES):
            report, pin = read_measurement(scans / (service + ".json"), None)
            expected = manifest["images"][service]["image_config_digest"]
            require(
                isinstance(expected, str) and DIGEST_RE.fullmatch(expected) is not None,
                "invalid image pin",
            )
            results = validate_report_envelope(report, updated, now, service)
            require(
                report.get("Metadata", {}).get("ImageID") == expected,
                "scan does not identify the expected image and scanner",
            )
            os_results = [row for row in results if row.get("Class") == "os-pkgs"]
            cargo_results = [
                row
                for row in results
                if row.get("Class") == "lang-pkgs"
                and row.get("Type") == "cargo"
                and row.get("Target", "").lstrip("/") == f"usr/share/tatarusgate/{service}.cdx.json"
            ]
            require(
                len(os_results) == 1
                and os_results[0].get("Type") == "debian"
                and len(cargo_results) == 1,
                "OS or exact service dependency inventory was not scanned",
            )
            counts, applied, safe = tally_findings(
                results, exceptions=base_exceptions, os_pkgs_unfixed_only=True
            )
            passed = passed and safe
            row = {
                "image_config_digest": expected,
                "scan_sha256": pin,
                "findings": {key: counts[key] for key in sorted(SEVERITIES)},
                "no_high_or_critical": safe,
            }
            if applied:
                row["applied_exceptions"] = applied
            rows[service] = row
    elif manifest.get("scope") == "engineering":
        require(
            manifest.get("release_authorized") is False
            and manifest.get("base_image") == DISTROLESS_BASE,
            "invalid engineering distribution manifest or non-distroless base image",
        )
        expected = manifest.get("image_config_digest")
        require(
            isinstance(expected, str) and DIGEST_RE.fullmatch(expected) is not None,
            "invalid image_config_digest pin in distribution.json",
        )
        scan_file = scans if scans.is_file() else scans / "services.json"
        report, pin = read_measurement(scan_file, None)
        results = validate_report_envelope(report, updated, now, "services")
        require(
            report.get("Metadata", {}).get("ImageID") == expected,
            "scan report does not match the expected image_config_digest",
        )
        os_results = [row for row in results if row.get("Class") == "os-pkgs" and row.get("Type") == "debian"]
        cargo_results = [
            row
            for row in results
            if row.get("Class") == "lang-pkgs"
            and row.get("Type") == "cargo"
            and row.get("Target", "").lstrip("/") == "usr/share/tatarusgate/cargo.cdx.json"
        ]
        require(
            len(os_results) >= 1 and len(cargo_results) == 1,
            "both Debian distroless OS packages and CycloneDX Cargo inventory must be scanned",
        )
        counts, applied, safe = tally_findings(
            results, exceptions=base_exceptions, os_pkgs_unfixed_only=True
        )
        passed = passed and safe
        row = {
            "base_image": DISTROLESS_BASE,
            "oci_image": manifest["oci_image"],
            "image_config_digest": expected,
            "scan_sha256": pin,
            "findings": {key: counts[key] for key in sorted(SEVERITIES)},
            "no_high_or_critical": safe,
        }
        if applied:
            row["applied_exceptions"] = applied
        rows["services"] = row
    else:
        raise ValueError("unsupported engineering distribution manifest schema")

    if envoy_scan is not None or envoy_values is not None:
        require(
            envoy_scan is not None and envoy_values is not None,
            "both --envoy-scan and --envoy-values are required when scanning Envoy",
        )
        envoy_row, envoy_safe = check_envoy_report(
            envoy_scan,
            envoy_values,
            envoy_manifest_digest,
            envoy_config_digest,
            envoy_exceptions,
            updated,
            now,
        )
        rows["envoy"] = envoy_row
        passed = passed and envoy_safe

    summary = {
        "schema": "tatarusgate/engineering-image-scan/v1",
        "release_authorized": False,
        "distribution_sha256": distribution_pin,
        "database_metadata_sha256": database_pin,
        "database_updated_at": metadata["UpdatedAt"],
        "scanner_version": TRIVY_VERSION,
        "images": rows,
        "passes": passed,
    }
    if exceptions_pin is not None:
        summary["exceptions_sha256"] = exceptions_pin
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--distribution", type=Path, required=True)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--scans", type=Path, help="Directory of per-service Trivy JSON reports")
    group.add_argument("--scan", type=Path, help="Single unified distroless service Trivy JSON report")
    parser.add_argument("--database-metadata", type=Path, required=True)
    parser.add_argument("--envoy-scan", type=Path, default=None)
    parser.add_argument("--envoy-values", type=Path, default=None)
    parser.add_argument("--envoy-manifest-digest", default=None)
    parser.add_argument("--envoy-config-digest", default=None)
    parser.add_argument("--exceptions", type=Path, default=None)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    scan_input = args.scans if args.scans is not None else args.scan
    try:
        report = check(
            args.distribution,
            scan_input,
            args.database_metadata,
            datetime.now(timezone.utc),
            envoy_scan=args.envoy_scan,
            envoy_values=args.envoy_values,
            envoy_manifest_digest=args.envoy_manifest_digest,
            envoy_config_digest=args.envoy_config_digest,
            exceptions_path=args.exceptions,
        )
        with args.output.open("x", encoding="utf-8") as output:
            json.dump(report, output, indent=2, sort_keys=True)
            output.write("\n")
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as err:
        print(
            f"Refused image scan inputs ({err}); check image subjects, complete results, zero suppressions, and database freshness.",
            file=sys.stderr,
        )
        return 1
    if not report["passes"]:
        print("Image scan contains unexcepted HIGH or CRITICAL findings. Full reports were retained.", file=sys.stderr)
        return 1
    print("Verified pinned distroless image scans: zero unexcepted HIGH or CRITICAL findings.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
