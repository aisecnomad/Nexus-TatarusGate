#!/usr/bin/env python3
"""Bind complete vulnerability scans to engineering images and gate severe findings."""

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from reference_rig import read_measurement, require

SERVICES = {"tatarus-connector", "tatarus-extproc-server", "tatarus-tokend", "tatarus-wald", "tatarusctl"}
SEVERITIES = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


def timestamp(value):
    require(isinstance(value, str) and len(value) <= 64, "invalid scan timestamp")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(result.utcoffset() is not None, "scan timestamp must include timezone")
    return result


def check(distribution, scans, database, now):
    manifest, distribution_pin = read_measurement(distribution / "distribution.json", None)
    require(manifest.get("schema") == "tatarusgate/engineering-distribution/v1"
            and manifest.get("status") == "unsigned-unqualified"
            and set(manifest.get("images", {})) == SERVICES, "invalid engineering image inventory")
    metadata, database_pin = read_measurement(database, None)
    require(metadata.get("Version") == 2, "unsupported vulnerability database")
    updated = timestamp(metadata.get("UpdatedAt"))
    require(now - timedelta(hours=48) <= updated <= now + timedelta(minutes=5),
            "vulnerability database is stale or from the future")
    require(timestamp(metadata.get("NextUpdate")) > updated, "invalid database validity")
    rows = {}
    passed = True
    for service in sorted(SERVICES):
        report, pin = read_measurement(scans / (service + ".json"), None)
        expected = manifest["images"][service]["image_config_digest"]
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", expected), "invalid image pin")
        require(report.get("SchemaVersion") == 2
                and report.get("ArtifactType") == "container_image"
                and report.get("Trivy", {}).get("Version") == "0.77.0"
                and report.get("Metadata", {}).get("ImageID") == expected,
                "scan does not identify the expected image and scanner")
        created = timestamp(report.get("CreatedAt"))
        require(updated - timedelta(minutes=5) <= created <= now + timedelta(minutes=5)
                and created >= now - timedelta(hours=24), "scan is stale or inconsistent")
        results = report.get("Results")
        require(isinstance(results, list) and results and all(isinstance(row, dict) for row in results),
                "scan has no package results")
        os_results = [row for row in results if row.get("Class") == "os-pkgs"]
        cargo_results = [row for row in results if row.get("Class") == "lang-pkgs"
                         and row.get("Type") == "cargo"
                         and row.get("Target") == f"usr/share/tatarusgate/{service}.cdx.json"]
        require(len(os_results) == 1 and os_results[0].get("Type") == "debian"
                and len(cargo_results) == 1, "OS or exact service dependency inventory was not scanned")
        counts = Counter()
        for result in results:
            require(isinstance(result, dict), "invalid scan result")
            vulnerabilities = result.get("Vulnerabilities", [])
            require(isinstance(vulnerabilities, list), "invalid vulnerability list")
            for item in vulnerabilities:
                require(isinstance(item, dict) and item.get("Severity") in SEVERITIES
                        and isinstance(item.get("VulnerabilityID"), str), "invalid finding")
                counts[item["Severity"]] += 1
        safe = counts["HIGH"] == 0 and counts["CRITICAL"] == 0
        passed = passed and safe
        rows[service] = {"image_config_digest": expected, "scan_sha256": pin,
                         "findings": {key: counts[key] for key in sorted(SEVERITIES)},
                         "no_high_or_critical": safe}
    return {"schema": "tatarusgate/engineering-image-scan/v1", "release_authorized": False,
            "distribution_sha256": distribution_pin, "database_metadata_sha256": database_pin,
            "database_updated_at": metadata["UpdatedAt"], "scanner_version": "0.77.0",
            "images": rows, "passes": passed}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--distribution", type=Path, required=True)
    parser.add_argument("--scans", type=Path, required=True)
    parser.add_argument("--database-metadata", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        report = check(args.distribution, args.scans, args.database_metadata, datetime.now(timezone.utc))
        with args.output.open("x", encoding="utf-8") as output:
            json.dump(report, output, indent=2, sort_keys=True)
            output.write("\n")
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        print("Refused image scan inputs; check image subjects, complete results and database freshness.",
              file=sys.stderr)
        return 1
    if not report["passes"]:
        print("Image scan contains HIGH or CRITICAL findings. Full reports were retained.", file=sys.stderr)
        return 1
    print("All five pinned service image scans contain no HIGH or CRITICAL findings.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
