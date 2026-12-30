"""A zero-finding scan must still prove coverage, freshness, zero suppressions, and image identity."""

import copy
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest

from tools.ci import check_image_scan as scan

ENVOY_PIN = (
    "docker.io/envoyproxy/envoy@"
    "sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded"
)
ENVOY_AMD64_DIGEST = (
    "sha256:16e0d4dac937ffa34103aa6ba1013dc2030b9de2a249273c8d23c7c5c2989664"
)
ENVOY_IMAGE_ID = (
    "sha256:711883897f9d8a5cd5797f1ef41f49800f997291a8e9db812a8786c184466936"
)


class ImageScanTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.now = datetime(2026, 12, 18, 12, tzinfo=timezone.utc)
        self.manifest = {
            "schema": "tatarusgate/engineering-distribution/v1",
            "status": "unsigned-unqualified",
            "images": {
                name: {"image_config_digest": "sha256:" + "a" * 64}
                for name in scan.SERVICES
            },
        }
        self.write("distribution.json", self.manifest)
        self.database = {
            "Version": 2,
            "UpdatedAt": "2026-12-18T10:00:00Z",
            "NextUpdate": "2026-12-19T10:00:00Z",
        }
        self.write("database.json", self.database)
        self.reports = {}
        for name in scan.SERVICES:
            report = {
                "SchemaVersion": 2,
                "ArtifactType": "container_image",
                "Trivy": {"Version": "0.77.0"},
                "CreatedAt": "2026-12-18T11:00:00Z",
                "Metadata": {"ImageID": "sha256:" + "a" * 64},
                "Results": [
                    {"Class": "os-pkgs", "Type": "debian"},
                    {
                        "Class": "lang-pkgs",
                        "Type": "cargo",
                        "Target": f"usr/share/tatarusgate/{name}.cdx.json",
                    },
                ],
            }
            self.reports[name] = report
            self.write(name + ".json", report)

        self.values = self.root / "values.yaml"
        self.values.write_text(f"images:\n  envoy: {ENVOY_PIN}\n", encoding="utf-8")
        self.envoy_report = {
            "SchemaVersion": 2,
            "ArtifactType": "container_image",
            "ArtifactName": f"docker.io/envoyproxy/envoy@{ENVOY_AMD64_DIGEST}",
            "Trivy": {"Version": "0.77.0"},
            "CreatedAt": "2026-12-18T11:00:00Z",
            "Metadata": {
                "ImageID": ENVOY_IMAGE_ID,
                "RepoDigests": [ENVOY_PIN],
            },
            "Results": [
                {
                    "Class": "os-pkgs",
                    "Type": "debian",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-136270",
                            "PkgName": "libc6",
                            "Severity": "HIGH",
                        }
                    ],
                }
            ],
        }
        self.write("envoy.json", self.envoy_report)
        self.exceptions = {
            "schema": "tatarusgate/image-scan-exceptions/v1",
            "exceptions": [
                {
                    "image": "envoy",
                    "cve": "CVE-2026-136270",
                    "package": "libc6",
                    "severity": "HIGH",
                    "expires_at": "2027-01-17T00:00:00Z",
                    "justification": "Non-root distroless Envoy pod drops ALL capabilities with allowPrivilegeEscalation=false.",
                }
            ],
        }
        self.write("exceptions.json", self.exceptions)

    def write(self, name, value):
        (self.root / name).write_text(json.dumps(value), encoding="utf-8")

    def check(self, **kwargs):
        return scan.check(self.root, self.root, self.root / "database.json", self.now, **kwargs)

    def test_clean_scan_retains_lower_severity_and_binds_every_subject(self):
        report = self.reports["tatarusctl"]
        report["Results"][0]["Vulnerabilities"] = [
            {"Severity": "MEDIUM", "VulnerabilityID": "CVE-2026-0001"}
        ]
        self.write("tatarusctl.json", report)
        result = self.check()
        self.assertIs(result["passes"], True)
        self.assertIs(result["release_authorized"], False)
        self.assertEqual(set(result["images"]), scan.SERVICES)
        self.assertEqual(result["images"]["tatarusctl"]["findings"]["MEDIUM"], 1)

    def test_high_and_critical_findings_fail_on_os_and_cargo(self):
        report = self.reports["tatarusctl"]
        for target_idx in (0, 1):
            for severity in ("HIGH", "CRITICAL"):
                report["Results"][0]["Vulnerabilities"] = []
                report["Results"][1]["Vulnerabilities"] = []
                report["Results"][target_idx]["Vulnerabilities"] = [
                    {"Severity": severity, "VulnerabilityID": "CVE-2026-9999", "PkgName": "pkg"}
                ]
                self.write("tatarusctl.json", report)
                self.assertIs(self.check()["passes"], False)

    def test_missing_or_other_image_inventory_and_trivy_version_are_refused(self):
        report = self.reports["tatarusctl"]
        for change in (
            {"Results": []},
            {"Results": report["Results"][:1]},
            {"Metadata": {"ImageID": "sha256:" + "b" * 64}},
            {"Trivy": {"Version": "0.76.0"}},
            {"Trivy": {}},
            {"CreatedAt": "2026-12-15T10:00:00Z"},
        ):
            self.write("tatarusctl.json", {**report, **change})
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check()

    def test_suppressed_or_modified_trivy_findings_are_always_refused(self):
        for key in ("ModifiedFindings", "ExperimentalModifiedFindings", "IgnoredVulnerabilities"):
            report = dict(self.reports["tatarusctl"])
            report[key] = [{"Type": "vulnerability", "Status": "ignored"}]
            self.write("tatarusctl.json", report)
            with self.subTest(top_level=key), self.assertRaises(ValueError):
                self.check()
        # Result-level ModifiedFindings must also fail closed.
        report = dict(self.reports["tatarusctl"])
        report["Results"] = [
            {
                "Class": "os-pkgs",
                "Type": "debian",
                "ModifiedFindings": [{"Type": "vulnerability", "Status": "ignored"}],
            },
            report["Results"][1],
        ]
        self.write("tatarusctl.json", report)
        with self.assertRaises(ValueError):
            self.check()

    def test_envoy_dual_scan_accepts_scoped_exception_and_rejects_drift_or_expiry(self):
        result = self.check(
            envoy_scan=self.root / "envoy.json",
            envoy_values=self.values,
            envoy_manifest_digest=ENVOY_AMD64_DIGEST,
            exceptions_path=self.root / "exceptions.json",
        )
        self.assertIs(result["passes"], True)
        self.assertEqual(len(result["images"]["envoy"]["applied_exceptions"]), 1)

        # Without the exception file, the HIGH finding on Envoy fails the gate.
        no_exc = self.check(
            envoy_scan=self.root / "envoy.json",
            envoy_values=self.values,
            envoy_manifest_digest=ENVOY_AMD64_DIGEST,
        )
        self.assertIs(no_exc["passes"], False)

        # Changing values.yaml envoy digest breaks scan binding.
        other_values = self.root / "other-values.yaml"
        other_values.write_text(
            "images:\n  envoy: docker.io/envoyproxy/envoy@sha256:" + "f" * 64 + "\n",
            encoding="utf-8",
        )
        with self.assertRaises(ValueError):
            self.check(
                envoy_scan=self.root / "envoy.json",
                envoy_values=other_values,
                exceptions_path=self.root / "exceptions.json",
            )

        # Expired exception is refused.
        expired = dict(self.exceptions)
        expired["exceptions"] = [
            {**self.exceptions["exceptions"][0], "expires_at": "2026-12-18T11:59:59Z"}
        ]
        self.write("expired.json", expired)
        with self.assertRaises(ValueError):
            self.check(
                envoy_scan=self.root / "envoy.json",
                envoy_values=self.values,
                exceptions_path=self.root / "expired.json",
            )

        # Exceptions targeting service images or CRITICAL severity are refused.
        for bad_entry in (
            {**self.exceptions["exceptions"][0], "image": "services"},
            {**self.exceptions["exceptions"][0], "severity": "CRITICAL"},
        ):
            self.write("bad-exc.json", {"schema": "tatarusgate/image-scan-exceptions/v1", "exceptions": [bad_entry]})
            with self.subTest(bad_entry=bad_entry), self.assertRaises(ValueError):
                self.check(
                    envoy_scan=self.root / "envoy.json",
                    envoy_values=self.values,
                    exceptions_path=self.root / "bad-exc.json",
                )

    def test_unified_distroless_service_scan_and_main_exit_code(self):
        unified_dir = self.root / "unified"
        unified_dir.mkdir()
        (unified_dir / "distribution.json").write_text(
            json.dumps(
                {
                    "scope": "engineering",
                    "release_authorized": False,
                    "base_image": scan.DISTROLESS_BASE,
                    "oci_image": "ghcr.io/aisecnomad/tatarusgate@sha256:" + "c" * 64,
                    "image_config_digest": "sha256:" + "d" * 64,
                }
            ),
            encoding="utf-8",
        )
        service_scan = unified_dir / "services.json"
        service_scan.write_text(
            json.dumps(
                {
                    "SchemaVersion": 2,
                    "ArtifactType": "container_image",
                    "Trivy": {"Version": "0.77.0"},
                    "CreatedAt": "2026-12-18T11:00:00Z",
                    "Metadata": {"ImageID": "sha256:" + "d" * 64},
                    "Results": [
                        {"Class": "os-pkgs", "Type": "debian"},
                        {
                            "Class": "lang-pkgs",
                            "Type": "cargo",
                            "Target": "usr/share/tatarusgate/cargo.cdx.json",
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        res = scan.check(
            unified_dir,
            service_scan,
            self.root / "database.json",
            self.now,
            envoy_scan=self.root / "envoy.json",
            envoy_values=self.values,
            envoy_manifest_digest=ENVOY_AMD64_DIGEST,
            exceptions_path=self.root / "exceptions.json",
        )
        self.assertIs(res["passes"], True)
        self.assertEqual(set(res["images"]), {"services", "envoy"})

        # main() returns exit code 1 when an exception is missing on Envoy HIGH finding,
        # and exit code 0 when the scoped exception is supplied.
        live_now = datetime.now(timezone.utc).replace(microsecond=0)
        live_db = unified_dir / "live-db.json"
        live_db.write_text(
            json.dumps(
                {
                    "Version": 2,
                    "UpdatedAt": (live_now - scan.timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
                    "NextUpdate": (live_now + scan.timedelta(hours=23)).isoformat().replace("+00:00", "Z"),
                }
            ),
            encoding="utf-8",
        )
        live_created = (live_now - scan.timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
        live_service_scan = unified_dir / "live-services.json"
        live_service_scan.write_text(
            json.dumps({**json.loads(service_scan.read_text(encoding="utf-8")), "CreatedAt": live_created}),
            encoding="utf-8",
        )
        live_envoy_scan = unified_dir / "live-envoy.json"
        live_envoy_scan.write_text(
            json.dumps({**self.envoy_report, "CreatedAt": live_created}),
            encoding="utf-8",
        )
        # The exception expires by the clock that main() reads, like the other live inputs,
        # so this case does not start to fail on a calendar date.
        live_exceptions = unified_dir / "live-exceptions.json"
        live_expiry = (live_now + scan.timedelta(days=30)).isoformat().replace("+00:00", "Z")
        live_exceptions.write_text(
            json.dumps(
                {
                    **self.exceptions,
                    "exceptions": [
                        {**entry, "expires_at": live_expiry} for entry in self.exceptions["exceptions"]
                    ],
                }
            ),
            encoding="utf-8",
        )
        out_fail = unified_dir / "summary-fail.json"
        rc_fail = scan.main(
            [
                "--distribution",
                str(unified_dir),
                "--scan",
                str(live_service_scan),
                "--database-metadata",
                str(live_db),
                "--envoy-scan",
                str(live_envoy_scan),
                "--envoy-values",
                str(self.values),
                "--envoy-manifest-digest",
                ENVOY_AMD64_DIGEST,
                "--output",
                str(out_fail),
            ]
        )
        self.assertEqual(rc_fail, 1)
        self.assertFalse(json.loads(out_fail.read_text(encoding="utf-8"))["passes"])

        out_pass = unified_dir / "summary-pass.json"
        rc_pass = scan.main(
            [
                "--distribution",
                str(unified_dir),
                "--scan",
                str(live_service_scan),
                "--database-metadata",
                str(live_db),
                "--envoy-scan",
                str(live_envoy_scan),
                "--envoy-values",
                str(self.values),
                "--envoy-manifest-digest",
                ENVOY_AMD64_DIGEST,
                "--exceptions",
                str(live_exceptions),
                "--output",
                str(out_pass),
            ]
        )
        self.assertEqual(rc_pass, 0)
        self.assertTrue(json.loads(out_pass.read_text(encoding="utf-8"))["passes"])

    def test_stale_database_and_duplicate_json_are_refused(self):
        self.write("database.json", {**self.database, "UpdatedAt": "2026-12-01T10:00:00Z"})
        with self.assertRaises(ValueError):
            self.check()
        self.write("database.json", self.database)
        path = self.root / "tatarusctl.json"
        path.write_text('{"SchemaVersion":2,' + path.read_text()[1:], encoding="utf-8")
        with self.assertRaises(ValueError):
            self.check()

    def test_distroless_base_exception_allows_only_unfixed_os_pkgs_high(self):
        base_exc = {
            "schema": "tatarusgate/image-scan-exceptions/v1",
            "exceptions": [
                *self.exceptions["exceptions"],
                {
                    "image": "distroless-base",
                    "cve": "CVE-2026-146838",
                    "package": "libc6",
                    "severity": "HIGH",
                    "expires_at": "2027-01-17T00:00:00Z",
                    "justification": "Unfixed Debian 13 glibc CP1255 locale bug unreachable in distroless Rust binaries.",
                },
            ],
        }
        self.write("base-exc.json", base_exc)

        # 1. Positive: Unfixed Debian os-pkgs HIGH finding passes when excepted on distroless-base.
        report = json.loads((self.root / "tatarusctl.json").read_text(encoding="utf-8"))
        report["Results"][0]["Vulnerabilities"] = [
            {"VulnerabilityID": "CVE-2026-146838", "PkgName": "libc6", "Severity": "HIGH"}
        ]
        self.write("tatarusctl.json", report)
        ok = self.check(exceptions_path=self.root / "base-exc.json")
        self.assertIs(ok["passes"], True)
        self.assertEqual(len(ok["images"]["tatarusctl"]["applied_exceptions"]), 1)

        # 2. Negative: Once Debian publishes a FixedVersion, distroless-base exception auto-invalidates.
        report["Results"][0]["Vulnerabilities"] = [
            {
                "VulnerabilityID": "CVE-2026-146838",
                "PkgName": "libc6",
                "Severity": "HIGH",
                "FixedVersion": "2.41-12+deb13u7",
            }
        ]
        self.write("tatarusctl.json", report)
        fixed_fail = self.check(exceptions_path=self.root / "base-exc.json")
        self.assertIs(fixed_fail["passes"], False)

        # 3. Negative: First-party Cargo lang-pkgs HIGH finding NEVER matches distroless-base exception.
        report["Results"][0]["Vulnerabilities"] = []
        report["Results"][1]["Vulnerabilities"] = [
            {"VulnerabilityID": "CVE-2026-146838", "PkgName": "libc6", "Severity": "HIGH"}
        ]
        self.write("tatarusctl.json", report)
        cargo_fail = self.check(exceptions_path=self.root / "base-exc.json")
        self.assertIs(cargo_fail["passes"], False)

    def test_envoy_exception_enforces_os_pkgs_unfixed_only_and_rejects_unknown_fields(self):
        # 1. Envoy OS-package exception must NEVER suppress a lang-pkgs finding.
        envoy_lang = json.loads((self.root / "envoy.json").read_text(encoding="utf-8"))
        envoy_lang["Results"].append(
            {
                "Class": "lang-pkgs",
                "Type": "gobinary",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2026-136270",
                        "PkgName": "libc6",
                        "Severity": "HIGH",
                    }
                ],
            }
        )
        self.write("envoy-lang.json", envoy_lang)
        lang_fail = self.check(
            envoy_scan=self.root / "envoy-lang.json",
            envoy_values=self.values,
            envoy_manifest_digest=ENVOY_AMD64_DIGEST,
            exceptions_path=self.root / "exceptions.json",
        )
        self.assertIs(lang_fail["passes"], False)

        # 2. Envoy unfixed_only=true exception passes when FixedVersion is absent
        #    and auto-invalidates as soon as a FixedVersion appears.
        unfixed_exc = {
            "schema": "tatarusgate/image-scan-exceptions/v1",
            "exceptions": [
                {
                    **self.exceptions["exceptions"][0],
                    "unfixed_only": True,
                }
            ],
        }
        self.write("unfixed-exc.json", unfixed_exc)
        ok = self.check(
            envoy_scan=self.root / "envoy.json",
            envoy_values=self.values,
            envoy_manifest_digest=ENVOY_AMD64_DIGEST,
            exceptions_path=self.root / "unfixed-exc.json",
        )
        self.assertIs(ok["passes"], True)

        envoy_fixed = json.loads((self.root / "envoy.json").read_text(encoding="utf-8"))
        envoy_fixed["Results"][0]["Vulnerabilities"][0]["FixedVersion"] = "2.41-12+deb13u7"
        self.write("envoy-fixed.json", envoy_fixed)
        fixed_fail = self.check(
            envoy_scan=self.root / "envoy-fixed.json",
            envoy_values=self.values,
            envoy_manifest_digest=ENVOY_AMD64_DIGEST,
            exceptions_path=self.root / "unfixed-exc.json",
        )
        self.assertIs(fixed_fail["passes"], False)

        # 3. Unknown fields or distroless-base unfixed_only=False are refused.
        for bad_entry in (
            {**self.exceptions["exceptions"][0], "unexpected": True},
            {**self.exceptions["exceptions"][0], "image": "distroless-base", "unfixed_only": False},
        ):
            self.write(
                "bad-extra.json",
                {"schema": "tatarusgate/image-scan-exceptions/v1", "exceptions": [bad_entry]},
            )
            with self.subTest(bad_entry=bad_entry), self.assertRaises(ValueError):
                self.check(
                    envoy_scan=self.root / "envoy.json",
                    envoy_values=self.values,
                    exceptions_path=self.root / "bad-extra.json",
                )

        # 4. Stdlib fallback parses real chart values.yaml and rejects duplicates.
        self.assertEqual(
            scan._read_envoy_pin_stdlib(f"images:\n  envoy: \"{ENVOY_PIN}\" # pinned\n"),
            ENVOY_PIN,
        )
        with self.assertRaises(ValueError):
            scan._read_envoy_pin_stdlib(
                f"images:\n  envoy: {ENVOY_PIN}\n  envoy: {ENVOY_PIN}\n"
            )

    def test_non_debian_os_pkgs_cannot_use_exception_and_null_fields_raise_value_error(self):
        # 1. Non-Debian os-pkgs results must not consume Debian distroless/envoy exceptions.
        base_exc = {
            "schema": "tatarusgate/image-scan-exceptions/v1",
            "exceptions": [
                {
                    "image": "distroless-base",
                    "cve": "CVE-2026-146838",
                    "package": "libc6",
                    "severity": "HIGH",
                    "unfixed_only": True,
                    "expires_at": "2027-01-17T00:00:00Z",
                    "justification": "Unfixed upstream Debian 13 glibc issue; non-reachable in UTF-8 distroless Rust.",
                }
            ],
        }
        self.write("base-exc.json", base_exc)
        non_deb_report = dict(self.reports["tatarusctl"])
        non_deb_report["Results"] = [
            *self.reports["tatarusctl"]["Results"],
            {
                "Class": "os-pkgs",
                "Type": "alpine",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2026-146838",
                        "PkgName": "libc6",
                        "Severity": "HIGH",
                    }
                ],
            },
        ]
        counts, applied, safe = scan.tally_findings(
            non_deb_report["Results"],
            exceptions={("CVE-2026-146838", "libc6", "HIGH"): base_exc["exceptions"][0]},
            os_pkgs_unfixed_only=True,
        )
        self.assertEqual(counts["HIGH"], 1)
        self.assertEqual(applied, [])
        self.assertIs(safe, False)

        # 2. Explicit JSON null in Trivy, Metadata, or Target raises ValueError, never AttributeError.
        for field in ("Trivy", "Metadata"):
            bad = dict(self.reports["tatarusctl"])
            bad[field] = None
            self.write("tatarusctl.json", bad)
            with self.subTest(null_field=field), self.assertRaises(ValueError):
                self.check()
        self.write("tatarusctl.json", self.reports["tatarusctl"])
        bad_target = json.loads(json.dumps(self.reports["tatarusctl"]))
        bad_target["Results"][1]["Target"] = None
        self.write("tatarusctl.json", bad_target)
        with self.assertRaises(ValueError):
            self.check()

    def test_opa_scan_verifies_pin_gobinary_and_forbids_high_findings(self):
        opa_index = "docker.io/openpolicyagent/opa@sha256:" + "8" * 64
        opa_amd64 = "sha256:" + "9" * 64
        opa_cfg = "sha256:" + "7" * 64
        values_with_opa = self.root / "values-opa.yaml"
        values_with_opa.write_text(
            f"images:\n  services: ghcr.io/example/services@sha256:{'1' * 64}\n  envoy: {ENVOY_PIN}\n  opa: {opa_index}\n",
            encoding="utf-8",
        )
        opa_report = {
            "SchemaVersion": 2,
            "Trivy": {"Version": scan.TRIVY_VERSION},
            "CreatedAt": "2026-12-18T11:00:00Z",
            "ArtifactType": "container_image",
            "ArtifactName": f"docker.io/openpolicyagent/opa@{opa_amd64}",
            "Metadata": {
                "ImageID": opa_cfg,
                "RepoDigests": [f"openpolicyagent/opa@{opa_amd64}"],
            },
            "Results": [
                {"Target": "opa (wolfi)", "Class": "os-pkgs", "Type": "wolfi", "Vulnerabilities": []},
                {
                    "Target": "opa",
                    "Class": "lang-pkgs",
                    "Type": "gobinary",
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-2026-0001", "PkgName": "stdlib", "Severity": "LOW"}
                    ],
                },
            ],
        }
        self.write("opa.json", opa_report)
        opa_path = self.root / "opa.json"
        ok = scan.check(
            self.root,
            self.root,
            self.root / "database.json",
            self.now,
            opa_scan=opa_path,
            opa_values=values_with_opa,
            opa_manifest_digest=opa_amd64,
            opa_config_digest=opa_cfg,
        )
        self.assertIs(ok["passes"], True)
        self.assertEqual(ok["images"]["opa"]["pinned_image"], opa_index)
        self.assertEqual(ok["images"]["opa"]["findings"]["LOW"], 1)
        self.assertIs(ok["images"]["opa"]["no_high_or_critical"], True)

        # Wrong config digest is refused.
        with self.assertRaises(ValueError):
            scan.check(
                self.root,
                self.root,
                self.root / "database.json",
                self.now,
                opa_scan=opa_path,
                opa_values=values_with_opa,
                opa_manifest_digest=opa_amd64,
                opa_config_digest="sha256:" + "0" * 64,
            )

        # Missing gobinary inventory is refused.
        missing_go = copy.deepcopy(opa_report)
        missing_go["Results"] = [missing_go["Results"][0]]
        self.write("opa-nogo.json", missing_go)
        with self.assertRaises(ValueError):
            scan.check(
                self.root,
                self.root,
                self.root / "database.json",
                self.now,
                opa_scan=self.root / "opa-nogo.json",
                opa_values=values_with_opa,
                opa_manifest_digest=opa_amd64,
                opa_config_digest=opa_cfg,
            )

        # HIGH finding in OPA fails closed (zero exceptions permitted).
        high_opa = copy.deepcopy(opa_report)
        high_opa["Results"][1]["Vulnerabilities"].append(
            {"VulnerabilityID": "CVE-2026-9999", "PkgName": "stdlib", "Severity": "HIGH"}
        )
        self.write("opa-high.json", high_opa)
        failed = scan.check(
            self.root,
            self.root,
            self.root / "database.json",
            self.now,
            opa_scan=self.root / "opa-high.json",
            opa_values=values_with_opa,
            opa_manifest_digest=opa_amd64,
            opa_config_digest=opa_cfg,
            exceptions_path=self.root / "exceptions.json",
        )
        self.assertIs(failed["passes"], False)
        self.assertIs(failed["images"]["opa"]["no_high_or_critical"], False)

        # Mismatched scan subject must be refused even when ImageID matches opa_config_digest.
        wrong_subject = copy.deepcopy(opa_report)
        wrong_subject["ArtifactName"] = "docker.io/evil/opa@sha256:" + "1" * 64
        wrong_subject["Metadata"]["RepoDigests"] = ["evil/opa@sha256:" + "1" * 64]
        self.write("opa-wrong-subject.json", wrong_subject)
        with self.assertRaisesRegex(ValueError, "does not match pinned"):
            scan.check(
                self.root,
                self.root,
                self.root / "database.json",
                self.now,
                opa_scan=self.root / "opa-wrong-subject.json",
                opa_values=values_with_opa,
                opa_manifest_digest=opa_amd64,
                opa_config_digest=opa_cfg,
            )

        # Missing digests are refused when scanning OPA.
        with self.assertRaisesRegex(ValueError, "opa-manifest-digest"):
            scan.check(
                self.root,
                self.root,
                self.root / "database.json",
                self.now,
                opa_scan=opa_path,
                opa_values=values_with_opa,
                opa_manifest_digest=None,
                opa_config_digest=opa_cfg,
            )

        # distribution.json carrying opa_image requires OPA scan inputs.
        dist = json.loads((self.root / "distribution.json").read_text(encoding="utf-8"))
        dist["opa_image"] = f"docker.io/openpolicyagent/opa@{opa_amd64}"
        self.write("distribution.json", dist)
        with self.assertRaisesRegex(ValueError, "both --opa-scan and --opa-values"):
            scan.check(self.root, self.root, self.root / "database.json", self.now)


if __name__ == "__main__":
    unittest.main()
