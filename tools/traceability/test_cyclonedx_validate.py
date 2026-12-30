"""Unit and adversarial tests for tools/traceability/cyclonedx_validate.py."""

from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import cyclonedx_validate as validator  # noqa: E402

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
DIGEST_C = "c" * 64


def sample_service_bom() -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "bom-ref": "app:tatarusctl@0.1.0",
                "type": "application",
                "name": "tatarusctl",
                "version": "0.1.0",
                "hashes": [{"alg": "SHA-256", "content": DIGEST_A}],
            }
        },
        "components": [
            {
                "bom-ref": "pkg:cargo/serde@1.0.230",
                "type": "library",
                "name": "serde",
                "version": "1.0.230",
                "purl": "pkg:cargo/serde@1.0.230",
                "hashes": [{"alg": "SHA-256", "content": DIGEST_B}],
                "licenses": [{"expression": "MIT OR Apache-2.0"}],
            },
            {
                "bom-ref": "workspace:tatarus-core@0.1.0",
                "type": "library",
                "name": "tatarus-core",
                "version": "0.1.0",
                "properties": [{"name": "tatarus:cargo:workspace", "value": "true"}],
            },
        ],
        "dependencies": [
            {
                "ref": "app:tatarusctl@0.1.0",
                "dependsOn": ["pkg:cargo/serde@1.0.230", "workspace:tatarus-core@0.1.0"],
            }
        ],
        "compositions": [{"aggregate": "incomplete"}],
    }


def sample_container_bom() -> dict:
    svc = sample_service_bom()
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "bom-ref": "container:tatarusctl@" + DIGEST_C[:12],
                "type": "container",
                "name": "tatarusctl",
                "version": "0.1.0",
                "hashes": [{"alg": "SHA-256", "content": DIGEST_C}],
                "properties": [
                    {
                        "name": "tatarusgate:base-image",
                        "value": "gcr.io/distroless/cc-debian13:nonroot@sha256:" + DIGEST_A,
                    }
                ],
            }
        },
        "components": [
            svc["metadata"]["component"],
            *svc["components"],
            {
                "bom-ref": "pkg:deb/debian/libc6@2.41-12?arch=amd64",
                "type": "library",
                "name": "libc6",
                "version": "2.41-12",
                "purl": "pkg:deb/debian/libc6@2.41-12?arch=amd64",
            },
            {
                "bom-ref": "pkg:deb/debian/libgcc-s1@14.2.0?arch=amd64",
                "type": "library",
                "name": "libgcc-s1",
                "version": "14.2.0",
                "purl": "pkg:deb/debian/libgcc-s1@14.2.0?arch=amd64",
            },
        ],
        "dependencies": [
            *svc["dependencies"],
            {
                "ref": "container:tatarusctl@" + DIGEST_C[:12],
                "dependsOn": [
                    "app:tatarusctl@0.1.0",
                    "pkg:deb/debian/libc6@2.41-12?arch=amd64",
                    "pkg:deb/debian/libgcc-s1@14.2.0?arch=amd64",
                ],
            }
        ],
    }


class CycloneDxValidateTests(unittest.TestCase):
    def test_valid_service_and_container_boms_pass(self) -> None:
        svc = sample_service_bom()
        with TemporaryDirectory() as tmp:
            lock = Path(tmp) / "Cargo.lock"
            lock.write_text(
                '[[package]]\nname = "serde"\nversion = "1.0.230"\n'
                f'source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "{DIGEST_B}"\n\n'
                '[[package]]\nname = "tatarus-core"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            res = validator.validate_bom(
                svc,
                mode="service",
                expected_name="tatarusctl",
                expected_sha256=DIGEST_A,
                cargo_lock=lock,
            )
            self.assertTrue(res["valid"])
            self.assertEqual(res["component_count"], 2)
            self.assertTrue(res["has_dependency_graph"])

        ctr = sample_container_bom()
        res_ctr = validator.validate_bom(
            ctr,
            mode="container",
            expected_name="tatarusctl",
            expected_sha256=DIGEST_C,
        )
        self.assertTrue(res_ctr["valid"])
        self.assertEqual(res_ctr["subject_type"], "container")

    def test_adversarial_schema_and_completeness_mutations_are_refused(self) -> None:
        # Dangling dependency bom-ref
        bad_dep = sample_service_bom()
        bad_dep["dependencies"][0]["dependsOn"].append("pkg:cargo/ghost@0.0.1")
        with self.assertRaisesRegex(ValueError, "unknown bom-ref"):
            validator.validate_bom(bad_dep, mode="service")

        # Duplicate bom-ref
        dup_ref = sample_service_bom()
        dup_ref["components"][1]["bom-ref"] = dup_ref["components"][0]["bom-ref"]
        with self.assertRaisesRegex(ValueError, "duplicate bom-ref"):
            validator.validate_bom(dup_ref, mode="service")

        # Registry crate missing license (when strict license audit is requested)
        no_lic = sample_service_bom()
        del no_lic["components"][0]["licenses"]
        with self.assertRaisesRegex(ValueError, "license"):
            validator.validate_bom(no_lic, mode="service", require_license=True)

        # Registry crate missing checksum
        no_hash = sample_service_bom()
        del no_hash["components"][0]["hashes"]
        with self.assertRaisesRegex(ValueError, "checksum"):
            validator.validate_bom(no_hash, mode="service")

        # Cargo.lock checksum mismatch
        with TemporaryDirectory() as tmp:
            lock = Path(tmp) / "Cargo.lock"
            lock.write_text(
                '[[package]]\nname = "serde"\nversion = "1.0.230"\n'
                f'source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "{DIGEST_C}"\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "Cargo.lock"):
                validator.validate_bom(sample_service_bom(), mode="service", cargo_lock=lock)

        # Container missing required Debian package
        missing_deb = sample_container_bom()
        missing_deb["components"] = [c for c in missing_deb["components"] if c["name"] != "libgcc-s1"]
        del missing_deb["dependencies"]
        with self.assertRaisesRegex(ValueError, "libgcc-s1"):
            validator.validate_bom(missing_deb, mode="container")

        # Container with unpinned base image
        unpinned = sample_container_bom()
        unpinned["metadata"]["component"]["properties"][0]["value"] = "gcr.io/distroless/cc-debian13:nonroot"
        with self.assertRaisesRegex(ValueError, "digest-pinned"):
            validator.validate_bom(unpinned, mode="container")

        # Bad hash hex length and invalid PURL
        bad_hash = sample_service_bom()
        bad_hash["metadata"]["component"]["hashes"][0]["content"] = "deadbeef"
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            validator.validate_bom(bad_hash, mode="service")

        bad_purl = deepcopy(sample_service_bom())
        bad_purl["components"][0]["purl"] = "not-a-purl"
        with self.assertRaisesRegex(ValueError, "purl"):
            validator.validate_bom(bad_purl, mode="service")

    def test_release_graph_and_package_identities_are_mandatory(self):
        for key, value in (("type", []), ("version", None), ("purl", "pkg:cargo/other@1.0.230")):
            bom = sample_service_bom()
            bom["components"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                validator.validate_bom(bom, mode="service")
        missing = sample_service_bom()
        del missing["components"][0]["purl"]
        with self.assertRaisesRegex(ValueError, "purl"):
            validator.validate_bom(missing, mode="service")
        for mode, sample in (("service", sample_service_bom), ("container", sample_container_bom)):
            bom = sample()
            del bom["dependencies"]
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "dependency graph"):
                validator.validate_bom(bom, mode=mode)
            bom = sample()
            bom["dependencies"][0]["dependsOn"].pop()
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "unreachable"):
                validator.validate_bom(bom, mode=mode)
        for index, key, value in ((0, "name", "other"), (0, "hashes", []),
                                  (-1, "purl", "pkg:deb/debian/other@14.2.0?arch=amd64")):
            bom = sample_container_bom()
            bom["components"][index][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                validator.validate_bom(bom, mode="container")

    def test_cargo_legacy_licenses_and_file_only_declarations(self):
        for raw, expected in (("MIT/Apache-2.0", "MIT OR Apache-2.0"), ("Apache-2.0 / MIT", "Apache-2.0 OR MIT"),
                              ("Unlicense/MIT", "Unlicense OR MIT"), ("ISC AND MIT", "ISC AND MIT")):
            component = {}
            validator.add_cargo_license(component, raw, None)
            self.assertEqual(component["licenses"], [{"expression": expected}])
        file_only = {}
        validator.add_cargo_license(file_only, None, "/private/cargo/cache/COPYING")
        self.assertEqual(file_only, {"properties": [{"name": "tatarus:cargo:license-file", "value": "COPYING"}]})
        with self.assertRaisesRegex(ValueError, "unreviewed"):
            validator.add_cargo_license({}, "custom/path", None)

    def test_file_loader_rejects_symlinks_duplicate_keys_and_nan(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "bom.cdx.json"
            real.write_text(json.dumps(sample_service_bom()), encoding="utf-8")
            link = root / "link.cdx.json"
            link.symlink_to(real)
            with self.assertRaises(OSError):
                validator.load_sbom(link)

            dup = root / "dup.cdx.json"
            dup.write_text('{"bomFormat":"CycloneDX","bomFormat":"CycloneDX"}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate"):
                validator.load_sbom(dup)

            nan_file = root / "nan.cdx.json"
            nan_file.write_text('{"version":NaN}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "JSON"):
                validator.load_sbom(nan_file)

    def test_workspace_spoofing_and_cargo_lock_hardening_are_refused(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock = root / "Cargo.lock"
            lock.write_text(
                '[[package]]\nname = "serde"\nversion = "1.0.230"\n'
                f'source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "{DIGEST_B}"\n\n'
                '[[package]]\nname = "tatarus-core"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            # Spoofing a registry crate as workspace to bypass Cargo.lock checksum check
            spoofed = sample_service_bom()
            spoofed["components"][0] = {
                "bom-ref": "workspace:serde@1.0.230",
                "type": "library",
                "name": "serde",
                "version": "1.0.230",
                "properties": [{"name": "tatarus:cargo:workspace", "value": "true"}],
            }
            spoofed["dependencies"][0]["dependsOn"][0] = "workspace:serde@1.0.230"
            with self.assertRaisesRegex(ValueError, "not a workspace member"):
                validator.validate_bom(spoofed, mode="service", cargo_lock=lock)

            # Spoofing an unlisted crate as workspace
            unlisted = sample_service_bom()
            unlisted["components"][1]["name"] = "rogue-crate"
            unlisted["components"][1]["bom-ref"] = "workspace:rogue-crate@0.1.0"
            unlisted["dependencies"][0]["dependsOn"][1] = "workspace:rogue-crate@0.1.0"
            with self.assertRaisesRegex(ValueError, "not a workspace member"):
                validator.validate_bom(unlisted, mode="service", cargo_lock=lock)

            # Non-crates.io source in Cargo.lock
            bad_src = root / "bad_src.lock"
            bad_src.write_text(
                '[[package]]\nname = "serde"\nversion = "1.0.230"\n'
                f'source = "git+https://evil.example/serde#deadbeef"\nchecksum = "{DIGEST_B}"\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "unsupported source"):
                validator.validate_bom(sample_service_bom(), mode="service", cargo_lock=bad_src)

            # Duplicate Cargo.lock entry
            dup_lock = root / "dup.lock"
            dup_lock.write_text(
                '[[package]]\nname = "serde"\nversion = "1.0.230"\n'
                f'source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "{DIGEST_B}"\n'
                '[[package]]\nname = "serde"\nversion = "1.0.230"\n'
                f'source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "{DIGEST_C}"\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "duplicate package"):
                validator.validate_bom(sample_service_bom(), mode="service", cargo_lock=dup_lock)

    def test_license_oneof_empty_property_and_duplicate_identities_are_refused(self) -> None:
        # Empty tatarus:cargo:license property must not satisfy require_license
        empty_lic = sample_service_bom()
        del empty_lic["components"][0]["licenses"]
        empty_lic["components"][0]["properties"] = [{"name": "tatarus:cargo:license", "value": "   "}]
        with self.assertRaisesRegex(ValueError, "license"):
            validator.validate_bom(empty_lic, mode="service", require_license=True)

        # License entry setting both expression and license violates CycloneDX oneOf
        both_lic = sample_service_bom()
        both_lic["components"][0]["licenses"] = [{"expression": "MIT", "license": {"id": "MIT"}}]
        with self.assertRaisesRegex(ValueError, "exactly one of expression or license"):
            validator.validate_bom(both_lic, mode="service")

        # License object setting both id and name violates CycloneDX oneOf
        both_id_name = sample_service_bom()
        both_id_name["components"][0]["licenses"] = [{"license": {"id": "MIT", "name": "MIT License"}}]
        with self.assertRaisesRegex(ValueError, "exactly one of id or name"):
            validator.validate_bom(both_id_name, mode="service")

        # Duplicate (type, name, version) with different purl must be refused
        dup_comp = sample_service_bom()
        dup_comp["components"].append({
            "bom-ref": "workspace:serde@1.0.230",
            "type": "library",
            "name": "serde",
            "version": "1.0.230",
            "properties": [{"name": "tatarus:cargo:workspace", "value": "true"}],
        })
        dup_comp["dependencies"][0]["dependsOn"].append("workspace:serde@1.0.230")
        with self.assertRaisesRegex(ValueError, "duplicate component"):
            validator.validate_bom(dup_comp, mode="service")


if __name__ == "__main__":
    unittest.main()

