"""Unit and repository-ground-truth tests for tools/ci/crate_status.py."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import crate_status as cs  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]


def _write(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")


def _crate(root: Path, name: str, deps: str = "", extra: str = "", main: bool = False) -> None:
    _write(
        root / "crates" / name / "Cargo.toml",
        f'[package]\nname = "{name}"\nversion = "0.1.0"\n\n[dependencies]\n{deps}\n{extra}\n',
    )
    _write(root / "crates" / name / "src" / ("main.rs" if main else "lib.rs"), "")


class CrateStatus(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="cratestatus-")
        self.root = Path(self.tmp.name)
        _write(self.root / "Cargo.toml", '[workspace]\nmembers = ["crates/*"]\n')

    def tearDown(self):
        self.tmp.cleanup()

    def test_the_page_in_the_repository_is_current(self):
        wanted = cs.render(cs.survey(ROOT))
        current = (ROOT / cs.PAGE).read_text(encoding="utf-8")
        self.assertEqual(
            current, wanted, f"{cs.PAGE} is out of date; run python3 tools/ci/crate_status.py --write"
        )

    def test_a_crate_is_linked_through_any_number_of_crates_between_it_and_a_binary(self):
        _crate(self.root, "app", 'mid = { workspace = true }', main=True)
        _crate(self.root, "mid", 'leaf = { path = "../leaf" }')
        _crate(self.root, "leaf")
        crates = cs.survey(self.root)
        self.assertEqual(crates["leaf"]["linked_by"], ["app"])
        self.assertEqual(crates["mid"]["linked_by"], ["app"])
        self.assertEqual(crates["app"]["linked_by"], ["app"])

    def test_a_crate_that_only_tests_link_is_library_only(self):
        _crate(self.root, "app", extra='[dev-dependencies]\nhelper = { workspace = true }', main=True)
        _crate(self.root, "helper")
        _crate(self.root, "island", 'helper = { workspace = true }')
        crates = cs.survey(self.root)
        self.assertEqual(crates["helper"]["linked_by"], [])
        self.assertEqual(crates["island"]["linked_by"], [])
        page = cs.render(crates)
        library_only = page.split("## Library-only crates")[1].split("## Linked crates")[0]
        self.assertIn("`helper`", library_only)
        self.assertIn("`island`", library_only)
        self.assertNotIn("`app`", library_only)

    def test_build_and_target_dependencies_are_links(self):
        _crate(
            self.root,
            "app",
            extra=(
                '[build-dependencies]\ngen = { workspace = true }\n\n'
                "[target.'cfg(unix)'.dependencies]\nnix-only = { workspace = true }"
            ),
            main=True,
        )
        _crate(self.root, "gen")
        _crate(self.root, "nix-only")
        crates = cs.survey(self.root)
        self.assertEqual(crates["gen"]["linked_by"], ["app"])
        self.assertEqual(crates["nix-only"]["linked_by"], ["app"])

    def test_a_renamed_dependency_is_followed_to_the_package_it_names(self):
        _write(
            self.root / "Cargo.toml",
            '[workspace]\nmembers = ["crates/*"]\n\n[workspace.dependencies]\n'
            'short = { path = "crates/long-name", package = "long-name" }\n',
        )
        _crate(self.root, "app", 'short = { workspace = true }\nother = { path = "../b", package = "real-b" }', main=True)
        _crate(self.root, "long-name")
        _crate(self.root, "real-b")
        crates = cs.survey(self.root)
        self.assertEqual(crates["long-name"]["linked_by"], ["app"])
        self.assertEqual(crates["real-b"]["linked_by"], ["app"])

    def test_every_kind_of_binary_is_found(self):
        _crate(self.root, "multi", extra='[[bin]]\nname = "declared"\npath = "src/x.rs"')
        _write(self.root / "crates" / "multi" / "src" / "bin" / "single.rs", "")
        _write(self.root / "crates" / "multi" / "src" / "bin" / "folder" / "main.rs", "")
        crates = cs.survey(self.root)
        self.assertEqual(crates["multi"]["binaries"], ["declared", "folder", "single"])

    def test_a_binary_whose_required_feature_is_off_by_default_does_not_ship(self):
        _crate(
            self.root,
            "canon",
            deps="core = { workspace = true }\n",
            extra=(
                "[features]\n"
                "difffuzz = []\n\n"
                "[[bin]]\n"
                'name = "canon-difffuzz"\n'
                'path = "difffuzz/main.rs"\n'
                'required-features = ["difffuzz"]\n'
            ),
        )
        _crate(self.root, "core")
        crates = cs.survey(self.root)
        self.assertEqual(crates["canon"]["binaries"], [])
        self.assertEqual(crates["canon"]["linked_by"], [])
        self.assertEqual(crates["core"]["linked_by"], [])

    def test_a_binary_whose_required_feature_the_default_set_enables_ships(self):
        _crate(
            self.root,
            "app",
            extra=(
                "[features]\n"
                'default = ["bundle"]\n'
                'bundle = ["cli"]\n'
                "cli = []\n\n"
                "[[bin]]\n"
                'name = "tool"\n'
                'path = "src/main.rs"\n'
                'required-features = ["cli"]\n'
            ),
            main=True,
        )
        self.assertEqual(cs.survey(self.root)["app"]["binaries"], ["tool"])

    def test_a_withheld_binary_does_not_leave_its_autodiscovered_file_behind(self):
        _crate(
            self.root,
            "app",
            extra=(
                "[features]\n"
                "extra = []\n\n"
                "[[bin]]\n"
                'name = "helper"\n'
                'path = "src/bin/helper.rs"\n'
                'required-features = ["extra"]\n'
            ),
        )
        _write(self.root / "crates" / "app" / "src" / "bin" / "helper.rs", "")
        _write(self.root / "crates" / "app" / "src" / "bin" / "real.rs", "")
        self.assertEqual(cs.survey(self.root)["app"]["binaries"], ["real"])

    def test_a_declared_binary_at_src_main_is_counted_once_under_its_own_name(self):
        _crate(self.root, "pkg", extra='[[bin]]\nname = "tool"\npath = "src/main.rs"', main=True)
        self.assertEqual(cs.survey(self.root)["pkg"]["binaries"], ["tool"])

    def test_a_library_built_to_be_loaded_elsewhere_ships(self):
        _crate(self.root, "plugin", 'core = { workspace = true }', extra='[lib]\ncrate-type = ["cdylib"]')
        _crate(self.root, "core")
        crates = cs.survey(self.root)
        self.assertEqual(crates["plugin"]["binaries"], ["libplugin (cdylib)"])
        self.assertEqual(crates["core"]["linked_by"], ["libplugin (cdylib)"])

    def test_a_stale_page_fails_the_check_and_a_written_page_passes(self):
        _crate(self.root, "app", main=True)
        _write(self.root / cs.PAGE, "stale\n")
        self.assertEqual(cs.main(["--root", str(self.root)]), 1)
        self.assertEqual(cs.main(["--root", str(self.root), "--write"]), 0)
        self.assertEqual(cs.main(["--root", str(self.root)]), 0)
        _crate(self.root, "new-island")
        self.assertEqual(cs.main(["--root", str(self.root)]), 1)

    def test_every_library_only_crate_in_the_repository_says_so_and_no_linked_crate_does(self):
        crates = cs.survey(ROOT)
        self.assertEqual(
            {str(path.relative_to(ROOT)): problem for path, (problem, _) in cs.status_sources(ROOT, crates).items()},
            {},
            "run python3 tools/ci/crate_status.py --write",
        )
        # The check above is only as good as the marker it looks for: read the
        # sources directly as well.
        for name, info in crates.items():
            source = ROOT / info["path"] / "src" / "lib.rs"
            if not source.is_file():
                self.assertTrue(info["linked_by"], name)
                continue
            said = "//! # Status: library-only" in source.read_text(encoding="utf-8").split("\n")
            self.assertEqual(said, not info["linked_by"], name)

    def test_the_section_is_written_at_the_end_of_the_crate_documentation(self):
        source = "//! A guard.\n//!\n//! It guards.\n\nmod guard;\n"
        written = cs.with_status_section(source)
        self.assertEqual(
            written,
            "//! A guard.\n//!\n//! It guards.\n//!\n"
            + "\n".join(cs.STATUS_SECTION)
            + "\n\nmod guard;\n",
        )
        self.assertEqual(cs.with_status_section(written), written)
        self.assertEqual(cs.without_status_section(written), source)
        self.assertEqual(cs.without_status_section(source), source)

    def test_only_the_first_run_of_doc_lines_is_the_crate_documentation(self):
        source = "#![forbid(unsafe_code)]\n//! Crate.\nmod a {\n    //! Module.\n}\n"
        written = cs.with_status_section(source)
        self.assertTrue(written.startswith("#![forbid(unsafe_code)]\n//! Crate.\n//!\n//! # Status: library-only\n"))
        self.assertTrue(written.endswith("mod a {\n    //! Module.\n}\n"))
        self.assertEqual(cs.without_status_section(written), source)

    def test_a_crate_without_documentation_gets_the_section_as_its_documentation(self):
        for source in ("", "mod a;\n"):
            written = cs.with_status_section(source)
            self.assertEqual(written, "\n".join(cs.STATUS_SECTION) + "\n" + source)
            self.assertEqual(cs.without_status_section(written), source)

    def test_a_library_only_crate_that_does_not_say_so_fails_the_check(self):
        _crate(self.root, "app", main=True)
        _crate(self.root, "island")
        _write(self.root / cs.PAGE, "stale\n")
        self.assertEqual(cs.main(["--root", str(self.root), "--write"]), 0)
        self.assertEqual(cs.main(["--root", str(self.root)]), 0)
        lib = self.root / "crates" / "island" / "src" / "lib.rs"
        self.assertIn("//! # Status: library-only", lib.read_text(encoding="utf-8"))
        # Deleting the section, or one line of it, is caught.
        _write(lib, "//! An island.\n")
        self.assertEqual(cs.main(["--root", str(self.root)]), 1)
        self.assertEqual(cs.main(["--root", str(self.root), "--write"]), 0)
        text = lib.read_text(encoding="utf-8")
        _write(lib, text.replace("//! force in a deployment built from this repository. See\n", ""))
        self.assertEqual(cs.main(["--root", str(self.root)]), 1)
        self.assertEqual(cs.main(["--root", str(self.root), "--write"]), 0)
        self.assertEqual(lib.read_text(encoding="utf-8"), text)

    def test_a_crate_that_becomes_linked_must_stop_saying_it_is_library_only(self):
        _crate(self.root, "app", main=True)
        _crate(self.root, "island")
        _write(self.root / cs.PAGE, "stale\n")
        self.assertEqual(cs.main(["--root", str(self.root), "--write"]), 0)
        lib = self.root / "crates" / "island" / "src" / "lib.rs"
        _write(lib, "//! An island.\n" + lib.read_text(encoding="utf-8"))
        self.assertEqual(cs.main(["--root", str(self.root), "--write"]), 0)
        said = lib.read_text(encoding="utf-8")
        # The binary starts to depend on it: the page and the crate both change.
        _crate(self.root, "app", 'island = { path = "../island" }', main=True)
        self.assertEqual(cs.main(["--root", str(self.root)]), 1)
        problems = cs.status_sources(self.root, cs.survey(self.root))
        self.assertEqual(
            [problem for problem, _ in problems.values()],
            ["is linked into a binary and still says it is library-only"],
        )
        # The crate declared a tier, so a person promotes it first (the tests below).
        manifest = self.root / "crates" / "island" / "Cargo.toml"
        _write(manifest, cs.with_declared_tier(manifest.read_text(encoding="utf-8"), cs.SHIPPED))
        self.assertEqual(cs.main(["--root", str(self.root), "--write"]), 0)
        self.assertEqual(cs.main(["--root", str(self.root)]), 0)
        self.assertEqual(lib.read_text(encoding="utf-8"), "//! An island.\n")
        self.assertNotEqual(said, "//! An island.\n")

    # ---- The boundary: tiers, their declarations, default-members, the manifest ----

    def _settled(self) -> None:
        _write(self.root / cs.PAGE, "stale\n")
        self.assertEqual(cs.main(["--root", str(self.root), "--write"]), 0)
        self.assertEqual(cs.main(["--root", str(self.root)]), 0)

    def _tiers(self) -> dict[str, str]:
        return {name: info["tier"] for name, info in cs.survey(self.root).items()}

    def test_the_boundary_in_the_repository_is_what_the_dependency_graph_says(self):
        crates = cs.survey(ROOT)
        crossings, rewrites = cs.tier_problems(ROOT, crates)
        self.assertEqual(crossings, [])
        self.assertEqual(sorted(str(path.relative_to(ROOT)) for path in rewrites), [])
        self.assertEqual(cs.default_members(ROOT), cs.shipped_paths(crates))
        self.assertEqual((ROOT / cs.MANIFEST).read_text(encoding="utf-8"), cs.manifest_json(crates))
        # Read the manifests directly as well: a crate declares a tier exactly when
        # no binary links it.
        for name, info in crates.items():
            text = (ROOT / info["path"] / "Cargo.toml").read_text(encoding="utf-8")
            self.assertEqual(cs.TIER_TABLE in text, not info["linked_by"], name)
        self.assertEqual(cs.main(["--root", str(ROOT)]), 0)

    def test_a_crate_is_shipped_test_support_or_experimental(self):
        _crate(self.root, "app", 'core = { path = "../core" }', '[dev-dependencies]\nfixtures = { path = "../fixtures" }', main=True)
        _crate(self.root, "core", extra='[target."cfg(unix)".dev-dependencies]\nclock = { path = "../clock" }')
        # What a test-support crate links is test support too.
        _crate(self.root, "fixtures", 'keys = { path = "../keys" }')
        _crate(self.root, "keys")
        _crate(self.root, "clock")
        # The tests of a crate that does not ship make nothing test support.
        _crate(self.root, "island", extra='[dev-dependencies]\nraft = { path = "../raft" }')
        _crate(self.root, "raft")
        self.assertEqual(
            self._tiers(),
            {
                "app": "shipped",
                "core": "shipped",
                "fixtures": "test-support",
                "keys": "test-support",
                "clock": "test-support",
                "island": "experimental",
                "raft": "experimental",
            },
        )

    def test_write_declares_the_tier_of_every_crate_outside_the_trusted_computing_base(self):
        _crate(self.root, "app", extra='[dev-dependencies]\nfixtures = { path = "../fixtures" }', main=True)
        _crate(self.root, "fixtures")
        _crate(self.root, "island")
        self._settled()
        declared = {name: info["declared"] for name, info in cs.survey(self.root).items()}
        self.assertEqual(declared, {"app": None, "fixtures": "test-support", "island": "experimental"})
        self.assertTrue(
            (self.root / "crates" / "island" / "Cargo.toml")
            .read_text(encoding="utf-8")
            .endswith('\n[package.metadata.tatarus]\ntier = "experimental"\n')
        )
        # A crate that moves between the two declared tiers is rewritten.
        _crate(self.root, "app", main=True)
        self.assertEqual(cs.main(["--root", str(self.root)]), 1)
        self.assertEqual(cs.main(["--root", str(self.root), "--write"]), 0)
        self.assertEqual(cs.survey(self.root)["fixtures"]["declared"], "experimental")
        self.assertEqual(cs.main(["--root", str(self.root)]), 0)
        # A declaration that is deleted is caught.
        manifest = self.root / "crates" / "island" / "Cargo.toml"
        _write(manifest, cs.with_declared_tier(manifest.read_text(encoding="utf-8"), cs.SHIPPED))
        self.assertEqual(cs.main(["--root", str(self.root)]), 1)

    def test_a_binary_may_not_link_an_experimental_crate_and_write_does_not_promote_it(self):
        _crate(self.root, "app", main=True)
        _crate(self.root, "island")
        self._settled()
        written = {
            path: (self.root / path).read_text(encoding="utf-8")
            for path in ("Cargo.toml", str(cs.PAGE), str(cs.MANIFEST), "crates/island/Cargo.toml", "crates/island/src/lib.rs")
        }
        # Through a crate in between, which is how it would happen.
        _crate(self.root, "app", 'mid = { path = "../mid" }', main=True)
        _crate(self.root, "mid", 'island = { path = "../island" }')
        crossings, rewrites = cs.tier_problems(self.root, cs.survey(self.root))
        self.assertEqual(len(crossings), 1)
        self.assertIn('`island` declares tier "experimental" and is linked by app', crossings[0])
        self.assertEqual(rewrites, {})
        for arguments in (["--root", str(self.root)], ["--root", str(self.root), "--write"]):
            self.assertEqual(cs.main(arguments), 1)
            # Nothing is written while the boundary is crossed.
            for path, text in written.items():
                self.assertEqual((self.root / path).read_text(encoding="utf-8"), text, path)
        # A person promotes the crate by deleting its declaration; then write settles the rest.
        manifest = self.root / "crates" / "island" / "Cargo.toml"
        _write(manifest, manifest.read_text(encoding="utf-8").replace('\n[package.metadata.tatarus]\ntier = "experimental"\n', ""))
        self.assertEqual(cs.main(["--root", str(self.root)]), 1)
        self.assertEqual(cs.main(["--root", str(self.root), "--write"]), 0)
        self.assertEqual(cs.main(["--root", str(self.root)]), 0)
        self.assertEqual(self._tiers(), {"app": "shipped", "mid": "shipped", "island": "shipped"})
        self.assertNotIn("Status: library-only", (self.root / "crates/island/src/lib.rs").read_text(encoding="utf-8"))

    def test_default_members_is_the_shipped_crates_and_nothing_else(self):
        _crate(self.root, "app", 'core = { path = "../core" }', main=True)
        _crate(self.root, "core")
        _crate(self.root, "island")
        self._settled()
        self.assertEqual(cs.default_members(self.root), ["crates/app", "crates/core"])
        root = self.root / "Cargo.toml"
        settled = root.read_text(encoding="utf-8")
        for edited in (
            settled.replace('    "crates/core",\n', ""),  # a shipped crate left out
            settled.replace('    "crates/core",\n', '    "crates/core",\n    "crates/island",\n'),  # one too many
            settled.replace('    "crates/app",\n    "crates/core",\n', '    "crates/core",\n    "crates/app",\n'),
            '[workspace]\nmembers = ["crates/*"]\n',  # none at all
        ):
            self.assertNotEqual(edited, settled)
            _write(root, edited)
            self.assertEqual(cs.main(["--root", str(self.root)]), 1, edited)
            self.assertEqual(cs.main(["--root", str(self.root), "--write"]), 0)
            self.assertEqual(root.read_text(encoding="utf-8"), settled)
        with self.assertRaises(cs.CrateStatusError):
            cs.with_default_members('[workspace]\nresolver = "3"\n', ["crates/app"])
        _write(root, '[workspace]\nmembers = ["crates/*"]\ndefault-members = "crates/app"\n')
        self.assertEqual(cs.main(["--root", str(self.root)]), 2)

    def test_the_declaration_is_written_once_and_taken_out_whole(self):
        plain = '[package]\nname = "x"\n\n[dependencies]\na = "1"\n'
        experimental = cs.with_declared_tier(plain, cs.EXPERIMENTAL)
        self.assertEqual(experimental, plain + '\n[package.metadata.tatarus]\ntier = "experimental"\n')
        self.assertEqual(cs.with_declared_tier(experimental, cs.EXPERIMENTAL), experimental)
        support = cs.with_declared_tier(experimental, cs.TEST_SUPPORT)
        self.assertEqual(support, plain + '\n[package.metadata.tatarus]\ntier = "test-support"\n')
        self.assertEqual(cs.with_declared_tier(support, cs.SHIPPED), plain)
        self.assertEqual(cs.with_declared_tier(plain, cs.SHIPPED), plain)
        # A declaration in the middle of the manifest is taken out where it stands.
        middle = '[package]\nname = "x"\n\n[package.metadata.tatarus]\ntier = "experimental"\n\n[dependencies]\na = "1"\n'
        self.assertEqual(cs.with_declared_tier(middle, cs.SHIPPED), plain)
        # One written another way is a person's to change, never guessed at.
        for other in (
            '[package]\nname = "x"\nmetadata.tatarus.tier = "experimental"\n',
            '[package]\nname = "x"\n\n[package.metadata.tatarus]\nowner = "a"\ntier = "experimental"\n',
            '[package]\nname = "x"\n\n[package.metadata]\ntatarus = { tier = "experimental" }\n',
        ):
            with self.assertRaises(cs.CrateStatusError, msg=other):
                cs.with_declared_tier(other, cs.TEST_SUPPORT)

    def test_a_tier_that_is_not_one_of_the_two_is_an_error_and_never_a_pass(self):
        _crate(self.root, "app", main=True)
        self._settled()
        for table in ('tier = "shipped"', 'tier = "stable"', "tier = 1", 'owner = "a"'):
            _crate(self.root, "island", extra=f"[package.metadata.tatarus]\n{table}")
            for arguments in (["--root", str(self.root)], ["--root", str(self.root), "--write"]):
                self.assertEqual(cs.main(arguments), 2, table)

    def test_the_manifest_lists_each_binary_with_its_crates_and_each_crate_with_its_tier(self):
        _crate(self.root, "app", 'core = { path = "../core" }', '[dev-dependencies]\nfixtures = { path = "../fixtures" }', main=True)
        _crate(self.root, "tool", main=True)
        _crate(self.root, "core")
        _crate(self.root, "fixtures")
        _crate(self.root, "island")
        self._settled()
        record = json.loads((self.root / cs.MANIFEST).read_text(encoding="utf-8"))
        self.assertEqual(record["schema"], "tatarus.trusted-computing-base.v1")
        self.assertEqual(record["binaries"], {"app": ["app", "core"], "tool": ["tool"]})
        self.assertEqual(
            {name: (crate["tier"], crate["linked_by"]) for name, crate in record["crates"].items()},
            {
                "app": ("shipped", ["app"]),
                "core": ("shipped", ["app"]),
                "fixtures": ("test-support", []),
                "island": ("experimental", []),
                "tool": ("shipped", ["tool"]),
            },
        )
        # A manifest that is edited or deleted fails the check.
        _write(self.root / cs.MANIFEST, json.dumps({**record, "binaries": {}}, indent=2) + "\n")
        self.assertEqual(cs.main(["--root", str(self.root)]), 1)
        (self.root / cs.MANIFEST).unlink()
        self.assertEqual(cs.main(["--root", str(self.root)]), 1)

    def test_what_cannot_be_read_is_an_error_and_never_a_pass(self):
        _crate(self.root, "app", main=True)
        self.assertEqual(cs.main(["--root", str(self.root)]), 2)  # no page
        _write(self.root / "crates" / "broken" / "Cargo.toml", "[package\n")
        self.assertEqual(cs.main(["--root", str(self.root), "--write"]), 2)
        self.assertFalse((self.root / cs.PAGE).exists())


if __name__ == "__main__":
    unittest.main()
