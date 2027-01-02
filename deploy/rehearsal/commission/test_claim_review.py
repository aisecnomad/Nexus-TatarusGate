"""Synthetic inventory and measured-file shapes for the partial review path."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import claim_review as pack
import test_qualify_1a as fixtures


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class PartialReview(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.deployment = fixtures.deploy(self.root)
        self.candidate = {"commit": self.deployment.commit, "deployment_sha256": self.deployment.sha256,
                          "environment": "kind-test-environment"}
        fixtures.stage_cluster(self.root, self.candidate)
        self.cluster = self.root / "cluster"
        fixtures.write(self.cluster, fixtures.read(self.cluster) | {"profile": pack.PROFILE})
        self.floor = "1" * 64
        # Only the Git lookup is synthetic. Use the real manifest, cluster,
        # delegation and evidence checkers for the rest of the review.
        self.enterContext(patch.object(pack.checker, "floor_sha256_for_commit", return_value=self.floor))
        self.rc2 = {"floor_sha256": self.floor,
                    "checks": fixtures.counts(["permitted"], ["evaluation_error", "floor_denial"])}
        self.rc3 = {
            "root_scopes": {"agent": ["a2a:invoke"], "connector": ["records:read"]},
            "hops": [{"id": "exchange-1", "parent_audience": "agent", "parent_scopes": ["a2a:invoke"],
                      "audiences": ["connector"], "expected_audience": "connector",
                      "caller_key_sha256": "2" * 64, "bound_key_sha256": "2" * 64,
                      "parent_issued_ms": 5, "issued_ms": 7, "expires_ms": 60005, "parent_expires_ms": 60005,
                      "granted_scopes": ["records:read"], "permitted_scopes": ["records:read"]}],
            "checks": fixtures.counts(no=["extra_audience", "wider_scope", "later_expiry", "wrong_key"]),
        }
        self.rc8 = {"floor_sha256": self.floor,
                    "checks": fixtures.counts(["unchanged"], ["weaker_probe", "weaker_corpus", "weaker_structure"])}

    def review(self, claim="RC-2", data=None, **changes):
        options = {"proofs": self.root, "candidate": self.candidate, "deployment": self.deployment,
                   "claim": claim, "observations": self.rc2 if data is None else data,
                   "conditions": "Three kind nodes with Calico.", "evidence_url": "https://example.org/run/123"}
        return pack.review(**(options | changes))

    def test_post_drill_review_joins_both_private_captures_and_rejects_drift(self):
        import claim_policy
        import claim_installation

        review = object.__new__(claim_policy.InstalledReview)
        review.candidate, review.deployment, review.proofs = self.candidate, self.deployment, self.root
        review.reports = [self.review(), self.review("RC-3", self.rc3)]
        review.recheck()
        outcomes = claim_installation.assess(self.root, self.candidate, self.deployment)
        self.assertEqual(outcomes["RC-2"], "missing-index")
        self.assertEqual(outcomes["RC-3"], "missing-index")
        self.assertFalse((self.root / "RC-2").exists())
        self.assertFalse((self.root / "RC-3").exists())
        for key, change in (("observations", {}), ("proposal_sha256", "0" * 64),
                            ("cluster", {"record_sha256": "0" * 64})):
            with self.subTest(key=key), patch.dict(review.reports[1], {key: change}), self.assertRaises(ValueError):
                review.recheck()
        (self.root / "RC-2.capture").write_bytes(b"{}")
        with self.assertRaises(ValueError):
            review.recheck()

    def armed(self):
        """An armed test deployment with its cluster record, in a directory of its own."""
        root = Path(self.enterContext(TemporaryDirectory()))
        deployment = fixtures.deploy(root, armed=True)
        candidate = self.candidate | {"commit": deployment.commit, "deployment_sha256": deployment.sha256}
        fixtures.stage_cluster(root, candidate, *fixtures.inventory(armed=True))
        fixtures.write(root / "cluster", fixtures.read(root / "cluster") | {"profile": pack.PROFILE})
        return root, deployment, candidate

    def test_assessment_reads_reconciliation_with_the_claims_it_joins(self):
        import claim_installation

        root, deployment, candidate = self.armed()
        joined = ("RC-5", "RC-7", "RC-9")
        gates = [{"id": claim, "result": {"candidate": candidate, "outcome": "pass", "level": "deployed",
                                          "conditions": "observed", "evidence": "https://example.org/" + claim}}
                 for claim in joined]
        fixtures.stage(root, {"candidate": candidate, "gates": gates}, armed=True)
        fixtures.write(root / "cluster", fixtures.read(root / "cluster") | {"profile": pack.PROFILE})

        def rewrite(claim, edit):
            index, capture = fixtures.read(root / claim), fixtures.read(root / f"{claim}.capture")
            edit(capture)
            index["capture_sha256"] = fixtures.write(root / f"{claim}.capture", capture)
            fixtures.write(root / claim, index)

        for claim in joined:
            rewrite(claim, lambda capture: capture.update(profile=pack.PROFILE))
        outcomes = claim_installation.assess(root, candidate, deployment)
        self.assertEqual({claim: outcomes[claim] for claim in joined},
                         dict.fromkeys(joined, "requires-joint-review"))
        # The recovery is of an operation that RC-9 never reconciled.
        rewrite("RC-7", lambda capture: capture["observations"].update(operation="other"))
        with self.assertRaisesRegex(ValueError, "RC-9 differs from the reviewed operations"):
            claim_installation.assess(root, candidate, deployment)
        (root / "RC-5").unlink()
        outcomes = claim_installation.assess(root, candidate, deployment)
        self.assertEqual((outcomes["RC-7"], outcomes["RC-9"]), ("requires-joint-review", "missing-index"))

    def test_a_claim_that_joins_others_is_not_reviewed_alone(self):
        root, deployment, candidate = self.armed()
        records = {kind: ["annotation"] for kind in ("intent", "mint", "approval", "outcome", "receipt")}
        observations = {"records": records, "checks": fixtures.counts(["detected_" + kind for kind in records])}
        with patch.object(pack, "CLAIMS", (*pack.CLAIMS, "RC-9")), \
                self.assertRaisesRegex(ValueError, pack.REFUSED):
            self.review("RC-9", observations, proofs=root, deployment=deployment, candidate=candidate)
        self.assertFalse((root / "RC-9.capture").exists())

    def test_three_separate_indexes_can_be_rechecked_without_exposing_inventory(self):
        for name, cases in (("RC-2", self.rc2), ("RC-3", self.rc3), ("RC-8", self.rc8)):
            report = self.review(name, cases)
            self.assertEqual(report["profile"], "test-environment")
            self.assertIs(report["release_authorized"], False)
            self.assertEqual(report["candidate"], self.candidate)
            self.assertEqual(report["claim"], name)
            self.assertEqual(report["cluster"], {
                "record_sha256": digest(self.cluster), "nodes_sha256": digest(self.root / "cluster.nodes"),
                "pods_sha256": digest(self.root / "cluster.pods"),
            })
            self.assertNotIn("containers", json.dumps(report))
            self.assertLessEqual(len(pack._public(report)), pack.MAX_PUBLIC_BYTES)
            proposal = self.root / f"{name}.proposal"
            capture = self.root / f"{name}.capture"
            self.assertFalse((self.root / name).exists())
            self.assertEqual(fixtures.read(capture)["observations"], report["observations"])
            self.assertEqual(report["proposal"], fixtures.read(proposal))
            self.assertEqual(report["proposal"]["schema"], "tatarus.machine-proposal.v1")
            self.assertEqual(report["proposal"]["producer"], "ci-collector")
            self.assertEqual(report["proposal"]["status"], "proposed")
            self.assertNotIn("outcome", report["proposal"])
            self.assertNotIn("level", report["proposal"])
            self.assertNotIn("result", report["proposal"])
            self.assertEqual(report["proposal_sha256"], digest(proposal))
            self.assertEqual(report["capture_sha256"], digest(capture))
            self.assertEqual(report["proposal"]["capture_sha256"], digest(capture))
            for path in (proposal, capture):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(path.stat().st_nlink, 1)
            # A proposal copied onto the reviewer index name is not a pass.
            (self.root / name).write_bytes(proposal.read_bytes())
            with self.assertRaises(ValueError):
                pack.checker.collect(self.root, self.candidate, self.deployment,
                                     selected=(name,), qualification=pack.PROFILE)
            (self.root / name).unlink()
        with self.assertRaises(FileNotFoundError):
            pack.checker.collect(self.root, self.candidate, self.deployment,
                                 selected=pack.CLAIMS, qualification=pack.PROFILE)
        with self.assertRaises(ValueError):
            pack.checker.collect(self.root, self.candidate, self.deployment, selected=pack.CLAIMS,
                                 qualification="production")

    def test_never_overwrites_prior_capture_or_index(self):
        original = self.review()
        self.rc2["checks"]["permitted"] = {"attempts": 3, "accepted": 3}
        with self.assertRaises(FileExistsError):
            self.review()
        self.assertEqual(original["capture_sha256"], digest(self.root / "RC-2.capture"))
        self.assertEqual(original["proposal_sha256"], digest(self.root / "RC-2.proposal"))
        self.assertFalse((self.root / "RC-2").exists())
        self.assertEqual(original["observations"]["checks"]["permitted"]["attempts"], 2)
        (self.root / "RC-3.proposal").symlink_to(self.root / "outside")
        with self.assertRaises(FileExistsError):
            self.review("RC-3", self.rc3)
        self.assertFalse((self.root / "outside").exists())
        self.assertFalse((self.root / "RC-3.capture").exists())
        (self.root / "RC-3.proposal").unlink()
        (self.root / "RC-3").symlink_to(self.root / "outside")
        with self.assertRaises(FileExistsError):
            self.review("RC-3", self.rc3)
        self.assertFalse((self.root / "outside").exists())

    def test_refuses_unsafe_metadata_and_directory_before_publication(self):
        for update in ({"claim": "../RC-2"}, {"claim": "RC-1"}, {"conditions": "x" * 513},
                       {"conditions": "header\nsecret"}, {"evidence_url": "https://example.org/?token=private"},
                       {"evidence_url": "https://user:password@example.org/results"},
                       {"candidate": self.candidate | {"deployment_sha256": "4" * 64}},
                       {"candidate": self.candidate | {"commit": "c" * 40}},
                       {"candidate": self.candidate | {"environment": "kind"}}, {"deployment": None}):
            with self.subTest(update=update), self.assertRaises(ValueError):
                self.review(**update)
        self.root.chmod(0o750)
        with self.assertRaises(ValueError):
            self.review()
        self.assertFalse(list(self.root.glob("RC-*")))

    def test_incomplete_or_out_of_policy_observations_never_get_indexes(self):
        for changes in ({"floor_sha256": "0" * 64}, {"raw_token": "sensitive"},
                        {"checks": fixtures.counts(["permitted"], ["floor_denial"])},
                        {"checks": fixtures.counts(["permitted", "floor_denial"], ["evaluation_error"])}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.review(data=self.rc2 | changes)
        for mutation in ({"parent_issued_ms": 1}, {"bound_key_sha256": "3" * 64},
                         {"audiences": ["connector", "extra"]},
                         {"permitted_scopes": ["records:read", "Bearer private"]}):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.review("RC-3", self.rc3 | {"hops": [self.rc3["hops"][0] | mutation]})
        self.rc8["checks"]["weaker_corpus"]["accepted"] = True
        with self.assertRaises(ValueError):
            self.review("RC-8", self.rc8)
        self.assertFalse(list(self.root.glob("RC-*")))

    def test_duplicate_key_cross_profile_and_tampered_cluster_are_rejected(self):
        cluster = fixtures.read(self.cluster)
        self.cluster.write_bytes(b'{"private-name":1,"private-name":1}')
        with self.assertRaisesRegex(ValueError, "^test-environment claim review refused$"):
            self.review()
        for profile in ("production", None):
            fixtures.write(self.cluster, cluster | {"profile": profile})
            with self.assertRaises(ValueError):
                self.review()
        fixtures.write(self.cluster, cluster)
        (self.root / "cluster.pods").write_bytes(b"{}")
        with self.assertRaises(ValueError):
            self.review()
        self.assertFalse(list(self.root.glob("RC-*")))

    def test_displaced_cluster_during_review_fails_closed(self):
        collect = pack.checker.collect

        def replace(*args, **kwargs):
            checked = collect(*args, **kwargs)
            (self.root / "cluster.nodes").write_bytes(b"{}")
            return checked

        with patch.object(pack.checker, "collect", side_effect=replace), self.assertRaises(ValueError):
            self.review()
        self.assertFalse(list(self.root.glob("RC-*")))

    def test_public_report_is_the_checked_snapshot_even_if_caller_reuses_the_input(self):
        collect = pack.checker.collect

        def reuse(*args, **kwargs):
            checked = collect(*args, **kwargs)
            self.rc2["transient"] = "private-field"
            return checked

        with patch.object(pack.checker, "collect", side_effect=reuse):
            report = self.review()
        self.assertNotIn("private-field", json.dumps(report))
        self.assertEqual(report["observations"], fixtures.read(self.root / "RC-2.capture")["observations"])

    def test_no_linked_inventory_or_oversized_report(self):
        self.rc3["root_scopes"]["unused"] = [f"scope-{n}" for n in range(2000)]
        with self.assertRaises(ValueError):
            self.review("RC-3", self.rc3)
        original = self.root / "unchanged"
        self.cluster.rename(original)
        self.cluster.symlink_to(original)
        with self.assertRaises(ValueError):
            self.review()
        self.assertFalse(list(self.root.glob("RC-*")))
