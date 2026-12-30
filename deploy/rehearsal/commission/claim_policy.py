"""Review one installed test deployment. No keys or bearer material leave the Pods."""

import hashlib
import os
import platform
import re
import sys

import claim_collect
import claim_installation
import claim_review
import qualify_kind

commission = qualify_kind.commission
SOURCE = "https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/"
CONFORMANCE = (
    "gateway_headers_cannot_supply_an_operation_or_approval",
    "the_deployed_connector_needs_both_the_exact_task_and_the_approved_operation",
    "two_writes_approved_at_the_same_version_cannot_both_commit",
    "commit_guard_requires_matching_operation_versions_approval_and_preview",
    "commit_guard_refuses_write_when_approval_evidence_is_required_and_absent",
    "an_acknowledged_annotation_survives_a_backend_process_restart_exactly_once",
)


def conformance(revision, image):
    """Pin the candidate connector's actual negative cases before admitting its definition.

    The read-only token catalog and the connector still have no write grant.
    The report describes source conformance, not a successful deployed write.
    """
    data = commission.output(
        "cargo", "test", "--locked", "-p", "tatarus-connector", "--test", "connector_path",
        "--test", "commit_guard", "--test", "backend_restart", "--", "--color", "never",
        cwd=commission.REPO, timeout=1500,
    ).decode("utf-8").splitlines()
    if any(data.count(f"test {case} ... ok") != 1 for case in CONFORMANCE):
        raise RuntimeError("missing connector conformance results")
    return {"scope": "candidate-source", "commit": revision, "image": image, "passed": list(CONFORMANCE)}


def policy_observations(receipt, response):
    """All three calls share the original credential and one audited MCP session."""
    if (receipt["success"] is not True or receipt["release_authorized"] is not False
            or not commission.export_confirms_read(receipt["audit_export"])
            or not qualify_kind.read_succeeded(receipt["read"])
            or receipt["evaluation_error_refused"] is not True
            or response.get("evaluation_error_refused") is not True
            or response.get("classified_annotation_refused") is not True
            or receipt["installed_policy"]["verified_distinct_signers"] != 2):
        raise RuntimeError("policy controls incomplete")
    # Only the authenticated get_record has a dispatch intent, operation mint
    # and committed outcome. The auditor checked the entire listing on all peers.
    return claim_collect.rc2(receipt["installed_policy"]["floor_sha256"], {
        "permitted": [{"accepted": receipt["audit_export"]["read_operation_found"]}],
        "floor_denial": [{"accepted": not response["classified_annotation_refused"]}],
        "evaluation_error": [{"accepted": not response["evaluation_error_refused"]}],
    })


def run_url(revision):
    """Use the exact build attempt. Never let callers supply arbitrary evidence links."""
    run, attempt = os.getenv("GITHUB_RUN_ID", ""), os.getenv("GITHUB_RUN_ATTEMPT", "")
    if (os.getenv("GITHUB_REPOSITORY") != "aisecnomad/Nexus-TatarusGate"
            or os.getenv("GITHUB_SHA") != revision or not re.fullmatch("[0-9a-f]{40}", revision)
            or not all(re.fullmatch("[1-9][0-9]{0,18}", x) for x in (run, attempt))
            or platform.machine() != "x86_64" or sys.platform != "linux"):
        raise RuntimeError("expected a pinned Linux amd64 qualification run")
    return f"{SOURCE}{run}/attempts/{attempt}"


class InstalledReview:
    """Own one private inventory. Only validated fixed-shape data enters the summary."""

    producer = "ci-collector"

    def __init__(self, distribution, revision, image, chart_sha256, distribution_sha256, *,
                 sources=None, operator=False):
        self.sources = sources
        if operator:
            if (sources is None or "GITHUB_ACTIONS" in os.environ or "CI" in os.environ
                    or not re.fullmatch("[0-9a-f]{40}", revision)
                    or platform.machine() != "x86_64" or sys.platform != "linux"):
                raise RuntimeError("expected a local Linux amd64 operator run")
            self.producer = "operator-collector"
            # The checker's transient index refers only to the source revision.
            # The two reviewers independently supply the authenticated evidence URL.
            self.url = f"https://github.com/aisecnomad/Nexus-TatarusGate/commit/{revision}"
        else:
            self.url = run_url(revision)
        self.distribution = distribution
        self.build = {"source_commit": revision, "service_image": image, "chart_sha256": chart_sha256,
                      "distribution_sha256": distribution_sha256}
        self.conformance = conformance(revision, image)
        self.conformance_pin = hashlib.sha256(claim_review.checker.deployment_manifest.encode(
            self.conformance)).hexdigest()
        self.reports = []
        self.records = None
        self.predecessor = None
        self.publication = None

    def begin(self, kube, fixture):
        self.proofs = fixture.parent / "qualification"
        self.proofs.mkdir(mode=0o700)
        # The build pins are known before any read. Do not infer a successful
        # call or award a claim from a healthy installation.
        self.before, self.deployment = claim_installation.snapshot(
            kube, fixture, self.distribution, self.build, source=self.sources.before if self.sources else None)
        self.candidate = {"commit": self.build["source_commit"], "deployment_sha256": self.deployment.sha256,
                          "environment": qualify_kind.ENVIRONMENT}
        command = qualify_kind.cluster_kube(fixture.parent / "kubeconfig", kube[4])
        if not qualify_kind.save_inventory(command, self.proofs, self.candidate)["accepted"]:
            raise RuntimeError("test cluster refused")

    def finish(self, kube, fixture, receipt, response):
        import claim_delegation

        if self.records is None or self.reports:
            raise RuntimeError("expected one verified audit listing")
        after, deployment = claim_installation.snapshot(kube, fixture, self.distribution, self.build)
        if after != self.before or deployment != self.deployment:
            raise RuntimeError("installed workload or deployment changed")
        self._check("RC-2", policy_observations(receipt, response),
                    "One three-node kind installation. Signed Cedar floor, permitted read, classified annotation "
                    "denied at gate 5 and evaluation error denied at gate 5. Only one signed dispatch on all replicas.")
        if self.sources:
            self.sources.record_policy(receipt, response)
        delegation = claim_delegation.collect(
            kube, fixture, response["parent"], self.records, response["txn"],
            source=self.sources.delegation if self.sources else None)
        self._check("RC-3", delegation,
                    "One verified root and connector exchange. The issuer rejected a second audience, wider scope "
                    "and a later expiry on unsigned copies of that exchange. The connector rejected a wrong key.")
        receipt["deployment_sha256"] = self.deployment.sha256
        self.audit = receipt["audit_export"]
        self.records = None
        # No approval for RC-8 is inferred from the same-host test keys.
        import claim_publication

        self.publication = claim_publication.rehearse(
            kube, fixture, self.distribution, self.deployment, receipt, response["txn"], self.predecessor,
            source=self.sources.publication if self.sources else None)
        final = claim_installation.snapshot(
            kube, fixture, self.distribution, self.build, source=self.sources.after if self.sources else None)
        if final != (after, deployment):
            raise RuntimeError("installed workload changed during publication checks")

    def _check(self, claim, observations, conditions):
        report = claim_review.review(self.proofs, self.candidate, self.deployment, claim, observations,
                                     evidence_url=self.url, conditions=conditions, producer=self.producer)
        self.reports.append(report)

    def recheck(self):
        """Join the original two captures to the private inventory after the full drill."""
        expected = ("RC-2", "RC-3")
        if tuple(r["claim"] for r in self.reports) != expected:
            raise ValueError("expected the policy and delegation checks in order")
        if any(os.path.lexists(self.proofs / claim) for claim in expected):
            raise ValueError("collector must not publish a reviewer index")
        for report in self.reports:
            claim = report["claim"]
            proposal, _ = claim_review.checker.document(self.proofs / (claim + ".proposal"),
                                                        report["proposal_sha256"])
            capture, _ = claim_review.checker.document(self.proofs / (claim + ".capture"),
                                                       report["capture_sha256"])
            record, _ = claim_review.checker.document(self.proofs / "cluster", report["cluster"]["record_sha256"])
            if (proposal != report["proposal"] or proposal["capture_sha256"] != report["capture_sha256"]
                    or report.get("candidate") != self.candidate
                    or report.get("profile") != claim_review.PROFILE
                    or report.get("release_authorized") is not False
                    or proposal.get("schema") != claim_review.PROPOSAL_SCHEMA
                    or proposal.get("producer") != self.producer or proposal.get("status") != "proposed"
                    or proposal.get("claim") != claim
                    or proposal.get("profile") != claim_review.PROFILE
                    or proposal.get("candidate") != self.candidate
                    or set(proposal) != claim_review.PROPOSAL_FIELDS
                    or proposal.get("release_authorized") is not False
                    or capture["observations"] != report["observations"]
                    or record["nodes_sha256"] != report["cluster"]["nodes_sha256"]
                    or record["pods_sha256"] != report["cluster"]["pods_sha256"]):
                raise ValueError("public observations differ from the verified deployment records")
            claim_review.recheck_capture(self.proofs, self.candidate, self.deployment, claim,
                                         report["observations"], report["capture_sha256"])

    def public_report(self):
        if [r["claim"] for r in self.reports] != ["RC-2", "RC-3"]:
            raise RuntimeError("ordered observations incomplete")
        if self.publication is None:
            raise RuntimeError("missing publication rehearsal")
        report = {"schema": "tatarus.test-environment-review.v1", "candidate": self.candidate,
                  "profile": claim_review.PROFILE, "release_authorized": False, "checks": self.reports,
                  "installation": self.before, "audit_export": self.audit,
                  "publication_rehearsal": self.publication,
                  "conformance": self.conformance, "programs": self.deployment.programs,
                  "source_conformance_sha256": self.conformance_pin}
        raw = claim_review.checker.deployment_manifest.encode(report)
        if len(raw) > 16384:
            raise RuntimeError("oversized review")
        return raw

    def publish(self, path):
        if self.producer != "ci-collector":
            raise RuntimeError("operator evidence is private")
        raw = self.public_report()
        with path.open("xb") as out:
            out.write(raw)
