"""Verify the signed floor mounted by the commissioned read processors.

This checks the installed Cedar bytes. RC-2 also needs actual permit, denial
and evaluation-error observations at the dispatch boundary.
"""

import re
import subprocess

from claim_captures import qualify_1a as review


ROOTS = "/run/tatarus/config/trust-roots.json"
BUNDLE = "/run/tatarus/config/policy-bundle.json"
CTL = "/usr/local/bin/tatarusctl"
DOMAIN = "drill.example"
# commission_fixture::Fixture::new grants PolicySigner to these two subjects.
SIGNERS = {"person:7f3a9c01", "person:7f3a9c02"}
LIMIT = 4096
REFUSED = "commissioned processor floor verification failed"


def _processor(pod, name, uid, image, roots_sha256):
    """Require the running program to use the files and pin the CLI will check."""
    cluster = review.cluster_record
    meta, spec, status = pod["metadata"], pod["spec"], pod["status"]
    if (meta["name"] != name or not cluster.text(uid) or meta["uid"] != uid
            or meta.get("deletionTimestamp") is not None or spec.get("ephemeralContainers")
            or status["phase"] != "Running" or not cluster.ready(pod)):
        return False
    digest = cluster.image_digest(image)
    if not digest:
        return False
    for kind, role, program, action in (
        ("initContainer", "stage-inputs", CTL, "stage-runtime"),
        ("container", "processor", "/usr/local/bin/tatarus-extproc-server", "serve"),
    ):
        declared = cluster.named(spec, kind + "s")
        reported = cluster.named(status, kind + "Statuses")
        if declared.keys() != {role} or reported.keys() != {role}:
            return False
        container, actual = declared[role], reported[role]
        running = actual["imageID"]
        if (container["image"] != image or (running != digest and cluster.image_digest(running) != digest)
                or not cluster.active(kind, container, actual)
                or container["command"] != [program] or container["args"][:1] != [action]):
            return False
    processor = cluster.named(spec, "containers")["processor"]
    mounts = cluster.named(processor, "volumeMounts")
    args = processor["args"]
    return (mounts.keys() == {"inputs", "state"}
            and mounts["inputs"]["readOnly"] is True and mounts["inputs"]["mountPath"] == "/run/tatarus"
            and "subPath" not in mounts["inputs"] and "subPathExpr" not in mounts["inputs"]
            and mounts["state"] == {"name": "state", "mountPath": "/var/lib/tatarus/private",
                                     "subPath": "private"}
            and all(isinstance(arg, str) and "$(" not in arg for arg in args)
            and all(cluster.given(args, option) for option in (
                ["--trust-domain", DOMAIN], ["--trust-roots", ROOTS],
                ["--trust-roots-sha256", roots_sha256], ["--policy-bundle", BUNDLE],
            )))


def verify_installed_floor(kube, pods, logical_uids, images, revision, roots_sha256, *, bundle_digest=None):
    """Use the revision and services image checked by kind_read.packaged.

    The caller takes a verified Pod snapshot on each side of the read. Return
    only counts and the reviewed digest, never CLI output or signer identities.
    """
    import kind_read as commission

    try:
        # Both commissioner entry points use an explicit disposable kind context.
        ns = ["--namespace", commission.NAMESPACE]
        timeout = ["--request-timeout", "30s"]
        if (not isinstance(kube, list) or len(kube) != 9 or not all(isinstance(s, str) for s in kube)
                or kube[:2] != ["kubectl", "--kubeconfig"] or not kube[2].startswith("/")
                or kube[3] != "--context" or not re.fullmatch("kind-tg-read-[0-9a-f]{16}", kube[4])
                or kube[5:] not in (ns + timeout, timeout + ns) or not review.hex_value(roots_sha256, 64)):
            raise ValueError
        expected = {name for name in logical_uids if re.fullmatch(f"{commission.RELEASE}-processor-[0-9]+", name)}
        actual = {name for name, pod in pods.items()
                  if review.cluster_record.workload(pod, commission.RELEASE) == "processor"}
        if actual != expected or commission.stateful_pod_name("processor") not in expected:
            raise ValueError
        floor = review.floor_sha256_for_commit(revision, repo=commission.REPO)
        if bundle_digest is not None and not review.hex_value(bundle_digest, 64):
            raise ValueError
        pin = ["--bundle-digest", bundle_digest] if bundle_digest is not None else []
        for name in sorted(expected):
            pod = pods[name]
            if (pod["metadata"]["namespace"] != commission.NAMESPACE
                    or not _processor(pod, name, logical_uids[name], images["services"], roots_sha256)):
                raise ValueError
            rc, raw = commission.bounded_output(
                [*kube, "exec", name, "-c", "processor", "--", CTL, "policy", "verify",
                 "--trust-roots", ROOTS, "--trust-roots-digest", roots_sha256, "--bundle", BUNDLE, *pin],
                LIMIT, 30,
            )
            if type(rc) is not int or rc != 0 or not isinstance(raw, bytes) or len(raw) > LIMIT:
                raise ValueError
            summary = commission.strict_json(raw)
            review.fields(summary, {"trust_domain", "version", "is_rollback", "bundle_kind", "signers", "floor_sha256"})
            signers = summary["signers"]
            if (summary["trust_domain"] != DOMAIN or summary["bundle_kind"] != "platform"
                    or type(summary["version"]) is not int or summary["version"] != 1
                    or summary["is_rollback"] is not False or summary["floor_sha256"] != floor
                    or not isinstance(signers, list) or len(signers) != len(SIGNERS) or set(signers) != SIGNERS):
                raise ValueError
        return {"floor_sha256": floor, "processors": len(expected), "version": 1,
                "verified_distinct_signers": len(SIGNERS)}
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise RuntimeError(REFUSED) from None
