"""Check the ten Release 1a observation files and the cluster inventory offline before deployment review."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "ci")]
import acceptance  # noqa: E402
import cluster_record  # noqa: E402
import deployment_manifest  # noqa: E402
import qualification_profile as profile  # noqa: E402
import release_drills  # noqa: E402
import release_rebuild  # noqa: E402
import renewal_evidence  # noqa: E402
import route_latency  # noqa: E402
from reference_rig import MAX_REPORT_BYTES, hex_value, require  # noqa: E402
from route_latency import count, fields, identifier  # noqa: E402

FLOOR_RELPATH = "crates/tatarus-policy/floor/release-1a.cedar"
FLOOR = HERE.parents[1] / FLOOR_RELPATH
MAX_ACTOR_DEPTH = 8  # tatarus-token/src/claims.rs
HOPS_CEILING = 3  # tatarus-core/src/limits.rs
# Without one of these the deployed route has to refuse every call. Once its
# revocation list is 5 s old the Token Service mints nothing, not even for a read.
ROUTE_NEEDS = ("processor", "tokend", "wal-quorum", "revocation", "connector", "backend")
# Any two log replicas are a quorum, so the route has to serve without one of them.
ROUTE_SPARES = ("wal-0", "wal-1", "wal-2")
# securityAdaptersConfig arms four more services. The gateway asks OPA and OpenFGA
# about every call of the route.
ADAPTERS_NEED = ("opa", "openfga")
# These two outages need a figure and have no required outcome. The first-party
# connector takes a token of the Token Service, never a credential from Vault, and
# receipts wait in the spool while the ledger is away.
ADAPTERS_OTHER = ("vault", "receipt-ledger")


def floor_sha256_for_commit(commit: str, *, repo: Path | None = None) -> str:
    """Resolve and hash the Release 1a Cedar floor directly from the reviewed candidate commit."""
    require(hex_value(commit, 40), "candidate commit must be a 40-hex Git object ID")
    base = ["git"]
    if repo is not None:
        base.extend(["-C", str(repo)])
    tree_proc = subprocess.run(
        [*base, "ls-tree", f"{commit}^{{commit}}", "--", FLOOR_RELPATH],
        capture_output=True,
        env=release_rebuild.ENV,
        check=False,
        timeout=30,
    )
    require(tree_proc.returncode == 0, "unable to inspect Release 1a floor in candidate commit")
    entries = [line for line in tree_proc.stdout.decode("utf-8", errors="strict").splitlines() if line]
    require(len(entries) == 1, "missing Release 1a floor entry in candidate commit")
    meta, _, entry_path = entries[0].partition("\t")
    parts = meta.split()
    require(
        len(parts) == 3 and parts[0] == "100644" and parts[1] == "blob" and entry_path == FLOOR_RELPATH,
        "Release 1a floor must be a regular Git blob",
    )
    blob_oid = parts[2]
    require(hex_value(blob_oid, 40), "invalid Release 1a floor blob OID")
    size_proc = subprocess.run(
        [*base, "cat-file", "-s", blob_oid],
        capture_output=True,
        env=release_rebuild.ENV,
        check=False,
        timeout=30,
    )
    require(size_proc.returncode == 0, "unable to size Release 1a floor blob")
    blob_size = int(size_proc.stdout.decode("ascii").strip())
    require(0 < blob_size <= MAX_REPORT_BYTES, "invalid Release 1a floor blob size")
    proc = subprocess.run(
        [*base, "cat-file", "blob", blob_oid],
        capture_output=True,
        env=release_rebuild.ENV,
        check=False,
        timeout=30,
    )
    require(proc.returncode == 0, "unable to read Release 1a floor from candidate commit")
    blob = proc.stdout
    require(len(blob) == blob_size, "Release 1a floor blob size mismatch")
    return hashlib.sha256(blob).hexdigest()


def read(path, pin=None):
    """Hash and parse the same bounded bytes, without following a final symlink."""
    with TemporaryDirectory() as tmp:
        copy = Path(tmp) / "input"
        release_rebuild.snapshot(path, copy, MAX_REPORT_BYTES)
        data = copy.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    require(pin is None or (hex_value(pin, 64) and digest == pin), "capture digest mismatch")
    return data, digest


def _reject_constant(_):
    raise ValueError("invalid JSON number")


def document(path, pin=None):
    data, digest = read(path, pin)
    return (
        json.loads(
            data.decode("utf-8"),
            object_pairs_hook=acceptance.unique,
            parse_constant=_reject_constant,
        ),
        digest,
    )


def cases(data, *, allowed=(), refused=()):
    """Each prescribed run needs a nonempty denominator and accounted terminal results."""
    fields(data, {*allowed, *refused})
    for case, pair in data.items():
        fields(pair, {"attempts", "accepted"})
        attempts, accepted = pair["attempts"], pair["accepted"]
        require(count(attempts) and count(accepted, 0)
                and accepted == (attempts if case in allowed else 0),
                f"unexpected {case} observation")


def scopes(values):
    require(isinstance(values, list) and all(acceptance.required_text(v) for v in values)
            and len(set(values)) == len(values), "invalid scope inventory")
    return set(values)


def delegation(data):
    fields(data, {"hops", "checks", "root_scopes"})
    root = data["root_scopes"]
    require(isinstance(root, dict) and root and all(identifier(v) for v in root),
            "invalid root grants")
    grants = {name: scopes(values) for name, values in root.items()}
    hops = data["hops"]
    require(isinstance(hops, list) and 1 <= len(hops) <= MAX_ACTOR_DEPTH, "invalid exchange depth")
    hop_fields = {"id", "parent_scopes", "parent_audience", "audiences", "expected_audience",
                  "caller_key_sha256", "bound_key_sha256", "issued_ms", "expires_ms",
                  "parent_issued_ms", "parent_expires_ms", "granted_scopes", "permitted_scopes"}
    spent = 0
    lineage = {}
    for index, hop in enumerate(hops):
        # Every exchange adds an actor. Only CalleeKind::spends_hop consumes the budget.
        if isinstance(hop, dict) and "callee_kind" in hop:
            fields(hop, hop_fields | {"callee_kind"})
            kind = hop["callee_kind"]
            require(kind in ("agent", "agentic_tool", "tool", "model"), "invalid callee kind")
            if kind in ("agent", "agentic_tool"):
                spent += 1
                require(spent <= HOPS_CEILING, "exchange hop budget exceeded")
        else:
            fields(hop, hop_fields)
            require(len(hops) <= HOPS_CEILING, "long exchange chain needs every callee kind")
        require(identifier(hop["id"]) and identifier(hop["expected_audience"])
                and hop["audiences"] == [hop["expected_audience"]]
                and hex_value(hop["caller_key_sha256"], 64)
                and hop["caller_key_sha256"] == hop["bound_key_sha256"],
                "unmatched exchange binding")
        issued, end, parent = hop["issued_ms"], hop["expires_ms"], hop["parent_expires_ms"]
        # A long-lived parent can have less than a minute left. Check its
        # original lifetime, then require the child interval to fit inside it.
        start = hop["parent_issued_ms"]
        require(all(count(v) for v in (start, issued, end, parent))
                and start <= issued < end <= parent <= start + 60_000, "invalid exchange lifetime")
        parent_audience = hop["parent_audience"]
        parent_scopes = scopes(hop["parent_scopes"])
        require(parent_scopes and identifier(parent_audience) and parent_audience in grants
                and parent_scopes <= grants[parent_audience], "parent exceeds root grant")
        if index:
            previous = hops[index - 1]
            require(previous["expires_ms"] == parent and previous["issued_ms"] == start
                    and previous["expected_audience"] == parent_audience
                    and set(previous["granted_scopes"]) == parent_scopes,
                    "disconnected exchange chain")
        # As in tatarus-token/src/exchange.rs, a round trip must respect
        # the latest grant at the destination, including the initial parent.
        lineage[parent_audience] = parent_scopes
        granted = scopes(hop["granted_scopes"])
        destination = hop["expected_audience"]
        require(granted and destination in grants and granted <= grants[destination], "root grant exceeded")
        require(granted <= scopes(hop["permitted_scopes"]), "destination policy exceeded")
        if destination in lineage:
            require(granted <= lineage[destination], "prior parent grant exceeded")
    require(len({h["id"] for h in hops}) == len(hops), "duplicate exchange")
    cases(data["checks"], refused=("extra_audience", "wider_scope", "later_expiry", "wrong_key"))


# Keep commissioning and offline review on the same evidence contract.
DISPATCH_DENIALS = ("changed_body", "changed_destination", "changed_operation",
                    "without_approval", "wrong_approval_origin")
RECOVERY_DENIALS = ("without_intent_quorum", "dependent_while_unknown",
                    "dependent_after_restart", "duplicate_effect")


def dispatch(data):
    fields(data, {"operations", "checks"})
    cases(data["checks"], refused=DISPATCH_DENIALS)
    operations = data["operations"]
    fields(operations, {"read", "annotation"})
    ids = set()
    for kind, observation in operations.items():
        expected = {"decision", "intent", "mint", "dispatch", "backend"}
        if kind == "annotation":
            # The independent reviewer reconstructs the binding after checking
            # the WebAuthn ceremony. The ordinary read has no approval event.
            expected.add("verified_approval")
        fields(observation, expected)
        reference = observation["decision"]
        fields(reference, {"operation", "body_sha256", "audience"})
        require(identifier(reference["operation"]) and hex_value(reference["body_sha256"], 64)
                and identifier(reference["audience"]) and all(v == reference for v in observation.values()),
                "decision differs from observed dispatch or effect")
        ids.add(reference["operation"])
    require(len(ids) == 2, "read and annotation must have distinct operation IDs")
    return ids


def recovery(data):
    fields(data, {"checks", "operation", "pending", "recovered", "backend_effects",
                  "missing_before", "missing_after"})
    cases(data["checks"], refused=RECOVERY_DENIALS,
          allowed=("caller_notified", "restart_reconciled"))
    require(identifier(data["operation"]) and hex_value(data["pending"], 64)
            and data["pending"] == data["recovered"], "signed outcome changed on recovery")
    for key, value in (("backend_effects", 1), ("missing_before", 1), ("missing_after", 0)):
        require(count(data[key], 0) and data[key] == value, "unreconciled recovery or repeated effect")


def reconciliation(data):
    fields(data, {"records", "checks"})
    groups = ("intent", "mint", "approval", "outcome", "receipt")
    cases(data["checks"], allowed=tuple(f"detected_{g}" for g in groups))
    records = data["records"]
    fields(records, set(groups))
    ids = {}
    for name, items in records.items():
        require(isinstance(items, list) and items and all(identifier(v) for v in items)
                and len(set(items)) == len(items), "empty or duplicate operation records")
        ids[name] = set(items)
    require(ids["intent"] == ids["mint"] == ids["outcome"] == ids["receipt"]
            and ids["approval"] <= ids["intent"], "inconsistent record join")
    return ids


# RC-7 recovers another operation than the RC-5 read, and RC-9 reconciles the
# operations of both.
JOINS = {"RC-7": ("RC-5",), "RC-9": ("RC-5", "RC-7")}


def joined(claim):
    """The claim, then the claims that it is checked with."""
    return (claim, *JOINS.get(claim, ()))


def require_receipt_adapters(claim, deployment):
    """Only the processor with armed security adapters can emit the receipts RC-9 joins."""
    if claim == "RC-9":
        require(deployment.adapters is True, "RC-9 requires armed security adapters for receipts")


def outages(runs, adapters):
    """A gateway that fails open is faster, so no latency budget notices it. Count what it served."""
    needs = (*ROUTE_NEEDS, *(ADAPTERS_NEED if adapters else ()))
    require(runs.keys() == {"normal", *needs, *ROUTE_SPARES, *(ADAPTERS_OTHER if adapters else ())},
            "RC-10 must measure exactly the dependencies of the deployed route")
    for name in needs:
        require(runs[name]["gateway"]["successes"] == 0, f"RC-10 shows calls served without {name}")
    for name in ROUTE_SPARES:
        require(runs[name]["paired_successes"] >= route_latency.P99_MIN,
                f"RC-10 shows too few calls served without {name}")


def verify_route_sources(plan, pin, data, proofs):
    """Rebuild the comparison from the monitored arms before using measured results."""
    require(data["schema"] == route_latency.WITNESSED_CAPTURE, "qualification needs the observed route sources")
    sources_pin = data["sources_sha256"]
    sources_path = proofs / "RC-10.sources"
    sources, _ = document(sources_path, sources_pin)
    require(isinstance(sources, dict), "missing route inventory")
    if sources.get("schema") == "tatarus.route-arms.v2":
        import collect_route_latency
        rebuilt = collect_route_latency.assemble(plan, pin, sources_path, sources_pin)
    else:
        # The caller recorder uses the caller's monotonic clock domain.
        from route_capture import assemble
        rebuilt, _ = assemble(plan, pin, sources, proofs, windows_sha256=sources_pin)
    require(rebuilt == data, "route capture differs from the monitored arm records")


def observations(claim, data, candidate, proofs, series, qualification,
                 deployment=None, image_inventory=None, final_nodes=None, final_pods=None):
    if claim == "RC-1":
        cases(data, allowed=("connector_read", "connector_annotation"),
              refused=("workload", "proxy", "workload_with_credential", "proxy_with_credential"))
    elif claim in ("RC-2", "RC-8"):
        fields(data, {"floor_sha256", "checks"})
        require(
            data["floor_sha256"] == floor_sha256_for_commit(candidate["commit"]),
            "installed floor differs from policy at candidate commit",
        )
        if claim == "RC-2":
            cases(data["checks"], allowed=("permitted",), refused=("floor_denial", "evaluation_error"))
        else:
            cases(data["checks"], allowed=("unchanged",),
                  refused=("weaker_probe", "weaker_corpus", "weaker_structure"))
    elif claim == "RC-3":
        delegation(data)
    elif claim == "RC-4":
        cases(data, allowed=("granted",), refused=("outside_task", "benign_override"))
    elif claim == "RC-5":
        operations = dispatch(data)
        return {"operations": sorted(operations),
                "annotation": data["operations"]["annotation"]["decision"]["operation"]}
    elif claim == "RC-6":
        def day(index, pin):
            return document(proofs / f"RC-6.{index:02d}", pin)[0]
        result = release_drills.evaluate(data, candidate, day, include_series=series,
                                         qualification=qualification)
        if qualification == profile.PRODUCTION:
            require(deployment is not None and isinstance(image_inventory, bytes),
                    "production renewal review needs the candidate build")
            try:
                raw, _ = read(proofs / "RC-6.renewals", data["renewals_sha256"])
            except OSError as error:
                raise ValueError("missing or unreadable renewal evidence") from error
            bundle = cluster_record.parse(raw)
            require(raw == renewal_evidence.encode(bundle),
                    "renewal evidence must use canonical JSON bytes")
            days, minutes = profile.drill_window(qualification)
            result["renewal_evidence"] = renewal_evidence.verify(
                bundle, candidate, deployment, image_inventory, data["start_ms"],
                data["start_ms"] + days * minutes * release_drills.MINUTE_MS,
                final_nodes, final_pods)
        return result
    elif claim == "RC-7":
        recovery(data)
        return {"operation": data["operation"]}
    elif claim == "RC-9":
        groups = reconciliation(data)
        return {"operations": sorted(groups["intent"]), "approved": sorted(groups["approval"])}
    elif claim == "RC-10":
        require(isinstance(data, dict) and hex_value(data.get("plan_sha256"), 64), "missing plan pin")
        plan, pin = document(proofs / "RC-10.plan", data["plan_sha256"])
        require(isinstance(plan, dict) and plan.get("candidate") == candidate
                and plan.get("scope") == "measured", "route plan is not for this deployment")
        require(plan.get("schema") == route_latency.BUDGETED_PLAN,
                "qualification requires a budgeted route plan")
        require(profile.require_profile(plan.get("profile")) == qualification,
                "route plan profile differs from the review")
        report = route_latency.compare(plan, data, pin)
        require(all(not run["budget_failures"] for run in report["runs"].values()),
                "route observations exceed the reviewed budgets")
        verify_route_sources(plan, pin, data, proofs)
        return report["runs"]
    else:
        raise ValueError("unknown claim")
    return {}


def inspect(proofs, claim, candidate, expected=None, series=False,
            qualification=profile.PRODUCTION, deployment=None, image_inventory=None,
            final_nodes=None, final_pods=None):
    """Read a claim index and the exact capture it commits to. No URL is fetched."""
    require(claim in acceptance.RELEASE_1A, "unknown claim")
    index, pin = document(proofs / claim)
    fields(index, {"schema", "claim", "result", "capture_sha256"})
    require(index["schema"] == "tatarus.release-evidence.v1" and index["claim"] == claim
            and hex_value(index["capture_sha256"], 64), "wrong observation index")
    result = index["result"]
    matrix = {"candidate": candidate, "results": {claim: result}}
    require(acceptance.verify_results(matrix, {claim}) == {claim}, "missing deployed pass")
    require(expected is None or result == expected, "result differs from reviewed dashboard")
    data, _ = document(proofs / f"{claim}.capture", index["capture_sha256"])
    if claim != "RC-10":
        fields(data, {"schema", "claim", "candidate", "scope", "profile", "observations"})
        require(data["schema"] == "tatarus.capture.v1" and data["claim"] == claim
                and data["candidate"] == candidate and data["scope"] == "measured"
                and data["profile"] == qualification,
                "capture differs from the selected deployment")
        data = data["observations"]
    return result, pin, observations(claim, data, candidate, proofs, series, qualification,
                                     deployment, image_inventory, final_nodes, final_pods)


def collect(proofs, candidate, deployment, claims=None, *, series=False, selected=acceptance.RELEASE_1A,
            qualification=profile.PRODUCTION, image_inventory=None):
    """Check the captures of one candidate. `deployment` is its loaded deployment manifest."""
    qualification = profile.require_profile(qualification)
    expected = {row["id"]: row["result"] for row in claims} if claims is not None else {}
    require(candidate["deployment_sha256"] == deployment.sha256 and candidate["commit"] == deployment.commit,
            "the deployment manifest and its images are of another candidate")
    # A claim is shown only on a cluster that runs the images of its build.
    # Production also requires separate machines. The test-environment profile
    # accepts a three-node kind cluster and records that fact. Decide that
    # before reading any observation, for one claim as for all ten.
    try:
        cluster = cluster_record.inspect(proofs, candidate, deployment, document, qualification)
        final_nodes = final_pods = None
        if qualification == profile.PRODUCTION and "RC-6" in selected:
            index, _ = document(proofs / "cluster", cluster["record_sha256"])
            final_nodes, _ = document(proofs / "cluster.nodes", index["nodes_sha256"])
            final_pods, _ = document(proofs / "cluster.pods", index["pods_sha256"])
    except (ValueError, RecursionError, OverflowError) as error:
        raise ValueError(f"cluster inventory refused: {error}") from error
    results, pins, computed = {}, {}, {}
    for claim in selected:
        require_receipt_adapters(claim, deployment)
    for claim in selected:
        # A claim that joins others says nothing without them.
        require(set(joined(claim)) <= set(selected),
                f"{claim} is checked together with {' and '.join(JOINS.get(claim, ()))}")
    for claim in selected:
        try:
            results[claim], pins[claim], computed[claim] = inspect(
                proofs, claim, candidate, expected.get(claim), series, qualification,
                deployment, image_inventory, final_nodes, final_pods)
        except (ValueError, RecursionError, OverflowError) as error:
            raise ValueError(f"{claim} observation check failed") from error
    if "RC-10" in computed:
        outages(computed["RC-10"], deployment.adapters)
    if "RC-7" in computed:
        dispatch = computed["RC-5"]
        recovered = computed["RC-7"]["operation"]
        require(recovered == dispatch["annotation"] or recovered not in dispatch["operations"],
                "RC-7 recovery must exercise an annotation, not the RC-5 read")
    if "RC-9" in computed:
        reconciled = computed["RC-9"]
        require(set(dispatch["operations"]) | {recovered} == set(reconciled["operations"]),
                "RC-9 differs from the reviewed operations")
        require({dispatch["annotation"], recovered} <= set(reconciled["approved"]),
                "RC-9 lacks approval for a reviewed annotation")
    return {"candidate": candidate, "cluster": cluster, "programs": deployment.programs, "results": results,
            "reports_sha256": pins, "measurements": computed, "profile": qualification,
            "release_authorized": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--environment", required=True)
    parser.add_argument("--deployment", type=Path, required=True)
    parser.add_argument("--image-inventory", type=Path, required=True, help="distribution.json of the signed build")
    parser.add_argument("--proofs", type=Path, required=True)
    parser.add_argument("--claim", action="append", choices=acceptance.RELEASE_1A,
                        help="check only this claim; repeat it to check several together")
    parser.add_argument("--include-series", action="store_true")
    parser.add_argument("--profile", choices=profile.PROFILES, required=True)
    args = parser.parse_args(argv)
    try:
        image_inventory = cluster_record.read(args.image_inventory)
        deployment = deployment_manifest.check(cluster_record.read(args.deployment), image_inventory)
        candidate = {"commit": args.commit, "environment": args.environment,
                     "deployment_sha256": deployment.sha256}
        report = collect(args.proofs, candidate, deployment, series=args.include_series,
                         selected=tuple(dict.fromkeys(args.claim)) if args.claim else acceptance.RELEASE_1A,
                         qualification=args.profile, image_inventory=image_inventory)
    except (ValueError, OSError, RecursionError) as error:
        message = str(error) if isinstance(error, ValueError) else "missing or unreadable input"
        if isinstance(error, OSError) and error.filename:
            name = Path(error.filename).name
            if name.split(".")[0] in (*acceptance.RELEASE_1A, "cluster"):
                message = f"{name.split('.')[0]} missing or unreadable input"
        print("Observation review refused:", message, file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
