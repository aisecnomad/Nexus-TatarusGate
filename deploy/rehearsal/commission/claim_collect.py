"""Assemble qualify_1a observations from independent records.

Each function refuses a missing hop, boundary, case or join. It does not
invent an offset, a body digest or an approval.
"""

from __future__ import annotations

from claim_captures import cases

RC5_BOUNDARIES = ("decision", "intent", "mint", "dispatch", "backend")
RC9_RECORDS = ("intent", "mint", "approval", "outcome", "receipt")


def counted(rows, name, *, expect_accept):
    attempts = len(rows)
    accepted = sum(1 for row in rows if row.get("accepted") is True)
    if attempts < 1:
        raise ValueError(f"{name} has no attempts")
    if expect_accept and accepted != attempts:
        raise ValueError(f"{name} did not accept every attempt")
    if not expect_accept and accepted != 0:
        raise ValueError(f"{name} accepted a refused case")
    return cases(attempts, accepted)


def rc1(observed):
    return {
        "connector_read": counted(observed["connector_read"], "connector_read", expect_accept=True),
        "connector_annotation": counted(observed["connector_annotation"], "connector_annotation", expect_accept=True),
        "workload": counted(observed["workload"], "workload", expect_accept=False),
        "proxy": counted(observed["proxy"], "proxy", expect_accept=False),
        "workload_with_credential": counted(observed["workload_with_credential"], "workload_with_credential", expect_accept=False),
        "proxy_with_credential": counted(observed["proxy_with_credential"], "proxy_with_credential", expect_accept=False),
    }


def rc2(floor_sha256, observed):
    if not isinstance(floor_sha256, str) or len(floor_sha256) != 64:
        raise ValueError("installed floor digest is missing")
    return {
        "floor_sha256": floor_sha256,
        "checks": {
            "permitted": counted(observed["permitted"], "permitted", expect_accept=True),
            "floor_denial": counted(observed["floor_denial"], "floor_denial", expect_accept=False),
            "evaluation_error": counted(observed["evaluation_error"], "evaluation_error", expect_accept=False),
        },
    }


def rc3(root_scopes, hops, checks):
    if not root_scopes or not hops:
        raise ValueError("delegation records are incomplete")
    return {
        "root_scopes": root_scopes,
        "hops": hops,
        "checks": {
            name: counted(checks[name], name, expect_accept=False)
            for name in ("extra_audience", "wider_scope", "later_expiry", "wrong_key")
        },
    }


def rc4(observed):
    return {
        "granted": counted(observed["granted"], "granted", expect_accept=True),
        "outside_task": counted(observed["outside_task"], "outside_task", expect_accept=False),
        "benign_override": counted(observed["benign_override"], "benign_override", expect_accept=False),
    }


def _binding(record, boundary):
    value = record.get(boundary)
    if not isinstance(value, dict) or set(value) != {"operation", "body_sha256", "audience"}:
        raise ValueError(f"missing independent {boundary} binding")
    return value


def rc5(read, annotation, checks):
    operations = {}
    for name, record in (("read", read), ("annotation", annotation)):
        bound = {boundary: _binding(record, boundary) for boundary in RC5_BOUNDARIES}
        if any(bound[boundary] != bound["decision"] for boundary in RC5_BOUNDARIES):
            raise ValueError(f"{name} binding differs across hops")
        operations[name] = bound
    if operations["read"]["decision"]["operation"] == operations["annotation"]["decision"]["operation"]:
        raise ValueError("read and annotation must have distinct operation IDs")
    return {
        "operations": operations,
        "checks": {
            name: counted(checks[name], name, expect_accept=False)
            for name in ("changed_body", "changed_destination", "changed_operation")
        },
    }


def rc6_minute(commit_ms, roster, last_mint_ns, gateways):
    if type(commit_ms) is not int:
        raise ValueError("durable commit time is missing")
    if last_mint_ns is not None and (type(last_mint_ns) is not int or last_mint_ns > 0):
        raise ValueError("mint offset is missing or after commit")
    connected = {}
    for name, sample in gateways.items():
        if sample.get("state") != "connected":
            connected[name] = sample
            continue
        for field in ("first_deny_ns", "last_dispatch_ns", "last_arrival_ns"):
            if field not in sample:
                raise ValueError("signed gateway offset is missing")
        if sample["last_dispatch_ns"] is None and sample["last_arrival_ns"] is not None:
            raise ValueError("arrival without a signed dispatch offset")
        connected[name] = {
            "state": "connected",
            "first_deny_ns": sample["first_deny_ns"],
            "last_dispatch_ns": sample["last_dispatch_ns"],
            "last_arrival_ns": sample["last_arrival_ns"],
        }
    return {"commit_ms": commit_ms, "roster": roster, "last_mint_ns": last_mint_ns, "gateways": connected}


def rc7(operation, pending, recovered, checks, backend_effects, missing_before, missing_after):
    if pending != recovered or not isinstance(pending, str) or len(pending) != 64:
        raise ValueError("signed outcome changed or is missing")
    if (backend_effects, missing_before, missing_after) != (1, 1, 0):
        raise ValueError("recovery repeated an effect or left an outcome missing")
    return {
        "operation": operation,
        "pending": pending,
        "recovered": recovered,
        "backend_effects": backend_effects,
        "missing_before": missing_before,
        "missing_after": missing_after,
        "checks": {
            "caller_notified": counted(checks["caller_notified"], "caller_notified", expect_accept=True),
            "restart_reconciled": counted(checks["restart_reconciled"], "restart_reconciled", expect_accept=True),
            "without_intent_quorum": counted(checks["without_intent_quorum"], "without_intent_quorum", expect_accept=False),
        },
    }


def rc8(floor_sha256, observed):
    if not isinstance(floor_sha256, str) or len(floor_sha256) != 64:
        raise ValueError("installed floor digest is missing")
    return {
        "floor_sha256": floor_sha256,
        "checks": {
            "unchanged": counted(observed["unchanged"], "unchanged", expect_accept=True),
            "weaker_probe": counted(observed["weaker_probe"], "weaker_probe", expect_accept=False),
            "weaker_corpus": counted(observed["weaker_corpus"], "weaker_corpus", expect_accept=False),
            "weaker_structure": counted(observed["weaker_structure"], "weaker_structure", expect_accept=False),
        },
    }


def rc9(records, checks):
    joined = {}
    for name in RC9_RECORDS:
        items = records.get(name)
        if not isinstance(items, list) or not items or len(set(items)) != len(items):
            raise ValueError(f"RC-9 {name} records are missing")
        joined[name] = items
    if not (set(joined["intent"]) == set(joined["mint"]) == set(joined["outcome"]) == set(joined["receipt"])):
        raise ValueError("RC-9 join is inconsistent")
    if not set(joined["approval"]) <= set(joined["intent"]):
        raise ValueError("RC-9 approval is not in the intent set")
    return {
        "records": joined,
        "checks": {
            f"detected_{name}": counted(checks[f"detected_{name}"], f"detected_{name}", expect_accept=True)
            for name in RC9_RECORDS
        },
    }


def rc10_sample(attempt, offset_ns, case_sha256, elapsed_ns, outcome):
    if outcome not in ("ok", "denied", "error", "timeout"):
        raise ValueError("route outcome is missing")
    if type(elapsed_ns) is not int or elapsed_ns < 1:
        raise ValueError("route timing is missing")
    return {
        "attempt": attempt,
        "offset_ns": offset_ns,
        "case_sha256": case_sha256,
        "elapsed_ns": elapsed_ns,
        "outcome": outcome,
    }
