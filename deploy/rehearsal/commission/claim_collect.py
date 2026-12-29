"""Assemble observations using the Release 1a checker's validation rules.

These functions only assemble individual observations. Deployment pins, floor
identity, cross-claim joins, entire drill windows and paired route schedules
are verified by qualify_1a when reviewing the complete evidence.
"""

from __future__ import annotations

import time

from claim_captures import cases, qualify_1a as review

RC5_BOUNDARIES = ("decision", "intent", "mint", "dispatch", "backend")
RC9_RECORDS = ("intent", "mint", "approval", "outcome", "receipt")


def counted(rows, name, *, expect_accept):
    """Count only explicit boolean terminal results. Missing data never means refusal."""
    if type(expect_accept) is not bool or not isinstance(rows, list) or not rows:
        raise ValueError(f"invalid attempts for {name}")
    for row in rows:
        review.fields(row, {"accepted"})
        if row["accepted"] is not expect_accept:
            raise ValueError(f"missing or unexpected result for {name}")
    return cases(len(rows), sum(row["accepted"] for row in rows))


def _checks(observed, *, allowed=(), refused=()):
    review.fields(observed, {*allowed, *refused})
    return {
        name: counted(observed[name], name, expect_accept=name in allowed)
        for name in (*allowed, *refused)
    }


def rc1(observed):
    return _checks(observed, allowed=("connector_read", "connector_annotation"),
                   refused=("workload", "proxy", "workload_with_credential", "proxy_with_credential"))


def rc2(floor_sha256, observed):
    review.require(review.hex_value(floor_sha256, 64), "invalid installed floor digest")
    return {
        "floor_sha256": floor_sha256,
        "checks": _checks(observed, allowed=("permitted",), refused=("floor_denial", "evaluation_error")),
    }


def rc3(root_scopes, hops, checks):
    data = {
        "root_scopes": root_scopes,
        "hops": hops,
        "checks": _checks(checks, refused=("extra_audience", "wider_scope", "later_expiry", "wrong_key")),
    }
    review.delegation(data)
    return data


def rc4(observed):
    return _checks(observed, allowed=("granted",), refused=("outside_task", "benign_override"))


def rc5(read, annotation, checks):
    data = {
        "operations": {"read": read, "annotation": annotation},
        "checks": _checks(checks, refused=("changed_body", "changed_destination", "changed_operation")),
    }
    review.dispatch(data)
    return data


def rc6_minute(commit_ms, roster, last_mint_ns, gateways, *, slot_ms, rosters, deadline_ns):
    """Check a closed UTC minute against the independent inventory and route deadline."""
    drills = review.release_drills
    now_ms = time.time_ns() // 1_000_000
    review.require(review.count(slot_ms) and slot_ms % drills.MINUTE_MS == 0
                   and slot_ms + drills.MINUTE_MS <= now_ms, "expected a closed UTC minute")
    review.require(review.count(deadline_ns), "missing route deadline")
    review.require(isinstance(rosters, dict) and rosters and all(review.identifier(k) for k in rosters),
                   "missing gateway inventory")
    populations = {key: drills.population(names) for key, names in rosters.items()}
    row = {"commit_ms": commit_ms, "roster": roster, "last_mint_ns": last_mint_ns, "gateways": gateways}
    drills.validate_minute(row, slot_ms, populations, deadline_ns, now_ms)
    return row


def rc7(operation, pending, recovered, checks, backend_effects, missing_before, missing_after):
    data = {
        "operation": operation,
        "pending": pending,
        "recovered": recovered,
        "backend_effects": backend_effects,
        "missing_before": missing_before,
        "missing_after": missing_after,
        "checks": _checks(checks, allowed=("caller_notified", "restart_reconciled"),
                          refused=("without_intent_quorum",)),
    }
    review.recovery(data)
    return data


def rc8(floor_sha256, observed):
    review.require(review.hex_value(floor_sha256, 64), "invalid installed floor digest")
    return {
        "floor_sha256": floor_sha256,
        "checks": _checks(observed, allowed=("unchanged",),
                          refused=("weaker_probe", "weaker_corpus", "weaker_structure")),
    }


def rc9(records, checks):
    data = {
        "records": records,
        "checks": _checks(checks, allowed=tuple(f"detected_{name}" for name in RC9_RECORDS)),
    }
    review.reconciliation(data)
    return data


def rc10_sample(attempt, offset_ns, case_sha256, elapsed_ns, outcome):
    review.require(review.count(attempt) and review.count(offset_ns, 0) and review.hex_value(case_sha256, 64)
                   and review.count(elapsed_ns) and outcome in ("ok", "denied", "error", "timeout"),
                   "invalid route sample")
    return {
        "attempt": attempt,
        "offset_ns": offset_ns,
        "case_sha256": case_sha256,
        "elapsed_ns": elapsed_ns,
        "outcome": outcome,
    }
