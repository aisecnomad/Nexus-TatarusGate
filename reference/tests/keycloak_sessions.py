"""Exercise RFC 7662 session termination on the private, TLS-bound reference catalog."""

import json
import time

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from tatarusgate import evidence, lab
from tatarusgate.identity import authenticate
from tatarusgate.sessions import CHECK_INTERVAL, SessionTrees


def sleep_until(deadline):
    time.sleep(max(0, deadline - time.monotonic()))


def session_drill(rig, port, body, sessions, grant, first_txn, issue, introspect, logout, machine, public, intervals):
    client = rig / "client"
    cert = x509.load_pem_x509_certificate((client / "client.pem").read_bytes()).public_bytes(Encoding.DER)
    issuer_key = (rig / "node/issuer.pub").read_bytes()
    txns = (first_txn, lab.new_txn())
    sessions.attach(grant, txns[1])
    checks = sessions.scheduled_checks(grant, introspect)
    observations = []
    for _ in range(intervals):
        started, status = next(checks)
        observations.append(started)
        if status != "active":
            raise ValueError("live user session failed authenticated introspection")
    next_poll = observations[0] + intervals * CHECK_INTERVAL
    sleep_until(next_poll - 15)
    bounds = [sessions.mint(grant, txn, issue) for txn in txns]
    for token in bounds:
        if lab.post(client, port, token, body)[0] != 200:
            raise ValueError("live tree failed before logout")
    logged_out = time.monotonic()
    logout()
    started, status = next(checks)
    observations.append(started)
    if status != "inactive":
        raise ValueError("authenticated introspection did not observe user logout")
    if next(checks, None) is not None:
        raise ValueError("scheduler retained an inactive session")
    # A new registry instance reads the committed decision from the reference database.
    reopened = SessionTrees(sessions.path, time.time)
    minimum_remaining = 60
    for txn, token in zip(txns, bounds, strict=True):
        status, reply, receipt = lab.post(client, port, token, body)
        if (status, reply) != (401, {"error": "revoked_or_expired"}) or not receipt:
            raise ValueError("reference catalog did not sign a refusal for a logged-out tree")
        # Verify the exact refused credential after the denial, including exp, signature and sender binding.
        claims = authenticate("Bearer " + token, cert, issuer_key)
        if claims["txn"] != txn:
            raise ValueError("refused a different delegation tree")
        minimum_remaining = min(minimum_remaining, claims["exp"] - time.time())
        try:
            reopened.mint(grant, txn, issue)
        except ValueError:
            pass
        else:
            raise ValueError("reference issuer renewed a logged-out tree")
    delay = time.monotonic() - logged_out
    if delay > CHECK_INTERVAL or minimum_remaining <= 0:
        raise ValueError("logout did not stop the call within a poll interval and before natural expiry")
    def unexpected_poll(_):
        raise AssertionError("polled an inactive tree")

    if reopened.poll(grant, unexpected_poll) != "idle":
        raise ValueError("logged-out session remained live")
    status, _, head = lab.post(client, port, machine(), body)
    if status != 200 or not head:
        raise ValueError("user logout stopped the independent service-account tree")
    with evidence.transaction(sessions.path) as db:
        count, terminal = evidence.verify_snapshot(db, public, require_exact_revocations=True)
        # The two revoked trees each contribute a signed IdP revocation.
        if count != 21 or terminal != head:
            raise ValueError("post-logout receipt chain or independently observed terminal digest differs")
        revoked = db.execute(
            "SELECT json_extract(body,'$.txn') FROM receipt WHERE json_extract(body,'$.reason')='idp_revocation'"
        ).fetchall()
        if sorted(row[0] for row in revoked) != sorted(txns):
            raise ValueError("expected exactly one signed revocation per logged-out tree")
        for txn in txns:
            row = db.execute("SELECT body FROM receipt WHERE json_extract(body,'$.txn')=? ORDER BY seq DESC LIMIT 1",
                             (txn,)).fetchone()
            event = json.loads(row[0])
            if event["reason"] != "revoked_or_expired" or event["status"] != 401 or event["sub"] != lab.SUBJECT:
                raise ValueError("signed refusal does not name the expected tree, subject and reason")
    return {"verified_receipts": count, "session_poll_offsets_s": [round(t - observations[0], 3) for t in observations],
            "logout_to_both_refusals_s": round(delay, 3), "minimum_remaining_token_life_s": round(minimum_remaining, 3),
            "revoked_trees": len(txns), "unaffected_service_account": True}
