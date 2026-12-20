import tempfile
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tatarusgate import evidence, lab
from tatarusgate.sessions import EdgeGrant, SessionTrees
from tests.keycloak_flows import Provider


class SessionChecks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "evidence.db"
        evidence.initialize(self.db)
        self.now = 2000
        self.registry = SessionTrees(self.db, lambda: self.now)
        self.claims = {"iss": "https://issuer.example", "sub": "person", "azp": "client",
                       "sid": "first", "jti": "unique", "iat": self.now, "exp": self.now + 1500}
        self.grant = EdgeGrant.verify("first-edge", lambda _: self.claims)
        self.txn = lab.new_txn()
        self.registry.attach(self.grant, self.txn)

    def new_grant(self, **changes):
        claims = dict(self.claims, **changes)
        return EdgeGrant.verify("edge-" + claims["jti"], lambda _: claims)

    def test_outage_or_invalid_reply_cannot_extend_last_edge_expiry(self):
        short = self.new_grant(sid="short", jti="s", exp=self.now + 20)
        txn = lab.new_txn()
        self.registry.attach(short, txn)

        def timeout(_):
            raise TimeoutError("fixture deadline")

        active = {"active": True, **self.claims, "sid": short.sid, "jti": short.token_id,
                  "exp": short.expires, "client_id": short.client_id}
        self.assertEqual(self.registry.poll(short, lambda _: active), "active")
        for callback in (timeout, lambda _: None, lambda _: {"active": 0},
                         lambda _: dict(active, client_id="different"), lambda _: dict(active, exp=True),
                         lambda _: dict(active, jti="different"), lambda _: dict(active, exp=99999)):
            self.assertEqual(self.registry.poll(short, callback), "unavailable")
            self.assertEqual(self.registry.mint(short, txn, lambda _, end: end), short.expires)
        self.now = short.expires
        self.assertEqual(self.registry.poll(short, lambda _: self.fail("polled expired credential")), "idle")
        with self.assertRaisesRegex(ValueError, "cannot renew"):
            self.registry.mint(short, txn, lambda *_: self.fail("signed after edge expiry"))

    def test_no_stale_response_can_close_or_revive_a_newer_edge(self):
        self.now += 1
        newer = self.new_grant(jti="new", iat=self.now, exp=self.now + 900)

        def stale_inactive(_):
            self.registry.attach(newer, self.txn)
            return {"active": False}

        self.assertEqual(self.registry.poll(self.grant, stale_inactive), "idle")
        self.assertEqual(self.registry.mint(newer, self.txn, lambda *_: "ok"), "ok")
        with self.assertRaisesRegex(ValueError, "superseded"):
            self.registry.attach(self.grant, self.txn)

        def late_active(_):
            self.assertEqual(self.registry.poll(newer, lambda _: {"active": False}), "inactive")
            return {"active": True, "iss": newer.issuer, "sub": newer.subject, "sid": newer.sid,
                    "jti": newer.token_id, "exp": newer.expires, "client_id": newer.client_id}

        self.assertEqual(self.registry.poll(newer, late_active), "idle")
        with self.assertRaisesRegex(ValueError, "cannot renew"):
            self.registry.mint(newer, self.txn, lambda *_: self.fail("signed after revocation"))

    def test_close_is_atomic_for_related_trees_and_survives_reopen(self):
        second = lab.new_txn()
        self.registry.attach(self.grant, second)
        other = self.new_grant(sid="second", jti="different")
        separate = lab.new_txn()
        self.registry.attach(other, separate)
        with self.assertRaisesRegex(ValueError, "another session"):
            self.registry.attach(other, second)
        self.assertEqual(self.registry.poll(self.grant, lambda _: {"active": False}), "inactive")
        registry = SessionTrees(self.db, lambda: self.now)
        for txn in (self.txn, second):
            with self.assertRaisesRegex(ValueError, "cannot renew"):
                registry.mint(self.grant, txn, lambda *_: self.fail("signed after revocation"))
        with self.assertRaisesRegex(ValueError, "closed session"):
            registry.attach(self.grant, lab.new_txn())
        self.assertTrue(registry.mint(other, separate, lambda *_: True))
        with evidence.transaction(self.db) as conn:
            self.assertEqual({row[0] for row in conn.execute("SELECT txn FROM revoked")}, {self.txn, second})

    def test_signed_session_closure_seals_both_revocations_before_the_next_request(self):
        signer = Ed25519PrivateKey.generate()
        evidence.sync_anchor(self.db, signer)
        registry = SessionTrees(self.db, lambda: self.now, anchor_key=signer)
        second = lab.new_txn()
        registry.attach(self.grant, second)
        self.assertEqual(registry.poll(self.grant, lambda _: {"active": False}), "inactive")
        anchor = self.db.parent / evidence.ANCHOR_FILENAME
        self.assertEqual(evidence.verify(self.db, signer.public_key(), anchor_path=anchor)[0], 2)
        with evidence.anchored_transaction(self.db, signer) as db:
            self.assertEqual({row[0] for row in db.execute("SELECT txn FROM revoked")}, {self.txn, second})
            head = evidence.append(db, signer, {"reason": "revoked_or_expired", "txn": second})
        self.assertEqual(evidence.recover_anchor_if_forward(self.db, signer), (3, head))

    def test_poll_only_while_an_unrevoked_live_tree_exists(self):
        self.registry.attach(self.grant, self.txn)
        self.now += 899
        self.registry.attach(self.grant, self.txn)
        self.assertEqual(self.registry.mint(self.grant, self.txn, lambda _, end: end), 2900)
        self.now += 1
        self.assertEqual(self.registry.poll(self.grant, lambda _: self.fail("polled expired tree")), "idle")
        with self.assertRaisesRegex(ValueError, "cannot renew"):
            self.registry.mint(self.grant, self.txn, lambda *_: self.fail("signed after tree expiry"))

    def test_scheduler_retries_on_monotonic_minutes_and_stops_after_inactive(self):
        elapsed = [10.0]

        def sleep(seconds):
            elapsed[0] += seconds

        calls = []

        def introspect(_):
            calls.append(elapsed[0])
            if len(calls) == 1:
                raise TimeoutError
            if len(calls) == 2:
                return {"active": True, **self.claims, "client_id": "client"}
            return {"active": False}

        results = list(self.registry.scheduled_checks(self.grant, introspect, clock=lambda: elapsed[0], sleep=sleep))
        self.assertEqual(results, [(10.0, "unavailable"), (70.0, "active"), (130.0, "inactive")])
        self.assertEqual(calls, [10.0, 70.0, 130.0])

    def test_wrong_media_type_or_duplicate_status_cannot_close_the_session(self):
        provider = object.__new__(Provider)
        for media, body in (("text/plain", b'{"active":false}'),
                            ("application/json", b'{"active":true,"active":false}')):
            headers = Message()
            headers["Content-Type"] = media
            with patch.object(provider, "request", return_value=(headers, body)):
                self.assertEqual(self.registry.poll(self.grant, lambda _: provider.document("unused")), "unavailable")
        self.assertTrue(self.registry.mint(self.grant, self.txn, lambda *_: True))

    def test_refresh_then_logout_hands_off_polling_and_revokes_tree(self):
        """TG-AUD-035: Token refresh hands off polling to the refreshed grant so subsequent logout revokes the tree."""
        elapsed = [10.0]

        def sleep(seconds):
            elapsed[0] += seconds

        self.now += 10
        refreshed = self.new_grant(jti="refreshed-jti", iat=self.now, exp=self.now + 1500)
        tokens_polled = []

        def introspect(token):
            tokens_polled.append(token)
            if len(tokens_polled) == 1:
                # Token refreshes mid-session!
                self.registry.attach(refreshed, self.txn)
                return {"active": True, **self.claims, "client_id": "client"}
            # User logs out at IdP after refresh -> newer token is inactive!
            return {"active": False}

        results = list(self.registry.scheduled_checks(self.grant, introspect, clock=lambda: elapsed[0], sleep=sleep))
        self.assertEqual(tokens_polled, [self.grant.token, refreshed.token])
        self.assertEqual(results[-1][1], "inactive")
        with self.assertRaisesRegex(ValueError, "cannot renew"):
            self.registry.mint(refreshed, self.txn, lambda *_: self.fail("signed after post-refresh logout"))

    def test_distinct_azp_clients_sharing_sid_do_not_evict_each_other(self):
        """TG-AUD-035: Session handle includes azp so two clients sharing an SSO sid stay isolated."""
        client_b = self.new_grant(azp="client-b", jti="jti-b")
        txn_b = lab.new_txn()
        self.registry.attach(client_b, txn_b)
        self.assertNotEqual(self.grant.handle, client_b.handle)
        self.assertEqual(self.registry.mint(self.grant, self.txn, lambda *_: "ok-a"), "ok-a")
        self.assertEqual(self.registry.mint(client_b, txn_b, lambda *_: "ok-b"), "ok-b")

    def test_non_ascii_token_raises_value_error_and_transport_errors_return_unavailable(self):
        """L-128-1 & L-128-2: Non-ASCII tokens raise ValueError; transport errors degrade cleanly while bugs propagate."""
        with self.assertRaises(ValueError):
            EdgeGrant.verify("bad-\u00e9-token", lambda _: self.claims)

        def timed_out(_):
            raise TimeoutError("introspection endpoint timed out")

        self.assertEqual(self.registry.poll(self.grant, timed_out), "unavailable")

        def programming_bug(_):
            raise RuntimeError("unexpected programming bug")

        with self.assertRaises(RuntimeError):
            self.registry.poll(self.grant, programming_bug)

    def test_http_exception_same_second_sibling_revoked_attach_and_iat_correlation(self):
        import http.client

        # http.client.HTTPException (e.g. RemoteDisconnected) degrades cleanly to "unavailable".
        def disconnected(_):
            raise http.client.RemoteDisconnected("peer closed connection without response")

        self.assertEqual(self.registry.poll(self.grant, disconnected), "unavailable")
        self.assertTrue(self.registry.mint(self.grant, self.txn, lambda *_: True))

        # Non-ASCII raw edge token raises clean ValueError instead of UnicodeEncodeError.
        with self.assertRaisesRegex(ValueError, "non-empty ASCII"):
            EdgeGrant.verify("token-\u202e-bidi", lambda _: self.claims)

        # Mismatched iat in introspection reply returns "unavailable".
        bad_iat = {"active": True, **self.claims, "client_id": self.grant.client_id, "iat": self.now - 5}
        self.assertEqual(self.registry.poll(self.grant, lambda _: bad_iat), "unavailable")

        # Same-second sibling token (iat == self.now, different jti) cannot evict or ban the
        # live credential; monotonic iat > row[1] is required to supersede.
        same_sec_sibling = self.new_grant(jti="same-second-sibling", iat=self.now, exp=self.now + 1600)
        with self.assertRaisesRegex(ValueError, "superseded"):
            self.registry.attach(same_sec_sibling, self.txn)
        self.assertTrue(self.registry.mint(self.grant, self.txn, lambda *_: True))

        # Attaching an already-revoked delegation tree fails closed without altering the session.
        revoked_txn = lab.new_txn()
        with evidence.transaction(self.db, write=True) as conn:
            conn.execute("INSERT INTO revoked(txn) VALUES (?)", (revoked_txn,))
        with self.assertRaisesRegex(ValueError, "revoked"):
            self.registry.attach(self.grant, revoked_txn)

        # Strictly newer second (iat > row[1]) supersedes self.grant cleanly.
        self.now += 1
        next_sec = self.new_grant(jti="next-second-refresh", iat=self.now, exp=self.now + 1600)
        self.registry.attach(next_sec, self.txn)
        self.assertTrue(self.registry.mint(next_sec, self.txn, lambda *_: True))
        with self.assertRaisesRegex(ValueError, "superseded"):
            self.registry.attach(self.grant, self.txn)
