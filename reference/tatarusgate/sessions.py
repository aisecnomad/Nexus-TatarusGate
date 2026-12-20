"""Track verified user sessions in the single-node identity reference rig."""

import hashlib
import http.client
import threading
import time
from dataclasses import dataclass

from . import evidence
from .identity import is_canonical_txn
from .protocol import digest

CHECK_INTERVAL = 60
TREE_LIFETIME = 15 * 60


@dataclass(frozen=True, slots=True, repr=False)
class EdgeGrant:
    """Construct only at the edge, from an authenticated access token and its verified claims."""

    token: str
    issuer: str
    subject: str
    sid: str
    token_id: str
    client_id: str
    issued: int
    expires: int
    handle: str
    fingerprint: str

    @classmethod
    def verify(cls, token, verify):
        if not isinstance(token, str) or not token or not token.isascii():
            raise ValueError("edge credential must be non-empty ASCII")
        claims = verify(token)
        if any(not isinstance(claims.get(k), str) or not claims[k] for k in ("iss", "sub", "sid", "jti", "azp")):
            raise ValueError("verified user credential lacks a session binding")
        if type(claims.get("iat")) is not int or type(claims.get("exp")) is not int or claims["iat"] >= claims["exp"]:
            raise ValueError("invalid edge credential lifetime")
        # TG-AUD-035: Scope session handle by (iss, sub, sid, azp) so distinct
        # OAuth clients sharing an SSO session do not evict one another.
        handle = digest([claims["iss"], claims["sub"], claims["sid"], claims["azp"]])
        return cls(token, claims["iss"], claims["sub"], claims["sid"], claims["jti"], claims["azp"],
                   claims["iat"], claims["exp"], handle, hashlib.sha256(token.encode("ascii")).hexdigest())

    def matches(self, answer):
        iat_ok = "iat" not in answer or (type(answer["iat"]) is int and answer["iat"] == self.issued)
        return (answer.get("iss") == self.issuer and answer.get("sub") == self.subject
                and answer.get("sid") == self.sid and answer.get("jti") == self.token_id
                and answer.get("client_id") == self.client_id and type(answer.get("exp")) is int
                and answer["exp"] == self.expires and iat_ok)


class SessionTrees:
    def __init__(self, path, now, *, anchor_key=None):
        self.path = path
        self.now = now
        self._anchor_key = anchor_key
        # Resident in-memory map of latest EdgeGrant per session handle so
        # background polling follows token refreshes instead of stalling on a
        # superseded fingerprint (TG-AUD-035). Never persisted to SQLite.
        self._grants_lock = threading.Lock()
        self._live_grants: dict[str, EdgeGrant] = {}
        # Also install the schema on an existing reference evidence database.
        with evidence.transaction(path, write=True) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS idp_session(
                handle TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, issued INTEGER NOT NULL,
                expires INTEGER NOT NULL, closed INTEGER NOT NULL CHECK(closed IN (0,1)))""")
            db.execute("""CREATE TABLE IF NOT EXISTS idp_tree(
                txn TEXT PRIMARY KEY, handle TEXT NOT NULL, expires INTEGER NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS idp_tree_session ON idp_tree(handle, expires)")

    def attach(self, grant, txn):
        if not is_canonical_txn(txn):
            raise ValueError("invalid delegation tree")
        with evidence.transaction(self.path, write=True) as db:
            now = self.now()
            if not grant.issued <= now < grant.expires:
                raise ValueError("edge credential is outside its lifetime")
            if db.execute("SELECT 1 FROM revoked WHERE txn=?", (txn,)).fetchone() is not None:
                raise ValueError("delegation tree is revoked")
            row = db.execute("SELECT fingerprint,issued,closed FROM idp_session WHERE handle=?",
                             (grant.handle,)).fetchone()
            # iat has 1-second resolution; accepting another token with row[1] == grant.issued
            # would let an out-of-order same-second sibling token evict and ban the live token.
            if row and (row[2] or (row[0] != grant.fingerprint and row[1] >= grant.issued)):
                raise ValueError("closed session or superseded edge credential")
            db.execute("""INSERT INTO idp_session VALUES (?,?,?,?,0) ON CONFLICT(handle) DO UPDATE SET
                          fingerprint=excluded.fingerprint, issued=excluded.issued, expires=excluded.expires""",
                       (grant.handle, grant.fingerprint, grant.issued, grant.expires))
            db.execute("INSERT INTO idp_tree VALUES (?,?,?) ON CONFLICT(txn) DO NOTHING",
                       (txn, grant.handle, int(now) + TREE_LIFETIME))
            owner, = db.execute("SELECT handle FROM idp_tree WHERE txn=?", (txn,)).fetchone()
            if owner != grant.handle:
                raise ValueError("delegation tree already belongs to another session")
        with self._grants_lock:
            existing = self._live_grants.get(grant.handle)
            if existing is None or grant.issued > existing.issued:
                self._live_grants[grant.handle] = grant

    def mint(self, grant, txn, issue):
        with evidence.transaction(self.path, write=True) as db:
            row = db.execute("""SELECT min(s.expires,t.expires) FROM idp_session s JOIN idp_tree t USING(handle)
                                WHERE handle=? AND fingerprint=? AND NOT closed AND txn=?
                                AND NOT EXISTS (SELECT 1 FROM revoked WHERE txn=t.txn)""",
                             (grant.handle, grant.fingerprint, txn)).fetchone()
            if row is None or not grant.issued <= self.now() < row[0]:
                raise ValueError("session cannot renew this tree")
            return issue(txn, row[0])

    def _live(self, db, grant):
        now = self.now()
        return db.execute("""SELECT 1 FROM idp_session s JOIN idp_tree t USING(handle)
                             WHERE handle=? AND fingerprint=? AND NOT closed AND s.issued<=? AND min(s.expires,t.expires)>?
                             AND NOT EXISTS (SELECT 1 FROM revoked WHERE txn=t.txn) LIMIT 1""",
                          (grant.handle, grant.fingerprint, now, now)).fetchone() is not None

    def _has_live_handle(self, db, handle):
        now = self.now()
        return db.execute("""SELECT 1 FROM idp_session s JOIN idp_tree t USING(handle)
                             WHERE handle=? AND NOT closed AND s.issued<=? AND min(s.expires,t.expires)>?
                             AND NOT EXISTS (SELECT 1 FROM revoked WHERE txn=t.txn) LIMIT 1""",
                          (handle, now, now)).fetchone() is not None

    def poll(self, grant, introspect):
        with evidence.transaction(self.path) as db:
            if not self._live(db, grant):
                return "idle"
        try:
            answer = introspect(grant.token)
        except (OSError, ValueError, http.client.HTTPException):
            # L-128-2: Treat expected introspection transport/parse failures
            # (http.client.HTTPException, OSError/URLError, ValueError) as transient
            # unavailability without silently swallowing programming errors.
            return "unavailable"
        if not isinstance(answer, dict) or type(answer.get("active")) is not bool:
            return "unavailable"
        if answer["active"] and not grant.matches(answer):
            return "unavailable"
        # The network call runs outside the transaction. Recheck the credential generation
        # so an answer for an earlier edge token cannot close or revive a newer session.
        if self._anchor_key is not None and not answer["active"]:
            with evidence.anchored_transaction(
                self.path, self._anchor_key, allow_revoked_change=True
            ) as db:
                if not self._live(db, grant):
                    return "idle"
                now = self.now()
                db.execute("UPDATE idp_session SET closed=1 WHERE handle=?", (grant.handle,))
                to_revoke = [
                    row[0]
                    for row in db.execute(
                        """SELECT txn FROM idp_tree WHERE handle=? AND expires>?
                           AND NOT EXISTS (SELECT 1 FROM revoked WHERE revoked.txn=idp_tree.txn)
                           ORDER BY txn""",
                        (grant.handle, now),
                    ).fetchall()
                ]
                for txn in to_revoke:
                    db.execute("INSERT OR IGNORE INTO revoked(txn) VALUES (?)", (txn,))
                    evidence.append(db, self._anchor_key, {"reason": "idp_revocation", "txn": txn})
                with self._grants_lock:
                    self._live_grants.pop(grant.handle, None)
            return "inactive"
        with evidence.transaction(self.path, write=True) as db:
            if not self._live(db, grant):
                return "idle"
            if answer["active"]:
                return "active"
            db.execute("UPDATE idp_session SET closed=1 WHERE handle=?", (grant.handle,))
            db.execute("""INSERT OR IGNORE INTO revoked(txn)
                          SELECT txn FROM idp_tree WHERE handle=? AND expires>?""", (grant.handle, self.now()))
            with self._grants_lock:
                self._live_grants.pop(grant.handle, None)
        return "inactive"

    def scheduled_checks(self, grant, introspect, *, clock=time.monotonic, sleep=time.sleep):
        """Poll a session handle on monotonic deadlines, handing off across token refreshes until its last tree ends (TG-AUD-035)."""
        handle = grant.handle
        current = grant
        due = clock()
        while True:
            sleep(max(0, due - clock()))
            started = clock()
            with self._grants_lock:
                latest = self._live_grants.get(handle)
            if latest is not None and latest.issued > current.issued:
                current = latest
            status = self.poll(current, introspect)
            for _ in range(4):
                if status != "idle":
                    break
                # TG-AUD-035: If a refreshed edge token superseded `current`
                # mid-poll, hand off to the refreshed grant rather than stopping
                # logout monitoring.
                with self._grants_lock:
                    refreshed = self._live_grants.get(handle)
                if refreshed is None or refreshed.fingerprint == current.fingerprint:
                    break
                with evidence.transaction(self.path) as db:
                    if not self._has_live_handle(db, handle):
                        break
                current = refreshed
                status = self.poll(current, introspect)
            yield started, status
            if status in ("idle", "inactive"):
                return
            due = max(due + CHECK_INTERVAL, clock())
