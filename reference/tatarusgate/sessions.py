"""Track verified user sessions in the single-node identity reference rig."""

import hashlib
import http.client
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
        handle = digest([claims["iss"], claims["sub"], claims["sid"]])
        return cls(token, claims["iss"], claims["sub"], claims["sid"], claims["jti"], claims["azp"],
                   claims["iat"], claims["exp"], handle, hashlib.sha256(token.encode("ascii")).hexdigest())

    def matches(self, answer):
        iat_ok = "iat" not in answer or (type(answer["iat"]) is int and answer["iat"] == self.issued)
        return (answer.get("iss") == self.issuer and answer.get("sub") == self.subject
                and answer.get("sid") == self.sid and answer.get("jti") == self.token_id
                and answer.get("client_id") == self.client_id and type(answer.get("exp")) is int
                and answer["exp"] == self.expires and iat_ok)


class SessionTrees:
    def __init__(self, path, now):
        self.path = path
        self.now = now
        # Also install the schema on an existing reference evidence database.
        with evidence.transaction(path, write=True) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS idp_session(
                handle TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, issued INTEGER NOT NULL,
                expires INTEGER NOT NULL, closed INTEGER NOT NULL CHECK(closed IN (0,1)))""")
            db.execute("""CREATE TABLE IF NOT EXISTS idp_superseded(
                handle TEXT NOT NULL, fingerprint TEXT NOT NULL,
                issued INTEGER NOT NULL, expires INTEGER NOT NULL,
                PRIMARY KEY(handle, fingerprint))""")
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
            row = db.execute("SELECT fingerprint,issued,expires,closed FROM idp_session WHERE handle=?",
                             (grant.handle,)).fetchone()
            if row:
                superseded = (
                    row[1] > grant.issued
                    or (
                        row[0] != grant.fingerprint
                        and db.execute(
                            "SELECT 1 FROM idp_superseded WHERE handle=? AND fingerprint=?",
                            (grant.handle, grant.fingerprint),
                        ).fetchone() is not None
                    )
                )
                if row[3] or superseded:
                    raise ValueError("closed session or superseded edge credential")
                # Bounded retention: only same-second supersessions need idp_superseded entries;
                # any credential from an earlier second is already rejected by row[1] > grant.issued.
                db.execute(
                    "DELETE FROM idp_superseded WHERE handle=? AND (issued<? OR expires<=?)",
                    (grant.handle, grant.issued, now),
                )
                if row[0] != grant.fingerprint and row[1] == grant.issued:
                    db.execute(
                        "INSERT OR IGNORE INTO idp_superseded VALUES (?,?,?,?)",
                        (grant.handle, row[0], row[1], row[2]),
                    )
            db.execute("""INSERT INTO idp_session VALUES (?,?,?,?,0) ON CONFLICT(handle) DO UPDATE SET
                          fingerprint=excluded.fingerprint, issued=excluded.issued, expires=excluded.expires""",
                       (grant.handle, grant.fingerprint, grant.issued, grant.expires))
            db.execute("INSERT INTO idp_tree VALUES (?,?,?) ON CONFLICT(txn) DO NOTHING",
                       (txn, grant.handle, int(now) + TREE_LIFETIME))
            owner, = db.execute("SELECT handle FROM idp_tree WHERE txn=?", (txn,)).fetchone()
            if owner != grant.handle:
                raise ValueError("delegation tree already belongs to another session")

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

    def poll(self, grant, introspect):
        with evidence.transaction(self.path) as db:
            if not self._live(db, grant):
                return "idle"
        try:
            answer = introspect(grant.token)
        except (OSError, ValueError, http.client.HTTPException):
            return "unavailable"
        if not isinstance(answer, dict) or type(answer.get("active")) is not bool:
            return "unavailable"
        if answer["active"] and not grant.matches(answer):
            return "unavailable"
        # The network call runs outside the transaction. Recheck the credential generation
        # so an answer for an earlier edge token cannot close or revive a newer session.
        with evidence.transaction(self.path, write=True) as db:
            if not self._live(db, grant):
                return "idle"
            if answer["active"]:
                return "active"
            db.execute("UPDATE idp_session SET closed=1 WHERE handle=?", (grant.handle,))
            db.execute("DELETE FROM idp_superseded WHERE handle=?", (grant.handle,))
            db.execute("""INSERT OR IGNORE INTO revoked(txn)
                          SELECT txn FROM idp_tree WHERE handle=? AND expires>?""", (grant.handle, self.now()))
            return "inactive"

    def scheduled_checks(self, grant, introspect, *, clock=time.monotonic, sleep=time.sleep):
        """Poll one resident edge credential on monotonic deadlines until its last tree ends."""
        due = clock()
        while True:
            sleep(max(0, due - clock()))
            started = clock()
            status = self.poll(grant, introspect)
            yield started, status
            if status in ("idle", "inactive"):
                return
            due = max(due + CHECK_INTERVAL, clock())
