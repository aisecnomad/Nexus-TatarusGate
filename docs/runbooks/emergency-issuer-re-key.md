# Emergency issuer re-key

> **Today:** no TatarusGate command takes part in an issuer re-key. The Token
> Service exists as a library (`tatarus-token-service`, which can rotate its
> working keys) with no service to run it in, nothing pushes a new key set
> over the revocation stream, and no kill names a key
> ([Read this first](README.md#read-this-first)). The steps say what each part
> must achieve and how to do it by hand until then.

## Trigger

Suspected exposure of a Token Service key

The Token Service holds two kinds of key, and the response differs. The
issuer key lives in the key manager and is re-keyed by this runbook. A
working signing key lives in one replica's memory for 12 hours; the
specification's response is to revoke its identifier on the revocation
stream, so that its tokens die within 60 seconds, which no command does yet.
Step 2 decides which one is exposed.

## Owner

Two key custodians and the incident commander

The incident commander cannot be the second signer on their own action, and
the key manager's quorum for administrative operations is three of five
custodians (`OPS-Q6`, `OPS-Q7`). Assemble the quorum the key manager
enforces.

## Target

1 hour

From the decision to re-key until every verifier accepts only the new key.

## What stops while it runs

Every outstanding token dies within 60 seconds. Calls see brief 503s until workloads exchange again

Tokens live 60 seconds, so once no verifier trusts the exposed key, every
token signed with it is refused within a minute, including any an attacker
minted. Workloads then exchange for new tokens and their calls succeed again.

## Steps

1. Record the start and who is present.

   ```bash
   date -u +%Y-%m-%dT%H:%M:%SZ > "$EVIDENCE_DIR/started-at"
   ```

2. Manual: establish which key is exposed, the issuer key or one replica's
   working key, and its key identifier, and since when it may have been
   exposed. Write all three down. Never write down key material.

3. Not yet available: replacing the issuer key and pushing the new key set
   over the revocation stream, which skips the usual 24-hour publication.
   Instead, the custodians create the new issuer key in the key manager under
   its quorum and disable the exposed one. Then restart every Token Service
   replica so that it signs only with the new key. Record the time of each.

4. Not yet available: removing the exposed key from every verifier through
   TatarusGate. Instead, change each verifier's trusted key set by your
   deployment's own configuration change, so that it no longer accepts the
   exposed key. Record the time the last verifier changed: tokens signed with
   the exposed key are refused 60 seconds later.

5. Manual: tell the tenants' on-call contacts to expect brief 503 responses
   until their workloads exchange for new tokens, and that no action is
   needed from them.

## Exit check

- The key manager shows the exposed key disabled and the new key in use.
- Every verifier's trusted key set lacks the exposed key. Record when the
  last one changed.
- A token signed with the exposed key, presented more than 60 seconds after
  that, is refused (`OPS-057`). No command presents one yet; until one does,
  record this as open.

## Drill record

Unconfirmed: no drill has run. The emergency issuer re-key and tenant re-key
drill, twice a year ([Drills](../deployment.md#drills)), measures the 1-hour
target. Record each run below (`OPS-046`); a miss changes the steps or the
target (`OPS-047`).

| Date | Where | Run by | Re-keyed in | Old tokens refused after | Target met | Record |
|---|---|---|---|---|---|---|
