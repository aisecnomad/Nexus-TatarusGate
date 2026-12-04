# Gap 1: Mutation Re-serialization (Byte-Exact)

## Problem

A mutation returned by the Engine is decoded into a typed struct and
re-serialized, so the forwarded bytes may differ from the authorized bytes.
The Engine authorized one payload; the backend receives another.

## Security invariant

The bytes that leave the proxy to the backend must be identical to, or a
verified projection of, the bytes the Engine authorized. A mismatch is a
deny with an evidence receipt.

## Patch location (estimated)

- `crates/agentgateway-mcp/src/guardrails/client.rs` — after Engine returns
  a mutation, compute SHA-256 of the mutated body
- The forward path (varies by protocol) — before forwarding, re-compute the
  digest of the actual body and compare

## Implementation sketch

```rust
// After the Engine returns an authorized mutation:
let authorized_digest = sha2::Sha256::digest(&authorized_body);

// At the forward boundary, before sending:
let forwarded_digest = sha2::Sha256::digest(&body_to_send);
if authorized_digest != forwarded_digest {
    // Emit receipt: mutation_digest_mismatch
    // Return 403 to the caller
    return Err(ForwardError::MutationDigestMismatch {
        authorized: hex::encode(authorized_digest),
        actual: hex::encode(forwarded_digest),
    });
}
```

## Test vectors

1. Identity mutation (no change) — digest matches, forward proceeds
2. Engine adds a field — digest of mutated body matches, forward proceeds
3. Re-serialization reorders keys — digest mismatch, deny
4. Truncated body — digest mismatch, deny

## Files touched

1–2 files, within the 20-file budget.
