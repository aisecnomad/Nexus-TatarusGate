# Minimal agentgateway patch set

**Status:** Draft | **Target:** Thin fork (≤ 20 upstream files) | **Related:** [Phase 0 hooks](phase-0-hooks.md)

The smallest set of patches to close five hook gaps in agentgateway while preserving the weekly-rebase model.

## Rehearse the integration fork

The reviewed integration source is commit `a8198af23c96565dd5641e03f6f1f981814f6a26` of the fork `aisecnomad/agentgateway`. Its upstream base is agentgateway v1.8.1 at `b22a72a024a29699b559ea8df2deb32c7bcb4ccf`. The fork repository is not publicly reachable: on 1 January 2027 its web and API URLs return 404 and `git ls-remote` reports `Repository not found`. The pinned commit is still served by the public upstream `agentgateway/agentgateway` repository when fetched by its full SHA, and that is the fetch the rehearsal falls back to. The fork was recorded as holding five topic branches. The product carries a compatibility patch that preserves completed policy responses on legacy MCP streams, distinguishes SDK protocol errors from outages, fixes two lints, and applies Round 13 V21 clean-room `Apache-2.0 OR MIT` replacements (`crates/tatarus-option-ext` and `crates/tatarus-vector-map` wired via `[patch.crates-io]`) removing `MPL-2.0` `option-ext 0.2.0` and `vector-map 1.1.0` from the graph. The upstream and fork commit pins live with the release binary pin. [Source lock](../tools/ci/agentgateway.lock) · [Compatibility patch](../tools/ci/agentgateway/compatibility.patch)

Run the rehearsal from the product repository with Git, Bash, curl, Python 3, the Rust 1.100.0 toolchain and the native build prerequisites for agentgateway. The destination must be a new directory. The script fetches the pinned upstream tag from `agentgateway/agentgateway`, fetches the pinned integration commit by full SHA (from the fork when it is readable, otherwise from the upstream repository), and replays the fork's merge history locally. A moved upstream tag, unrelated history, conflict, stale patch or more than 20 changed paths fails the run.

```sh
candidate=$(mktemp -d)/agentgateway
bash tools/ci/agentgateway/rehearse.sh "$candidate" pinned
cd "$candidate"
env -u NETWORK -u RUST_LOG -u LOG_FORMAT cargo +1.100.0 test --workspace --locked
cargo +1.100.0 clippy --workspace --locked -- -D warnings
```

Verified CI runs this check when the source pins, rehearsal, patch or governing workflow changes. Its weekly run uses the latest published stable upstream release and prints both source commits, the candidate tree, the changed-path count and the Cargo.lock digest. A successful rehearsal leaves upstream adoption to a reviewed change to the pins. On 6 December 2026, replay against v1.8.1 produced 19 changed paths (within the 20-file budget) with zero `MPL-2.0` crates in `agentgateway-app`. [Qualification workflow](../.github/workflows/verified-ci.yml)

**Binary distribution gate:** Manually dispatching Verified CI runs cargo-deny against the product's allowlist (`deny.toml`) on the candidate application's dependency graph. Round 13 V21 eliminated the `MPL-2.0` blockers (`option-ext 0.2.0` through `shellexpand` and `vector-map 1.1.0` through the gateway and CEL) while keeping strict `licenses.allow`. Binary distribution remains held until remaining audit findings (`agent-xds` missing `license` metadata, non-allowlisted expressions `BSL-1.0`/`CDLA-Permissive-2.0`/`BSD-2-Clause` in `agentgateway-app`, and `tracking-allocator` in `cel` dev-dependencies) are resolved and measured parity at 10,000 requests/s with 2 KB bodies on the specified 8-vCPU rig is recorded. [Product licence policy](../deny.toml) · [Licence decision and ballots](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7450416484) · [Phase 0 exit criteria](roadmap.md#phase-0--foundations)

## Gap 1: Mutation re-serialization (byte-exact)

**Problem:** A mutation returned by the Engine is decoded into a typed struct and re-serialized, so the forwarded bytes may differ from the authorized bytes.

**Minimal patch:**
- After Engine returns a mutation, compute the digest of the mutated body.
- Store the digest in the request context.
- Before forwarding, re-compute the digest of the actual body that will be sent and compare. Mismatch → deny and emit receipt.

**Files touched (estimated):** 1–2 (`mcp/guardrails/client.rs` and the forward path).

## Gap 2: Consistent denial mapping

The proxy must preserve the Engine's refusal reason and distinguish an unavailable dependency from a completed refusal. Each failure stops forwarding.

| Condition | HTTP response |
| --- | --- |
| Missing, invalid or revoked access token | 401 with a Bearer challenge that points to the protected resource metadata |
| Policy or inspection refusal | 403 with a fixed reason and trace ID |
| Dependency unavailable or late, or required freshness expired | 503 with `Retry-After` |
| State-changing request sent and outcome unknown | 504 with `outcome_unknown` and the operation ID. Omit `Retry-After` and do not automatically resubmit. |

Map the typed outcome once at the HTTP and JSON-RPC boundary. The application error-code assignment is open under C-3. Preserve the distinct reasons when the protocol wraps them. [Status and error codes](spec/architecture.md) · [Open question C-3](spec/open-questions.md)

**Files touched (estimated):** 2–3.

## Gap 3: Non-terminal MCP messages

**Problem:** The response hook sees only terminal responses. Error payloads, notifications, and server-to-client sampling/elicitation skip mediation.

**Minimal patch:**
- Register the response hook on the full message stream, not only terminal responses.
- For server-to-client requests, treat them as new authorization events (or require them to be pre-authorized).

**Files touched (estimated):** 1–2 (`mcp/handler.rs`).

## Gap 4: Route-level ext_proc ordering

**Problem:** Route-level `ext_proc` runs before LLM provider translation, so the Engine may authorize different bytes from those ultimately sent.

**Minimal patch:**
- Move the authorization call to after translation, or pass the translated body to the Engine and authorize that exact payload.
- Document the ordering invariant in the fork.

**Files touched (estimated):** 1–2 (`httpproxy.rs` or equivalent).

## Gap 5: Peer credential on Unix socket

**Problem:** The gateway dials the Engine’s Unix socket without a peer-credential check.

**Minimal patch:**
- After connect, call `SO_PEERCRED` (or equivalent) and verify the peer UID/GID matches the expected Engine identity.
- Reject the connection otherwise.

**Files touched (estimated):** 1.

## Total estimated touch

5–10 files. Well inside the 20-file thin-fork budget.

## Review Request

Independent review requested on the ledger. Please vote or comment on:
- Correctness of the gap descriptions.
- Whether the proposed patches are minimal and sufficient.
- Any additional gaps that should be included in Phase 0.

Once reviewed and approved, these patches can be implemented on a dedicated branch.
