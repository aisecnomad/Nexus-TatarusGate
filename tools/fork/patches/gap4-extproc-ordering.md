# Gap 4: Route-Level ext_proc Ordering

## Problem

Route-level `ext_proc` runs before LLM provider translation, so the
Engine may authorize different bytes from those ultimately sent to the
backend. Translation can change the wire format (e.g., OpenAI to
Anthropic), alter token counts, modify content structure, and add or
remove fields.

## Security invariant

The Engine authorizes the payload in its final form — after provider
translation. The bytes authorized are the bytes sent.

## Patch location (estimated)

- `crates/agentgateway-httpproxy/src/proxy.rs` or the equivalent
  request pipeline — reorder the ext_proc call to after translation
- Alternatively: pass the translated body to the Engine instead of the
  pre-translation body

## Implementation sketch

```rust
// Current order (simplified):
// 1. Receive request
// 2. ext_proc (authorization) ← Engine sees pre-translation bytes
// 3. Provider translation     ← bytes change here
// 4. Forward to backend       ← backend receives different bytes

// Patched order:
// 1. Receive request
// 2. Provider translation     ← bytes translated first
// 3. ext_proc (authorization) ← Engine sees final bytes
// 4. Forward to backend       ← backend receives authorized bytes

async fn handle_request(req: Request) -> Result<Response, Error> {
    // Step 1: Provider translation first
    let translated = provider_translate(req).await?;

    // Step 2: Authorization on the translated payload
    let verdict = ext_proc_authorize(&translated).await?;
    match verdict {
        Verdict::Forward(forward) => {
            // Step 3: Forward the authorized, translated payload
            // Gap 1's digest check applies here
            forward_to_backend(forward).await
        }
        Verdict::Refuse(refused) => map_to_response(refused),
        Verdict::Pause(paused) => map_to_response(paused),
    }
}
```

### Alternative: dual authorization

If reordering breaks other ext_proc filters that need the original format:

```rust
// 1. ext_proc on original (for non-authorization filters)
// 2. Provider translation
// 3. ext_proc on translated (authorization only)
// 4. Forward
```

This is more complex and should be avoided if possible. The simpler
reorder is preferred.

## Test vectors

1. Identity translation (same provider) — no change in behavior
2. OpenAI-to-Anthropic translation — Engine sees Anthropic format
3. Translation adds a system prompt — Engine authorizes it
4. Translation removes a field — Engine does not authorize the removed field

## Files touched

1–2 files, within the 20-file budget.
