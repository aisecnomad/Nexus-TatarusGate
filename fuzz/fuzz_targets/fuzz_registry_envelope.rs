#![no_main]
//! Signed Registry file decoding, validation, linting, and MCP tool-definition
//! pinning (`tatarus-registry`).
//!
//! Parses arbitrary bytes under `Limits::DEFAULT` into a canonical JSON value
//! to fuzz `pin_tool_definition` and `pinned_members` (checking the idempotency
//! invariant `pin_tool_definition(&pinned_members(v)?) == pin_tool_definition(v)`),
//! and also decodes `RegistryFile` to exercise `validate` and `lint`.

use libfuzzer_sys::fuzz_target;
use tatarus_canon::{parse, parse_as, Limits};
use tatarus_core::UnixMillis;
use tatarus_registry::pin::{pin_instructions, pin_tool_definition, pinned_members};
use tatarus_registry::{lint, validate, RegistryFile};

const NOW: UnixMillis = UnixMillis(1_800_000_000_000);

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = parse(data, &Limits::DEFAULT) {
        if let Ok(pin) = pin_tool_definition(&value) {
            let reduced = pinned_members(&value)
                .unwrap_or_else(|e| panic!("pinned_members must succeed when pin succeeds: {e}"));
            let repinned = pin_tool_definition(&reduced)
                .unwrap_or_else(|e| panic!("reduced tool definition must re-pin: {e}"));
            assert_eq!(
                pin, repinned,
                "tool pinning must be idempotent over pinned_members"
            );
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = pin_instructions(text);
    }

    if let Ok(file) = parse_as::<RegistryFile>(data, &Limits::DEFAULT) {
        if validate(&file).is_ok() {
            let _ = lint(&file, NOW);
        }
    }
});
