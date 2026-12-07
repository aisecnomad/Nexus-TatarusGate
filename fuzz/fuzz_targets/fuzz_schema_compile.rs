#![no_main]
//! JSON-Schema compilation (tatarus-schema).
//!
//! The compiler is the first code that runs on a tool server's schema —
//! registry-adjacent, largely untrusted input. The known limit S1 in
//! docs/kernel/known-limits.md bounds validation cost; this target attacks
//! the compile step with arbitrary JSON documents under the default schema
//! limits. A crash, a hang or a stack overflow is a finding; a clean refusal
//! is not.

use libfuzzer_sys::fuzz_target;
use tatarus_canon::{parse, Limits};
use tatarus_schema::compile;
use tatarus_schema::Limits as SchemaLimits;

fuzz_target!(|data: &[u8]| {
    let Ok(value) = parse(data, &Limits::DEFAULT) else {
        return;
    };
    let _ = compile(&value, &SchemaLimits::DEFAULT);
});
