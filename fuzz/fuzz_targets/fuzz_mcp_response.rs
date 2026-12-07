#![no_main]
//! MCP tool-call response parsing (tatarus-mcp).
//!
//! A tool server's reply is untrusted input that crosses the response gate:
//! hybrid MCP frames, non-canonical JSON, RFC 7797 `b64:false` and duplicate
//! JWS headers are all refused there (PRs #142, #145). This target parses
//! every input as the body of a response to a request whose id is fixed, in
//! both declared content types, under the default response limits. A crash
//! or a hang is a finding; a clean refusal is the expected outcome for
//! almost every input.

use libfuzzer_sys::fuzz_target;
use tatarus_mcp::{parse_response, RequestId, ResponseLimits};

fuzz_target!(|data: &[u8]| {
    let Ok(expected) = RequestId::number(1) else {
        return;
    };
    let _ = parse_response(
        Some("application/json"),
        data,
        &expected,
        &ResponseLimits::DEFAULT,
    );
    let _ = parse_response(
        Some("text/event-stream"),
        data,
        &expected,
        &ResponseLimits::DEFAULT,
    );
    let _ = parse_response(None, data, &expected, &ResponseLimits::DEFAULT);
});
