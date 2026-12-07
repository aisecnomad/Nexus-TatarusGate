#![no_main]
//! Server-sent-event stream parsing (tatarus-mcp).
//!
//! An SSE stream from a tool server is untrusted, chunk-delivered input
//! (known limit M4 reads the body before it is bounded). This target feeds
//! every input as one chunk to `SseParser` under the same bounds the gateway
//! configures for a small stream, then closes the stream. A crash or a hang
//! is a finding; a clean refusal of a malformed or oversized stream is not.

use libfuzzer_sys::fuzz_target;
use tatarus_mcp::SseParser;

fuzz_target!(|data: &[u8]| {
    let mut parser = SseParser::new(1024, 1 << 20);
    let _ = parser.feed(data);
    let _ = parser.finish();
});
