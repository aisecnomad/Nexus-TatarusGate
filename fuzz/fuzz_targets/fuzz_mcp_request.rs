#![no_main]
//! MCP client request mediation, header verification, and forwarding (tatarus-mcp).
//!
//! Client requests cross Gate 4 from untrusted agents across both MCP eras
//! (legacy 2025-06-18 / 2025-11-25 and modern 2026-07-28). This target splits
//! arbitrary bytes into synthetic HTTP headers and a JSON-RPC body, exercises
//! `classify`, `HeaderBindings::from_input_schema`, `ToolsCall::verify_headers`,
//! `forward_tools_call`, `forward_tools_list`, `filter_server_initialize`, and
//! `filter_tools_list`. A crash, panic, or hang is a finding; a clean refusal
//! is the expected outcome for malformed inputs.

use std::collections::BTreeSet;

use http::{HeaderMap, HeaderName, HeaderValue};
use libfuzzer_sys::fuzz_target;
use tatarus_canon::{parse, Limits};
use tatarus_core::ToolName;
use tatarus_mcp::{
    classify, filter_server_initialize, filter_tools_list, forward_tools_call, forward_tools_list,
    validate_session_id, Era, HeaderBindings, Implementation, Request, Revision, SessionId,
    Upstream,
};

fn build_headers(raw: &[u8]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for line in raw.split(|&b| b == b'\n').take(16) {
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let (name_bytes, rest) = line.split_at(colon);
        let value_bytes = rest.get(1..).unwrap_or(&[]);
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name_bytes),
            HeaderValue::from_bytes(value_bytes),
        ) {
            map.append(name, value);
        }
    }
    map
}

fuzz_target!(|data: &[u8]| {
    let split = data.iter().position(|&b| b == 0).unwrap_or(0);
    let (hdr_bytes, body_bytes) = if split < data.len() {
        (&data[..split], &data[split + 1..])
    } else {
        (&[][..], data)
    };

    let mut headers_variants = vec![build_headers(hdr_bytes)];

    let mut modern = build_headers(hdr_bytes);
    modern.insert(
        "mcp-protocol-version",
        HeaderValue::from_static("2026-07-28"),
    );
    modern.insert("mcp-method", HeaderValue::from_static("tools/call"));
    headers_variants.push(modern);

    let mut legacy = build_headers(hdr_bytes);
    legacy.insert(
        "mcp-protocol-version",
        HeaderValue::from_static("2025-11-25"),
    );
    legacy.insert("mcp-session-id", HeaderValue::from_static("fuzz-session-1"));
    headers_variants.push(legacy);

    let Ok(gateway) = Implementation::new("tatarus-fuzz", "0.1.0") else {
        return;
    };
    let Ok(session) = SessionId::parse("upstream-session-1") else {
        return;
    };

    let sample_schema = parse(
        br#"{"type":"object","properties":{"path":{"type":"string","x-mcp-header":"path"}}}"#,
        &Limits::DEFAULT,
    )
    .ok();
    let sample_bindings = sample_schema
        .as_ref()
        .and_then(|schema| HeaderBindings::from_input_schema(schema).ok());

    for headers in &headers_variants {
        match classify(headers, body_bytes) {
            Ok(classified) => {
                let rev = classified.revision();
                match classified.into_request() {
                    Request::ToolsCall(call) => {
                        let _ = call.approval_ticket(headers);
                        if let Some(bindings) = &sample_bindings {
                            if let Ok(verified) = call.verify_headers(headers, bindings) {
                                if let Some(revision) = rev {
                                    let sess = (revision.era() == Era::Legacy).then_some(&session);
                                    let upstream = Upstream::new(revision, sess, &gateway);
                                    let _ = forward_tools_call(&verified, &upstream);
                                    let external = upstream.with_external_destination();
                                    let _ = forward_tools_call(&verified, &external);
                                }
                            }
                        }
                    }
                    Request::ToolsList(list_req) => {
                        if let Some(revision) = rev {
                            let sess = (revision.era() == Era::Legacy).then_some(&session);
                            let upstream = Upstream::new(revision, sess, &gateway);
                            let _ = forward_tools_list(&list_req, &upstream);
                        }
                    }
                    _ => {}
                }
            }
            Err(rejected) => {
                let _ = rejected.reply(None);
            }
        }
    }

    if let Ok(text) = std::str::from_utf8(hdr_bytes) {
        let _ = validate_session_id(text);
    }

    if let Ok(value) = parse(body_bytes, &Limits::DEFAULT) {
        let _ = HeaderBindings::from_input_schema(&value);
        let _ = filter_server_initialize(&value, &Revision::SUPPORTED);
        let mut visible = BTreeSet::new();
        if let Ok(tool) = ToolName::parse("catalog_lookup") {
            visible.insert(tool);
        }
        let _ = filter_tools_list(&value, &visible, Era::Legacy);
        let _ = filter_tools_list(&value, &visible, Era::Modern);
    }
});
