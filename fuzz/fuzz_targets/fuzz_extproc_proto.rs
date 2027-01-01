#![no_main]
//! Hand-written Envoy `ext_authz` / `ext_proc` protobuf wire decoders
//! (`tatarus-extproc-server::proto`).
//!
//! Exercises `prost::Message::decode` on `CheckRequest`, `ProcessingRequest`,
//! `CheckResponse`, and `ProcessingResponse`, and checks that any successfully
//! decoded message re-encodes without panicking. A crash, panic, or hang is a
//! finding; a clean decode refusal is expected for malformed protobuf frames.

use libfuzzer_sys::fuzz_target;
use prost::Message;
use tatarus_extproc_server::proto::{
    CheckRequest, CheckResponse, ProcessingRequest, ProcessingResponse,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(req) = CheckRequest::decode(data) {
        let _ = req.encode_to_vec();
    }
    if let Ok(req) = ProcessingRequest::decode(data) {
        let _ = req.encode_to_vec();
    }
    if let Ok(resp) = CheckResponse::decode(data) {
        let _ = resp.encode_to_vec();
    }
    if let Ok(resp) = ProcessingResponse::decode(data) {
        let _ = resp.encode_to_vec();
    }
});
