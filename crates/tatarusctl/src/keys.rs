//! Ed25519 public keys as SPKI PEM (what `openssl pkey -pubout` writes).

use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use tatarus_crypto::Ed25519PublicKey;

use crate::{Failure, usage};

const BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
const END: &str = "-----END PUBLIC KEY-----";

pub(crate) fn read_public_key_pem(path: &Path) -> Result<Ed25519PublicKey, Failure> {
    let text =
        std::fs::read_to_string(path).map_err(|e| usage(format!("{}: {e}", path.display())))?;
    let body = text
        .split_once(BEGIN)
        .and_then(|(_, rest)| rest.split_once(END))
        .map(|(b, _)| b)
        .ok_or_else(|| usage(format!("{}: not a PUBLIC KEY PEM", path.display())))?;
    let b64: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    let der = STANDARD
        .decode(b64)
        .map_err(|_| usage(format!("{}: bad base64", path.display())))?;
    Ed25519PublicKey::from_spki_der(&der)
        .map_err(|_| usage(format!("{}: not an Ed25519 SPKI key", path.display())))
}

pub(crate) fn public_key_pem(key: &Ed25519PublicKey) -> String {
    format!("{BEGIN}\n{}\n{END}\n", STANDARD.encode(key.spki_der()))
}
