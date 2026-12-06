//! The protected resource metadata document (RFC 9728) and where it is
//! published.
//!
//! The document is made from configuration alone. Nothing in it can come
//! from a request, such as its `Host` header, so its `resource` is the
//! configured value whatever the request (IDN-100).

use serde::Serialize;

use crate::config::EdgeConfig;
use crate::uri::HttpsUri;

/// The well-known path RFC 9728 section 3 registers.
pub const WELL_KNOWN_PATH: &str = "/.well-known/oauth-protected-resource";

/// The DPoP proof algorithms the edge accepts, as published.
pub const DPOP_ALGORITHMS: [&str; 2] = ["ES256", "EdDSA"];

/// The URL of the metadata document for `resource` (RFC 9728 section 3.1):
/// the well-known path inserted between the host and the resource's path,
/// with a path of `/` alone dropped.
#[must_use]
pub fn metadata_url(resource: &HttpsUri) -> String {
    let text = resource.as_str();
    // An `HttpsUri` is `https://` then an authority without `/`, then a path
    // that starts with `/`.
    let after_scheme = text.get("https://".len()..).unwrap_or_default();
    let (authority, path) = after_scheme
        .find('/')
        .map_or((after_scheme, ""), |at| after_scheme.split_at(at));
    let path = if path == "/" { "" } else { path };
    format!("https://{authority}{WELL_KNOWN_PATH}{path}")
}

#[derive(Serialize)]
struct Document<'a> {
    resource: &'a str,
    authorization_servers: Vec<&'a str>,
    bearer_methods_supported: [&'static str; 1],
    dpop_signing_alg_values_supported: [&'static str; 2],
    dpop_bound_access_tokens_required: bool,
}

/// The metadata document, as JSON. `dpop_required` is whether every route
/// of the resource requires DPoP, which RFC 9728 publishes as
/// `dpop_bound_access_tokens_required`.
#[must_use]
pub fn metadata_document(config: &EdgeConfig, dpop_required: bool) -> String {
    let document = Document {
        resource: config.resource_id(),
        authorization_servers: config
            .issuers()
            .iter()
            .map(crate::config::Issuer::issuer)
            .collect(),
        bearer_methods_supported: ["header"],
        dpop_signing_alg_values_supported: DPOP_ALGORITHMS,
        dpop_bound_access_tokens_required: dpop_required,
    };
    // A struct of strings, a list of strings and a bool always serializes.
    serde_json::to_string(&document).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(resource: &str) -> String {
        metadata_url(&HttpsUri::parse(resource).unwrap())
    }

    #[test]
    fn the_well_known_path_goes_between_the_host_and_the_path() {
        assert_eq!(
            url("https://gate.example/mcp/payments"),
            "https://gate.example/.well-known/oauth-protected-resource/mcp/payments"
        );
        assert_eq!(
            url("https://gate.example/"),
            "https://gate.example/.well-known/oauth-protected-resource"
        );
        assert_eq!(
            url("https://gate.example:8443/mcp"),
            "https://gate.example:8443/.well-known/oauth-protected-resource/mcp"
        );
        assert_eq!(
            url("https://gate.example/mcp/"),
            "https://gate.example/.well-known/oauth-protected-resource/mcp/"
        );
    }
}
