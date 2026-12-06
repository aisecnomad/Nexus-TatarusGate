//! Removing the headers a caller could use to claim an identity or a network
//! position it has not proved.
//!
//! Identity comes from the TLS session and from verified tokens. A header
//! that says who the caller is, or where the request came from, is a claim by
//! whoever wrote the request (Architecture specification, "Identity and
//! trust", identity rule 4: "Headers are not identity"). An enforcement point
//! removes such headers on arrival, before any gate reads the request, and
//! later sets the ones it vouches for itself.

use http::header::{HeaderMap, HeaderName};

/// The prefix of the forwarding headers a proxy adds: `X-Forwarded-For`,
/// `-Host`, `-Proto`, `-Port`, `-Prefix`, `-User`, `-Email`, `-Groups`,
/// `-Client-Cert` and whatever comes next.
const FORWARDED_PREFIX: &str = "x-forwarded-";

/// The prefix of this product's own headers. A request that arrives with one
/// either carries a value the receiving service is meant to read, which the
/// caller of [`strip_untrusted_headers`] names, or is trying to plant a value
/// that a later hop would take for the gateway's.
const TATARUS_PREFIX: &str = "x-tatarus-";

/// Prefixes of the families of headers that authenticating proxies, ingress
/// controllers, meshes and cloud front doors use to tell an upstream who the
/// caller is. Each is a family of identity claims and nothing else, so a
/// prefix is safe to remove where a broader one (`x-amzn-`, `x-goog-`, `x-ms-`)
/// would take headers a backend needs.
const IDENTITY_PREFIXES: &[&str] = &[
    // Kubernetes request-header authentication, Grafana's auth proxy.
    "x-remote-",
    // Authelia, nginx `auth_request`, CGI `REMOTE_USER`.
    "remote-",
    // oauth2-proxy.
    "x-auth-request-",
    // nginx and ingress-nginx client-certificate verification results.
    "x-ssl-client-",
    "ssl-client-",
    // AWS application load balancer mutual TLS and OIDC.
    "x-amzn-mtls-",
    "x-amzn-oidc-",
    // Google Cloud IAP.
    "x-goog-authenticated-",
    "x-goog-iap-",
    // Azure App Service authentication.
    "x-ms-client-principal",
    // Cloudflare Access.
    "cf-access-",
    // Pomerium and authentik.
    "x-pomerium-",
    "x-authentik-",
    // Kong consumer and credential headers.
    "x-consumer-",
    "x-credential-",
    // Tailscale serve.
    "tailscale-user-",
];

/// Headers removed by exact name: the standard forwarding header, and the
/// headers common proxies and CDNs use to pass on a client address or a
/// client certificate.
const EXACT_NAMES: &[&str] = &[
    "forwarded",
    "x-real-ip",
    "x-client-ip",
    "x-cluster-client-ip",
    "x-original-forwarded-for",
    "x-envoy-external-address",
    "x-envoy-peer-metadata",
    "x-envoy-peer-metadata-id",
    "true-client-ip",
    "cf-connecting-ip",
    "x-client-cert",
    "x-ssl-client-cert",
    "ssl-client-cert",
    // Linkerd: the mutual-TLS identity of the caller.
    "l5d-client-id",
    // Kong.
    "x-authenticated-userid",
    "x-authenticated-scope",
    "x-anonymous-consumer",
];

/// Whether a header is removed, given the product headers the caller keeps.
///
/// A name is compared with `_` read as `-`. Many servers and CGI-style
/// gateways map `X_Forwarded_For` and `X-Forwarded-For` to the same variable,
/// so a header that survives here under the underscore spelling would be read
/// downstream as the one that was stripped.
fn is_untrusted(name: &HeaderName, keep: &[HeaderName]) -> bool {
    // `HeaderName` is always lower case, so plain comparison is exact.
    let spelled = name.as_str();
    let hyphenated;
    let text = if spelled.contains('_') {
        hyphenated = spelled.replace('_', "-");
        hyphenated.as_str()
    } else {
        spelled
    };
    if text.starts_with(TATARUS_PREFIX) {
        // The allowlist names a header exactly. The underscore spelling of a
        // kept header is a different name and is not kept.
        return !keep.contains(name);
    }
    text.starts_with(FORWARDED_PREFIX)
        || IDENTITY_PREFIXES
            .iter()
            .any(|prefix| text.starts_with(prefix))
        || EXACT_NAMES.contains(&text)
}

/// Removes caller-supplied identity and forwarding headers from a request and
/// returns how many header names were removed.
///
/// Removed are `Forwarded`, every `X-Forwarded-*`, `X-Real-IP`, the other
/// client-address and client-certificate headers listed in this module, the
/// identity headers of the common authenticating proxies (`X-Remote-User`,
/// `X-Auth-Request-*`, `X-Amzn-Oidc-*`, `Cf-Access-*` and the rest of
/// `IDENTITY_PREFIXES`), and every `X-Tatarus-*` header that is not in
/// `keep`.
///
/// `keep` is the per-call allowlist of product headers the receiving route
/// reads from its caller, for example the approval ticket header on a retry.
/// It applies to `X-Tatarus-*` only: a forwarding header cannot be kept.
///
/// `Authorization` is not touched. It carries a token that a later gate
/// verifies, which is the opposite of a claim taken on trust.
///
/// A fixed list cannot name every header some proxy somewhere invents. What
/// makes this safe is the other half of the rule: nothing in this product
/// reads identity from a header.
pub fn strip_untrusted_headers(headers: &mut HeaderMap, keep: &[HeaderName]) -> usize {
    let untrusted: Vec<HeaderName> = headers
        .keys()
        .filter(|name| is_untrusted(name, keep))
        .cloned()
        .collect();
    for name in &untrusted {
        // `remove` takes every value of a repeated header with it.
        headers.remove(name);
    }
    untrusted.len()
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn map(names: &[&'static str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for name in names {
            headers.append(
                HeaderName::from_static(name),
                HeaderValue::from_static("value"),
            );
        }
        headers
    }

    /// Names that widely deployed software reads as "the authenticated
    /// caller", from the review of this crate (LIFE-015).
    const IDENTITY_CLAIMS: &[&str] = &[
        "x-remote-user",
        "x-remote-group",
        "x-remote-extra-scopes",
        "remote-user",
        "remote-groups",
        "remote-email",
        "x-auth-request-user",
        "x-auth-request-email",
        "x-auth-request-groups",
        "x-ssl-client-dn",
        "x-ssl-client-verify",
        "ssl-client-verify",
        "ssl-client-subject-dn",
        "l5d-client-id",
        "x-amzn-mtls-clientcert",
        "x-amzn-mtls-clientcert-subject",
        "x-amzn-oidc-identity",
        "x-goog-authenticated-user-email",
        "x-goog-iap-jwt-assertion",
        "x-ms-client-principal",
        "x-ms-client-principal-name",
        "cf-access-authenticated-user-email",
        "x-authenticated-userid",
        "x-consumer-username",
        "tailscale-user-login",
        "x-pomerium-claim-email",
        "x-authentik-username",
    ];

    #[test]
    fn the_identity_headers_of_common_proxies_are_removed() {
        let mut headers = map(IDENTITY_CLAIMS);
        assert_eq!(
            strip_untrusted_headers(&mut headers, &[]),
            IDENTITY_CLAIMS.len()
        );
        assert!(headers.is_empty(), "{headers:?}");
        // Also in the underscore spelling that CGI-style gateways fold.
        let underscored: Vec<String> = IDENTITY_CLAIMS
            .iter()
            .map(|n| n.replace('-', "_"))
            .collect();
        let mut headers = HeaderMap::new();
        for name in &underscored {
            headers.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_static("admin"),
            );
        }
        strip_untrusted_headers(&mut headers, &[]);
        assert!(headers.is_empty(), "{headers:?}");
    }

    #[test]
    fn headers_a_backend_needs_are_not_taken_with_them() {
        let kept = [
            "authorization",
            "content-type",
            "accept",
            "traceparent",
            "tracestate",
            "x-request-id",
            "x-amzn-trace-id",
            "x-goog-api-key",
            "x-ms-blob-type",
            "x-ms-version",
            "l5d-dst-override",
            "a2a-version",
            "mcp-session-id",
        ];
        let mut headers = map(&kept);
        assert_eq!(strip_untrusted_headers(&mut headers, &[]), 0);
        assert_eq!(headers.len(), kept.len());
    }

    #[test]
    fn each_named_forwarding_header_is_removed() {
        let named = [
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            "x-forwarded-port",
            "x-forwarded-prefix",
            "x-forwarded-user",
            "x-forwarded-email",
            "x-forwarded-groups",
            "x-forwarded-client-cert",
            "x-forwarded-anything-new",
            "x-real-ip",
            "x-client-ip",
            "x-cluster-client-ip",
            "x-original-forwarded-for",
            "x-envoy-external-address",
            "x-envoy-peer-metadata",
            "x-envoy-peer-metadata-id",
            "true-client-ip",
            "cf-connecting-ip",
            "x-client-cert",
            "x-ssl-client-cert",
            "ssl-client-cert",
            "x-tatarus-spiffe-id",
            "x-tatarus-approval-ticket",
        ];
        for name in named {
            let mut headers = map(&[name, "content-type"]);
            assert_eq!(strip_untrusted_headers(&mut headers, &[]), 1, "{name}");
            assert!(!headers.contains_key(name), "{name} must be removed");
            assert!(headers.contains_key("content-type"));
        }
    }

    #[test]
    fn the_underscore_spelling_of_a_claim_is_removed_too() {
        let spellings = [
            "x_forwarded_for",
            "x_forwarded_client_cert",
            "x_real_ip",
            "x_tatarus_spiffe_id",
            "x-forwarded_for",
            "true_client_ip",
            "ssl_client_cert",
        ];
        for name in spellings {
            let mut headers = map(&[name, "content-type"]);
            assert_eq!(strip_untrusted_headers(&mut headers, &[]), 1, "{name}");
            assert!(!headers.contains_key(name), "{name} must be removed");
        }
        // The allowlist is exact: keeping the hyphenated header does not keep
        // the underscore spelling of it.
        let keep = [HeaderName::from_static("x-tatarus-approval-ticket")];
        let mut headers = map(&["x-tatarus-approval-ticket", "x_tatarus_approval_ticket"]);
        assert_eq!(strip_untrusted_headers(&mut headers, &keep), 1);
        assert!(headers.contains_key("x-tatarus-approval-ticket"));
        assert!(!headers.contains_key("x_tatarus_approval_ticket"));
    }

    #[test]
    fn other_headers_are_kept() {
        let kept = [
            "authorization",
            "content-type",
            "content-length",
            "accept",
            "host",
            "traceparent",
            "tracestate",
            "mcp-method",
            "mcp-session-id",
            "dpop",
            "x-request-id",
            "x-forwardedfor",
            "x-tatarus",
            "forwarded-for",
            "x_request_id",
            "content_type",
        ];
        let mut headers = map(&kept);
        assert_eq!(strip_untrusted_headers(&mut headers, &[]), 0);
        assert_eq!(headers.len(), kept.len());
    }

    #[test]
    fn a_header_written_in_another_case_is_removed() {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_bytes(b"X-FORWARDED-For").unwrap(),
            HeaderValue::from_static("203.0.113.9"),
        );
        headers.insert(
            HeaderName::from_bytes(b"X-Tatarus-Actor").unwrap(),
            HeaderValue::from_static("someone"),
        );
        assert_eq!(strip_untrusted_headers(&mut headers, &[]), 2);
        assert!(headers.is_empty());
    }

    #[test]
    fn every_value_of_a_repeated_header_is_removed() {
        let mut headers = map(&[
            "x-forwarded-for",
            "x-forwarded-for",
            "x-forwarded-for",
            "accept",
        ]);
        assert_eq!(strip_untrusted_headers(&mut headers, &[]), 1);
        assert_eq!(headers.len(), 1);
        assert!(headers.contains_key("accept"));
    }

    #[test]
    fn a_product_header_on_the_allowlist_is_kept_and_the_rest_are_removed() {
        let keep = [HeaderName::from_static("x-tatarus-approval-ticket")];
        let mut headers = map(&[
            "x-tatarus-approval-ticket",
            "x-tatarus-expected-preview-digest",
            "x-tatarus-approval-ticket-2",
        ]);
        assert_eq!(strip_untrusted_headers(&mut headers, &keep), 2);
        assert_eq!(headers.len(), 1);
        assert!(headers.contains_key("x-tatarus-approval-ticket"));
    }

    #[test]
    fn the_allowlist_cannot_keep_a_forwarding_header() {
        let keep = [
            HeaderName::from_static("x-forwarded-for"),
            HeaderName::from_static("forwarded"),
            HeaderName::from_static("x-real-ip"),
        ];
        let mut headers = map(&["x-forwarded-for", "forwarded", "x-real-ip"]);
        assert_eq!(strip_untrusted_headers(&mut headers, &keep), 3);
        assert!(headers.is_empty());
    }
}
