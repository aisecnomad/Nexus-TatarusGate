//! Regression checks for the registry-to-egress template matcher.
use tatarus_sandbox_model::{
    DEFAULT_PROFILE, HttpMethod, OperationTemplate, TemplateSet, TemplateVerdict,
};

fn route(prefix: &str) -> TemplateSet {
    TemplateSet {
        templates: vec![OperationTemplate {
            method: HttpMethod::Post,
            host: "api.example".into(),
            path_prefix: prefix.into(),
        }],
    }
}

#[test]
fn scope_is_a_whole_canonical_path_segment() {
    let templates = route("/v1/accounts");
    for path in ["/v1/accounts", "/v1/accounts/42"] {
        assert_eq!(
            templates.check(&HttpMethod::Post, "api.example", path),
            TemplateVerdict::Match(0)
        );
    }
    for path in [
        "/v1/accounts2",
        "/v1/accounts/../other",
        "/v1/accounts//42",
        "/v1/accounts/%2e",
        "/v1/accounts/?id=42",
        "/v1/accounts/42#x",
    ] {
        assert_eq!(
            templates.check(&HttpMethod::Post, "api.example", path),
            TemplateVerdict::NoMatch,
            "{path}"
        );
    }
}

#[test]
fn invalid_configuration_cannot_grant_a_match() {
    for prefix in ["", "/v1/../", "/v1//", "/v1/%2f", "/v1?a"] {
        let t = route(prefix);
        assert!(t.validate().is_err());
        assert_eq!(
            t.check(&HttpMethod::Post, "api.example", "/v1/accounts"),
            TemplateVerdict::NoMatch
        );
    }
}

#[test]
fn a_host_in_the_registry_is_a_canonical_dns_name_only() {
    for host in [
        "api.example:8443",
        "API.example",
        "api.example/",
        "127.0.0.1",
    ] {
        let mut t = route("/v1/accounts");
        t.templates[0].host = host.into();
        assert!(t.validate().is_err());
        assert_eq!(
            t.check(&HttpMethod::Post, host, "/v1/accounts/x"),
            TemplateVerdict::NoMatch
        );
    }
}

#[test]
fn profile_cannot_disable_mandatory_image_review() {
    let mut p = DEFAULT_PROFILE;
    p.require_sigstore_signature = false;
    assert!(p.validate().is_err());
    p = DEFAULT_PROFILE;
    p.require_build_provenance = false;
    assert!(p.validate().is_err());
}
