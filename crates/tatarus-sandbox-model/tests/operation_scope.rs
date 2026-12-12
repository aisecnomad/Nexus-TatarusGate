//! Regression checks for the registry-to-egress template matcher.
use tatarus_core::ResourceUri;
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
fn the_uri_limit_includes_the_actual_host() {
    let host = "api.test";
    let path = format!("/{}", "x".repeat(2031));
    let url = format!("https://{host}{path}");
    assert_eq!(url.len(), 2048);
    assert!(ResourceUri::parse(&url).is_ok());
    let mut templates = route("/");
    templates.templates[0].host = host.into();
    assert_eq!(
        templates.check(&HttpMethod::Post, host, &path),
        TemplateVerdict::Match(0)
    );
    templates.templates[0].path_prefix = path;
    assert!(templates.validate().is_ok());
    templates.templates[0].path_prefix.push('x');
    assert!(templates.validate().is_err());
}

#[test]
fn a_prefix_must_fit_at_least_one_canonical_target_on_its_host() {
    let host = "longer.api.example";
    let path = format!("/{}", "x".repeat(2021));
    assert_eq!(format!("https://{host}{path}").len(), 2048);
    let mut templates = route(&path);
    templates.templates[0].host = host.into();
    assert!(templates.validate().is_ok());
    templates.templates[0].path_prefix.push('x');
    assert!(templates.validate().is_err());
    // A directory prefix must leave room for at least one child byte.
    templates.templates[0].path_prefix = format!("/{}/", "x".repeat(2020));
    assert!(templates.validate().is_err());
}

#[test]
fn directory_prefixes_describe_children_only() {
    let templates = route("/");
    for path in ["", "/", "/v1/"] {
        assert_eq!(
            templates.check(&HttpMethod::Post, "api.example", path),
            TemplateVerdict::NoMatch
        );
    }
    assert_eq!(
        templates.check(&HttpMethod::Post, "api.example", "/v1"),
        TemplateVerdict::Match(0)
    );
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
