#![cfg(test)]

//! `tatarus-inspectd check-config` against a fixture written with development
//! PKI identities. It must accept the fixture, and refuse a private key that
//! others can read, an unknown member, a caller without a share and an
//! upstream of the proposer's family.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tatarus_core::{SpiffeId, TrustDomain, UnixMillis};
use tatarus_crypto::sha256;
use tatarus_inference::ModelPin;
use tatarus_inspectd::config::Config;

const BIN: &str = env!("CARGO_BIN_EXE_tatarus-inspectd");
const DOMAIN: &str = "prod.tatarus.internal";

/// A directory with the identity files and a configuration that names them.
struct Fixture {
    dir: tempfile::TempDir,
    key: PathBuf,
}

fn pin(model_id: &str, family: &str) -> serde_json::Value {
    serde_json::to_value(
        ModelPin::new(
            model_id,
            sha256(format!("weights: {model_id}").as_bytes()),
            sha256(b"prompt template: alignment-check/v1"),
            family,
        )
        .unwrap(),
    )
    .unwrap()
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let domain = TrustDomain::parse(DOMAIN).unwrap();
        let ca = tatarus_devpki::DevCa::generate(&domain).unwrap();
        let id =
            SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/inspectd")).unwrap();
        let now = UnixMillis(
            i64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap(),
        );
        let issued = ca
            .issue_workload(&id, None, Duration::from_secs(3_600), now)
            .unwrap();
        let chain = dir.path().join("chain.pem");
        let key = dir.path().join("key.pem");
        let bundle = dir.path().join("bundle.pem");
        fs::write(&chain, issued.cert_chain_pem()).unwrap();
        fs::write(&key, issued.private_key_pem()).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&bundle, ca.bundle_pem()).unwrap();
        Self { dir, key }
    }

    fn config(&self) -> serde_json::Value {
        serde_json::json!({
            "listen": "127.0.0.1:0",
            "identity": {
                "certificate_chain": self.dir.path().join("chain.pem"),
                "private_key": self.key,
                "trust_bundle": self.dir.path().join("bundle.pem"),
            },
            "allowed_trust_domains": [DOMAIN],
            "classify_callers": [format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/gateway-egress")],
            "audit_callers": {
                format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/gateway-egress"): "acme",
            },
            "detector_pin": {
                "model_id": "content-classifier",
                "version": "2026.12",
                "tokenizer_id": "norm-v1",
                "uncertain_low_bps": 4000,
                "block_threshold_bps": 8000,
            },
            "model_pin": pin("alignment-auditor", "ibm"),
            "proposer_family": "cohere",
            "admission": {
                "workers": 2,
                "service_time_ms": 250,
                "tenants": {
                    "acme": {"reserved": 1, "weight": 1, "limit": 8},
                },
            },
        })
    }

    fn write(&self, config: &serde_json::Value) -> PathBuf {
        let path = self.dir.path().join("inspectd.json");
        fs::write(&path, serde_json::to_vec_pretty(config).unwrap()).unwrap();
        path
    }
}

fn check_config(path: &Path) -> Output {
    Command::new(BIN)
        .arg("check-config")
        .arg("--config")
        .arg(path)
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn check_config_accepts_the_fixture_and_opens_no_socket() {
    let fixture = Fixture::new();
    let output = check_config(&fixture.write(&fixture.config()));
    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.starts_with("ok: "), "{stdout}");
    assert!(stdout.contains("sa/inspectd"), "{stdout}");
    assert!(stdout.contains("upstream auditor none"), "{stdout}");
}

#[test]
fn check_config_accepts_an_upstream_of_a_distinct_family() {
    let fixture = Fixture::new();
    let mut config = fixture.config();
    let mut upstream_pin = config["model_pin"].clone();
    upstream_pin["model_id"] = serde_json::json!("upstream-auditor");
    config["upstream_auditor"] = serde_json::json!({
        "host": "auditor.tatarus.internal",
        "port": 8443,
        "spiffe_id": format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/auditor-model"),
        "pin": upstream_pin,
    });
    let output = check_config(&fixture.write(&config));
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(String::from_utf8_lossy(&output.stdout).contains("upstream auditor upstream-auditor"));
}

#[test]
fn check_config_refuses_an_upstream_that_changes_the_served_model() {
    let fixture = Fixture::new();
    for (field, replacement) in [
        (
            "weights_digest",
            serde_json::json!(sha256(b"other weights")),
        ),
        (
            "prompt_template_digest",
            serde_json::json!(sha256(b"other template")),
        ),
        ("model_family", serde_json::json!("qwen")),
    ] {
        let mut config = fixture.config();
        let mut upstream_pin = config["model_pin"].clone();
        upstream_pin[field] = replacement;
        config["upstream_auditor"] = serde_json::json!({
            "host": "auditor.tatarus.internal",
            "port": 8443,
            "spiffe_id": format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/auditor-model"),
            "pin": upstream_pin,
        });
        let output = check_config(&fixture.write(&config));
        assert!(!output.status.success(), "accepted different {field}");
        assert!(
            stderr(&output).contains("upstream_auditor.pin must match model_pin"),
            "{}",
            stderr(&output)
        );
    }
}

#[test]
fn check_config_refuses_a_key_others_can_read() {
    let fixture = Fixture::new();
    fs::set_permissions(&fixture.key, fs::Permissions::from_mode(0o644)).unwrap();
    let output = check_config(&fixture.write(&fixture.config()));
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("readable by group or others"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn check_config_refuses_an_unknown_member() {
    let fixture = Fixture::new();
    let mut config = fixture.config();
    config["surprise"] = serde_json::json!(true);
    let output = check_config(&fixture.write(&config));
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("not the schema"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn check_config_refuses_an_audit_caller_whose_tenant_has_no_share() {
    let fixture = Fixture::new();
    let mut config = fixture.config();
    config["audit_callers"] = serde_json::json!({
        format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/gateway-egress"): "globex",
    });
    let output = check_config(&fixture.write(&config));
    assert!(!output.status.success());
    assert!(stderr(&output).contains("globex"), "{}", stderr(&output));
}

#[test]
fn check_config_refuses_an_upstream_of_the_proposer_family() {
    let fixture = Fixture::new();
    let mut config = fixture.config();
    config["upstream_auditor"] = serde_json::json!({
        "host": "auditor.tatarus.internal",
        "port": 8443,
        "spiffe_id": format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/auditor-model"),
        "pin": pin("agent-model", "cohere"),
    });
    let output = check_config(&fixture.write(&config));
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("upstream_auditor.pin model family"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn check_config_refuses_a_caller_outside_the_trust_domains() {
    let fixture = Fixture::new();
    let mut config = fixture.config();
    config["classify_callers"] =
        serde_json::json!(["spiffe://other.example/ns/tatarus-system/sa/gateway-egress"]);
    let output = check_config(&fixture.write(&config));
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("outside allowed_trust_domains"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn check_config_refuses_a_limit_outside_its_bounds_and_names_it() {
    let fixture = Fixture::new();
    // The ticket lifetime is 15 minutes, and a body is read within the
    // listener's own request timeout, 60 seconds by default.
    for (member, value) in [
        ("max_deadline_ms", 0),
        ("max_deadline_ms", 900_001),
        ("max_upstream_call_ms", 0),
        ("max_upstream_call_ms", 900_001),
        ("max_classifier_upstream_call_ms", 0),
        ("max_classifier_upstream_call_ms", 60_001),
        ("body_read_timeout_ms", 0),
        ("body_read_timeout_ms", 60_001),
    ] {
        let mut config = fixture.config();
        config["limits"] = serde_json::json!({ member: value });
        let output = check_config(&fixture.write(&config));
        assert!(!output.status.success(), "{member} {value} was accepted");
        assert!(
            stderr(&output).contains(&format!("limits.{member}")),
            "{member} {value}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn check_config_accepts_each_limit_at_its_bounds() {
    let fixture = Fixture::new();
    for limits in [
        serde_json::json!({"max_deadline_ms": 1, "max_upstream_call_ms": 1, "body_read_timeout_ms": 1}),
        serde_json::json!({
            "max_deadline_ms": 900_000,
            "max_upstream_call_ms": 900_000,
            "body_read_timeout_ms": 60_000,
        }),
        // A body may take as long as the request timeout, which is the
        // longest a request is given.
        serde_json::json!({"request_timeout_ms": 5_000, "body_read_timeout_ms": 5_000}),
    ] {
        let mut config = fixture.config();
        config["limits"] = limits.clone();
        let output = check_config(&fixture.write(&config));
        assert!(output.status.success(), "{limits}: {}", stderr(&output));
    }
}

#[test]
fn check_config_reads_a_limit_that_is_not_a_whole_number_as_not_the_schema() {
    let fixture = Fixture::new();
    for value in [
        serde_json::json!("10"),
        serde_json::json!(-1),
        serde_json::json!(1.5),
        serde_json::json!(null),
    ] {
        for member in [
            "max_deadline_ms",
            "max_upstream_call_ms",
            "max_classifier_upstream_call_ms",
            "body_read_timeout_ms",
        ] {
            let mut config = fixture.config();
            config["limits"] = serde_json::json!({ member: value.clone() });
            let output = check_config(&fixture.write(&config));
            assert!(!output.status.success(), "{member} {value} was accepted");
            assert!(
                stderr(&output).contains("not the schema"),
                "{member} {value}: {}",
                stderr(&output)
            );
        }
    }
}

#[test]
fn the_limits_reach_the_deep_path_and_the_listener() {
    let fixture = Fixture::new();

    // Left out, each is ten seconds.
    let checked = Config::load(&fixture.write(&fixture.config()))
        .unwrap()
        .check()
        .unwrap();
    assert_eq!(checked.deep_path.max_deadline, Duration::from_secs(10));
    assert_eq!(checked.deep_path.max_upstream_call, Duration::from_secs(10));
    assert_eq!(checked.body_limits.read_timeout, Duration::from_secs(10));

    let mut config = fixture.config();
    config["limits"] = serde_json::json!({
        "max_deadline_ms": 2_500,
        "max_upstream_call_ms": 4_000,
        "body_read_timeout_ms": 1_500,
    });
    let checked = Config::load(&fixture.write(&config))
        .unwrap()
        .check()
        .unwrap();
    assert_eq!(checked.deep_path.max_deadline, Duration::from_millis(2_500));
    assert_eq!(
        checked.deep_path.max_upstream_call,
        Duration::from_millis(4_000)
    );
    assert_eq!(
        checked.body_limits.read_timeout,
        Duration::from_millis(1_500)
    );
}

#[test]
fn check_config_accepts_and_validates_upstream_classifier() {
    let fixture = Fixture::new();
    let mut config = fixture.config();
    config["upstream_classifier"] = serde_json::json!({
        "host": "classifier.tatarus.internal",
        "port": 8443,
        "spiffe_id": format!("spiffe://{DOMAIN}/ns/tatarus-system/sa/classifier-model"),
        "pin": config["detector_pin"],
    });
    config["limits"] = serde_json::json!({
        "max_classifier_upstream_call_ms": 2_000,
        "classifier_upstream_margin_ms": 20,
    });
    let output = check_config(&fixture.write(&config));
    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("upstream classifier enabled"), "{stdout}");

    for (field, replacement) in [
        ("model_id", serde_json::json!("another-model")),
        ("tokenizer_id", serde_json::json!("another-tokenizer")),
        ("version", serde_json::json!("another-version")),
        ("uncertain_low_bps", serde_json::json!(3000)),
        ("block_threshold_bps", serde_json::json!(9000)),
    ] {
        let mut changed = config.clone();
        changed["upstream_classifier"]["pin"][field] = replacement;
        let output = check_config(&fixture.write(&changed));
        assert!(!output.status.success(), "accepted a different {field}");
        assert!(stderr(&output).contains("upstream_classifier.pin must match detector_pin"));
    }

    for value in [0, 60_001] {
        config["limits"]["max_classifier_upstream_call_ms"] = serde_json::json!(value);
        let output = check_config(&fixture.write(&config));
        assert!(!output.status.success(), "accepted a limit of {value}");
        assert!(stderr(&output).contains("limits.max_classifier_upstream_call_ms"));
    }
}

#[test]
fn deterministic_only_service_accepts_a_short_listener_timeout() {
    let fixture = Fixture::new();
    let mut config = fixture.config();
    config["limits"] = serde_json::json!({
        "request_timeout_ms": 250,
        "body_read_timeout_ms": 250,
    });
    let checked = Config::load(&fixture.write(&config))
        .unwrap()
        .check()
        .unwrap();
    assert_eq!(
        checked.fast_path_limits.max_upstream_call,
        Duration::from_millis(250)
    );
}
