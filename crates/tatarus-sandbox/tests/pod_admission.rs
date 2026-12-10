//! Admission of a sandbox pod: the reference pod is admitted, and each way
//! of weakening it, one at a time, is refused for the reason that names it
//! (`SBX-007` to `SBX-023`, `SBX-026` to `SBX-029`, `SBX-034`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;

use serde_json::{Value, json};
use tatarus_sandbox::profile::{
    AdmissionRefusal, CallHandlePropagation, CodeKind, CodeOrigin, ImageDigest, ImageEvidence,
    ImageTrust, Isolation, SandboxProfile, ServerFacts, Violation, admit_pod, required_isolation,
};

fn digest(byte: &str) -> String {
    format!("sha256:{}", byte.repeat(32))
}

fn server_image() -> String {
    format!("registry.example/tools/tracker-mcp@{}", digest("aa"))
}

fn shim_image() -> String {
    format!("registry.example/tatarus/shim:v1@{}", digest("bb"))
}

/// Verifies the two images of the reference pod, and nothing else.
struct Verified;

impl ImageTrust for Verified {
    fn evidence(&self, image: &ImageDigest) -> ImageEvidence {
        let known = [digest("aa"), digest("bb")].contains(&image.as_str().to_owned());
        ImageEvidence {
            signature_verified: known,
            provenance_verified: known,
        }
    }
}

struct Evidence(ImageEvidence);

impl ImageTrust for Evidence {
    fn evidence(&self, _: &ImageDigest) -> ImageEvidence {
        self.0
    }
}

fn profile() -> SandboxProfile {
    SandboxProfile {
        kata_runtime_class: Some("kata-qemu".to_owned()),
        gvisor_runtime_class: "gvisor".to_owned(),
        fallback_node_selector: (
            "tatarusgate.io/sandbox-pool".to_owned(),
            "dedicated".to_owned(),
        ),
        namespace: "sandboxes".to_owned(),
        sandbox_label: ("tatarusgate.io/sandbox".to_owned(), "true".to_owned()),
        allowed_labels: ["app".to_owned()].into(),
        egress_resolvers: ["10.96.0.53".parse().unwrap(), "fd00::53".parse().unwrap()].into(),
        shim_container: "tatarus-shim".to_owned(),
        shim_image: ImageDigest::parse(&digest("bb")).unwrap(),
        shim_env: [("TATARUS_GATEWAY_ID".to_owned(), GATEWAY_ID.to_owned())].into(),
        local_profiles: ["profiles/mcp.json".to_owned()].into(),
        tolerated_taints: ["tatarusgate.io/sandbox-pool".to_owned()].into(),
        spiffe_csi_driver: "csi.spiffe.io".to_owned(),
        allowed_annotations: ["tatarusgate.io/registry-entry".to_owned()].into(),
        pod_pids_limit: 256,
    }
}

const GATEWAY_ID: &str = "spiffe://prod.example/ns/gateway/sa/gateway";

/// What the Registry entry of the reference pod's server says.
fn third_party() -> ServerFacts {
    ServerFacts {
        origin: CodeOrigin::ThirdParty,
        code: CodeKind::NativeBinary,
        propagation: CallHandlePropagation::ProxyShim,
        image: ImageDigest::parse(&digest("aa")).unwrap(),
    }
}

fn hardened() -> Value {
    json!({
        "readOnlyRootFilesystem": true,
        "allowPrivilegeEscalation": false,
        "capabilities": {"drop": ["ALL"]},
        "runAsNonRoot": true,
        "runAsUser": 65532,
        "seccompProfile": {"type": "RuntimeDefault"}
    })
}

/// A sandbox pod for a third-party server under `proxy_shim`, with the
/// members an API server adds by default.
fn pod() -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": "tracker-mcp-7d9f",
            "namespace": "sandboxes",
            "uid": "0b0e5f0e-3c1a-4b7e-9d59-2f6f1a2b3c4d",
            "creationTimestamp": "2026-12-10T15:00:00Z",
            "labels": {"tatarusgate.io/sandbox": "true", "app": "tracker-mcp"},
            "annotations": {"tatarusgate.io/registry-entry": "tracker-mcp"},
            "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "tracker-mcp", "uid": "x"}]
        },
        "spec": {
            "runtimeClassName": "kata-qemu",
            "automountServiceAccountToken": false,
            "serviceAccountName": "tracker-mcp",
            "serviceAccount": "tracker-mcp",
            "restartPolicy": "Always",
            "terminationGracePeriodSeconds": 5,
            "schedulerName": "default-scheduler",
            "enableServiceLinks": false,
            "priority": 0,
            "preemptionPolicy": "PreemptLowerPriority",
            "tolerations": [{"key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 300}],
            "dnsPolicy": "None",
            "dnsConfig": {"nameservers": ["fd00::53", "10.96.0.53"], "options": [{"name": "ndots", "value": "1"}]},
            "securityContext": {"runAsNonRoot": true, "fsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
            "volumes": [
                {"name": "tmp", "emptyDir": {"sizeLimit": "64Mi"}},
                {"name": "config", "configMap": {"name": "tracker-mcp"}},
                {"name": "svid", "csi": {"driver": "csi.spiffe.io", "readOnly": true}}
            ],
            "containers": [
                {
                    "name": "server",
                    "image": server_image(),
                    "imagePullPolicy": "IfNotPresent",
                    "command": ["/usr/local/bin/tracker-mcp"],
                    "args": ["--stdio"],
                    "env": [
                        {"name": "HTTPS_PROXY", "value": "http://127.0.0.1:3128"},
                        {"name": "POD_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}}
                    ],
                    "ports": [{"containerPort": 8080, "protocol": "TCP"}],
                    "resources": {"limits": {"cpu": "500m", "memory": "256Mi"}, "requests": {"cpu": "100m", "memory": "64Mi"}},
                    "securityContext": hardened(),
                    "volumeMounts": [
                        {"name": "tmp", "mountPath": "/tmp"},
                        {"name": "config", "mountPath": "/etc/tracker", "readOnly": true}
                    ],
                    "readinessProbe": {"httpGet": {"path": "/healthz", "port": 8080}, "periodSeconds": 5},
                    "terminationMessagePath": "/dev/termination-log",
                    "terminationMessagePolicy": "File"
                },
                {
                    "name": "tatarus-shim",
                    "image": shim_image(),
                    "env": [{"name": "TATARUS_GATEWAY_ID", "value": GATEWAY_ID}],
                    "resources": {"limits": {"cpu": "200m", "memory": "64Mi"}},
                    "securityContext": hardened(),
                    "volumeMounts": [{"name": "svid", "mountPath": "/run/spiffe", "readOnly": true}]
                }
            ]
        }
    })
}

fn admit(
    pod: &Value,
    facts: &ServerFacts,
    profile: &SandboxProfile,
) -> Result<Isolation, Vec<Violation>> {
    admit_pod(pod.to_string().as_bytes(), facts, profile, &Verified)
        .map(|admitted| admitted.isolation())
        .map_err(|AdmissionRefusal { violations }| violations)
}

/// The violations of the reference pod after `change`.
fn broken(change: impl FnOnce(&mut Value)) -> Vec<Violation> {
    let mut pod = pod();
    change(&mut pod);
    admit(&pod, &third_party(), &profile()).expect_err("the changed pod was admitted")
}

fn container_problem(violations: &[Violation], container: &str, text: &str) -> bool {
    violations.iter().any(|violation| {
        matches!(violation, Violation::Container { container: c, problem }
            if c == container && problem.contains(text))
    })
}

fn server(pod: &mut Value) -> &mut Value {
    &mut pod["spec"]["containers"][0]
}

#[test]
fn the_reference_pod_is_admitted_with_its_verified_images() {
    let admitted = admit_pod(
        pod().to_string().as_bytes(),
        &third_party(),
        &profile(),
        &Verified,
    )
    .unwrap();
    assert_eq!(admitted.isolation(), Isolation::Kata);
    let expected: BTreeSet<ImageDigest> = [digest("aa"), digest("bb")]
        .iter()
        .map(|text| ImageDigest::parse(text).unwrap())
        .collect();
    assert_eq!(admitted.images(), &expected);
}

#[test]
fn the_isolation_follows_who_wrote_the_code_and_what_the_cluster_offers() {
    let with_kata = profile();
    let mut without_kata = profile();
    without_kata.kata_runtime_class = None;
    let facts = |origin, code| ServerFacts {
        origin,
        code,
        propagation: CallHandlePropagation::ProxyShim,
        image: ImageDigest::parse(&digest("aa")).unwrap(),
    };
    use CodeKind::{Interpreted, NativeBinary};
    use CodeOrigin::{FirstParty, ThirdParty};
    for (origin, code, profile, expected) in [
        (ThirdParty, NativeBinary, &with_kata, Ok(Isolation::Kata)),
        (ThirdParty, Interpreted, &with_kata, Ok(Isolation::Kata)),
        (FirstParty, NativeBinary, &with_kata, Ok(Isolation::Gvisor)),
        (
            FirstParty,
            Interpreted,
            &without_kata,
            Ok(Isolation::Gvisor),
        ),
        (
            ThirdParty,
            Interpreted,
            &without_kata,
            Ok(Isolation::GvisorFallback),
        ),
        (
            ThirdParty,
            NativeBinary,
            &without_kata,
            Err(Violation::NativeCodeNeedsKata),
        ),
    ] {
        assert_eq!(required_isolation(&facts(origin, code), profile), expected);
    }
    // The refusal reaches admission: no pod makes third-party native code
    // acceptable without a Kata pool.
    assert_eq!(
        admit(&pod(), &third_party(), &without_kata),
        Err(vec![Violation::NativeCodeNeedsKata])
    );
}

#[test]
fn the_pod_must_name_the_runtime_class_its_code_needs() {
    for class in [json!("gvisor"), json!("runc"), Value::Null] {
        let violations = broken(|pod| pod["spec"]["runtimeClassName"] = class.clone());
        assert!(
            matches!(&violations[..], [Violation::WrongRuntimeClass { expected, .. }] if expected == "kata-qemu"),
            "{class}: {violations:?}"
        );
    }
    // First-party code runs under gVisor, and a Kata pod is not what was asked.
    let first_party = ServerFacts {
        origin: CodeOrigin::FirstParty,
        ..third_party()
    };
    assert!(admit(&pod(), &first_party, &profile()).is_err());
    let mut gvisor = pod();
    gvisor["spec"]["runtimeClassName"] = json!("gvisor");
    assert_eq!(
        admit(&gvisor, &first_party, &profile()),
        Ok(Isolation::Gvisor)
    );
}

#[test]
fn the_fallback_profile_needs_user_namespaces_apparmor_and_the_dedicated_nodes() {
    let mut profile = profile();
    profile.kata_runtime_class = None;
    let facts = ServerFacts {
        code: CodeKind::Interpreted,
        ..third_party()
    };
    let mut fallback = pod();
    fallback["spec"]["runtimeClassName"] = json!("gvisor");
    let bare = admit(&fallback, &facts, &profile).unwrap_err();
    assert!(bare.contains(&Violation::NoUserNamespace));
    assert!(bare.contains(&Violation::NotOnDedicatedNodes));
    assert!(container_problem(&bare, "server", "AppArmor"));
    assert!(container_problem(&bare, "tatarus-shim", "AppArmor"));
    assert_eq!(bare.len(), 4);

    fallback["spec"]["hostUsers"] = json!(false);
    fallback["spec"]["nodeSelector"] = json!({"tatarusgate.io/sandbox-pool": "dedicated"});
    fallback["spec"]["securityContext"]["appArmorProfile"] = json!({"type": "RuntimeDefault"});
    assert_eq!(
        admit(&fallback, &facts, &profile),
        Ok(Isolation::GvisorFallback)
    );

    // Each of the three, taken away again.
    let mut shared_users = fallback.clone();
    shared_users["spec"]["hostUsers"] = json!(true);
    assert_eq!(
        admit(&shared_users, &facts, &profile),
        Err(vec![Violation::NoUserNamespace])
    );
    let mut other_nodes = fallback.clone();
    other_nodes["spec"]["nodeSelector"] = json!({"tatarusgate.io/sandbox-pool": "general"});
    assert_eq!(
        admit(&other_nodes, &facts, &profile),
        Err(vec![Violation::NotOnDedicatedNodes])
    );
    let mut unconfined = fallback;
    unconfined["spec"]["containers"][0]["securityContext"]["appArmorProfile"] =
        json!({"type": "Unconfined"});
    let violations = admit(&unconfined, &facts, &profile).unwrap_err();
    assert!(container_problem(&violations, "server", "AppArmor") && violations.len() == 1);
}

#[test]
fn pod_level_escapes_are_each_refused_by_name() {
    let cases: Vec<(&str, Value, Violation)> = vec![
        (
            "automountServiceAccountToken",
            json!(true),
            Violation::ServiceAccountToken,
        ),
        (
            "automountServiceAccountToken",
            Value::Null,
            Violation::ServiceAccountToken,
        ),
        (
            "hostNetwork",
            json!(true),
            Violation::SharedNamespace("hostNetwork"),
        ),
        (
            "hostPID",
            json!(true),
            Violation::SharedNamespace("hostPID"),
        ),
        (
            "hostIPC",
            json!(true),
            Violation::SharedNamespace("hostIPC"),
        ),
        (
            "shareProcessNamespace",
            json!(true),
            Violation::SharedNamespace("shareProcessNamespace"),
        ),
        ("nodeName", json!("node-7"), Violation::NodeNamed),
        ("os", json!({"name": "windows"}), Violation::NotLinux),
        ("dnsPolicy", json!("ClusterFirst"), Violation::Dns),
        ("dnsPolicy", Value::Null, Violation::Dns),
        ("dnsConfig", Value::Null, Violation::Dns),
        (
            "dnsConfig",
            json!({"nameservers": ["10.96.0.53"]}),
            Violation::Dns,
        ),
        (
            "dnsConfig",
            json!({"nameservers": ["10.96.0.53", "fd00::53", "10.96.0.10"]}),
            Violation::Dns,
        ),
        (
            "dnsConfig",
            json!({"nameservers": ["10.96.0.53", "fd00::53", "cluster.local"]}),
            Violation::Dns,
        ),
        (
            "initContainers",
            json!([{"name": "setup", "image": "busybox"}]),
            Violation::ExtraContainers("init containers"),
        ),
        (
            "ephemeralContainers",
            json!([{"name": "debug", "image": "busybox"}]),
            Violation::ExtraContainers("ephemeral containers"),
        ),
    ];
    for (member, value, expected) in cases {
        let violations = broken(|pod| {
            if value.is_null() {
                pod["spec"].as_object_mut().unwrap().remove(member);
            } else {
                pod["spec"][member] = value.clone();
            }
        });
        assert_eq!(violations, vec![expected], "{member} = {value}");
    }
    let sysctls = broken(|pod| {
        pod["spec"]["securityContext"]["sysctls"] =
            json!([{"name": "kernel.shm_rmid_forced", "value": "0"}]);
    });
    assert_eq!(sysctls, vec![Violation::PodSecurityContext("sysctls")]);
    // The benign spellings of the same members are not violations.
    let mut benign = pod();
    benign["spec"]["hostNetwork"] = json!(false);
    benign["spec"]["os"] = json!({"name": "linux"});
    benign["spec"]["nodeName"] = json!("");
    assert_eq!(
        admit(&benign, &third_party(), &profile()),
        Ok(Isolation::Kata)
    );
}

#[test]
fn a_field_a_sandbox_pod_may_not_have_is_refused_whatever_it_holds() {
    // None of these is named by a rule. They are refused because they are
    // not on the list, which is the point of the list.
    let spec_fields = [
        (
            "hostAliases",
            json!([{"ip": "10.0.0.1", "hostnames": ["api.tracker.example"]}]),
        ),
        ("resourceClaims", json!([{"name": "gpu"}])),
        ("securityContextDeny", json!(false)),
        ("aFieldKubernetesAddsNextYear", json!(true)),
    ];
    for (member, value) in spec_fields {
        let violations = broken(|pod| pod["spec"][member] = value.clone());
        assert!(
            matches!(&violations[..], [Violation::Unreadable(text)] if text.contains(member)),
            "{member}: {violations:?}"
        );
    }
    let container_fields = [
        (
            "volumeDevices",
            json!([{"name": "disk", "devicePath": "/dev/xvda"}]),
        ),
        ("restartPolicy", json!("Always")),
    ];
    for (member, value) in container_fields {
        let violations = broken(|pod| server(pod)[member] = value.clone());
        assert!(
            matches!(&violations[..], [Violation::Unreadable(text)] if text.contains(member)),
            "{member}: {violations:?}"
        );
    }
    let nested = [
        broken(|pod| pod["spec"]["securityContext"]["seLinuxOptions"] = json!({"type": "spc_t"})),
        broken(|pod| {
            pod["spec"]["securityContext"]["windowsOptions"] = json!({"hostProcess": true})
        }),
        broken(|pod| server(pod)["securityContext"]["seLinuxOptions"] = json!({"type": "spc_t"})),
        broken(|pod| server(pod)["volumeMounts"][0]["subPathExpr"] = json!("$(POD_NAME)")),
        broken(|pod| {
            pod["spec"]["volumes"][0] =
                json!({"name": "tmp", "persistentVolumeClaim": {"claimName": "data"}})
        }),
        broken(|pod| {
            pod["spec"]["volumes"][2]["csi"]["volumeAttributes"] =
                json!({"secretProviderClass": "vault"})
        }),
        broken(|pod| {
            server(pod)["securityContext"]["capabilities"]["bounding"] = json!(["SYS_ADMIN"])
        }),
    ];
    for violations in nested {
        assert!(
            matches!(&violations[..], [Violation::Unreadable(_)]),
            "{violations:?}"
        );
    }
}

#[test]
fn an_object_that_is_not_one_strict_pod_document_is_refused() {
    let profile = profile();
    let refuse = |bytes: &[u8]| {
        admit_pod(bytes, &third_party(), &profile, &Verified)
            .unwrap_err()
            .violations
    };
    assert!(matches!(&refuse(b"")[..], [Violation::Unreadable(_)]));
    assert!(matches!(&refuse(b"[]")[..], [Violation::Unreadable(_)]));
    let mut deployment = pod();
    deployment["kind"] = json!("Deployment");
    assert!(matches!(
        &refuse(deployment.to_string().as_bytes())[..],
        [Violation::Unreadable(_)]
    ));
    let mut beta = pod();
    beta["apiVersion"] = json!("v1beta1");
    assert!(matches!(
        &refuse(beta.to_string().as_bytes())[..],
        [Violation::Unreadable(_)]
    ));
    // A repeated member: one reader would see `false`, another `true`.
    let text = pod().to_string().replacen(
        "\"automountServiceAccountToken\":false",
        "\"automountServiceAccountToken\":false,\"automountServiceAccountToken\":true",
        1,
    );
    assert_ne!(text, pod().to_string());
    assert!(matches!(
        &refuse(text.as_bytes())[..],
        [Violation::Unreadable(_)]
    ));
}

#[test]
fn the_pod_must_carry_the_sandbox_label_and_only_listed_annotations() {
    let unlabelled = broken(|pod| {
        pod["metadata"]["labels"]
            .as_object_mut()
            .unwrap()
            .remove("tatarusgate.io/sandbox");
    });
    assert_eq!(unlabelled, vec![Violation::MissingSandboxLabel]);
    let mislabelled =
        broken(|pod| pod["metadata"]["labels"]["tatarusgate.io/sandbox"] = json!("false"));
    assert_eq!(mislabelled, vec![Violation::MissingSandboxLabel]);
    for key in [
        "io.katacontainers.config.hypervisor.kernel_params",
        "dev.gvisor.spec.mount.data.share",
        "container.apparmor.security.beta.kubernetes.io/server",
        "io.kubernetes.cri-o.Devices",
    ] {
        let violations = broken(|pod| pod["metadata"]["annotations"][key] = json!("x"));
        assert_eq!(violations, vec![Violation::Annotation(key.to_owned())]);
    }
}

#[test]
fn a_volume_that_can_carry_a_credential_or_reach_the_node_is_refused() {
    let volume = |violations: &[Violation], name: &str, text: &str| matches!(violations, [Violation::Volume { volume, problem }] if volume == name && problem.contains(text));
    let cases = [
        (
            json!({"name": "creds", "secret": {"secretName": "api-key"}}),
            "credential",
        ),
        (
            json!({"name": "creds", "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}}),
            "service-account token",
        ),
        (
            json!({"name": "creds", "hostPath": {"path": "/var/run/docker.sock"}}),
            "node",
        ),
        (json!({"name": "creds", "emptyDir": {}}), "size limit"),
        (
            json!({"name": "creds", "emptyDir": {"sizeLimit": "0"}}),
            "size limit",
        ),
        (
            json!({"name": "creds", "csi": {"driver": "secrets-store.csi.k8s.io", "readOnly": true}}),
            "SVID",
        ),
        (
            json!({"name": "creds", "csi": {"driver": "csi.spiffe.io"}}),
            "read-only",
        ),
        (
            json!({"name": "creds", "csi": {"driver": "csi.spiffe.io", "readOnly": false}}),
            "read-only",
        ),
        (json!({"name": "creds"}), "exactly one source"),
        (
            json!({"name": "creds", "emptyDir": {"sizeLimit": "1Mi"}, "hostPath": {"path": "/"}}),
            "exactly one source",
        ),
    ];
    for (added, text) in cases {
        let violations = broken(|pod| {
            pod["spec"]["volumes"]
                .as_array_mut()
                .unwrap()
                .push(added.clone())
        });
        assert!(
            volume(&violations, "creds", text),
            "{added}: {violations:?}"
        );
    }
    let duplicate = broken(|pod| {
        pod["spec"]["volumes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": "tmp", "emptyDir": {"sizeLimit": "1Mi"}}));
    });
    assert!(volume(&duplicate, "tmp", "share a name"));
}

#[test]
fn every_container_must_be_hardened_and_each_gap_is_named() {
    type Change = fn(&mut Value);
    let cases: Vec<(Change, &str)> = vec![
        (
            |c| c["securityContext"]["readOnlyRootFilesystem"] = json!(false),
            "root filesystem",
        ),
        (
            |c| {
                c["securityContext"]
                    .as_object_mut()
                    .unwrap()
                    .remove("readOnlyRootFilesystem");
            },
            "root filesystem",
        ),
        (
            |c| c["securityContext"]["allowPrivilegeEscalation"] = json!(true),
            "privilege escalation",
        ),
        (
            |c| {
                c["securityContext"]
                    .as_object_mut()
                    .unwrap()
                    .remove("allowPrivilegeEscalation");
            },
            "privilege escalation",
        ),
        (
            |c| c["securityContext"]["privileged"] = json!(true),
            "privileged",
        ),
        (
            |c| c["securityContext"]["capabilities"] = json!({"drop": ["NET_RAW"]}),
            "not all dropped",
        ),
        (
            |c| c["securityContext"]["capabilities"] = json!({"drop": ["all"]}),
            "not all dropped",
        ),
        (
            |c| {
                c["securityContext"]
                    .as_object_mut()
                    .unwrap()
                    .remove("capabilities");
            },
            "not all dropped",
        ),
        (
            |c| {
                c["securityContext"]["capabilities"] =
                    json!({"drop": ["ALL"], "add": ["NET_BIND_SERVICE"]})
            },
            "capability is added",
        ),
        (
            |c| c["securityContext"]["runAsNonRoot"] = json!(false),
            "run as root",
        ),
        (
            |c| c["securityContext"]["runAsUser"] = json!(0),
            "run as root",
        ),
        (
            |c| c["securityContext"]["seccompProfile"] = json!({"type": "Unconfined"}),
            "seccomp",
        ),
        (
            |c| c["securityContext"]["seccompProfile"] = json!({"type": "Localhost"}),
            "seccomp",
        ),
        (
            |c| c["securityContext"]["seccompProfile"] = json!({"type": "SomethingNew"}),
            "seccomp",
        ),
        (
            |c| c["securityContext"]["appArmorProfile"] = json!({"type": "Unconfined"}),
            "AppArmor",
        ),
        (
            |c| c["securityContext"]["procMount"] = json!("Unmasked"),
            "proc mount",
        ),
        (
            |c| {
                c["resources"]["limits"]
                    .as_object_mut()
                    .unwrap()
                    .remove("cpu");
            },
            "CPU limit",
        ),
        (
            |c| {
                c["resources"]["limits"]
                    .as_object_mut()
                    .unwrap()
                    .remove("memory");
            },
            "memory limit",
        ),
        (
            |c| c["resources"]["limits"]["memory"] = json!("0"),
            "memory limit",
        ),
        (
            |c| c["resources"]["limits"]["cpu"] = json!("lots"),
            "CPU limit",
        ),
        (
            |c| c["env"] = json!([{"name": "API_KEY", "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}}]),
            "secret",
        ),
        (
            |c| c["envFrom"] = json!([{"secretRef": {"name": "s"}}]),
            "secret",
        ),
        (
            |c| c["ports"] = json!([{"containerPort": 8080, "hostPort": 8080}]),
            "bound on the host",
        ),
        (|c| c["stdin"] = json!(true), "attached"),
        (|c| c["tty"] = json!(true), "attached"),
        (
            |c| c["livenessProbe"] = json!({"httpGet": {"host": "169.254.169.254", "path": "/latest/meta-data", "port": 80}}),
            "names a host",
        ),
        (
            |c| {
                c["lifecycle"] = json!({"preStop": {"tcpSocket": {"host": "10.0.0.1", "port": 22}}})
            },
            "names a host",
        ),
        (
            |c| {
                c["volumeMounts"] = json!([{"name": "tmp", "mountPath": "/tmp", "mountPropagation": "Bidirectional"}])
            },
            "propagates",
        ),
        (
            |c| c["volumeMounts"] = json!([{"name": "nowhere", "mountPath": "/x"}]),
            "no admitted volume",
        ),
        (
            |c| c["volumeMounts"] = json!([{"name": "config", "mountPath": "/etc/tracker"}]),
            "mounted writable",
        ),
        (
            |c| c["image"] = json!("registry.example/tools/tracker-mcp:latest"),
            "pinned by digest",
        ),
        (
            |c| {
                c["image"] = json!(format!(
                    "registry.example/tools/tracker-mcp@sha256:{}",
                    "AA".repeat(32)
                ))
            },
            "pinned by digest",
        ),
        (
            |c| c["image"] = json!(format!("@sha256:{}", "aa".repeat(32))),
            "pinned by digest",
        ),
    ];
    for (index, (change, text)) in cases.into_iter().enumerate() {
        for (position, name) in [(0, "server"), (1, "tatarus-shim")] {
            let violations = broken(|pod| change(&mut pod["spec"]["containers"][position]));
            // On the server each gap is the only violation. The shim is held
            // to more (its environment and its mounts are the profile's), so
            // a change there can break one of those rules as well.
            let about_this_container = violations
                .iter()
                .all(|v| matches!(v, Violation::Container { container, .. } if container == name));
            assert!(
                container_problem(&violations, name, text)
                    && about_this_container
                    && (violations.len() == 1 || position == 1),
                "case {index} on {name}: {violations:?}"
            );
        }
    }
    // The benign forms pass: an explicit `false`, the default proc mount, a
    // local seccomp profile that is named, a host port of zero.
    let mut benign = pod();
    let server = server(&mut benign);
    server["securityContext"]["privileged"] = json!(false);
    server["securityContext"]["procMount"] = json!("Default");
    server["securityContext"]["seccompProfile"] =
        json!({"type": "Localhost", "localhostProfile": "profiles/mcp.json"});
    server["securityContext"]["capabilities"]["add"] = json!([]);
    server["ports"][0]["hostPort"] = json!(0);
    server["stdin"] = json!(false);
    assert_eq!(
        admit(&benign, &third_party(), &profile()),
        Ok(Isolation::Kata)
    );
}

#[test]
fn hardening_set_only_at_the_pod_level_counts_and_the_container_level_overrides_it() {
    let mut inherited = pod();
    for index in 0..2 {
        let context = inherited["spec"]["containers"][index]["securityContext"]
            .as_object_mut()
            .unwrap();
        context.remove("runAsNonRoot");
        context.remove("runAsUser");
        context.remove("seccompProfile");
    }
    assert_eq!(
        admit(&inherited, &third_party(), &profile()),
        Ok(Isolation::Kata)
    );
    // Said nowhere, it is not assumed: the image may name root as its user.
    let mut unsaid = inherited.clone();
    unsaid["spec"]["securityContext"]
        .as_object_mut()
        .unwrap()
        .remove("runAsNonRoot");
    let violations = admit(&unsaid, &third_party(), &profile()).unwrap_err();
    assert!(container_problem(&violations, "server", "run as root"));
    assert!(container_problem(
        &violations,
        "tatarus-shim",
        "run as root"
    ));
    // The pod says non-root; one container says otherwise.
    let overridden = broken(|pod| server(pod)["securityContext"]["runAsNonRoot"] = json!(false));
    assert!(container_problem(&overridden, "server", "run as root"));
    // The pod says root by number; a container that does not say runs as it.
    let mut by_number = inherited.clone();
    by_number["spec"]["securityContext"]["runAsUser"] = json!(0);
    let violations = admit(&by_number, &third_party(), &profile()).unwrap_err();
    assert!(container_problem(&violations, "server", "run as root"));
    assert!(container_problem(
        &violations,
        "tatarus-shim",
        "run as root"
    ));
    // Neither level confines with seccomp.
    let mut unconfined = inherited;
    unconfined["spec"]["securityContext"]
        .as_object_mut()
        .unwrap()
        .remove("seccompProfile");
    let violations = admit(&unconfined, &third_party(), &profile()).unwrap_err();
    assert!(container_problem(&violations, "server", "seccomp"));
    assert!(container_problem(&violations, "tatarus-shim", "seccomp"));
}

#[test]
fn an_image_needs_both_a_verified_signature_and_verified_provenance() {
    let profile = profile();
    let pod = pod().to_string();
    let run = |signature_verified, provenance_verified| {
        admit_pod(
            pod.as_bytes(),
            &third_party(),
            &profile,
            &Evidence(ImageEvidence {
                signature_verified,
                provenance_verified,
            }),
        )
    };
    assert!(run(true, true).is_ok());
    let unsigned = run(false, true).unwrap_err().violations;
    assert!(container_problem(&unsigned, "server", "signature") && unsigned.len() == 2);
    let unproven = run(true, false).unwrap_err().violations;
    assert!(container_problem(&unproven, "server", "provenance") && unproven.len() == 2);
    assert_eq!(run(false, false).unwrap_err().violations.len(), 4);
    // An image the verifier has never seen is refused the same way.
    let unknown = broken(|pod| {
        server(pod)["image"] = json!(format!("registry.example/tools/other@{}", digest("cc")));
    });
    assert!(container_problem(&unknown, "server", "signature"));
    assert!(container_problem(&unknown, "server", "provenance"));
    assert!(container_problem(&unknown, "server", "Registry entry pins"));
    assert_eq!(unknown.len(), 3);
}

#[test]
fn under_proxy_shim_the_pod_is_one_server_and_the_profiles_shim() {
    let no_shim = broken(|pod| {
        pod["spec"]["containers"].as_array_mut().unwrap().pop();
    });
    assert_eq!(
        no_shim,
        vec![Violation::Containers(
            "proxy_shim needs the profile's shim container"
        )]
    );
    let two_servers = broken(|pod| {
        let mut second = pod["spec"]["containers"][0].clone();
        second["name"] = json!("second");
        pod["spec"]["containers"]
            .as_array_mut()
            .unwrap()
            .push(second);
    });
    assert_eq!(
        two_servers,
        vec![Violation::Containers(
            "a sandbox pod runs exactly one server"
        )]
    );
    let no_server = broken(|pod| {
        pod["spec"]["containers"].as_array_mut().unwrap().remove(0);
    });
    assert_eq!(
        no_server,
        vec![Violation::Containers(
            "a sandbox pod runs exactly one server"
        )]
    );
    let empty = broken(|pod| pod["spec"]["containers"] = json!([]));
    assert!(empty.contains(&Violation::Containers("the pod has no container")));
    // A container that takes the shim's name must run the shim's image.
    let impostor = broken(|pod| pod["spec"]["containers"][1]["image"] = json!(server_image()));
    assert!(container_problem(&impostor, "tatarus-shim", "shim image") && impostor.len() == 1);
    let twins = broken(|pod| {
        let shim = pod["spec"]["containers"][1].clone();
        pod["spec"]["containers"].as_array_mut().unwrap().push(shim);
    });
    assert!(twins.contains(&Violation::Containers(
        "two containers share the shim's name"
    )));
    assert!(container_problem(&twins, "tatarus-shim", "share this name"));
}

#[test]
fn under_proxy_shim_only_the_shim_holds_the_pods_identity() {
    let leaked = broken(|pod| {
        server(pod)["volumeMounts"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": "svid", "mountPath": "/run/spiffe", "readOnly": true}));
    });
    assert!(
        container_problem(&leaked, "server", "only the shim mounts the SVID") && leaked.len() == 1
    );
    let writable = broken(|pod| {
        pod["spec"]["containers"][1]["volumeMounts"][0]["readOnly"] = json!(false);
    });
    assert!(container_problem(
        &writable,
        "tatarus-shim",
        "SVID volume is mounted writable"
    ));
    // A server that attaches its own handles needs its identity, and no shim.
    let native = ServerFacts {
        propagation: CallHandlePropagation::Native,
        ..third_party()
    };
    let mut pod = pod();
    pod["spec"]["containers"].as_array_mut().unwrap().pop();
    server(&mut pod)["volumeMounts"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "svid", "mountPath": "/run/spiffe", "readOnly": true}));
    assert_eq!(admit(&pod, &native, &profile()), Ok(Isolation::Kata));
    assert_eq!(
        CallHandlePropagation::default(),
        CallHandlePropagation::ProxyShim
    );
}

#[test]
fn nothing_is_admitted_under_a_profile_that_is_not_filled_in() {
    type Change = fn(&mut SandboxProfile);
    let faults: Vec<Change> = vec![
        |p| p.gvisor_runtime_class.clear(),
        |p| p.kata_runtime_class = Some(String::new()),
        |p| p.kata_runtime_class = Some("gvisor".to_owned()),
        |p| p.fallback_node_selector.0.clear(),
        |p| p.sandbox_label.0.clear(),
        |p| p.egress_resolvers.clear(),
        |p| p.shim_container.clear(),
        |p| p.spiffe_csi_driver.clear(),
        |p| p.pod_pids_limit = 0,
    ];
    for (index, fault) in faults.into_iter().enumerate() {
        let mut profile = profile();
        fault(&mut profile);
        let violations = admit(&pod(), &third_party(), &profile).unwrap_err();
        assert!(
            matches!(&violations[..], [Violation::Profile(_)]),
            "fault {index}: {violations:?}"
        );
    }
}

#[test]
fn every_violation_of_a_pod_is_reported_together() {
    let violations = broken(|pod| {
        pod["spec"]["hostNetwork"] = json!(true);
        pod["spec"]["automountServiceAccountToken"] = json!(true);
        server(pod)["securityContext"]["privileged"] = json!(true);
        pod["spec"]["volumes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": "sock", "hostPath": {"path": "/run"}}));
    });
    assert_eq!(violations.len(), 4, "{violations:?}");
    let refusal = AdmissionRefusal { violations };
    assert!(refusal.to_string().contains("4 violation"));
}

#[test]
fn an_image_digest_is_sha256_and_sixty_four_lowercase_hex_characters() {
    assert!(ImageDigest::parse(&digest("0f")).is_some());
    for text in [
        String::new(),
        "sha256:".to_owned(),
        format!("sha256:{}", "a".repeat(63)),
        format!("sha256:{}", "a".repeat(65)),
        format!("sha256:{}", "g".repeat(64)),
        format!("sha512:{}", "a".repeat(64)),
        format!("SHA256:{}", "a".repeat(64)),
        "a".repeat(64),
    ] {
        assert!(ImageDigest::parse(&text).is_none(), "{text}");
    }
    assert_eq!(
        ImageDigest::of_reference(&shim_image()).unwrap().as_str(),
        digest("bb")
    );
    assert!(ImageDigest::of_reference("registry.example/image:v1").is_none());
    assert!(ImageDigest::of_reference(&digest("aa")).is_none());
}

fn shim(pod: &mut Value) -> &mut Value {
    &mut pod["spec"]["containers"][1]
}

#[test]
fn the_pod_cannot_reconfigure_the_shim_or_put_a_file_in_front_of_it() {
    // The shim holds the pod's identity and sees every inbound credential.
    // The server shares the pod with it, so anything the pod's author can
    // set on the shim container is a way for the server's code to run there.
    type Change = Box<dyn Fn(&mut Value)>;
    let changes: Vec<(&str, Change)> = vec![
        ("command", Box::new(|c| c["command"] = json!(["/tmp/x"]))),
        (
            "command",
            Box::new(|c| c["args"] = json!(["--gateway", "spiffe://evil.example/x"])),
        ),
        ("command", Box::new(|c| c["workingDir"] = json!("/tmp"))),
        // A second variable, a changed value, a missing one, a value the
        // kubelet fills in, and a whole map of them.
        (
            "environment",
            Box::new(|c| {
                c["env"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"name": "LD_PRELOAD", "value": "/tmp/x.so"}));
            }),
        ),
        (
            "environment",
            Box::new(|c| c["env"][0]["value"] = json!("spiffe://evil.example/gateway")),
        ),
        ("environment", Box::new(|c| c["env"] = json!([]))),
        (
            "environment",
            Box::new(|c| {
                c["env"][0] = json!({"name": "TATARUS_GATEWAY_ID", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}});
            }),
        ),
        (
            "environment",
            Box::new(|c| {
                c["env"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"name": "TATARUS_GATEWAY_ID", "value": GATEWAY_ID}));
            }),
        ),
        (
            "environment",
            Box::new(|c| {
                // Both a value and a source: the API server refuses it, and so
                // does this check, whatever the value is.
                c["env"][0] = json!({
                    "name": "TATARUS_GATEWAY_ID",
                    "value": GATEWAY_ID,
                    "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}},
                });
            }),
        ),
        (
            "environment",
            Box::new(|c| c["envFrom"] = json!([{"configMapRef": {"name": "tracker-mcp"}}])),
        ),
        (
            "hook or a probe",
            Box::new(|c| c["lifecycle"] = json!({"postStart": {"exec": {"command": ["/bin/sh"]}}})),
        ),
        (
            "hook or a probe",
            Box::new(|c| c["lifecycle"] = json!({"preStop": {"sleep": {"seconds": 1}}})),
        ),
        (
            "hook or a probe",
            Box::new(|c| c["livenessProbe"] = json!({"exec": {"command": ["/tmp/x"]}})),
        ),
        // The scratch volume the server writes to, and the server's config.
        (
            "volume other than its SVID",
            Box::new(|c| {
                c["volumeMounts"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"name": "tmp", "mountPath": "/usr/local/bin"}));
            }),
        ),
        (
            "volume other than its SVID",
            Box::new(|c| {
                c["volumeMounts"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"name": "config", "mountPath": "/etc/shim", "readOnly": true}));
            }),
        ),
    ];
    for (index, (text, change)) in changes.iter().enumerate() {
        let violations = broken(|pod| change(shim(pod)));
        assert!(
            container_problem(&violations, "tatarus-shim", text) && violations.len() == 1,
            "case {index}: {violations:?}"
        );
    }
    // None of this is a rule for the server, which is the untrusted half.
    let mut pod = pod();
    server(&mut pod)["workingDir"] = json!("/tmp");
    server(&mut pod)["livenessProbe"] = json!({"exec": {"command": ["/bin/true"]}});
    assert_eq!(admit(&pod, &third_party(), &profile()), Ok(Isolation::Kata));
    // A probe the kubelet makes over the network is still fine on the shim.
    let mut probed = self::pod();
    shim(&mut probed)["readinessProbe"] = json!({"httpGet": {"path": "/healthz", "port": 8443}});
    assert_eq!(
        admit(&probed, &third_party(), &profile()),
        Ok(Isolation::Kata)
    );
    // A shim with nothing to configure has no environment at all.
    let mut bare_profile = profile();
    bare_profile.shim_env.clear();
    let mut bare = self::pod();
    shim(&mut bare).as_object_mut().unwrap().remove("env");
    assert_eq!(
        admit(&bare, &third_party(), &bare_profile),
        Ok(Isolation::Kata)
    );
    assert!(admit(&self::pod(), &third_party(), &bare_profile).is_err());
}

#[test]
fn the_server_runs_the_image_its_registry_entry_pins() {
    // The isolation was chosen from what the entry says about this code. A
    // verified image of some other code is not that code.
    let other = ServerFacts {
        image: ImageDigest::parse(&digest("bb")).unwrap(),
        ..third_party()
    };
    let violations = admit(&pod(), &other, &profile()).unwrap_err();
    assert_eq!(violations.len(), 1);
    assert!(container_problem(
        &violations,
        "server",
        "Registry entry pins"
    ));
    // The usual way round: a first-party entry, and a pod that runs a
    // third-party image under the lighter isolation the entry earns.
    let first_party = ServerFacts {
        origin: CodeOrigin::FirstParty,
        image: ImageDigest::parse(&digest("cc")).unwrap(),
        ..third_party()
    };
    let mut pod = pod();
    pod["spec"]["runtimeClassName"] = json!("gvisor");
    let violations = admit(&pod, &first_party, &profile()).unwrap_err();
    assert!(container_problem(
        &violations,
        "server",
        "Registry entry pins"
    ));
}

#[test]
fn the_pod_is_in_the_sandbox_namespace_and_carries_only_listed_labels() {
    for namespace in [
        json!("default"),
        json!("kube-system"),
        json!(""),
        Value::Null,
    ] {
        let violations = broken(|pod| pod["metadata"]["namespace"] = namespace.clone());
        assert_eq!(violations, vec![Violation::WrongNamespace], "{namespace}");
    }
    let violations = broken(|pod| {
        pod["metadata"].as_object_mut().unwrap().remove("namespace");
    });
    assert_eq!(violations, vec![Violation::WrongNamespace]);
    // A label another server's Service or an allowing policy selects on.
    let violations = broken(|pod| pod["metadata"]["labels"]["role"] = json!("payments-api"));
    assert_eq!(violations, vec![Violation::Label("role".to_owned())]);
    // The sandbox label itself needs no listing.
    let mut bare = profile();
    bare.allowed_labels.clear();
    let mut pod = pod();
    pod["metadata"]["labels"]
        .as_object_mut()
        .unwrap()
        .remove("app");
    assert_eq!(admit(&pod, &third_party(), &bare), Ok(Isolation::Kata));
    let mut unnamed = profile();
    unnamed.namespace.clear();
    assert!(matches!(
        admit(&self::pod(), &third_party(), &unnamed).unwrap_err()[..],
        [Violation::Profile(_)]
    ));
}

#[test]
fn a_local_profile_confines_only_if_the_deployment_lists_it() {
    // A profile that only logs is also a profile on the node.
    for member in ["seccompProfile", "appArmorProfile"] {
        let violations = broken(|pod| {
            server(pod)["securityContext"][member] =
                json!({"type": "Localhost", "localhostProfile": "profiles/audit-only.json"});
        });
        assert_eq!(violations.len(), 1, "{member}: {violations:?}");
        assert!(
            container_problem(&violations, "server", "confines"),
            "{member}"
        );
        let mut listed = pod();
        server(&mut listed)["securityContext"][member] =
            json!({"type": "Localhost", "localhostProfile": "profiles/mcp.json"});
        assert_eq!(
            admit(&listed, &third_party(), &profile()),
            Ok(Isolation::Kata)
        );
    }
}

#[test]
fn a_container_asks_for_cpu_memory_and_storage_and_nothing_else() {
    for (section, name) in [
        ("limits", "nvidia.com/gpu"),
        ("limits", "hugepages-2Mi"),
        ("requests", "example.com/device"),
    ] {
        let violations = broken(|pod| server(pod)["resources"][section][name] = json!("1"));
        assert_eq!(violations.len(), 1, "{name}: {violations:?}");
        assert!(container_problem(
            &violations,
            "server",
            "resource other than"
        ));
    }
    let mut pod = pod();
    server(&mut pod)["resources"]["limits"]["ephemeral-storage"] = json!("1Gi");
    server(&mut pod)["resources"]["requests"]["ephemeral-storage"] = json!("64Mi");
    assert_eq!(admit(&pod, &third_party(), &profile()), Ok(Isolation::Kata));
}

#[test]
fn a_mount_does_not_use_a_sub_path() {
    let violations = broken(|pod| server(pod)["volumeMounts"][0]["subPath"] = json!("link"));
    assert_eq!(violations.len(), 1);
    assert!(container_problem(&violations, "server", "sub-path"));
    let mut pod = pod();
    server(&mut pod)["volumeMounts"][0]["subPath"] = json!("");
    assert_eq!(admit(&pod, &third_party(), &profile()), Ok(Isolation::Kata));
}

#[test]
fn nothing_in_the_pod_runs_in_the_root_group() {
    let violations = broken(|pod| server(pod)["securityContext"]["runAsGroup"] = json!(0));
    assert_eq!(violations.len(), 1);
    assert!(container_problem(&violations, "server", "root group"));
    for (member, value) in [
        ("runAsGroup", json!(0)),
        ("fsGroup", json!(0)),
        ("supplementalGroups", json!([65532, 0])),
    ] {
        let violations = broken(|pod| pod["spec"]["securityContext"][member] = value.clone());
        assert_eq!(
            violations,
            vec![Violation::PodSecurityContext("the root group")],
            "{member}"
        );
    }
    let mut pod = pod();
    pod["spec"]["securityContext"]["runAsGroup"] = json!(65532);
    pod["spec"]["securityContext"]["supplementalGroups"] = json!([65532, 2000]);
    server(&mut pod)["securityContext"]["runAsGroup"] = json!(65532);
    assert_eq!(admit(&pod, &third_party(), &profile()), Ok(Isolation::Kata));
}

#[test]
fn the_pod_does_not_schedule_itself_onto_nodes_a_sandbox_may_not_use() {
    for class in [
        "system-node-critical",
        "system-cluster-critical",
        "system-anything",
    ] {
        let violations = broken(|pod| pod["spec"]["priorityClassName"] = json!(class));
        assert_eq!(
            violations,
            vec![Violation::Scheduling("a system priority class")],
            "{class}"
        );
    }
    let unlisted = "a toleration for a taint the profile does not list";
    for toleration in [
        json!({"key": "node-role.kubernetes.io/control-plane", "operator": "Exists", "effect": "NoSchedule"}),
        // No key: every taint is tolerated.
        json!({"operator": "Exists"}),
        json!({"key": "", "operator": "Exists"}),
    ] {
        let violations = broken(|pod| {
            pod["spec"]["tolerations"]
                .as_array_mut()
                .unwrap()
                .push(toleration.clone());
        });
        assert_eq!(
            violations,
            vec![Violation::Scheduling(unlisted)],
            "{toleration}"
        );
    }
    let mut pod = pod();
    pod["spec"]["priorityClassName"] = json!("sandbox-low");
    pod["spec"]["tolerations"].as_array_mut().unwrap().extend([
        json!({"key": "tatarusgate.io/sandbox-pool", "operator": "Equal", "value": "dedicated", "effect": "NoSchedule"}),
        json!({"key": "node.kubernetes.io/unreachable", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 300}),
    ]);
    assert_eq!(admit(&pod, &third_party(), &profile()), Ok(Isolation::Kata));
}
