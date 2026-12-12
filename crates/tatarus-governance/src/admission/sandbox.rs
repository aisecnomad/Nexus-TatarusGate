//! Atomic tool and proxy admission under one workload identity.

use serde_json::json;

use super::{Container, EvidenceError, PodSpec, Rule, UnixMillis, Value};

/// Two separately attested images deployed as one reviewed Kata Pod.
/// Both rules must bind the same workload, release and discovery snapshot.
#[derive(Clone, PartialEq, Eq)]
pub struct SandboxRule {
    /// The isolated worker, named `tool` in the Pod spec.
    pub tool: Rule,
    /// The proxy, named `shim`. Only this container mounts the workload socket.
    pub shim: Rule,
}

#[derive(PartialEq, Eq)]
pub(super) struct Release {
    pub(super) primary: Rule,
    shim: Option<Box<Rule>>,
}

impl From<Rule> for Release {
    fn from(primary: Rule) -> Self {
        Self {
            primary,
            shim: None,
        }
    }
}

impl From<SandboxRule> for Release {
    fn from(pair: SandboxRule) -> Self {
        Self {
            primary: pair.tool,
            shim: Some(Box::new(pair.shim)),
        }
    }
}

impl Release {
    pub(super) fn verify(&self, now: UnixMillis) -> Result<(), EvidenceError> {
        let tool = &self.primary;
        tool.verify(now)?;
        let Some(shim) = self.shim.as_deref() else {
            return Ok(());
        };
        if tool.identity != shim.identity
            || tool.namespace != shim.namespace
            || tool.service_account != shim.service_account
            || tool.publisher != shim.publisher
            || tool.registry_version != shim.registry_version
            || tool.template_digest != shim.template_digest
            || tool.discovery_scope != shim.discovery_scope
            || tool.discovery_generation != shim.discovery_generation
            || tool.image_digest == shim.image_digest
            || shim.minimum_level < tool.minimum_level
        {
            return Err(EvidenceError::Scope);
        }
        shim.verify(now)
    }

    pub(super) fn preserves_profile(&self, next: &Self) -> bool {
        match (&self.shim, &next.shim) {
            (None, None) => true,
            (Some(old), Some(new)) => {
                // The shared template covers both exact image references.
                new.minimum_level >= old.minimum_level
                    && (self.primary.template_digest != next.primary.template_digest
                        || (same_image(&self.primary, &next.primary) && same_image(old, new)))
            }
            _ => false,
        }
    }

    pub(super) fn matches(&self, pod: &PodSpec, raw: &Value) -> bool {
        match (pod.containers.as_slice(), self.shim.as_deref()) {
            ([single], None) => pinned(single, &self.primary),
            ([tool, proxy], Some(shim)) => {
                tool.name == "tool"
                    && proxy.name == "shim"
                    && pinned(tool, &self.primary)
                    && pinned(proxy, shim)
                    && isolated(raw)
            }
            _ => false,
        }
    }
}

fn same_image(current: &Rule, next: &Rule) -> bool {
    current.image_name == next.image_name && current.image_digest == next.image_digest
}

fn pinned(container: &Container, rule: &Rule) -> bool {
    container.image == format!("{}@sha256:{}", rule.image_name, rule.image_digest.to_hex())
}

// Enforce the minimum independently of the reviewed template. Kubernetes
// omits some false-valued flags and empty lists during serialization.
fn absent_or_false(spec: &Value, key: &str) -> bool {
    spec.get(key).is_none_or(|flag| flag == false)
}

fn absent_or_empty(spec: &Value, key: &str) -> bool {
    spec.get(key)
        .is_none_or(|list| list.as_array().is_some_and(Vec::is_empty))
}

fn isolated(spec: &Value) -> bool {
    let (Some(tool), Some(shim)) = (spec.pointer("/containers/0"), spec.pointer("/containers/1"))
    else {
        return false;
    };
    spec.get("runtimeClassName").is_some_and(|v| v == "kata")
        && spec.get("restartPolicy").is_some_and(|v| v == "Never")
        && spec
            .get("automountServiceAccountToken")
            .is_some_and(|v| v == false)
        && ["hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace"]
            .iter()
            .all(|key| absent_or_false(spec, key))
        && spec.get("volumes")
            == Some(&json!([{
                "name": "identity", "csi": {"driver": "csi.spiffe.io", "readOnly": true}
            }]))
        && absent_or_empty(tool, "volumeMounts")
        && shim.get("volumeMounts")
            == Some(&json!([{
                "name": "identity", "mountPath": "/run/spire/sockets", "readOnly": true
            }]))
        && restricted(tool, 21001)
        && restricted(shim, 21002)
}

fn restricted(container: &Value, uid: u64) -> bool {
    let Some(context) = container.get("securityContext") else {
        return false;
    };
    absent_or_empty(container, "volumeDevices")
        && absent_or_false(context, "privileged")
        && context.get("runAsNonRoot").is_some_and(|v| v == true)
        && context.get("runAsUser").is_some_and(|v| v == uid)
        && context.get("runAsGroup").is_some_and(|v| v == uid)
        && context
            .get("allowPrivilegeEscalation")
            .is_some_and(|v| v == false)
        && context
            .get("readOnlyRootFilesystem")
            .is_some_and(|v| v == true)
        && context.get("capabilities") == Some(&json!({"drop": ["ALL"]}))
        && context.get("seccompProfile") == Some(&json!({"type":"RuntimeDefault"}))
}
