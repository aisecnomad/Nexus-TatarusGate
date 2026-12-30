//! RC-3 controls on unsigned copies of a completed exchange. The observer
//! receives no key, mint port, store or caller input beyond the typed claims.

use tatarus_core::KeyCustody;
use tatarus_crypto::sha256;
use tatarus_token::{ChildBoundsError, ClaimsError, DelegationClaims, Scope, Target};
use tatarus_trust::TrustRoots;

use super::TokenService;

impl TokenService {
    /// Observe the first successful exchange under evaluation roots only.
    /// The callback receives bounded JSON containing digests and check names.
    /// Returns `None` on a repeated configuration or incompatible custody.
    #[must_use]
    pub fn with_test_environment_delegation_check(
        mut self,
        roots: &TrustRoots,
        publish: fn(&str),
    ) -> Option<Self> {
        if roots.custody() != KeyCustody::Evaluation || self.issuance_check.is_some() {
            return None;
        }
        self.issuance_check = Some(publish);
        Some(self)
    }
}

pub(super) fn observe(
    parent: &DelegationClaims,
    child: &DelegationClaims,
    target: &Target,
) -> Option<String> {
    if parent.act.is_some()
        || child.act.is_none()
        || child.approval.is_some()
        || parent.aud == child.aud
        || child.scope != Scope::parse("records:read").ok()?
        || target.check_child_bounds(parent, child).is_err()
    {
        return None;
    }
    // Require a successful round trip through the identical JSON conversion
    // before attributing a shape error to the second audience.
    let mut wire: serde_json::Value = serde_json::from_slice(&child.to_json().ok()?).ok()?;
    if DelegationClaims::from_json(&serde_json::to_vec(&wire).ok()?).ok()? != *child {
        return None;
    }
    *wire.get_mut("aud")? = serde_json::json!([child.aud, parent.aud]);
    if !matches!(
        DelegationClaims::from_json(&serde_json::to_vec(&wire).ok()?),
        Err(ClaimsError::Shape)
    ) {
        return None;
    }
    let mut wider = child.clone();
    wider.scope = Scope::parse("records:read records:write").ok()?;
    let mut later = child.clone();
    later.exp = parent.exp.checked_add(1)?;
    if target.check_child_bounds(parent, &wider) != Err(ChildBoundsError::ScopeExceedsGrant)
        || target.check_child_bounds(parent, &later) != Err(ChildBoundsError::ExpiryExceedsParent)
    {
        return None;
    }
    let report = serde_json::json!({
        "txn_sha256": sha256(child.txn.as_str().as_bytes()),
        "jti_sha256": sha256(child.jti.as_str().as_bytes()),
        "checks": {
            "extra_audience": "audience_array_rejected",
            "wider_scope": "scope_exceeds_grant",
            "later_expiry": "expiry_exceeds_parent",
        }
    });
    let line = serde_json::to_string(&report).ok()?;
    (line.len() <= 512).then_some(line)
}
