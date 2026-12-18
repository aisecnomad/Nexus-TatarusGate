//! Renewal of an existing token and replacement of its lineage record.

use std::collections::{BTreeMap, BTreeSet};

use tatarus_core::limits::delegation::{CALLS_PER_TREE, RENEWAL_WINDOW, TOKEN_MAX_TTL};
use tatarus_core::{BackendName, Jti, ResourceUri, ScopeName, UnixMillis};
use tatarus_crypto::random::random_array;
use tatarus_net::PeerIdentity;
use tatarus_token::{
    Confirmation, DelegationClaims, ExchangeError, Lineage, MintError as CoreMintError, Scope,
    Version, sign as core_sign,
};
use tatarus_trust::TrustRoots;
use tatarus_wal::statement::{MintKind, MintRecord, Scopes};

use super::{
    IssuedTokenMeta, MIN_TOKEN_LIFETIME, MintError, MintedToken, RevocationQuery, RevocationSet,
    Takeback, TokenService, check_tool_binding, peer_pod,
};
use crate::approvals::ApprovalRefusal;
use crate::claims::{ResourceVerifyError, verify_token_cryptography_and_profile};

/// Token renewal request within a tree's 15-minute [`RENEWAL_WINDOW`] (`RMP-031`).
///
/// `Debug` redacts the token, which is a credential.
#[derive(Clone)]
pub struct RenewalRequest {
    /// Original compact access token. Its signature, issuer, and lifetime are verified on every renewal.
    pub current_token: String,
    /// Target backend name corresponding to the signed token audience.
    pub target_backend: BackendName,
    /// Verified mTLS peer on the renewal request connection.
    pub caller: PeerIdentity,
}

impl std::fmt::Debug for RenewalRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenewalRequest")
            .field("current_token", &"<redacted>")
            .field("target_backend", &self.target_backend)
            .field("caller", &self.caller)
            .finish()
    }
}

impl TokenService {
    /// Renews a live compact token within its delegation tree's 15-minute [`RENEWAL_WINDOW`]
    /// (`RMP-031`, `REV-013`).
    ///
    /// - Cryptographically verifies `req.current_token` via [`tatarus_token::verify`].
    /// - Preserves the bound `target_tool` selector and forwarding-gateway binding (`ADR 0006`).
    /// - Requires direct actor mTLS authentication when `high_assurance == true` or after the
    ///   15-minute [`RENEWAL_WINDOW`] has elapsed.
    ///
    /// # Errors
    /// Returns [`MintError`] on invalid/expired compact token, expired tree/call budget, elapsed
    /// 15-minute renewal window, missing PoP in high-assurance mode, or active revocation.
    pub fn renew(
        &mut self,
        req: RenewalRequest,
        roots: &TrustRoots,
        revocations: &RevocationSet,
        now: UnixMillis,
    ) -> Result<MintedToken, MintError> {
        self.prune_working_certificates(now);
        let verified = verify_token_cryptography_and_profile(
            Some(&req.current_token),
            &self.issuer_uri,
            &self.service_spiffe,
            &self.published_certs,
            roots,
            now,
        )?;
        let prev = verified.claims().clone();

        let (prev_lineage, prev_meta) = self
            .store
            .lineages
            .get(&prev.jti)
            .cloned()
            .ok_or(MintError::TreeExpiredOrExhausted)?;

        let actor_agent = self
            .catalog
            .agent_by_spiffe(&prev_meta.actor_spiffe)
            .ok_or_else(|| {
                MintError::UnregisteredEntry(prev_meta.actor_spiffe.as_str().to_owned())
            })?
            .clone();

        let caller = &req.caller;
        let pod = peer_pod(caller, now)?;
        revocations.check_transport_peer(caller, pod)?;

        let is_actor_itself =
            caller.spiffe_id() == &prev_meta.actor_spiffe && prev_meta.forwarder.is_none();
        let is_edge = self.catalog.is_edge_initiator(caller.spiffe_id());
        let is_forwarder =
            prev_meta.forwarder.is_some() && self.catalog.is_forwarding_gateway(caller.spiffe_id());

        if is_actor_itself
            && (pod != &prev.pod_uid
                || Confirmation::SvidThumbprint(*caller.certificate_thumbprint()) != prev.cnf)
        {
            return Err(MintError::InvalidSubjectToken(
                ResourceVerifyError::SenderConstraintMismatch,
            ));
        }
        if let Some((fwd_spiffe, fwd_pod)) = &prev_meta.forwarder
            && (!is_forwarder
                || caller.spiffe_id() != fwd_spiffe
                || pod != fwd_pod
                || Confirmation::SvidThumbprint(*caller.certificate_thumbprint()) != prev.cnf)
        {
            return Err(MintError::InvalidSubjectToken(
                ResourceVerifyError::SenderConstraintMismatch,
            ));
        }
        if !is_actor_itself && !is_edge && !is_forwarder {
            return Err(MintError::ConfusedDeputy {
                caller: caller.spiffe_id().clone(),
                token_aud: prev.aud,
            });
        }

        let (target_ns, target_spiffe, target_uri, _) = self
            .catalog
            .resolve_target(&req.target_backend)
            .ok_or_else(|| MintError::UnregisteredEntry(req.target_backend.as_str().to_owned()))?;
        if target_uri != prev.aud || req.target_backend != prev_meta.target_backend {
            return Err(MintError::InvalidParameter(
                "target_backend mismatch on renewal",
            ));
        }

        if self.required_payments.contains_key(&req.target_backend) {
            return Err(ApprovalRefusal::PaymentRequired.into());
        }
        let is_self_entry = prev.act.is_none() && req.target_backend == actor_agent.name;
        if !is_self_entry {
            let allowed_scopes = actor_agent
                .allowed_targets
                .get(&req.target_backend)
                .ok_or_else(|| MintError::UnauthorizedScopes {
                    agent: actor_agent.name.clone(),
                    target: req.target_backend.clone(),
                })?;
            if !prev.scope.names().all(|s| allowed_scopes.contains(s)) {
                return Err(MintError::UnauthorizedScopes {
                    agent: actor_agent.name,
                    target: req.target_backend,
                });
            }
        }

        let (tree_snapshot, _, txn_rec) = self
            .store
            .trees
            .get(&prev.txn)
            .cloned()
            .ok_or(MintError::TreeExpiredOrExhausted)?;
        // A renewal never goes past the last proof that the session was alive (ADR 0024).
        // Checked first, so that a tree the provider ended is refused by that name.
        let session_bound = self.session_bound(&prev.txn, now)?;
        if !tree_snapshot.is_live(now) || txn_rec.calls_minted >= CALLS_PER_TREE {
            return Err(MintError::TreeExpiredOrExhausted);
        }
        // The tree's ceiling at the audience is fixed when the tree opens and only shrinks. A
        // renewal re-issues the token's scope, so it is held to the ceiling as it stands now and
        // not to the catalog alone, which may have changed since.
        if !tree_snapshot
            .ceiling(&prev.aud)
            .is_some_and(|ceiling| prev.scope.is_within(ceiling))
        {
            return Err(MintError::UnauthorizedScopes {
                agent: actor_agent.name,
                target: req.target_backend,
            });
        }
        // Rule 11 holds on renewal as it does at the mint: the entry file may have marked one of
        // the token's scopes destructive, or the backend an external sink, since the token was
        // minted, and a renewal re-issues the scope. The tree's ceiling above does not see that
        // change, since marking does not withdraw the grant; and the tree may have read untrusted
        // and sensitive content since the mint, which the service cannot see either. A token
        // that carries an approval is refused below, as not renewable at all.
        let backend_entry = self.catalog.backend_by_name(&req.target_backend);
        if prev.approval.is_none()
            && backend_entry.is_some_and(|backend| {
                backend.external_sink
                    || prev
                        .scope
                        .names()
                        .any(|scope| backend.destructive_scopes.contains(scope))
            })
        {
            return Err(MintError::CoreMint(CoreMintError::Refused(
                ExchangeError::ApprovalRequired,
            )));
        }

        // The signed catalog can now require an operation even though the grant
        // is unchanged. Use the original selector, never a replacement from the caller.
        check_tool_binding(
            backend_entry,
            prev_meta.target_tool.as_ref(),
            prev_meta.operation_binding.as_ref(),
        )?;

        let actor_isolation = actor_agent.effective_isolation();
        let pod_binding = self.pod_binding(
            &prev_meta.actor_spiffe,
            &prev.pod_uid,
            actor_isolation,
            &prev.txn,
            &prev.sub,
        )?;

        if txn_rec.high_assurance && !is_actor_itself {
            return Err(MintError::HighAssuranceRequiresFreshPop);
        }
        if !is_actor_itself && now.since(prev_meta.window_anchor) > RENEWAL_WINDOW {
            return Err(MintError::RenewalWindowExpired);
        }

        // Preserve `prev_meta.target_tool` so tool-level revocations apply on every renewal!
        revocations.check(&RevocationQuery {
            txn: &prev.txn,
            sub: &prev.sub,
            session_started_at: txn_rec.session_started_at,
            actor_spiffe: &prev_meta.actor_spiffe,
            actor_ns: &actor_agent.namespace,
            actor_pod: &prev.pod_uid,
            target_backend: &req.target_backend,
            target_spiffe: &target_spiffe,
            target_ns: &target_ns,
            target_tool: prev_meta.target_tool.as_ref(),
            advisory_label: txn_rec.advisory_label.as_deref(),
        })?;
        revocations.check_actor_chain(prev.act.as_ref())?;

        // A token minted for one operation, or carrying an approval, stands for that one call.
        // Renewing it would put a second token behind the same operation and approval.
        if prev_meta.operation_binding.is_some() || prev.approval.is_some() {
            return Err(MintError::OperationBoundTokenNotRenewable);
        }
        // A renewal replaces its token: the chain of successors never branches. The renewed
        // token stays exchangeable until it expires, since its audience may still be acting on a
        // request that carried it.
        if prev_meta.renewed {
            return Err(MintError::TokenAlreadyRenewed);
        }

        let iat = now.as_secs();
        let tree_end = session_bound.map_or(tree_snapshot.ends_at(), |at| {
            at.min(tree_snapshot.ends_at())
        });
        let exp = now.plus(TOKEN_MAX_TTL).min(tree_end).as_secs();
        if UnixMillis::from_secs(exp).since(now) < MIN_TOKEN_LIFETIME {
            return Err(MintError::TreeExpiredOrExhausted);
        }

        let jti = Jti::from_random(random_array::<16>()?);
        let claims = DelegationClaims {
            operation: None,
            iss: self.issuer_uri.clone(),
            sub: prev.sub.clone(),
            client_id: prev.client_id,
            aud: prev.aud.clone(),
            iat,
            exp,
            jti: jti.clone(),
            txn: prev.txn.clone(),
            scope: prev.scope.clone(),
            hops_left: prev.hops_left,
            pod_uid: prev.pod_uid,
            cnf: prev.cnf,
            act: prev.act,
            approval: prev.approval,
        };

        let working_key = self.active_working_key(roots, now)?;
        let compact_jws = core_sign(&claims, &self.issuer_uri, &working_key)
            .map_err(|e| MintError::KeyManagement(e.to_string()))?;

        let scope_set: BTreeSet<ScopeName> = claims.scope.names().cloned().collect();
        let scopes_wal =
            Scopes::new(scope_set).map_err(|_| MintError::InvalidParameter("too many scopes"))?;
        let mut next_entries: BTreeMap<ResourceUri, Scope> = prev_lineage
            .entries()
            .map(|(u, s)| (u.clone(), s.clone()))
            .collect();
        next_entries.insert(claims.aud.clone(), claims.scope.clone());
        let next_lineage = Lineage::new(jti.clone(), next_entries)
            .map_err(|_| MintError::InvalidParameter("lineage capacity exceeded"))?;

        // Every refusal is above this line: from here the renewal is recorded whole.
        if let Some((_, ver, rec)) = self.store.trees.get_mut(&prev.txn) {
            *ver = Version(ver.0.saturating_add(1));
            rec.calls_minted = rec.calls_minted.saturating_add(1);
            rec.state_isolation = rec.state_isolation.max(actor_isolation);
            if is_actor_itself {
                rec.last_actor_pop_at = rec.last_actor_pop_at.max(now);
            }
        }

        if let Some((_, meta)) = self.store.lineages.get_mut(&prev.jti) {
            meta.renewed = true;
        }
        let next_meta = IssuedTokenMeta {
            window_anchor: if is_actor_itself {
                now
            } else {
                prev_meta.window_anchor
            },
            ..prev_meta
        };
        self.store
            .add_token(&prev.txn, jti.clone(), next_lineage, next_meta);
        if let Some((pod, state)) = pod_binding {
            self.bind_pod(pod, state);
        }

        let mint_record = MintRecord {
            // A token minted for an operation was refused above: a renewal is for none.
            operation_id: None,
            jti,
            txn: prev.txn,
            node: self.service_spiffe.clone(),
            time: now,
            kind: MintKind::Renewal,
            sub: prev.sub,
            actor: actor_agent.spiffe_id,
            audience: prev.aud,
            scope: scopes_wal,
            hops_left: prev.hops_left,
            approval_h: prev.approval,
            request_digest: None,
        };

        Ok(MintedToken {
            compact_jws,
            claims,
            mint_record,
            charge: None,
            takeback: Takeback::Renewal { replaced: prev.jti },
            approval_use: None,
        })
    }
}
