//! Attack suite for offline attenuation (ADR 0029, `CR-14`), in the style of
//! the Phase 1 exit suite (`RMP-045`).
//!
//! A default-mode hop is attenuated by the gateway that forwards the call: it
//! appends a block, signed with its own key, that can only take authority
//! away. Each test below is one way a holder, a sibling, a compromised
//! gateway or a faulty one could try to get more out of a chain than the root
//! gave, and shows that `verify_attenuated` refuses it with a fixed variant,
//! while the honest chain it was forged from is accepted.
//!
//! Forged blocks are signed here with `sign_compact` directly, bypassing
//! `attenuate`: what a gateway that ignores the rules could send. The
//! verifier, not the signer, must enforce every rule.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tatarus_core::limits::delegation::{CALLS_PER_TREE, HOPS_CEILING};
use tatarus_core::{
    BackendName, Jti, KeyCustody, KeyId, PodUid, Reason, ResourceUri, Sha256Digest, SpiffeId,
    Stage, Subject, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::jws::sign_compact;
use tatarus_crypto::{
    PublicKey, SignError, SignatureAlgorithm, Signer, SigningKey, b64url_decode_strict,
    b64url_encode, frame_fields, sha256,
};
use tatarus_token::{
    ATTENUATION_RECORD_SCHEMA, ActorChain, AllowedAttenuators, AttenuateError, Attenuated,
    AttenuatedToken, AttenuationContext, AttenuationError, AttenuationRequest, AttenuationSigner,
    AttenuatorKeys, AudienceGrants, BlockClaims, ClaimsError, Confirmation, DelegationClaims,
    IssuerKeys, Lineage, Listing, MAX_ACTOR_DEPTH, MAX_BLOCKS, MemorySeenBlocks, Possession,
    Presentation, RevocationView, Scope, TokenError, TreeCeiling, VerifiedAttenuated, WorkingKey,
    attenuate, sign, verify, verify_attenuated,
};
use tatarus_trust::CertifiedKey;

const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
const ISSUER: &str = "https://tokens.tatarusgate.example";
const COORDINATOR_AUD: &str = "https://finops-coordinator.agents.corp.example/a2a";
const RECONCILER_AUD: &str = "https://reconciliation.agents.corp.example/a2a";
const ERP_AUD: &str = "https://erp-billing.tools.corp.example/mcp";
const LEDGER_AUD: &str = "https://ledger.tools.corp.example/mcp";
/// An audience the tree never reaches.
const EXFIL_AUD: &str = "https://exfil.partner.example/mcp";
const ROOT_SCOPE: &str = "agent:invoke erp:read erp:write";
const ROOT_JTI: &str = "5a0c9e14-2b7f-4d63-8e1a-3f6b2c9d8e70";
const TREE: &str = "del-99481a0c-3e12-4b77-88c1-0029a8f71c44";
/// The call slice the root mint reserved for the root's holder.
const ROOT_CALLS: u32 = 10;

/// The order of the P-256 group, big-endian: `(r, n - s)` verifies wherever
/// `(r, s)` does.
const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

fn uri(s: &str) -> ResourceUri {
    ResourceUri::parse(s).unwrap()
}

fn scope(s: &str) -> Scope {
    Scope::parse(s).unwrap()
}

fn spiffe(ns: &str, sa: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://prod.corp.example/ns/{ns}/sa/{sa}")).unwrap()
}

fn jti(n: u8) -> Jti {
    Jti::parse(&format!("{n:02x}1f2e3d-4c5b-4a69-8877-665544332211")).unwrap()
}

fn cnf(byte: u8) -> Confirmation {
    Confirmation::SvidThumbprint(Sha256Digest::from_bytes([byte; 32]))
}

fn es256() -> SigningKey {
    SigningKey::generate(SignatureAlgorithm::Es256).unwrap()
}

/// What the tree may reach, as the Token Service opened it: every audience
/// of the chains below, with the most scope at each.
fn tree_ceiling() -> TreeCeiling {
    TreeCeiling::new(BTreeMap::from([
        (uri(COORDINATOR_AUD), scope(ROOT_SCOPE)),
        (uri(RECONCILER_AUD), scope("agent:invoke erp:read")),
        (uri(ERP_AUD), scope("erp:read erp:write")),
        (uri(LEDGER_AUD), scope("erp:read")),
    ]))
    .unwrap()
}

/// What the Registry grants each agent at each audience: the coordinator
/// calls the reconciler, the reconciler the ERP tool and back to the
/// coordinator, and the ERP tool the ledger. Nobody is granted the ERP
/// tool's `erp:write`, nor the ERP tool from the coordinator.
fn registry_grants() -> AudienceGrants {
    AudienceGrants::new([
        (
            uri(COORDINATOR_AUD),
            uri(RECONCILER_AUD),
            scope("agent:invoke erp:read"),
        ),
        (uri(RECONCILER_AUD), uri(ERP_AUD), scope("erp:read")),
        (
            uri(RECONCILER_AUD),
            uri(COORDINATOR_AUD),
            scope("agent:invoke erp:read"),
        ),
        (uri(ERP_AUD), uri(LEDGER_AUD), scope("erp:read")),
    ])
}

/// The audience and key an honest presenter of `wire` presents it to and
/// holds: what its last segment names, read without checking anything.
/// `None` for a wire too broken to read, which is refused before either is
/// asked.
fn named(wire: &str) -> Option<(ResourceUri, Confirmation)> {
    let token = AttenuatedToken::parse(wire).ok()?;
    let payload = |compact: &str| b64url_decode_strict(compact.split('.').nth(1)?).ok();
    match token.blocks().last() {
        Some(block) => {
            let claims = BlockClaims::from_json(&payload(block)?).ok()?;
            Some((claims.aud, claims.cnf))
        }
        None => {
            let claims = DelegationClaims::from_json(&payload(token.root())?).ok()?;
            Some((claims.aud, claims.cnf))
        }
    }
}

/// A presenter that holds the key `held` and no other.
fn holder_of(held: Confirmation) -> impl Fn(&Confirmation) -> Possession {
    move |cnf: &Confirmation| {
        if *cnf == held {
            Possession::Proven
        } else {
            Possession::NotProven
        }
    }
}

/// `secs` seconds after [`NOW`].
fn at(secs: u64) -> UnixMillis {
    NOW.plus(Duration::from_secs(secs))
}

/// A gateway: its SPIFFE ID and its signing key, which nothing certifies
/// here.
struct Gateway {
    id: SpiffeId,
    key: SigningKey,
}

impl Gateway {
    fn new(sa: &str) -> Self {
        Self {
            id: spiffe("tatarus-system", sa),
            key: es256(),
        }
    }
}

impl Signer for Gateway {
    fn algorithm(&self) -> SignatureAlgorithm {
        Signer::algorithm(&self.key)
    }

    fn key_id(&self) -> KeyId {
        Signer::key_id(&self.key)
    }

    fn public_key(&self) -> PublicKey {
        Signer::public_key(&self.key)
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
        Signer::sign(&self.key, message)
    }
}

impl AttenuationSigner for Gateway {
    fn attenuator(&self) -> &SpiffeId {
        &self.id
    }

    fn certificate(&self) -> Option<&CertifiedKey> {
        None
    }
}

/// The verifier's copy of the revocation list.
#[derive(Default)]
struct Revocations {
    trees: BTreeSet<Txn>,
    attenuators: BTreeSet<SpiffeId>,
    keys: BTreeSet<KeyId>,
    unreadable: bool,
}

impl RevocationView for Revocations {
    fn tree(&self, txn: &Txn, _sub: &Subject) -> Listing {
        if self.unreadable {
            Listing::Unknown
        } else if self.trees.contains(txn) {
            Listing::Listed
        } else {
            Listing::Clear
        }
    }

    fn attenuator(&self, attenuator: &SpiffeId, key_id: &KeyId) -> Listing {
        if self.unreadable {
            Listing::Unknown
        } else if self.attenuators.contains(attenuator) || self.keys.contains(key_id) {
            Listing::Listed
        } else {
            Listing::Clear
        }
    }
}

/// One deployment: the Token Service's key, a gateway in front of each of
/// three audiences, a rogue gateway whose key is pinned but which the
/// Registry allows for no audience, and one verifier's view of all of it.
struct World {
    issuer: SigningKey,
    coordinator_gw: Gateway,
    reconciler_gw: Gateway,
    erp_gw: Gateway,
    rogue_gw: Gateway,
    issuer_keys: IssuerKeys,
    attenuator_keys: AttenuatorKeys,
    allowed: AllowedAttenuators,
    revocations: Revocations,
    seen: MemorySeenBlocks,
    root_lineage: Option<Lineage>,
    root_calls: u32,
    ceiling: Option<TreeCeiling>,
    grants: AudienceGrants,
}

impl World {
    fn new() -> Self {
        let issuer = es256();
        let coordinator_gw = Gateway::new("coordinator-gateway");
        let reconciler_gw = Gateway::new("reconciler-gateway");
        let erp_gw = Gateway::new("erp-gateway");
        let rogue_gw = Gateway::new("rogue-gateway");
        let issuer_keys =
            IssuerKeys::uncertified(uri(ISSUER), [(issuer.key_id(), issuer.public_key())]).unwrap();
        let attenuator_keys = AttenuatorKeys::uncertified(
            [&coordinator_gw, &reconciler_gw, &erp_gw, &rogue_gw]
                .map(|gw| (gw.id.clone(), gw.key.public_key())),
        )
        .unwrap();
        let allowed = AllowedAttenuators::new([
            (uri(COORDINATOR_AUD), coordinator_gw.id.clone()),
            (uri(RECONCILER_AUD), reconciler_gw.id.clone()),
            (uri(ERP_AUD), erp_gw.id.clone()),
        ]);
        Self {
            issuer,
            coordinator_gw,
            reconciler_gw,
            erp_gw,
            rogue_gw,
            issuer_keys,
            attenuator_keys,
            allowed,
            revocations: Revocations::default(),
            seen: MemorySeenBlocks::new(1024),
            root_lineage: None,
            root_calls: ROOT_CALLS,
            ceiling: Some(tree_ceiling()),
            grants: registry_grants(),
        }
    }

    fn ctx(&self) -> AttenuationContext<'_> {
        AttenuationContext {
            issuer_keys: &self.issuer_keys,
            attenuator_keys: &self.attenuator_keys,
            allowed: &self.allowed,
            revocation: &self.revocations,
            seen: &self.seen,
            root_lineage: self.root_lineage.as_ref(),
            root_calls: self.root_calls,
            ceiling: self.ceiling.as_ref(),
            grants: &self.grants,
        }
    }

    /// The root token the Token Service minted for the coordinator: three
    /// names, two hops, sixty seconds from [`NOW`], and the tree's ceiling.
    fn root_claims() -> DelegationClaims {
        DelegationClaims {
            iss: uri(ISSUER),
            sub: Subject::User(UserHandle::parse("usr_7c1f3a9e5b2d4f08").unwrap()),
            client_id: BackendName::parse("edge-gateway").unwrap(),
            aud: uri(COORDINATOR_AUD),
            iat: NOW.as_secs(),
            exp: NOW.as_secs() + 60,
            jti: Jti::parse(ROOT_JTI).unwrap(),
            txn: Txn::parse(TREE).unwrap(),
            scope: scope(ROOT_SCOPE),
            hops_left: 2,
            pod_uid: PodUid::parse("edge-gateway-pod-01").unwrap(),
            cnf: cnf(0x11),
            act: None,
            approval: None,
            ceiling: Some(tree_ceiling().digest()),
        }
    }

    fn sign_root(&self, claims: &DelegationClaims) -> String {
        sign(
            claims,
            &claims.iss,
            &WorkingKey::uncertified(&self.issuer).unwrap(),
        )
        .unwrap()
    }

    fn root(&self) -> String {
        self.sign_root(&Self::root_claims())
    }

    /// `wire` presented to the audience it names by the holder of the key it
    /// binds, as every honest presentation is.
    fn verify(&self, wire: &str, now: UnixMillis) -> Result<VerifiedAttenuated, AttenuationError> {
        let (audience, held) = named(wire).unwrap_or((uri(COORDINATOR_AUD), cnf(0)));
        self.present(wire, &audience, &holder_of(held), now)
    }

    /// `wire` presented to `audience` by a presenter `possession` describes.
    fn present(
        &self,
        wire: &str,
        audience: &ResourceUri,
        possession: &dyn Fn(&Confirmation) -> Possession,
        now: UnixMillis,
    ) -> Result<VerifiedAttenuated, AttenuationError> {
        let presentation = Presentation {
            audience,
            possession: &possession,
        };
        verify_attenuated(wire, &self.ctx(), &presentation, now)
    }

    /// The root alone, as a gateway's own verification accepted it.
    fn verified_root(&self) -> VerifiedAttenuated {
        self.verify(&self.root(), NOW).unwrap()
    }

    /// The coordinator's gateway forwards a call to the reconciler, one
    /// second after [`NOW`].
    fn first_hop(&self) -> Attenuated {
        attenuate(
            &self.verified_root(),
            &request(RECONCILER_AUD, "agent:invoke erp:read", 9, 1),
            &self.coordinator_gw,
            at(1),
        )
        .unwrap()
    }

    /// The reconciler's gateway forwards a call to the ERP tool, two seconds
    /// after [`NOW`], from the first hop as the reconciler's ingress accepted
    /// it.
    fn two_hops(&self) -> (Attenuated, Attenuated) {
        let first = self.first_hop();
        let at_reconciler = self.verify(&first.token.to_wire(), at(2)).unwrap();
        let second = attenuate(
            &at_reconciler,
            &request(ERP_AUD, "erp:read", 8, 2),
            &self.reconciler_gw,
            at(2),
        )
        .unwrap();
        (first, second)
    }
}

fn request(aud: &str, scope_text: &str, calls_left: u32, n: u8) -> AttenuationRequest {
    AttenuationRequest {
        audience: uri(aud),
        scope: scope(scope_text),
        cnf: cnf(0x20 + n),
        calls_left,
        jti: jti(n),
        lifetime: Some(Duration::from_secs(30)),
    }
}

/// Signs `payload` as a block with `key`, with the header `attenuate`
/// writes and none of its checks.
fn sign_payload(payload: &[u8], key: &SigningKey) -> String {
    let header = format!(
        r#"{{"alg":"ES256","kid":"{}","typ":"att+jwt"}}"#,
        key.key_id().as_str()
    );
    sign_compact(header.as_bytes(), payload, key).unwrap()
}

fn sign_block(claims: &BlockClaims, key: &SigningKey) -> String {
    sign_payload(&claims.to_json().unwrap(), key)
}

fn payload_of(compact: &str) -> Vec<u8> {
    b64url_decode_strict(compact.split('.').nth(1).unwrap()).unwrap()
}

fn claims_of(block: &str) -> BlockClaims {
    BlockClaims::from_json(&payload_of(block)).unwrap()
}

/// The parent digest a block names for the compact JWS `compact`: SHA-256
/// over the domain of ADR 0029 and the signed bytes, each framed by its
/// length.
fn parent_digest_of(compact: &str) -> Sha256Digest {
    let (signing_input, _) = compact.rsplit_once('.').unwrap();
    sha256(&frame_fields(&[
        b"tatarusgate/token/attenuation-parent/v1",
        signing_input.as_bytes(),
    ]))
}

fn last_block(token: &AttenuatedToken) -> &str {
    token.blocks().last().unwrap()
}

/// `token` with its last block replaced by `block`.
fn with_last_block(token: &AttenuatedToken, block: &str) -> String {
    let mut segments: Vec<&str> = vec![token.root()];
    let blocks = token.blocks();
    segments.extend(blocks[..blocks.len() - 1].iter().map(String::as_str));
    segments.push(block);
    segments.join("~")
}

/// An edit to a block's claims.
type Edit = fn(&mut BlockClaims);

/// The honest first hop, re-signed by `key` after `edit`.
fn forged_first_hop(
    world: &World,
    key: &SigningKey,
    edit: impl FnOnce(&mut BlockClaims),
) -> String {
    let honest = world.first_hop();
    let mut claims = claims_of(last_block(&honest.token));
    edit(&mut claims);
    with_last_block(&honest.token, &sign_block(&claims, key))
}

/// The honest first hop's payload as JSON, edited and re-signed by the
/// coordinator's gateway.
fn forged_first_payload(world: &World, edit: impl FnOnce(&mut serde_json::Value)) -> String {
    let honest = world.first_hop();
    let mut value: serde_json::Value =
        serde_json::from_slice(&payload_of(last_block(&honest.token))).unwrap();
    edit(&mut value);
    let payload = serde_json::to_vec(&value).unwrap();
    with_last_block(
        &honest.token,
        &sign_payload(&payload, &world.coordinator_gw.key),
    )
}

/// The other valid spelling of an ES256 compact JWS: `(r, n - s)`.
fn other_spelling(compact: &str) -> String {
    let (signing_input, signature) = compact.rsplit_once('.').unwrap();
    let signature = b64url_decode_strict(signature).unwrap();
    let (r, s) = signature.split_at(32);
    let mut negated = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut digit = i16::from(P256_ORDER[i]) - i16::from(s[i]) - borrow;
        borrow = 0;
        if digit < 0 {
            digit += 256;
            borrow = 1;
        }
        negated[i] = u8::try_from(digit).unwrap();
    }
    assert_eq!(borrow, 0, "s is below the group order");
    format!("{signing_input}.{}", b64url_encode(&[r, &negated].concat()))
}

// ---------------------------------------------------------------------------
// The honest paths.
// ---------------------------------------------------------------------------

/// One default-mode hop: the coordinator's gateway narrows the root for the
/// reconciler, and the reconciler's ingress accepts it with the block's
/// audience, scope, hops, slice and binding, the gateway nested as actor,
/// and the record the gateway wrote for its receipt.
#[test]
fn one_hop_is_accepted_with_the_blocks_narrowed_claims() {
    let world = World::new();
    let hop = world.first_hop();
    assert_eq!(hop.token.blocks().len(), 1);
    assert_eq!(
        payload_of(hop.token.root()),
        World::root_claims().to_json().unwrap()
    );

    let verified = world.verify(&hop.token.to_wire(), at(2)).unwrap();
    let effective = verified.effective();
    assert_eq!(effective.aud, uri(RECONCILER_AUD));
    assert_eq!(effective.scope, scope("agent:invoke erp:read"));
    assert_eq!(effective.hops_left, 1);
    assert_eq!(effective.calls_left, 9);
    assert_eq!(effective.cnf, cnf(0x21));
    assert_eq!(effective.jti, jti(1));
    assert_eq!(effective.txn, Txn::parse(TREE).unwrap());
    assert_eq!(effective.exp, at(31).as_secs());
    assert_eq!(
        effective.act,
        Some(ActorChain::new(world.coordinator_gw.id.clone()))
    );
    assert_eq!(verified.custody(), KeyCustody::Evaluation);
    assert_eq!(verified.records(), vec![hop.record.clone()]);
    assert_eq!(hop.record.attenuator, world.coordinator_gw.id);
    assert_eq!(hop.record.key_id, world.coordinator_gw.key.key_id());
    assert_eq!(hop.record.root_jti, Jti::parse(ROOT_JTI).unwrap());
    assert_eq!(hop.record.parent_jti, Jti::parse(ROOT_JTI).unwrap());
    assert_eq!(
        verified.lineage().scope_at(&uri(RECONCILER_AUD)),
        Some(&scope("agent:invoke erp:read"))
    );
    assert_eq!(
        verified.lineage().scope_at(&uri(COORDINATOR_AUD)),
        Some(&scope(ROOT_SCOPE))
    );
}

/// Two default-mode hops by two gateways: each block names its parent by
/// `jti` and digest, the actor chain nests both gateways, and the records the
/// two gateways wrote are the ones the last verifier sees.
#[test]
fn two_hops_chain_each_block_to_its_parent() {
    let world = World::new();
    let (first, second) = world.two_hops();
    assert_eq!(second.token.blocks()[0], first.token.blocks()[0]);

    let verified = world.verify(&second.token.to_wire(), at(3)).unwrap();
    let effective = verified.effective();
    assert_eq!(effective.aud, uri(ERP_AUD));
    assert_eq!(effective.scope, scope("erp:read"));
    assert_eq!(effective.hops_left, 0);
    assert_eq!(effective.calls_left, 8);
    let actors: Vec<_> = effective.act.as_ref().unwrap().actors().cloned().collect();
    assert_eq!(
        actors,
        [
            world.reconciler_gw.id.clone(),
            world.coordinator_gw.id.clone()
        ]
    );
    let records = verified.records();
    assert_eq!(records, vec![first.record.clone(), second.record.clone()]);
    assert_eq!(second.record.parent_jti, first.record.block_jti);
    assert_eq!(second.record.parent_digest, first.record.block_digest);
    assert_eq!(second.record.root_jti, first.record.root_jti);
    assert_eq!(verified.blocks().len(), 2);
}

/// A scope belongs to its audience (exchange rule 12). A block is bounded by
/// what the tree, the Registry and the lineage allow at its own audience, not
/// by the names its parent held at another, and the effective scope is the
/// last block's: no scope of an earlier audience is folded into it.
#[test]
fn the_effective_scope_is_the_last_blocks_and_belongs_to_its_audience() {
    let world = World::new();
    let (_, second) = world.two_hops();
    let verified = world.verify(&second.token.to_wire(), at(3)).unwrap();
    assert_eq!(
        &verified.effective().scope,
        &verified.blocks().last().unwrap().claims().scope
    );
    assert_eq!(verified.effective().scope, scope("erp:read"));

    // A root that holds `agent:invoke` at the coordinator: the reconciler's
    // `erp:read` is not one of its names, and is what the tree and the
    // Registry allow at the reconciler.
    let mut root = World::root_claims();
    root.scope = scope("agent:invoke");
    let parent = world.verify(&world.sign_root(&root), NOW).unwrap();
    let hop = attenuate(
        &parent,
        &request(RECONCILER_AUD, "agent:invoke erp:read", 9, 5),
        &world.coordinator_gw,
        at(1),
    )
    .unwrap();
    let verified = world.verify(&hop.token.to_wire(), at(2)).unwrap();
    assert_eq!(verified.effective().scope, scope("agent:invoke erp:read"));
    assert_eq!(verified.root().claims().scope, scope("agent:invoke"));
}

/// A root with no block is the root token as it is, accepted with the
/// root's claims and the slice the mint reserved, and leaves no entry in the
/// seen-set: a root token serves every call of its sixty seconds, as today.
#[test]
fn a_root_with_no_block_verifies_as_the_root_and_is_not_one_use() {
    let world = World::new();
    let root = world.root();
    let first = world.verify(&root, NOW).unwrap();
    let again = world.verify(&root, NOW).unwrap();
    assert_eq!(first, again);
    assert!(first.blocks().is_empty());
    assert_eq!(first.effective().aud, uri(COORDINATOR_AUD));
    assert_eq!(first.effective().calls_left, ROOT_CALLS);
    assert_eq!(first.effective().act, None);
    assert!(first.records().is_empty());
}

/// Three hops spend a root's three hops, the platform's ceiling. No fourth
/// block can be made or read.
#[test]
fn the_hop_ceiling_bounds_the_chain() {
    let world = World::new();
    let mut root = World::root_claims();
    root.hops_left = HOPS_CEILING;
    let wire = world.sign_root(&root);
    let mut chain = world.verify(&wire, NOW).unwrap();
    let hops = [
        (
            &world.coordinator_gw,
            RECONCILER_AUD,
            "agent:invoke erp:read",
        ),
        (&world.reconciler_gw, ERP_AUD, "erp:read"),
        (&world.erp_gw, LEDGER_AUD, "erp:read"),
    ];
    for (n, (gateway, aud, names)) in (1u8..).zip(hops) {
        let calls = ROOT_CALLS - u32::from(n);
        let next = attenuate(
            &chain,
            &request(aud, names, calls, n),
            gateway,
            at(u64::from(n)),
        )
        .unwrap();
        chain = world
            .verify(&next.token.to_wire(), at(u64::from(n)))
            .unwrap();
    }
    assert_eq!(chain.blocks().len(), MAX_BLOCKS);
    assert_eq!(chain.effective().hops_left, 0);
    assert_eq!(
        attenuate(
            &chain,
            &request(ERP_AUD, "erp:read", 1, 9),
            &world.erp_gw,
            at(4)
        ),
        Err(AttenuateError::TooManyBlocks)
    );
    let one_more = format!("{}~{}", chain.token().to_wire(), last_block(chain.token()));
    assert_eq!(
        world.verify(&one_more, at(4)).unwrap_err(),
        AttenuationError::TooManyBlocks
    );
}

// ---------------------------------------------------------------------------
// The attacks the task names.
// ---------------------------------------------------------------------------

/// Scope widening: a block that names a scope wider than the tree's ceiling
/// and the Registry's grant at its audience is refused, whoever signed it;
/// `attenuate` refuses to sign one.
#[test]
fn attack_scope_widening() {
    let world = World::new();
    let forged = forged_first_hop(&world, &world.coordinator_gw.key, |c| {
        c.scope = scope("agent:invoke erp:read erp:admin");
    });
    let refused = world.verify(&forged, at(2)).unwrap_err();
    assert_eq!(refused, AttenuationError::ScopeWidened);
    assert_eq!(refused.reason(), Reason::InvalidToken);

    assert_eq!(
        attenuate(
            &world.verified_root(),
            &request(RECONCILER_AUD, "erp:admin", 9, 1),
            &world.coordinator_gw,
            at(1),
        ),
        Err(AttenuateError::ScopeWidened)
    );
    world
        .verify(&world.first_hop().token.to_wire(), at(2))
        .unwrap();
}

/// Scope widening along a lineage: a root that the Token Service minted by
/// exchange carries the record of what each audience held. A block back
/// toward an audience that held less is refused, even though every name was
/// its parent's.
#[test]
fn attack_scope_widening_by_a_round_trip_through_another_audience() {
    let mut world = World::new();
    let mut root = World::root_claims();
    root.aud = uri(RECONCILER_AUD);
    root.scope = scope("agent:invoke erp:read");
    root.act = Some(ActorChain::new(spiffe("agents", "finops-coordinator")));
    world.root_lineage = Some(
        Lineage::new(
            root.jti.clone(),
            [
                (uri(COORDINATOR_AUD), scope("agent:invoke")),
                (uri(RECONCILER_AUD), scope("agent:invoke erp:read")),
            ],
        )
        .unwrap(),
    );
    let wire = world.sign_root(&root);
    let parent = world.verify(&wire, NOW).unwrap();

    // Back to the coordinator, with a name it never held there.
    assert_eq!(
        attenuate(
            &parent,
            &request(COORDINATOR_AUD, "agent:invoke erp:read", 9, 1),
            &world.reconciler_gw,
            at(1),
        ),
        Err(AttenuateError::ScopeWidened)
    );
    let honest = attenuate(
        &parent,
        &request(COORDINATOR_AUD, "agent:invoke", 9, 1),
        &world.reconciler_gw,
        at(1),
    )
    .unwrap();
    let mut claims = claims_of(last_block(&honest.token));
    claims.scope = scope("agent:invoke erp:read");
    let forged = with_last_block(
        &honest.token,
        &sign_block(&claims, &world.reconciler_gw.key),
    );
    assert_eq!(
        world.verify(&forged, at(2)).unwrap_err(),
        AttenuationError::ScopeWidened
    );
    world.verify(&honest.token.to_wire(), at(2)).unwrap();

    // Without the root's lineage record, a root that carries an actor chain
    // is not accepted at all.
    world.root_lineage = None;
    assert_eq!(
        world.verify(&wire, NOW).unwrap_err(),
        AttenuationError::LineageMismatch
    );
}

/// An audience outside the tree: the probe of the review. Before the tree's
/// ceiling bounded a block, a gateway could send the root's `erp:write` to
/// any audience at all, since the name was the parent's. The ceiling the
/// root names does not reach it, whatever the Registry grants.
#[test]
fn attack_audience_outside_the_tree() {
    let mut world = World::new();
    assert_eq!(
        attenuate(
            &world.verified_root(),
            &request(EXFIL_AUD, "erp:write", 9, 1),
            &world.coordinator_gw,
            at(1),
        ),
        Err(AttenuateError::AudienceOutsideTree)
    );
    // What a gateway that ignores the rules signs.
    let forged = forged_first_hop(&world, &world.coordinator_gw.key, |c| {
        c.aud = uri(EXFIL_AUD);
        c.scope = scope("erp:write");
    });
    let refused = world.verify(&forged, at(2)).unwrap_err();
    assert_eq!(refused, AttenuationError::AudienceOutsideTree);
    assert_eq!(refused.reason(), Reason::InvalidToken);

    // A Registry that grants it does not put it in the tree.
    world
        .grants
        .grant(uri(COORDINATOR_AUD), uri(EXFIL_AUD), scope("erp:write"));
    assert_eq!(
        world.verify(&forged, at(2)).unwrap_err(),
        AttenuationError::AudienceOutsideTree
    );
    assert_eq!(
        attenuate(
            &world.verified_root(),
            &request(EXFIL_AUD, "erp:write", 9, 1),
            &world.coordinator_gw,
            at(1),
        ),
        Err(AttenuateError::AudienceOutsideTree)
    );
}

/// An audience inside the tree that the previous audience is not granted:
/// the ERP tool is in the tree, for the reconciler, and the coordinator may
/// not call it, so its gateway may not attenuate a call to it.
#[test]
fn attack_audience_the_previous_audience_is_not_granted() {
    let world = World::new();
    assert_eq!(
        attenuate(
            &world.verified_root(),
            &request(ERP_AUD, "erp:read", 9, 1),
            &world.coordinator_gw,
            at(1),
        ),
        Err(AttenuateError::AudienceNotGranted)
    );
    let forged = forged_first_hop(&world, &world.coordinator_gw.key, |c| {
        c.aud = uri(ERP_AUD);
        c.scope = scope("erp:read");
    });
    let refused = world.verify(&forged, at(2)).unwrap_err();
    assert_eq!(refused, AttenuationError::AudienceNotGranted);
    assert_eq!(refused.reason(), Reason::InvalidToken);
}

/// A name the parent held is not a name the tree allows at another audience.
/// The root holds `erp:write` at the coordinator; the tree's ceiling at the
/// reconciler does not, and the Registry grants the reconciler only
/// `erp:read` at the ERP tool, whose ceiling holds `erp:write`.
#[test]
fn attack_a_parents_name_beyond_the_tree_at_the_audience() {
    let world = World::new();
    assert_eq!(
        attenuate(
            &world.verified_root(),
            &request(RECONCILER_AUD, "agent:invoke erp:read erp:write", 9, 1),
            &world.coordinator_gw,
            at(1),
        ),
        Err(AttenuateError::ScopeWidened)
    );
    let forged = forged_first_hop(&world, &world.coordinator_gw.key, |c| {
        c.scope = scope("agent:invoke erp:read erp:write");
    });
    assert_eq!(
        world.verify(&forged, at(2)).unwrap_err(),
        AttenuationError::ScopeWidened
    );

    // Within the ceiling at the ERP tool, beyond the reconciler's grant.
    let first = world.first_hop();
    let at_reconciler = world.verify(&first.token.to_wire(), at(2)).unwrap();
    assert_eq!(
        attenuate(
            &at_reconciler,
            &request(ERP_AUD, "erp:read erp:write", 8, 2),
            &world.reconciler_gw,
            at(2),
        ),
        Err(AttenuateError::ScopeWidened)
    );
}

/// A root whose tree the Token Service did not bound names no ceiling, and
/// nothing may follow it: `attenuate` refuses, and a block a gateway signed
/// anyway is refused. The root alone is accepted as it always was.
#[test]
fn a_root_without_a_ceiling_cannot_be_attenuated() {
    let world = World::new();
    let mut root = World::root_claims();
    root.ceiling = None;
    let wire = world.sign_root(&root);
    let parent = world.verify(&wire, NOW).unwrap();
    assert_eq!(parent.ceiling(), None);
    assert_eq!(
        attenuate(
            &parent,
            &request(RECONCILER_AUD, "agent:invoke", 9, 1),
            &world.coordinator_gw,
            at(1),
        ),
        Err(AttenuateError::NotAttenuable)
    );

    let mut claims = claims_of(last_block(&world.first_hop().token));
    claims.parent_digest = parent_digest_of(&wire);
    let forged = format!("{wire}~{}", sign_block(&claims, &world.coordinator_gw.key));
    let refused = world.verify(&forged, at(2)).unwrap_err();
    assert_eq!(refused, AttenuationError::NotAttenuable);
    assert_eq!(refused.reason(), Reason::InvalidToken);
}

/// A verifier that holds no ceiling for the tree cannot bound a block, and
/// refuses every one as its own configuration's fault; the root alone is
/// accepted, and a gateway that verified it so cannot attenuate it.
#[test]
fn a_verifier_without_the_trees_ceiling_refuses_every_block() {
    let mut world = World::new();
    let hop = world.first_hop();
    world.ceiling = None;
    let refused = world.verify(&hop.token.to_wire(), at(2)).unwrap_err();
    assert_eq!(refused, AttenuationError::CeilingUnknown);
    assert_eq!(refused.reason(), Reason::PolicyError);
    assert!(!refused.is_dependency_failure());

    let parent = world.verified_root();
    assert_eq!(
        attenuate(
            &parent,
            &request(RECONCILER_AUD, "agent:invoke", 9, 1),
            &world.coordinator_gw,
            at(1),
        ),
        Err(AttenuateError::CeilingUnknown)
    );
}

/// A ceiling that is not the one the root names, a wider one included, is
/// refused for the root and for every chain on it.
#[test]
fn a_ceiling_that_is_not_the_roots_is_refused() {
    let mut world = World::new();
    let hop = world.first_hop();
    let mut wider: BTreeMap<_, _> = tree_ceiling()
        .targets()
        .map(|(audience, held)| (audience.clone(), held.clone()))
        .collect();
    wider.insert(uri(EXFIL_AUD), scope("erp:write"));
    world.ceiling = Some(TreeCeiling::new(wider).unwrap());
    for wire in [world.root(), hop.token.to_wire()] {
        let refused = world.verify(&wire, at(2)).unwrap_err();
        assert_eq!(refused, AttenuationError::CeilingMismatch);
        assert_eq!(refused.reason(), Reason::InvalidToken);
    }
}

/// Audience array: `aud` is exactly one audience, a JSON string. An array,
/// even of one, is refused.
#[test]
fn attack_audience_array() {
    let world = World::new();
    for audiences in [
        serde_json::json!([RECONCILER_AUD, ERP_AUD]),
        serde_json::json!([RECONCILER_AUD]),
    ] {
        let forged = forged_first_payload(&world, |value| value["aud"] = audiences);
        assert_eq!(
            world.verify(&forged, at(2)).unwrap_err(),
            AttenuationError::BlockClaims(ClaimsError::Shape)
        );
    }
}

/// `hops_left` not decreasing: a block must spend exactly one hop. Keeping
/// the parent's count, or skipping to another, is refused; a parent with no
/// hop left cannot be attenuated.
#[test]
fn attack_hops_left_not_decreasing() {
    let world = World::new();
    for hops in [2, 0, 3] {
        let forged = forged_first_hop(&world, &world.coordinator_gw.key, |c| c.hops_left = hops);
        assert_eq!(
            world.verify(&forged, at(2)).unwrap_err(),
            AttenuationError::HopsNotDecreased,
            "hops_left {hops}"
        );
    }

    let mut root = World::root_claims();
    root.hops_left = 0;
    let spent = world.verify(&world.sign_root(&root), NOW).unwrap();
    assert_eq!(
        attenuate(
            &spent,
            &request(RECONCILER_AUD, "agent:invoke", 9, 1),
            &world.coordinator_gw,
            at(1),
        ),
        Err(AttenuateError::HopBudgetExhausted)
    );
}

/// `exp` extended: a block never outlives its parent. `attenuate` caps a
/// long request at the parent's expiry.
#[test]
fn attack_exp_extended() {
    let world = World::new();
    let root_exp = World::root_claims().exp;
    let forged = forged_first_hop(&world, &world.coordinator_gw.key, |c| c.exp = root_exp + 30);
    assert_eq!(
        world.verify(&forged, at(2)).unwrap_err(),
        AttenuationError::ExpiryExtended
    );

    let mut long = request(RECONCILER_AUD, "agent:invoke", 9, 1);
    long.lifetime = Some(Duration::from_secs(3600));
    let capped = attenuate(&world.verified_root(), &long, &world.coordinator_gw, at(30)).unwrap();
    assert_eq!(capped.record.exp, root_exp);
    let verified = world.verify(&capped.token.to_wire(), at(31)).unwrap();
    assert_eq!(verified.effective().exp, root_exp);
    // A chain dies with its root, and a block's own expiry is final while
    // the root still lives.
    assert_eq!(
        world.verify(&capped.token.to_wire(), at(60)).unwrap_err(),
        AttenuationError::Root(TokenError::Expired)
    );
    let short = world.first_hop();
    assert_eq!(short.record.exp, at(31).as_secs());
    assert_eq!(
        world.verify(&short.token.to_wire(), at(31)).unwrap_err(),
        AttenuationError::Expired
    );
}

/// `cnf` missing: every block binds the callee's key. A block without one,
/// or with two methods, is refused.
#[test]
fn attack_cnf_missing() {
    let world = World::new();
    let forged = forged_first_payload(&world, |value| {
        value.as_object_mut().unwrap().remove("cnf");
    });
    assert_eq!(
        world.verify(&forged, at(2)).unwrap_err(),
        AttenuationError::BlockClaims(ClaimsError::Missing("cnf"))
    );

    let thumbprint = b64url_encode(&[0x33; 32]);
    let forged = forged_first_payload(&world, |value| {
        value["cnf"] = serde_json::json!({ "x5t#S256": thumbprint.clone(), "jkt": thumbprint });
    });
    assert_eq!(
        world.verify(&forged, at(2)).unwrap_err(),
        AttenuationError::BlockClaims(ClaimsError::Malformed("cnf"))
    );

    let forged = forged_first_payload(&world, |value| value["cnf"] = serde_json::Value::Null);
    assert_eq!(
        world.verify(&forged, at(2)).unwrap_err(),
        AttenuationError::BlockClaims(ClaimsError::Shape)
    );
}

/// Unpinned signer: a block signed by a key the verifier did not pin as an
/// attenuator's is refused, and so is one signed by the Token Service's own
/// key, which may sign roots and nothing else.
#[test]
fn attack_unpinned_signer() {
    let world = World::new();
    let stranger = es256();
    let forged = forged_first_hop(&world, &stranger, |_| {});
    assert_eq!(
        world.verify(&forged, at(2)).unwrap_err(),
        AttenuationError::UnknownAttenuatorKey
    );
    let forged = forged_first_hop(&world, &world.issuer, |_| {});
    assert_eq!(
        world.verify(&forged, at(2)).unwrap_err(),
        AttenuationError::UnknownAttenuatorKey
    );
}

/// Pinned signer that is not an allowed attenuator: a gateway whose key is
/// pinned, but which the Registry does not allow for the previous audience,
/// is refused, as is a gateway allowed only for another audience, and a
/// block that names another gateway than its key's.
#[test]
fn attack_pinned_signer_not_an_allowed_attenuator() {
    let world = World::new();
    let rogue = forged_first_hop(&world, &world.rogue_gw.key, |c| {
        c.att = world.rogue_gw.id.clone();
    });
    let refused = world.verify(&rogue, at(2)).unwrap_err();
    assert_eq!(refused, AttenuationError::AttenuatorNotAllowed);
    assert_eq!(refused.reason(), Reason::InvalidToken);

    // The reconciler's gateway may attenuate the reconciler's tokens, not the
    // coordinator's.
    let sibling = forged_first_hop(&world, &world.reconciler_gw.key, |c| {
        c.att = world.reconciler_gw.id.clone();
    });
    assert_eq!(
        world.verify(&sibling, at(2)).unwrap_err(),
        AttenuationError::AttenuatorNotAllowed
    );

    // The rogue's key naming the coordinator's gateway as attenuator.
    let impersonated = forged_first_hop(&world, &world.rogue_gw.key, |_| {});
    assert_eq!(
        world.verify(&impersonated, at(2)).unwrap_err(),
        AttenuationError::AttenuatorMismatch
    );
}

/// Parent digest mismatch: a block names its parent's signed bytes, not
/// only its `jti`. A block with another digest, or grafted onto another root
/// with the same `jti`, is refused.
#[test]
fn attack_parent_digest_mismatch() {
    let world = World::new();
    let forged = forged_first_hop(&world, &world.coordinator_gw.key, |c| {
        c.parent_digest = Sha256Digest::from_bytes([0x5a; 32]);
    });
    assert_eq!(
        world.verify(&forged, at(2)).unwrap_err(),
        AttenuationError::ParentDigestMismatch
    );

    // A root with the same jti and tree but other claims: the honest block
    // does not chain to it.
    let honest = world.first_hop();
    let mut other = World::root_claims();
    other.exp -= 1;
    let grafted = format!("{}~{}", world.sign_root(&other), last_block(&honest.token));
    assert_eq!(
        world.verify(&grafted, at(2)).unwrap_err(),
        AttenuationError::ParentDigestMismatch
    );

    let forged = forged_first_hop(&world, &world.coordinator_gw.key, |c| {
        c.parent_jti = jti(0x77)
    });
    assert_eq!(
        world.verify(&forged, at(2)).unwrap_err(),
        AttenuationError::ParentMismatch
    );
}

/// Replayed block: one block is one forwarded call. The second presentation
/// to a verifier is refused, also in the other spelling of its signature,
/// since the seen-set is keyed by the root's `jti` and the block's.
#[test]
fn attack_replayed_block() {
    let world = World::new();
    let hop = world.first_hop();
    let wire = hop.token.to_wire();
    world.verify(&wire, at(2)).unwrap();
    let refused = world.verify(&wire, at(3)).unwrap_err();
    assert_eq!(refused, AttenuationError::Replayed);
    assert_eq!(refused.reason(), Reason::InvalidToken);

    let respelled = with_last_block(&hop.token, &other_spelling(last_block(&hop.token)));
    assert_ne!(respelled, wire);
    assert_eq!(
        world.verify(&respelled, at(3)).unwrap_err(),
        AttenuationError::Replayed
    );

    // A seen-set that cannot answer refuses, as a dependency failure.
    let mut full = World::new();
    full.seen = MemorySeenBlocks::new(0);
    let refused = full
        .verify(&full.first_hop().token.to_wire(), at(2))
        .unwrap_err();
    assert_eq!(refused, AttenuationError::SeenUnavailable);
    assert!(refused.is_dependency_failure());
    assert_eq!(refused.reason(), Reason::DependencyUnavailable);
}

/// A copied block presented without its key: whoever took the bytes off the
/// wire and presented them first, without the key the block binds, is
/// refused, and spends nothing: the holder's own presentation afterwards is
/// accepted once, and only then is the block a replay.
#[test]
fn attack_a_copied_block_presented_without_its_key_spends_nothing() {
    let world = World::new();
    let hop = world.first_hop();
    let wire = hop.token.to_wire();
    let eavesdropper = holder_of(cnf(0x99));
    for _ in 0..2 {
        let refused = world
            .present(&wire, &uri(RECONCILER_AUD), &eavesdropper, at(2))
            .unwrap_err();
        assert_eq!(refused, AttenuationError::PossessionNotProven);
        assert_eq!(refused.reason(), Reason::InvalidToken);
    }
    world.verify(&wire, at(2)).unwrap();
    assert_eq!(
        world.verify(&wire, at(3)).unwrap_err(),
        AttenuationError::Replayed
    );

    // The root alone is bound to its holder's key too.
    assert_eq!(
        world
            .present(&world.root(), &uri(COORDINATOR_AUD), &eavesdropper, NOW)
            .unwrap_err(),
        AttenuationError::PossessionNotProven
    );
}

/// A token presented to another audience than the one it leaves its holder
/// is refused, and spends nothing.
#[test]
fn a_token_presented_to_another_audience_is_refused_and_spends_nothing() {
    let world = World::new();
    let hop = world.first_hop();
    let wire = hop.token.to_wire();
    let holder = holder_of(cnf(0x21));
    for elsewhere in [ERP_AUD, COORDINATOR_AUD] {
        let refused = world
            .present(&wire, &uri(elsewhere), &holder, at(2))
            .unwrap_err();
        assert_eq!(refused, AttenuationError::WrongAudience);
        assert_eq!(refused.reason(), Reason::InvalidToken);
    }
    world
        .present(&wire, &uri(RECONCILER_AUD), &holder, at(2))
        .unwrap();
    assert_eq!(
        world
            .present(
                &world.root(),
                &uri(RECONCILER_AUD),
                &holder_of(cnf(0x11)),
                NOW
            )
            .unwrap_err(),
        AttenuationError::WrongAudience
    );
}

/// A proof-of-possession check that cannot answer refuses as a dependency
/// failure, and spends nothing.
#[test]
fn a_possession_check_that_cannot_answer_refuses_and_spends_nothing() {
    let world = World::new();
    let wire = world.first_hop().token.to_wire();
    let unknown = |_: &Confirmation| Possession::Unknown;
    let refused = world
        .present(&wire, &uri(RECONCILER_AUD), &unknown, at(2))
        .unwrap_err();
    assert_eq!(refused, AttenuationError::PossessionUnavailable);
    assert!(refused.is_dependency_failure());
    assert_eq!(refused.reason(), Reason::DependencyUnavailable);
    world.verify(&wire, at(2)).unwrap();
}

/// Depth over the ceiling: the effective actor chain is the root's with each
/// attenuator nested in front, and it stays within `MAX_ACTOR_DEPTH`.
#[test]
fn attack_depth_over_ceiling() {
    let mut world = World::new();
    let mut root = World::root_claims();
    let actors: Vec<_> = (1..MAX_ACTOR_DEPTH)
        .map(|i| spiffe("agents", &format!("agent-{i}")))
        .collect();
    root.act = Some(ActorChain::from_actors(actors).unwrap());
    world.root_lineage =
        Some(Lineage::new(root.jti.clone(), [(root.aud.clone(), root.scope.clone())]).unwrap());
    let wire = world.sign_root(&root);

    // One block takes the chain to the most a token may carry.
    let parent = world.verify(&wire, NOW).unwrap();
    let first = attenuate(
        &parent,
        &request(RECONCILER_AUD, "agent:invoke erp:read", 9, 1),
        &world.coordinator_gw,
        at(1),
    )
    .unwrap();
    let full = world.verify(&first.token.to_wire(), at(2)).unwrap();
    assert_eq!(
        full.effective().act.as_ref().unwrap().depth(),
        MAX_ACTOR_DEPTH
    );

    // A second is refused by the gateway, and by the verifier when a
    // gateway signs it anyway.
    assert_eq!(
        attenuate(
            &full,
            &request(ERP_AUD, "erp:read", 8, 2),
            &world.reconciler_gw,
            at(2),
        ),
        Err(AttenuateError::ChainTooDeep)
    );
    let mut claims = claims_of(last_block(&first.token));
    claims.att = world.reconciler_gw.id.clone();
    claims.aud = uri(ERP_AUD);
    claims.scope = scope("erp:read");
    claims.hops_left = 0;
    claims.calls_left = 8;
    claims.jti = jti(2);
    claims.parent_jti = first.record.block_jti.clone();
    claims.parent_digest = first.record.block_digest;
    let deep = format!(
        "{}~{}",
        first.token.to_wire(),
        sign_block(&claims, &world.reconciler_gw.key)
    );
    assert_eq!(
        world.verify(&deep, at(3)).unwrap_err(),
        AttenuationError::ChainTooDeep
    );
}

/// Revoked attenuator: a kill of a gateway, by its SPIFFE ID or by its key,
/// takes effect at the next verification, and a revocation view that cannot
/// answer refuses.
#[test]
fn attack_revoked_attenuator() {
    let mut world = World::new();
    let wire = world.first_hop().token.to_wire();
    world
        .revocations
        .attenuators
        .insert(world.coordinator_gw.id.clone());
    let refused = world.verify(&wire, at(2)).unwrap_err();
    assert_eq!(refused, AttenuationError::AttenuatorRevoked);
    assert_eq!(refused.reason(), Reason::Revoked);

    world.revocations.attenuators.clear();
    world
        .revocations
        .keys
        .insert(world.coordinator_gw.key.key_id());
    assert_eq!(
        world.verify(&wire, at(2)).unwrap_err(),
        AttenuationError::AttenuatorRevoked
    );

    world.revocations.keys.clear();
    world.revocations.unreadable = true;
    let refused = world.verify(&wire, at(2)).unwrap_err();
    assert_eq!(refused, AttenuationError::RevocationUnavailable);
    assert!(refused.is_dependency_failure());

    world.revocations.unreadable = false;
    world.verify(&wire, at(2)).unwrap();
}

/// Revoked root tree: a kill of the tree refuses every chain built on its
/// root, however many blocks it carries, and the root alone.
#[test]
fn attack_revoked_root_tree() {
    let mut world = World::new();
    let (first, second) = world.two_hops();
    world.revocations.trees.insert(Txn::parse(TREE).unwrap());
    for wire in [world.root(), first.token.to_wire(), second.token.to_wire()] {
        let refused = world.verify(&wire, at(3)).unwrap_err();
        assert_eq!(refused, AttenuationError::Revoked);
        assert_eq!(refused.refusal(Stage::VerifyTokens).reason, Reason::Revoked);
    }
}

/// Forged root: a root signed by an unpinned key, by a gateway's key, or
/// with its payload swapped, is refused before any block is read. A key
/// pinned for both roles signs neither.
#[test]
fn attack_forged_root() {
    let world = World::new();
    let hop = world.first_hop();
    let block = last_block(&hop.token).to_owned();

    let claims = World::root_claims();
    for key in [&es256(), &world.coordinator_gw.key] {
        let forged = sign(&claims, &claims.iss, &WorkingKey::uncertified(key).unwrap()).unwrap();
        assert_eq!(
            world
                .verify(&format!("{forged}~{block}"), at(2))
                .unwrap_err(),
            AttenuationError::Root(TokenError::UnknownKey)
        );
    }

    // The root's payload swapped for a wider one under the same signature.
    let root = world.root();
    let segments: Vec<&str> = root.split('.').collect();
    let mut wider = claims;
    wider.scope = scope("agent:invoke erp:read erp:write erp:admin");
    let swapped = format!(
        "{}.{}.{}",
        segments[0],
        b64url_encode(&wider.to_json().unwrap()),
        segments[2]
    );
    assert_eq!(
        world
            .verify(&format!("{swapped}~{block}"), at(2))
            .unwrap_err(),
        AttenuationError::Root(TokenError::Signature)
    );

    // A deployment that pins the Token Service's key as an attenuator's too
    // accepts neither its roots nor its blocks.
    let mut confused = World::new();
    confused.attenuator_keys = AttenuatorKeys::uncertified([
        (
            confused.coordinator_gw.id.clone(),
            confused.coordinator_gw.key.public_key(),
        ),
        (
            spiffe("tatarus-system", "token-service"),
            confused.issuer.public_key(),
        ),
    ])
    .unwrap();
    assert_eq!(
        confused.verify(&confused.root(), NOW).unwrap_err(),
        AttenuationError::Root(TokenError::UnknownKey)
    );
}

/// Reordered blocks: each block names its parent, so a chain in another
/// order, or with a block left out, is refused.
#[test]
fn attack_reordered_blocks() {
    let world = World::new();
    let (_, second) = world.two_hops();
    let root = second.token.root();
    let [b1, b2] = [&second.token.blocks()[0], &second.token.blocks()[1]];
    for wire in [format!("{root}~{b2}~{b1}"), format!("{root}~{b2}")] {
        assert_eq!(
            world.verify(&wire, at(3)).unwrap_err(),
            AttenuationError::ParentMismatch
        );
    }
    // A block repeated is its own parent's child no more than once.
    assert_eq!(
        world
            .verify(&format!("{root}~{b1}~{b1}"), at(3))
            .unwrap_err(),
        AttenuationError::ParentMismatch
    );
    world.verify(&second.token.to_wire(), at(3)).unwrap();
}

// ---------------------------------------------------------------------------
// The rest of the verifier's rules, and the gateway's refusals.
// ---------------------------------------------------------------------------

/// A call slice that does not shrink, a block issued before its parent or in
/// the future, a `jti` reused, a block of another tree, and a block whose
/// payload is not canonical are refused.
#[test]
fn every_other_narrowing_rule_is_enforced_by_the_verifier() {
    let world = World::new();
    let key = &world.coordinator_gw.key;
    let cases: [(Edit, AttenuationError); 6] = [
        (
            |c| c.calls_left = ROOT_CALLS,
            AttenuationError::CallsNotDecreased,
        ),
        (
            |c| c.iat = NOW.as_secs() - 1,
            AttenuationError::LifetimeOutOfBounds,
        ),
        (|c| c.exp = c.iat, AttenuationError::LifetimeOutOfBounds),
        (
            |c| c.jti = Jti::parse(ROOT_JTI).unwrap(),
            AttenuationError::JtiReused,
        ),
        (
            |c| c.txn = Txn::parse("del-00000000-3e12-4b77-88c1-0029a8f71c44").unwrap(),
            AttenuationError::WrongTree,
        ),
        (|c| c.iat = NOW.as_secs() + 5, AttenuationError::NotYetValid),
    ];
    for (edit, expected) in cases {
        let forged = forged_first_hop(&world, key, edit);
        assert_eq!(world.verify(&forged, NOW).unwrap_err(), expected);
    }

    // The same claims in another spelling than the canonical one.
    let forged = forged_first_payload(&world, |_| {});
    let honest = world.first_hop();
    let pretty = serde_json::to_vec_pretty(
        &serde_json::from_slice::<serde_json::Value>(&payload_of(last_block(&honest.token)))
            .unwrap(),
    )
    .unwrap();
    let respelled = with_last_block(&honest.token, &sign_payload(&pretty, key));
    assert_eq!(
        world.verify(&respelled, at(2)).unwrap_err(),
        AttenuationError::BlockClaims(ClaimsError::Shape)
    );
    // serde_json writes the members in order with no space: canonical.
    world.verify(&forged, at(2)).unwrap();
}

/// A block is not an access token and an access token is not a block: the
/// two `typ`s differ, and each reader takes only its own.
#[test]
fn a_block_and_an_access_token_are_never_confused() {
    let world = World::new();
    let hop = world.first_hop();

    // A block signed by the Token Service's key is still not an access token.
    let claims = claims_of(last_block(&hop.token));
    let as_token = sign_block(&claims, &world.issuer);
    assert_eq!(
        verify(&as_token, &world.issuer_keys, at(2)),
        Err(TokenError::Header)
    );

    // An access token signed by a gateway's key is not a block.
    let token = sign(
        &World::root_claims(),
        &uri(ISSUER),
        &WorkingKey::uncertified(&world.coordinator_gw.key).unwrap(),
    )
    .unwrap();
    let wire = with_last_block(&hop.token, &token);
    assert_eq!(
        world.verify(&wire, at(2)).unwrap_err(),
        AttenuationError::BlockHeader
    );
}

/// The gateway refuses what verifiers would refuse, before it signs.
#[test]
fn attenuate_refuses_what_every_verifier_refuses() {
    let world = World::new();
    let root = world.verified_root();
    let gw = &world.coordinator_gw;
    let ok = request(RECONCILER_AUD, "agent:invoke", 9, 1);

    let mut same_slice = ok.clone();
    same_slice.calls_left = ROOT_CALLS;
    assert_eq!(
        attenuate(&root, &same_slice, gw, at(1)),
        Err(AttenuateError::CallsNotDecreased)
    );
    let mut reused = ok.clone();
    reused.jti = Jti::parse(ROOT_JTI).unwrap();
    assert_eq!(
        attenuate(&root, &reused, gw, at(1)),
        Err(AttenuateError::JtiReused)
    );
    let mut short = ok.clone();
    short.lifetime = Some(Duration::from_secs(1));
    assert_eq!(
        attenuate(&root, &short, gw, at(1)),
        Err(AttenuateError::MalformedLifetime)
    );
    assert_eq!(
        attenuate(&root, &ok, gw, at(59).plus(Duration::from_millis(500))),
        Err(AttenuateError::ParentExpired)
    );

    let mut empty = World::new();
    empty.root_calls = 0;
    assert_eq!(
        attenuate(&empty.verified_root(), &ok, &empty.coordinator_gw, at(1)),
        Err(AttenuateError::CallBudgetExhausted)
    );

    let ed25519 = Gateway {
        id: gw.id.clone(),
        key: SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap(),
    };
    assert_eq!(
        attenuate(&root, &ok, &ed25519, at(1)),
        Err(AttenuateError::WrongAlgorithm)
    );

    attenuate(&root, &ok, gw, at(1)).unwrap();
}

/// The verifier's own bounds: a root slice above the tree's bound is a
/// configuration fault, and a token past the length or block bound is
/// refused before anything is decoded.
#[test]
fn the_verifiers_own_bounds_hold() {
    let mut world = World::new();
    world.root_calls = CALLS_PER_TREE + 1;
    let refused = world.verify(&world.root(), NOW).unwrap_err();
    assert_eq!(refused, AttenuationError::RootCallsOutOfBounds);
    assert_eq!(refused.reason(), Reason::PolicyError);

    let world = World::new();
    let root = world.root();
    assert_eq!(
        world.verify(&format!("{root}~"), NOW).unwrap_err(),
        AttenuationError::Malformed
    );
    assert_eq!(
        world.verify(&format!("{root}~a~b~c~d"), NOW).unwrap_err(),
        AttenuationError::TooManyBlocks
    );
    assert_eq!(
        world.verify(&format!("{root}~not-a-jws"), NOW).unwrap_err(),
        AttenuationError::BlockMalformed
    );
}

/// The record a gateway writes for its receipt is canonical JSON with its
/// schema, and names the blocks by `jti` and digest, never by their text.
#[test]
fn the_record_of_an_attenuation_is_canonical_and_names_no_token_text() {
    let world = World::new();
    let hop = world.first_hop();
    let bytes = hop.record.to_canonical_json().unwrap();
    let value = tatarus_canon::parse(&bytes, &tatarus_canon::Limits::DEFAULT).unwrap();
    assert_eq!(tatarus_canon::to_canonical_bytes(&value), bytes);
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.contains(ATTENUATION_RECORD_SCHEMA));
    assert!(text.contains(&hop.record.block_digest.to_hex()));
    assert!(text.contains(&hop.record.parent_digest.to_hex()));
    assert!(!text.contains(last_block(&hop.token)));
    assert!(!text.contains(hop.token.root()));
}
