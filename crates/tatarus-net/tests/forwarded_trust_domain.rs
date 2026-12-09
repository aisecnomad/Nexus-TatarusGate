//! A forwarded X.509-SVID must name an actor of the verifier's own trust
//! domain, in a chain within the bounds of an identity file.
//!
//! `WorkloadIdentity::verify_forwarded_svid` checks this first, before any
//! chain validation. The chain check that follows picks its anchors by the
//! actor's trust domain. When a bundle is partitioned by domain and holds a
//! federated partner's anchors, those anchors are exactly the ones that vouch
//! for a partner-domain actor. In that case only the first check refuses the
//! actor. These tests pin that check, and the two bounds beside it, at their
//! exact edges, and the binding of the validated leaf to the expected actor
//! and pod. Partners are not identified by federated SPIFFE identities in the
//! planned releases (`IDN-098`), so a forwarded actor must be of the verifier's
//! own domain.

// The helpers unwrap, as tests may (clippy.toml). Clippy allows that only
// inside test code, hence the module.
#[cfg(test)]
mod forwarded_svid {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    use tatarus_core::{PodUid, Sha256Digest, SpiffeId, TrustDomain, UnixMillis};
    use tatarus_devpki::{DevCa, IssuedIdentity, LeafTemplate};
    use tatarus_net::WorkloadIdentity;
    use tatarus_net::forwarded::{ForwardedSvid, ForwardedSvidError};
    use tatarus_net::identity::{MAX_CHAIN_CERTIFICATES, MAX_IDENTITY_FILE_BYTES};

    /// The time every test verifies at.
    const NOW: UnixMillis = UnixMillis(1_795_478_400_000);
    /// The lifetime of the certificates the tests issue.
    const HOUR: Duration = Duration::from_secs(60 * 60);

    fn local_domain() -> TrustDomain {
        TrustDomain::parse("dev.example").unwrap()
    }

    fn partner_domain() -> TrustDomain {
        TrustDomain::parse("partner.example").unwrap()
    }

    fn workload(domain: &TrustDomain, name: &str) -> SpiffeId {
        SpiffeId::parse(&format!("spiffe://{domain}/ns/test/sa/{name}")).unwrap()
    }

    fn pod(n: u8) -> PodUid {
        PodUid::parse(&format!("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c{n:02}")).unwrap()
    }

    /// The chain a workload forwards: its leaf alone, as the development
    /// authority signs leaves directly.
    fn leaf_chain(issued: &IssuedIdentity) -> Vec<CertificateDer<'static>> {
        vec![CertificateDer::from(issued.certificate_der().to_vec())]
    }

    /// The authority's own certificate, which some issuers append to a chain.
    fn authority_certificate(ca: &DevCa) -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(ca.bundle_pem().as_bytes()).unwrap()
    }

    /// A token-service verifier in `ca`'s trust domain, whose bundle is
    /// `bundle`, unpartitioned.
    fn flat_verifier(ca: &DevCa, bundle: &str) -> WorkloadIdentity {
        let own = ca
            .issue_workload(
                &workload(ca.trust_domain(), "token-service"),
                None,
                HOUR,
                NOW,
            )
            .unwrap();
        WorkloadIdentity::from_pem(
            own.cert_chain_pem().as_bytes(),
            own.private_key_pem().as_bytes(),
            bundle.as_bytes(),
        )
        .unwrap()
    }

    /// A local authority, a partner authority, and verifiers that hold both of
    /// their anchors, each given by its own trust domain.
    struct Federation {
        local: DevCa,
        partner: DevCa,
    }

    impl Federation {
        fn new() -> Self {
            Self {
                local: DevCa::generate(&local_domain()).unwrap(),
                partner: DevCa::generate(&partner_domain()).unwrap(),
            }
        }

        /// A verifier in `ca`'s trust domain with the federated bundle.
        fn verifier_in(&self, ca: &DevCa) -> WorkloadIdentity {
            let own = ca
                .issue_workload(
                    &workload(ca.trust_domain(), "token-service"),
                    None,
                    HOUR,
                    NOW,
                )
                .unwrap();
            let mut bundles = BTreeMap::new();
            bundles.insert(local_domain(), self.local.bundle_pem().as_bytes().to_vec());
            bundles.insert(
                partner_domain(),
                self.partner.bundle_pem().as_bytes().to_vec(),
            );
            WorkloadIdentity::from_federated_pem(
                own.cert_chain_pem().as_bytes(),
                own.private_key_pem().as_bytes(),
                &bundles,
            )
            .unwrap()
        }
    }

    /// Whether `verify_forwarded_svid` refused. It has one error for every
    /// refusal, so which check refused is shown by each test's control.
    fn refused(result: Result<ForwardedSvid, ForwardedSvidError>) -> bool {
        result.is_err()
    }

    /// The thumbprint of an accepted SVID, or `None` when it was refused.
    fn accepted_thumbprint(
        result: Result<ForwardedSvid, ForwardedSvidError>,
    ) -> Option<Sha256Digest> {
        result.ok().map(|svid| *svid.thumbprint())
    }

    /// `len` bytes that open as one DER SEQUENCE and are no certificate. Used as
    /// an intermediate that path building never reads, so that only its length
    /// counts. webpki tries the trust anchors before any intermediate, and the
    /// leaf's issuer is an anchor.
    fn filler(len: usize) -> CertificateDer<'static> {
        let content = len.checked_sub(5).unwrap();
        let [high, a, b, c] = u32::try_from(content).unwrap().to_be_bytes();
        assert_eq!(high, 0, "the content length must fit in three bytes");
        let mut der = vec![0x30, 0x83, a, b, c];
        der.resize(len, 0);
        CertificateDer::from(der)
    }

    fn total_bytes(chain: &[CertificateDer<'_>]) -> usize {
        chain.iter().map(|cert| cert.len()).sum()
    }

    #[test]
    fn a_partner_actor_is_refused_though_its_own_authority_vouches_for_it() {
        // The federated bundle holds the partner's anchors under
        // the partner's domain. The partner's own authority honestly issues a
        // partner-domain SVID, with a pod. The only check that refuses this actor
        // is the comparison of its trust domain with the verifier's own.
        let federation = Federation::new();
        let actor = workload(&partner_domain(), "agent");
        let actor_pod = pod(7);
        let issued = federation
            .partner
            .issue_workload(&actor, Some(&actor_pod), HOUR, NOW)
            .unwrap();
        let chain = leaf_chain(&issued);

        // Control: a partner-domain verifier holding the same bundle, given by
        // the same domains, accepts this chain for this actor and pod. The chain,
        // the anchor, the SPIFFE ID binding, the pod binding and the key are all
        // good. Only the verifier's own trust domain differs below.
        let partner_verifier = federation.verifier_in(&federation.partner);
        assert_eq!(
            accepted_thumbprint(
                partner_verifier.verify_forwarded_svid(&chain, &actor, &actor_pod, NOW)
            ),
            Some(tatarus_crypto::sha256(issued.certificate_der())),
            "the control: the partner's own verifier accepts its own actor"
        );

        let local_verifier = federation.verifier_in(&federation.local);
        assert!(
            refused(local_verifier.verify_forwarded_svid(&chain, &actor, &actor_pod, NOW)),
            "a local verifier accepted a forwarded SVID of the partner's domain"
        );
    }

    #[test]
    fn a_partner_actor_is_refused_by_a_flat_bundle_that_holds_both_roots() {
        // An unpartitioned bundle is the own domain's anchors. Even with the
        // partner's root in it, it does not vouch for a partner-domain actor.
        let local = DevCa::generate(&local_domain()).unwrap();
        let partner = DevCa::generate(&partner_domain()).unwrap();
        let both = format!("{}{}", local.bundle_pem(), partner.bundle_pem());
        let actor = workload(&partner_domain(), "agent");
        let actor_pod = pod(8);
        let issued = partner
            .issue_workload(&actor, Some(&actor_pod), HOUR, NOW)
            .unwrap();
        let chain = leaf_chain(&issued);

        let partner_verifier = flat_verifier(&partner, &both);
        assert_eq!(
            accepted_thumbprint(
                partner_verifier.verify_forwarded_svid(&chain, &actor, &actor_pod, NOW)
            ),
            Some(tatarus_crypto::sha256(issued.certificate_der())),
            "the control: the partner's own verifier accepts its own actor"
        );

        let local_verifier = flat_verifier(&local, &both);
        assert!(
            refused(local_verifier.verify_forwarded_svid(&chain, &actor, &actor_pod, NOW)),
            "a local verifier with a flat bundle accepted a partner-domain actor"
        );
    }

    #[test]
    fn a_partner_actor_misissued_by_the_local_authority_is_refused() {
        // The local authority signs a leaf naming a partner-domain SPIFFE ID.
        // No verifier accepts it: a local verifier refuses the foreign actor,
        // and the partner's anchors did not sign it.
        let federation = Federation::new();
        let actor = workload(&partner_domain(), "agent");
        let actor_pod = pod(9);
        let misissued = federation
            .local
            .issue_unchecked(&LeafTemplate::workload(&actor, Some(&actor_pod), HOUR, NOW))
            .unwrap();
        let chain = leaf_chain(&misissued);

        // Control: the leaf itself is good. A partner-domain verifier whose flat
        // bundle is the local root accepts it, so each refusal below is about
        // which domain vouches, not a defect of the leaf.
        assert_eq!(
            accepted_thumbprint(
                flat_verifier(&federation.partner, federation.local.bundle_pem())
                    .verify_forwarded_svid(&chain, &actor, &actor_pod, NOW)
            ),
            Some(tatarus_crypto::sha256(misissued.certificate_der())),
            "the control: a verifier that trusts the local root for its own domain accepts the leaf"
        );

        for (verifier, which) in [
            (
                federation.verifier_in(&federation.local),
                "local, federated",
            ),
            (
                federation.verifier_in(&federation.partner),
                "partner, federated",
            ),
            (
                flat_verifier(&federation.local, federation.local.bundle_pem()),
                "local, flat",
            ),
        ] {
            assert!(
                refused(verifier.verify_forwarded_svid(&chain, &actor, &actor_pod, NOW)),
                "the {which} verifier accepted a partner actor the local authority misissued"
            );
        }
    }

    #[test]
    fn the_leaf_must_name_the_expected_actor_and_pod() {
        // Each binding on its own refuses: an actor of the same domain whose
        // SVID names another workload, and the right workload on another pod.
        let ca = DevCa::generate(&local_domain()).unwrap();
        let verifier = flat_verifier(&ca, ca.bundle_pem());
        let actor = workload(&local_domain(), "agent");
        let actor_pod = pod(5);
        let issued = ca
            .issue_workload(&actor, Some(&actor_pod), HOUR, NOW)
            .unwrap();
        let chain = leaf_chain(&issued);

        assert_eq!(
            accepted_thumbprint(verifier.verify_forwarded_svid(&chain, &actor, &actor_pod, NOW)),
            Some(tatarus_crypto::sha256(issued.certificate_der())),
            "the control: the expected actor on the expected pod is accepted"
        );
        assert!(
            refused(verifier.verify_forwarded_svid(
                &chain,
                &workload(&local_domain(), "other-agent"),
                &actor_pod,
                NOW
            )),
            "an SVID naming another actor of the same domain was accepted"
        );
        assert!(
            refused(verifier.verify_forwarded_svid(&chain, &actor, &pod(6), NOW)),
            "an SVID bound to another pod was accepted"
        );
        // A leaf issued with no pod binds no pod.
        let podless = ca.issue_workload(&actor, None, HOUR, NOW).unwrap();
        assert!(
            refused(verifier.verify_forwarded_svid(&leaf_chain(&podless), &actor, &actor_pod, NOW)),
            "an SVID with no pod was accepted for a pod"
        );
    }

    #[test]
    fn a_chain_of_the_most_certificates_is_accepted_and_one_more_is_refused() {
        let ca = DevCa::generate(&local_domain()).unwrap();
        let verifier = flat_verifier(&ca, ca.bundle_pem());
        let actor = workload(&local_domain(), "agent");
        let actor_pod = pod(3);
        let issued = ca
            .issue_workload(&actor, Some(&actor_pod), HOUR, NOW)
            .unwrap();

        let mut chain = leaf_chain(&issued);
        chain.resize(MAX_CHAIN_CERTIFICATES, authority_certificate(&ca));
        assert_eq!(chain.len(), MAX_CHAIN_CERTIFICATES);
        // Far below the byte bound, so that only the count decides.
        assert!(total_bytes(&chain) < MAX_IDENTITY_FILE_BYTES / 100);
        assert_eq!(
            accepted_thumbprint(verifier.verify_forwarded_svid(&chain, &actor, &actor_pod, NOW)),
            Some(tatarus_crypto::sha256(issued.certificate_der())),
            "a chain of exactly MAX_CHAIN_CERTIFICATES was refused; the repeated authority \
             certificate must be skipped by path building"
        );

        chain.push(authority_certificate(&ca));
        assert!(
            refused(verifier.verify_forwarded_svid(&chain, &actor, &actor_pod, NOW)),
            "a chain of MAX_CHAIN_CERTIFICATES + 1 was accepted"
        );
    }

    #[test]
    fn a_chain_of_the_most_bytes_is_accepted_and_one_byte_more_is_refused() {
        let ca = DevCa::generate(&local_domain()).unwrap();
        let verifier = flat_verifier(&ca, ca.bundle_pem());
        let actor = workload(&local_domain(), "agent");
        let actor_pod = pod(4);
        let issued = ca
            .issue_workload(&actor, Some(&actor_pod), HOUR, NOW)
            .unwrap();
        let leaf = leaf_chain(&issued);
        let room = MAX_IDENTITY_FILE_BYTES
            .checked_sub(total_bytes(&leaf))
            .unwrap();

        let exact = [leaf.clone(), vec![filler(room)]].concat();
        assert_eq!(total_bytes(&exact), MAX_IDENTITY_FILE_BYTES);
        assert_eq!(
            accepted_thumbprint(verifier.verify_forwarded_svid(&exact, &actor, &actor_pod, NOW)),
            Some(tatarus_crypto::sha256(issued.certificate_der())),
            "a chain of exactly MAX_IDENTITY_FILE_BYTES was refused; this relies on webpki \
             trying the anchors before it parses the filler intermediate"
        );

        let over = [leaf, vec![filler(room.checked_add(1).unwrap())]].concat();
        assert_eq!(
            Some(total_bytes(&over)),
            MAX_IDENTITY_FILE_BYTES.checked_add(1)
        );
        assert!(
            refused(verifier.verify_forwarded_svid(&over, &actor, &actor_pod, NOW)),
            "a chain of MAX_IDENTITY_FILE_BYTES + 1 was accepted"
        );
    }
}
