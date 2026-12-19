//! Certificate validity and pod identity checks.

use std::time::Duration;

use tatarus_core::{PodUid, Sha256Digest, SpiffeId, UnixMillis};

use super::{Certificate, MintError, RevocationSelector, RevocationSet, peer_pod};

const FIRST: UnixMillis = UnixMillis(1_800_000_000_000);
const LAST: UnixMillis = UnixMillis(1_800_000_030_000);
const MILLISECOND: Duration = Duration::from_millis(1);

const OUTSIDE: MintError =
    MintError::InvalidParameter("peer certificate is outside its validity period");

fn spiffe() -> SpiffeId {
    SpiffeId::parse("spiffe://dev.example/ns/finance/sa/agent")
        .unwrap_or_else(|error| panic!("{error}"))
}

fn pod() -> PodUid {
    PodUid::parse("pod-00000000-0000-4000-8000-000000000017")
        .unwrap_or_else(|error| panic!("{error}"))
}

fn certificate<'a>(
    spiffe_id: &'a SpiffeId,
    pod_uid: Option<&'a PodUid>,
    thumbprint: &'a Sha256Digest,
) -> Certificate<'a> {
    Certificate {
        spiffe_id,
        pod_uid,
        thumbprint,
        not_before: FIRST,
        not_after: LAST,
    }
}

#[test]
fn a_certificate_serves_from_its_first_instant_to_its_last_and_not_outside() {
    let (id, pod, thumbprint) = (spiffe(), pod(), Sha256Digest::from_bytes([7; 32]));
    let cert = certificate(&id, Some(&pod), &thumbprint);
    assert_eq!(peer_pod(cert, FIRST.minus(MILLISECOND)), Err(OUTSIDE));
    assert_eq!(peer_pod(cert, FIRST), Ok(&pod));
    assert_eq!(peer_pod(cert, LAST), Ok(&pod));
    assert_eq!(peer_pod(cert, LAST.plus(MILLISECOND)), Err(OUTSIDE));
}

#[test]
fn a_certificate_that_names_no_pod_is_refused_inside_its_period() {
    let (id, thumbprint) = (spiffe(), Sha256Digest::from_bytes([7; 32]));
    let cert = certificate(&id, None, &thumbprint);
    assert_eq!(
        peer_pod(cert, FIRST),
        Err(MintError::InvalidParameter(
            "peer certificate must identify its pod"
        ))
    );
}

#[test]
fn a_pod_instance_kill_does_not_match_an_unnamed_edge_at_the_matcher() {
    let edge = SpiffeId::parse("spiffe://dev.example/ns/edge/sa/portal")
        .unwrap_or_else(|error| panic!("{error}"));
    let killed = PodUid::parse("pod-00000000-0000-4000-8000-000000000108")
        .unwrap_or_else(|error| panic!("{error}"));
    let mut set = RevocationSet::new();
    set.insert(RevocationSelector::PodInstance(killed.clone()));
    // No instance on the certificate: this kill has nothing to match, and it does not
    // become a kill of the whole workload.
    assert!(set.check_edge(&edge, None).is_ok());
    assert!(matches!(
        set.check_edge(&edge, Some(&killed)),
        Err(MintError::Revoked {
            kind: "pod_uid",
            advisory: false,
        })
    ));
    // A different instance of the same workload is not the killed one.
    let sibling = PodUid::parse("pod-00000000-0000-4000-8000-000000000109")
        .unwrap_or_else(|error| panic!("{error}"));
    assert!(set.check_edge(&edge, Some(&sibling)).is_ok());
    // The same edge, still with no pod, is reached by a kill of its workload or tenant.
    set.insert(RevocationSelector::Workload(edge.clone()));
    assert!(matches!(
        set.check_edge(&edge, None),
        Err(MintError::Revoked {
            kind: "spiffe_id",
            advisory: false,
        })
    ));
    let mut tenant = RevocationSet::new();
    let namespace = edge
        .namespace()
        .unwrap_or_else(|| panic!("the edge id has a namespace"));
    tenant.insert(RevocationSelector::TenantNamespace(namespace));
    assert!(matches!(
        tenant.check_edge(&edge, None),
        Err(MintError::Revoked {
            kind: "tenant_namespace",
            advisory: false,
        })
    ));
}
