//! Certificate validity and pod identity checks.

use std::time::Duration;

use tatarus_core::{PodUid, Sha256Digest, SpiffeId, UnixMillis};

use super::{Certificate, MintError, peer_pod};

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
