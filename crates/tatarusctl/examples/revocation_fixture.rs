//! Generate fresh loopback identities and policy for the local mTLS drill.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Clock, KeyCustody, PersonId, PodUid, SpiffeId, SystemClock, TrustDomain};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, sha256};
use tatarus_devpki::DevCa;
use tatarus_trust::{
    Role, TrustRoot, TrustRootsDocument, TrustSigner, payload_type, sign_statement,
};

fn write_new(path: &Path, contents: &[u8]) -> Result<()> {
    let mut output = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    output.write_all(contents)?;
    Ok(())
}

fn svid(ca: &DevCa, output: &Path, identity: &SpiffeId, pod: &str) -> Result<Value> {
    fs::create_dir(output)?;
    let uid = PodUid::parse(pod)?;
    let issued = ca.issue_workload(
        identity,
        Some(&uid),
        Duration::from_secs(3600),
        SystemClock.now(),
    )?;
    let cert = output.join("cert.pem");
    let key = output.join("key.pem");
    let bundle = output.join("bundle.pem");
    write_new(&cert, issued.cert_chain_pem().as_bytes())?;
    write_new(&key, issued.private_key_pem().as_bytes())?;
    write_new(&bundle, ca.bundle_pem().as_bytes())?;
    Ok(json!({"certificate_chain": cert, "private_key": key, "trust_bundle": bundle}))
}

enum FixtureIdentity {
    Pem(Box<DevCa>),
    WorkloadApi(PathBuf),
}

impl FixtureIdentity {
    fn configuration(&self, output: &Path, id: &SpiffeId, pod: &str) -> Result<Value> {
        match self {
            Self::Pem(ca) => svid(ca, output, id, pod),
            Self::WorkloadApi(socket) => Ok(json!({
                "workload_api_socket": socket, "spiffe_id": id,
            })),
        }
    }
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let output = PathBuf::from(args.next().context("fixture directory")?);
    let port = args
        .next()
        .context("listener port")?
        .to_string_lossy()
        .parse::<u16>()?;
    let count = args
        .next()
        .context("reader count")?
        .to_string_lossy()
        .parse::<u16>()?;
    ensure!(
        port > 0 && (1..=64).contains(&count),
        "use a nonzero loopback port and 1–64 readers"
    );
    let (domain, identity_source, pod_ids) = match args.next() {
        Some(flag) if flag == "--workload-api" => {
            let socket = PathBuf::from(args.next().context("Workload API socket")?);
            ensure!(
                socket.is_absolute(),
                "use an absolute Workload API socket path"
            );
            let domain = args.next().context("SPIRE trust domain")?;
            let domain = TrustDomain::parse(domain.to_str().context("UTF-8 trust domain")?)?;
            (domain, FixtureIdentity::WorkloadApi(socket), None)
        }
        uids => {
            let domain = TrustDomain::parse("drill.example")?;
            let identity_source = FixtureIdentity::Pem(Box::new(DevCa::generate(&domain)?));
            (domain, identity_source, uids.map(read_pod_ids).transpose()?)
        }
    };
    if let Some(pods) = &pod_ids {
        ensure!(
            pods.len() == usize::from(count).saturating_add(1),
            "expected one authority UID followed by one UID per reader"
        );
    }
    ensure!(
        args.next().is_none(),
        "expected a fixture directory, port and reader count with an optional identity mode"
    );
    let authority = SpiffeId::parse(&format!("spiffe://{domain}/ns/rehearsal/sa/authority"))?;
    let server_pod = pod_ids
        .as_ref()
        .and_then(|pods| pods.first())
        .map_or("authority-pod", PodUid::as_str);
    let server =
        identity_source.configuration(&output.join("authority"), &authority, server_pod)?;
    let root = SigningKey::generate(SignatureAlgorithm::Es256)?;
    let admin = SigningKey::generate(SignatureAlgorithm::Ed25519)?;
    let now = SystemClock.now();
    let expires = now.plus(Duration::from_secs(3600));
    let roots = TrustRootsDocument::new(
        domain.clone(),
        1,
        KeyCustody::Evaluation,
        vec![TrustRoot {
            class: tatarus_crypto::keymanager::RootKeyClass::Issuer,
            key: root.public_key(),
            not_before: now,
            not_after: expires,
        }],
        vec![TrustSigner {
            subject: PersonId::parse("person:rehearsal-admin")?,
            key: admin.public_key(),
            roles: [Role::PlatformAdmin].into(),
            not_after: expires,
        }],
    )
    .to_canonical_bytes()?;
    let root_path = output.join("roots.json");
    let policy_path = output.join("readers.dsse.json");
    let mut readers = Vec::new();
    for index in 0..count {
        let reader = SpiffeId::parse(&format!("spiffe://{domain}/ns/rehearsal/sa/reader-{index}"))?;
        let local_reader = format!("reader-{index}");
        let pod = pod_ids
            .as_ref()
            .and_then(|pods| pods.get(usize::from(index).saturating_add(1)))
            .map_or(local_reader.as_str(), PodUid::as_str);
        let identity = identity_source.configuration(&output.join(&local_reader), &reader, pod)?;
        write_new(
            &output.join(format!("reader-{index}.json")),
            &canonical_bytes_of(&json!({
                "host": "127.0.0.1", "port": port, "authority": authority, "identity": identity,
            }))?,
        )?;
        readers.push(reader);
    }
    write_new(&root_path, &roots)?;
    let payload = canonical_bytes_of(&json!({
        "cluster": "local-drill", "version": 1, "authority": authority, "readers": readers,
    }))?;
    write_new(
        &policy_path,
        &canonical_bytes_of(&sign_statement(
            payload_type::REVOCATION_READERS,
            &payload,
            &[&admin],
        )?)?,
    )?;
    write_new(
        &output.join("server.json"),
        &canonical_bytes_of(&json!({
            "bind": format!("127.0.0.1:{port}"), "identity": server, "trust_roots": root_path,
            "trust_roots_sha256": sha256(&roots), "reader_policy": policy_path,
        }))?,
    )?;
    Ok(())
}

fn read_pod_ids(path: std::ffi::OsString) -> Result<Vec<PodUid>> {
    let mut json = Vec::new();
    let limits = Limits::new(8192, 4, 100);
    fs::File::open(path)?.take(8193).read_to_end(&mut json)?;
    Ok(parse_as(&json, &limits)?)
}
