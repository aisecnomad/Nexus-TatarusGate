//! A decision input, and a stand-in for OPA: a Unix socket that answers each
//! request with what the test scripted and keeps what it was sent.

// Each test file uses a different part of this module.
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use serde_json::json;
use tatarus_advisor_opa::{DecisionPath, OpaAdvisor, OpaConfig};
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody,
    Namespace, ScopeName, SpiffeId, Subject, TaintFlags, TaintView, ToolName, TrustTier,
};
use tatarus_engine::{AdvisorFailure, AdvisorVerdict, PolicyAdvisorPort as _};
use tatarus_net::PeerCredPolicy;
use tatarus_policy::{
    CallContext, DecisionInput, PolicyAction, Principal, Tool, VerifiedApprovals,
};
use tempfile::TempDir;

pub(crate) const PATH: &str = "/v1/data/tatarus/advisor/decision";
/// Longer than any deadline a configuration may set.
pub(crate) const LONG: Duration = Duration::from_millis(400);

pub(crate) fn owner() -> Namespace {
    Namespace::parse("opa").unwrap()
}

/// An agent of the finance team asking to refund `amount` cents.
pub(crate) fn refund(amount: u64) -> DecisionInput {
    DecisionInput {
        dispatch: None,
        principal: Principal {
            id: SpiffeId::parse("spiffe://prod.example/ns/finance/sa/refund-bot").unwrap(),
            entry: BackendName::parse("refund-bot").unwrap(),
            trust_tier: TrustTier::new(1).unwrap(),
            autonomy_level: AutonomyLevel::L3,
        },
        action: PolicyAction::ToolsCall,
        resource: Tool {
            namespace: Namespace::parse("finance").unwrap(),
            backend: BackendName::parse("erp").unwrap(),
            name: ToolName::parse("issue_refund").unwrap(),
            classes: ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction])),
            effect: Effect::Additive,
            server_trust_tier: TrustTier::new(1).unwrap(),
            agentic: false,
        },
        context: CallContext {
            task_grant: Default::default(),
            sub: Subject::parse("usr_3f9a1c2b7d4e5f60").unwrap(),
            scope: BTreeSet::from([ScopeName::parse("ledger:write").unwrap()]),
            tree: TaintView::Known(TaintFlags::CLEAN),
            input: json!({ "amount_cents": amount, "note": "line one\nline \"two\"" }),
            arg_zones: json!({ "amount_cents": 2, "note": 2 }),
            record_in_task_scope: true,
            mode: EnforcementMode::Gateway,
            high_assurance: false,
            hops_left: 2,
            key_custody: KeyCustody::Hardware,
            approved_rules: VerifiedApprovals::none(),
        },
    }
}

/// What the stand-in does with one connection.
pub(crate) enum Script {
    /// Answer with this status line and body.
    Answer(&'static str, Vec<u8>),
    /// Read the request and say nothing until the test ends.
    Silence,
    /// Send the head and half the body, then nothing.
    HalfABody(Vec<u8>),
    /// Send the head and half the body, then close.
    CutShort(Vec<u8>),
    /// Close the connection without an answer.
    HangUp,
    /// Answer `200` with this body after a pause.
    After(Duration, Vec<u8>),
    /// Hold this reply until the test observes the caller's deadline.
    OnRelease(Receiver<()>, Vec<u8>),
    /// Write these bytes as they are, and close.
    Raw(Vec<u8>),
}

/// One request as the stand-in received it.
pub(crate) struct Received {
    pub(crate) head: String,
    pub(crate) body: Vec<u8>,
}

pub(crate) struct FakeOpa {
    _dir: TempDir,
    pub(crate) socket: PathBuf,
    scripts: Sender<Script>,
    pub(crate) received: Receiver<Received>,
    connections: Arc<AtomicUsize>,
}

fn read_request(stream: &mut UnixStream) -> Option<Received> {
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let split = bytes.windows(4).position(|window| window == b"\r\n\r\n");
        if let Some(at) = split {
            let head = String::from_utf8_lossy(&bytes[..at]).into_owned();
            let length: usize = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse().ok())?
                })
                .unwrap_or(0);
            let mut body = bytes[at.saturating_add(4)..].to_vec();
            while body.len() < length {
                let read = stream.read(&mut chunk).ok()?;
                if read == 0 {
                    return None;
                }
                body.extend_from_slice(&chunk[..read]);
            }
            return Some(Received { head, body });
        }
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        bytes.extend_from_slice(&chunk[..read]);
    }
}

fn head(status: &str, length: usize) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n"
    )
}

impl FakeOpa {
    pub(crate) fn start() -> Self {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("opa.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let (scripts, next) = channel::<Script>();
        let (seen, received) = channel();
        let connections = Arc::new(AtomicUsize::new(0));
        let accepted = connections.clone();
        std::thread::spawn(move || {
            // Connections that must stay open are kept until the test ends.
            let mut held = Vec::new();
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                accepted.fetch_add(1, Ordering::SeqCst);
                let Ok(script) = next.recv() else { break };
                let Some(request) = read_request(&mut stream) else {
                    continue;
                };
                if seen.send(request).is_err() {
                    break;
                }
                match script {
                    Script::Answer(status, body) => {
                        stream.write_all(head(status, body.len()).as_bytes()).ok();
                        stream.write_all(&body).ok();
                    }
                    Script::HalfABody(body) => {
                        stream.write_all(head("200 OK", body.len()).as_bytes()).ok();
                        stream.write_all(&body[..body.len() / 2]).ok();
                        held.push(stream);
                    }
                    Script::CutShort(body) => {
                        stream.write_all(head("200 OK", body.len()).as_bytes()).ok();
                        stream.write_all(&body[..body.len() / 2]).ok();
                    }
                    Script::Silence => held.push(stream),
                    Script::HangUp => {}
                    Script::After(pause, body) => {
                        std::thread::sleep(pause);
                        stream.write_all(head("200 OK", body.len()).as_bytes()).ok();
                        stream.write_all(&body).ok();
                    }
                    Script::OnRelease(release, body) => {
                        if release.recv().is_ok() {
                            stream.write_all(head("200 OK", body.len()).as_bytes()).ok();
                            stream.write_all(&body).ok();
                        }
                    }
                    Script::Raw(bytes) => {
                        stream.write_all(&bytes).ok();
                    }
                }
            }
        });
        Self {
            _dir: dir,
            socket,
            scripts,
            received,
            connections,
        }
    }

    /// How many connections the stand-in has accepted.
    pub(crate) fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// Consults `advisor` about `input` with `script` queued for it, and
    /// returns the answer with the request the stand-in read.
    ///
    /// When the answer is a timeout the question is asked again, a few
    /// times. The tests that use this are about what an answer means, and
    /// the longest deadline an adapter takes is 50 ms, which a busy machine
    /// can miss. A test about the deadline itself does not use it.
    pub(crate) fn ask(
        &self,
        advisor: &mut OpaAdvisor,
        input: &DecisionInput,
        script: impl Fn() -> Script,
    ) -> (Result<AdvisorVerdict, AdvisorFailure>, Option<Received>) {
        let mut last = (Err(AdvisorFailure::Timeout), None);
        for _ in 0..8 {
            self.next(script());
            let answer = advisor.consult(input);
            let request = self.received.recv_timeout(LONG).ok();
            last = (answer, request);
            if last.0 != Err(AdvisorFailure::Timeout) {
                break;
            }
        }
        last
    }

    /// [`FakeOpa::ask`] about a small refund, with a `200` and `body`.
    pub(crate) fn answer_to(
        &self,
        advisor: &mut OpaAdvisor,
        body: &str,
    ) -> Result<AdvisorVerdict, AdvisorFailure> {
        self.ask(advisor, &refund(1), || {
            Script::Answer("200 OK", body.as_bytes().to_vec())
        })
        .0
    }

    pub(crate) fn next(&self, script: Script) {
        self.scripts.send(script).unwrap();
    }

    pub(crate) fn answer(&self, body: &str) {
        self.next(Script::Answer("200 OK", body.as_bytes().to_vec()));
    }

    /// An adapter for this stand-in, which runs as the test's own account.
    pub(crate) fn advisor(&self, deadline: Duration) -> OpaAdvisor {
        advisor_at(&self.socket, me(), deadline)
    }
}

/// The account this test runs as, which is the account its stand-in runs as.
pub(crate) fn me() -> PeerCredPolicy {
    PeerCredPolicy {
        uid: rustix::process::geteuid().as_raw(),
        gid: None,
    }
}

pub(crate) fn advisor_at(socket: &Path, server: PeerCredPolicy, deadline: Duration) -> OpaAdvisor {
    OpaAdvisor::start(OpaConfig {
        deadline,
        ..OpaConfig::local(socket, server, DecisionPath::parse(PATH).unwrap(), owner())
    })
    .unwrap()
}
