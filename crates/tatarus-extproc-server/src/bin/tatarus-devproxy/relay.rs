//! Per-workspace MCP relay. An operator gives one isolated workbench access
//! to one read. The host owns the credential, presentation key and spool.
//! Envoy and the Engine still decide every call, including repeated reads.

use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, ensure};
use bytes::Bytes;
use clap::Parser;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header::RETRY_AFTER};
use http_body_util::Full;
use hyper::body::{Body, Incoming};
use serde_json::{Value, json};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Clock, SpiffeId, SystemClock};
use tatarus_crypto::random::random_array;
use tatarus_extproc_server::files::read_seed;
use tatarus_mcp::SessionId;
use tatarus_net::{
    Address, Client, Destination, ExpectedServer, IdentityPaths, IdentitySource, WorkloadIdentity,
    empty_response, json_response, read_limited_within,
};
use tatarus_revocation_state::{
    local_file::open_private_read,
    receipt::{Decision, DecisionReceipt, Spool, arguments_hmac},
    signing_key_from_seed,
};
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::Instant;
use zeroize::Zeroizing;

const INPUT_LIMIT: usize = 4096;
const TIMEOUT: Duration = Duration::from_secs(10);
const RESOURCE: &str = "https://records.internal/mcp";
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const PROTOCOL: &str = "2025-11-25";

#[derive(Parser)]
#[command(about, version)]
pub(super) struct Options {
    /// Absolute Unix socket path in a private directory outside the workspace.
    #[arg(long)]
    pub(super) socket: PathBuf,
    /// Operator-owned, private, per-workspace credential directory.
    #[arg(long)]
    inputs: PathBuf,
    /// Local signed journal outside the workspace.
    #[arg(long)]
    receipts: PathBuf,
    /// Local stock Envoy listener, including its port.
    #[arg(long)]
    envoy: SocketAddr,
    /// Exact service identity required of that listener.
    #[arg(long)]
    envoy_id: SpiffeId,
}

pub(super) struct Relay {
    client: Client,
    destination: Destination,
    /// The session the gateway issued, once one has been opened.
    session: AsyncMutex<Option<HeaderValue>>,
    authorization: HeaderValue,
    record: String,
    arguments_tag: String,
    journal: Arc<Mutex<Spool>>,
}

fn private_value(path: &Path, limit: usize) -> Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    open_private_read(path)?
        .take(u64::try_from(limit)?.saturating_add(1))
        .read_to_string(&mut text)?;
    ensure!(
        !text.is_empty() && text.len() <= limit && text.bytes().all(|b| b.is_ascii_graphic()),
        "invalid private input"
    );
    Ok(text)
}

// The gateway emits a single delay in seconds. Reconstruct it from the
// number so no upstream text, dates or duplicate values reach the workspace.
fn retry_seconds(headers: &HeaderMap) -> Option<u32> {
    let mut values = headers.get_all(RETRY_AFTER).iter();
    let text = values.next()?.to_str().ok()?;
    if values.next().is_some() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// What the workspace is told when the gateway did not succeed: an empty
/// reply that keeps a throttle apart from a final refusal and never invites a
/// retry of a 504.
fn local_refusal<B>(response: &Response<B>) -> Option<Response<Full<Bytes>>> {
    let status = response.status();
    if matches!(status, StatusCode::TOO_MANY_REQUESTS | UNAVAILABLE) {
        let mut reply = empty_response(status);
        if let Some(seconds) = retry_seconds(response.headers()) {
            reply
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from(seconds));
        }
        return Some(reply);
    }
    if status == StatusCode::GATEWAY_TIMEOUT {
        return Some(empty_response(StatusCode::GATEWAY_TIMEOUT));
    }
    status
        .is_client_error()
        .then(|| empty_response(StatusCode::FORBIDDEN))
}

impl Relay {
    pub(super) fn open(options: &Options) -> Result<Self> {
        ensure!(options.envoy.ip().is_loopback(), "Envoy must be local");
        let inputs = &options.inputs;
        let identity = WorkloadIdentity::from_files(&IdentityPaths {
            certificate_chain: inputs.join("agent.pem"),
            private_key: inputs.join("agent.key"),
            trust_bundle: inputs.join("ca.pem"),
        })?;
        ensure!(
            identity.pod_uid().is_some(),
            "a pod-bound identity is required"
        );
        let token = private_value(&inputs.join("token"), tatarus_token::MAX_TOKEN_LEN)?;
        let bearer = Zeroizing::new(format!("Bearer {}", token.as_str()));
        let mut authorization = HeaderValue::from_str(&bearer)?;
        authorization.set_sensitive(true);
        let record = private_value(&inputs.join("record"), 64)?;
        ensure!(
            record
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
            "invalid record identifier"
        );
        let arguments = canonical_bytes_of(&json!({"record_id":record.as_str()}))?;
        let tag_key = read_seed(&inputs.join("arguments.key"))?;
        let audit_key = read_seed(&inputs.join("audit.key"))?;
        ensure!(tag_key != audit_key, "independent receipt keys required");
        let journal = Spool::open(
            &options.receipts,
            "devproxy",
            signing_key_from_seed(&audit_key)?,
        )?;
        Ok(Self {
            client: Client::new(IdentitySource::fixed(identity, Arc::new(SystemClock))),
            destination: Destination {
                address: Address::new(&options.envoy.ip().to_string(), options.envoy.port())?,
                expected: ExpectedServer::Exact(options.envoy_id.clone()),
            },
            session: AsyncMutex::new(None),
            authorization,
            record: record.to_string(),
            arguments_tag: arguments_hmac(&tag_key, &arguments),
            journal: Arc::new(Mutex::new(journal)),
        })
    }

    // The local transaction correlates observations at this relay only.
    // It never states that an unverified client supplied a delegation ID.
    async fn record(
        &self,
        trace: &str,
        decision: Decision,
        reason: &str,
        bound: bool,
    ) -> Result<()> {
        let receipt = DecisionReceipt {
            time_unix_ms: u64::try_from(SystemClock.now().0)?,
            trace_id: trace.to_owned(),
            txn: format!("local-{trace}"),
            target: RESOURCE.to_owned(),
            decision,
            reason_code: reason.to_owned(),
            arguments_hmac: bound.then(|| self.arguments_tag.clone()),
        };
        let journal = Arc::clone(&self.journal);
        tokio::task::spawn_blocking(move || {
            let mut spool = journal
                .lock()
                .map_err(|_| anyhow::anyhow!("journal unavailable"))?;
            spool.append(receipt).map(|_| ())
        })
        .await?
    }

    // Reconstruct the one permitted request. The caller cannot contribute
    // a credential, metadata, session, destination, tool or extra argument.
    async fn admit(&self, request: Request<impl Body>) -> Option<(u64, Vec<u8>)> {
        let headers = request.headers();
        if request.method() != Method::POST
            || request.uri() != "/mcp"
            || request.uri().authority().is_some()
            || !headers
                .keys()
                .all(|key| matches!(key.as_str(), "host" | "content-length" | "content-type"))
            || !headers.get_all("host").iter().eq(["localhost"])
            || !headers
                .get_all("content-type")
                .iter()
                .eq(["application/json"])
            || headers.get_all("content-length").iter().count() != 1
        {
            return None;
        }
        let length = headers
            .get("content-length")?
            .to_str()
            .ok()?
            .parse::<usize>()
            .ok()?;
        if !(1..=INPUT_LIMIT).contains(&length) {
            return None;
        }
        let body = read_limited_within(
            request.into_body(),
            INPUT_LIMIT,
            Instant::now().checked_add(TIMEOUT)?,
        )
        .await
        .ok()?;
        if body.len() != length {
            return None;
        }
        let rpc: Value = parse_as(&body, &Limits::new(INPUT_LIMIT, 8, 32)).ok()?;
        let id = rpc.get("id")?.as_u64()?;
        let expected = json!({
            "id":id, "jsonrpc":"2.0", "method":"tools/call",
            "params":{"name":"get_record", "arguments":{"record_id":self.record}}
        });
        if rpc != expected {
            return None;
        }
        Some((id, canonical_bytes_of(&expected).ok()?))
    }

    /// Sends one message to the gateway as the workspace's identity.
    async fn send(
        &self,
        message: Vec<u8>,
        session: Option<&HeaderValue>,
        deadline: Instant,
    ) -> Result<Response<Incoming>> {
        let mut request = Request::post(RESOURCE)
            .header("content-type", "application/json")
            .header("authorization", self.authorization.clone());
        if let Some(session) = session {
            request = request
                .header("mcp-protocol-version", PROTOCOL)
                .header("mcp-session-id", session.clone());
        }
        let request = request.body(Full::new(Bytes::from(message)))?;
        Ok(self
            .client
            .send_until(&self.destination, request, deadline)
            .await?)
    }

    /// The session calls are sent under, or the reply that says why there is
    /// none. The gateway issues it, so one is opened on first use, and again
    /// after the gateway stops holding it.
    async fn session(
        &self,
        deadline: Instant,
    ) -> Result<std::result::Result<HeaderValue, Response<Full<Bytes>>>> {
        let mut held = self.session.lock().await;
        if let Some(session) = held.as_ref() {
            return Ok(Ok(session.clone()));
        }
        let initialize = canonical_bytes_of(&json!({
            "jsonrpc":"2.0", "id":0, "method":"initialize",
            "params":{
                "protocolVersion":PROTOCOL, "capabilities":{},
                "clientInfo":{"name":"tatarus-devproxy", "version":env!("CARGO_PKG_VERSION")}
            }
        }))?;
        let response = self.send(initialize, None, deadline).await?;
        if let Some(refused) = local_refusal(&response) {
            return Ok(Err(refused));
        }
        ensure!(response.status() == StatusCode::OK, "gateway unavailable");
        let issued = SessionId::from_headers(response.headers())?
            .ok_or_else(|| anyhow::anyhow!("the gateway issued no session"))?;
        read_limited_within(response.into_body(), INPUT_LIMIT, deadline).await?;
        let mut session = HeaderValue::from_str(issued.expose())?;
        session.set_sensitive(true);
        let initialized =
            canonical_bytes_of(&json!({"jsonrpc":"2.0", "method":"notifications/initialized"}))?;
        let response = self.send(initialized, Some(&session), deadline).await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(Err(empty_response(UNAVAILABLE)));
        }
        if let Some(refused) = local_refusal(&response) {
            return Ok(Err(refused));
        }
        ensure!(
            response.status() == StatusCode::ACCEPTED,
            "gateway unavailable"
        );
        read_limited_within(response.into_body(), INPUT_LIMIT, deadline).await?;
        *held = Some(session.clone());
        Ok(Ok(session))
    }

    async fn forward(&self, id: u64, call: Vec<u8>) -> Result<Response<Full<Bytes>>> {
        let deadline = Instant::now()
            .checked_add(TIMEOUT)
            .ok_or_else(|| anyhow::anyhow!("gateway deadline overflow"))?;
        let session = match self.session(deadline).await? {
            Ok(session) => session,
            Err(refused) => return Ok(refused),
        };
        let response = self.send(call, Some(&session), deadline).await?;
        if response.status() == StatusCode::NOT_FOUND {
            // The gateway no longer holds the session: it restarted, or the
            // route's entry changed. Open another for the next request, and
            // leave it to the workspace whether to make this one again.
            self.session.lock().await.take_if(|held| *held == session);
            return Ok(empty_response(UNAVAILABLE));
        }
        if let Some(refused) = local_refusal(&response) {
            return Ok(refused);
        }
        ensure!(response.status() == StatusCode::OK, "gateway unavailable");
        let body = read_limited_within(response.into_body(), 1024 * 1024, deadline).await?;
        let answer: Value = parse_as(&body, &Limits::default())?;
        let record = answer
            .pointer("/result/structuredContent/id")
            .and_then(Value::as_str);
        ensure!(
            answer.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
                && answer.get("id").and_then(Value::as_u64) == Some(id)
                && answer.get("error").is_none()
                && answer.pointer("/result/isError").is_none_or(|v| v == false)
                && record == Some(self.record.as_str()),
            "unmatched response"
        );
        Ok(json_response(StatusCode::OK, body))
    }

    pub(super) async fn handle(
        &self,
        request: Request<impl Body>,
    ) -> Result<Response<Full<Bytes>>> {
        let trace = format!("{:032x}", u128::from_be_bytes(random_array()?));
        let Some((id, call)) = self.admit(request).await else {
            self.record(&trace, Decision::Deny, "request_refused", false)
                .await?;
            return Ok(empty_response(StatusCode::FORBIDDEN));
        };
        // Record before sending. A pending entry with no terminal record
        // requires reconciliation and must never trigger automatic replay.
        self.record(&trace, Decision::Hold, "gateway_pending", true)
            .await?;
        let response = self
            .forward(id, call)
            .await
            .unwrap_or_else(|_| empty_response(UNAVAILABLE));
        let (decision, reason) = match response.status() {
            StatusCode::OK => (Decision::Allow, "read_returned"),
            StatusCode::FORBIDDEN => (Decision::Deny, "gateway_refused"),
            StatusCode::TOO_MANY_REQUESTS => (Decision::Deny, "gateway_throttled"),
            StatusCode::GATEWAY_TIMEOUT => (Decision::Unavailable, "gateway_outcome_unknown"),
            _ => (Decision::Unavailable, "gateway_unavailable"),
        };
        self.record(&trace, decision, reason, true).await?;
        Ok(response)
    }
}
