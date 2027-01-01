//! Runtime lifecycle, SIGHUP reload loops, background key refresh, outcome recovery,
//! and graceful shutdown for the `tatarus-extproc-server` binary.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tatarus_core::{Clock, SpiffeId};
use tatarus_extproc_server::deployment::{Deployment, EgressCertificateSource, WorkingKeyPolicy};
use tatarus_extproc_server::feed::FeedEvent;
use tatarus_extproc_server::files::check_node_identity;
use tatarus_extproc_server::write_control::{WriteAuthorityApi, WriteAuthorityConfig};
use tatarus_extproc_server::{ProcessingServer, ServerSettings};
use tatarus_net::{IdentitySource, ServerLimits, ServerTlsPolicy, serve, server_config};
use tatarus_token_api::{TokenServiceClient, verified_working_certificates};
use tokio::net::TcpListener;
use tokio::signal::unix::Signal;

use super::cli::NodeKeyArgs;

/// How often the identity files are checked for a renewed certificate.
pub(super) const IDENTITY_RELOAD_INTERVAL: Duration = Duration::from_secs(30);

/// How long one control-plane working-certificate fetch may take. Startup and
/// reload calls open a cold mutual-TLS connection to the Token Service rather
/// than sitting on an Envoy request's 250 ms hot-path exchange budget.
pub(super) const WORKING_CERTIFICATE_REFRESH_DEADLINE: Duration = Duration::from_secs(2);

pub(super) struct WriteAuthoritySpec {
    pub(super) listen: SocketAddr,
    pub(super) config: WriteAuthorityConfig,
}

pub(super) struct RuntimeParts {
    pub(super) node: tatarus_core::SpiffeId,
    pub(super) listen_addr: SocketAddr,
    pub(super) pilot_deadline: Option<tokio::time::Instant>,
    pub(super) max_in_flight: usize,
    pub(super) node_key: NodeKeyArgs,
    pub(super) node_chain: PathBuf,
    pub(super) envoys: BTreeSet<tatarus_core::SpiffeId>,
    pub(super) identity: Arc<IdentitySource>,
    pub(super) envoy_client: Option<Arc<IdentitySource>>,
    pub(super) egress_certificate: Option<Arc<EgressCertificateSource>>,
    pub(super) token_service: SpiffeId,
    pub(super) key_client: Option<TokenServiceClient>,
    pub(super) trust_domain: tatarus_core::TrustDomain,
    pub(super) hangup: Signal,
    pub(super) inputs: tatarus_extproc_server::files::Inputs,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) journal: Arc<tatarus_wal::outbox::OutcomeJournal>,
    pub(super) recorder: tatarus_dispatch_record::DispatchRecorder,
    pub(super) wal: tatarus_wal::WalClient,
    pub(super) terminate: Signal,
    pub(super) interrupt: Signal,
    pub(super) feed: tokio::task::JoinHandle<()>,
    pub(super) identity_reloader: tokio::task::JoinHandle<()>,
    pub(super) spool: Option<tatarus_receipt_spool::Spool>,
    pub(super) spool_recorder: Option<tatarus_receipt_spool::Recorder>,
    pub(super) write_authority: Option<WriteAuthoritySpec>,
}

pub(super) async fn finish<X>(deployment: Arc<Deployment<X>>, parts: RuntimeParts) -> Result<()>
where
    X: tatarus_extproc_server::deployment::ExchangeSource + 'static,
{
    let RuntimeParts {
        node,
        listen_addr,
        pilot_deadline,
        max_in_flight,
        node_key,
        node_chain,
        envoys,
        identity,
        envoy_client,
        egress_certificate,
        token_service,
        key_client,
        trust_domain,
        mut hangup,
        inputs,
        clock,
        journal,
        recorder,
        wal,
        terminate,
        interrupt,
        feed,
        identity_reloader,
        spool,
        spool_recorder,
        write_authority,
    } = parts;
    let server = ProcessingServer::new(
        deployment.clone(),
        ServerSettings {
            max_in_flight,
            ..ServerSettings::for_clients(envoys)
        },
    );
    let tls = server_config(
        identity.clone(),
        ServerTlsPolicy {
            allowed_trust_domains: BTreeSet::from([trust_domain.clone()]),
            require_pod_uid: true,
        },
    )
    .context("server TLS")?;

    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("listen on {listen_addr}"))?;
    eprintln!(
        "tatarus-extproc-server: serving on {} as node {node}",
        listener
            .local_addr()
            .map_or_else(|_| listen_addr.to_string(), |addr| addr.to_string())
    );

    let (write_stop, write_stopped) = tokio::sync::oneshot::channel::<()>();
    let write_task = if let Some(spec) = write_authority {
        let write_tls = server_config(
            identity.clone(),
            ServerTlsPolicy {
                allowed_trust_domains: BTreeSet::from([trust_domain]),
                require_pod_uid: true,
            },
        )
        .context("write-authority server TLS")?;
        let write_listener = TcpListener::bind(spec.listen)
            .await
            .with_context(|| format!("write-authority listen on {}", spec.listen))?;
        let bound = write_listener
            .local_addr()
            .map_or_else(|_| spec.listen.to_string(), |addr| addr.to_string());
        eprintln!("tatarus-extproc-server: write-authority control plane listening on {bound}");
        let api = Arc::new(WriteAuthorityApi::new(
            deployment.clone(),
            identity.clone(),
            spec.config,
        ));
        Some(tokio::spawn(async move {
            let report = serve(
                write_listener,
                write_tls,
                ServerLimits::default(),
                move |request, peer| {
                    let api = Arc::clone(&api);
                    async move { api.handle(request, &peer).await }
                },
                async move {
                    drop(write_stopped.await);
                },
            )
            .await;
            tracing::info!(
                connections_cut_off = report.connections_cut_off,
                "write-authority control plane stopped"
            );
        }))
    } else {
        None
    };

    let envoy_client_reloader = envoy_client
        .as_ref()
        .map(|client| client.spawn_reloader(IDENTITY_RELOAD_INTERVAL));
    let egress_cert_reloader = egress_certificate
        .as_ref()
        .map(|source| source.spawn_reloader(IDENTITY_RELOAD_INTERVAL));
    let refresh_now = Arc::new(tokio::sync::Notify::new());
    let key_refresh = {
        let deployment = deployment.clone();
        let client = key_client.clone();
        let refresh_now = refresh_now.clone();
        async move {
            let Some(client) = client else {
                std::future::pending::<()>().await;
                return;
            };
            let mut failed = false;
            loop {
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(5)) => {}
                    () = refresh_now.notified() => {}
                }
                let Some(deadline) =
                    tokio::time::Instant::now().checked_add(WORKING_CERTIFICATE_REFRESH_DEADLINE)
                else {
                    eprintln!("tatarus-extproc-server: key refresh deadline overflowed");
                    failed = true;
                    continue;
                };
                let result = match client.keys(deadline).await {
                    Ok(keys) => deployment
                        .refresh_working_certificates(keys.certificates)
                        .map_err(anyhow::Error::from),
                    Err(error) => Err(error.into()),
                };
                if result.is_err() && !failed {
                    eprintln!(
                        "tatarus-extproc-server: key refresh failed; existing key expiry remains enforced"
                    );
                } else if result.is_ok() && failed {
                    eprintln!("tatarus-extproc-server: key refresh recovered");
                }
                failed = result.is_err();
            }
        }
    };
    let restart = Arc::new(tokio::sync::Notify::new());
    let reloads = {
        let restart = restart.clone();
        let clock = clock.clone();
        let reload_journal = journal.clone();
        let refresh_now = refresh_now.clone();
        async move {
            while hangup.recv().await.is_some() {
                if pilot_deadline.is_some() {
                    // The co-hosted issuer pins its startup Registry. Drain
                    // instead of replacing only the processor's snapshot.
                    restart.notify_one();
                    continue;
                }
                let result = async {
                    let now = clock.now();
                    if let Some(client) = &key_client {
                        let installed = deployment
                            .try_with_engine(|engine| engine.policy_store().floor_version())
                            .context("engine unavailable during policy reload")?;
                        let mut reload =
                            inputs.reload_trust_and_policy_staged(now, false, installed)?;
                        deployment.check_trust(&reload.trust)?;
                        let version = reload.trust.registry.version();
                        let next_roots = reload.trust.roots.clone();
                        let deadline = tokio::time::Instant::now()
                            .checked_add(WORKING_CERTIFICATE_REFRESH_DEADLINE)
                            .context("working-certificate refresh deadline")?;
                        let swap = match client.keys(deadline).await {
                            Ok(response) => {
                                reload.trust.working_certificates = verified_working_certificates(
                                    response.certificates,
                                    &reload.trust.roots,
                                    &token_service,
                                    now,
                                )?;
                                deployment
                                    .replace_trust_and_policy_persisted(
                                        reload,
                                        WorkingKeyPolicy::Supplied,
                                        &inputs,
                                        now,
                                    )?
                                    .1
                            }
                            Err(error) => {
                                let swap = deployment
                                    .replace_trust_and_policy_persisted(
                                        reload,
                                        WorkingKeyPolicy::RetainVerified,
                                        &inputs,
                                        now,
                                    )?
                                    .1;
                                eprintln!(
                                    "tatarus-extproc-server: live key refresh failed during \
                                     SIGHUP ({error:#}); installed Registry version {version} \
                                     retaining previously verified working certificates"
                                );
                                refresh_now.notify_one();
                                swap
                            }
                        };
                        reload_journal.replace_roots(next_roots);
                        Ok::<_, anyhow::Error>((version, swap))
                    } else {
                        let installed = deployment
                            .try_with_engine(|engine| engine.policy_store().floor_version())
                            .context("engine unavailable during policy reload")?;
                        let reload = inputs.reload_trust_and_policy_staged(now, true, installed)?;
                        let version = reload.trust.registry.version();
                        let next_roots = reload.trust.roots.clone();
                        let swap = deployment
                            .replace_trust_and_policy_persisted(
                                reload,
                                WorkingKeyPolicy::Supplied,
                                &inputs,
                                now,
                            )?
                            .1;
                        reload_journal.replace_roots(next_roots);
                        Ok::<_, anyhow::Error>((version, swap))
                    }
                }
                .await;
                match result {
                    Ok((version, Some(swap))) => eprintln!(
                        "tatarus-extproc-server: trust reloaded, registry version {version}, \
                         policy bundle version {} -> {} (live accounting preserved)",
                        swap.previous_floor.0, swap.next_floor.0
                    ),
                    Ok((version, None)) => eprintln!(
                        "tatarus-extproc-server: trust reloaded, registry version {version}"
                    ),
                    Err(error) => eprintln!(
                        "tatarus-extproc-server: trust not reloaded, the loaded trust stays in use: \
                         {error:#}"
                    ),
                }
                let roots = deployment.trust().roots.clone();
                match node_key
                    .load(&node_chain, &roots, clock.now())
                    .and_then(|(next_node, next_audit)| {
                        check_node_identity(&next_node, &identity.current())?;
                        Ok((next_node, next_audit))
                    })
                    .and_then(|(next_node, next_audit)| {
                        if let Some(spool_recorder) = &spool_recorder {
                            recorder.rotate_signer_with(next_node, || {
                                spool_recorder.rotate_signer(next_audit)
                            })?;
                            eprintln!(
                                "tatarus-extproc-server: node audit key rotation queued for the \
                                 receipt spool"
                            );
                        } else {
                            recorder.rotate_signer(next_node)?;
                        }
                        Ok(())
                    }) {
                    Ok(()) => {
                        eprintln!("tatarus-extproc-server: node audit key reloaded");
                    }
                    Err(error) => eprintln!(
                        "tatarus-extproc-server: node audit key not reloaded, the loaded key stays \
                         in use: {error:#}"
                    ),
                }
                match identity.reload() {
                    Ok(()) => eprintln!("tatarus-extproc-server: identity reloaded"),
                    Err(error) => eprintln!(
                        "tatarus-extproc-server: identity not reloaded, the loaded identity stays \
                         in use: {error}"
                    ),
                }
                if let Some(exchange_identity) = &envoy_client {
                    match exchange_identity.reload() {
                        Ok(()) => {
                            eprintln!("tatarus-extproc-server: envoy client identity reloaded")
                        }
                        Err(error) => eprintln!(
                            "tatarus-extproc-server: envoy client identity not reloaded, the loaded \
                             identity stays in use: {error}"
                        ),
                    }
                }
                if let Some(egress_source) = &egress_certificate {
                    match egress_source.reload() {
                        Ok(()) => {
                            eprintln!("tatarus-extproc-server: envoy egress certificate reloaded")
                        }
                        Err(error) => eprintln!(
                            "tatarus-extproc-server: envoy egress certificate not reloaded, the \
                             loaded certificate stays in use: {error}"
                        ),
                    }
                }
            }
        }
    };
    // Start at once on restart. Recovery can outlive a caller but does not
    // own the connector or any means of repeating the business operation.
    let recovery_clock = clock.clone();
    let recovery = async move {
        // Reported when it changes: the count stays until an operator
        // archives the files, and the journal reports it again at start.
        let mut reported_undeliverable = 0usize;
        loop {
            match journal.recover(&wal, recovery_clock.now()).await {
                Ok(remaining) => {
                    if remaining > 0 {
                        tracing::warn!(remaining, "signed outcomes awaiting WAL quorum");
                    }
                    let undeliverable = journal.undeliverable();
                    if undeliverable != reported_undeliverable {
                        reported_undeliverable = undeliverable;
                        tracing::error!(
                            undeliverable,
                            "signed outcomes were set aside undelivered; resolve their operations"
                        );
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                Err(error) => {
                    // Compaction failure already closed journal capacity so new
                    // admissions stop. Keep serving so active streams can finish
                    // Gate 8 and keep retrying WAL appends for in-memory outcomes.
                    tracing::error!(
                        %error,
                        "outcome journal compaction failed; admission stopped, continuing WAL retries"
                    );
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    };
    let shutdown = async move {
        if let Some(deadline) = pilot_deadline {
            tokio::select! {
                () = stopped(terminate, interrupt) => {}
                () = restart.notified() => {}
                () = tokio::time::sleep_until(deadline) => {}
            }
        } else {
            stopped(terminate, interrupt).await;
        }
    };
    let report = tokio::select! {
        report = serve(
            listener,
            tls,
            ServerLimits::default(),
            server.handler(),
            shutdown,
        ) => report,
        () = reloads => bail!("the SIGHUP stream ended"),
        () = recovery => bail!("outcome journal recovery ended"),
        () = key_refresh => bail!("working-certificate refresh ended"),
    };
    write_stop.send(()).ok();
    if let Some(task) = write_task
        && let Err(error) = task.await
    {
        tracing::warn!(%error, "write-authority control plane task failed");
    }
    feed.abort();
    identity_reloader.abort();
    if let Some(task) = envoy_client_reloader {
        task.abort();
    }
    if let Some(task) = egress_cert_reloader {
        task.abort();
    }
    if let Some(spool) = spool {
        let shutdown = spool.shutdown(Duration::from_secs(5));
        if !shutdown.flushed {
            eprintln!(
                "tatarus-extproc-server: receipt spool stopped with {} undelivered at the shutdown deadline",
                shutdown.undelivered
            );
        }
    }
    eprintln!(
        "tatarus-extproc-server: stopped, {} connections cut off",
        report.connections_cut_off
    );
    Ok(())
}

pub(super) async fn fetch_working_certificates(
    client: &TokenServiceClient,
    roots: &tatarus_trust::TrustRoots,
    service: &SpiffeId,
    clock: &dyn Clock,
) -> Result<Vec<tatarus_crypto::dsse::Envelope>> {
    let deadline = tokio::time::Instant::now()
        .checked_add(WORKING_CERTIFICATE_REFRESH_DEADLINE)
        .context("working-certificate refresh deadline")?;
    let response = client.keys(deadline).await?;
    Ok(verified_working_certificates(
        response.certificates,
        roots,
        service,
        clock.now(),
    )?)
}

/// Prints what the revocation feed reports, once per change: a feed that
/// keeps failing the same way is reported once until it recovers.
pub(super) fn report_feed() -> impl FnMut(FeedEvent) {
    let mut last_loss: Option<String> = None;
    move |event| match event {
        FeedEvent::Subscribed { sequence } => {
            last_loss = None;
            eprintln!("tatarus-extproc-server: revocation feed subscribed at sequence {sequence}");
        }
        FeedEvent::Fresh { sequence } => {
            eprintln!("tatarus-extproc-server: revocation replica fresh at sequence {sequence}");
        }
        FeedEvent::Lost { reason, proof_held } => {
            if last_loss.as_deref() != Some(reason.as_str()) {
                let proof = if proof_held {
                    "the held proof ages until the next heartbeat"
                } else {
                    "no proof is held, so every call is refused"
                };
                eprintln!("tatarus-extproc-server: revocation feed lost: {reason}; {proof}");
                last_loss = Some(reason);
            }
        }
    }
}

/// Resolves on `SIGTERM` or `SIGINT`, through handlers installed at start.
async fn stopped(mut terminate: Signal, mut interrupt: Signal) {
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
}
