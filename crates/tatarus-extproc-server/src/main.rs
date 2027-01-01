//! The processing server as a service.
//!
//! `serve` answers Envoy's `ext_authz` and `ext_proc` services for the
//! governed routes of one trust domain, over gRPC on mutual TLS, with the
//! Release 1a [`Deployment`]: the signed Registry, trust roots and Token
//! Service working certificates; the decision Engine over the signed platform
//! policy bundle; a revocation replica kept current from the authority's
//! distribution service; and the dispatch recorder, which signs intents and
//! outcomes with the node's audit key and writes them to the WAL replicas.
//!
//! Envoy's `ext_authz` filter for a governed route must set
//! `include_peer_certificate: true` and `encode_raw_headers: true`; a `Check`
//! with its headers in the map form is refused (see the crate's
//! documentation).
//!
//! Nothing is served until every input has verified. At start the server
//! refuses trust roots that are not the pinned document, a Registry or policy
//! bundle that is not signed by enough reviewers or is older than one this
//! node accepted, a bundle proved against another Cedar schema than the one
//! the Registry generates, an empty working-certificate set, a node key that
//! others can read, a node chain that claims hardware custody for a key held
//! in a file, and a node chain for another workload or pod than the one this
//! node's certificate names. Until the feed has verified a heartbeat from
//! the revocation authority, every call is refused.
//!
//! `SIGHUP` reloads the trust roots, the Registry, the working certificates,
//! and (when updated) the signed platform policy bundle as one unit while
//! preserving live budget, behaviour, and open-operation accounting, as well
//! as the node's audit key and chain, the workload identity, and any keyless
//! public egress certificate chain. A reload that fails keeps what is in use
//! and says so on stderr. The workload identity (and public egress chain) is
//! also re-read every [`IDENTITY_RELOAD_INTERVAL`], and is held to the SPIFFE
//! ID it started with.
//!
//! What the server and its libraries log at `INFO` or above goes to stderr,
//! one line an event, with every value from a peer quoted and escaped (see
//! [`tatarus_extproc_server::log`]): the reason behind a refusal, and a
//! filter configured in a way the server cannot use. The process's own
//! start, reload and feed messages are plain lines beside them.
//!
//! At gate 7 the server asks the Token Service, over mutual TLS, for a token
//! for the route's backend as the agent whose certificate Envoy forwarded
//! ([`TokenServiceExchange`]). The backend accepts that token only from a
//! connection that presents the certificate bound in `cnf.x5t#S256`, and that
//! connection is Envoy's. In recommended keyless mode, pass
//! `--envoy-client-certificate-chain` and `--keyless-egress-binding` (without
//! `--envoy-client-private-key`): this server authenticates under its own
//! SVID and forwards Envoy's verified public certificate chain so Envoy's
//! private key is never mounted into this pod. In legacy mode, pass
//! `--envoy-client-certificate-chain` and `--envoy-client-private-key`.
//! Without those flags, token exchange presents this server's own certificate
//! and Envoy must present that same certificate upstream.
//!
//! Release 1a limits, stated:
//!
//! - Exchange serves operation-bound, low-impact reads. An optional signed
//!   grant can bind the annotation task and record. The human ticket and
//!   agent proof still require the trusted approval host before a write.
//!   Only `--engineering-approval-pilot` co-hosts it with the Token Service.
//!   That mode shares both identities, accepts one private confirmation,
//!   and drains on expiry or SIGHUP. Keep it isolated from production.
//! - Policy bundles hot-reload in place on `SIGHUP` while preserving live
//!   budgets, behaviour history, and open operations; a process restart
//!   preserves accounting only when `--accounting-dir` is enabled.

#![expect(
    clippy::print_stderr,
    reason = "the service writes operator diagnostics to stderr"
)]

mod cli;
mod pilot;
mod reload;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use tatarus_core::{Clock, ResourceUri, Sha256Digest, SpiffeId, SystemClock, TrustDomain};
use tatarus_dispatch_record::{DEFAULT_MAX_CALL_WINDOW, DispatchRecorder, RecorderConfig};
use tatarus_engine::{BudgetLedger, BudgetPolicy, DecisionEngine, GrantJournal};
use tatarus_extproc_server::approval_host::annotation::AnnotationAdmission;
use tatarus_extproc_server::deployment::{
    CallerLimits, Deployment, DeploymentConfig, EgressCertificateSource, ExchangeSource,
    MtlsInventory, PostgresGrantCounter, PostgresGrantCounterConfig, RelationshipRecordCheck,
    SecurityAdapters, TokenServiceExchange, attach_gates,
};
use tatarus_extproc_server::feed::follow;
use tatarus_extproc_server::files::{
    InputPaths, Inputs, check_node_identity, load_revocation_journal_budget, read_public_key,
};
use tatarus_extproc_server::write_control::{DEFAULT_DESK_TIMEOUT, WriteAuthorityConfig};
use tatarus_mcp::Implementation;
use tatarus_net::{Client, IdentityPaths, IdentitySource};
use tatarus_revocation_api::DistributionClient;
use tatarus_token_api::TokenServiceClient;
use tatarus_wal::outbox::OutcomeJournal;
use tatarus_wal::{MtlsTransport, WalClient};
use tokio::signal::unix::{SignalKind, signal};

use cli::{Args, Command, ServeArgs, parse_address, replication};
use reload::{
    IDENTITY_RELOAD_INTERVAL, RuntimeParts, WriteAuthoritySpec, fetch_working_certificates, finish,
    report_feed,
};

/// The name this gateway gives itself in `_meta` of forwarded calls.
const IMPLEMENTATION_NAME: &str = "tatarus-gateway";

/// How long the exchange port blocks a call beyond the exchange deadline,
/// waiting for the client's own answer: `tatarus_extproc`'s port waits this
/// much longer, so a message timeout must leave room for it.
const EXCHANGE_GRACE: Duration = Duration::from_millis(100);

#[tokio::main]
async fn main() -> Result<()> {
    // First, so that what the server and its libraries log from here on
    // reaches standard error: a refusal's reason, a misconfigured filter.
    if let Err(error) = tatarus_extproc_server::log::install() {
        eprintln!("tatarus-extproc-server: no log: {error}");
    }
    match Args::parse().command {
        Command::Serve(args) => Box::pin(run(*args)).await,
        Command::AuditLedger(args) => tatarus_extproc_server::audit_receiver::run(args).await,
    }
}

async fn run(args: ServeArgs) -> Result<()> {
    // Installed before anything else: until a handler is installed, SIGHUP's
    // default action ends the process, so a reload sent while the server
    // starts would stop it instead.
    let mut hangup = signal(SignalKind::hangup()).context("SIGHUP handler")?;
    let mut terminate = signal(SignalKind::terminate()).context("SIGTERM handler")?;
    let mut interrupt = signal(SignalKind::interrupt()).context("SIGINT handler")?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);

    // Every flag is checked before a file is read or a version guard moves.
    let trust_domain = TrustDomain::parse(&args.trust_domain).context("--trust-domain")?;
    let envoys = args
        .envoys
        .iter()
        .map(|id| SpiffeId::parse(id).with_context(|| format!("--envoy {id}")))
        .collect::<Result<BTreeSet<_>>>()?;
    for envoy in &envoys {
        ensure!(
            envoy.trust_domain() == trust_domain.as_str(),
            "--envoy {envoy} is not in {trust_domain}"
        );
    }
    let message_timeout = Duration::from_millis(args.message_timeout_ms);
    ensure!(
        !message_timeout.is_zero() && message_timeout <= DEFAULT_MAX_CALL_WINDOW,
        "--message-timeout-ms must be above zero and at most {} ms, the longest call the recorder \
         accepts",
        DEFAULT_MAX_CALL_WINDOW.as_millis()
    );
    ensure!(args.max_in_flight > 0, "--max-in-flight must be above zero");
    ensure!(
        args.max_in_flight <= tokio::sync::Semaphore::MAX_PERMITS,
        "--max-in-flight exceeds the worker semaphore limit of {}",
        tokio::sync::Semaphore::MAX_PERMITS
    );
    let caller_limits = CallerLimits::new(
        args.max_in_flight,
        args.max_in_flight_per_tenant,
        args.max_in_flight_per_tree,
    )
    .context("--max-in-flight-per-tenant and --max-in-flight-per-tree")?;
    let intent_wait = Duration::from_millis(args.intent_wait_ms);
    let exchange_deadline = Duration::from_millis(args.exchange_deadline_ms);
    ensure!(
        !exchange_deadline.is_zero(),
        "--exchange-deadline-ms must be above zero"
    );
    let inventory_deadline = Duration::from_millis(args.inventory_deadline_ms);
    ensure!(
        !inventory_deadline.is_zero(),
        "--inventory-deadline-ms must be above zero"
    );
    // The request body's message waits on inventory, intent and then on its
    // exchange. Envoy ends a stream whose message is not answered within
    // its timeout, so a timeout shorter than the waits would end calls the
    // server is still answering. With the bound on the message timeout
    // above, this also bounds the waits.
    let waits = intent_wait
        .checked_add(inventory_deadline)
        .and_then(|waits| waits.checked_add(exchange_deadline))
        .and_then(|waits| waits.checked_add(EXCHANGE_GRACE))
        .context("--inventory-deadline-ms, --intent-wait-ms and --exchange-deadline-ms")?;
    ensure!(
        message_timeout > waits,
        "--message-timeout-ms must be longer than --inventory-deadline-ms, --intent-wait-ms and --exchange-deadline-ms \
         together, plus {} ms",
        EXCHANGE_GRACE.as_millis()
    );
    let token_service = SpiffeId::parse(&args.token_service).context("--token-service")?;
    let token_service_address =
        parse_address(&args.token_service_address).context("--token-service-address")?;
    let config = DeploymentConfig {
        issuer: ResourceUri::parse(&args.issuer).context("--issuer")?,
        token_service: token_service.clone(),
        implementation: Implementation::new(IMPLEMENTATION_NAME, env!("CARGO_PKG_VERSION"))
            .context("implementation name")?,
        message_timeout,
        intent_wait,
        estimated_units: args.estimated_units,
        caller_limits,
    };
    let authority = parse_address(&args.revocation_authority).context("--revocation-authority")?;
    let authority_id =
        SpiffeId::parse(&args.revocation_authority_id).context("--revocation-authority-id")?;
    let replication = replication(&args.wal_replicas, args.wal_quorum)?;
    let journal_dir = args.state_dir.join("dispatch-outcomes");
    if args.test_environment_evaluation_custody {
        eprintln!(
            "tatarus-extproc-server: test-environment evaluation custody is enabled; \
             production qualification still refuses this custody"
        );
    }
    let pilot_bind = args
        .engineering_approval_pilot
        .map(|directory| {
            pilot::check_binds_for(
                args.listen,
                &args.token_service_address,
                args.test_environment_approval_listen,
            )
            .map(|bind| (directory, bind))
        })
        .transpose()?;
    if args.evaluation_adapters && args.security_adapters.is_some() {
        bail!("--evaluation-adapters cannot be combined with --security-adapters");
    }
    if !args.evaluation_adapters && args.security_adapters.is_none() {
        bail!(
            "security adapters are required; pass --security-adapters, or --evaluation-adapters \
             for an evaluation process that does not enforce Gate 5, the OPA advisor, the \
             receipt spool or the vault broker"
        );
    }
    ensure!(
        args.security_adapters.is_none() || args.accounting_dir.is_some(),
        "--security-adapters requires --accounting-dir on persistent storage; initialize once with --initialize-accounting and resume without that flag"
    );
    check_write_counter(
        args.security_adapters.as_deref(),
        args.write_authority_listen,
        args.grant_counter_dir.as_deref(),
        args.grant_counter_postgres.as_deref(),
    )?;
    let roots = Sha256Digest::from_hex(&args.trust_roots_sha256).context("--trust-roots-sha256")?;
    let paths = InputPaths {
        trust_roots: args.trust_roots,
        trust_roots_sha256: roots,
        registry: args.registry,
        working_certificates: args.working_certificates,
        policy_bundle: args.policy_bundle,
        state_directory: args.state_dir,
    };

    let revocation_journal_budget =
        load_revocation_journal_budget(args.revocation_journal_budget.as_deref())
            .context("--revocation-journal-budget")?;

    // Pinned to the SPIFFE ID it starts with: the audit key is certified for
    // that workload, and a reload must not make this node another one.
    let sender_bundle = args
        .sender_trust_bundle
        .unwrap_or_else(|| args.trust_bundle.clone());
    let identity_paths = IdentityPaths {
        certificate_chain: args.certificate_chain,
        private_key: args.private_key,
        trust_bundle: args.trust_bundle,
    };
    let (identity, exchange_identity, egress_certificate) = match (
        args.envoy_client_certificate_chain,
        args.envoy_client_private_key,
        args.keyless_egress_binding,
    ) {
        (Some(certificate_chain), Some(private_key), false) => {
            eprintln!(
                "tatarus-extproc-server: legacy shared-key mode enabled (--envoy-client-private-key); \
                 prefer --keyless-egress-binding and enroll this processor in tokend forwarding_gateways \
                 to eliminate cross-pod private key sharing"
            );
            let pair = IdentitySource::from_files_separated(
                identity_paths,
                IdentityPaths {
                    certificate_chain,
                    private_key,
                    trust_bundle: sender_bundle,
                },
                clock.clone(),
            )
            .context("separated listener and sender identities")?;
            ensure!(
                pair.1.current().spiffe_id().trust_domain() == trust_domain.as_str(),
                "--envoy-client-certificate-chain is outside --trust-domain"
            );
            (pair.0, pair.1, None)
        }
        (Some(certificate_chain), None, true) => {
            let identity = IdentitySource::from_files_pinned(identity_paths, clock.clone())
                .context("workload identity")?;
            let egress = EgressCertificateSource::from_file(
                certificate_chain,
                trust_domain.clone(),
                clock.clone(),
            )
            .context("keyless egress public certificate chain")?;
            ensure!(
                egress.current().spiffe_id() != identity.current().spiffe_id(),
                "--envoy-client-certificate-chain must name a different SPIFFE ID from --certificate-chain"
            );
            (identity.clone(), identity, Some(egress))
        }
        (None, None, false) => {
            let identity = IdentitySource::from_files_pinned(identity_paths, clock.clone())
                .context("workload identity")?;
            (identity.clone(), identity, None)
        }
        _ => bail!(
            "--envoy-client-certificate-chain must be paired with exactly one of \
             --envoy-client-private-key or --keyless-egress-binding"
        ),
    };
    let sender_spiffe_id = egress_certificate.as_ref().map_or_else(
        || exchange_identity.current().spiffe_id().clone(),
        |egress| egress.current().spiffe_id().clone(),
    );
    if let Some(expected) = args.sender_identity {
        let expected = SpiffeId::parse(&expected).context("sender SPIFFE ID")?;
        ensure!(
            sender_spiffe_id == expected,
            "sender identity does not match its enrolled SPIFFE ID"
        );
    }

    if args.approval_origin.is_some()
        && args.annotation_authority.is_none()
        && args.write_authority_listen.is_none()
    {
        bail!(
            "--approval-origin and --approval-rp-id require --annotation-authority or \
             --write-authority-listen"
        );
    }
    let write_authority = if let Some(listen) = args.write_authority_listen {
        ensure!(
            !listen.ip().is_multicast(),
            "--write-authority-listen must not be a multicast address"
        );
        ensure!(
            listen != args.listen && (listen.port() == 0 || listen.port() != args.listen.port()),
            "--write-authority-listen must use a port distinct from --listen"
        );
        let desk_raw = args
            .approval_desk_address
            .as_deref()
            .context("--approval-desk-address")?;
        let approval_desk_address = parse_address(desk_raw).context("--approval-desk-address")?;
        ensure!(
            approval_desk_address != token_service_address,
            "--approval-desk-address must be distinct from --token-service-address"
        );
        let approval_origin = args
            .approval_origin
            .as_deref()
            .context("--approval-origin")?;
        let approval_rp_id = args.approval_rp_id.as_deref().context("--approval-rp-id")?;
        let relying_party = tatarus_approval::RelyingParty::new(approval_origin, approval_rp_id)
            .context("--approval-origin and --approval-rp-id")?;
        let origin_host = approval_origin
            .strip_prefix("https://")
            .and_then(|rest| rest.split(':').next())
            .unwrap_or("");
        ensure!(
            origin_host == relying_party.rp_id(),
            "--approval-rp-id must equal the --approval-origin host (APR-014)"
        );
        let self_id = identity.current().spiffe_id().clone();
        let sender_id = sender_spiffe_id;
        let parse_callers = |values: &[String], flag: &str| -> Result<BTreeSet<SpiffeId>> {
            ensure!(!values.is_empty(), "{flag} must be specified at least once");
            let mut set = BTreeSet::new();
            for value in values {
                let id = SpiffeId::parse(value).with_context(|| format!("{flag} {value}"))?;
                ensure!(
                    id.trust_domain() == trust_domain.as_str(),
                    "{flag} {id} is not in {trust_domain}"
                );
                ensure!(
                    id != self_id && id != sender_id,
                    "{flag} {id} must not be the processor's own identity"
                );
                ensure!(
                    id != token_service,
                    "{flag} {id} must not be --token-service"
                );
                ensure!(
                    !envoys.contains(&id),
                    "{flag} {id} must not be an Envoy identity"
                );
                ensure!(
                    set.insert(id.clone()),
                    "duplicate SPIFFE ID in {flag}: {id}"
                );
            }
            Ok(set)
        };
        let task_grant_callers = parse_callers(&args.task_grant_caller, "--task-grant-caller")?;
        let write_ceremony_callers =
            parse_callers(&args.write_ceremony_caller, "--write-ceremony-caller")?;
        ensure!(
            task_grant_callers.is_disjoint(&write_ceremony_callers),
            "--task-grant-caller and --write-ceremony-caller must be disjoint"
        );
        Some(WriteAuthoritySpec {
            listen,
            config: WriteAuthorityConfig {
                approval_desk_address,
                token_service: token_service.clone(),
                relying_party,
                task_grant_callers,
                write_ceremony_callers,
                desk_timeout: DEFAULT_DESK_TIMEOUT,
            },
        })
    } else {
        None
    };

    // The signed state, every check of which runs before anything is served.
    let (inputs, mut loaded) =
        Inputs::open(paths, trust_domain.clone(), clock.now()).context("signed state")?;
    let wal_profile = tatarus_wal::WalProfile::for_deployment(
        &loaded.trust.roots,
        args.test_environment_evaluation_custody,
    )?;
    let mut pilot = if let Some((directory, bind)) = pilot_bind {
        let snapshot = inputs.reload_trust_staged(clock.now())?.registry;
        ensure!(
            snapshot.digest() == loaded.trust.registry.digest(),
            "pilot Registry changed during startup"
        );
        let registry =
            Arc::try_unwrap(snapshot).map_err(|_| anyhow::anyhow!("shared startup Registry"))?;
        eprintln!(
            "tatarus-extproc-server: isolated engineering pilot shares Token Service authority"
        );
        Some(
            Box::pin(pilot::Pilot::start(
                directory,
                bind,
                &config.issuer,
                roots,
                registry,
                wal_profile,
            ))
            .await?,
        )
    } else {
        None
    };
    let key_client = args.refresh_working_certificates.then(|| {
        TokenServiceClient::new(
            Client::new(exchange_identity.clone()),
            token_service_address.clone(),
            token_service.clone(),
        )
    });
    if let Some(client) = &key_client {
        loaded.trust.working_certificates =
            fetch_working_certificates(client, &loaded.trust.roots, &token_service, clock.as_ref())
                .await
                .context("initial working-certificate refresh")?;
    }
    // The revocation replica starts unverified, so every call is refused
    // until the feed has verified a heartbeat for its head.
    let replica = Arc::new(Mutex::new(
        inputs
            .revocation_replica_with_budget(
                &args.revocation_cluster,
                read_public_key(&args.revocation_entry_key).context("--revocation-entry-key")?,
                read_public_key(&args.revocation_freshness_key)
                    .context("--revocation-freshness-key")?,
                revocation_journal_budget,
            )
            .context("revocation replica")?,
    ));

    eprintln!(
        "tatarus-extproc-server: registry version {}, policy bundle version {}",
        loaded.trust.registry.version(),
        inputs.policy_version().map_or(0, |version| version.0),
    );
    let (signer, audit_key) = args
        .node_key
        .load(&args.node_chain, &loaded.trust.roots, clock.now())
        .context("node audit key")?;
    let signer = signer.with_profile(wal_profile);
    check_node_identity(&signer, &identity.current()).context("node audit key")?;
    let node = signer.subject().clone();
    // Validate local outcome storage before starting background network tasks.
    let journal = OutcomeJournal::open(
        &journal_dir,
        signer.writer().clone(),
        loaded.trust.roots.clone(),
    )
    .context("signed outcome journal")?;

    // Without this the identity would be read once and served until it
    // expired, whatever was renewed on disk.
    let identity_reloader = identity.spawn_reloader(IDENTITY_RELOAD_INTERVAL);
    let client = Client::new(identity.clone());

    let distribution = DistributionClient::new(client.clone(), authority, authority_id);
    let feed = {
        let replica = replica.clone();
        tokio::spawn(async move {
            follow(&distribution, &replica, report_feed()).await;
        })
    };

    let inventory = MtlsInventory::new(
        client.clone(),
        tokio::runtime::Handle::current(),
        inventory_deadline,
    );
    let wal = WalClient::with_deadline(
        replication,
        Arc::new(MtlsTransport::new(client.clone())),
        Duration::from_millis(args.wal_deadline_ms),
    );
    let wal = match (args.wal_access_version, args.wal_access_sha256.as_deref()) {
        (Some(version), Some(hex)) => {
            let digest = Sha256Digest::from_hex(hex).context("--wal-access-sha256")?;
            wal.require_access_document(version, digest)
        }
        (None, None) if args.wal_replicas.len() == 1 => wal,
        (None, None) => bail!(
            "--wal-access-version and --wal-access-sha256 are required when more than one \
             write-ahead log replica is configured"
        ),
        _ => bail!("--wal-access-version and --wal-access-sha256 must be set together"),
    };
    let recorder = DispatchRecorder::new(
        wal.clone(),
        signer,
        clock.clone(),
        RecorderConfig::default(),
    )
    .with_outcome_journal(journal.clone());

    let mut engine = DecisionEngine::new(loaded.policy, BudgetLedger::new(BudgetPolicy::default()));
    // Token exchange authenticates using this server's identity (keyless mode)
    // or the legacy separated Envoy client identity, and binds exchanged tokens
    // (`cnf.x5t#S256`) to the certificate Envoy presents upstream.
    let mut exchange = TokenServiceExchange::new(
        exchange_identity.clone(),
        token_service_address,
        token_service.clone(),
        tokio::runtime::Handle::current(),
        exchange_deadline,
        clock.clone(),
    );
    if let Some(egress) = &egress_certificate {
        exchange = exchange.with_egress_certificate(egress.clone());
    }
    if write_authority.is_some() {
        exchange = exchange.with_reversible_writes(true);
    }
    let channel = if let Some(service) = &mut pilot {
        tokio::select! {
            biased;
            _ = terminate.recv() => return Ok(()),
            _ = interrupt.recv() => return Ok(()),
            _ = hangup.recv() => bail!("pilot requires a fresh start on SIGHUP"),
            channel = service.receive() => Some(channel?),
        }
    } else {
        None
    };
    let mut admission = None;
    if let Some(path) = args.annotation_task.as_ref() {
        let read_key = |name: &str| -> Result<tatarus_crypto::PublicKey> {
            let bytes = tatarus_extproc_server::files::read_private(&path.join(name), 16_384)?;
            Ok(tatarus_crypto::PublicKey::from_spki_der(&bytes)?)
        };
        let task = Arc::new(tatarus_token_service::annotation::AnnotationGrant::verify(
            &tatarus_extproc_server::files::read_private(&path.join("task.dsse"), 16_384)?,
            [
                read_key("workflow.der")?,
                read_key("entitlement.der")?,
                read_key("sender.der")?,
            ],
            clock.now(),
        )?);
        if let Some(directory) = args.annotation_authority.as_ref() {
            let rp = tatarus_approval::RelyingParty::new(
                args.approval_origin
                    .as_deref()
                    .context("--approval-origin")?,
                args.approval_rp_id.as_deref().context("--approval-rp-id")?,
            )?;
            let checked = Arc::new(AnnotationAdmission::load(
                directory,
                task.clone(),
                &rp,
                &loaded.trust.registry,
                exchange.sender_key(),
                clock.now(),
            )?);
            admission = Some((checked.clone(), rp, directory));
            engine = engine.with_record_check(checked);
        }
        exchange = exchange.with_annotation(task);
    }
    if let Some(dir) = args.grant_counter_dir.as_ref() {
        engine = engine.with_grant_counter(Arc::new(GrantJournal::new(dir)));
    } else if let Some(pg_path) = args.grant_counter_postgres.as_ref() {
        let pg_config = PostgresGrantCounterConfig::load(pg_path)
            .map_err(|err| anyhow::anyhow!("{err}"))
            .context("--grant-counter-postgres")?;
        let pg_counter = PostgresGrantCounter::connect(
            &pg_config,
            identity.clone(),
            tokio::runtime::Handle::current(),
            clock.clone(),
        )
        .await
        .map_err(|err| anyhow::anyhow!("{err}"))
        .context("--grant-counter-postgres")?;
        engine = engine.with_grant_counter(Arc::new(pg_counter));
    }
    let inventory = Arc::new(inventory);
    let mut parts = RuntimeParts {
        node,
        listen_addr: args.listen,
        pilot_deadline: None,
        max_in_flight: args.max_in_flight,
        node_key: args.node_key,
        node_chain: args.node_chain,
        envoys,
        envoy_client: (!Arc::ptr_eq(&identity, &exchange_identity)).then_some(exchange_identity),
        egress_certificate,
        identity,
        token_service,
        key_client,
        trust_domain,
        hangup,
        inputs,
        clock: clock.clone(),
        journal,
        recorder,
        wal,
        terminate,
        interrupt,
        feed,
        identity_reloader,
        spool: None,
        spool_recorder: None,
        write_authority,
    };
    if let Some(path) = args.security_adapters.clone() {
        let node_id = parts.node.clone();
        let pod = parts.identity.current().pod_uid().cloned();
        let adapters = SecurityAdapters::load(
            &path,
            &loaded.trust.registry,
            parts.identity.clone(),
            tatarus_audit_ledger::NodeInstanceId::new(node_id, pod),
            audit_key,
            parts.clock.clone(),
        )
        .context("--security-adapters")?;
        let (exchange, advisor, relationship, spool, stream) = adapters
            .wrap_exchange(exchange, parts.clock.clone())
            .context("--security-adapters")?;
        if admission.is_none() {
            engine = engine.with_record_check(Arc::new(RelationshipRecordCheck::new()));
        }
        let deployment = Deployment::new(
            config,
            loaded.trust,
            engine,
            replica,
            parts.recorder.clone(),
            exchange,
            inventory,
            parts.clock.clone(),
            tokio::runtime::Handle::current(),
        )
        .context("deployment")?;
        let deployment = if let Some(directory) = &args.accounting_dir {
            deployment
                .with_local_accounting(directory, args.initialize_accounting)
                .context("durable accounting")?
        } else {
            deployment
        };
        let deployment = attach_gates(deployment, advisor, relationship, &spool, stream)
            .context("security adapters")?;
        if let Some((checked, _, _)) = &admission {
            ensure!(
                deployment.install_task_grant(checked.grant().clone()),
                "annotation grant expired or conflicted during startup"
            );
        }
        parts.spool_recorder = Some(spool.recorder());
        parts.spool = Some(spool);
        eprintln!(
            "tatarus-extproc-server: security adapters armed (OPA advisor, relationship gate, \
             receipt spool, vault broker)"
        );
        let deployment = Arc::new(deployment);
        if let Some(service) = pilot {
            let (admission, rp, authority) = admission.context("missing pilot authority")?;
            return Box::pin(service.serve(
                deployment,
                parts,
                channel.context("missing pilot channel")?,
                admission,
                rp,
                authority,
            ))
            .await;
        }
        return finish(deployment, parts).await;
    }
    eprintln!(
        "tatarus-extproc-server: evaluation adapters: Gate 5, the OPA advisor, the receipt spool \
         and the vault broker are not armed"
    );
    let mut deployment = Deployment::new(
        config,
        loaded.trust,
        engine,
        replica,
        parts.recorder.clone(),
        exchange,
        inventory,
        parts.clock.clone(),
        tokio::runtime::Handle::current(),
    )
    .context("deployment")?;
    if let Some(directory) = &args.accounting_dir {
        deployment = deployment
            .with_local_accounting(directory, args.initialize_accounting)
            .context("durable accounting")?;
    }
    if args.test_environment_publication_check {
        deployment = deployment
            .with_test_environment_publication_check(|observation| {
                use std::io::Write;
                // Logging failure withholds evidence, never the original verdict.
                let _logged = writeln!(
                    std::io::stderr().lock(),
                    "TATARUS_PUBLICATION_V1 {observation}"
                );
            })
            .context("publication check requires evaluation custody")?;
    }
    finish(Arc::new(deployment), parts).await
}

/// Apply the same durable grant-counter requirement as the armed Helm deployment.
fn check_write_counter(
    adapters: Option<&Path>,
    authority: Option<std::net::SocketAddr>,
    directory: Option<&Path>,
    postgres: Option<&Path>,
) -> Result<()> {
    if adapters.is_some() && authority.is_some() {
        let counter = directory.xor(postgres);
        ensure!(
            counter.is_some_and(|path| !path.as_os_str().is_empty()),
            "--write-authority-listen with --security-adapters requires exactly one of \
             --grant-counter-dir or --grant-counter-postgres"
        );
    }
    Ok(())
}

#[cfg(test)]
mod write_counter_tests {
    use super::{Path, check_write_counter};

    #[test]
    fn armed_write_authority_requires_one_durable_grant_counter() {
        let adapters = Some(Path::new("security.json"));
        let listen = Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9444)));
        let dir = Some(Path::new("grants"));
        let pg = Some(Path::new("postgres.json"));
        let check = |local, remote| check_write_counter(adapters, listen, local, remote);

        assert!(check(None, None).is_err());
        assert!(check(dir, pg).is_err());
        assert!(check(Some(Path::new("")), None).is_err());
        assert!(check(dir, None).is_ok());
        assert!(check(None, pg).is_ok());
        assert!(check_write_counter(adapters, None, None, None).is_ok());
        assert!(check_write_counter(None, listen, None, None).is_ok());
    }
}
