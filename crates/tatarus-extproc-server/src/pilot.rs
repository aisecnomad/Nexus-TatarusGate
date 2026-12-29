//! A single owner confirmation over a private local channel. Only the
//! engineering mode shares process authority with the Token Service.
//! No ticket or session credential crosses into the Envoy request path.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use tatarus_approval::RelyingParty;
use tatarus_canon::{Limits, parse_as};
use tatarus_core::{ResourceUri, Sha256Digest};
use tatarus_extproc_server::approval_host::supervisor::Supervisor;

use tatarus_extproc_server::approval_host::{
    ApprovalHost, DurableCounters, adapters::ApprovalAdaptersConfig,
    annotation::AnnotationAdmission,
};
use tatarus_extproc_server::deployment::{Deployment, ExchangeSource};
use tatarus_extproc_server::files::read_private;
use tatarus_net::Client;
use tatarus_registry::Registry;
use tatarus_tokend::{TokenEndpoint, config::Config};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};

const CEREMONY: Duration = Duration::from_secs(120);

pub(super) struct Pilot {
    directory: PathBuf,
    deadline: Instant,
    adapters: ApprovalAdaptersConfig,
    counters: DurableCounters,
    endpoint: Arc<TokenEndpoint>,
    service: JoinHandle<()>,
    shutdown: oneshot::Sender<()>,
}

pub(super) fn check_binds_for(
    listen: SocketAddr,
    token: &str,
    test_environment_listen: bool,
) -> Result<SocketAddr> {
    let bind: SocketAddr = token
        .parse()
        .context("pilot requires a numeric Token Service address")?;
    let diagnostic = if test_environment_listen {
        "pilot requires an explicit unicast listener, a distinct loopback Token Service and nonzero ports"
    } else {
        "pilot requires distinct loopback listeners with nonzero ports"
    };
    // Opting in must not expose the pilot on every interface via --listen's default.
    let ip = listen.ip().to_canonical();
    let pod_address = test_environment_listen
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && ip != std::net::Ipv4Addr::BROADCAST;
    ensure!(
        (listen.ip().is_loopback() || pod_address)
            && bind.ip().is_loopback()
            && listen.port() != 0
            && bind.port() != 0
            && (ip, listen.port()) != (bind.ip(), bind.port()),
        diagnostic
    );
    Ok(bind)
}

impl Pilot {
    pub(super) async fn start(
        directory: PathBuf,
        bind: SocketAddr,
        issuer: &ResourceUri,
        roots: Sha256Digest,
        registry: Registry,
        wal_profile: tatarus_wal::WalProfile,
    ) -> Result<Self> {
        Supervisor::check_directory(&directory)?;
        let adapters = parse_as(
            &read_private(&directory.join("adapters.json"), 65_536)?,
            &Limits::DEFAULT,
        )
        .map_err(|_| anyhow::anyhow!("invalid approval adapter configuration"))?;
        let counters = DurableCounters::open(&directory.join("counters"))?;
        let config = Config::load(&directory.join("tokend.json"))?;
        config.check_approval_authorities(issuer, roots)?;
        ensure!(
            config.test_environment_evaluation_custody() == wal_profile.is_test_environment(),
            "pilot requires matching processor and Token Service custody profiles"
        );
        let (running, endpoint) = Box::pin(config.start_approval_pilot(bind, registry)).await?;
        let (shutdown, stop) = oneshot::channel();
        // Dropping the sender on *any* startup error stops the service too.
        let service = tokio::spawn(running.run(async move {
            let _stopped = stop.await;
        }));
        Ok(Self {
            directory,
            deadline: Instant::now()
                .checked_add(CEREMONY)
                .context("invalid pilot deadline")?,
            adapters,
            counters,
            endpoint,
            service,
            shutdown,
        })
    }

    // A fresh root and the two independent grants can only be issued after
    // the embedded Token Service is running. The supervisor sends the first
    // frame once the signed inputs have been published atomically.
    pub(super) async fn receive(&mut self) -> Result<Supervisor> {
        tokio::select! {
            result = timeout_at(self.deadline, Supervisor::accept(&self.directory)) => result.context("approval supervisor timed out")?,
            _ = &mut self.service => bail!("embedded Token Service stopped"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn serve<X: ExchangeSource>(
        self,
        deployment: Arc<Deployment<X>>,
        mut parts: super::RuntimeParts,
        channel: Supervisor,
        admission: Arc<AnnotationAdmission>,
        rp: RelyingParty,
        authority: &Path,
    ) -> Result<()> {
        let Self {
            deadline,
            adapters,
            counters,
            endpoint,
            mut service,
            shutdown,
            ..
        } = self;
        let clock = parts.clock.clone();
        let client = Client::new(parts.identity.clone());
        let preview = read_private(&authority.join("preview.json"), 65_536)?;
        let host = ApprovalHost::new(deployment.clone(), endpoint, rp, clock, counters);
        let pilot = async move {
            tokio::select! {
                biased;
                _ = parts.terminate.recv() => return Ok(()),
                _ = parts.interrupt.recv() => return Ok(()),
                _ = parts.hangup.recv() => bail!("pilot requires a fresh start on SIGHUP"),
                result = timeout_at(deadline, channel.confirm(host, &admission, &preview, adapters, client)) =>
                    result.context("approval ceremony timed out")??,
            }
            let now = parts.clock.now();
            ensure!(admission.current(now), "annotation expired before serving");
            parts.pilot_deadline = Instant::now().checked_add(admission.expires_at().since(now));
            ensure!(
                parts.pilot_deadline.is_some(),
                "invalid annotation deadline"
            );
            super::finish(deployment, parts).await
        };
        let result = tokio::select! {
            biased;
            _ = &mut service => bail!("embedded Token Service stopped"),
            result = pilot => result,
        };
        let _stopped = shutdown.send(());
        match tokio::time::timeout(Duration::from_secs(10), &mut service).await {
            Ok(joined) => {
                joined.context("embedded Token Service failed")?;
            }
            Err(_) => {
                service.abort();
                tracing::error!("embedded Token Service did not stop within 10s; aborted");
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn both_listeners_are_explicit_distinct_nonzero_loopbacks() {
        let listen = "127.0.0.1:9443".parse().unwrap();
        for token in [
            "0.0.0.0:9000",
            "localhost:9000",
            "[::]:9000",
            "127.0.0.1:0",
            "127.0.0.1:9443",
        ] {
            assert!(check_binds_for(listen, token, false).is_err());
        }
        assert!(check_binds_for("0.0.0.0:9443".parse().unwrap(), "[::1]:9555", false).is_err());
        assert!(check_binds_for(listen, "[::1]:9555", false).is_ok());
    }

    #[test]
    fn test_pilot_requires_an_explicit_listener_and_a_loopback_token_service() {
        for address in [
            "0.0.0.0:9443",
            "[::]:9443",
            "[::ffff:0.0.0.0]:9443",
            "255.255.255.255:9443",
            "224.0.0.1:9443",
            "[ff02::1]:9443",
            "10.1.2.3:0",
            "[::ffff:127.0.0.1]:9555",
        ] {
            assert!(check_binds_for(address.parse().unwrap(), "127.0.0.1:9555", true).is_err());
        }
        for address in ["10.1.2.3:9443", "[fd00::1]:9443"] {
            let listen = address.parse().unwrap();
            assert!(check_binds_for(listen, "[::1]:9555", true).is_ok());
            assert!(check_binds_for(listen, "[::1]:9555", false).is_err());
        }
        let error =
            check_binds_for("10.1.2.3:9443".parse().unwrap(), "0.0.0.0:9555", true).unwrap_err();
        assert!(error.to_string().contains("loopback Token Service"));
    }
}
