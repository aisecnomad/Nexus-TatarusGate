//! Primary-only Token Service taint authority. A certificate-bound database role
//! determines the tenant independently of the request. Never derive a Scope
//! from a model, header or token taint claim. Enforce current delegation and
//! workload isolation before resolving the tree. SQL errors are denials.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::{BackendName, Namespace, SpiffeId, TaintFlags, TaintView, Txn, UnixMillis};
use tatarus_crypto::Secret;
use tatarus_inspection::DataClass;
use tatarus_net::{ExpectedServer, IdentitySource, PeerIdentity, WorkloadIdentity, client_config};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tokio_postgres::{Client, Config, GenericClient, NoTls, Transaction, config::SslMode};

pub mod audit;
pub mod hosted;
pub mod model;

/// Apply or upgrade with the isolated migration owner before enabling recordings.
pub const SCHEMA: &str = include_str!("../sql/live_taint.sql");
/// Default call deadline. The database adds a five-second lease margin.
pub const CALL_DEADLINE: Duration = Duration::from_secs(30);
/// Maximum wait including lock acquisition and all retries.
pub const SINK_WAIT: Duration = Duration::from_secs(2);
const IO_BUDGET: Duration = Duration::from_millis(500);

pub mod media;
pub mod source;

pub use source::{
    DEFAULT_TAINT_CACHE_MAX_AGE, MAX_CACHED_TREES, MonotonicTaintCache, TaintCacheError,
    TaintSource, UnknownTaintSource,
};

/// A current tree and the minimum revision from trusted durable state.
#[derive(Clone, PartialEq, Eq)]
pub struct Scope {
    /// Verified workload namespace.
    pub tenant: Namespace,
    /// Verified delegation tree.
    pub tree: Txn,
    /// Last authenticated revision, starting at one.
    pub minimum: i64,
}

/// Labels are cumulative. The authority has no downgrade or clearance operation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Label {
    /// Processing-domain restriction.
    Class(DataClass),
    /// A compartment read by the tree.
    Compartment(BackendName),
}

/// Information acquired at dispatch or gate 8.
#[derive(Default)]
pub struct Exposure {
    /// Monotonic flags.
    pub flags: TaintFlags,
    /// All new data classes and compartments.
    pub labels: BTreeSet<Label>,
}

/// A single authenticated observation. Never reuse it as a mint permit.
pub struct Snapshot {
    /// Fresh revision from the database.
    pub scope: Scope,
    /// Flags and labels committed to the tree.
    pub exposure: Exposure,
    pending: bool,
}

impl Snapshot {
    /// Conservative view for decisions with unresolved in-flight reads.
    #[must_use]
    pub fn view(&self) -> TaintView {
        if self.pending {
            TaintView::Unknown
        } else {
            TaintView::Known(self.exposure.flags)
        }
    }
}

/// One read, not serializable or cloneable. Losing it leaves the lease open
/// until expiry. A new worker cannot release content from a lost lease.
#[must_use]
pub struct ReadLease {
    scope: Scope,
    nonce: Secret<32>,
}

impl ReadLease {
    /// Durable revision observed before dispatch.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.scope
    }
}

/// Unavailable, stale or unauthorized state. Block content and high-impact effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("live taint unavailable")]
pub struct Unavailable;

/// A single explicitly pinned connection. Use a separate session per concurrent
/// sink decision. Drop on failure or identity rotation.
pub struct Authority {
    client: Client,
    driver: JoinHandle<()>,
    source: Arc<IdentitySource>,
    local: Arc<WorkloadIdentity>,
    peer: PeerIdentity,
    connected_at: UnixMillis,
}

impl Drop for Authority {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl Authority {
    /// Connect to an authenticated primary with a dedicated least-privilege role.
    ///
    /// # Errors
    /// Rejects an unknown peer, unsafe session settings, or elevated role.
    pub async fn connect(
        source: Arc<IdentitySource>,
        server: SpiffeId,
        address: SocketAddr,
        database: &str,
        role: &str,
    ) -> Result<Self, Unavailable> {
        const CHECK: &str = "SELECT current_database() = $1::text AND session_user = $2::text
            AND NOT pg_is_in_recovery() AND current_setting('transaction_read_only') = 'off'
            AND current_setting('transaction_isolation') = 'read committed'
            AND current_setting('fsync') = 'on' AND current_setting('synchronous_commit') = 'on'
            AND ssl AND version = 'TLSv1.3' AND client_dn IS NOT NULL
            AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
            AND has_schema_privilege(current_user,'tatarus_taint','USAGE')
            AND NOT has_schema_privilege(current_user,'tatarus_taint','CREATE')
            AND has_function_privilege(current_user,'tatarus_taint.step(text,text,bigint,text,bytea,bigint,boolean,boolean,text[])','EXECUTE')
            AND NOT EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON c.relnamespace=n.oid
                WHERE n.nspname='tatarus_taint' AND c.relkind='r'
                AND (has_table_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER')
                  OR has_any_column_privilege(current_user,c.oid,'SELECT,INSERT,UPDATE')))
            FROM pg_stat_ssl JOIN pg_roles ON rolname = current_user WHERE pid = pg_backend_pid()";
        let open = async {
            let connected_at = source.clock().now();
            let local = source.current();
            let tls = client_config(source.clone(), ExpectedServer::Exact(server))
                .map_err(|_| Unavailable)?;
            let socket = TcpStream::connect(address).await.map_err(|_| Unavailable)?;
            socket.set_nodelay(true).map_err(|_| Unavailable)?;
            let (stream, peer) = tls
                .connect_with_alpn(socket, b"postgresql")
                .await
                .map_err(|_| Unavailable)?;
            // TLS is already established and pinned above.
            let (client, connection) = Config::new().user(role).dbname(database)
                .options("-c search_path=pg_catalog -c statement_timeout=500ms -c idle_in_transaction_session_timeout=1s -c synchronous_commit=on")
                .ssl_mode(SslMode::Disable).connect_raw(stream, NoTls).await.map_err(|_| Unavailable)?;
            let driver = tokio::spawn(async move {
                let _result = connection.await;
            });
            let authority = Self {
                client,
                driver,
                source,
                local,
                peer,
                connected_at,
            };
            let ok: bool = authority
                .client
                .query_one(CHECK, &[&database, &role])
                .await
                .and_then(|row| row.try_get(0))
                .map_err(|_| Unavailable)?;
            if !ok {
                return Err(Unavailable);
            }
            authority.check()?;
            Ok(authority)
        };
        timeout(IO_BUDGET, open).await.map_err(|_| Unavailable)?
    }

    fn check(&self) -> Result<(), Unavailable> {
        let now = self.source.clock().now();
        if self.driver.is_finished()
            || !self.source.is_presentable_generation(&self.local)
            || now < self.connected_at
            || now < self.local.not_before()
            || now >= self.local.not_after()
            || now < self.peer.not_before()
            || now >= self.peer.not_after()
        {
            return Err(Unavailable);
        }
        Ok(())
    }

    /// Initialize a freshly issued tree. Grant this function only to the root issuer.
    ///
    /// # Errors
    /// Rejects reuse, expiry, wrong tenant and unconfirmed commit.
    pub async fn open(
        &self,
        tenant: Namespace,
        tree: Txn,
        expiry: UnixMillis,
    ) -> Result<Scope, Unavailable> {
        self.check()?;
        timeout(
            IO_BUDGET,
            self.client.query_one(
                "SELECT tatarus_taint.open_tree($1,$2,$3)",
                &[&tenant.as_str(), &tree.as_str(), &expiry.as_millis()],
            ),
        )
        .await
        .map_err(|_| Unavailable)?
        .map_err(|_| Unavailable)?;
        self.check()?;
        Ok(Scope {
            tenant,
            tree,
            minimum: 1,
        })
    }

    /// Raise source labels and acquire a read lease before sending a request.
    ///
    /// # Errors
    /// A failed or ambiguous write prohibits dispatch.
    pub async fn begin_read(
        &self,
        scope: &Scope,
        deadline: Duration,
        source: &Exposure,
    ) -> Result<ReadLease, Unavailable> {
        let nonce = Secret::random().map_err(|_| Unavailable)?;
        let ms = i64::try_from(deadline.as_nanos().div_ceil(1_000_000)).map_err(|_| Unavailable)?;
        let state = self
            .change(scope, "begin", Some(&nonce), ms, source)
            .await?;
        Ok(ReadLease {
            scope: state.scope,
            nonce,
        })
    }

    /// Persist the response labels and remove the lease in one commit.
    ///
    /// # Errors
    /// Never release content on failure, including after an ambiguous timeout.
    pub async fn finish(
        &self,
        lease: ReadLease,
        result: &Exposure,
    ) -> Result<Snapshot, Unavailable> {
        self.change(&lease.scope, "finish", Some(&lease.nonce), 0, result)
            .await
    }

    /// Raise flags or labels outside a read. Repetition only advances the revision.
    ///
    /// # Errors
    /// Returns unavailable on a stale or unconfirmed update.
    pub async fn raise(&self, scope: &Scope, delta: &Exposure) -> Result<Snapshot, Unavailable> {
        self.change(scope, "raise", None, 0, delta).await
    }

    async fn change(
        &self,
        scope: &Scope,
        event: &str,
        nonce: Option<&Secret<32>>,
        ms: i64,
        delta: &Exposure,
    ) -> Result<Snapshot, Unavailable> {
        self.check()?;
        let state = timeout(
            IO_BUDGET,
            step(&self.client, scope, event, nonce, ms, delta),
        )
        .await
        .map_err(|_| Unavailable)??;
        self.check()?;
        Ok(state)
    }

    /// A sink that cannot obtain a trusted reading in time uses both flags.
    /// This is a read-only decision aid. Use `decide` for a privileged commit.
    pub async fn sink_view(&self, scope: &Scope) -> TaintView {
        self.sink_snapshot(scope)
            .await
            .map_or(TaintView::Unknown, |state| state.view())
    }

    /// Obtain the flags, labels and confirmed revision for a non-mint sink
    /// after all pending reads resolve. A snapshot is never a mint permit.
    ///
    /// # Errors
    /// Fails on timeout, rollback, an invalid scope or uncertain storage.
    pub async fn sink_snapshot(&self, scope: &Scope) -> Result<Snapshot, Unavailable> {
        self.sink_snapshot_tracked(scope, &AtomicI64::new(scope.minimum))
            .await
    }

    /// As [`Self::sink_snapshot`], retaining each confirmed revision even
    /// while a read is pending. Use one monotonic minimum per trusted tree
    /// across timeouts, cancellations and retries.
    ///
    /// # Errors
    /// Refuses an unavailable authority or a revision below either minimum.
    pub async fn sink_snapshot_tracked(
        &self,
        scope: &Scope,
        minimum: &AtomicI64,
    ) -> Result<Snapshot, Unavailable> {
        let read = async {
            let mut floor = scope.clone();
            loop {
                floor.minimum = floor.minimum.max(minimum.load(Ordering::Acquire));
                let state = self
                    .change(&floor, "observe", None, 0, &Exposure::default())
                    .await?;
                let revision = state.scope.minimum;
                if revision < minimum.fetch_max(revision, Ordering::AcqRel) {
                    return Err(Unavailable);
                }
                if !state.pending {
                    return Ok(state);
                }
                sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(SINK_WAIT, read).await.map_err(|_| Unavailable)?
    }

    /// Run a trusted, database-only policy and commit callback under the tree
    /// row lock. The callback must check all returned labels, flags, and other
    /// authority and perform its state changes on this same transaction.
    /// Return the signed result only after the database acknowledges commit.
    ///
    /// # Errors
    /// Refuses unresolved leases, rollback, timeout and rejected callbacks.
    /// Do not retry an ambiguous commit without a durable idempotency key.
    pub async fn decide<T>(
        &mut self,
        scope: &Scope,
        apply: impl AsyncFnOnce(&Snapshot, &Transaction<'_>) -> Result<T, Unavailable>,
    ) -> Result<T, Unavailable> {
        let run = async {
            let mut floor = scope.clone();
            loop {
                self.check()?;
                let tx = self.client.transaction().await.map_err(|_| Unavailable)?;
                let state = step(&tx, &floor, "observe", None, 0, &Exposure::default()).await?;
                if state.pending {
                    tx.commit().await.map_err(|_| Unavailable)?;
                    floor = state.scope;
                    sleep(Duration::from_millis(20)).await;
                    continue;
                }
                let commit = async {
                    let result = apply(&state, &tx).await?;
                    // Recheck expiry and the exact revision at the commit point.
                    let final_state =
                        step(&tx, &state.scope, "observe", None, 0, &Exposure::default()).await?;
                    if final_state.pending || final_state.scope != state.scope {
                        return Err(Unavailable);
                    }
                    tx.commit().await.map_err(|_| Unavailable)?;
                    Ok(result)
                };
                let result = timeout(crate::PRIMARY_DB_DEADLINE, commit)
                    .await
                    .map_err(|_| Unavailable)??;
                self.check()?;
                return Ok(result);
            }
        };
        timeout(SINK_WAIT, run).await.map_err(|_| Unavailable)?
    }
}

async fn step(
    client: &impl GenericClient,
    scope: &Scope,
    event: &str,
    nonce: Option<&Secret<32>>,
    ms: i64,
    delta: &Exposure,
) -> Result<Snapshot, Unavailable> {
    if delta.labels.len() > 256 {
        return Err(Unavailable);
    }
    let labels = delta
        .labels
        .iter()
        .map(|l| {
            let encoded = serde_json::to_string(l).map_err(|_| Unavailable)?;
            if encoded.len() > 512 {
                return Err(Unavailable);
            }
            Ok(encoded)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let nonce = nonce.map(|n| n.expose_secret().as_slice());
    let row = client
        .query_one(
            "SELECT * FROM tatarus_taint.step($1,$2,$3,$4,$5,$6,$7,$8,$9)",
            &[
                &scope.tenant.as_str(),
                &scope.tree.as_str(),
                &scope.minimum,
                &event,
                &nonce,
                &ms,
                &delta.flags.untrusted_content,
                &delta.flags.sensitive_data,
                &labels,
            ],
        )
        .await
        .map_err(|_| Unavailable)?;
    let encoded: Vec<String> = row.try_get(3).map_err(|_| Unavailable)?;
    let labels = encoded
        .iter()
        .map(|s| serde_json::from_str(s).map_err(|_| Unavailable))
        .collect::<Result<BTreeSet<_>, _>>()?;
    Ok(Snapshot {
        scope: Scope {
            minimum: row.try_get(0).map_err(|_| Unavailable)?,
            ..scope.clone()
        },
        exposure: Exposure {
            flags: TaintFlags {
                untrusted_content: row.try_get(1).map_err(|_| Unavailable)?,
                sensitive_data: row.try_get(2).map_err(|_| Unavailable)?,
            },
            labels,
        },
        pending: row.try_get(4).map_err(|_| Unavailable)?,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Mirrors the exact canonical JSON grammar enforced by `tatarus_taint.step` in `live_taint.sql`.
    fn matches_sql_label_grammar(raw: &str) -> bool {
        if !(2..=512).contains(&raw.len()) {
            return false;
        }
        let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(raw)
        else {
            return false;
        };
        if map.len() != 1 {
            return false;
        }
        if let Some(serde_json::Value::String(comp)) = map.get("compartment") {
            return BackendName::parse(comp).is_ok()
                && raw == format!("{{\"compartment\":{comp:?}}}");
        }
        if let Some(inner) = map.get("class") {
            match inner {
                serde_json::Value::String(cls) => {
                    return matches!(
                        cls.as_str(),
                        "public" | "internal" | "personal_data" | "secret" | "mnpi"
                    ) && raw == format!("{{\"class\":{cls:?}}}");
                }
                serde_json::Value::Object(inner_map) if inner_map.len() == 1 => {
                    if let Some(serde_json::Value::String(custom)) = inner_map.get("custom") {
                        return !custom.trim().is_empty()
                            && serde_json::to_string(custom).is_ok_and(|encoded| {
                                raw == format!("{{\"class\":{{\"custom\":{encoded}}}}}")
                            });
                    }
                }
                serde_json::Value::Null
                | serde_json::Value::Bool(_)
                | serde_json::Value::Number(_)
                | serde_json::Value::Array(_)
                | serde_json::Value::Object(_) => {}
            }
        }
        false
    }

    #[test]
    fn canonical_label_wire_grammar_accepts_all_valid_variants_and_rejects_malformed_inputs() {
        let valid_labels = [
            Label::Class(DataClass::Public),
            Label::Class(DataClass::Internal),
            Label::Class(DataClass::PersonalData),
            Label::Class(DataClass::Secret),
            Label::Class(DataClass::Mnpi),
            Label::Class(DataClass::Custom("hipaa-phi".to_owned())),
            Label::Class(DataClass::Custom("\tname\u{a0}".to_owned())),
            Label::Class(DataClass::Custom("quote\"brace}".to_owned())),
            Label::Compartment(BackendName::parse("finance-ledger-01").unwrap()),
        ];
        for label in &valid_labels {
            let wire = serde_json::to_string(label).unwrap();
            assert!(
                matches_sql_label_grammar(&wire),
                "SQL label grammar rejected valid wire encoding: {wire}"
            );
            let decoded: Label = serde_json::from_str(&wire).unwrap();
            assert_eq!(&decoded, label);
        }

        for invalid in [
            "not-json",
            "[]",
            "{}",
            r#"{"class":"unknown_variant"}"#,
            r#"{"class":"secret","extra":true}"#,
            r#"{"class": "secret"}"#,
            r#"{"compartment":"INVALID_UPPER"}"#,
            r#"{"compartment":"-leading-hyphen"}"#,
            r#"{"compartment": "valid-name"}"#,
            r#"{"class":{"custom":"ok","extra":1}}"#,
            r#"{"class":{"custom":"ok" }}"#,
            r#"{"class":{"custom":"a"},"class":{"custom":"b"}}"#,
            r#"{"class":{"custom":"a","custom":"b"}}"#,
            r#"{"class":{"custom":""}}"#,
            r#"{"class":{"custom":"   "}}"#,
            r#"{"class":{"custom":"\t\n"}}"#,
            "{\"class\":{\"custom\":\"\u{a0}\u{2009}\"}}",
        ] {
            assert!(
                !matches_sql_label_grammar(invalid),
                "SQL label grammar accepted malformed wire input: {invalid}"
            );
        }

        // `deny_unknown_fields` on `Label` also rejects unknown variant names/extra fields on decode.
        assert!(serde_json::from_str::<Label>(r#"{"unknown":"x"}"#).is_err());
        assert!(
            serde_json::from_str::<Label>(r#"{"class":"secret","compartment":"shop"}"#).is_err()
        );
        assert!(SCHEMA.contains("taint label limit exceeded"));
        assert!(SCHEMA.contains("FOREACH raw_label IN ARRAY p_labels LOOP"));
    }
}
