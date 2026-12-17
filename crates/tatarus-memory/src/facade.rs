//! The only public entry point to the PostgreSQL memory store.
//!
//! The raw store is crate-private: it decrypts records without scope,
//! screening or taint checks, so holding it would bypass the guard.
//! [`GuardedMemory`] owns it and exposes only guard operations.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tatarus_core::{Clock, Sha256Digest, SpiffeId};
use tatarus_inspection::{ComplianceList, DetectorPin};
use tatarus_net::IdentitySource;

use crate::guard::{Guard, GuardConfig, ReadEntry, ReadResult};
use crate::postgres::{MemoryKeys, PostgresStore};
use crate::{
    Enforcement, EntryKey, Error, PersonalPromotion, PromotionRequest, Provenance, Session, Source,
    Unavailable,
};

/// Owned guard configuration for a [`GuardedMemory`]. The borrowed
/// [`GuardConfig`] is rebuilt from this on every call.
pub struct GuardedMemoryConfig {
    /// Approved detector bundle and thresholds.
    pub detector: DetectorPin,
    /// Approved policy fingerprint for the scan.
    pub policy_digest: Sha256Digest,
    /// Curated entry retention, chosen by policy for this route.
    pub curated_lifetime: Duration,
    /// Fresh restricted-list configuration, where required by policy.
    pub compliance_list: Option<ComplianceList>,
}

/// Pinned PostgreSQL endpoint and dedicated writer role for
/// [`GuardedMemory::connect`].
pub struct MemoryConnection<'a> {
    /// Workload identity source for mTLS and the session clock.
    pub source: Arc<IdentitySource>,
    /// Exact SPIFFE identity the database server must present.
    pub server: SpiffeId,
    /// Direct socket address of the pinned server.
    pub address: SocketAddr,
    /// Dedicated memory database name.
    pub database: &'a str,
    /// Dedicated writer role the client certificate maps to.
    pub role: &'a str,
}

/// PostgreSQL-backed memory, reachable only through the guard.
///
/// There is deliberately no accessor for the underlying store and no raw
/// read or insert: every operation runs the full partition, policy,
/// screening and taint checks in [`Guard`].
pub struct GuardedMemory<K, E> {
    store: PostgresStore<K>,
    enforcement: E,
    clock: Arc<dyn Clock>,
    config: GuardedMemoryConfig,
}

impl<K: MemoryKeys, E: Enforcement> GuardedMemory<K, E> {
    /// Connects to the pinned PostgreSQL server (see the store's transport,
    /// durability and role checks) and binds the guard ports to it.
    ///
    /// # Errors
    /// Refuses an unavailable database, a read-only connection or any session
    /// that does not meet the expected checks.
    pub async fn connect(
        connection: MemoryConnection<'_>,
        keys: K,
        enforcement: E,
        clock: Arc<dyn Clock>,
        config: GuardedMemoryConfig,
    ) -> Result<Self, Unavailable> {
        Ok(Self {
            store: PostgresStore::connect(
                connection.source,
                connection.server,
                connection.address,
                connection.database,
                connection.role,
                keys,
            )
            .await?,
            enforcement,
            clock,
            config,
        })
    }

    fn guard(&self) -> Guard<'_, PostgresStore<K>, E, PostgresStore<K>> {
        // The store answers the erasure check from the same database's
        // committed tombstones the journal writes: no cache, no second
        // connection, and an unavailable database fails closed.
        Guard::new(
            &self.store,
            &self.enforcement,
            &self.store,
            self.clock.as_ref(),
            GuardConfig {
                detector: &self.config.detector,
                policy_digest: self.config.policy_digest,
                curated_lifetime: self.config.curated_lifetime,
                compliance_list: self.config.compliance_list.as_ref(),
            },
        )
    }

    /// Screens and inserts a text write. See [`Guard::write`].
    ///
    /// # Errors
    /// As [`Guard::write`].
    pub async fn write(
        &self,
        session: &Session<'_>,
        key: EntryKey,
        source: Source,
        text: &str,
    ) -> Result<Provenance, Error> {
        self.guard().write(session, key, source, text).await
    }

    /// Screens and inserts a write derived from existing entries,
    /// recording its transitive lineage. See [`Guard::write_derived`].
    ///
    /// # Errors
    /// As [`Guard::write_derived`].
    pub async fn write_derived(
        &self,
        session: &Session<'_>,
        key: EntryKey,
        source: Source,
        text: &str,
        derived_from: &[EntryKey],
    ) -> Result<Provenance, Error> {
        self.guard()
            .write_derived(session, key, source, text, derived_from)
            .await
    }

    /// Loads and re-screens a single record. See [`Guard::read`].
    ///
    /// # Errors
    /// As [`Guard::read`].
    pub async fn read(&self, session: &Session<'_>, key: &EntryKey) -> Result<ReadEntry, Error> {
        self.guard().read(session, key).await
    }

    /// Applies the read checks to each distinct search candidate.
    /// See [`Guard::read_search`].
    ///
    /// # Errors
    /// As [`Guard::read_search`].
    pub async fn read_search(
        &self,
        session: &Session<'_>,
        keys: &[EntryKey],
    ) -> Result<ReadResult, Error> {
        self.guard().read_search(session, keys).await
    }

    /// Promotes exact personal scratchpad bytes after signed approval.
    /// See [`Guard::promote_personal`].
    ///
    /// # Errors
    /// As [`Guard::promote_personal`].
    pub async fn promote_personal(
        &self,
        session: &Session<'_>,
        request: PersonalPromotion<'_>,
    ) -> Result<Provenance, Error> {
        self.guard().promote_personal(session, request).await
    }

    /// Promotes a proposed team entry after independent group approval.
    /// See [`Guard::promote_team`].
    ///
    /// # Errors
    /// As [`Guard::promote_team`].
    pub async fn promote_team(
        &self,
        session: &Session<'_>,
        request: PromotionRequest<'_>,
    ) -> Result<Provenance, Error> {
        self.guard().promote_team(session, request).await
    }
}
