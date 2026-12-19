#![recursion_limit = "256"]

#[cfg(feature = "test-support")]
extern crate self as coland_storage_postgres;

#[cfg(feature = "test-support")]
pub mod pin_conformance;

pub(crate) use std::collections::{BTreeMap, BTreeSet};

pub(crate) use arkret_event_draft::ProjectedEventOperation;
pub(crate) use arkret_identifiers::BlobRef;
pub(crate) use async_trait::async_trait;
pub(crate) use coland_storage::*;
pub(crate) use diesel::sql_types::{
    Array, BigInt, Binary, Bool, Integer, Jsonb, Nullable, Text, Timestamptz,
};
pub(crate) use diesel::{QueryableByName, sql_query, sql_types};
pub(crate) use diesel_async::pooled_connection::deadpool::Object;
pub(crate) use diesel_async::{AsyncConnection, AsyncPgConnection};
use horme::{OptionalExtension, RunQueryDsl};
pub(crate) use serde_json::Value;
pub(crate) use uuid::Uuid;

pub mod db;
pub mod pg_tls;
pub mod query_rows;
pub mod schema;

pub use db::{Db, PgPool, PoolTuning};
pub(crate) use query_rows::{ExistsRow, JsonPayloadRow};

mod account_content_delivery;
mod account_device_committed_evidence;
mod account_device_signer_evidence;
mod account_status;
mod account_stream_scan;
mod account_summary;
mod accounts;
mod actor_private_events;
mod actor_profiles;
mod agent_control;
mod agent_current_states;

mod agent_interaction_current_states;
mod agent_membership_cascades;
mod agent_origin;
mod agent_participation_admission;
mod agent_pcr_genesis;
mod agent_principal_row;
mod agent_producer_evidence;
mod agent_producer_signer_keys;
mod agent_provisioning;
mod agent_root_backup;
mod agent_session_authority;
mod agents;
mod applet_admission;
mod applet_authority_material;
mod applet_completion;
mod applet_configuration;
mod applet_current_states;
mod applet_widget_tokens;
mod applets;
mod audit;
mod authority_commit;
mod blobs;
mod capability_grant_current_states;
mod capability_quota;
mod committed_disclosure;
mod consent_current;
mod consent_private_commands;
mod consent_private_cuts;
mod consent_private_effects;
mod consent_private_effects_projection;
mod consent_private_invites;
mod consent_request_quarantine;
mod organization_hosting;
mod organization_pcr_genesis;
mod organization_pcr_governance_change;
mod realm_actor_control_transport;
mod realm_actor_material;
mod realm_ghost;
pub use consent_current::PgConsentCurrentStore;
mod contacts;
mod content_backup_source;
mod content_dependencies;
mod content_endpoint_bindings;
mod content_endpoint_history;
mod content_history_admission;
mod content_keypackage_history;
mod content_recovery_fence;
mod content_root_packages;
pub use consent_request_quarantine::PgConsentRequestQuarantineStore;
#[cfg(test)]
#[path = "../../test-support/src/device_authorization_history.rs"]
#[expect(
    dead_code,
    reason = "The unit tests use only their subset of the shared device history fixture."
)]
mod device_authorization_history;
mod device_revocations;
mod devices;
mod direct_conversation_admission;
mod direct_conversation_founding;
#[cfg(feature = "test-support")]
pub use direct_conversation_founding::FoundingProfileAdmissionSpy;
mod agent_confirmation_admission;
mod agent_management_admission;
mod agent_management_review;
mod approval_admission;
mod event_notifications;
mod events;
mod federation;
mod governance;
mod grant_approval_admission;
mod idempotency;
mod invite_current_states;
mod management_review_pins;
mod policy_action_admission;
mod policy_current_states;
mod realm_invite_links;
pub use invite_current_states::PgInviteCurrentStateStore;
mod applet_content_delivery;
mod applet_device_admission;
mod applet_e2ee;
mod applet_scope_profiles;
mod call_participant_issuer_sources;
mod call_state_current_states;
mod endpoint_authority;
#[cfg(test)]
#[path = "../tests/support/historical_human.rs"]
mod historical_human;
mod human_account_identity;
mod invite_locators;
mod invite_new_source_ledger;
mod issued_realm_snapshots;
mod key_backup;
mod key_backup_authority;
mod key_backup_current_states;
mod key_backup_history;
mod key_backup_unlock;
mod managed_forward_admission;
mod managed_forward_source;
mod managed_message_actor;
mod member_disposition;
mod member_identity;
mod member_identity_current_states;
mod member_join_origin;
mod member_state_admission;
mod message_interactions;
mod message_reactions_current_states;
mod message_revision_current_states;
mod mls;
mod mls_approval_shortfalls;
mod mls_claim_closure;
mod mls_claim_finality;
mod mls_group_current_states;
mod mls_group_state_material_read;
mod mls_join_receipts;
mod mls_keypackage_claim_admission;
mod mls_keypackage_claim_budget;
mod mls_keypackage_claim_endpoints;
mod mls_keypackage_consume;
mod mls_keypackage_disposal;
mod mls_keypackage_publication;
mod mls_keypackage_revocation;
mod mls_removal_targets_read;
mod mls_roster_authority_read;
mod moderation_state_current_states;
mod notifications;
mod object_projection_reads;
mod object_redaction_current_states;
mod ordinary_claim_source;
mod organization_moderation_gate;
mod organization_registration;
mod pcr_accepted_device_unit;
mod pcr_device_current_states;
mod pcr_device_revocation_proposals;
mod pcr_device_status_fold;
mod pcr_device_status_reader;
#[cfg(test)]
#[path = "../../test-support/src/pcr_genesis.rs"]
#[allow(dead_code)]
mod pcr_genesis;
mod pcr_history_read;
mod pcr_private_archive;
mod pcr_private_authority;
mod pcr_recovery_policy_unit;
mod pin_current_states;
mod policy;
mod poll_state;
mod principal_resolution;
mod principal_resolution_unit;
mod project_head;
mod projection;
mod publication_evidence;
mod push;
mod push_handoff;
mod push_secrets;
pub use push_secrets::install_push_storage_key;
#[cfg(test)]
mod read_capacity_tests;
mod read_cursors;
mod realm_actor_content_backup;
mod realm_actor_device_authority;
mod realm_actor_device_control;
mod realm_actor_device_revoke;
mod realm_authorization_cut;
mod realm_bootstrap_current_states;
mod realm_claim_history;
mod realm_claim_source;
mod realm_default_strand_current_states;
mod realm_fanout;
mod realm_identity;
mod realm_lifecycle_current_states;
mod realm_management_archive;
mod realm_management_history;
mod realm_metadata_current_states;
mod realm_reads;
mod recovery;
mod registry;
mod relation_current_states;
mod relation_disclosure;
mod replica_authorization;
mod replica_current;
mod replica_direct_mls;
mod replica_stream_listing;
mod rsvp_current_states;
mod scope_access;
mod scope_read_receipt_policy_current_states;
mod security_transactions;
mod self_current_reads;
mod service_identity;
mod service_route;
mod sessions;
mod settings;
mod sidecar_access;
pub mod sidecar_authority_cut;
mod sidecar_current_states;
mod sidecar_effective_access;
mod sidecar_exchange_controls;
mod sidecar_membership_provenance;
mod sidecar_mls_readiness;
mod sidecars;
mod signal;
mod signal_scope_authority;
mod snapshot_disclosure_gate;
mod space_current_states;
mod strand_current_states;
mod strand_position_current_states;
mod strand_watch_current_states;
mod sync_cursor;
#[cfg(any(test, feature = "test-support"))]
pub mod test_database;
mod unit_of_work;
mod websocket_auth;
mod webvh;

pub use account_device_signer_evidence::PgAccountDeviceSignerEvidenceArchive;
pub(crate) use account_status::PgAccountStatusReplicaStore;
pub use accounts::*;
pub use actor_private_events::PgActorPrivateEventStore;
pub use actor_profiles::PgActorProfileStore;
pub use agent_membership_cascades::*;
pub(crate) use agent_principal_row::{AgentPrincipalRow, pack_runtime_key_material};
pub use agents::*;
pub use applets::*;
pub use audit::*;
pub use authority_commit::*;
pub use blobs::*;
pub use capability_grant_current_states::*;
pub use contacts::*;
pub use device_revocations::*;
pub(crate) use device_revocations::{
    ensure_gate_allowed_in_transaction, gate_status_in_transaction,
};
pub use devices::*;
pub use event_notifications::*;
pub use events::*;
pub use federation::*;
pub use governance::*;
pub use idempotency::*;
pub use invite_locators::*;
pub use invite_new_source_ledger::*;
pub use issued_realm_snapshots::*;
pub use key_backup::*;
pub use member_identity::*;
pub use mls::*;
pub use mls_group_current_states::PgMlsGroupCurrentStore;
pub use notifications::*;
pub use organization_registration::*;
pub use policy::*;
pub use principal_resolution::*;
pub use projection::*;
pub use publication_evidence::*;
pub use push::*;
pub use push_handoff::*;
pub use read_cursors::PgReadCursorStore;
pub use recovery::*;
pub use registry::PgPersistenceStore;
pub use relation_current_states::*;
pub use security_transactions::*;
pub use service_identity::*;
pub use service_route::*;
pub use sessions::*;
pub use settings::*;
pub use sidecars::*;
pub use signal::*;
pub use snapshot_disclosure_gate::*;
pub use sync_cursor::*;
#[cfg(any(test, feature = "test-support"))]
pub use test_database::TestDatabase;
pub use unit_of_work::*;
pub use websocket_auth::*;
pub use webvh::*;

#[derive(QueryableByName)]
struct DatabaseReadyRow {
    #[diesel(sql_type = Integer)]
    ok: i32,
}

pub async fn database_ready(pool: Option<&PgPool>) -> bool {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        match pool {
            Some(pool) => match pool.get().await {
                Ok(mut conn) => sql_query("SELECT 1 AS ok")
                    .get_result::<DatabaseReadyRow>(&mut *conn)
                    .await
                    .is_ok_and(|row| row.ok == 1),
                Err(_) => false,
            },
            None => true,
        }
    })
    .await
    .unwrap_or(false)
}

pub(crate) async fn pg_conn(pool: &PgPool) -> PersistenceResult<Object<AsyncPgConnection>> {
    tokio::time::timeout(
        pool.timeouts()
            .wait
            .unwrap_or(std::time::Duration::from_secs(5)),
        pool.get(),
    )
    .await
    .map_err(|_| PersistenceError::Internal("database checkout timed out".into()))?
    .map_err(|error| PersistenceError::Internal(format!("database pool error: {error}")))
}

/// Construct a query provider without checking out a connection.
pub(crate) fn pg_db(pool: &PgPool) -> PgQueries {
    PgQueries(horme::Db::new(pool.clone()))
}

pub(crate) struct PgQueries(horme::Db<PgPool>);

impl horme::GetConnection for PgQueries {
    type Connection = AsyncPgConnection;
    type Lease<'a> = Object<AsyncPgConnection>;

    async fn get_mut_conn(&mut self) -> horme::Result<Self::Lease<'_>> {
        let budget = self
            .0
            .pool()
            .timeouts()
            .wait
            .unwrap_or(std::time::Duration::from_secs(5));
        tokio::time::timeout(budget, self.0.get_mut_conn())
            .await
            .map_err(|error| horme::Error::Acquire(Box::new(error)))?
    }
}

pub(crate) fn json_string_array(value: Value) -> Vec<String> {
    match value {
        Value::Array(values) => values
            .into_iter()
            .filter_map(|value| value.as_str().map(ToOwned::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

/// Preserve PostgreSQL's typed transaction-race kind before error text is
/// materialized. Business denials and every other database/acquire kind retain
/// their existing classification; this does not retry a transaction itself.
pub(crate) fn persistence_query_error(error: impl Into<horme::Error>) -> PersistenceError {
    match error.into() {
        horme::Error::Query(diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::SerializationFailure,
            info,
        )) => PersistenceError::Conflict(format!(
            "{}: the database transaction lost a concurrent write race: {}",
            coland_storage::ConflictCode::TemporarilyUnavailable.as_str(),
            info.message(),
        )),
        other => PersistenceError::database(other),
    }
}

pub(crate) enum PgTransactionError {
    /// All other gates passed. The business writes must roll back before the
    /// governing station can retain this private, supplementable attempt.
    MlsApprovalShortfall(PersistenceError),
    Storage(PersistenceError),
    Diesel(diesel::result::Error),
}

impl PgTransactionError {
    pub(crate) fn into_persistence(self) -> PersistenceError {
        match self {
            Self::MlsApprovalShortfall(error) | Self::Storage(error) => error,
            Self::Diesel(error) => persistence_query_error(error),
        }
    }
}

impl From<PersistenceError> for PgTransactionError {
    fn from(error: PersistenceError) -> Self {
        Self::Storage(error)
    }
}

impl From<arkret_wire::WireError> for PgTransactionError {
    fn from(error: arkret_wire::WireError) -> Self {
        Self::Storage(PersistenceError::wire_validation(error))
    }
}

impl From<diesel::result::Error> for PgTransactionError {
    fn from(error: diesel::result::Error) -> Self {
        Self::Diesel(error)
    }
}

impl From<horme::Error> for PgTransactionError {
    fn from(error: horme::Error) -> Self {
        match error {
            horme::Error::Query(error) => Self::Diesel(error),
            horme::Error::Acquire(error) => Self::Storage(PersistenceError::database(error)),
        }
    }
}

mod ids {
    pub use coland_storage::ids::*;
}

mod mimi_admission;

/// Construct large child futures outside the caller's poll frame. This keeps
/// the existing transaction borrow and cancellation path on the same task.
#[inline(never)]
pub(crate) fn boxed_future<F, Fut>(make: F) -> std::pin::Pin<Box<Fut>>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future,
{
    Box::pin(make())
}

mod realm_actor_control;
mod realm_actor_control_source;
mod realm_actor_creation;
mod realm_actor_governance;
mod realm_actor_manager;
mod realm_actor_owner_control;
mod realm_actor_recovery;
