// Keep the resolver chain in `state` for local AppState construction.
pub mod did_resolver_chain;

mod account_authority_device_pairing;
mod account_registration_policy;
pub(crate) use account_registration_policy::{
    AccountRegistrationPolicy, AccountRegistrationRateLimitPolicy,
};
mod actor_private;
mod app_state;
mod applet_completion;
mod authority_accountability_grant;
mod authority_agent_control;
mod authority_agent_grant;
mod authority_agent_pcr_genesis;
#[cfg(test)]
mod test_station_routes;

mod authority_bootstrap_validation;
mod authority_call_deadline;
pub use authority_call_deadline::spawn_call_deadline_worker;
pub(crate) mod authority_consent;
mod authority_contact;
mod authority_direct_conversation;
pub(crate) mod authority_forward;
mod authority_handoff;
pub(crate) mod authority_key_backup_pointer;
mod authority_managed_device;
mod authority_mls_unit;
mod authority_organization_pcr_genesis;
mod authority_organization_pcr_governance_change;
pub(crate) mod authority_pcr;
mod authority_port;
mod authority_producer_validation;
mod authority_resolution;
mod authority_self_event_unit;
mod authority_sidecar_unit;
pub mod organization_hosting;
pub(crate) use authority_sidecar_unit::commit_sidecar_ensure_unit;
mod committed_replication;
pub(crate) mod foreign_direct_mls;
mod member_identity;
mod notification;
mod replica_anchor;
pub(crate) use replica_anchor::{activate_project_views, ensure_historical_method_key};
mod service_route_fetcher;
#[doc(hidden)]
pub use account_authority_device_pairing::AccountAuthorityDevicePairingPort;
pub(crate) use account_authority_device_pairing::PrivateAccountAuthorityDevicePairing;
pub(crate) use actor_private::{
    actor_private_refusal, admit_account_data_set, canonical_event_digest,
};
pub use app_state::{
    AppState, AppStateRuntime, ConnectionDrain, DEVELOPMENT_DEMO_SUBJECT_DID,
    build_realm_directory, development_demo_genesis_event, development_demo_realm_id,
    getrandom_seed, realm_genesis_payload,
};
pub use applet_completion::{
    deliver_pending_applet_completions, spawn_pending_applet_completion_sweeper,
};
pub(crate) use authority_contact::{commit_contact_event_unit, verify_contact_producer};
#[cfg(feature = "test-support")]
pub(crate) use authority_forward::{
    admit_forwarded_event, forward_self_event, fresh_device_request, fresh_producer_agent_evidence,
};
pub(crate) use authority_producer_validation::{
    verify_account_device_payload_proof, verify_mimi_binding_producer, verify_self_event_producer,
};
pub(crate) use authority_self_event_unit::{
    commit_applet_revoke, submit_applet_event, submit_applet_ghost_creation,
    submit_mimi_binding_event,
};
pub use coland_services::events::{RealmDirectoryEntry, RealmDirectoryIndex, RealmDirectoryQuery};
pub use notification::{
    EventBroadcast, EventNotification, EventNotificationKind, EventNotificationRelay, Mutex,
};
pub use replica_anchor::spawn_pending_anchor_sweeper;
pub(crate) use replica_anchor::{
    account_continuation_recoverable, foreign_content_ceiling, read_foreign_project_page,
    recover_member_read_cut, refresh_account_snapshot, verify_foreign_project_history,
};
pub(crate) use service_route_fetcher::VerifiedBindingRouteFetcher;

pub use crate::routing::mls::spawn_mls_claim_maintenance;

mod authority_mimi_unit;
pub(crate) use authority_mimi_unit::commit_mimi_event;

pub(crate) mod authority_locator;

/// Reconcile frozen recovery cuts independently of HTTP polling. An incomplete
/// census stays pending and competing workers skip an already locked episode.
pub fn spawn_content_recovery_worker(state: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut drain = state.subscribe_connection_drain();
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        while !state.is_draining() {
            tokio::select! {
                changed = drain.changed() => {
                    if changed.is_err() || drain.borrow().is_some() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    if let Err(error) = state.security_transactions()
                        .prepare_content_recoveries(&state.service_core_id()).await
                    {
                        tracing::warn!(%error, "Content recovery inventory preparation remains pending");
                    }
                }
            }
        }
    })
}
