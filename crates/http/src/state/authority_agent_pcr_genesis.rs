//! Prepare the controller-executed Agent birth (key-management.md §3.6.3).
//! Nothing is staged until the transaction admitting both Events.
use arkret_event_draft::EventPayloadExt;
use arkret_wire::EventAdmissionSubmission;
use coland_services::identity::SessionIdentityState;
use coland_services::{ServiceError, ServiceResult};
use coland_storage::{AgentControlOriginSource, AgentPcrGenesisAdmissionWrite};

use super::AppState;
/// Whether `event` is an Agent PCR genesis, selected by its signed purpose.
fn is_agent_pcr_genesis(event: &arkret_wire::Event) -> bool {
    event.kind == arkret_wire::EventKind::RealmCreate
        && event
            .payload
            .get("object")
            .and_then(|object| object.get("purpose"))
            .and_then(serde_json::Value::as_str)
            == Some("agent_control")
}

/// Independent self/peer submission, including exact retries, must never
/// accept or replay just one half of a controller's declaration.
pub(super) fn refuse_standalone_birth(event: &arkret_wire::Event) -> ServiceResult<()> {
    if event.kind == arkret_wire::EventKind::AgentProvision || is_agent_pcr_genesis(event) {
        return Err(ServiceError::SchemaViolation(
            "Agent birth requires both signed events at the dedicated provisioning endpoint".into(),
        ));
    }
    Ok(())
}

fn precondition(detail: &str) -> ServiceError {
    ServiceError::Conflict(format!(
        "{}: {detail}",
        coland_storage::ConflictCode::FailedPrecondition
    ))
}

impl AppState {
    pub(crate) async fn prepare_owned_agent_genesis(
        &self,
        session: &SessionIdentityState,
        request: &EventAdmissionSubmission,
        pinned: &arkret_models_identity::ResolutionCommitment,
        requested_scope_digest: &arkret_wire::Hash,
    ) -> ServiceResult<(AgentPcrGenesisAdmissionWrite, AgentControlOriginSource)> {
        let state = self;
        let event = &request.event;
        arkret_event_draft::validate_event_for_submit(event)
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        if request.approval_signatures.is_some() {
            return Err(ServiceError::SchemaViolation(
                "an Agent PCR genesis carries no approval signatures".to_owned(),
            ));
        }
        let controller =
            crate::routing::identity::session_actor::validated_session_actor(state, session)
                .await
                .map_err(|error| {
                    ServiceError::Conflict(format!("authenticated Account unavailable: {error}"))
                })?;
        if event.executed_by.as_ref() != Some(&controller) {
            return Err(ServiceError::Conflict(
                "an Agent PCR genesis is executed by the authenticated controller".to_owned(),
            ));
        }
        let genesis_payload = event
            .as_realm_create()
            .map_err(|error| ServiceError::SchemaViolation(error.to_string()))?;
        let genesis = &genesis_payload.object;
        if genesis.trust_domain.as_str() != state.config().trust_domain.as_str() {
            return Err(precondition("Agent PCR genesis names another trust domain"));
        }
        let initial = genesis.initial_resolution.as_ref().ok_or_else(|| {
            ServiceError::SchemaViolation(
                "Agent PCR genesis must carry initial_resolution".to_owned(),
            )
        })?;
        if initial.did.method() != "key" {
            return Err(ServiceError::protocol(
                arkret_wire::ErrorCode::UnsupportedDidMethod,
                "owned Agent PCR genesis requires did:key birth anchor",
            ));
        }
        if event.authorization_ref.as_deref()
            != Some(arkret_wire::OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF)
        {
            return Err(ServiceError::SchemaViolation(
            "owned Agent PCR genesis authorization_ref must be ak.authority.owned_agent_birth_anchor.v1"
                .to_owned(),
        ));
        }

        if initial != pinned {
            return Err(precondition(
                "Agent PCR does not match the verified did:key inception",
            ));
        }
        crate::routing::identity::agent_pcr::verify_owned_agent_birth_anchor_assertion(
            event,
            requested_scope_digest,
        )
        .map_err(|error| ServiceError::protocol(error.code, error.message))?;
        let origin_source = self
            .prepare_agent_control_original_source(event)
            .await?
            .ok_or_else(|| {
                precondition("Agent PCR genesis requires its controller's authenticated signer")
            })?;
        let committed_at = arkret_canonical::Timestamp::now();
        let method = arkret_wire::DidUrl::new(
            crate::routing::federation::federation_service_signature_key_id(
                state.service_did().as_str(),
            ),
        )
        .map_err(|error| ServiceError::Internal(error.to_string()))?;
        let transaction = state.authority_commits().prepare_genesis_transaction(
            event,
            &state.service_core_id(),
            method,
            state.station_signing_key().as_ref(),
            committed_at,
        )?;

        Ok((
            AgentPcrGenesisAdmissionWrite {
                commit: transaction,
                queued_at: committed_at,
            },
            origin_source,
        ))
    }
}
