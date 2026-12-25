//! Shared PostgreSQL test fixtures, built only for test consumers.
pub mod device_authorization_history;
pub mod historical_human;
pub mod human_profile;
pub mod join_material_grant;
pub mod management_archive_fixture;
pub mod ordinary_realm;
pub mod pcr_genesis;
pub mod remote_member_join;
pub mod sql_fault_matrix;

/// Build the same compact signed commitment as the private admission handler.
pub fn signed_action_request(
    event: &arkret_wire::Event,
) -> coland_storage::ActorPrivateEventEffect {
    use arkret_models_collaboration::events_payloads::agent::AgentActionRequestPayload;
    use arkret_wire::{HomeRequestAttestation, HomeRequestDescriptor};
    use ed25519_dalek::{Signer, SigningKey};
    let payload: AgentActionRequestPayload =
        serde_json::from_value(serde_json::to_value(&event.payload).unwrap()).unwrap();
    let descriptor = HomeRequestDescriptor {
        request_id: payload.request_id.clone(),
        request_canonical_digest: payload.request_canonical_digest.clone(),
        proposed_action: payload.proposed_action.clone(),
        target_descriptor: serde_json::from_value(serde_json::to_value(&payload.target).unwrap())
            .unwrap(),
    };
    let mut proof = HomeRequestAttestation {
        agent_id: payload.agent_id.clone(),
        controller_account_id: payload.controller_account_id.clone(),
        home_station_id: payload.controller_account_id.station_id.clone(),
        target_realm_id: descriptor.target_descriptor.realm_id.clone().unwrap(),
        request_event_id: event.event_id.clone(),
        request_expires_at: payload.expires_at,
        verification_method: arkret_wire::DidUrl::new("did:web:fixture.example#station".to_owned())
            .unwrap(),
        descriptor_digest: descriptor.digest().unwrap(),
        signature: String::new(),
    };
    let signature = SigningKey::from_bytes(&[42; 32]).sign(&proof.signing_bytes().unwrap());
    proof.signature = arkret_canonical::base64url_encode(signature.to_bytes());
    coland_storage::ActorPrivateEventEffect::AgentActionRequest(payload, Box::new(proof))
}
