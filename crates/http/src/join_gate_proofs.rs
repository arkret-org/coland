//! Resolve only signers selected by the current governance policy.
use arkret_models_kernel::governance::membership_invite::{JoinGateProof, JoinGateProofKind};
use arkret_wire::{Event, EventKind};
use coland_domain::reducer;
use coland_services::{ServiceError, ServiceResult};
use coland_storage::VerifiedJoinProofs;
use serde_json::Value;

use crate::state::AppState;

pub(crate) async fn verify(
    state: &AppState,
    event: &Event,
) -> ServiceResult<Option<VerifiedJoinProofs>> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(|e| coland_services::ServiceError::SchemaViolation(e.to_string()))?;
    if !matches!(
        event.kind,
        EventKind::InviteAccept | EventKind::RealmInviteLinkAccept
    ) {
        return Ok(None);
    }
    let failed = || ServiceError::Conflict("gate_check_failed".into());
    let Some(input) = event.payload.get("gate_proofs") else {
        return Ok(None);
    };
    let proofs: Vec<JoinGateProof> = serde_json::from_value(input.clone())
        .map_err(|_| ServiceError::SchemaViolation("invalid join gate proof list".into()))?;
    if proofs.len() > 16
        || proofs
            .iter()
            .map(|p| &p.gate_key)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != proofs.len()
    {
        return Err(ServiceError::SchemaViolation(
            "invalid join gate proof count or repeated gate_key".into(),
        ));
    }
    if proofs.is_empty() {
        return Ok(None);
    }
    let policy = state
        .content_authority()
        .join_policy(&event_realm_id)
        .await?
        .ok_or_else(failed)?;
    let gates = policy["gates"].as_array().ok_or_else(failed)?;
    let digest =
        arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&policy).map_err(|_| failed())?)
            .map_err(|_| failed())?;
    let mut satisfied_gates = std::collections::BTreeSet::new();
    let cut = arkret_canonical::Timestamp::now();
    for proof in proofs {
        if !arkret_wire::ProtocolTimeToleranceScenario::JoinGate.accepts_at(proof.created_at, cut) {
            return Err(failed());
        }
        let gate = gates
            .iter()
            .find(|g| g["gate_key"].as_str() == Some(&proof.gate_key))
            .and_then(Value::as_object)
            .ok_or_else(failed)?;
        let age = reducer::gate_max_proof_age(gate);
        if !reducer::join_gate_proof_binding_holds(
            &proof,
            event_realm_id.as_str(),
            &event.actor_id,
            &digest,
            event.created_at,
            age,
        ) || proof.proofs.is_empty()
        {
            return Err(failed());
        }
        let kind = gate.get("kind").and_then(Value::as_str);
        let expected = match (kind, proof.kind) {
            (Some("claim_required"), JoinGateProofKind::ClaimRequired) => {
                if !reducer::claim_required_gate_has_proof(gate, &proof) {
                    continue;
                }
                proof.issuer_id.as_ref().ok_or_else(failed)?.as_str()
            }
            (Some("challenge_response"), JoinGateProofKind::ChallengeResponse) => {
                if age.is_none() || !reducer::challenge_response_gate_allows(gate, &proof) {
                    continue;
                }
                gate.get("provider_did")
                    .and_then(Value::as_str)
                    .ok_or_else(failed)?
            }
            _ => return Err(failed()),
        };
        for signature in &proof.proofs {
            let method = signature.verification_method.as_str();
            let did = arkret_identity::verification_method_did(method).map_err(|_| failed())?;
            let controller = arkret_wire::project_did_to_core_id(&did).map_err(|_| failed())?;
            if (expected != did.as_str() && expected != controller.as_str())
                || signature.payload_digest != Some(proof.payload_digest().map_err(|_| failed())?)
            {
                return Err(failed());
            }
            let binding = proof
                .proof_binding_object(signature)
                .map_err(|_| failed())?;
            let bytes = arkret_wire::native_signing_bytes(
                arkret_wire::ProofContextId::JOIN_GATE_PROOF_V1,
                &binding,
            )
            .map_err(|_| failed())?;
            signature.validate_production().map_err(|_| failed())?;
            let raw = signature.signature.as_deref().ok_or_else(failed)?;
            crate::jws_verify::verify_did_controlled_native_async(
                &bytes,
                raw,
                method,
                did.as_str(),
                state,
            )
            .await
            .map_err(|_| failed())?;
        }
        satisfied_gates.insert(proof.gate_key);
    }
    Ok(Some(VerifiedJoinProofs {
        event_digest: arkret_canonical::canonical_sha256(event).map_err(|_| failed())?,
        policy_digest: digest.to_string(),
        satisfied_gates,
    }))
}
