//! Closed carriers for retained pre-direct-authorization pairing records.
//! Only Coland persistence and historical proof verification own these shapes.
//! They have no registered public operation in the current protocol.

use arkret_canonical::Timestamp;
use arkret_models_collaboration::agent_operations::AgentKeyPairActivationState;
use arkret_models_collaboration::agent_scope::AgentRequestedScopeDisclosure;
use arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayloadRuntimeAttestation;
use arkret_models_identity::AgentRuntimePublicKey;
use arkret_wire::serde_helpers::canonical_timestamp;
use arkret_wire::{
    Base64UrlString, Did, DidCoreId, DidUrl, EventAdmissionSubmission, EventId, Hash,
    NonEmptyString, OpaqueLocalId, Result, WireError, canonical, project_did_to_core_id,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const AGENT_RUNTIME_KEY_POSSESSION_PROOF_CONTEXT: &str =
    "ak.proof.agent_runtime_key_possession.v1";
pub const AGENT_RUNTIME_KEY_BINDING_KIND: &str = "ak.agent.runtime_key_binding.v1";

/// Historical approval binding domain retained for persisted evidence.
pub const AGENT_KEY_PAIRING_REQUEST_BINDING_KIND: &str = "ak.agent.key_pairing_request_binding.v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentKeyPairResponseBody {
    pub activation_state: AgentKeyPairActivationState,
    pub authorize_event_ref: EventId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentRuntimeKeyPossessionProofKind {
    #[serde(rename = "agent_runtime_key_possession")]
    AgentRuntimeKeyPossession,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentRuntimeKeyAlgorithm {
    #[serde(rename = "Ed25519")]
    Ed25519,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntimeKeyPossessionProof {
    pub kind: AgentRuntimeKeyPossessionProofKind,
    pub verification_method: DidUrl,
    pub signature_algorithm: AgentRuntimeKeyAlgorithm,
    pub challenge: OpaqueLocalId,
    pub audience_id: DidCoreId,
    #[serde(with = "canonical_timestamp")]
    pub expires_at: Timestamp,
    #[serde(with = "canonical_timestamp")]
    pub created_at: Timestamp,
    pub runtime_key_binding_digest: Hash,
    pub transcript_digest: Hash,
    pub signature: Base64UrlString,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct AgentRuntimeKeyBinding<'a> {
    kind: &'static str,
    agent_id: &'a DidCoreId,
    pairing_request_id: &'a OpaqueLocalId,
    verification_method: &'a DidUrl,
    public_key_digest: Hash,
    attestation_digest: Hash,
}

pub fn agent_runtime_key_binding_digest(
    agent_id: &DidCoreId,
    pairing_request_id: &OpaqueLocalId,
    verification_method: &DidUrl,
    public_key: &AgentRuntimePublicKey,
    runtime_attestation: Option<&AgentKeyAuthorizePayloadRuntimeAttestation>,
) -> Result<Hash> {
    if public_key.kty.as_str() != "OKP"
        || public_key.algorithm.as_str() != "Ed25519"
        || public_key.verification_method.as_str() != verification_method.as_str()
    {
        return Err(WireError::Protocol(
            "Agent runtime public key does not match the closed Ed25519 profile".into(),
        ));
    }
    let raw_public_key = arkret_canonical::base64url_decode(public_key.key.as_str())?;
    if raw_public_key.len() != 32
        || arkret_canonical::base64url_encode(&raw_public_key) != public_key.key.as_str()
    {
        return Err(WireError::Protocol(
            "Agent runtime public key is not canonical 32-byte Ed25519 material".into(),
        ));
    }
    let public_key_digest = Hash::new(canonical::sha256_digest(&raw_public_key))?;
    let attestation = runtime_attestation
        .map(serde_json::to_value)
        .transpose()?
        .unwrap_or(Value::Null);
    let attestation_digest = Hash::new(canonical::canonical_sha256(&attestation)?)?;
    Hash::new(canonical::canonical_sha256(&AgentRuntimeKeyBinding {
        kind: AGENT_RUNTIME_KEY_BINDING_KIND,
        agent_id,
        pairing_request_id,
        verification_method,
        public_key_digest,
        attestation_digest,
    })?)
    .map_err(Into::into)
}

impl AgentRuntimeKeyPossessionProof {
    pub fn canonical_transcript_bytes(&self, pairing_code: &str) -> Result<Vec<u8>> {
        canonical::canonical_json_bytes(&serde_json::json!({
            "context": AGENT_RUNTIME_KEY_POSSESSION_PROOF_CONTEXT,
            "kind": "agent_runtime_key_possession",
            "verification_method": self.verification_method,
            "signature_algorithm": self.signature_algorithm,
            "challenge": self.challenge,
            "audience_id": self.audience_id,
            "created_at": canonical::format_timestamp_canonical(self.created_at),
            "expires_at": canonical::format_timestamp_canonical(self.expires_at),
            "pairing_code": pairing_code,
            "runtime_key_binding_digest": self.runtime_key_binding_digest,
        }))
        .map_err(Into::into)
    }

    pub fn wire_digest(&self) -> Result<Hash> {
        Hash::new(canonical::canonical_sha256(self)?).map_err(Into::into)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn validate_shape(
        &self,
        agent_id: &DidCoreId,
        pairing_request_id: &OpaqueLocalId,
        verification_method: &DidUrl,
        public_key: &AgentRuntimePublicKey,
        expected_binding_digest: &Hash,
        pairing_code: &str,
        pairing_expires_at: Timestamp,
        verifier_now: Timestamp,
    ) -> Result<Vec<u8>> {
        if public_key.kty.as_str() != "OKP"
            || public_key.algorithm.as_str() != "Ed25519"
            || public_key.verification_method.as_str() != verification_method.as_str()
            || &self.verification_method != verification_method
            || &self.challenge != pairing_request_id
            || self.runtime_key_binding_digest != *expected_binding_digest
        {
            return Err(WireError::Protocol(
                "Agent runtime key proof/request binding mismatch".into(),
            ));
        }
        let controller = verification_method
            .as_str()
            .split_once('#')
            .map(|(controller, _)| controller)
            .ok_or_else(|| {
                WireError::Protocol("Agent runtime verification method is not a DID URL".into())
            })?;
        if project_did_to_core_id(&Did::new(controller.to_owned())?)? != *agent_id {
            return Err(WireError::Protocol(
                "Agent runtime verification method controller mismatch".into(),
            ));
        }
        let public_key_bytes = arkret_canonical::base64url_decode(public_key.key.as_str())?;
        let signature_bytes = arkret_canonical::base64url_decode(self.signature.as_str())?;
        if public_key_bytes.len() != 32
            || signature_bytes.len() != 64
            || arkret_canonical::base64url_encode(&public_key_bytes) != public_key.key.as_str()
            || arkret_canonical::base64url_encode(&signature_bytes) != self.signature.as_str()
        {
            return Err(WireError::Protocol(
                "Agent runtime key or signature is not canonical Ed25519 material".into(),
            ));
        }
        if self.created_at > verifier_now + jiff::SignedDuration::from_secs(60)
            || self.created_at >= self.expires_at
            || self.expires_at > self.created_at + jiff::SignedDuration::from_secs(300)
            || self.expires_at > pairing_expires_at
            || verifier_now >= self.expires_at
        {
            return Err(WireError::Protocol(
                "Agent runtime key proof freshness window is invalid".into(),
            ));
        }
        let transcript = self.canonical_transcript_bytes(pairing_code)?;
        if Hash::new(canonical::sha256_digest(&transcript))? != self.transcript_digest {
            return Err(WireError::Protocol(
                "Agent runtime key proof transcript digest mismatch".into(),
            ));
        }
        Ok(transcript)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentKeyPairRequestBody {
    pub pairing_request_id: OpaqueLocalId,
    pub approval_request_id: OpaqueLocalId,
    pub requested_scope_disclosure: AgentRequestedScopeDisclosure,
    pub authorize_event: EventAdmissionSubmission,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRuntimeApprovalRequestBody {
    pub pairing_code: NonEmptyString,
    pub pairing_request_id: OpaqueLocalId,
    pub agent_id: DidCoreId,
    pub verification_method: DidUrl,
    pub public_key: AgentRuntimePublicKey,
    pub proof_of_possession: AgentRuntimeKeyPossessionProof,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_attestation: Option<AgentKeyAuthorizePayloadRuntimeAttestation>,
}

impl AgentRuntimeApprovalRequestBody {
    pub fn validate(&self) -> Result<()> {
        let code = self.pairing_code.as_str();
        if code.len() != 8 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(WireError::Protocol(
                "Agent pairing code must contain exactly eight ASCII decimal digits".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Recompute the frozen historical controller approval digest. It binds the frozen candidate and
/// the approval instance; refreshing the possession proof does not alter the approved
/// intent, and the object carries neither the pairing secret nor a proof
/// digest.
#[allow(clippy::too_many_arguments)]
pub fn agent_key_pairing_request_binding_digest(
    operation_id: &str,
    controller_principal_id: &DidCoreId,
    agent_id: &DidCoreId,
    pairing_request_id: &OpaqueLocalId,
    approval_request_id: &OpaqueLocalId,
    pairing_expires_at: Timestamp,
    audience: &DidCoreId,
    runtime_key_binding_digest: &Hash,
) -> Result<Hash> {
    let value = serde_json::json!({
        "kind": AGENT_KEY_PAIRING_REQUEST_BINDING_KIND,
        "operation_id": operation_id,
        "controller_principal_id": controller_principal_id,
        "agent_id": agent_id,
        "pairing_request_id": pairing_request_id,
        "approval_request_id": approval_request_id,
        // §3.6.2: the binding, the projection and the transcript all use the
        // byte-identical canonical UTC millisecond spelling of this instant.
        "expires_at": canonical::format_timestamp_canonical(pairing_expires_at),
        "audience_id": audience,
        "runtime_key_binding_digest": runtime_key_binding_digest,
    });
    Hash::new(canonical::canonical_sha256(&value)?)
        .map_err(|error| WireError::Protocol(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    // Legacy digest KAT from arkret 3a74a6570^, agent-vectors-fixture.json.
    // Direct authorization retired pairing from the live protocol fixtures.
    fn runtime_key_binding_vector() -> Value {
        serde_json::json!({
            "pairing_request_binding_input": {
                "controller_principal_id": "ak:did_core:webvh:z6mkcontroller",
                "agent_id": "ak:did_core:webvh:QmTnpRaadxso9gmuqCaoT54ib4kWKNt1F5UuqXN6i5hwey",
                "verification_method": "did:webvh:QmTnpRaadxso9gmuqCaoT54ib4kWKNt1F5UuqXN6i5hwey:agent.example#runtime-1",
                "pairing_request_id": "pairing_request:01964137-0000-7000-8000-000000000000",
                "pairing_code": "01234567",
                "pairing_expires_at_inputs": [
                    "2026-07-17T13:50:07.734Z"
                ],
                "rejected_noncanonical_pairing_expires_at_inputs": [
                    "2026-07-17T13:50:07.734997Z",
                    "2026-07-17T21:50:07.734+08:00"
                ],
                "audience_id": "ak:did_core:webvh:z6mkfixturepairexample",
                "approval_request_id": "approval_request:01964137-0000-7000-8000-000000000000"
            },
            "expected_binding_digest": "sha256:decd9c3f255fc94de28715c7c3b1bbc1f3dc5b3be5ffaa8ef1f5d362222b45f3",
            "expected_pairing_request_binding_digest": "sha256:3431d2babe511100e320582fff9b4b01b2eeb23fda4c6bc36c4e02242c086ea5",
            "canonical_pairing_expires_at": "2026-07-17T13:50:07.734Z"
        })
    }

    fn vector_pairing_request_binding_digest(vector: &Value, expires_at: &str) -> Result<Hash> {
        let input = &vector["pairing_request_binding_input"];
        let text = |key: &str| input[key].as_str().unwrap();
        agent_key_pairing_request_binding_digest(
            "ak.gate.account.command.pair_agent_key.v1",
            &DidCoreId::new(text("controller_principal_id")).unwrap(),
            &DidCoreId::new(text("agent_id")).unwrap(),
            &OpaqueLocalId::new(text("pairing_request_id")).unwrap(),
            &OpaqueLocalId::new(text("approval_request_id")).unwrap(),
            expires_at.parse().unwrap(),
            &DidCoreId::new(text("audience_id")).unwrap(),
            &Hash::new(vector["expected_binding_digest"].as_str().unwrap()).unwrap(),
        )
    }

    #[test]
    fn persisted_runtime_binding_recomputes_the_historical_commitment() {
        let vector = runtime_key_binding_vector();
        let input = &vector["pairing_request_binding_input"];
        let agent = DidCoreId::new(input["agent_id"].as_str().unwrap()).unwrap();
        let pairing = OpaqueLocalId::new(input["pairing_request_id"].as_str().unwrap()).unwrap();
        let method = DidUrl::new(input["verification_method"].as_str().unwrap()).unwrap();
        let public: AgentRuntimePublicKey = serde_json::from_value(serde_json::json!({
            "algorithm": "Ed25519", "kty": "OKP", "verification_method": method,
            "key": arkret_canonical::base64url_encode([0; 32]),
        }))
        .unwrap();
        let accepted =
            agent_runtime_key_binding_digest(&agent, &pairing, &method, &public, None).unwrap();
        assert_eq!(
            accepted.as_str(),
            vector["expected_binding_digest"].as_str().unwrap()
        );
        let changed: AgentRuntimePublicKey = serde_json::from_value(serde_json::json!({
            "algorithm": "Ed25519", "kty": "OKP", "verification_method": method,
            "key": arkret_canonical::base64url_encode([1; 32]),
        }))
        .unwrap();
        assert_ne!(
            accepted,
            agent_runtime_key_binding_digest(&agent, &pairing, &method, &changed, None).unwrap()
        );
    }

    /// `spec/v1/artifacts/fixtures/agent-vectors-fixture.json`, vector
    /// `ak.vector.agent.runtime_key_binding.v1`.
    #[test]
    fn pairing_request_binding_digest_matches_the_historical_spec_vector() {
        let vector = runtime_key_binding_vector();
        for expires_at in vector["pairing_request_binding_input"]["pairing_expires_at_inputs"]
            .as_array()
            .unwrap()
        {
            let digest =
                vector_pairing_request_binding_digest(&vector, expires_at.as_str().unwrap())
                    .unwrap();
            assert_eq!(
                digest.as_str(),
                vector["expected_pairing_request_binding_digest"]
                    .as_str()
                    .unwrap()
            );
        }
    }

    /// A sub-millisecond instant is floored, then spelled with exactly three
    /// fractional digits, so the binding never depends on the caller's
    /// timestamp precision (`key-management.md` §3.6.2).
    #[test]
    fn pairing_request_binding_digest_uses_the_canonical_millisecond_spelling() {
        let vector = runtime_key_binding_vector();
        let canonical = vector["canonical_pairing_expires_at"].as_str().unwrap();
        let expected = vector_pairing_request_binding_digest(&vector, canonical).unwrap();
        for instant in [
            "2026-07-17T13:50:07.734997Z",
            "2026-07-17T21:50:07.734+08:00",
        ] {
            assert_eq!(
                vector_pairing_request_binding_digest(&vector, instant).unwrap(),
                expected
            );
        }
    }
}
