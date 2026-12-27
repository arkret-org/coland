use super::{AgentSessionRecord, PersistenceResult, SessionRecord, Value, async_trait};

/// Coland's verifier also caps proof age independently of the registered future skew.
pub const DPOP_MAX_AGE_SECONDS: i64 = 30;

/// Recheck the verifier's whole-second NumericDate window at the serialized claim.
pub fn dpop_claim_is_fresh(
    issued_at: arkret_canonical::Timestamp,
    cut: arkret_canonical::Timestamp,
) -> bool {
    arkret_wire::ProtocolTimeToleranceScenario::Dpop.accepts_at(issued_at, cut)
        && cut.as_second().saturating_sub(issued_at.as_second()) <= DPOP_MAX_AGE_SECONDS
}

/// Trait for session storage operations.
#[async_trait]
pub trait SessionStore: Send + Sync {
    async fn get(&self, token: &str) -> PersistenceResult<Option<SessionRecord>>;
    async fn put(&self, record: &SessionRecord) -> PersistenceResult<()>;
    async fn device_authorization(
        &self,
        token: &str,
    ) -> PersistenceResult<Option<crate::DeviceRevocationGateSelector>>;
    async fn delete(&self, token: &str) -> PersistenceResult<()>;
    async fn revoke_account(
        &self,
        account: &arkret_wire::AccountId,
        device_id: Option<&str>,
        revoked_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<usize>;
    async fn cleanup_expired(&self) -> PersistenceResult<usize>;
    async fn record_dpop_jti_replay(
        &self,
        replay_key: &str,
        proof_iat: arkret_canonical::Timestamp,
        expires_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool>;
    async fn snapshot_all(&self) -> PersistenceResult<Vec<SessionRecord>>;
}
#[doc(hidden)]
pub fn encode_session_payload(record: &SessionRecord) -> Value {
    let mut payload = serde_json::Map::new();
    if let Some(agent_session) = &record.agent_session
        && let Ok(value) = serde_json::to_value(agent_session)
    {
        payload.insert("agent_session".to_owned(), value);
    }
    Value::Object(payload)
}
#[doc(hidden)]
pub fn decode_session_agent_payload(payload: &Value) -> Option<AgentSessionRecord> {
    payload
        .get("agent_session")
        .cloned()
        .and_then(|value| serde_json::from_value(value).ok())
}
#[cfg(test)]
mod tests {
    use arkret_wire::FreshnessState;

    use super::{
        AgentSessionRecord, SessionRecord, decode_session_agent_payload, encode_session_payload,
    };
    use crate::AccountPk;

    #[test]
    fn session_payload_round_trips_agent_session() {
        let key = arkret_models_identity::session_credential::CanonicalSessionPublicJwk::new(
            r#"{"crv":"Ed25519","kty":"OKP","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
        )
        .unwrap();
        let record = SessionRecord {
            token_hash: "grant".to_owned(),
            account_pk: AccountPk(1),
            actor: "did:web:alice.example".to_owned(),
            device_id: "ak:device:0196419b-0000-7000-8000-000000000001".to_owned(),
            audience: "did:webvh:z2dmjYwAPJzv5CZsnAzt8auVZRn1GfuxhpK2t3Q3K3rj4B1x:coland.local:webvh:service".to_owned(),
            session_public_key: Some("{}".to_owned()),
            agent_session: Some(AgentSessionRecord {
                metadata: serde_json::from_value(serde_json::json!({
                    "id":"ak:session_grant:0196419b-0000-7000-8000-000000000001",
                    "issuer_id":"ak:did_core:web:station.example",
                    "account_id":{"principal_id":"ak:did_core:web:agent.example","station_id":"ak:did_core:web:station.example"},
                    "audience_id":"ak:did_core:web:station.example",
                    "scopes":["ak.self.committed_event.read.scan.v1","ak.self.committed_event.stream.subscribe.v1"],
                    "session_anchor_at":"2026-11-13T23:55:00.000Z",
                    "not_before":"2026-11-14T00:00:00.000Z","expires_at":"2026-11-14T01:00:00.000Z","session_chain_handle":"local-metadata-test",
                    "session_public_key": key.as_str(), "cnf_jkt": key.thumbprint_sha256().unwrap(),
                    "credential_class":"standard", "holder_binding":{"kind":"agent_runtime","agent_id":"ak:did_core:web:agent.example",
                        "agent_key_authorization_event_id":"ak:event:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","verification_method":"did:web:agent.example#key-1"},
                    "scope_details":{"controller_principal_id":"ak:did_core:web:alice.example",
                        "agent_key_authorization_event_id":"ak:event:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                        "realm_ids":[],"strand_ids":[],"resources":{"realm_ids":[],"strand_ids":[]},
                        "constraints":{"allowed_tracks":[],"allowed_data_labels":[],"allowed_endpoints":[]},
                        "capability_grant_ids":[],"policy_refs":[]}
                })).unwrap(),
                freshness_state: FreshnessState::Fresh,
            }),
            expires_at: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(5),
            created_at: arkret_canonical::Timestamp::now(),
            revoked_at: None,
        };

        let payload = encode_session_payload(&record);
        let restored = decode_session_agent_payload(&payload).expect("agent session decodes");

        assert_eq!(restored.freshness_state, FreshnessState::Fresh);
        assert_eq!(
            restored.metadata,
            record.agent_session.as_ref().unwrap().metadata
        );
        let encoded = serde_json::to_string(&payload).unwrap();
        assert!(!encoded.contains("session_grant_secret"));
        assert!(!encoded.contains("refresh_token"));

        // A refreshed grant must retain the earlier chain anchor across restart.
        assert!(restored.metadata.session_anchor_at < restored.metadata.not_before);
        let mut missing_anchor = payload;
        missing_anchor["agent_session"]["metadata"]
            .as_object_mut()
            .unwrap()
            .remove("session_anchor_at");
        assert!(decode_session_agent_payload(&missing_anchor).is_none());
    }
}
