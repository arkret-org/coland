//! Public destination/count evidence; private management material is never logged.
use serde_json::{Value, json};

pub(super) fn received(raw: &[u8], status: u16, endpoint: &str) -> Value {
    let end = raw
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .unwrap()
        + 4;
    let headers = std::str::from_utf8(&raw[..end]).unwrap();
    let field = |selected: &str| {
        headers
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case(selected))
            .map(|(_, value)| value.trim().to_owned())
    };
    let body: Value = serde_json::from_slice(&raw[end..]).unwrap();
    json!({
        "destination": format!("{}/_arkret/edge/applet/transactions", endpoint.trim_end_matches('/')),
        "applet_id": body["applet_id"], "source_service_id": field("Source-Service-ID"),
        "destination_service_id": field("Destination-Service-ID"), "status": status,
        "authoring_context": body.get("authoring_context").is_some(),
        "events": body["events"].as_array().map(Vec::len).unwrap_or(0),
        "committed_events": body["committed_events"].as_array().map(Vec::len).unwrap_or(0),
        "signals": body["signals"].as_array().map(Vec::len).unwrap_or(0)
    })
}

pub(super) fn publish(summary: &Value, role: &str) {
    eprintln!("Applet destination observation: {summary}");
    if let Some(directory) = std::env::var_os("ARKRET_APPLET_AUDIT_OBSERVATIONS") {
        let directory = std::path::PathBuf::from(directory);
        assert!(directory.is_absolute());
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join(format!("{role}-{}.json", uuid::Uuid::now_v7())),
            serde_json::to_vec_pretty(summary).unwrap(),
        )
        .unwrap();
    }
}

pub(super) async fn send_human_signal(
    fixture: &super::Fixture,
    group: &mut arkret_mls::ArkretMlsGroup,
    scope: &arkret_wire::ScopeRef,
    strand: &arkret_wire::StrandId,
) -> Value {
    use arkret_wire::PayloadSigner as _;
    use coland_storage::MlsGroupCurrentStore as _;
    use coland_test_support::AppStateTestExt as _;
    let persistence = fixture.state.test_persistence();
    let source = persistence.authority_commits();
    let stream = arkret_wire::StreamRef::from_scope(scope, None).unwrap();
    let before = source.stream_head(&stream).await.unwrap().unwrap();
    let current = coland_storage_postgres::PgMlsGroupCurrentStore {
        pool: fixture.pool.clone(),
    }
    .current(scope)
    .await
    .unwrap()
    .unwrap()
    .value;
    let history = &fixture.pcr.history;
    let sent = arkret_canonical::normalize_timestamp_canonical(chrono::Utc::now());
    let actor = arkret_wire::ActorId::account(history.account.clone());
    let mut envelope: arkret_wire::SignalEnvelope = serde_json::from_value(json!({
        "scope_ref": scope, "sender_actor_id": actor,
        "sender_device_id": history.founding_device_id, "authority_commit_id": before.commit_id,
        "signal_class": "session", "sent_at": arkret_canonical::format_timestamp_canonical(sent),
        "expires_at": arkret_canonical::format_timestamp_canonical(sent + chrono::TimeDelta::seconds(25)),
        "encrypted_payload": {
            "scheme": "ak.signal_exporter_aead.v1", "key_ref": {"group_state_ref": current.current_mls_commit_event_ref},
            "purpose": "ak.signal.v1", "aead_profile": group.group_ciphersuite_canonical_id().unwrap(),
            "epoch": group.epoch().to_string(), "nonce": "", "ciphertext": ""
        },
        "proof": {"kind":"detached_jws", "verification_method":history.device_verification_method,
            "envelope_digest": arkret_canonical::sha256_digest(b"placeholder"), "jws":""}
    })).unwrap();
    let plaintext = arkret_canonical::canonical_json_bytes(&json!({
        "kind":"ak.typing", "target_ref":{"kind":"strand","strand_id":strand}, "typing":true, "payload_sequence":"1", "ttl_ms":25000
    })).unwrap();
    let opened = arkret::open_signal_plaintext(&plaintext).unwrap();
    opened
        .bind_to_envelope(&actor, envelope.sent_at, envelope.expires_at)
        .unwrap();
    envelope.encrypted_payload = group
        .encrypt_signal_payload(&envelope.aead_binding(), &plaintext)
        .unwrap()
        .encrypted_payload;
    envelope.proof.envelope_digest = envelope.envelope_digest().unwrap();
    let signer = arkret_signatures::Ed25519PayloadSigner::from_did_key_seed(
        history.founding_device_signing_seed,
        history.did.clone(),
        history.device_verification_method.clone(),
    );
    envelope.proof.jws = signer
        .sign_payload(&envelope.proof_binding_bytes().unwrap())
        .unwrap()
        .jws;
    envelope.validate_structural().unwrap();
    use arkret_models_collaboration::signal_operations::{
        SignalBatchItemOutcome, SignalBatchSubmitRequestBody, SignalBatchSubmitResponseBody,
    };
    let request = SignalBatchSubmitRequestBody {
        signals: vec![envelope.clone()],
    };
    let (status, received) = fixture
        .admin_post_network(
            "/_arkret/self/signal",
            arkret_wire::ServiceOperationId::SELF_SIGNAL_COMMAND_SEND_V1,
            &serde_json::to_value(&request).unwrap(),
            &uuid::Uuid::now_v7().to_string(),
        )
        .await;
    assert_eq!(
        status,
        salvo::http::StatusCode::OK,
        "real ordinary Device Signal: {received}"
    );
    let batch: SignalBatchSubmitResponseBody = serde_json::from_value(received).unwrap();
    let [
        SignalBatchItemOutcome::Accepted {
            accepted,
            scope_ref,
            envelope_digest,
            ..
        },
    ] = batch.results.as_slice()
    else {
        panic!("expected one accepted Signal: {:?}", batch.results);
    };
    assert!(*accepted);
    assert_eq!(scope_ref, scope);
    assert_eq!(envelope_digest, &envelope.proof.envelope_digest);
    assert_eq!(
        source.stream_head(&stream).await.unwrap().unwrap(),
        before,
        "Signal cannot advance the durable stream"
    );
    json!({"operation":"ak.self.signal.command.send.v1", "sender_actor_id":actor,
        "sender_device_id":history.founding_device_id, "envelope_digest":envelope.proof.envelope_digest,
        "accepted":accepted, "durable_head":before})
}
