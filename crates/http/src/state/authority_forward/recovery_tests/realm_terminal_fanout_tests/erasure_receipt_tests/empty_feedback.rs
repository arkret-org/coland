//! Receiving an independent zero-obligation proof from a historical holder.
//! The peer signs a test inventory. This does not exercise physical discovery.
use std::path::Path;

use serde_json::json;

use super::*;

#[tokio::test]
async fn empty_feedback_is_unique_replayable_and_requires_whole_subject_access() {
    let dir = tempfile::tempdir().unwrap();
    Box::pin(run(Some("leave"), Some(&dir.path().join("audit.json")))).await;
}

async fn post(
    peer: &AppState,
    origin: &AppState,
    package: &ErasureReceiptPackage,
    key: &str,
    status: u16,
) -> Vec<u8> {
    let bytes = arkret_canonical::canonical_json_bytes(package).unwrap();
    let (actual, answer) = signed_request(
        peer,
        origin,
        "POST",
        outbox::ERASURE_RECEIPT_ENDPOINT,
        Some(&bytes),
        key,
    )
    .await;
    assert_eq!(actual, status, "{}", String::from_utf8_lossy(&answer));
    answer
}

async fn read(
    caller: &AppState,
    origin: &AppState,
    issuer: &DidCoreId,
    id: &str,
    status: u16,
) -> Vec<u8> {
    let path = format!(
        "{}/{id}?issuer_id={issuer}",
        outbox::ERASURE_RECEIPT_ENDPOINT
    );
    let (actual, answer) = signed_request(caller, origin, "GET", &path, None, "read-proof").await;
    assert_eq!(actual, status, "{}", String::from_utf8_lossy(&answer));
    answer
}

pub(super) async fn verify(
    origin: &LiveStation,
    holder: &LiveStation,
    outsider: &LiveStation,
    primary: &ErasureReceiptPackage,
    path: &Path,
) {
    let home = &origin.state;
    let peer = &holder.state;
    let auditor = &outsider.state;
    crate::state::test_station_routes::install_peers(home, &[peer, auditor]).await;
    let issuer = peer.service_core_id();
    let mut empty = primary.clone();
    // Same receipt number in two issuer partitions, distinct signed originals.
    let r = &mut empty.receipt;
    r.issuer_id = issuer.clone();
    r.applicable_storage_boundaries.clear();
    r.outcome = ErasureAttemptOutcome::NoApplicableBoundaries;
    r.scope = None;
    r.erased_classes = None;
    r.verification_linkage = None;
    sign_package(peer, &mut empty).await;
    let id = &empty.receipt.receipt_id;
    let before = snapshot(&origin.pool).await;
    let business = terminal_persistent_rows(&origin.pool).await;
    let key = "empty-feedback-first";
    execute(&origin.pool, "CREATE FUNCTION fail_empty_response() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.idempotency_key='empty-feedback-first' THEN RAISE EXCEPTION 'test receipt response fault'; END IF; RETURN NEW; END $$").await;
    execute(&origin.pool, "CREATE TRIGGER fail_empty_response BEFORE INSERT ON idempotency_keys FOR EACH ROW EXECUTE FUNCTION fail_empty_response()").await;
    post(peer, home, &empty, key, 500).await;
    assert_eq!(
        snapshot(&origin.pool).await,
        before,
        "partial proof escaped rollback"
    );
    execute(
        &origin.pool,
        "DROP TRIGGER fail_empty_response ON idempotency_keys",
    )
    .await;
    let ack = post(peer, home, &empty, key, 200).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&ack).unwrap(),
        json!({"receipt_id":id,"status":"accepted"})
    );
    let accepted = snapshot(&origin.pool).await;
    assert_eq!(post(peer, home, &empty, key, 200).await, ack);
    assert_eq!(snapshot(&origin.pool).await, accepted);
    let duplicate = post(peer, home, &empty, "empty-feedback-new-key", 200).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&duplicate).unwrap(),
        json!({"receipt_id":id,"status":"duplicate"})
    );

    for mut changed in [empty.clone(), primary.clone()] {
        changed.receipt.issuer_id = issuer.clone();
        changed.receipt.receipt_id = format!("ak:receipt:{}", uuid::Uuid::now_v7());
        sign_package(peer, &mut changed).await;
        let other_id = &changed.receipt.receipt_id;
        let response = post(peer, home, &changed, &format!("conflict-{other_id}"), 200).await;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&response).unwrap(),
            json!({"receipt_id":other_id,"status":"rejected","reason_code":"erasure_receipt_proof_invalid"})
        );
        read(peer, home, &issuer, other_id, 404).await;
    }
    let frozen = snapshot(&origin.pool).await;
    let original = read(peer, home, &issuer, id, 200).await;
    assert_eq!(
        serde_json::from_slice::<ErasureReceiptPackage>(&original).unwrap(),
        empty
    );
    let absent = read(
        auditor,
        home,
        &issuer,
        &format!("ak:receipt:{}", uuid::Uuid::now_v7()),
        404,
    )
    .await;
    assert_eq!(read(auditor, home, &issuer, id, 404).await, absent);
    let now = arkret_canonical::Timestamp::now();
    let install = |access: serde_json::Value| {
        let policy = json!({"receiver_id":home.service_core_id(),"grants":[{
            "auditor_id":auditor.service_core_id(),"issuer_id":issuer,
            "trigger":empty.receipt.trigger,"subject":empty.receipt.subject,
            "access":access,
            "not_before":arkret_canonical::format_timestamp_canonical(now - jiff::SignedDuration::from_mins(5)),
            "expires_at":arkret_canonical::format_timestamp_canonical(now + jiff::SignedDuration::from_mins(5)),
        }]});
        std::fs::write(path, serde_json::to_vec(&policy).unwrap()).unwrap();
    };
    install(json!({"kind":"boundary","storage_boundary":"projection_store"}));
    assert_eq!(read(auditor, home, &issuer, id, 404).await, absent);
    install(json!({"kind":"whole_subject"}));
    assert_eq!(read(auditor, home, &issuer, id, 200).await, original);
    assert_eq!(
        read(auditor, home, &home.service_core_id(), id, 404).await,
        absent
    );
    std::fs::remove_file(path).unwrap();
    assert_eq!(read(auditor, home, &issuer, id, 404).await, absent);
    assert_eq!(snapshot(&origin.pool).await, frozen);
    assert_eq!(terminal_persistent_rows(&origin.pool).await, business);
    eprintln!(
        "[empty-feedback] rollback=1 exact_replay=1 duplicate=1 conflict_rejected=2 boundary_hidden=1 whole_subject=1 revoked=1 no_echo=1"
    );
}
