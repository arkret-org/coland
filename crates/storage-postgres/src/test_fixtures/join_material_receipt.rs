//! Build the one-use signed admission for a post-Genesis membership fixture.
use arkret_wire::{
    Base64UrlString, EventAdmissionSubmission, Hash, KeypackageClaimId, MlsGroupValue,
    MlsJoinAdmissionReceipt, MlsJoinCommitment, MlsJoinReservation, MlsJoinSigner,
    MlsJoinTimeoutCompensation,
};
use coland_storage::AuthorityCommitTransaction;
use ed25519_dalek::Signer as _;

pub fn signed_submission(
    join: &AuthorityCommitTransaction,
    group: &MlsGroupValue,
    (target, target_key): (MlsJoinSigner, [u8; 32]),
    (committer, committer_key): (MlsJoinSigner, [u8; 32]),
) -> EventAdmissionSubmission {
    let event = &join.event;
    let now = join.commit.committed_at;
    let id = uuid::Uuid::now_v7();
    let digest = |v| Hash::new(arkret_canonical::canonical_sha256(&v).unwrap()).unwrap();
    let sign = |seed: &[u8; 32], method: &arkret_wire::DidUrl, bytes: &[u8]| {
        arkret_signatures::keypackages::sign_keypackage_signing_input(seed, method.as_str(), bytes)
            .unwrap()
    };
    let mut reservation = MlsJoinReservation {
        admission_id: id.to_string(),
        join_event_ref: event.event_id.clone(),
        join_event_envelope_digest: digest(serde_json::json!(event)),
        realm_id: event.require_realm_id().expect("Realm fixture"),
        effective_scope: event.scope_ref.clone(),
        governance_generation: join.commit.governance_generation,
        base_group_state_ref: group.current_mls_commit_event_ref.clone(),
        previous_epoch: group.epoch,
        key_access_revision: group.current_key_access_revision,
        cipher_suite: group.cipher_suite.clone(),
        target: target.clone(),
        committer: committer.clone(),
        successor: committer.clone(),
        issuer_station_id: committer
            .actor_id
            .as_account_id()
            .unwrap()
            .station_id
            .clone(),
        issued_at: now,
        expires_at: now + jiff::SignedDuration::from_mins(4),
        post_join_claim_max_count: Some(1),
        signature: arkret_wire::KeyOperationSignature {
            kid: arkret_wire::NonEmptyString::new(target.verification_method.as_str()).unwrap(),
            signature_algorithm: None,
            signature: arkret_wire::Base64UrlString::new("AA").unwrap(),
        },
    };
    reservation.signature = sign(
        &target_key,
        &target.verification_method,
        &reservation.signing_bytes().unwrap(),
    );
    let mut commitment = MlsJoinCommitment {
        reservation_digest: digest(serde_json::json!(&reservation)),
        claim_attestation: None,
        signature: reservation.signature.clone(),
    };
    commitment.signature = sign(
        &committer_key,
        &committer.verification_method,
        &commitment.signing_bytes().unwrap(),
    );
    let mut receipt = arkret_wire::MlsJoinSignedReceipt {
        signature: commitment.signature.clone(),
        commitment_digest: digest(serde_json::json!(&commitment)),
        issued_at: now,
    };
    // ordinary_realm::seal_final_commit uses this same authority and key.
    receipt.signature = sign(
        &[83; 32],
        &join.commit.signature.verification_method,
        &receipt.signing_bytes().unwrap(),
    );
    let receipt = MlsJoinAdmissionReceipt {
        reservation: reservation.clone(),
        commitment,
        receipt,
    };
    let verification_method = event
        .producer_proof
        .as_ref()
        .map(|proof| proof.verification_method.clone())
        .unwrap_or(target.verification_method);
    let mut compensation = MlsJoinTimeoutCompensation {
        realm_id: reservation.realm_id.clone(),
        join_commit_id: join.commit.commit_id.clone(),
        allocated_leaf_index: 1,
        keypackage_ref: digest(serde_json::json!(["keypackage", id])),
        claim_id: KeypackageClaimId::new(format!("ak:keypackage_claim:{id}")).unwrap(),
        remove_proposal_or_commit_digest: digest(serde_json::json!(["remove", id])),
        expires_at: reservation.expires_at,
        verification_method,
        signature: Base64UrlString::new(arkret_canonical::base64url_encode([0u8; 64])).unwrap(),
    };
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&target_key);
    let sig_bytes = signing_key
        .sign(&compensation.signing_bytes().unwrap())
        .to_bytes();
    compensation.signature =
        Base64UrlString::new(arkret_canonical::base64url_encode(sig_bytes)).unwrap();
    let mut source = EventAdmissionSubmission::new(event.clone());
    source.mls_join_admission_receipt = Some(Box::new(receipt));
    source.mls_join_timeout_compensation = Some(Box::new(compensation));
    source.validate().unwrap();
    source
}
