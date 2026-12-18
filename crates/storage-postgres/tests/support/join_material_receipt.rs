//! Build the one-use signed admission for a post-Genesis membership fixture.
use arkret_wire::{
    EventAdmissionSubmission, Hash, MembershipCompensationAction, MembershipCompensationDelegation,
    MembershipCompensationDelegationCore, MembershipCompensationDelegationRef, MlsGroupValue,
    MlsJoinAdmissionReceipt, MlsJoinCommitment, MlsJoinReservation, MlsJoinSigner,
    ProtocolSignature,
};
use coland_storage::AuthorityCommitTransaction;

pub(super) fn signed_submission(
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
    let core = MembershipCompensationDelegationCore {
        admission_id: id,
        join_event_ref: event.event_id.clone(),
        join_commit_ref: None,
        reservation_digest: Some(digest(serde_json::json!(&reservation))),
        subject_id: target.actor_id,
        executor_id: committer.actor_id,
        executor_service_id: reservation.issuer_station_id,
        verification_method: committer.verification_method,
        resource_realm_id: event.require_realm_id().expect("Realm fixture"),
        expires_at: reservation.expires_at,
        action: MembershipCompensationAction::Leave,
    };
    let mut delegation = MembershipCompensationDelegation {
        delegation_id: MembershipCompensationDelegationRef::new(format!(
            "ak:membership_compensation_delegation:{}",
            arkret_canonical::canonical_sha256(&core).unwrap()
        ))
        .unwrap(),
        core,
        proof: ProtocolSignature {
            verification_method: target.verification_method,
            created_at: now,
            jws: String::new(),
        },
    };
    delegation.proof.jws = arkret_signatures::jws::sign_jws_ed25519(
        &delegation.signing_bytes().unwrap(),
        &ed25519_dalek::SigningKey::from_bytes(&target_key),
    )
    .unwrap();
    let mut source = EventAdmissionSubmission::new(event.clone());
    source.mls_join_admission_receipt = Some(Box::new(receipt));
    source.membership_compensation_delegation = Some(Box::new(delegation));
    source.validate().unwrap();
    source
}
