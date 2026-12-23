//! Build the one-use signed admission for a post-Genesis membership fixture.
use arkret_wire::{EventAdmissionSubmission, Hash, MlsJoinKeypackageGrant, MlsJoinSigner};
use coland_storage::AuthorityCommitTransaction;

pub fn signed_submission(
    join: &AuthorityCommitTransaction,
    (target, target_key): (MlsJoinSigner, [u8; 32]),
) -> EventAdmissionSubmission {
    let event = &join.event;
    let now = join.commit.committed_at;
    let id = uuid::Uuid::now_v7();
    let digest = |v| Hash::new(arkret_canonical::canonical_sha256(&v).unwrap()).unwrap();
    let sign = |seed: &[u8; 32], method: &arkret_wire::DidUrl, bytes: &[u8]| {
        arkret_signatures::keypackages::sign_keypackage_signing_input(seed, method.as_str(), bytes)
            .unwrap()
    };
    let mut grant = MlsJoinKeypackageGrant {
        admission_id: id.to_string(),
        join_event_ref: event.event_id.clone(),
        join_event_envelope_digest: digest(serde_json::json!(event)),
        realm_id: event.require_realm_id().expect("Realm fixture"),
        effective_scope: event.scope_ref.clone(),
        target: target.clone(),
        issued_at: now,
        expires_at: now + jiff::SignedDuration::from_mins(4),
        post_join_claim_max_count: 1,
        timeout_authorization:
            arkret_wire::MlsTimeoutAuthorization::LeaveIfNoAdmittedAddAndNoActiveLeaf,
        signature: arkret_wire::KeyOperationSignature {
            kid: arkret_wire::NonEmptyString::new(target.verification_method.as_str()).unwrap(),
            signature_algorithm: None,
            signature: arkret_wire::Base64UrlString::new("AA").unwrap(),
        },
    };
    grant.signature = sign(
        &target_key,
        &target.verification_method,
        &grant.signing_bytes().unwrap(),
    );
    let mut source = EventAdmissionSubmission::new(event.clone());
    source.mls_join_keypackage_grant = Some(Box::new(grant));
    source.validate().unwrap();
    source
}
