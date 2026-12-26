use arkret_models_collaboration::call_invitation::*;
use arkret_wire::{ActorId, Did, DidUrl, EventKind, StreamCommit};
use coland_storage::ConsentAdmissionWrite;
use coland_storage_postgres::{PgPersistenceStore, PgPool};
use diesel::sql_types::Text;
use diesel_async::RunQueryDsl;
use ed25519_dalek::SigningKey;

use super::{device_authorization_history, pcr_genesis};

pub async fn fixture(pool: &PgPool) -> pcr_genesis::PcrGenesisFixture {
    let fixture = pcr_genesis::PcrGenesisFixture::new(Did::new("did:web:coland.example").unwrap());
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("INSERT INTO device_inventory_station(singleton,station_id) VALUES(TRUE,$1) ON CONFLICT(singleton) DO NOTHING")
        .bind::<Text,_>(fixture.history.account.station_id.as_str()).execute(&mut conn).await.unwrap();
    drop(conn);
    fixture
        .admit_founding_device(&PgPersistenceStore::new(pool.clone()))
        .await
        .unwrap();
    fixture
}

pub fn write(
    f: &pcr_genesis::PcrGenesisFixture,
    previous: &StreamCommit,
    kind: EventKind,
    payload: serde_json::Value,
) -> ConsentAdmissionWrite<'static> {
    let at = previous.committed_at + jiff::SignedDuration::from_secs(1);
    let mut event = arkret_wire::test_support::raw_event_at(
        kind.as_str(),
        arkret_wire::ScopeRef::Realm {
            realm_id: previous
                .require_realm_id()
                .expect("Realm commit")
                .clone()
                .clone(),
        },
        f.history.account.principal_id.clone(),
        f.history.account.station_id.clone(),
        payload,
        at,
    )
    .unwrap();
    event.authorization_ref = Some(f.unit.transactions[0].event.event_id.clone().into());
    event = device_authorization_history::sign_event(
        event,
        f.history.device_verification_method.clone(),
        f.history.founding_device_signing_seed,
    );
    ConsentAdmissionWrite {
        event,
        service_id: f.history.account.station_id.clone(),
        sign_commit: &|event, authority, head, at| {
            coland_services::authority_commit::sign_native_consent_commit(
                event,
                authority,
                head,
                DidUrl::new("did:web:coland.example#authority").unwrap(),
                &SigningKey::from_bytes(&device_authorization_history::STATION_AUTHORITY_SEED),
                at,
            )
        },
    }
}

pub fn call_request(
    f: &pcr_genesis::PcrGenesisFixture,
    peer: ActorId,
) -> CallInvitationAdmissionRequestBody {
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let mut envelope = arkret_wire::SignalEnvelope {
        scope_ref: arkret_wire::ScopeRef::Realm { realm_id: f.unit.transactions[0].event.require_realm_id().expect("Realm fixture").clone() },
        sender_actor_id: peer.clone(),
        sender_endpoint: arkret_wire::EndpointId::Device { device_id: f.history.founding_device_id.clone() },
        authority_commit_id: f.unit.transactions[2].commit.commit_id.clone(),
        signal_class: arkret_wire::SignalClass::Setup,
        sent_at: at,
        expires_at: at + jiff::SignedDuration::from_secs(120),
        encrypted_payload: serde_json::from_value(serde_json::json!({"encryption_profile":arkret_wire::SIGNAL_AEAD_SCHEME,"key_ref":{"group_state_ref":f.unit.transactions[1].event.event_id},"purpose":arkret_wire::SIGNAL_AEAD_PURPOSE,"aead_profile":"MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519","epoch":"1","nonce":"AAAAAAAAAAAAAAAA","ciphertext":"Q2lwaGVydGV4dFBsYWNlaG9sZGVy"})).unwrap(),
        proof: arkret_wire::SignalProof {
            verification_method: f.history.device_verification_method.clone(),
            domain: None,
            audience: None,
            signature: None,
        },
    };
    use ed25519_dalek::Signer as _;
    let signer = SigningKey::from_bytes(&f.history.founding_device_signing_seed);
    envelope.proof.signature = Some(arkret_canonical::base64url_encode(
        signer
            .sign(&envelope.proof_binding_bytes().unwrap())
            .to_bytes(),
    ));
    envelope.validate_structural().unwrap();
    let mut invitation = CallInvitationEnvelope {
        inviter_actor_id: peer,
        inviter_admission_generation: None,
        holder_admission_generation: None,
        holder_account_id: f.history.account.clone(),
        scope_ref: envelope.scope_ref.clone(),
        call_id: "ak:call:ARzVic5s2NUShp82C8GPo-shbkm7isUWyvILLThc3aNL"
            .parse()
            .unwrap(),
        media: CallInvitationMedia {
            audio: true,
            video: false,
            screen: false,
        },
        envelope_digest: call_invitation_envelope_digest(&envelope).unwrap(),
        expires_at: envelope.expires_at,
        proof: CallInvitationProof {
            verification_method: envelope.proof.verification_method.clone(),
            signature: String::new(),
        },
    };
    arkret_signatures::call_invitation::sign_call_invitation(&mut invitation, &signer).unwrap();
    CallInvitationAdmissionRequestBody {
        subject_actor_id: ActorId::account(f.history.account.clone()),
        invitation,
        envelope,
        admission_phase: CallInvitationAdmissionPhase::ProductDelivery,
        audience_actor_id: ActorId::service(f.history.account.station_id.clone()),
        subject_endpoint: arkret_wire::EndpointId::Device {
            device_id: f.history.founding_device_id.clone(),
        },
        nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        focus_handle: None,
        desired_media: None,
    }
}

pub async fn read_current(
    store: &impl coland_storage::ConsentCurrentStore,
    request: &arkret_models_collaboration::call_invitation::ConsentCurrentReadRequestBody,
    service: &arkret_wire::DidCoreId,
) -> coland_storage::PersistenceResult<Option<coland_storage::ConsentCurrentCut>> {
    let cut = store
        .read_cut(&request.holder_account_id, &request.peer, None)
        .await?;
    Ok((cut.service_id == *service).then_some(cut))
}

pub async fn call_permitted_at_native_cut(
    store: &impl coland_storage::ConsentCurrentStore,
    request: &CallInvitationAdmissionRequestBody,
    service: &arkret_wire::DidCoreId,
) -> coland_storage::PersistenceResult<Option<bool>> {
    let arkret_wire::EndpointId::Device { device_id } = &request.subject_endpoint else {
        return Ok(Some(false));
    };
    let scope = request.invitation.media.consent_scope();
    let peer = arkret_models_kernel::events_payloads::consent::ConsentPeer::Actor {
        actor_id: request.invitation.inviter_actor_id.clone(),
    };
    let cut = store
        .read_cut(
            &request.invitation.holder_account_id,
            &peer,
            Some(device_id),
        )
        .await?;
    Ok((cut.service_id == *service).then(|| {
        cut.device_admitted
            && cut.records.iter().any(|record| {
                record.permits(
                    &request.invitation.inviter_actor_id,
                    scope,
                    cut.evaluated_at,
                )
            })
    }))
}
