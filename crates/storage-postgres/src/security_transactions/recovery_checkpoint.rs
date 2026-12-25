//! Replacement-authored progress on the original personal stream.
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_crypto::ContentRecoveryState;
use arkret_wire::ScopeRef;
use coland_storage::{AuthorityCommitTransaction, PersistenceError, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Jsonb, Text};
use horme::{OptionalExtension as _, RunQueryDsl as _};

use crate::{AsyncPgConnection, JsonPayloadRow};

fn invalid(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("failed_precondition: recovery checkpoint {detail}"))
}

struct NativeProgress {
    replacement: arkret_models_crypto::ContentEndpoint,
    pcr_cut: arkret_wire::CommittedEventRef,
    inventory_blob_ref: arkret_wire::BlobRef,
    state: ContentRecoveryState,
    restored_event_count: u64,
    cleanup_blob_ref: Option<arkret_wire::BlobRef>,
}

impl NativeProgress {
    fn from_event(event: &arkret_wire::Event) -> PersistenceResult<Self> {
        use arkret_models_crypto::HistoryRecoveryProgress;
        let HistoryRecoveryProgress::Endpoint(r) =
            event.as_mls_history_progress().map_err(invalid)?;
        Ok(Self {
            replacement: r.replacement,
            pcr_cut: r.pcr_cut,
            inventory_blob_ref: r.inventory_blob_ref,
            state: r.state,
            restored_event_count: r.restored_event_count,
            cleanup_blob_ref: r.cleanup_blob_ref,
        })
    }
}

/// Read only an already accepted progress original. The current controller and
/// device were qualified under the archive guard. The original key need not
/// still be active, and this check grants no access to the recovery blobs.
pub(crate) async fn verify_agent_archive(
    conn: &mut AsyncPgConnection,
    original: &arkret_wire::CommittedEventFullView,
    owner: &arkret_wire::AccountId,
    realm: &arkret_wire::RealmId,
) -> PersistenceResult<()> {
    let event = &original.event;
    let progress = NativeProgress::from_event(event)?;
    let (authorization, commit) = super::content_recovery_source::original(
        conn,
        &progress.replacement.authorization_event_ref,
        realm,
    )
    .await?;
    let prior=sql_query("SELECT to_jsonb(EXISTS(SELECT 1 FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
        WHERE c.realm_id=$1 AND c.stream_position<$2 AND c.stream_ref=$3 AND e.state='committed'
        AND e.kind='ak.agent.key.authorize' AND e.envelope->'actor_id'=$4)) AS payload")
        .bind::<Text,_>(realm.as_str()).bind::<BigInt,_>(i64::try_from(commit.stream_position).map_err(invalid)?)
        .bind::<Jsonb,_>(serde_json::json!(commit.stream_ref)).bind::<Jsonb,_>(serde_json::json!(authorization.actor_id))
        .get_result::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    if prior.payload.as_bool()!=Some(true){return Err(invalid("replacement lacks a prior authorization"));}
    if authorization
        .executed_by
        .as_ref()
        .and_then(arkret_wire::ActorId::as_account_id)
        != Some(owner)
        || commit.stream_position >= original.commit.stream_position
        || commit.committed_at > original.commit.committed_at
        || progress.pcr_cut.event_id != authorization.event_id
        || progress.pcr_cut.stream_ref != commit.stream_ref
        || progress.pcr_cut.stream_position != commit.stream_position
        || progress.pcr_cut.commit_id != commit.commit_id
    {
        return Err(invalid(
            "archived progress differs from the replacement cut",
        ));
    }
    super::agent_recovery_episode::accepted_authorization(conn, &authorization).await?;
    let (endpoint, _) = super::agent_recovery_episode::endpoint(&authorization)?;
    if endpoint != progress.replacement {
        return Err(invalid(
            "archived progress differs from the authorized endpoint",
        ));
    }
    verify_native_proof(event, realm, &endpoint)
}

fn verify_native_proof(
    event: &arkret_wire::Event,
    realm: &arkret_wire::RealmId,
    endpoint: &arkret_models_crypto::ContentEndpoint,
) -> PersistenceResult<()> {
    let proof = event
        .producer_proof
        .as_ref()
        .ok_or_else(|| invalid("missing native signature"))?;
    if event.executed_by.is_some()
        || event.authorization_ref.is_some()
        || event.actor_id != endpoint.actor_id
        || event.scope_ref != ScopeRef::realm(realm.clone())
        || matches!(&endpoint.endpoint, arkret_wire::EndpointId::AgentRuntime { verification_method }
            if *verification_method != proof.verification_method)
    {
        return Err(invalid("wrong native checkpoint producer"));
    }
    let suite = realm.digest_suite_code().digest_suite();
    event
        .verify_event_id_matches_content_with_digest_suite(suite)
        .map_err(invalid)?;
    event
        .verify_producer_proof_self_consistency(suite)
        .map_err(invalid)?;
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        proof,
        &arkret_signatures::EventProofBuilder::new()
            .envelope_bytes(event)
            .map_err(invalid)?,
        &event.actor_id,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: arkret_canonical::base64url_decode(&endpoint.signature_key_base64url)
                .map_err(invalid)?,
        },
        suite,
    )
    .map_err(invalid)?;
    Ok(())
}

pub(crate) async fn accept(
    conn: &mut AsyncPgConnection,
    tx: &AuthorityCommitTransaction,
) -> PersistenceResult<()> {
    let event = &tx.event;
    if event.executed_by.is_some() || event.authorization_ref.is_some() {
        return Err(PersistenceError::Conflict(
            "capability_denied: recovery progress requires the exact replacement endpoint's own signature".into(),
        ));
    }
    let checkpoint = NativeProgress::from_event(event)?;
    let endpoint = &checkpoint.replacement;
    let auth = &endpoint.authorization_event_ref;
    let (inventory, realm, _) =
        super::local_rekey::replacement_inventory(conn, event, endpoint, None).await?;
    let newer = sql_query("SELECT to_jsonb(authorization_event_ref) AS payload FROM content_recovery_episodes WHERE actor_id=$1 AND pcr_cut->'stream_ref'=$2 AND (pcr_cut->>'stream_position')::bigint>$3 LIMIT 1")
        .bind::<Jsonb,_>(serde_json::json!(endpoint.actor_id)).bind::<Jsonb,_>(serde_json::json!(inventory.pcr_cut.stream_ref))
        .bind::<BigInt,_>(i64::try_from(inventory.pcr_cut.stream_position).map_err(invalid)?)
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if newer.is_some() {
        return Err(invalid("superseded by a later recovery episode"));
    }
    if event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != realm
        || event.scope_ref != ScopeRef::realm(realm.clone())
        || checkpoint.pcr_cut != inventory.pcr_cut
        || endpoint
            .actor_id
            .as_account_id()
            .is_none_or(|account| account.station_id != tx.expected_authority.service_id)
        || checkpoint.inventory_blob_ref.as_str()
            != {
                let bytes = arkret_canonical::canonical_json_bytes(&inventory).map_err(invalid)?;
                let mut token = [0_u8; 33];
                token[0] = 1;
                token[1..].copy_from_slice(&arkret_canonical::sha256_bytes(&bytes));
                arkret_identifiers::encode_digest_token("ak:blob:", token)
            }
    {
        return Err(invalid("does not bind the prepared personal stream"));
    }
    verify_native_proof(event, &realm, endpoint)?;
    let total = inventory
        .pcr_cut
        .stream_position
        .checked_add(1)
        .ok_or_else(|| invalid("invalid event count"))?;
    if checkpoint.restored_event_count > total {
        return Err(invalid("restored original count exceeds the fixed cut"));
    }
    let previous = sql_query(
        "SELECT e.envelope AS payload FROM canonical_events e JOIN stream_commits c ON e.pk=c.event_pk
         WHERE c.realm_id=$1 AND c.stream_ref=$2 AND c.stream_position>$3 AND e.state='committed'
           AND e.kind='ak.mls.history_recovery' AND e.envelope->>'executed_by' IS NULL AND e.envelope->'payload'->'replacement'->>'authorization_event_id'=$4
         ORDER BY c.stream_position DESC LIMIT 1",
    ).bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(serde_json::json!(inventory.pcr_cut.stream_ref))
      .bind::<BigInt,_>(i64::try_from(inventory.pcr_cut.stream_position).map_err(invalid)?).bind::<Text,_>(auth.as_str())
      .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if let Some(row) = previous {
        let original: arkret_wire::Event = serde_json::from_value(row.payload).map_err(invalid)?;
        let prior = NativeProgress::from_event(&original)?;
        if prior.state == ContentRecoveryState::Ready
            || prior.restored_event_count > checkpoint.restored_event_count
            || prior.replacement != *endpoint
            || prior.inventory_blob_ref != checkpoint.inventory_blob_ref
            || prior.pcr_cut != checkpoint.pcr_cut
        {
            return Err(invalid("conflicts with the previous accepted progress"));
        }
    }
    if checkpoint.state == ContentRecoveryState::Ready {
        super::recovery_cleanup::confirm(
            conn,
            &inventory,
            checkpoint.cleanup_blob_ref.as_ref(),
            tx.commit.committed_at,
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use arkret_models_crypto::{
        ContentEndpoint, ContentRecoveryCheckpoint, HistoryRecoveryProgress,
    };
    use arkret_wire::{
        AccountId, ActorId, BlobRef, CommittedEventRef, DidCoreId, DidUrl, EndpointId, EventId,
        RealmId, StreamCommitId, StreamRef,
    };

    use super::*;

    #[test]
    fn agent_archive_requires_native_checkpoint_signature_and_exact_runtime() {
        let method = "did:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG#runtime";
        let actor = ActorId::account(AccountId::new(
            DidCoreId::new("ak:did_core:key:z6MksUjeM2FVUnipsFW6Q4p9TZe6eXooex5LBzAWe988QSPG")
                .unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ));
        let suite = arkret_canonical::DigestSuite::Sha256;
        let realm = RealmId::from_event_id(&EventId::from_digest(suite, [17; 32]));
        let authorization = EventId::from_digest(suite, [19; 32]);
        let key = |seed| {
            arkret_canonical::base64url_encode(
                ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
                    .verifying_key()
                    .to_bytes(),
            )
        };
        let endpoint = ContentEndpoint {
            actor_id: actor.clone(),
            endpoint: EndpointId::AgentRuntime {
                verification_method: DidUrl::new(method).unwrap(),
            },
            signature_key_base64url: key(7),
            authorization_event_ref: authorization.clone(),
        };
        let checkpoint = ContentRecoveryCheckpoint {
            state: ContentRecoveryState::Ready,
            pcr_cut: CommittedEventRef {
                event_id: authorization,
                commit_id: StreamCommitId::from_digest([22; 32]),
                stream_ref: StreamRef::Realm {
                    realm_id: realm.clone(),
                },
                stream_position: 5,
            },
            restored_event_count: 0,
            inventory_blob_ref: BlobRef::from_bytes(b"inventory"),
            cleanup_blob_ref: Some(BlobRef::from_bytes(b"cleanup")),
            replacement: endpoint.clone(),
        };
        let at = "2026-09-16T00:00:00.000Z".parse().unwrap();
        let mut authored = arkret_event_draft::TypedEventDraft::<
            arkret_wire::event_spec::MlsHistoryRecovery,
        >::new(
            ScopeRef::realm(realm.clone()),
            actor.clone(),
            HistoryRecoveryProgress::Endpoint(checkpoint),
        )
        .unwrap()
        .author_with_digest_suite(at, suite)
        .unwrap();
        arkret_signatures::sign_event(
            &mut authored,
            &arkret_signatures::Ed25519DetachedJwsSigner::from_seed([7; 32], method),
            arkret_signatures::SignEventOptions::new().with_created_at(at),
        )
        .unwrap();
        let mut original = authored.into_event();
        verify_native_proof(&original, &realm, &endpoint).unwrap();
        let mut wrong = endpoint.clone();
        wrong.signature_key_base64url = key(8);
        assert!(verify_native_proof(&original, &realm, &wrong).is_err());
        wrong = endpoint.clone();
        wrong.endpoint = EndpointId::AgentRuntime {
            verification_method: DidUrl::new(format!("{method}-2")).unwrap(),
        };
        assert!(verify_native_proof(&original, &realm, &wrong).is_err());
        original.executed_by = Some(actor);
        assert!(verify_native_proof(&original, &realm, &endpoint).is_err());
    }
}
