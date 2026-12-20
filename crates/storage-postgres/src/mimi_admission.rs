//! Native MIMI transport binding and private, transactional mapping receipts.
use coland_storage::{
    AuthorityCommitTransaction, MimiMappingCommit, PersistenceError, PersistenceResult,
};
use diesel::sql_types::{Jsonb, Text};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension as _, RunQueryDsl};
use serde_json::Value;

#[derive(diesel::QueryableByName)]
struct JsonRow {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

fn refused(detail: &str) -> PersistenceError {
    PersistenceError::Conflict(format!("capability_denied: {detail}"))
}

pub(crate) async fn mapping_receipt(
    conn: &mut AsyncPgConnection,
    id: &arkret_wire::EventId,
) -> PersistenceResult<
    Option<arkret_models_collaboration::mimi_operations::MimiContentMappingReceipt>,
> {
    let row = diesel::sql_query("SELECT payload AS value FROM audit_logs WHERE action='mimi.content_mapping' AND payload->>'mapped_event_id'=$1")
        .bind::<Text,_>(id.as_str()).get_result::<JsonRow>(conn).await.optional().map_err(PersistenceError::database)?;
    row.map(|r| serde_json::from_value(r.value).map_err(PersistenceError::database))
        .transpose()
}

async fn verify_target(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    strand: &arkret_wire::StrandId,
) -> PersistenceResult<()> {
    use arkret_wire::EventKind::*;
    let path = |key: &str| event.payload.get(key).and_then(Value::as_str);
    let target = match event.kind {
        MessageCreate => path("strand_id"),
        MessageRevise | MessageRedact => path("message_id"),
        ReactionAdd | ReactionRemove => path("target_ref"),
        RelationCreate | RelationUpdate | RelationTombstone => {
            let relation = if event.kind == RelationCreate {
                event.payload.get("relation").cloned()
            } else {
                diesel::sql_query("SELECT value FROM relation_current_states WHERE realm_id=$1 AND relation_id=$2 FOR SHARE")
                    .bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Text,_>(path("relation_id").unwrap_or(""))
                    .get_result::<JsonRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?.map(|r|r.value)
            }.ok_or_else(||refused("MIMI relation is unavailable"))?;
            let mut bound = false;
            for key in ["from_ref", "to_ref"] {
                if let Some(target) = relation.get(key).and_then(Value::as_str)
                    && (target.starts_with("ak:message:") || target.starts_with("ak:strand:"))
                {
                    require_strand_target(conn, event, strand, target).await?;
                    bound = true;
                }
            }
            return if bound {
                Ok(())
            } else {
                Err(refused("MIMI relation has no Strand target"))
            };
        }
        _ => return Err(refused("unsupported MIMI Event")),
    }.ok_or_else(||refused("MIMI target missing"))?;
    require_strand_target(conn, event, strand, target).await
}

async fn require_strand_target(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    strand: &arkret_wire::StrandId,
    target: &str,
) -> PersistenceResult<()> {
    if target == strand.as_str() {
        return Ok(());
    }
    let message = arkret_wire::MessageId::new(target)
        .map_err(|_| refused("MIMI target differs from path Strand"))?;
    let original = crate::message_revision_current_states::locked_message_target(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &message,
    )
    .await?;
    if original.strand_id != *strand || original.scope_ref != event.scope_ref {
        return Err(refused("MIMI target differs from room scope or Strand"));
    }
    Ok(())
}

/// Called under the batch's Realm lock. Any subsequent native refusal rolls back the receipt.
pub(crate) async fn admit_mapping(
    conn: &mut AsyncPgConnection,
    unit: &AuthorityCommitTransaction,
    mapping: &MimiMappingCommit,
) -> PersistenceResult<()> {
    let event = &unit.event;
    let conflict = || {
        PersistenceError::Conflict(
            "duplicate_conflict: Event already used by another MIMI or native submission".into(),
        )
    };
    if mapping_receipt(conn, &event.event_id).await?.is_some() {
        return Err(conflict());
    }
    let accepted = diesel::sql_query("SELECT commit_json AS value FROM stream_commits WHERE realm_id=$1 AND commit_json->>'event_id'=$2 LIMIT 1")
        .bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Text,_>(event.event_id.as_str()).get_result::<JsonRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if accepted.is_some() {
        return Err(conflict());
    }
    let row = diesel::sql_query("SELECT b.value FROM mimi_room_binding_current_states b JOIN stream_commits c ON c.commit_id=b.current_commit_id JOIN canonical_events e ON e.pk=c.event_pk WHERE b.mimi_room_uri=$1 AND b.realm_id=$2 AND b.current_event_id=$3 AND c.realm_id=b.realm_id AND c.stream_position=b.current_stream_position AND e.state='committed' AND c.commit_json->>'event_id'=b.current_event_id AND e.envelope->'payload'=b.value FOR UPDATE OF b")
        .bind::<Text,_>(mapping.room_uri.as_str()).bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str())
        .bind::<Text,_>(mapping.binding_event_id.as_str()).get_result::<JsonRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?.ok_or_else(||refused("MIMI room binding changed"))?;
    if row.value["local_provider_role"] == "observer" {
        return Err(PersistenceError::Conflict(
            "mimi_observer_write_forbidden: read-only room binding".into(),
        ));
    }
    if row
        .value
        .pointer("/binding_scope/realm_id")
        .and_then(Value::as_str)
        != Some(
            event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                .as_str(),
        )
        || row
            .value
            .pointer("/binding_scope/strand_id")
            .and_then(Value::as_str)
            != Some(mapping.strand_id.as_str())
    {
        return Err(refused(
            "MIMI binding differs from the target Realm or Strand",
        ));
    }
    if row.value["status"] != "accepted"
        || !matches!(
            row.value["local_provider_role"].as_str(),
            Some("hub" | "follower")
        )
    {
        return Err(refused("MIMI room binding is not writable"));
    }
    let mismatch = || {
        PersistenceError::Conflict("mimi_governance_binding_mismatch: MLS frontier differs".into())
    };
    let key = crate::mls_group_current_states::scope_key(&event.scope_ref)?;
    let group = crate::mls_group_current_states::locked_group(conn, &key).await?;
    match (
        group,
        row.value["mls_group_id"].as_str(),
        &mapping.governance_binding,
    ) {
        (None, None, None) => {}
        (Some(current), Some(group_id), Some(binding)) => {
            let derived = event
                .scope_ref
                .canonical_mls_group_id()
                .map_err(|_| mismatch())?;
            if group_id != derived.as_str()
                || current.value.effective_scope != event.scope_ref
                || mapping.epoch.is_some_and(|e| e != current.value.epoch)
            {
                return Err(mismatch());
            }
            let tracker = arkret_mls::MlsPublicGroupTracker::restore(
                &current.public_state,
                group_id,
                current.value.epoch,
            )
            .map_err(|_| mismatch())?;
            let accepted = tracker.governance_binding().map_err(|_| mismatch())?;
            if accepted.key_access_revision() != current.value.current_key_access_revision
                || &accepted != binding
            {
                return Err(mismatch());
            }
        }
        _ => return Err(mismatch()),
    }
    verify_target(conn, event, &mapping.strand_id).await?;
    use arkret_wire::PayloadSigner as _;
    let target_format = match event.kind {
        arkret_wire::EventKind::RelationUpdate | arkret_wire::EventKind::RelationTombstone => {
            "application/vnd.arkret.content+json"
        }
        _ => event.kind.as_str(),
    };
    let mut receipt = serde_json::json!({
        "schema": arkret_wire::SchemaId::MIMI_INTEROP_V1,
        "receipt_kind": "content_mapping_receipt",
        "profile": arkret_wire::ProfileId::MIMI_INTEROP_V1,
        "mimi_room_uri": mapping.room_uri,
        "source_format": mapping.source_format,
        "target_format": target_format,
        "original_envelope_digest": mapping.request_hash,
        "mapped_operation_id": event.event_id.as_str().trim_start_matches("ak:event:"),
        "mapped_event_id": event.event_id
    });
    let bytes =
        arkret_models_collaboration::mimi_operations::mimi_content_mapping_receipt_signature_bytes(
            &receipt,
        )
        .map_err(PersistenceError::database)?;
    let row =
        diesel::sql_query("SELECT identity AS value FROM service_identity WHERE id=$1 FOR SHARE")
            .bind::<Text, _>(crate::SINGLETON_ID)
            .get_result::<JsonRow>(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
    let identity: arkret_identity::service_identity::StoredDidCoreIdentity =
        serde_json::from_value(row.value).map_err(PersistenceError::database)?;
    identity
        .validate()
        .map_err(|_| refused("invalid facade identity"))?;
    let method = identity
        .did_document
        .verification_method
        .iter()
        .find(|m| {
            m.id == mapping.receipt_signer.verification_method_id().as_str()
                && identity.did_document.assertion_method.contains(&m.id)
                && identity.identity.service_id == mapping.service_id
        })
        .ok_or_else(|| refused("facade receipt method changed"))?;
    let signature = mapping
        .receipt_signer
        .sign_payload(&bytes)
        .map_err(PersistenceError::database)?;
    let proof = arkret_wire::PayloadProof {
        verification_method: signature.verification_method,
        payload_digest: Some(signature.payload_digest),
        created_at: signature.created_at,
        domain: None,
        audience: None,
        proof_purpose: None,
        signature: Some(
            signature
                .jws
                .split_once("..")
                .ok_or_else(|| refused("invalid signature carrier"))?
                .1
                .to_owned(),
        ),
        jws: None,
    };
    arkret_signatures::verify_ed25519_detached_jws_payload_proof(
        &proof,
        &bytes,
        &arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
            value: method.public_key_multibase.clone(),
        },
    )
    .map_err(|_| refused("invalid facade receipt signature"))?;
    receipt["proof"] = serde_json::to_value(proof).map_err(PersistenceError::database)?;
    diesel::sql_query("INSERT INTO audit_logs(id,actor_id,action,outcome,realm_id,payload,created_at) VALUES($1,$2,'mimi.content_mapping','accepted',$3,$4,$5)")
        .bind::<diesel::sql_types::Uuid,_>(uuid::Uuid::now_v7()).bind::<Text,_>(event.actual_signer().to_string())
        .bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Jsonb,_>(&receipt)
        .bind::<diesel::sql_types::Timestamptz,_>(unit.commit.committed_at).execute(conn).await.map_err(PersistenceError::database)?;
    Ok(())
}
