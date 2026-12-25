//! Origin inventory authority and independent governor membership/leaf provenance.
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_crypto::{
    ContentEndpoint, ContentRecoveryBinding, ContentRecoveryInventoryEntry,
};
use arkret_models_kernel::content_history::ContentRecoverySource;
use arkret_wire::{CurrentSelector, CurrentState, Event, MlsGroupValue, ScopeRef, StreamRef};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Jsonb, Text, Timestamptz};
use horme::{OptionalExtension as _, RunQueryDsl as _};
use serde_json::json;

use crate::{AsyncPgConnection, JsonPayloadRow, PgTransactionError};
fn invalid(message: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("failed_precondition: federated recovery {message}"))
}
/// Returns true for an External Commit and false for its Member Remove.
pub(crate) async fn origin_entry(
    conn: &mut AsyncPgConnection,
    event: &Event,
    r: &ContentRecoveryBinding,
) -> PersistenceResult<bool> {
    let account = event
        .actor_id
        .as_account_id()
        .ok_or_else(|| invalid("requires an Account"))?;
    let (inv, ..) = super::local_rekey::native_inventory(conn, event, r).await?;
    let entry = inv
        .entries
        .into_iter()
        .find(|e| e.effective_scope == event.scope_ref)
        .ok_or_else(|| invalid("target absent from inventory"))?;
    if crate::replica_authorization::current_join_commit(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        account,
    )
    .await?
    .is_none()
    {
        return Err(invalid("has no held current membership"));
    }
    let stream = StreamRef::from_scope(&event.scope_ref, None).map_err(invalid)?;
    let selector = CurrentSelector::MlsGroup {
        scope_ref: event.scope_ref.clone(),
    };
    let (_, rows) =
        crate::replica_authorization::exact_current_evidence(conn, &stream, &[selector])
            .await?
            .ok_or_else(|| invalid("missing held MLS cut"))?;
    let Some(CurrentState::Value { value, .. }) = rows.into_iter().next() else {
        return Err(invalid("missing group"));
    };
    let group: MlsGroupValue = serde_json::from_value(value).map_err(invalid)?;
    let payload = event.as_mls_commit().map_err(invalid)?;
    if group.effective_scope != entry.effective_scope
        || group.genesis_event_ref != entry.genesis_event_ref
        || &group.current_mls_commit_event_ref != payload.base_group_state_ref()
        || group.epoch != r.expected_epoch
    {
        return Err(invalid("held group differs from recovery base"));
    }
    let binding = payload.governance_binding();
    let cut = arkret_mls::MlsGovernanceBindingPublicState::new(
        event.scope_ref.clone(),
        Some(group.current_mls_commit_event_ref.clone()),
        group.epoch,
        group.current_key_access_revision,
    );
    arkret_mls::verify_governance_binding_against_public_state_and_payload(binding, &cut, binding)
        .map_err(|error| invalid(error.code()))?;
    let bytes = arkret_canonical::base64url_decode(payload.commit_base64url()).map_err(invalid)?;
    if arkret_mls::recovery_commit_is_external(
        &bytes,
        event
            .scope_ref
            .canonical_mls_group_id()
            .map_err(invalid)?
            .as_str(),
        group.epoch,
    )
    .map_err(invalid)?
    {
        return Ok(true);
    }
    let (join, _) = super::content_recovery_source::original_in_scope(
        conn,
        payload.base_group_state_ref(),
        &event.scope_ref,
    )
    .await?;
    let prior = join.as_mls_commit().map_err(invalid)?;
    let prev = prior
        .recovery_binding()
        .ok_or_else(|| invalid("base has no recovery source"))?;
    let frozen=sql_query("SELECT f.recovery_source_json AS payload FROM authority_forward_attempts f JOIN canonical_events e ON e.pk=f.event_pk
        WHERE e.envelope=$1 AND e.state='committed' AND f.recovery_source_json IS NOT NULL FOR SHARE OF f")
        .bind::<Jsonb,_>(json!(join)).get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(||invalid("no original accepted external recovery source"))?;
    let source: ContentRecoverySource = serde_json::from_value(frozen.payload).map_err(invalid)?;
    source.validate_submission_binding(&join).map_err(invalid)?;
    if join.actor_id != event.actor_id
        || prev.replacement.authorization_event_ref != r.replacement.authorization_event_ref
        || !arkret_mls::recovery_commit_is_external(
            &arkret_canonical::base64url_decode(prior.commit_base64url()).map_err(invalid)?,
            event
                .scope_ref
                .canonical_mls_group_id()
                .map_err(invalid)?
                .as_str(),
            prev.expected_epoch,
        )
        .map_err(invalid)?
        || prev.replacement != r.replacement
        || prev.inventory_digest != r.inventory_digest
        || prev.expected_epoch.checked_add(1) != Some(r.expected_epoch)
    {
        return Err(invalid("Remove does not follow the inventory winner"));
    }
    Ok(false)
}

pub(crate) async fn freeze_source(
    conn: &mut AsyncPgConnection,
    submission: &arkret_wire::MlsCommitSubmission,
    public: &arkret_models_kernel::authority_commit::MlsGroupStateMaterial,
    candidate: &ContentRecoverySource,
) -> Result<ContentRecoverySource, PgTransactionError> {
    let event = &submission.commit_event;
    let payload = event.as_mls_commit().map_err(invalid)?;
    let recovery = payload
        .recovery_binding()
        .ok_or_else(|| invalid("missing binding"))?;
    if !submission.welcomes.is_empty() {
        return Err(invalid("cannot introduce a Welcome").into());
    }
    let account = event
        .actor_id
        .as_account_id()
        .ok_or_else(|| invalid("requires a native Account"))?;
    if matches!(
        recovery.replacement.endpoint,
        arkret_wire::EndpointId::Device { .. }
    ) {
        crate::pcr_private_authority::require_active_account_owner(conn, account).await?;
    }
    // Agent Runtime pairing is checked against the prepared inventory in origin_entry.
    crate::managed_forward_source::lock_source(conn, event).await?;
    let joining = origin_entry(conn, event, recovery).await?;
    let (info, tree) =
        public
            .decode_for_event(event)
            .map_err(|error| match error.error_code() {
                Some(arkret_wire::ErrorCode::SchemaViolation) => {
                    PersistenceError::Conflict(format!("digest_mismatch: {error}"))
                }
                _ => PersistenceError::SchemaViolation(error.to_string()),
            })?;
    let published = arkret_mls::MlsPublicGroupTracker::from_external(
        &info,
        &tree,
        event
            .scope_ref
            .canonical_mls_group_id()
            .map_err(invalid)?
            .as_str(),
        payload.next_epoch(),
    )
    .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    published
        .verify_publication(&info, &tree)
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    // External Commits inherit the base extension and bind the new transition in
    // authenticated_data. The origin replays both before freezing its source.
    if !joining
        && published
            .governance_binding()
            .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?
            != *payload.governance_binding()
    {
        return Err(PersistenceError::SchemaViolation(
            "published MLS binding differs from signed recovery Commit".into(),
        )
        .into());
    }
    let leaves = published.leaves().map_err(invalid)?;
    let own: Vec<_> = leaves
        .iter()
        .filter(|leaf| leaf.actor_id == event.actor_id)
        .collect();
    if own
        .iter()
        .filter(|l| l.signature_key.as_str() == recovery.replacement.signature_key_base64url)
        .count()
        != 1
    {
        return Err(
            invalid("published replacement and old leaves differ from prepared inventory").into(),
        );
    }
    candidate
        .validate_submission_binding(event)
        .map_err(invalid)?;
    arkret_identity::content_scope_cleanup::verify_mls_recovery_source(candidate)
        .map_err(invalid)?;
    let now = arkret_canonical::Timestamp::now();
    crate::authority_commit::queue_event_in_connection(conn, event, now).await?;
    let original =
        arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::MlsCommit(
            submission.clone(),
        );
    let row=sql_query("INSERT INTO authority_forward_attempts(event_pk,status,attempted_at,original_submission_json,recovery_source_json)
        SELECT pk,'forwarding',$1,$2,$3 FROM canonical_events WHERE envelope=$4
        ON CONFLICT(event_pk) DO UPDATE SET recovery_source_json=COALESCE(authority_forward_attempts.recovery_source_json,EXCLUDED.recovery_source_json)
        WHERE authority_forward_attempts.original_submission_json=EXCLUDED.original_submission_json RETURNING recovery_source_json AS payload")
        .bind::<Timestamptz,_>(now).bind::<Jsonb,_>(json!(original)).bind::<Jsonb,_>(json!(candidate)).bind::<Jsonb,_>(json!(event))
        .get_result::<JsonPayloadRow>(conn).await.optional()?.ok_or_else(||PersistenceError::Conflict("duplicate_conflict: recovery intent differs from its frozen original".into()))?;
    Ok(serde_json::from_value(row.payload).map_err(invalid)?)
}

pub(super) async fn governor_entry(
    conn: &mut AsyncPgConnection,
    event: &Event,
    r: &ContentRecoveryBinding,
) -> PersistenceResult<ContentRecoveryInventoryEntry> {
    if !matches!(event.scope_ref, ScopeRef::Realm { .. })
        || event.executed_by.is_some()
        || event.authorization_ref.is_some()
        || !crate::scope_access::scope_member_in_connection(
            conn,
            &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
            &event.scope_ref,
            &event.actor_id,
        )
        .await?
    {
        return Err(invalid("requires the currently joined Account"));
    }
    let key = crate::mls_group_current_states::scope_key(&event.scope_ref)?;
    let group = crate::mls_group_current_states::locked_group(conn, &key)
        .await?
        .ok_or_else(|| invalid("no accepted governor group"))?;
    let installed=sql_query("SELECT e.envelope AS payload FROM content_recovery_group_commits c JOIN canonical_events e ON e.envelope->>'event_id'=c.event_ref
        WHERE c.authorization_event_ref=$1 AND c.scope_key=$2 AND c.step='external' AND e.state='committed'")
        .bind::<Text,_>(r.replacement.authorization_event_ref.as_str()).bind::<Text,_>(&key).get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if let Some(row) = installed {
        let original: Event = serde_json::from_value(row.payload).map_err(invalid)?;
        let payload = original.as_mls_commit().map_err(invalid)?;
        let prior = payload
            .recovery_binding()
            .ok_or_else(|| invalid("missing accepted binding"))?;
        if &original.event_id
            != event
                .as_mls_commit()
                .map_err(invalid)?
                .base_group_state_ref()
            || prior.inventory_digest != r.inventory_digest
            || prior.replacement != r.replacement
        {
            return Err(invalid("different external winner"));
        }
    }
    let tree = arkret_mls::MlsPublicGroupTracker::restore(
        &group.public_state,
        event
            .scope_ref
            .canonical_mls_group_id()
            .map_err(invalid)?
            .as_str(),
        group.value.epoch,
    )
    .map_err(invalid)?;
    for leaf in tree.leaves().map_err(invalid)? {
        if leaf.actor_id != event.actor_id
            || leaf.signature_key.as_str() == r.replacement.signature_key_base64url
        {
            continue;
        }
        let row=sql_query("SELECT binding AS payload FROM mls_endpoint_current_bindings WHERE scope_key=$1 AND current_event_ref=$2 AND leaf_index=$3 AND actor_id=$4 AND leaf_signature_key=$5 AND binding IS NOT NULL FOR SHARE")
            .bind::<Text,_>(&key).bind::<Text,_>(group.value.current_mls_commit_event_ref.as_str()).bind::<BigInt,_>(i64::from(leaf.leaf_index))
            .bind::<Jsonb,_>(json!(leaf.actor_id)).bind::<Text,_>(leaf.signature_key.as_str()).get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
            .ok_or_else(||invalid("missing governor endpoint provenance"))?;
        let endpoint: ContentEndpoint = serde_json::from_value(row.payload).map_err(invalid)?;
        if endpoint.actor_id != leaf.actor_id
            || endpoint.signature_key_base64url != leaf.signature_key.as_str()
        {
            return Err(invalid("governor binding differs from tree"));
        }
    }
    Ok(ContentRecoveryInventoryEntry {
        effective_scope: event.scope_ref.clone(),
        genesis_event_ref: group.value.genesis_event_ref,
    })
}
