//! Accepted Applet Service proof and managed Message identity at one write cut.

use std::collections::BTreeMap;

use arkret_models_applet::AppletRegistrationPayload;
use arkret_models_kernel::governance::grant_constraint::{
    CapabilitySubject, GrantConstraintKind, GrantConstraintSubkind,
};
use arkret_wire::{ActorId, Event, EventKind, GrantId};
use coland_storage::{AppletEventProducerGuard, PersistenceError, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::{Jsonb, Text};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension as _, RunQueryDsl};
use serde_json::Value;

use crate::capability_grant_current_states::{
    CapabilityGrantCurrentStateReadRow, RealmAuthorityRootReadRow, accepted_grant_is_current,
    decode_authority_root, decode_row, grant_is_active_at,
};

#[derive(diesel::QueryableByName)]
struct ValueRow {
    #[diesel(sql_type=Jsonb)]
    value: Value,
}

mod delivery;
pub(crate) use delivery::preflight_transaction;

fn delegated_recording_result_actions(
    event: &Event,
) -> PersistenceResult<Option<Vec<&'static str>>> {
    use arkret_models_collaboration::events_payloads::call::{
        CallRecordingState, CallRosterDelta, CallStatePayload, CallTranscriptState,
    };
    if event.kind != EventKind::CallState {
        return Ok(None);
    }
    let payload: CallStatePayload = serde_json::from_value(serde_json::json!(event.payload))
        .map_err(PersistenceError::database)?;
    payload.validate().map_err(PersistenceError::database)?;
    let recording_result = payload
        .recording_transition
        .as_ref()
        .is_some_and(|t| matches!(t.to, CallRecordingState::Ready | CallRecordingState::Failed));
    let transcript_result = payload.transcript_transition.as_ref().is_some_and(|t| {
        matches!(
            t.to,
            CallTranscriptState::Ready | CallTranscriptState::Failed
        )
    });
    if !recording_result && !transcript_result {
        return Ok(None);
    }
    let mut actions = Vec::new();
    if payload.recording_transition.is_some() {
        actions.push(arkret_wire::CapabilityActionId::CALL_RECORD);
    }
    if payload.transcript_transition.is_some() {
        actions.push(arkret_wire::CapabilityActionId::CALL_TRANSCRIBE);
    }
    if payload.state_transition.is_some()
        || payload.focus.is_some()
        || payload.roster_delta.is_some()
    {
        actions.push(arkret_wire::CapabilityActionId::CALL_JOIN);
    }
    if payload.moderation_delta.is_some() {
        actions.push(arkret_wire::CapabilityActionId::CALL_MODERATE);
    }
    if payload.roster_delta.as_ref().is_some_and(|delta| {
        matches!(
            delta,
            CallRosterDelta::Join { participant }
                if participant
                    .media
                    .as_ref()
                    .is_some_and(|media| media.screen == Some(true))
        )
    }) {
        actions.push(arkret_wire::CapabilityActionId::CALL_SCREEN_SHARE);
    }
    Ok(Some(actions))
}
fn denied(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("failed_precondition: {detail}"))
}
pub(crate) async fn registration(
    conn: &mut AsyncPgConnection,
    event: &Event,
) -> PersistenceResult<AppletRegistrationPayload> {
    let applet = event
        .applet_id
        .as_ref()
        .ok_or_else(|| denied("Applet producer has no applet_id"))?;
    let service = service_for_event(conn, event).await?;
    registration_for_scope(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        applet,
        &service,
    )
    .await
}

pub(crate) async fn registration_for_scope(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    applet: &arkret_wire::AppletId,
    service: &arkret_wire::DidCoreId,
) -> PersistenceResult<AppletRegistrationPayload> {
    registration_for_scope_read(conn, realm, applet, service, true).await
}

pub(crate) async fn registration_for_scope_read(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    applet: &arkret_wire::AppletId,
    service: &arkret_wire::DidCoreId,
    locking: bool,
) -> PersistenceResult<AppletRegistrationPayload> {
    let query = if locking {
        "SELECT r.value FROM applet_registration_current_states r JOIN stream_commits c ON c.commit_id=r.current_commit_id JOIN canonical_events e ON e.pk=c.event_pk WHERE r.realm_id=$1 AND r.applet_id=$2 AND r.service_id=$3 AND c.realm_id=r.realm_id AND c.stream_position=r.current_stream_position AND e.kind='ak.applet.registration' AND e.state='committed' FOR SHARE OF r"
    } else {
        "SELECT r.value FROM applet_registration_current_states r JOIN stream_commits c ON c.commit_id=r.current_commit_id JOIN canonical_events e ON e.pk=c.event_pk WHERE r.realm_id=$1 AND r.applet_id=$2 AND r.service_id=$3 AND c.realm_id=r.realm_id AND c.stream_position=r.current_stream_position AND e.kind='ak.applet.registration' AND e.state='committed'"
    };
    let row = sql_query(query)
        .bind::<Text, _>(realm.as_str())
        .bind::<Text, _>(applet.as_str())
        .bind::<Text, _>(service.as_str())
        .get_result::<ValueRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .ok_or_else(|| denied("Applet has no accepted current registration"))?;
    serde_json::from_value(row.value).map_err(PersistenceError::database)
}

/// Resolve the executor against an accepted registration without changing the
/// Event carrier. Native Service authors have no delegated executed_by field.
pub(crate) fn registered_executor(
    event: &Event,
    registration: &AppletRegistrationPayload,
) -> PersistenceResult<ActorId> {
    let service = ActorId::service(registration.service_id.clone());
    if (event.actor_id == service && event.executed_by.is_none())
        || event.executed_by.as_ref() == Some(&service)
    {
        Ok(service)
    } else {
        Err(denied(
            "Applet Event is not authored or executed by its exact Service",
        ))
    }
}

pub(crate) async fn load_current_grants(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    locking: bool,
) -> PersistenceResult<
    BTreeMap<GrantId, arkret_models_kernel::governance::grant_constraint::CapabilityGrant>,
> {
    let query = if locking {
        "SELECT realm_id,grant_id,status,current_event_id,current_commit_id,current_stream_ref,current_stream_position,value FROM capability_grant_current_states WHERE realm_id=$1 ORDER BY grant_id FOR SHARE"
    } else {
        "SELECT realm_id,grant_id,status,current_event_id,current_commit_id,current_stream_ref,current_stream_position,value FROM capability_grant_current_states WHERE realm_id=$1 ORDER BY grant_id"
    };
    let rows = sql_query(query)
        .bind::<Text, _>(realm.as_str())
        .load::<CapabilityGrantCurrentStateReadRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    let mut grants = BTreeMap::new();
    for row in rows.into_iter().filter(|row| !row.retired()) {
        let record = decode_row(row)?;
        grants.insert(record.grant_id, record.value);
    }
    Ok(grants)
}

/// The caller supplies a fresh DID document, not a verified flag. The current
/// registration evidence re-binds its whole material and producer method here.
pub(crate) fn prepare_applet_producer_in_connection<'a>(
    conn: &'a mut AsyncPgConnection,
    event: &'a Event,
    guard: &'a AppletEventProducerGuard,
    at: arkret_canonical::Timestamp,
) -> std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = PersistenceResult<
                    arkret_models_kernel::authority_commit::HistoricalProducerSignerFact,
                >,
            > + Send
            + 'a,
    >,
> {
    crate::boxed_future(|| async move {
        let event_realm_id = event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        // Preparation resolves the producer's immutable signing fact. The
        // accepting transaction checks business grants with its prepared votes.
        if event.kind == EventKind::CallState && event.applet_id.is_none() {
            return call_media_service_fact(conn, event, guard, at, None).await;
        }
        let grants = load_current_grants(conn, &event_realm_id, false).await?;
        let (fact, _) =
            require_applet_producer_inner(conn, event, guard, at, None, &grants).await?;
        Ok(fact.into())
    })
}

type QualifiedAppletProducer = (
    arkret_models_kernel::authority_commit::HistoricalProducerSignerFact,
    Vec<crate::approval_admission::QualifiedApproval>,
);

pub(crate) fn require_applet_producer_in_connection<'a>(
    conn: &'a mut AsyncPgConnection,
    event: &'a Event,
    guard: &'a AppletEventProducerGuard,
    commit: &'a arkret_wire::StreamCommit,
    prepared: Option<&'a coland_storage::EventApprovalCommit>,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = PersistenceResult<QualifiedAppletProducer>> + Send + 'a>,
> {
    crate::boxed_future(|| async move {
        let event_realm_id = event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        if event.kind == EventKind::CallState && event.applet_id.is_none() {
            return Ok((
                call_media_service_fact(
                    conn,
                    event,
                    guard,
                    commit.committed_at,
                    Some(commit.governance_generation),
                )
                .await?,
                Vec::new(),
            ));
        }
        let grants = load_current_grants(conn, &event_realm_id, true).await?;
        let (fact, approvals) = require_applet_producer_inner(
            conn,
            event,
            guard,
            commit.committed_at,
            Some((commit, prepared)),
            &grants,
        )
        .await?;
        Ok((fact.into(), approvals))
    })
}

async fn call_media_service_fact(
    conn: &mut AsyncPgConnection,
    event: &Event,
    guard: &AppletEventProducerGuard,
    at: arkret_canonical::Timestamp,
    expected_generation: Option<u64>,
) -> PersistenceResult<arkret_models_kernel::authority_commit::HistoricalProducerSignerFact> {
    use arkret_models_identity::CallServiceHistoricalSigningKey;
    use arkret_models_kernel::authority_commit::{
        CallServiceHistoricalSignerFact, CallServiceHistoricalSignerFactKind,
        HistoricalProducerSignerFact,
    };
    use arkret_wire::{Base64UrlString, CommittedEventRef, StreamCommit};
    use diesel::sql_types::BigInt;

    if event.kind != EventKind::CallState
        || event.applet_id.is_some()
        || event.executed_by.is_some()
        || event.actual_signer() != &event.actor_id
    {
        return Err(denied(
            "non-Applet media service fact requires a direct Service ak.call.state Event",
        ));
    }
    let ActorId::Service { service_id } = &event.actor_id else {
        return Err(denied("media service producer must be a Service actor"));
    };
    let proof = event
        .producer_proof
        .as_ref()
        .ok_or_else(|| denied("media service producer proof is absent"))?;
    let key_material = arkret_identity::public_key_material_from_document(
        &guard.service_did_document,
        &proof.verification_method,
    )
    .map_err(|error| {
        denied(format!(
            "media service verification method unavailable: {error}"
        ))
    })?;
    let key_bytes = key_material.ed25519_bytes().map_err(|error| {
        denied(format!(
            "media service signing key must be Ed25519: {error}"
        ))
    })?;
    let public_key_base64url = Base64UrlString::new(arkret_canonical::base64url_encode(key_bytes))
        .map_err(PersistenceError::database)?;

    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;

    #[derive(diesel::QueryableByName)]
    struct MediaAssignmentRow {
        #[diesel(sql_type = Jsonb)]
        value: Value,
        #[diesel(sql_type = Jsonb)]
        commit_json: Value,
    }
    let query = if expected_generation.is_some() {
        "SELECT m.value, c.commit_json \
         FROM realm_media_service_current_states m \
         JOIN stream_commits c ON c.realm_id = m.realm_id \
           AND c.commit_id = m.current_commit_id \
           AND c.stream_position = m.current_stream_position \
           AND c.stream_ref = m.source_stream_ref \
         JOIN canonical_events e ON e.pk = c.event_pk AND e.state = 'committed' \
         WHERE m.realm_id = $1 AND e.kind = 'ak.realm.settings.update' AND e.envelope->'payload'->'settings'->'media_service'=m.value \
         FOR SHARE OF m"
    } else {
        "SELECT m.value, c.commit_json \
         FROM realm_media_service_current_states m \
         JOIN stream_commits c ON c.realm_id = m.realm_id \
           AND c.commit_id = m.current_commit_id \
           AND c.stream_position = m.current_stream_position \
           AND c.stream_ref = m.source_stream_ref \
         JOIN canonical_events e ON e.pk = c.event_pk AND e.state = 'committed' \
         WHERE m.realm_id = $1 AND e.kind = 'ak.realm.settings.update' AND e.envelope->'payload'->'settings'->'media_service'=m.value"
    };
    let row = sql_query(query)
        .bind::<Text, _>(event_realm_id.as_str())
        .get_result::<MediaAssignmentRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .ok_or_else(|| {
            PersistenceError::Conflict(
                "capability_denied: Realm has no active media service assignment".into(),
            )
        })?;
    if !guard
        .capture_host
        .as_ref()
        .is_some_and(|binding| binding.allows(event))
    {
        return Err(denied("current media hosting authority unavailable"));
    }
    let assigned_service_id = row
        .value
        .get("service_id")
        .and_then(Value::as_str)
        .ok_or_else(|| denied("media service assignment lacks service_id"))?;
    if assigned_service_id != service_id.as_str() {
        return Err(PersistenceError::Conflict(
            "capability_denied: Service signer is not the assigned Realm media service".into(),
        ));
    }
    let accepted: StreamCommit =
        serde_json::from_value(row.commit_json).map_err(PersistenceError::database)?;
    let governance_generation = match expected_generation {
        Some(generation) => generation,
        None => {
            #[derive(diesel::QueryableByName)]
            struct GenRow {
                #[diesel(sql_type = BigInt)]
                generation: i64,
            }
            let gen_row = sql_query("SELECT generation FROM realm_authorities WHERE realm_id = $1")
                .bind::<Text, _>(event_realm_id.as_str())
                .get_result::<GenRow>(&mut *conn)
                .await
                .optional()
                .map_err(PersistenceError::database)?
                .ok_or_else(|| denied("Realm authority generation unavailable"))?;
            u64::try_from(gen_row.generation).map_err(PersistenceError::database)?
        }
    };
    let fact = CallServiceHistoricalSignerFact {
        kind: CallServiceHistoricalSignerFactKind::CallService,
        event_id: event.event_id.clone(),
        actor: event.actor_id.clone(),
        verification_method: proof.verification_method.clone(),
        key: CallServiceHistoricalSigningKey {
            public_key_base64url,
            governance_generation,
            media_assignment_ref: Some(CommittedEventRef {
                event_id: accepted.event_ref,
                commit_id: accepted.commit_id,
                stream_ref: accepted.stream_ref,
                stream_position: accepted.stream_position,
            }),
        },
        accepted_at: arkret_canonical::normalize_timestamp_canonical(at),
    };
    fact.validate_event_binding(event, arkret_canonical::DigestSuite::Sha256)
        .map_err(|error| {
            PersistenceError::Conflict(format!(
                "capability_denied: non-Applet media service Event violates execution contract: {error}"
            ))
        })?;
    Ok(HistoricalProducerSignerFact::CallService(fact))
}

async fn require_applet_producer_inner(
    conn: &mut AsyncPgConnection,
    event: &Event,
    guard: &AppletEventProducerGuard,
    at: arkret_canonical::Timestamp,
    acceptance: Option<(
        &arkret_wire::StreamCommit,
        Option<&coland_storage::EventApprovalCommit>,
    )>,
    grants: &BTreeMap<GrantId, arkret_models_kernel::governance::grant_constraint::CapabilityGrant>,
) -> PersistenceResult<(
    arkret_models_kernel::authority_commit::ServiceHistoricalSignerFact,
    Vec<crate::approval_admission::QualifiedApproval>,
)> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let mut accepted = Vec::new();
    let finite = crate::applet_current_states::finite_source_for_event(conn, event, grants).await?;
    let cleanup = finite.is_some() && event.kind == EventKind::CapabilityRevoke;
    let effective_scope = match &finite {
        Some(source) => source.scope.clone(),
        None => crate::realm_actor_control::effective_scope(event)?,
    };
    let creation = crate::realm_actor_control::creation(event)?;
    let ghost = crate::realm_ghost::creation(event)?;
    let applet = event
        .applet_id
        .as_ref()
        .ok_or_else(|| denied("Applet producer has no applet_id"))?;
    let source_service = service_for_event(conn, event).await?;
    let registration = registration_for_scope_read(
        conn,
        &event_realm_id,
        applet,
        &source_service,
        acceptance.is_some(),
    )
    .await?;
    let service = ActorId::service(registration.service_id.clone());
    let executor = registered_executor(event, &registration)?;
    registration
        .manifest
        .registration_epoch_evidence
        .validate_against_did_document(&guard.service_did_document)
        .map_err(denied)?;
    // Only an accepted manager may sign private updates. Their source is
    // the exact Bot predecessor, never a substitute business grant.
    let owner_source = if matches!(
        event.kind,
        EventKind::RealmActorUpdate | EventKind::RealmActorStatusSet
    ) {
        use arkret_models_applet::RealmActorStatusSetPayloadState::Retired;
        let actor = crate::realm_actor_creation::service_subject(event)
            .map_err(crate::PgTransactionError::into_persistence)?;
        let (current, source) = crate::realm_actor_control::current_source(
            conn,
            &actor,
            serde_json::json!({"kind":"realm_actor_state","actor_id":actor}),
        )
        .await?;
        let state: arkret_models_applet::RealmActorStateValue =
            serde_json::from_value(current).map_err(PersistenceError::database)?;
        if event.actor_id != service
            || event.executed_by.is_some()
            || event.authorization_ref.is_some()
            || finite.is_some()
            || !matches!(event.scope_ref, arkret_wire::ScopeRef::RealmControl { .. })
            || actor
                .as_realm_actor_id()
                .is_none_or(|id| id.realm_id != event_realm_id)
            || state.service_id != registration.service_id
            || &state.applet_id != applet
            || state.owner_status == Retired
            || state.governance_status == Retired
            || event
                .payload
                .get("expected_commit_id")
                .and_then(Value::as_str)
                != Some(source.commit_id.as_str())
            || (event.kind == EventKind::RealmActorStatusSet
                && event.payload.get("gate").and_then(Value::as_str) != Some("owner"))
        {
            return Err(denied(
                "private Bot control requires its current installed Service and exact predecessor",
            ));
        }
        Some((state.registration_ref, source))
    } else {
        None
    };
    if !cleanup {
        let scope = coland_storage::applet_effective_scope_key(&effective_scope)?;
        let install=sql_query("SELECT i.record AS value FROM applet_installations i JOIN applet_registration_current_states r ON r.realm_id=$3 AND r.applet_id=i.applet_id AND r.service_id=i.service_id JOIN applet_registration_instances a ON a.realm_id=r.realm_id AND a.applet_id=r.applet_id AND a.instance_event_ref=r.instance_event_ref AND a.registration_event_ref=i.record#>>'{registration_event,event_id}' WHERE i.applet_id=$1 AND i.effective_scope_key=$2 AND i.service_id=$4 ")
        .bind::<Text,_>(registration.applet_id.as_str()).bind::<Text,_>(scope).bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(registration.service_id.as_str())
        .get_result::<ValueRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(||PersistenceError::Conflict("applet_registration_unauthorized: Applet is not installed on this exact scope".into()))?;
        if acceptance.is_some() {
            let (identity, locked) = crate::applet_current_states::lock_existing_installation(
                conn,
                &registration.applet_id,
                &registration.service_id,
                &effective_scope,
            )
            .await?;
            if locked != install.value {
                return Err(denied("Applet installation changed during acceptance"));
            }
            if identity
                .get("globally_fenced_at")
                .is_some_and(|v| !v.is_null())
            {
                return Err(PersistenceError::Conflict(
                    "applet_revoked: Applet identity is fenced".into(),
                ));
            }
        } else {
            let target = install.value["target_station_id"]
                .as_str()
                .ok_or_else(|| denied("installation target absent"))?;
            let identity=sql_query("SELECT record AS value FROM applet_managed_identities WHERE applet_id=$1 AND target_station_id=$2")
            .bind::<Text,_>(applet.as_str()).bind::<Text,_>(target)
            .get_result::<ValueRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
            .ok_or_else(||denied("installation identity absent"))?;
            if identity
                .value
                .get("globally_fenced_at")
                .is_some_and(|v| !v.is_null())
            {
                return Err(PersistenceError::Conflict(
                    "applet_revoked: Applet identity is fenced".into(),
                ));
            }
        }
        if install
            .value
            .pointer("/package/registration_epoch")
            .and_then(Value::as_str)
            != Some(registration.registration_epoch.as_str())
            || install
                .value
                .get("revoked_at")
                .is_some_and(|value| !value.is_null())
            || !matches!(
                install.value.get("status").and_then(Value::as_str),
                Some("installed")
            )
        {
            return Err(PersistenceError::Conflict(
                "applet_revoked: Applet installation epoch is not active".into(),
            ));
        }
        if let Some(source) = &finite
            && !source.matches_public_parent(conn, &install.value).await?
        {
            return Err(PersistenceError::Conflict("applet_revoked: finite source belongs to a closed or replaced installation instance".into()));
        }
        if let Some((registration_id, _)) = &owner_source {
            if install
                .value
                .pointer("/registration_event/event_id")
                .and_then(Value::as_str)
                != Some(registration_id.as_str())
            {
                return Err(denied("Bot manager installation was replaced"));
            }
        } else {
            let original_source = delivery::source(
                conn,
                event,
                applet,
                &source_service,
                effective_scope.clone(),
            )
            .await?;
            if original_source.install_handle.as_deref().is_some_and(|id| {
                install.value.get("install_handle").and_then(Value::as_str) != Some(id)
            }) {
                return Err(PersistenceError::Conflict("applet_revoked: authorization source belongs to a closed or replaced installation instance".into()));
            }
        }
    }
    let proof = event
        .producer_proof
        .as_ref()
        .ok_or_else(|| denied("Applet Event producer proof is absent"))?;
    if proof.verification_method != registration.webhook_signature_policy.key_ref {
        return Err(denied(
            "Applet producer method differs from accepted registration",
        ));
    }
    let suite =
        arkret_canonical::canonical::digest_suite(event.event_id.digest_suite_code().as_str())
            .map_err(denied)?;
    event
        .verify_event_id_matches_content_with_digest_suite(suite)
        .map_err(|error| PersistenceError::Conflict(format!("signature_invalid: {error}")))?;
    event
        .verify_producer_proof_self_consistency(suite)
        .map_err(|error| PersistenceError::Conflict(format!("signature_invalid: {error}")))?;
    let key = arkret_identity::public_key_material_from_document(
        &guard.service_did_document,
        &proof.verification_method,
    )
    .map_err(denied)?;
    let bytes = arkret_signatures::EventProofBuilder::new()
        .envelope_bytes(event)
        .map_err(denied)?;
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        proof,
        &bytes,
        &event.actor_id,
        &key,
        suite,
    )
    .map_err(|error| PersistenceError::Conflict(format!("signature_invalid: {error}")))?;
    #[derive(diesel::QueryableByName)]
    struct CommitSource {
        #[diesel(sql_type=Jsonb)]
        commit_json: Value,
    }
    let registration_commit=sql_query("SELECT c.commit_json FROM applet_registration_current_states r JOIN stream_commits c ON c.commit_id=r.current_commit_id WHERE r.realm_id=$1 AND r.applet_id=$2 AND r.service_id=$3")
        .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(registration.applet_id.as_str()).bind::<Text,_>(registration.service_id.as_str())
        .get_result::<CommitSource>(&mut *conn).await.map_err(PersistenceError::database)?;
    let coordinate = |row: CommitSource| -> PersistenceResult<arkret_wire::CommittedEventRef> {
        let commit: arkret_wire::StreamCommit =
            serde_json::from_value(row.commit_json).map_err(PersistenceError::database)?;
        Ok(arkret_wire::CommittedEventRef {
            event_id: commit.event_ref,
            commit_id: commit.commit_id,
            stream_ref: commit.stream_ref,
            stream_position: commit.stream_position,
        })
    };
    let authorization_ref = if let Some((_, predecessor)) = owner_source {
        // Transfer-specific governance Grant and successor signature are
        // checked by admit_service_update before the atomic state change.
        predecessor
    } else {
        let grant_id = event
            .authorization_ref
            .as_ref()
            .ok_or_else(|| denied("Applet authorization_ref absent"))?
            .as_str()
            .parse::<GrantId>()
            .map_err(denied)?;
        let grant = grants
            .get(&grant_id)
            .ok_or_else(|| denied("Applet authorization grant has no accepted current"))?;
        // Only this exact installation contract binds a Service producer to its
        // installed authority pair. The generic grant evaluator retains distinct
        // Account and Service identities.
        let native_service = event.actor_id == service && event.executed_by.is_none();
        if event.kind == EventKind::AppletBridgeError {
            let payload: arkret_models_applet::AppletBridgeErrorPayload = serde_json::from_value(
                serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
            )
            .map_err(denied)?;
            if !native_service || payload.applet_id != registration.applet_id {
                return Err(denied(
                    "bridge audit must bind its exact native Service installation",
                ));
            }
        }
        // Grant authority belongs to the actual original producer. A Service
        // executing an Account-shaped Event cannot borrow that Account's terminal
        // child; this is the same coordinate used by the SDK Applet admission.
        let grant_actor = event.executed_by.as_ref().unwrap_or(&event.actor_id);
        if grant_actor != &event.actor_id {
            let account_self = matches!(
                event.kind.as_str(),
                arkret_wire::CapabilityActionId::INVITE_ACCEPT
                    | arkret_wire::event_kind_str::ACTOR_PROFILE_CREATE
                    | arkret_wire::event_kind_str::ACTOR_PROFILE_UPDATE
                    | arkret_wire::CapabilityActionId::CAPABILITY_RELINQUISH
            ) || (event.kind == EventKind::MemberState
                && event.payload.get("member_actor_id")
                    == serde_json::to_value(&event.actor_id).ok().as_ref());
            if account_self {
                return Err(denied(
                    "Applet Service cannot sign the managed Account's own consent or identity control",
                ));
            }
        }
        // Closing one's own accepted terminal child is issuer control. It does
        // not spend or revive a revoked/expired business parent.
        let revoking_own_child = cleanup;
        if !matches!(&grant.subject,CapabilitySubject::Actor(actor) if actor==grant_actor) {
            return Err(PersistenceError::Conflict(
                "capability_denied: Applet authorization grant names another original producer"
                    .into(),
            ));
        }
        if !grant_is_active_at(grant, at) && !revoking_own_child {
            if ghost.is_some() {
                return Err(denied("Ghost creation grant is no longer active"));
            }
            return Err(PersistenceError::Conflict(
                "applet_revoked: Applet authorization grant is no longer active".into(),
            ));
        }
        if matches!(
            event.kind,
            EventKind::MessageCreate | EventKind::MemberState | EventKind::AppletBridgeError
        ) && !arkret_schema::capability_actions_for_event_kind(event.kind.as_str())
            .filter(|descriptor| {
                descriptor.required_evaluator_checks.is_empty()
                    || (event.kind == EventKind::AppletBridgeError
                        && native_service
                        && descriptor.required_evaluator_checks
                            == ["active_applet_registration_exact"])
            })
            .any(|descriptor| {
                grant
                    .actions
                    .iter()
                    .any(|action| action == descriptor.action.as_str())
            })
        {
            return Err(denied(
                "Applet authorization grant does not authorize this Event action",
            ));
        }
        let resource = match &effective_scope {
            arkret_wire::ScopeRef::Realm { realm_id } => {
                arkret_wire::WireResourceSelector::realm(realm_id.clone())
            }
            _ => {
                return Err(denied(
                    "Applet producer has no supported exact installation scope",
                ));
            }
        };
        if !grant
            .resources
            .iter()
            .any(|candidate| candidate.is_exact_scope(&effective_scope))
        {
            return Err(denied(
                "Applet authorization grant does not name its exact installation scope",
            ));
        }
        if !cleanup
            && !grant.constraints.iter().any(|constraint| {
                constraint.constraint_kind == GrantConstraintKind::AuthorityControl
                    && constraint.constraint_subkind
                        == Some(GrantConstraintSubkind::AppletAuthority)
                    && constraint.applet_id.as_ref() == Some(&registration.applet_id)
                    && constraint.executed_by.as_ref() == Some(&service)
                    && constraint.registration_epoch.as_ref()
                        == Some(&registration.registration_epoch)
                    && ghost.as_ref().is_none_or(|ghost| {
                        constraint
                            .ghost_external_namespace
                            .as_ref()
                            .is_some_and(|namespace| namespace.contains(&ghost.external_ref))
                    })
            })
        {
            return Err(denied(
                "Applet authorization grant lacks the exact Service and registration epoch binding",
            ));
        }
        if matches!(
            event.kind,
            EventKind::MessageCreate | EventKind::MemberState | EventKind::AppletBridgeError
        ) {
            let actions = arkret_schema::capability_actions_for_event_kind(event.kind.as_str())
                .filter(|descriptor| {
                    descriptor.required_evaluator_checks.is_empty()
                        || (event.kind == EventKind::AppletBridgeError
                            && native_service
                            && descriptor.required_evaluator_checks
                                == ["active_applet_registration_exact"])
                })
                .map(|descriptor| descriptor.action.as_str())
                .collect::<Vec<_>>();
            let facts = coland_storage::OperationFacts {
                applet_id: Some(registration.applet_id.to_string()),
                // A native Service write has no delegated executed_by carrier.
                // Both native and delegated producers were bound to this exact
                // Service above; the Applet constraint evaluates that executor.
                executed_by: Some(executor),
                registration_epoch: Some(registration.registration_epoch.to_string()),
                strand_id: event
                    .payload
                    .get("strand_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                track: event
                    .payload
                    .get("track_name")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                object_kind: (event.kind == EventKind::MessageCreate).then(|| "message".to_owned()),
                ..Default::default()
            };
            if let Some((commit, prepared)) = acceptance {
                accepted.extend(
                    crate::boxed_future(|| {
                        require_producer_grant(
                            conn,
                            event,
                            commit,
                            prepared,
                            grant,
                            grant_actor,
                            &actions,
                            &resource,
                            &facts,
                        )
                    })
                    .await?,
                );
            }
        }
        let creation_action = if ghost.is_some() {
            if !native_service || grant.resources.as_slice() != std::slice::from_ref(&resource) {
                return Err(denied(
                    "Ghost creation requires its exact Service and Realm grant",
                ));
            }
            Some(arkret_wire::CapabilityActionId::REALM_GHOST_CREATE)
        } else {
            creation
                .as_ref()
                .map(|candidate| match candidate.actor_role {
                    arkret_models_applet::RealmActorCreatePayloadActorRole::Bot => {
                        arkret_wire::CapabilityActionId::APPLET_BOT_PROVISION
                    }
                })
        };
        if let Some(action) = creation_action {
            if !native_service {
                return Err(denied(
                    "creation requires its exact Service provisioning permission",
                ));
            }
            if !grant.actions.iter().any(|value| value == action) {
                return Err(PersistenceError::Conflict(
                "capability_denied: creation requires its exact Service provisioning permission"
                    .into(),
            ));
            }
            let facts = coland_storage::OperationFacts {
                applet_id: Some(registration.applet_id.to_string()),
                executed_by: Some(service.clone()),
                registration_epoch: Some(registration.registration_epoch.to_string()),
                ghost_external_namespace: ghost.as_ref().map(|ghost| {
                    arkret_models_kernel::events_payloads::realm::GhostExternalNamespace {
                        protocol: ghost.external_ref.protocol.clone(),
                        external_instance_id: ghost.external_ref.external_instance_id.clone(),
                    }
                }),
                ..Default::default()
            };
            if let Some((commit, prepared)) = acceptance {
                accepted.extend(
                crate::boxed_future(|| crate::realm_authorization_cut::RealmAuthorizationCut::require_applet_actor_creation(
                    conn, event, commit, prepared, &grant_id, &resource, &facts,
                )).await?,
            );
            }
        }

        let delegated_capture = if !native_service
            && event.actor_id.as_account_id().is_some()
            && event.executed_by.as_ref() == Some(&service)
            && grant.issuer_id == event.actor_id
        {
            delegated_recording_result_actions(event)?
        } else {
            None
        };
        if let Some(actions) = delegated_capture.as_ref() {
            let facts = coland_storage::OperationFacts {
                applet_id: Some(registration.applet_id.to_string()),
                executed_by: Some(service.clone()),
                registration_epoch: Some(registration.registration_epoch.to_string()),

                ..Default::default()
            };
            if let Some((commit, prepared)) = acceptance {
                accepted.extend(crate::realm_authorization_cut::RealmAuthorizationCut::require_call_service_producer(conn, event, commit, prepared, grant, &resource, &facts, actions).await?);
            }
        }
        // A native Account's explicit delegation to the exact registered Service
        // is not a managed Account terminal child. Its scoped business grant and
        // approvals are rechecked independently by the registered unit's cut.
        if !native_service && delegated_capture.is_none() {
            let [
                arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef::Grant {
                    grant_id: parent_id,
                },
            ] = grant.issuer_authority_refs.as_slice()
            else {
                return Err(denied("managed Actor grant lacks exact Service parent"));
            };
            let parent = grants
                .get(parent_id)
                .ok_or_else(|| denied("managed Actor parent absent"))?;
            if !matches!(&parent.subject,CapabilitySubject::Actor(actor) if actor==&service)
                || grant.issuer_id != service
            {
                return Err(denied("managed Actor permission source differs"));
            }
            let facts = coland_storage::OperationFacts {
                applet_id: Some(registration.applet_id.to_string()),
                executed_by: Some(service.clone()),
                registration_epoch: Some(registration.registration_epoch.to_string()),
                ..Default::default()
            };
            let actions = grant.actions.iter().map(String::as_str).collect::<Vec<_>>();
            if let Some((commit, prepared)) = acceptance {
                accepted.extend(
                    crate::boxed_future(|| {
                        require_producer_grant(
                            conn, event, commit, prepared, parent, &service, &actions, &resource,
                            &facts,
                        )
                    })
                    .await?,
                );
            }
        }
        let root=sql_query("SELECT realm_id,controller_actor_id,controller_epoch,authority_generation,authority_event_ref FROM realm_authority_root_current_states WHERE realm_id=$1")
        .bind::<Text,_>(event_realm_id.as_str()).get_result::<RealmAuthorityRootReadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        if !revoking_own_child
            && !accepted_grant_is_current(
                &grant_id,
                grants,
                &decode_authority_root(root)?,
                &event_realm_id,
                at,
            )?
        {
            if ghost.is_some() {
                return Err(PersistenceError::Conflict(
                    "capability_denied: Ghost creation grant dependency is no longer current"
                        .into(),
                ));
            }
            return Err(PersistenceError::Conflict(
                "applet_revoked: Applet authorization source is no longer current".into(),
            ));
        }
        let authorization_event = grant_id.as_str().replacen("ak:grant:", "ak:event:", 1);
        let grant_commit = sql_query("SELECT c.commit_json FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk WHERE e.envelope->>'event_id'=$1 AND e.realm_id=$2 AND e.kind='ak.capability.grant' AND e.state='committed'")
        .bind::<Text,_>(authorization_event).bind::<Text,_>(event_realm_id.as_str()).get_result::<CommitSource>(&mut *conn).await.map_err(PersistenceError::database)?;
        coordinate(grant_commit)?
    };
    let fact = arkret_models_kernel::authority_commit::ServiceHistoricalSignerFact {
        event_id: event.event_id.clone(),
        actor: service,
        verification_method: proof.verification_method.clone(),
        key: arkret_models_identity::ServiceHistoricalSigningKey {
            public_key_base64url: arkret_wire::Base64UrlString::new(
                arkret_canonical::base64url_encode(key.ed25519_bytes().map_err(denied)?),
            )
            .map_err(denied)?,
            applet_id: registration.applet_id.clone(),
            registration_epoch: registration.registration_epoch.clone(),
            registration_ref: coordinate(registration_commit)?,
            authorization_ref,
            effective_scope: effective_scope.clone(),
        },
        accepted_at: arkret_canonical::normalize_timestamp_canonical(at),
    };
    fact.validate_event_binding(event, suite).map_err(denied)?;
    Ok((fact, accepted))
}

#[expect(
    clippy::too_many_arguments,
    reason = "The exact producer grant is evaluated on the accepting Event cut."
)]
pub(crate) async fn require_producer_grant(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &arkret_wire::StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
    grant: &arkret_models_kernel::governance::grant_constraint::CapabilityGrant,
    actor: &ActorId,
    actions: &[&str],
    target: &arkret_wire::WireResourceSelector,
    facts: &coland_storage::OperationFacts,
) -> PersistenceResult<Vec<crate::approval_admission::QualifiedApproval>> {
    let (accepted, reservations) = crate::boxed_future(|| {
        evaluate_producer_grant(
            conn, event, commit, prepared, grant, actor, actions, target, facts, false,
        )
    })
    .await?;
    if !reservations.is_empty() && grant.issuer_authority_refs.iter().any(|source| {
        !matches!(
            source,
            arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef::RealmRoot { .. }
        )
    }) {
        return Err(denied(
            "source quota needs its complete ancestor authority consumer",
        ));
    }
    if !crate::capability_quota::try_reserve_in_connection(
        conn,
        &reservations,
        event.event_id.as_str(),
    )
    .await?
    {
        return Err(PersistenceError::Conflict(
            "rate_limited: Applet source quota is exhausted".into(),
        ));
    }
    Ok(accepted)
}

#[expect(
    clippy::too_many_arguments,
    reason = "The original grant, actual source subject and operation stay bound to one accepting cut."
)]
pub(crate) async fn evaluate_producer_grant(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &arkret_wire::StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
    grant: &arkret_models_kernel::governance::grant_constraint::CapabilityGrant,
    actor: &ActorId,
    actions: &[&str],
    target: &arkret_wire::WireResourceSelector,
    facts: &coland_storage::OperationFacts,
    authority_source: bool,
) -> PersistenceResult<(
    Vec<crate::approval_admission::QualifiedApproval>,
    Vec<coland_storage::QuotaReservation>,
)> {
    let (markers, accepted, missing) = crate::boxed_future(|| {
        prepare_producer_grant_approvals(
            conn, event, commit, prepared, grant, actions, target, facts,
        )
    })
    .await?;
    let operation = coland_storage::AuthorizationOperation {
        actor,
        actions,
        target,
        at: commit.committed_at,
        facts,
    };
    let evaluation = if authority_source {
        coland_storage::evaluate_authority_sources_with_verified_approvals(
            &operation,
            std::iter::once(grant),
            &markers,
        )
    } else {
        coland_storage::evaluate_grants_with_verified_approvals(
            &operation,
            std::iter::once(grant),
            &markers,
        )
    };
    if matches!(evaluation, coland_storage::GrantEvaluation::RequiresReview) && missing {
        return Err(PersistenceError::Conflict(
            "approval_required: Applet producer grant approval is not satisfied".into(),
        ));
    }
    if let coland_storage::GrantEvaluation::Allowed(mut satisfied) = evaluation
        && let Some(satisfied) = satisfied.pop()
    {
        return Ok((accepted, satisfied.reservations));
    }
    Err(denied(
        "Applet producer grant constraints do not permit this action",
    ))
}

#[expect(
    clippy::too_many_arguments,
    reason = "Detached evidence remains bound to its original grant and actual operation."
)]
async fn prepare_producer_grant_approvals(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &arkret_wire::StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
    grant: &arkret_models_kernel::governance::grant_constraint::CapabilityGrant,
    actions: &[&str],
    target: &arkret_wire::WireResourceSelector,
    facts: &coland_storage::OperationFacts,
) -> PersistenceResult<(
    Vec<coland_storage::VerifiedGrantApproval>,
    Vec<crate::approval_admission::QualifiedApproval>,
    bool,
)> {
    let mut markers = Vec::new();
    let mut accepted = Vec::new();
    let mut missing = false;
    for action in actions
        .iter()
        .filter_map(|action| arkret_wire::CapabilityActionId::from_wire(action))
    {
        match crate::grant_approval_admission::require_grant_approvals(
            conn, event, commit, prepared, grant, action, target, facts,
        )
        .await
        {
            Ok(requirements) => {
                for requirement in requirements {
                    markers.push(coland_storage::VerifiedGrantApproval {
                        grant_id: requirement.grant_id,
                        constraint_digest: requirement.constraint_digest,
                        action,
                    });
                    accepted.extend(requirement.accepted);
                }
            }
            Err(PersistenceError::Conflict(detail)) if detail.starts_with("approval_required:") => {
                missing = true;
            }
            Err(error) => return Err(error),
        }
    }
    Ok((markers, accepted, missing))
}

/// A referenced source cannot bypass another effective grant's global refusal.
/// This check counts no positive allow path and reserves no quota.
#[expect(
    clippy::too_many_arguments,
    reason = "Global source refusals preserve their own immutable proof and actual holder."
)]
pub(crate) async fn require_source_global_refusals(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &arkret_wire::StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
    grants: &[&arkret_models_kernel::governance::grant_constraint::CapabilityGrant],
    actor: &ActorId,
    actions: &[&str],
    target: &arkret_wire::WireResourceSelector,
    facts: &coland_storage::OperationFacts,
) -> PersistenceResult<Vec<crate::approval_admission::QualifiedApproval>> {
    let mut markers = Vec::new();
    let mut accepted = Vec::new();
    let mut missing = false;
    for grant in grants {
        let (proved, qualified, unproved) = crate::boxed_future(|| {
            prepare_producer_grant_approvals(
                conn, event, commit, prepared, grant, actions, target, facts,
            )
        })
        .await?;
        markers.extend(proved);
        accepted.extend(qualified);
        missing |= unproved;
    }
    let evaluation = coland_storage::evaluate_authority_sources_with_verified_approvals(
        &coland_storage::AuthorizationOperation {
            actor,
            actions,
            target,
            at: commit.committed_at,
            facts,
        },
        grants.iter().copied(),
        &markers,
    );
    if matches!(evaluation, coland_storage::GrantEvaluation::RequiresReview) && missing {
        return Err(PersistenceError::Conflict(
            "approval_required: an effective source grant requires review".into(),
        ));
    }
    match evaluation {
        coland_storage::GrantEvaluation::Denied => {
            return Err(PersistenceError::Conflict(
                "capability_denied: an effective source grant has a global deny".into(),
            ));
        }
        coland_storage::GrantEvaluation::Quarantined
        | coland_storage::GrantEvaluation::RequiresReview => {
            return Err(denied(
                "an effective source grant requires quarantine or review",
            ));
        }
        _ => {}
    }
    Ok(accepted)
}

pub(crate) async fn require_managed_actor_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    let registration = registration(conn, event).await?;
    let service = ActorId::service(registration.service_id.clone());
    if event.executed_by.is_none() || event.ghost_gateway().is_some() {
        let authority =
            crate::realm_actor_device_authority::for_event_in_connection(conn, event, at)
                .await
                .map_err(crate::PgTransactionError::into_persistence)?
                .ok_or_else(|| denied("managed Account has no accepted native Device producer"))?;
        if authority.source_service_id != registration.service_id
            || event.applet_id.as_ref() != Some(&authority.applet_id)
            || event.payload.contains_key("agent_context")
        {
            return Err(denied(
                "native managed identity differs from its Applet Service",
            ));
        }
    } else if event.executed_by.as_ref() != Some(&service)
        || event.payload.contains_key("agent_context")
    {
        return Err(denied(
            "managed Message executor is not its accepted Service",
        ));
    }
    let applet = event
        .applet_id
        .as_ref()
        .ok_or_else(|| denied("managed identity has no Applet"))?;
    crate::boxed_future(|| {
        require_managed_identity_in_connection(
            conn,
            event.ghost_gateway().unwrap_or(&event.actor_id),
            applet,
            &registration,
            at,
        )
    })
    .await
}

/// Accepted native identity only. This does not authenticate an Event producer
/// or confer membership, Device scopes, grant authority or public serving.
pub(crate) async fn require_managed_identity_in_connection(
    conn: &mut AsyncPgConnection,
    actor_id: &ActorId,
    applet_id: &arkret_wire::AppletId,
    registration: &AppletRegistrationPayload,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    let subject = actor_id
        .as_realm_actor_id()
        .ok_or_else(|| denied("managed identity must be Realm-owned"))?;
    let candidate = crate::realm_actor_control::creation_source(conn, actor_id).await?;
    if &candidate.applet_id != applet_id || applet_id != &registration.applet_id {
        return Err(denied("Realm identity differs from the current Applet"));
    }
    let (manager, _) = crate::realm_actor_control::current_source(
        conn,
        actor_id,
        serde_json::json!({"kind":"realm_actor_state","actor_id":actor_id}),
    )
    .await?;
    if manager["service_id"] != serde_json::json!(registration.service_id) {
        return Err(denied("Realm manager differs from current registration"));
    }
    if manager["owner_status"] != "active" || manager["governance_status"] != "active" {
        return Err(denied("managed endpoint is not active"));
    }
    let _ = (subject, at);
    Ok(())
}

pub(crate) async fn service_for_event(
    conn: &mut AsyncPgConnection,
    event: &Event,
) -> PersistenceResult<arkret_wire::DidCoreId> {
    if let ActorId::Service { service_id } = event.executed_by.as_ref().unwrap_or(&event.actor_id) {
        return Ok(service_id.clone());
    }
    let actor = event.ghost_gateway().unwrap_or(&event.actor_id);
    if matches!(actor, ActorId::Realm { .. }) {
        let (value, _) = crate::realm_actor_control::current_source(
            conn,
            actor,
            serde_json::json!({"kind":"realm_actor_state","actor_id":actor}),
        )
        .await?;
        let manager: arkret_models_applet::RealmActorStateValue =
            serde_json::from_value(value).map_err(PersistenceError::database)?;
        return Ok(manager.service_id);
    }
    Err(denied("Applet Event has no accepted Service executor"))
}
