//! The private, event-derived Ghost identity has no independent principal.
use arkret_canonical::Timestamp;
use arkret_models_applet::{
    RealmActorMaterialCurrentEntry, RealmActorMaterialPurpose, RealmGhostMaterial,
    RealmGhostMaterialRequestBody, RealmGhostMaterialResponseBody,
    RealmGhostMaterialSignatureInput, ghost_event_subject,
};
use arkret_models_kernel::events_payloads::realm::{
    RealmGhostCreatePayload, RealmGhostProfileUpdatePayload, RealmGhostStatus,
    RealmGhostStatusSetPayload, RealmGhostStatusValue,
};
use arkret_wire::{
    AccountId, ActorId, CapabilityActionId, CommitStreamHead, CommittedEventRef, CurrentRevision,
    CurrentState, DidCoreId, Event, EventKind, Hash, RealmGhostId, ScopeRef, StreamCommit,
    StreamRef, WireResourceSelector,
};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::{Jsonb, Text};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::{Value, json};

pub(crate) fn creation(event: &Event) -> PersistenceResult<Option<RealmGhostCreatePayload>> {
    if event.kind != EventKind::RealmGhostCreate {
        return Ok(None);
    }
    let invalid = |error: serde_json::Error| PersistenceError::SchemaViolation(error.to_string());
    let payload: RealmGhostCreatePayload =
        serde_json::from_value(serde_json::to_value(&event.payload).map_err(invalid)?)
            .map_err(invalid)?;
    payload
        .validate()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    if !matches!(event.actor_id, ActorId::Service { .. })
        || event.executed_by.is_some()
        || event.applet_id.as_ref() != Some(&payload.applet_id)
        || event.authorization_ref.as_deref() != Some(payload.authorization_ref.as_str())
        || event.scope_ref
            != (ScopeRef::RealmControl {
                realm_id: event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
            })
    {
        return Err(PersistenceError::Conflict(
            "capability_denied: Ghost creation must bind the original Service, Applet, grant and Realm".into(),
        ));
    }
    Ok(Some(payload))
}

pub(crate) async fn commit_creation(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    payload: RealmGhostCreatePayload,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if commit.event_ref != event.event_id
        || commit.stream_ref
            != (StreamRef::RealmControl {
                realm_id: event_realm_id.clone(),
            })
    {
        return Err(PersistenceError::SchemaViolation(
            "Ghost creation must commit to its Realm's control stream".into(),
        ));
    }
    let value = RealmGhostStatusValue {
        realm_ghost_id: RealmGhostId::from_creation(event_realm_id.clone(), &event.event_id),
        status: RealmGhostStatus::Active,
        external_ref: payload.external_ref,
        display_name: payload.display_name,
        avatar_blob_ref: payload.avatar_blob_ref,
        updated_at: commit.committed_at,
    };
    let written = sql_query(
        "INSERT INTO realm_ghost_current_states
         (realm_id, ghost_id, protocol, external_instance_id, external_user_id, current_commit_id, value)
         VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING",
    )
    .bind::<Text, _>(value.realm_ghost_id.realm_id.as_str())
    .bind::<Text, _>(value.realm_ghost_id.ghost_id.as_str())
    .bind::<Text, _>(&value.external_ref.protocol)
    .bind::<Text, _>(&value.external_ref.external_instance_id)
    .bind::<Text, _>(&value.external_ref.external_user_id)
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<Jsonb, _>(serde_json::to_value(&value).map_err(PersistenceError::database)?)
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    if written != 1 {
        return Err(PersistenceError::Conflict(
            "duplicate_conflict: Ghost external identity is already mapped".into(),
        ));
    }
    Ok(())
}

/// A direct Account Device spends the action for this exact Ghost. The
/// private commit and both fields of the shared current row advance together.
pub(crate) async fn commit_update(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> Result<(), crate::PgTransactionError> {
    let invalid = |error: serde_json::Error| PersistenceError::SchemaViolation(error.to_string());
    let ghost = ghost_event_subject(event)
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?
        .ok_or_else(hidden)?;
    if commit.event_ref != event.event_id
        || commit.stream_ref
            != (StreamRef::RealmControl {
                realm_id: ghost.realm_id.clone(),
            })
    {
        return Err(hidden().into());
    }
    let cut =
        crate::realm_authorization_cut::RealmAuthorizationCut::read_for_event(conn, event).await?;
    cut.require_private_management(
        conn,
        event,
        commit,
        prepared,
        WireResourceSelector::realm_ghost(ghost.clone()),
    )
    .await?;
    let row = sql_query(
        "SELECT current_commit_id, value FROM realm_ghost_current_states
        WHERE realm_id=$1 AND ghost_id=$2 FOR UPDATE",
    )
    .bind::<Text, _>(ghost.realm_id.as_str())
    .bind::<Text, _>(ghost.ghost_id.as_str())
    .get_result::<GhostCurrentRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(hidden)?;
    let mut current: RealmGhostStatusValue =
        serde_json::from_value(row.value).map_err(unavailable)?;
    if current.realm_ghost_id != ghost {
        return Err(unavailable("Ghost mapping differs from its selector").into());
    }
    if current.status == RealmGhostStatus::Retired {
        return Err(
            PersistenceError::Conflict("failed_precondition: Ghost is retired".into()).into(),
        );
    }
    match event.kind {
        EventKind::RealmGhostProfileUpdate => {
            let profile: RealmGhostProfileUpdatePayload =
                serde_json::from_value(json!(event.payload)).map_err(invalid)?;
            if row.current_commit_id != profile.expected_commit_id.as_str() {
                return Err(PersistenceError::Conflict(
                    "commit_revision_mismatch: Ghost revision changed".into(),
                )
                .into());
            }
            current.display_name = profile.display_name;
            // Explicit null clears the avatar, omission leaves it unchanged.
            if event.payload.contains_key("avatar_blob_ref") {
                current.avatar_blob_ref = profile.avatar_blob_ref.flatten();
            }
        }
        EventKind::RealmGhostStatusSet => {
            let update: RealmGhostStatusSetPayload =
                serde_json::from_value(json!(event.payload)).map_err(invalid)?;
            if row.current_commit_id != update.expected_commit_id.as_str() {
                return Err(PersistenceError::Conflict(
                    "commit_revision_mismatch: Ghost revision changed".into(),
                )
                .into());
            }
            if event.payload.contains_key("reason")
                && update
                    .reason
                    .as_deref()
                    .is_none_or(|s| !(1..=4096).contains(&s.chars().count()))
            {
                return Err(PersistenceError::SchemaViolation(
                    "invalid Ghost status reason".into(),
                )
                .into());
            }
            current.status = update.status;
        }
        _ => return Err(hidden().into()),
    }
    current.updated_at = commit.committed_at;
    let written = sql_query("UPDATE realm_ghost_current_states SET current_commit_id=$3,value=$4
        WHERE realm_id=$1 AND ghost_id=$2 AND protocol=$5 AND external_instance_id=$6 AND external_user_id=$7 AND current_commit_id=$8")
        .bind::<Text,_>(ghost.realm_id.as_str()).bind::<Text,_>(ghost.ghost_id.as_str())
        .bind::<Text,_>(commit.commit_id.as_str()).bind::<Jsonb,_>(json!(current))
        .bind::<Text,_>(&current.external_ref.protocol).bind::<Text,_>(&current.external_ref.external_instance_id)
        .bind::<Text,_>(&current.external_ref.external_user_id)
        .bind::<Text,_>(&row.current_commit_id)
        .execute(conn).await.map_err(PersistenceError::database)?;
    if written != 1 {
        return Err(unavailable("Ghost external mapping differs from its current row").into());
    }
    Ok(())
}

#[derive(diesel::QueryableByName)]
struct GhostCurrentRow {
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

#[derive(diesel::QueryableByName)]
struct JsonRow {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

fn hidden() -> PersistenceError {
    PersistenceError::NotFound("Realm Ghost material not found".into())
}

fn unavailable(error: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("temporarily_unavailable: {error}"))
}

/// Resolve the channel against the immutable identity and, for a mutation or reaction,
/// the accepted original. A Portal or a caller-supplied Strand cannot replace it.
pub(crate) async fn channel(
    conn: &mut AsyncPgConnection,
    event: &Event,
) -> PersistenceResult<arkret_models_kernel::governance::grant_constraint::GhostChannelBinding> {
    let denied =
        || PersistenceError::Conflict("capability_denied: Ghost channel evidence differs".into());
    let ghost = event.actor_id.as_realm_ghost_id().ok_or_else(denied)?;
    let binding = signed_channel(conn, event).await?;
    let row = sql_query("SELECT value FROM realm_ghost_current_states WHERE realm_id=$1 AND ghost_id=$2
        AND protocol=$3 AND external_instance_id=$4 AND external_user_id=value#>>'{external_ref,external_user_id}' FOR SHARE")
        .bind::<Text,_>(ghost.realm_id.as_str()).bind::<Text,_>(ghost.ghost_id.as_str())
        .bind::<Text,_>(binding.protocol.as_str()).bind::<Text,_>(binding.external_instance_id.as_str())
        .get_result::<JsonRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?.ok_or_else(denied)?;
    let current: RealmGhostStatusValue = serde_json::from_value(row.value).map_err(unavailable)?;
    if &current.realm_ghost_id != ghost
        || current.status != RealmGhostStatus::Active
        || current.external_ref.protocol != binding.protocol.as_str()
        || current.external_ref.external_instance_id != binding.external_instance_id.as_str()
    {
        return Err(denied());
    }
    Ok(binding)
}

/// Public provenance is shared by initial admission and held-stream replay.
/// The receiving Station never reads the governor's private Ghost directory.
pub(crate) async fn signed_channel(
    conn: &mut AsyncPgConnection,
    event: &Event,
) -> PersistenceResult<arkret_models_kernel::governance::grant_constraint::GhostChannelBinding> {
    let denied =
        || PersistenceError::Conflict("capability_denied: Ghost channel evidence differs".into());
    let ghost = event.actor_id.as_realm_ghost_id().ok_or_else(denied)?;
    event.ghost_gateway().ok_or_else(denied)?;
    let external = event.external_ref.as_ref().ok_or_else(denied)?;
    let field = |key: &str| {
        external
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(denied)
    };
    let strand_id = match event.kind {
        EventKind::MessageCreate => event
            .payload
            .get("strand_id")
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok())
            .ok_or_else(denied)?,
        EventKind::MessageRedact
        | EventKind::MessageRevise
        | EventKind::ReactionAdd
        | EventKind::ReactionRemove => {
            let reaction = matches!(
                event.kind,
                EventKind::ReactionAdd | EventKind::ReactionRemove
            );
            let message = event
                .payload
                .get(if reaction { "target_ref" } else { "message_id" })
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok())
                .ok_or_else(denied)?;
            let target = crate::message_revision_current_states::locked_message_target(
                conn,
                &ghost.realm_id,
                &message,
            )
            .await?;
            let origin = target.external_ref.as_ref().ok_or_else(denied)?;
            if (!reaction && target.author != event.actor_id)
                || target.scope_ref != event.scope_ref
                || ["protocol", "external_instance_id", "external_location_id"]
                    .iter()
                    .any(|k| origin.get(*k) != external.get(*k))
            {
                return Err(denied());
            }
            target.strand_id
        }
        _ => return Err(denied()),
    };
    let binding = arkret_models_kernel::governance::grant_constraint::GhostChannelBinding {
        protocol: field("protocol")?,
        external_instance_id: field("external_instance_id")?,
        external_location_id: field("external_location_id")?,
        strand_id,
    };
    binding.validate().map_err(|_| denied())?;
    Ok(binding)
}

pub(crate) async fn resolve(
    conn: &mut AsyncPgConnection,
    query: &arkret_models_applet::AppletGhostLookupQuery,
    service: &DidCoreId,
    document: &arkret_identity::W3cDidDocument,
    method: &arkret_wire::DidUrl,
    expires_at: Timestamp,
    governor: &DidCoreId,
) -> PersistenceResult<arkret_models_applet::AppletGhostLookupResponseBody> {
    use arkret_models_applet::{AppletGhostLookupResponseBody, AppletRegistrationPayload};
    use arkret_models_kernel::events_payloads::realm::GhostExternalNamespace;
    use arkret_models_kernel::governance::grant_constraint::CapabilitySubject;
    query.validate().map_err(|_| hidden())?;
    let realm = &query.realm_id;
    let stream = StreamRef::RealmControl {
        realm_id: realm.clone(),
    };
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let action = CapabilityActionId::REALM_GHOST_RESOLVE;
    let binding = sql_query("SELECT jsonb_build_object('registration',r.value,'sources',COALESCE((
            SELECT jsonb_object_agg(s.grant_id,
                a.instance_event_ref=original.instance_event_ref AND
                (s.install_handle IS NULL OR s.install_handle=i.record->>'install_handle'))
            FROM applet_grant_registration_sources s
            JOIN applet_registration_instances original ON original.realm_id=s.realm_id
              AND original.applet_id=s.applet_id AND original.registration_event_ref=s.registration_event_ref
            WHERE s.realm_id=r.realm_id AND s.applet_id=r.applet_id AND s.service_id=r.service_id
        ),'{}'::jsonb)) AS value FROM applet_registration_current_states r
        JOIN stream_commits c ON c.realm_id=r.realm_id AND c.commit_id=r.current_commit_id AND c.stream_position=r.current_stream_position
        JOIN canonical_events e ON e.pk=c.event_pk AND e.kind='ak.applet.registration' AND e.state='committed'
        JOIN applet_registration_instances a ON a.realm_id=r.realm_id AND a.applet_id=r.applet_id AND a.instance_event_ref=r.instance_event_ref
        JOIN applet_installations i ON i.applet_id=r.applet_id AND i.service_id=r.service_id AND i.record#>>'{registration_event,event_id}'=a.registration_event_ref
        JOIN applet_managed_identities m ON m.applet_id=i.applet_id AND m.target_station_id=i.record->>'target_station_id'
        JOIN realm_authorities g ON g.realm_id=r.realm_id
        WHERE r.realm_id=$1 AND r.applet_id=$2 AND r.service_id=$3 AND i.effective_scope_key=$4
        AND e.envelope->'scope_ref'=$5 AND g.service_id=$6
        AND i.record->>'status' = 'installed' AND i.record->>'revoked_at' IS NULL
        AND m.record->>'globally_fenced_at' IS NULL
        AND i.record#>>'{package,registration_epoch}'=r.value->>'registration_epoch'
        AND i.record#>>'{package,webhook_signature_policy,key_ref}'=$7
        FOR SHARE OF r,i,m,g")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(query.applet_id.as_str())
        .bind::<Text,_>(service.as_str()).bind::<Text,_>(coland_storage::applet_effective_scope_key(&scope)?)
        .bind::<Jsonb,_>(json!(scope)).bind::<Text,_>(governor.as_str()).bind::<Text,_>(method.as_str())
        .get_result::<JsonRow>(&mut *conn).await.optional().map_err(unavailable)?.ok_or_else(hidden)?;
    let registration: AppletRegistrationPayload =
        serde_json::from_value(binding.value["registration"].clone()).map_err(unavailable)?;
    let sources = binding.value["sources"]
        .as_object()
        .ok_or_else(|| unavailable("missing Grant sources"))?;
    if registration.service_id != *service
        || registration.applet_id != query.applet_id
        || !registration
            .claimed_profiles
            .iter()
            .any(|profile| profile == arkret_wire::ProfileId::APPLET_BRIDGE_V1)
        || !registration
            .requested_scopes
            .iter()
            .any(|scope| scope == action)
    {
        return Err(hidden());
    }
    registration
        .manifest
        .registration_epoch_evidence
        .validate_against_did_document(document)
        .map_err(|_| hidden())?;
    let actor = ActorId::service(service.clone());
    let cut =
        crate::realm_authorization_cut::RealmAuthorizationCut::read(conn, realm, &actor).await?;
    if !cut.ghost_lookup_open() {
        return Err(unavailable("Ghost authority cut unavailable"));
    }
    let target = WireResourceSelector::realm(realm.clone());
    let facts = coland_storage::OperationFacts {
        applet_id: Some(query.applet_id.to_string()),
        executed_by: Some(actor.clone()),
        registration_epoch: Some(registration.registration_epoch.to_string()),
        ghost_external_namespace: Some(GhostExternalNamespace {
            protocol: query.protocol.clone(),
            external_instance_id: query.external_instance_id.clone(),
        }),
        ..Default::default()
    };
    let authorize = |at| -> PersistenceResult<()> {
        if at >= expires_at {
            return Err(hidden());
        }
        let mut incomplete = false;
        for grant in cut.evaluate(&[action], &target, &facts, at).unreserved() {
            if !matches!(&grant.subject, CapabilitySubject::Actor(authorized) if authorized == &actor)
                || grant.resources.as_slice() != std::slice::from_ref(&target)
                || grant.validate_ghost_lookup_authority().is_err()
            {
                continue;
            }
            match sources.get(grant.id.as_str()).and_then(Value::as_bool) {
                Some(true) => return Ok(()),
                Some(false) => (),
                None => incomplete = true,
            }
        }
        Err(if incomplete {
            unavailable("missing Grant installation evidence")
        } else {
            hidden()
        })
    };
    let now = arkret_canonical::Timestamp::now();
    authorize(now)?;
    if crate::policy_action_admission::current_operation_quorum(
        conn,
        realm,
        CapabilityActionId::RealmGhostResolve,
        &target,
        &facts,
        now,
    )
    .await?
    .is_some()
    {
        return Err(hidden());
    }
    // A missing projection is not evidence of absence. Check the immutable
    // tuple against the originating control stream in the same snapshot.
    let rows = sql_query("SELECT jsonb_build_object('current',g.value,'origin',e.envelope->>'event_id') AS value
        FROM (SELECT ce.envelope FROM canonical_events ce JOIN stream_commits c ON c.event_pk=ce.pk
              WHERE c.realm_id=$1 AND c.stream_ref=$2 AND ce.kind='ak.realm.ghost.create' AND ce.state='committed'
                AND ce.envelope#>>'{payload,external_ref,protocol}'=$3
                AND ce.envelope#>>'{payload,external_ref,external_instance_id}'=$4
                AND ce.envelope#>>'{payload,external_ref,external_user_id}'=$5) e
        FULL JOIN (SELECT value FROM realm_ghost_current_states WHERE realm_id=$1 AND protocol=$3 AND external_instance_id=$4 AND external_user_id=$5) g
          ON true LIMIT 2")
        .bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(json!(stream))
        .bind::<Text,_>(&query.protocol).bind::<Text,_>(&query.external_instance_id).bind::<Text,_>(&query.external_id)
        .load::<JsonRow>(&mut *conn).await.map_err(unavailable)?;
    let response = match rows.as_slice() {
        [] => AppletGhostLookupResponseBody {
            exists: false,
            actor_id: None,
            external_ref: None,
            status: None,
        },
        [row] => {
            let current: RealmGhostStatusValue =
                serde_json::from_value(row.value["current"].clone()).map_err(unavailable)?;
            if row.value["origin"] != json!(current.realm_ghost_id.ghost_id.event_id())
                || current.realm_ghost_id.realm_id != *realm
                || current.external_ref.protocol != query.protocol
                || current.external_ref.external_instance_id != query.external_instance_id
                || current.external_ref.external_user_id != query.external_id
            {
                return Err(unavailable("Ghost mapping evidence differs"));
            }
            AppletGhostLookupResponseBody {
                exists: true,
                actor_id: Some(arkret_wire::GhostActorId::new(current.realm_ghost_id)),
                external_ref: Some(query.external_ref()),
                status: Some(current.status),
            }
        }
        _ => return Err(unavailable("nonunique Ghost mapping")),
    };
    response.validate_for_query(query).map_err(unavailable)?;
    authorize(arkret_canonical::Timestamp::now())?;
    Ok(response)
}

pub(crate) async fn require_account_audit(
    conn: &mut AsyncPgConnection,
    ghost: &RealmGhostId,
    requester: &ActorId,
    at: Timestamp,
) -> PersistenceResult<Timestamp> {
    if requester.as_account_id().is_none() {
        return Err(hidden());
    }
    let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(
        conn,
        &ghost.realm_id,
        requester,
    )
    .await?;
    cut.require_open_content_read().map_err(|_| {
        tracing::debug!(phase = "realm_read_gate", "Ghost audit refused");
        hidden()
    })?;
    let target = WireResourceSelector::realm_ghost(ghost.clone());
    let facts = coland_storage::OperationFacts::default();
    let granted = !cut
        .evaluate(
            &[CapabilityActionId::REALM_GHOST_AUDIT],
            &target,
            &facts,
            at,
        )
        .unreserved()
        .is_empty();
    if !granted {
        tracing::debug!(phase = "exact_grant", "Ghost audit refused");
        return Err(hidden());
    }
    if crate::policy_action_admission::current_operation_quorum(
        conn,
        &ghost.realm_id,
        CapabilityActionId::RealmGhostAudit,
        &target,
        &facts,
        at,
    )
    .await?
    .is_some()
    {
        tracing::debug!(phase = "operation_policy", "Ghost audit refused");
        return Err(hidden());
    }
    Ok(cut.audit_material_expiry(&target, at))
}

pub(crate) async fn read(
    conn: &mut AsyncPgConnection,
    request: &RealmGhostMaterialRequestBody,
    account: &AccountId,
    credential_expiry: Timestamp,
    governor: &DidCoreId,
    sign: coland_storage::RealmGhostMaterialSigner<'_>,
) -> PersistenceResult<RealmGhostMaterialResponseBody> {
    request.validate().map_err(|_| hidden())?;
    let ghost = request.realm_ghost_id();
    let realm = &ghost.realm_id;
    let authority = sql_query(
        "SELECT to_jsonb(a) AS value FROM realm_authorities a WHERE realm_id=$1 FOR SHARE",
    )
    .bind::<Text, _>(realm.as_str())
    .get_result::<JsonRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(hidden)?;
    if authority.value["service_id"] != json!(governor) {
        return Err(unavailable("Realm is governed elsewhere"));
    }
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let requester = ActorId::account(account.clone());
    let expires_at =
        credential_expiry.min(require_account_audit(conn, ghost, &requester, at).await?);
    if expires_at <= at {
        tracing::debug!(phase = "expired", "Ghost audit refused");
        return Err(hidden());
    }
    let stream = StreamRef::RealmControl {
        realm_id: realm.clone(),
    };
    let head = sql_query("SELECT commit_json AS value FROM stream_commits WHERE realm_id=$1 AND stream_ref=$2 ORDER BY stream_position DESC LIMIT 1")
        .bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(json!(stream))
        .get_result::<JsonRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let (purpose, material) = match request {
        RealmGhostMaterialRequestBody::Current { selector, .. } => {
            let row = sql_query("SELECT jsonb_build_object('current',g.value,'commit',c.commit_json,
                    'mapping',jsonb_build_object('protocol',g.protocol,'external_instance_id',g.external_instance_id,'external_user_id',g.external_user_id),
                    'creation',origin.commit_json) AS value
                FROM realm_ghost_current_states g LEFT JOIN stream_commits c ON c.realm_id=g.realm_id AND c.commit_id=g.current_commit_id
                LEFT JOIN realm_ghost_private_signer_facts f ON f.realm_id=g.realm_id AND f.event_id=$3
                LEFT JOIN stream_commits origin ON origin.commit_id=f.commit_id AND origin.realm_id=g.realm_id
                WHERE g.realm_id=$1 AND g.ghost_id=$2")
                .bind::<Text,_>(realm.as_str()).bind::<Text,_>(ghost.ghost_id.as_str()).bind::<Text,_>(ghost.ghost_id.event_id().as_str())
                .get_result::<JsonRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
            let Some(row) = row else {
                let event_id = ghost.ghost_id.event_id();
                let exists = sql_query("SELECT EXISTS(SELECT 1 FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk
                    WHERE e.kind='ak.realm.ghost.create' AND e.state='committed' AND c.realm_id=$1
                    AND c.stream_ref=$2 AND e.envelope->>'event_id'=$3) AS present")
                    .bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(json!(stream))
                    .bind::<Text,_>(event_id.as_str())
                    .get_result::<crate::ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?;
                return Err(if exists.present {
                    unavailable("Ghost current row is missing")
                } else {
                    hidden()
                });
            };
            let commit: StreamCommit =
                serde_json::from_value(row.value["commit"].clone()).map_err(unavailable)?;
            let source = CommittedEventRef {
                event_id: commit.event_ref,
                commit_id: commit.commit_id,
                stream_position: commit.stream_position,
                stream_ref: commit.stream_ref,
            };
            let current: RealmGhostStatusValue =
                serde_json::from_value(row.value["current"].clone()).map_err(unavailable)?;
            let origin: StreamCommit =
                serde_json::from_value(row.value["creation"].clone()).map_err(unavailable)?;
            if current.realm_ghost_id != *ghost
                || source.stream_ref != stream
                || origin.stream_ref != stream
                || origin.event_ref != ghost.ghost_id.event_id()
                || origin.stream_position > source.stream_position
                || current.updated_at != commit.committed_at
                || serde_json::to_value(&current.external_ref).map_err(unavailable)?
                    != row.value["mapping"]
            {
                return Err(unavailable(
                    "Ghost current state does not match its mapping or control stream",
                ));
            }
            let (original, _) = crate::realm_actor_control::original(conn, &source)
                .await
                .map_err(unavailable)?;
            if ghost_event_subject(&original)
                .map_err(unavailable)?
                .as_ref()
                != Some(ghost)
            {
                return Err(unavailable("Ghost state writer refers to another subject"));
            }
            let created = if source.commit_id == origin.commit_id {
                original
            } else {
                let creation_source = CommittedEventRef {
                    event_id: origin.event_ref,
                    commit_id: origin.commit_id,
                    stream_position: origin.stream_position,
                    stream_ref: origin.stream_ref,
                };
                crate::realm_actor_control::original(conn, &creation_source)
                    .await
                    .map_err(unavailable)?
                    .0
            };
            let initial = creation(&created)
                .map_err(unavailable)?
                .ok_or_else(|| unavailable("Ghost creation original missing"))?;
            if initial.external_ref != current.external_ref
                || (source.event_id == created.event_id
                    && (current.status != RealmGhostStatus::Active
                        || current.display_name != initial.display_name
                        || current.avatar_blob_ref != initial.avatar_blob_ref))
            {
                return Err(unavailable(
                    "Ghost mapping or initial state differs from accepted creation",
                ));
            }
            (
                RealmActorMaterialPurpose::Current,
                RealmGhostMaterial::Current {
                    entry: RealmActorMaterialCurrentEntry::Present {
                        current_state: CurrentState::Value {
                            selector: selector.clone(),
                            revision: CurrentRevision {
                                commit_id: source.commit_id.clone(),
                                stream_position: source.stream_position,
                            },
                            value: row.value["current"].clone(),
                        },
                        source_ref: source,
                    },
                },
            )
        }
        RealmGhostMaterialRequestBody::Event { target, .. } => {
            let position = i64::try_from(target.stream_position).map_err(|_| hidden())?;
            let row = sql_query("SELECT e.envelope AS value FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
                WHERE c.realm_id=$1 AND c.stream_ref=$2 AND c.stream_position=$3 AND c.commit_id=$4
                AND e.state='committed' AND e.envelope->>'event_id'=$5")
                .bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(json!(stream))
                .bind::<diesel::sql_types::BigInt,_>(position)
                .bind::<Text,_>(target.commit_id.as_str()).bind::<Text,_>(target.event_id.as_str())
                .get_result::<JsonRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
                .ok_or_else(hidden)?;
            let event: Event = serde_json::from_value(row.value).map_err(unavailable)?;
            if ghost_event_subject(&event).map_err(unavailable)?.as_ref() != Some(ghost) {
                return Err(hidden());
            }
            let (event, commit) = crate::realm_actor_control::original(conn, target)
                .await
                .map_err(unavailable)?;
            let producer_signer_fact =
                crate::producer_signer_keys::producer_source_for_commit_in_connection(
                    conn, &event, &commit,
                )
                .await?
                .ok_or_else(|| unavailable("Ghost producer original is missing"))?;
            (
                RealmActorMaterialPurpose::Event,
                RealmGhostMaterial::Event {
                    event,
                    commit,
                    producer_signer_fact,
                },
            )
        }
    };
    let head: StreamCommit = serde_json::from_value(
        head.ok_or_else(|| unavailable("Ghost control head is missing"))?
            .value,
    )
    .map_err(unavailable)?;
    let input = RealmGhostMaterialSignatureInput {
        realm_id: realm.clone(),
        realm_ghost_id: ghost.clone(),
        purpose,
        request_digest: Hash::new(
            arkret_canonical::canonical_sha256(request).map_err(unavailable)?,
        )
        .map_err(unavailable)?,
        request_nonce: request.request_nonce().into(),
        requester_actor_id: requester.clone(),
        governance_generation: serde_json::from_value(authority.value["generation"].clone())
            .map_err(unavailable)?,
        authority_ref: serde_json::from_value(authority.value["authority_ref"].clone())
            .map_err(unavailable)?,
        control_stream_head: CommitStreamHead {
            stream_ref: head.stream_ref,
            commit_id: head.commit_id,
            stream_position: head.stream_position,
        },
        issued_at: at,
        expires_at,
        material,
    };
    let signature = sign(&input)?;
    let outcome = RealmGhostMaterialResponseBody { input, signature };
    outcome
        .validate_for_request(request, &requester, at)
        .map_err(unavailable)?;
    Ok(outcome)
}
