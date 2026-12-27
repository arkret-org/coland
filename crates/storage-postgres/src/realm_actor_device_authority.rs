//! Realm Device authority read from one accepted private control cut.
use arkret_models_applet::{RealmActorStateValue, RealmActorStatusSetPayloadState};
use arkret_models_kernel::events_payloads::device_identity::{
    AppletManagedDeviceScope, AppletManagedDeviceScopes,
};
use arkret_wire::{ActorId, CommittedEventRef, DeviceId, Event, StreamCommit};
use coland_storage::{AppletManagedDeviceAuthority, PersistenceError, PersistenceResult};
use diesel::sql_types::{Jsonb, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncConnection;
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::{Value, json};

use crate::{AsyncPgConnection, PgPool, PgTransactionError, pg_conn};

#[derive(QueryableByName)]
struct JsonRow {
    #[diesel(sql_type=Jsonb)]
    value: Value,
}

fn invalid(message: impl std::fmt::Display) -> PgTransactionError {
    PersistenceError::SchemaViolation(message.to_string()).into()
}
fn denied(message: impl std::fmt::Display) -> PgTransactionError {
    PersistenceError::Conflict(format!("device_unauthorized: {message}")).into()
}
fn decode<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, PgTransactionError> {
    serde_json::from_value(value).map_err(invalid)
}

pub(crate) async fn for_event(
    pool: &PgPool,
    event: &Event,
    now: arkret_canonical::Timestamp,
) -> PersistenceResult<Option<AppletManagedDeviceAuthority>> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *conn)
            .await?;
        for_event_in_connection(conn, event, now).await
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

/// This checks identity and Device state. Business permission remains an
/// additional accepting-cut check, never inferred from a valid signature.
pub(crate) async fn for_event_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
    now: arkret_canonical::Timestamp,
) -> Result<Option<AppletManagedDeviceAuthority>, PgTransactionError> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if event.actual_signer().as_realm_actor_id().is_none() {
        return Ok(None);
    }
    if event.executed_by.is_some() && event.ghost_gateway().is_none() {
        return Err(denied("Realm Device cannot have a proxy signer"));
    }
    event.validate_for_submit_structural().map_err(invalid)?;
    let suite = event_realm_id.digest_suite_code().digest_suite();
    event
        .verify_event_id_matches_content_with_digest_suite(suite)
        .map_err(denied)?;
    event
        .verify_producer_proof_self_consistency(suite)
        .map_err(denied)?;
    let proof = event
        .producer_proof
        .as_ref()
        .ok_or_else(|| denied("producer proof absent"))?;
    let Some((_, fragment)) = proof.verification_method.as_str().split_once('#') else {
        return Err(denied("producer method fragment absent"));
    };
    if !fragment.starts_with("ak:device:") {
        return Ok(None);
    }
    let device = DeviceId::new(fragment.to_owned()).map_err(invalid)?;
    let authority = current_in_connection(conn, event.actual_signer(), &device, now)
        .await?
        .ok_or_else(|| denied("Realm Device authorization unavailable"))?;
    if proof.verification_method.as_str() != format!("{}#{}", authority.native_did, device)
        || event_realm_id != authority.realm_id
        || event.applet_id.as_ref() != Some(&authority.applet_id)
        || event.created_at < authority.not_before
        || event.created_at >= authority.expires_at
        || proof.created_at < authority.not_before
        || proof.created_at >= authority.expires_at
    {
        return Err(denied(
            "Realm Device method, Applet, Realm or signature time differs",
        ));
    }
    arkret_signatures::verify_event_producer_proof(
        event,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: authority.public_key.to_vec(),
        },
        suite,
    )
    .map_err(denied)?;
    Ok(Some(authority))
}

pub(crate) async fn current(
    pool: &PgPool,
    actor: &ActorId,
    device: &DeviceId,
    now: arkret_canonical::Timestamp,
) -> PersistenceResult<Option<AppletManagedDeviceAuthority>> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *conn)
            .await?;
        current_in_connection(conn, actor, device, now).await
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

pub(crate) async fn actor_is_active_for_applet(
    pool: &PgPool,
    actor: &ActorId,
    applet_id: &arkret_wire::AppletId,
    source_service_id: &arkret_wire::DidCoreId,
) -> PersistenceResult<bool> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *conn)
            .await?;
        if actor.as_realm_actor_id().is_none() {
            return Ok(false);
        }
        let selector = serde_json::to_value(arkret_wire::CurrentSelector::RealmActorState {
            actor_id: actor.clone(),
        })
        .map_err(invalid)?;
        let Some((value, _)) =
            crate::realm_actor_control::optional_current_source(conn, actor, selector).await?
        else {
            return Ok(false);
        };
        let state: RealmActorStateValue = decode(value)?;
        Ok(&state.applet_id == applet_id
            && &state.service_id == source_service_id
            && state.owner_status == RealmActorStatusSetPayloadState::Active
            && state.governance_status == RealmActorStatusSetPayloadState::Active)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

/// Callers that write must already hold the parent Realm authority lock.
pub(crate) fn current_in_connection<'a>(
    conn: &'a mut AsyncPgConnection,
    actor: &'a ActorId,
    device: &'a DeviceId,
    now: arkret_canonical::Timestamp,
) -> impl std::future::Future<Output = Result<Option<AppletManagedDeviceAuthority>, PgTransactionError>>
+ Send
+ 'a {
    async move {
        let Some(subject) = actor.as_realm_actor_id() else {
            return Ok(None);
        };
        let Some((value, source)) = crate::realm_actor_control::optional_current_source(
            conn,
            actor,
            json!({"kind":"realm_actor_state","actor_id":actor}),
        )
        .await?
        else {
            return Ok(None);
        };
        let state: RealmActorStateValue = decode(value)?;
        if state.owner_status != RealmActorStatusSetPayloadState::Active
            || state.governance_status != RealmActorStatusSetPayloadState::Active
        {
            return Ok(None);
        }
        let Some(authorization) = state
            .active_endpoint_keys
            .iter()
            .find(|key| &key.device_id == device)
        else {
            return Ok(None);
        };
        let (original, commit) = crate::realm_actor_control::original(conn, &source).await?;
        arkret_models_applet::validate_realm_actor_current_writer(
            &arkret_wire::CurrentSelector::RealmActorState {
                actor_id: actor.clone(),
            },
            &original,
        )
        .map_err(invalid)?;
        if now < commit.committed_at {
            return Ok(None);
        }
        // Profile and status writes advance CAS but do not replace endpoint keys.
        let row=sql_query("SELECT c.commit_json AS value FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
            WHERE c.realm_id=$1 AND c.stream_ref=$2 AND c.stream_position <= $3
            AND ((e.kind='ak.realm.actor.create' AND e.envelope->>'event_id'=$4)
             OR (e.kind='ak.realm.actor.update' AND e.envelope#>>'{payload,bot_id}'=$5))
            AND jsonb_typeof(e.envelope#>'{payload,active_endpoint_keys}')='array'
            ORDER BY c.stream_position DESC LIMIT 1")
            .bind::<Text,_>(subject.realm_id.as_str()).bind::<Jsonb,_>(json!(source.stream_ref))
            .bind::<diesel::sql_types::BigInt,_>(i64::try_from(source.stream_position).map_err(invalid)?)
            .bind::<Text,_>(subject.bot_id.event_id().as_str()).bind::<Text,_>(subject.bot_id.as_str())
            .get_result::<JsonRow>(&mut *conn).await.optional()?.ok_or_else(||denied("Bot endpoint writer absent"))?;
        let source = exact_ref(decode(row.value)?);
        let (writer, commit) = crate::realm_actor_control::original(conn, &source).await?;
        if writer.payload.get("active_endpoint_keys") != Some(&json!(state.active_endpoint_keys))
            || writer.actor_id != ActorId::service(state.service_id.clone())
        {
            return Err(denied("Bot key roster differs from its accepted source"));
        }
        // Read-only callers operate on a repeatable snapshot. Accepting
        // transactions additionally hold the registration through commit.
        let read_only = diesel::select(diesel::dsl::sql::<diesel::sql_types::Bool>(
            "current_setting('transaction_read_only')::boolean",
        ))
        .get_result::<bool>(&mut *conn)
        .await?;
        let registration = crate::managed_message_actor::registration_for_scope_read(
            conn,
            &subject.realm_id,
            &state.applet_id,
            &state.service_id,
            !read_only,
        )
        .await?;
        // The installed scope is only a ceiling. Business writes still require
        // the specific live parent and child grant, checked at their write cut.
        let mut actions: Vec<arkret_wire::CapabilityActionId> = registration
            .requested_scopes
            .into_iter()
            .map(|action| decode(json!(action)))
            .collect::<Result<_, _>>()?;
        actions.sort_by_key(|action| action.as_str());
        actions.dedup();
        let scopes = AppletManagedDeviceScopes::new(vec![AppletManagedDeviceScope {
            effective_scope: arkret_wire::ScopeRef::realm(subject.realm_id.clone()),
            actions,
        }])
        .map_err(invalid)?;
        crate::realm_management_archive::require_unfrozen(conn, &subject.realm_id).await?;
        let current =
            sql_query("SELECT to_jsonb(a) AS value FROM realm_authorities a WHERE realm_id=$1")
                .bind::<Text, _>(subject.realm_id.as_str())
                .get_result::<JsonRow>(&mut *conn)
                .await?;
        let key = authorization
            .device_public_key_did
            .strip_prefix("did:key:")
            .ok_or_else(|| invalid("Realm Device has no did:key"))?;
        let public_key = arkret_canonical::decode_ed25519_multibase(key).map_err(invalid)?;
        Ok(Some(AppletManagedDeviceAuthority {
            actor_id: actor.clone(),
            device_id: device.clone(),
            authorization_ref: source.clone(),
            applet_id: state.applet_id,
            source_service_id: state.service_id,
            native_did: arkret_wire::Did::new(authorization.device_public_key_did.as_str())
                .map_err(invalid)?,
            realm_id: subject.realm_id.clone(),
            current_device_generation: source
                .stream_position
                .checked_add(1)
                .ok_or_else(|| invalid("Bot endpoint generation exhausted"))?,
            public_key,
            scopes,
            not_before: commit.committed_at,
            // A Realm Device has no scheduled expiry. The internal upper bound
            // also participates in canonical management review evidence.
            expires_at: arkret_canonical::normalize_timestamp_canonical(
                arkret_canonical::Timestamp::MAX,
            ),
            governance_service_id: decode(current.value["service_id"].clone())?,
            governance_generation: decode(current.value["generation"].clone())?,
        }))
    }
}

pub(crate) async fn recheck_current(
    pool: &PgPool,
    expected: &AppletManagedDeviceAuthority,
    metadata: &arkret_models_applet::AppletManagedDeviceMetadata,
    signature_expires_at: arkret_canonical::Timestamp,
) -> PersistenceResult<AppletManagedDeviceAuthority> {
    metadata
        .validate()
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        // The RFC 9421 nonce was claimed after verification. Hold the
        // authority cut to exclude revocation or handoff during the recheck.
        let locked = sql_query(
            "SELECT to_jsonb(a) AS value FROM realm_authorities a WHERE realm_id=$1 FOR SHARE",
        )
        .bind::<Text, _>(expected.realm_id.as_str())
        .get_result::<JsonRow>(&mut *conn)
        .await
        .optional()?;
        if locked.is_none() {
            return Err(denied("Realm authority unavailable"));
        }
        let now = arkret_canonical::Timestamp::now();
        let maximum = arkret_signatures::http_signature::HTTP_SIGNATURE_MAX_LIFETIME_SECONDS
            + arkret_signatures::http_signature::HTTP_SIGNATURE_CREATED_SKEW_SECONDS;
        if signature_expires_at <= now
            || signature_expires_at > now + jiff::SignedDuration::from_secs(maximum)
        {
            return Err(denied("Device signature window is not current"));
        }
        let current = current_in_connection(conn, &expected.actor_id, &expected.device_id, now)
            .await?
            .ok_or_else(|| denied("Realm Device disappeared"))?;
        if &current != expected
            || metadata.actor_id != current.actor_id
            || metadata.device_id != current.device_id
            || metadata.authorization_event_id != current.authorization_ref.event_id
            || metadata.applet_id != current.applet_id
            || !current.scopes.contains_scope(&metadata.effective_scope)
        {
            return Err(denied("Realm Device current differs from signed metadata"));
        }
        if signature_expires_at <= arkret_canonical::Timestamp::now() {
            return Err(denied("Device signature expired during recheck"));
        }
        Ok(current)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

fn exact_ref(commit: StreamCommit) -> CommittedEventRef {
    CommittedEventRef {
        event_id: commit.event_ref,
        commit_id: commit.commit_id,
        stream_ref: commit.stream_ref,
        stream_position: commit.stream_position,
    }
}

async fn managed_evidence(
    conn: &mut AsyncPgConnection,
    event: &Event,
    authority: &AppletManagedDeviceAuthority,
) -> Result<
    (
        Option<arkret_wire::AppletAdmission>,
        Option<arkret_wire::GhostBinding>,
    ),
    PgTransactionError,
> {
    use arkret_wire::{
        AppletAdmission, AppletAdmissionRole, CurrentSelector, GhostBinding, GrantId,
    };

    use crate::realm_actor_control::current_source;
    let Some(applet) = &event.applet_id else {
        return Ok((None, None));
    };
    let realm = &authority.realm_id;
    let actor = &authority.actor_id;
    if applet != &authority.applet_id {
        return Err(denied("Applet differs from managed Device"));
    }
    let grant_id = |source: &Event| -> Result<GrantId, PgTransactionError> {
        source
            .authorization_ref
            .as_ref()
            .ok_or_else(|| denied("managed grant missing"))?
            .as_str()
            .parse()
            .map_err(invalid)
    };
    let (terminal, _) =
        crate::applet_current_states::original_grant(conn, &grant_id(event)?, realm).await?;
    let (parent_id, child_grant_commit_ref) =
        if terminal.event.actor_id == ActorId::service(authority.source_service_id.clone()) {
            (grant_id(&terminal.event)?, Some(exact_ref(terminal.commit)))
        } else {
            (grant_id(event)?, None)
        };
    let (parent, _) = crate::applet_current_states::original_grant(conn, &parent_id, realm).await?;
    let row = sql_query("SELECT jsonb_build_object('instance',r.instance_event_ref,'registration',c.commit_json,'creation',a.commit_json) AS value
        FROM applet_grant_registration_sources s
        JOIN applet_registration_instances i ON i.realm_id=s.realm_id AND i.applet_id=s.applet_id AND i.registration_event_ref=s.registration_event_ref
        JOIN applet_registration_current_states r ON r.realm_id=s.realm_id AND r.applet_id=s.applet_id AND r.service_id=s.service_id AND r.instance_event_ref=i.instance_event_ref
        JOIN stream_commits c ON c.commit_id=r.current_commit_id
        JOIN realm_actor_creations b ON b.realm_id=s.realm_id AND b.actor_id=$5
        JOIN stream_commits a ON a.commit_id=b.commit_id
        WHERE s.realm_id=$1 AND s.grant_id=$2 AND s.applet_id=$3 AND s.service_id=$4")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(parent_id.as_str()).bind::<Text,_>(applet.as_str())
        .bind::<Text,_>(authority.source_service_id.as_str()).bind::<Jsonb,_>(json!(actor))
        .get_result::<JsonRow>(&mut *conn).await.optional()?.ok_or_else(||denied("public installation source unavailable"))?.value;
    let (_, manager_commit_ref) = current_source(
        conn,
        actor,
        json!(CurrentSelector::RealmActorState {
            actor_id: actor.clone()
        }),
    )
    .await?;
    let actor_status_commit_ref = manager_commit_ref.clone();
    let ghost_binding = if let Some(ghost) = event.actor_id.as_realm_ghost_id() {
        let row = sql_query("SELECT jsonb_build_object('creation',a.commit_json,'status',b.commit_json,'protocol',g.protocol,'external_instance_id',g.external_instance_id) AS value
           FROM realm_ghost_current_states g JOIN stream_commits b ON b.commit_id=g.current_commit_id
           JOIN canonical_events e ON e.envelope->>'event_id'=$3 AND e.state='committed' AND e.kind='ak.realm.ghost.create'
           JOIN stream_commits a ON a.event_pk=e.pk AND a.realm_id=g.realm_id
           WHERE g.realm_id=$1 AND g.ghost_id=$2 AND g.value->>'status'='active'")
            .bind::<Text,_>(realm.as_str()).bind::<Text,_>(ghost.ghost_id.as_str()).bind::<Text,_>(ghost.ghost_id.event_id().as_str())
            .get_result::<JsonRow>(&mut *conn).await.optional()?.ok_or_else(||denied("active Ghost source unavailable"))?.value;
        Some(GhostBinding {
            realm_ghost_id: ghost.clone(),
            ghost_create_commit_ref: exact_ref(decode(row["creation"].clone())?),
            ghost_status_commit_ref: exact_ref(decode(row["status"].clone())?),
            protocol: decode(row["protocol"].clone())?,
            external_instance_id: decode(row["external_instance_id"].clone())?,
        })
    } else {
        None
    };
    Ok((
        Some(AppletAdmission {
            applet_id: applet.clone(),
            service_id: authority.source_service_id.clone(),
            registration_instance_event_ref: decode(row["instance"].clone())?,
            registration_commit_ref: exact_ref(decode(row["registration"].clone())?),
            parent_grant_commit_ref: exact_ref(parent.commit),
            child_grant_commit_ref,
            actor_role: AppletAdmissionRole::Bot,
            actor_create_commit_ref: exact_ref(decode(row["creation"].clone())?),
            manager_commit_ref,
            actor_status_commit_ref,
            device_authorize_commit_ref: authority.authorization_ref.clone(),
            // Business admission independently proves uniqueness before commitment.
            unique_scope_gateway: ghost_binding.is_some(),
        }),
        ghost_binding,
    ))
}

/// Freeze the actual accepted Device key and generation for this original Event.
pub(crate) async fn signer_fact(
    conn: &mut AsyncPgConnection,
    event: &Event,
    at: arkret_canonical::Timestamp,
) -> Result<
    arkret_models_kernel::authority_commit::RealmDeviceHistoricalSignerFact,
    PgTransactionError,
> {
    use arkret_models_kernel::authority_commit::{
        RealmDeviceHistoricalSignerFact, RealmDeviceHistoricalSignerFactKind,
    };
    let at = arkret_canonical::normalize_timestamp_canonical(at);
    let authority = for_event_in_connection(conn, event, at)
        .await?
        .ok_or_else(|| denied("Realm Device producer is unavailable"))?;
    let (applet_admission, ghost_binding) = managed_evidence(conn, event, &authority).await?;
    let fact = RealmDeviceHistoricalSignerFact {
        applet_admission,
        ghost_binding,
        kind: RealmDeviceHistoricalSignerFactKind::RealmDevice,
        event_id: event.event_id.clone(),
        actor_id: authority.actor_id,
        verification_method: event
            .producer_proof
            .as_ref()
            .ok_or_else(|| denied("producer proof absent"))?
            .verification_method
            .clone(),
        public_key_base64url: arkret_wire::Base64UrlString::new(
            arkret_canonical::base64url_encode(authority.public_key),
        )
        .map_err(invalid)?,
        accepted_at: at,
        device_id: authority.device_id,
        authorization_event_id: authority.authorization_ref.event_id,
        authorized_device_generation: authority.current_device_generation,
    };
    fact.validate_event_binding(
        event,
        event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .digest_suite_code()
            .digest_suite(),
    )
    .map_err(invalid)?;
    Ok(fact)
}
