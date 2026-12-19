//! Realm Device authority read from one accepted private control cut.
use arkret_models_applet::{
    RealmActorDeviceAuthorizationValue, RealmActorManagerValue, RealmActorRecoveryValue,
};
use arkret_models_crypto::DeviceGenerationState;
use arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload;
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

#[derive(Clone, Copy)]
enum DeviceCredentialGate {
    ActiveBusiness,
    NativeBackupPutOutcome,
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

/// Callers that write must already hold the parent Realm authority lock.
pub(crate) fn current_in_connection<'a>(
    conn: &'a mut AsyncPgConnection,
    actor: &'a ActorId,
    device: &'a DeviceId,
    now: arkret_canonical::Timestamp,
) -> impl std::future::Future<Output = Result<Option<AppletManagedDeviceAuthority>, PgTransactionError>>
+ Send
+ 'a {
    current_with_gate_in_connection(
        conn,
        actor,
        device,
        now,
        DeviceCredentialGate::ActiveBusiness,
    )
}

pub(crate) fn backup_put_credential_in_connection<'a>(
    conn: &'a mut AsyncPgConnection,
    actor: &'a ActorId,
    device: &'a DeviceId,
    now: arkret_canonical::Timestamp,
) -> impl std::future::Future<Output = Result<Option<AppletManagedDeviceAuthority>, PgTransactionError>>
+ Send
+ 'a {
    current_with_gate_in_connection(
        conn,
        actor,
        device,
        now,
        DeviceCredentialGate::NativeBackupPutOutcome,
    )
}

pub(crate) async fn backup_put_credential(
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
        backup_put_credential_in_connection(conn, actor, device, now).await
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

async fn current_with_gate_in_connection(
    conn: &mut AsyncPgConnection,
    actor: &ActorId,
    device: &DeviceId,
    now: arkret_canonical::Timestamp,
    gate: DeviceCredentialGate,
) -> Result<Option<AppletManagedDeviceAuthority>, PgTransactionError> {
    let Some(subject) = actor.as_realm_actor_id() else {
        return Ok(None);
    };
    use crate::realm_actor_control::{current_source, optional_current_source};
    let Some((value, source)) = optional_current_source(
        conn,
        actor,
        json!(
            arkret_wire::CurrentSelector::RealmActorDeviceAuthorization {
                actor_id: actor.clone(),
                device_id: device.clone()
            }
        ),
    )
    .await?
    else {
        return Ok(None);
    };
    let authorization: RealmActorDeviceAuthorizationValue = decode(value)?;
    let creation = crate::realm_actor_control::creation_source(conn, actor).await?;
    let control = crate::realm_actor_control_source::current(conn, actor)
        .await?
        .value;
    let (value, _) = current_source(
        conn,
        actor,
        json!(arkret_wire::CurrentSelector::RealmActorManager {
            actor_id: actor.clone()
        }),
    )
    .await?;
    let manager: RealmActorManagerValue = decode(value)?;
    let (value, _) = current_source(
        conn,
        actor,
        json!(arkret_wire::CurrentSelector::RealmActorRecovery {
            actor_id: actor.clone()
        }),
    )
    .await?;
    let recovery: RealmActorRecoveryValue = decode(value)?;
    let (value, _) = current_source(
        conn,
        actor,
        json!(arkret_wire::CurrentSelector::RealmActorDeviceGeneration {
            actor_id: actor.clone()
        }),
    )
    .await?;
    let generation: DeviceGenerationState = decode(value)?;
    for status_gate in [
        arkret_wire::RealmActorStatusGate::Owner,
        arkret_wire::RealmActorStatusGate::Governance,
    ] {
        let (value, _) = current_source(
            conn,
            actor,
            json!(arkret_wire::CurrentSelector::RealmActorStatus {
                actor_id: actor.clone(),
                gate: status_gate
            }),
        )
        .await?;
        if value != "active" && matches!(gate, DeviceCredentialGate::ActiveBusiness) {
            return Err(denied("Realm actor status gate is not active"));
        }
    }
    if recovery.pending.is_some()
        || generation.current_device_generation_ref != authorization.authorized_generation_ref
        || now < authorization.not_before
        || now >= authorization.expires_at
        || authorization.applet_id != creation.applet_id
        || authorization.authorized_by != subject.principal_id
        || source.event_id != authorization.device_authorize_event_id
    {
        return Err(denied(
            "Realm Device is fenced, outside its window or has changed owner",
        ));
    }
    let row=sql_query("SELECT jsonb_build_object('event',e.envelope,'commit',c.commit_json) AS value FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk WHERE c.commit_id=$1 AND e.state='committed'")
  .bind::<Text,_>(source.commit_id.as_str()).get_result::<JsonRow>(&mut *conn).await?;
    let original: Event = decode(row.value["event"].clone())?;
    let commit: StreamCommit = decode(row.value["commit"].clone())?;
    arkret_wire::CommittedEventFullView {
        event: original.clone(),
        commit: commit.clone(),
    }
    .validate_shape()
    .map_err(invalid)?;
    let actual = CommittedEventRef {
        event_id: original.event_id.clone(),
        commit_id: commit.commit_id,
        stream_ref: commit.stream_ref,
        stream_position: commit.stream_position,
    };
    let payload: DeviceAuthorizePayload = decode(json!(original.payload))?;
    if actual != source
        || original.actor_id != *actor
        || payload.device_id != *device
        || RealmActorDeviceAuthorizationValue::from_event(&original).map_err(invalid)?
            != authorization
    {
        return Err(invalid(
            "Realm Device current differs from its original authorization",
        ));
    }
    arkret_signatures::verify_realm_device_authorize_possession(&payload, actor).map_err(denied)?;
    // Each proposal has an independent durable result; rejecting one never clears
    // another pending proposal. A missing ledger is unavailable, never pending.
    let proposals=sql_query("SELECT jsonb_build_object('result',r.command_result,'event',e.envelope,'commit',c.commit_json) AS value FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk LEFT JOIN realm_actor_device_revoke_results r ON r.proposal_commit_id=c.commit_id WHERE c.realm_id=$1 AND e.state='committed' AND e.kind='ak.device.revoke' AND e.envelope->'actor_id'=$2 AND e.envelope#>>'{payload,device_id}'=$3")
  .bind::<Text,_>(subject.realm_id.as_str()).bind::<Jsonb,_>(json!(actor)).bind::<Text,_>(device.as_str()).load::<JsonRow>(&mut *conn).await?;
    for proposal in proposals {
        let commit: StreamCommit = decode(proposal.value["commit"].clone())?;
        let reference = CommittedEventRef {
            event_id: commit.event_ref,
            commit_id: commit.commit_id,
            stream_ref: commit.stream_ref,
            stream_position: commit.stream_position,
        };
        match crate::realm_actor_device_revoke::read(conn, actor, &reference).await? {
            arkret_models_applet::RealmActorRequestStatus::DeviceRevoke { state, .. } => {
                use arkret_models_applet::RealmActorDeviceRevocationState;
                match state {
                    RealmActorDeviceRevocationState::Rejected => {}
                    RealmActorDeviceRevocationState::Accepted => {
                        return Err(denied("Realm Device permanently revoked"));
                    }
                    RealmActorDeviceRevocationState::Pending => {
                        return Err(denied("Realm Device revocation pending"));
                    }
                }
            }
            _ => return Err(invalid("invalid Realm Device command result")),
        }
    }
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
        authorization_ref: source,
        applet_id: creation.applet_id,
        source_service_id: manager.service_id,
        native_did: control.resolution.did,
        realm_id: subject.realm_id.clone(),
        current_device_generation_ref: generation.current_device_generation_ref,
        public_key,
        scopes: authorization.scopes,
        not_before: authorization.not_before,
        expires_at: authorization.expires_at,
        governance_service_id: decode(current.value["service_id"].clone())?,
        governance_generation: decode(current.value["generation"].clone())?,
    }))
}

pub(crate) async fn recheck_current(
    pool: &PgPool,
    expected: &AppletManagedDeviceAuthority,
    metadata: &arkret_models_applet::AppletManagedDeviceMetadata,
    signature_expires_at: arkret_canonical::Timestamp,
) -> PersistenceResult<AppletManagedDeviceAuthority> {
    recheck_with_gate(
        pool,
        expected,
        metadata,
        signature_expires_at,
        DeviceCredentialGate::ActiveBusiness,
    )
    .await
}

pub(crate) async fn recheck_backup_put(
    pool: &PgPool,
    expected: &AppletManagedDeviceAuthority,
    metadata: &arkret_models_applet::AppletManagedDeviceMetadata,
    signature_expires_at: arkret_canonical::Timestamp,
) -> PersistenceResult<AppletManagedDeviceAuthority> {
    recheck_with_gate(
        pool,
        expected,
        metadata,
        signature_expires_at,
        DeviceCredentialGate::NativeBackupPutOutcome,
    )
    .await
}

async fn recheck_with_gate(
    pool: &PgPool,
    expected: &AppletManagedDeviceAuthority,
    metadata: &arkret_models_applet::AppletManagedDeviceMetadata,
    signature_expires_at: arkret_canonical::Timestamp,
    gate: DeviceCredentialGate,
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
        let current = current_with_gate_in_connection(
            conn,
            &expected.actor_id,
            &expected.device_id,
            now,
            gate,
        )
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
        RealmActorStatusGate,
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
        json!(CurrentSelector::RealmActorManager {
            actor_id: actor.clone()
        }),
    )
    .await?;
    let mut actor_status_commit_ref = None;
    for gate in [
        RealmActorStatusGate::Owner,
        RealmActorStatusGate::Governance,
    ] {
        let (_, status) = current_source(
            conn,
            actor,
            json!(CurrentSelector::RealmActorStatus {
                actor_id: actor.clone(),
                gate
            }),
        )
        .await?;
        if actor_status_commit_ref
            .as_ref()
            .is_none_or(|previous: &CommittedEventRef| {
                status.stream_position > previous.stream_position
            })
        {
            actor_status_commit_ref = Some(status);
        }
    }
    let ghost_binding = if let Some(ghost) = event.actor_id.as_realm_ghost_id() {
        let row = sql_query("SELECT jsonb_build_object('creation',a.commit_json,'status',b.commit_json,'protocol',g.protocol,'instance_id',g.instance_id) AS value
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
            instance_id: decode(row["instance_id"].clone())?,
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
            actor_status_commit_ref: actor_status_commit_ref
                .ok_or_else(|| denied("actor status missing"))?,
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
        authorized_generation_ref: authority.current_device_generation_ref,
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
