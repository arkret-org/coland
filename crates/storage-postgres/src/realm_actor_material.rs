//! Private exact material at one locked Realm cut, with no member-history fallback.
use arkret_models_applet::*;
use arkret_wire::{ActorId, CurrentState, StreamCommit, StreamRef};
use coland_storage::{PersistenceError, PersistenceResult, RealmActorMaterialCaller};
use diesel::sql_types::{Jsonb, Text, Timestamptz};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::{Value, json};

#[derive(QueryableByName)]
struct Row {
    #[diesel(sql_type=Jsonb)]
    value: Value,
}
fn hidden() -> PersistenceError {
    PersistenceError::NotFound("Realm actor material not found".into())
}
fn unavailable(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("temporarily_unavailable: {detail}"))
}
fn decode<T: serde::de::DeserializeOwned>(value: Value) -> PersistenceResult<T> {
    serde_json::from_value(value).map_err(unavailable)
}

pub(crate) async fn has_creation_receipt(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    actor: &arkret_wire::ActorId,
    digest: &arkret_wire::Hash,
) -> PersistenceResult<bool> {
    let realm = event
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    let row = sql_query("SELECT to_jsonb(EXISTS(SELECT 1 FROM realm_actor_operation_outcomes
        WHERE realm_id=$1 AND actor_id=$2 AND request_digest=$3 AND event_id=$4 AND requester_actor_id=$5)) AS value")
        .bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(json!(actor))
        .bind::<Text,_>(digest.as_str()).bind::<Text,_>(event.event_id.as_str())
        .bind::<Jsonb,_>(json!(event.actor_id))
        .get_result::<Row>(conn).await.map_err(PersistenceError::database)?;
    Ok(row.value == true)
}

pub(crate) async fn retain_outcome(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    subject: &ActorId,
    digest: &arkret_wire::Hash,
    outcome: &arkret_wire::AuthoritySubmitResponseBody,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let value = json!(RealmActorRequestStatus::Submitted(outcome.clone()));
    let written = sql_query("INSERT INTO realm_actor_operation_outcomes(realm_id,actor_id,request_digest,requester_actor_id,event_id,outcome,recorded_at) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING")
        .bind::<Text,_>(event_realm_id.as_str()).bind::<Jsonb,_>(json!(subject)).bind::<Text,_>(digest.as_str())
        .bind::<Jsonb,_>(json!(event.actor_id)).bind::<Text,_>(event.event_id.as_str()).bind::<Jsonb,_>(&value)
        .bind::<Timestamptz,_>(at).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if written == 0 {
        let row = sql_query("SELECT jsonb_build_object('event_id',event_id,'outcome',outcome,'requester',requester_actor_id) AS value FROM realm_actor_operation_outcomes WHERE realm_id=$1 AND actor_id=$2 AND request_digest=$3 FOR SHARE")
            .bind::<Text,_>(event_realm_id.as_str()).bind::<Jsonb,_>(json!(subject)).bind::<Text,_>(digest.as_str()).get_result::<Row>(&mut *conn).await.map_err(PersistenceError::database)?;
        if row.value["event_id"] != json!(event.event_id)
            || row.value["requester"] != json!(event.actor_id)
            || row.value["outcome"] != value
        {
            return Err(PersistenceError::Conflict(
                "duplicate_conflict: control outcome digest reused".into(),
            ));
        }
    }
    Ok(())
}

pub(crate) async fn read(
    conn: &mut AsyncPgConnection,
    request: &RealmActorMaterialRequestBody,
    caller: &RealmActorMaterialCaller,
    governor: &arkret_wire::DidCoreId,
    sign: coland_storage::RealmActorMaterialSigner<'_>,
) -> PersistenceResult<RealmActorMaterialResponseBody> {
    request.validate().map_err(|_| hidden())?;
    if arkret_canonical::canonical_json_bytes(request)
        .map_err(unavailable)?
        .len()
        > 4_194_304
    {
        return Err(hidden());
    }
    let actor = request.actor_id();
    let subject = actor.as_realm_actor_id().ok_or_else(hidden)?;
    // This read signs one stable cut without excluding other authorized reads.
    // Control and governance writers retain their exclusive authority lock.
    let authority = sql_query(
        "SELECT to_jsonb(a) AS value FROM realm_authorities a WHERE realm_id=$1 FOR SHARE",
    )
    .bind::<Text, _>(subject.realm_id.as_str())
    .get_result::<Row>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(hidden)?;
    if authority.value["service_id"] != json!(governor) {
        return Err(unavailable("Realm is governed elsewhere"));
    }
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let (requester, credential_expiry) = match caller {
        RealmActorMaterialCaller::CreationCompletion {
            applet_id,
            request_digest,
            creation_ref,
            service_id,
        } => {
            let RealmActorMaterialRequestBody::Event { target, .. } = request else {
                return Err(hidden());
            };
            if target != creation_ref {
                return Err(hidden());
            }
            let task = sql_query("SELECT to_jsonb(c) AS value FROM applet_authoring_completions c WHERE c.applet_id=$1 AND c.request_digest=$2 AND c.realm_id=$3 AND c.actor_id=$4 AND c.creation_ref=$5 AND c.destination_id=$6 AND c.delivered_at IS NULL FOR SHARE")
                .bind::<Text,_>(applet_id.as_str()).bind::<Text,_>(request_digest.as_str())
                .bind::<Text,_>(subject.realm_id.as_str()).bind::<Jsonb,_>(json!(actor))
                .bind::<Jsonb,_>(json!(creation_ref)).bind::<Text,_>(service_id.as_str())
                .get_result::<Row>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
            let task = task.ok_or_else(hidden)?;
            let (original, _) = crate::realm_actor_control::original(conn, creation_ref).await?;
            let creation = crate::realm_actor_control::creation(&original)?.ok_or_else(hidden)?;
            if &creation.actor_id != actor
                || &creation.applet_id != applet_id
                || &creation.service_id != service_id
            {
                return Err(hidden());
            }
            let registration = sql_query("SELECT e.envelope->'payload' AS value FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE e.state='committed' AND e.kind='ak.applet.registration' AND e.envelope->>'event_id'=$1 AND c.realm_id=$2")
                .bind::<Text,_>(creation.registration_ref.as_str()).bind::<Text,_>(subject.realm_id.as_str())
                .get_result::<Row>(&mut *conn).await.optional().map_err(PersistenceError::database)?
                .ok_or_else(hidden)?;
            let registration: AppletRegistrationPayload = decode(registration.value)?;
            if registration.applet_id != *applet_id
                || registration.service_id != *service_id
                || task.value["endpoint"] != json!(registration.base_url)
            {
                return Err(hidden());
            }
            let manager = current_manager(conn, actor, service_id).await?;
            if &manager.applet_id != applet_id {
                return Err(hidden());
            }
            (
                ActorId::service(service_id.clone()),
                at + jiff::SignedDuration::from_secs(60),
            )
        }
        RealmActorMaterialCaller::Account {
            account_id,
            expires_at,
        } => {
            let requester = ActorId::account(account_id.clone());
            let permitted_until = require_account_audit(conn, actor, &requester, at).await?;
            (requester, std::cmp::min(*expires_at, permitted_until))
        }
        RealmActorMaterialCaller::Service {
            service_id,
            verification_method,
            public_key,
            authenticated_document: document,
            expires_at,
        } => {
            let did = arkret_identity::verification_method_did(verification_method.as_str())
                .map_err(|_| hidden())?;
            if document.id != did
                || arkret_wire::project_did_to_core_id(&did).map_err(|_| hidden())? != *service_id
            {
                return Err(hidden());
            }
            // Preserve the current native identity authenticated for this request.
            // An installation-time SQL cache cannot override a verified rotation.
            arkret_identity::validate_verification_method_relationship(
                document,
                verification_method,
                &did,
                arkret_identity::DidVerificationRelationship::AssertionMethod,
            )
            .map_err(|_| hidden())?;
            let key =
                arkret_identity::public_key_material_from_document(document, verification_method)
                    .map_err(|_| hidden())?;
            if &key.ed25519_bytes().map_err(|_| hidden())? != public_key {
                return Err(hidden());
            }
            // A retained request is evidence of an outcome, never disclosure authority.
            let manager = current_manager(conn, actor, service_id).await?;
            require_current_installation(conn, &subject.realm_id, &manager, document, at).await?;
            (ActorId::service(service_id.clone()), *expires_at)
        }
    };
    let expires_at = std::cmp::min(at + jiff::SignedDuration::from_secs(60), credential_expiry);
    if expires_at <= at {
        return Err(hidden());
    }
    let stream = StreamRef::RealmControl {
        realm_id: subject.realm_id.clone(),
    };
    let head = sql_query("SELECT commit_json AS value FROM stream_commits WHERE realm_id=$1 AND stream_ref=$2 ORDER BY stream_position DESC LIMIT 1")
        .bind::<Text,_>(subject.realm_id.as_str()).bind::<Jsonb,_>(json!(stream)).get_result::<Row>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let head = head
        .map(|row| decode::<StreamCommit>(row.value))
        .transpose()?
        .map(|commit| arkret_wire::CommitStreamHead {
            stream_ref: commit.stream_ref,
            stream_position: commit.stream_position,
            commit_id: commit.commit_id,
        });
    let (purpose, result) = match request {
        RealmActorMaterialRequestBody::Current { selector, .. } => {
            if head.is_none() {
                return Err(unavailable("private control head unavailable"));
            }

            let current =
                crate::realm_actor_control::optional_current_source(conn, actor, json!(selector))
                    .await
                    .map_err(|_| unavailable("private current source unavailable"))?;
            let entry = if let Some((value, source)) = current {
                let (original, _) = crate::realm_actor_control::original(conn, &source)
                    .await
                    .map_err(|_| unavailable("private current original unavailable"))?;
                validate_realm_actor_current_writer(selector, &original).map_err(|_| {
                    unavailable("private current writer does not produce this selector")
                })?;

                RealmActorMaterialCurrentEntry::Present {
                    current_state: CurrentState::Value {
                        selector: selector.clone(),
                        revision: arkret_wire::CurrentRevision {
                            commit_id: source.commit_id.clone(),
                            stream_position: source.stream_position,
                        },
                        value,
                    },
                    source_ref: source,
                }
            } else {
                return Err(hidden());
            };
            (
                RealmActorMaterialPurpose::Current,
                RealmActorMaterial::Current { entry },
            )
        }
        RealmActorMaterialRequestBody::Event { target, .. } => {
            let (event, commit) = crate::realm_actor_control::original(conn, target).await?;
            let matches_actor = match event.kind {
                arkret_wire::EventKind::RealmActorCreate => {
                    crate::realm_actor_control::creation(&event)?
                        .is_some_and(|row| &row.actor_id == actor)
                }
                arkret_wire::EventKind::RealmActorStatusSet => {
                    event.payload.get("target_actor_id") == Some(&json!(actor))
                }
                arkret_wire::EventKind::RealmActorUpdate => {
                    event.require_realm_id().map_err(unavailable)? == subject.realm_id
                        && event.payload.get("bot_id") == Some(&json!(subject.bot_id))
                }
                _ => false,
            };
            if !matches_actor {
                return Err(hidden());
            }
            let producer_signer_fact =
                crate::producer_signer_keys::producer_source_for_commit_in_connection(
                    conn, &event, &commit,
                )
                .await?
                .ok_or_else(|| unavailable("private producer original absent"))?;
            (
                RealmActorMaterialPurpose::Event,
                RealmActorMaterial::Event {
                    event,
                    commit,
                    producer_signer_fact,
                },
            )
        }
        RealmActorMaterialRequestBody::RequestStatus {
            target_request_digest,
            ..
        } => {
            let outcome_row = sql_query(
                "SELECT outcome AS value FROM realm_actor_operation_outcomes
                 WHERE realm_id=$1 AND actor_id=$2 AND request_digest=$3 FOR SHARE",
            )
            .bind::<Text, _>(subject.realm_id.as_str())
            .bind::<Jsonb, _>(json!(actor))
            .bind::<Text, _>(target_request_digest.as_str())
            .get_result::<Row>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
            let outcome = match outcome_row {
                Some(row) => decode(row.value)?,
                None => RealmActorRequestStatus::Status {
                    status: RealmActorOperationStatus::Unknown,
                },
            };
            (
                RealmActorMaterialPurpose::RequestStatus,
                RealmActorMaterial::RequestStatus {
                    target_request_digest: target_request_digest.clone(),
                    request_status: outcome,
                },
            )
        }
    };
    let unsigned = RealmActorMaterialSignatureInput {
        realm_id: subject.realm_id.clone(),
        actor_id: actor.clone(),
        purpose,
        request_digest: arkret_wire::Hash::new(
            arkret_canonical::canonical_sha256(request).map_err(unavailable)?,
        )
        .map_err(unavailable)?,
        request_nonce: request.request_nonce().into(),
        requester_actor_id: requester.clone(),
        governance_generation: decode(authority.value["generation"].clone())?,
        authority_ref: decode(authority.value["authority_ref"].clone())?,
        control_stream_head: head,
        issued_at: at,
        expires_at,
        material: result,
    };
    let signed = sign(&unsigned)?;
    signed
        .validate_for_request(request, &requester, at)
        .map_err(unavailable)?;
    if arkret_canonical::unsigned_value(&signed, &["signature"]).map_err(unavailable)?
        != json!(unsigned)
    {
        return Err(unavailable("material signer changed the selected cut"));
    }
    Ok(signed)
}

fn hide_unauthorized(error: PersistenceError) -> PersistenceError {
    match error {
        PersistenceError::Conflict(_) => hidden(),
        other => other,
    }
}

fn check_manager(
    value: Value,
    service: &arkret_wire::DidCoreId,
) -> PersistenceResult<RealmActorStateValue> {
    let manager: RealmActorStateValue = decode(value)?;
    if &manager.service_id != service {
        return Err(hidden());
    }
    Ok(manager)
}

async fn current_manager(
    conn: &mut AsyncPgConnection,
    actor: &ActorId,
    service: &arkret_wire::DidCoreId,
) -> PersistenceResult<RealmActorStateValue> {
    let (value, _) = crate::realm_actor_control::current_source(
        conn,
        actor,
        json!({"kind":"realm_actor_state","actor_id":actor}),
    )
    .await
    .map_err(hide_unauthorized)?;
    check_manager(value, service)
}

async fn require_current_installation(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    manager: &RealmActorStateValue,
    document: &arkret_identity::W3cDidDocument,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    let registration = crate::managed_message_actor::registration_for_scope(
        conn,
        realm,
        &manager.applet_id,
        &manager.service_id,
    )
    .await
    .map_err(hide_unauthorized)?;
    if registration.applet_id != manager.applet_id || registration.service_id != manager.service_id
    {
        return Err(hidden());
    }
    registration
        .manifest
        .registration_epoch_evidence
        .validate_against_did_document(document)
        .map_err(|_| hidden())?;

    // Keep a paused Bot readable by its new manager, without granting Device authority.
    let installation = sql_query(
        "SELECT i.record AS value FROM applet_registration_current_states r
         JOIN applet_registration_instances a
           ON a.realm_id=r.realm_id AND a.applet_id=r.applet_id AND a.instance_event_ref=r.instance_event_ref
         JOIN applet_installations i
           ON i.applet_id=r.applet_id AND i.service_id=r.service_id
           AND i.record#>>'{registration_event,event_id}'=a.registration_event_ref
         JOIN applet_managed_identities m
           ON m.applet_id=i.applet_id AND m.target_station_id=i.record->>'target_station_id'
         WHERE r.realm_id=$1 AND r.applet_id=$2 AND r.service_id=$3 AND a.registration_event_ref=$4
           AND i.record#>>'{package,registration_epoch}'=$5 AND i.record->>'status'='installed'
           AND i.record->>'revoked_at' IS NULL AND m.record->>'globally_fenced_at' IS NULL
         FOR SHARE OF i,m",
    )
    .bind::<Text,_>(realm.as_str())
    .bind::<Text,_>(manager.applet_id.as_str())
    .bind::<Text,_>(manager.service_id.as_str())
    .bind::<Text,_>(manager.registration_ref.as_str())
    .bind::<Text,_>(registration.registration_epoch.as_str())
    .get_result::<Row>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(hidden)?;
    if !crate::applet_public_bot_surface::has_active_installation_parent_grant(
        conn,
        realm,
        &registration,
        &installation.value,
        at,
    )
    .await?
    {
        return Err(hidden());
    }
    Ok(())
}

pub(crate) async fn require_account_audit(
    conn: &mut AsyncPgConnection,
    actor: &ActorId,
    requester: &ActorId,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<arkret_canonical::Timestamp> {
    let subject = actor.as_realm_actor_id().ok_or_else(hidden)?;
    if requester.as_account_id().is_none() {
        return Err(hidden());
    }
    let creation = sql_query("SELECT to_jsonb(c) AS value FROM realm_actor_creations c WHERE realm_id=$1 AND actor_id=$2")
        .bind::<Text,_>(subject.realm_id.as_str()).bind::<Jsonb,_>(json!(actor))
        .get_result::<Row>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if creation.is_none() {
        return Err(hidden());
    }
    let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(
        conn,
        &subject.realm_id,
        requester,
    )
    .await?;
    cut.require_open_content_read().map_err(|_| hidden())?;
    let target =
        arkret_wire::WireResourceSelector::realm_actor(actor.clone()).map_err(|_| hidden())?;
    let facts = coland_storage::OperationFacts::default();
    let evaluation = cut.evaluate(
        &[arkret_wire::CapabilityActionId::REALM_ACTOR_AUDIT],
        &target,
        &facts,
        at,
    );
    if evaluation.unreserved().is_empty() {
        return Err(hidden());
    }
    if crate::policy_action_admission::current_operation_quorum(
        conn,
        &subject.realm_id,
        arkret_wire::CapabilityActionId::RealmActorAudit,
        &target,
        &facts,
        at,
    )
    .await?
    .is_some()
    {
        return Err(hidden());
    }
    Ok(cut.audit_material_expiry(&target, at))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn previous_requester_loses_material_access_on_manager_transfer() {
        let previous = arkret_wire::DidCoreId::new("ak:did_core:web:old.example").unwrap();
        let next = arkret_wire::DidCoreId::new("ak:did_core:web:new.example").unwrap();
        let registration = |byte| {
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [byte; 32])
        };
        let mut current = RealmActorStateValue {
            applet_id: arkret_wire::AppletId::new("ak:applet:01974100-0000-7000-8000-000000000001")
                .unwrap(),
            service_id: previous.clone(),
            registration_ref: registration(1),
            control_generation: 0,
            owner_status: RealmActorStatusSetPayloadState::Paused,
            governance_status: RealmActorStatusSetPayloadState::Active,
            active_endpoint_keys: vec![],
            profile: RealmActorProfile {
                display_name: "Bot".into(),
                avatar_blob_ref: None,
                applet_interaction: None,
            },
        };
        assert!(check_manager(json!(current), &previous).is_ok());
        current.service_id = next.clone();
        current.registration_ref = registration(2);
        current.control_generation += 1;
        assert!(matches!(
            check_manager(json!(current), &previous),
            Err(PersistenceError::NotFound(_))
        ));
        assert_eq!(
            check_manager(json!(current), &next)
                .unwrap()
                .registration_ref,
            registration(2)
        );
    }
}
