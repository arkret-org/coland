//! Call genesis admission and registered current at the accepting Commit cut.
use arkret_models_collaboration::events_payloads::call::*;
use arkret_wire::{CallId, Event, EventKind, ScopeRef, StreamCommit, StreamRef};
use coland_domain::call_media::{self, CallMls, ParentMls, Purpose};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Jsonb, Text, Timestamptz};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};

pub(crate) mod capture;
pub(crate) use capture::capture_blob_access;
pub(crate) mod deadline;
pub(crate) mod departure;
pub(crate) mod lease;
pub(crate) mod private;
pub(crate) mod scope;
pub(crate) use deadline::due_call_deadlines;

pub(crate) fn validate_capture_current(
    realm: &arkret_wire::RealmId,
    selector: &arkret_wire::CurrentSelector,
    value: &serde_json::Value,
) -> PersistenceResult<()> {
    use arkret_wire::CurrentSelector as S;
    match selector {
        S::CallRecordingState { .. } => {
            let state: CallRecordingState =
                serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
            if !matches!(
                state,
                CallRecordingState::Recording | CallRecordingState::Stopped
            ) {
                return Err(invalid("Result status cannot replace capture permission"));
            }
        }
        S::CallTranscriptState { .. } => {
            let state: CallTranscriptState =
                serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
            if !matches!(
                state,
                CallTranscriptState::Transcribing | CallTranscriptState::Stopped
            ) {
                return Err(invalid("Result status cannot replace capture permission"));
            }
        }
        S::CallRecordingArtifact {
            call_id,
            recording_id,
        } => {
            let current: CallRecordingArtifactCurrentValue =
                serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
            current.validate(call_id, recording_id).map_err(invalid)?;
            if current.details.artifact.as_ref().is_some_and(|artifact| {
                artifact.scope_ref != arkret_wire::ScopeRef::realm(realm.clone())
            }) {
                return Err(invalid("Recording artifact belongs to another Realm"));
            }
        }
        S::CallTranscriptArtifact { .. } => {
            let current: CallTranscriptArtifactCurrentValue =
                serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
            current.validate().map_err(invalid)?;
        }
        _ => return Err(invalid("Not a capture current selector")),
    }
    Ok(())
}

pub(crate) fn validate_capture_current_pairs(
    entries: &[arkret_wire::CurrentState],
) -> PersistenceResult<()> {
    use arkret_wire::CurrentSelector as S;
    for entry in entries {
        let arkret_wire::CurrentState::Value {
            selector, value, ..
        } = entry;
        let (counterpart, is_artifact) = match selector {
            S::CallRecordingState {
                call_id,
                recording_id,
            } => (
                S::CallRecordingArtifact {
                    call_id: call_id.clone(),
                    recording_id: recording_id.clone(),
                },
                false,
            ),
            S::CallRecordingArtifact {
                call_id,
                recording_id,
            } => (
                S::CallRecordingState {
                    call_id: call_id.clone(),
                    recording_id: recording_id.clone(),
                },
                true,
            ),
            S::CallTranscriptState {
                call_id,
                recording_id,
            } => (
                S::CallTranscriptArtifact {
                    call_id: call_id.clone(),
                    recording_id: recording_id.clone(),
                },
                false,
            ),
            S::CallTranscriptArtifact {
                call_id,
                recording_id,
            } => (
                S::CallTranscriptState {
                    call_id: call_id.clone(),
                    recording_id: recording_id.clone(),
                },
                true,
            ),
            _ => continue,
        };
        let paired = entries
            .iter()
            .find_map(|candidate| {
                let arkret_wire::CurrentState::Value {
                    selector, value, ..
                } = candidate;
                (selector == &counterpart).then_some(value)
            })
            .ok_or_else(|| {
                invalid("Complete capture current omits its permission or result counterpart")
            })?;
        if is_artifact
            && value.get("status").and_then(|s| s.as_str()) != Some("pending")
            && paired != "stopped"
        {
            return Err(invalid(
                "Published capture result has no stopped permission current",
            ));
        }
    }
    Ok(())
}

fn invalid(detail: &str) -> PersistenceError {
    PersistenceError::SchemaViolation(detail.to_owned())
}

#[inline(never)]
pub(crate) fn commit_in_connection<'a>(
    conn: &'a mut AsyncPgConnection,
    event: &'a Event,
    commit: &'a StreamCommit,
    prepared: Option<&'a coland_storage::EventApprovalCommit>,
    verified_media: Option<&'a arkret_signatures::media::VerifiedCallParticipant>,
    verified_stop: Option<&'a coland_storage::VerifiedLiveKitStop>,
    producer: Option<&'a coland_storage::SelfProducerCommitGuard>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = PersistenceResult<()>> + Send + 'a>> {
    if !matches!(
        event.kind,
        EventKind::RealmSettingsUpdate
            | EventKind::CallState
            | EventKind::CallRecordingStart
            | EventKind::CallCreate
    ) {
        return Box::pin(std::future::ready(Ok(())));
    }
    crate::boxed_future(|| async move {
        if scope::is_durable_call(&event.kind) && !scope::accepting(event, commit) {
            return Err(invalid(
                "Call Event is not in its exact ordinary Realm stream",
            ));
        }
        if let Some(coland_storage::SelfProducerCommitGuard::CaptureClosure(source)) = producer {
            return Box::pin(capture::commit_closure(conn, event, commit, source)).await;
        }
        if let Some(coland_storage::SelfProducerCommitGuard::CallDeadline(source)) = producer {
            return deadline::commit(conn, event, commit, source).await;
        }
        commit_in_connection_inner(conn, event, commit, prepared, verified_media, verified_stop)
            .await
    })
}

async fn commit_in_connection_inner(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
    verified_media: Option<&arkret_signatures::media::VerifiedCallParticipant>,
    verified_stop: Option<&coland_storage::VerifiedLiveKitStop>,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    use arkret_event_draft::EventPayloadExt as _;
    if event.kind == EventKind::RealmSettingsUpdate {
        let Some(payload) = event
            .as_realm_settings_update()
            .map_err(PersistenceError::database)?
            .settings
            .media_service
        else {
            sql_query("DELETE FROM realm_media_service_current_states WHERE realm_id=$1")
                .bind::<Text, _>(event_realm_id.as_str())
                .execute(conn)
                .await
                .map_err(PersistenceError::database)?;
            return Ok(());
        };
        sql_query("INSERT INTO realm_media_service_current_states(realm_id,source_stream_ref,current_commit_id,current_stream_position,value,updated_at) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(realm_id) DO UPDATE SET source_stream_ref=EXCLUDED.source_stream_ref,current_commit_id=EXCLUDED.current_commit_id,current_stream_position=EXCLUDED.current_stream_position,value=EXCLUDED.value,updated_at=EXCLUDED.updated_at")
            .bind::<Text,_>(event_realm_id.as_str()).bind::<Jsonb,_>(serde_json::to_value(&commit.stream_ref).map_err(PersistenceError::database)?)
            .bind::<Text,_>(commit.commit_id.as_str()).bind::<BigInt,_>(commit.stream_position as i64)
            .bind::<Jsonb,_>(serde_json::to_value(payload).map_err(PersistenceError::database)?)
            .bind::<Timestamptz,_>(commit.committed_at).execute(conn).await.map_err(PersistenceError::database)?;
        return Ok(());
    }
    if event.kind == EventKind::CallState {
        return crate::boxed_future(|| {
            commit_state(conn, event, commit, prepared, verified_media, verified_stop)
        })
        .await;
    }
    if event.kind == EventKind::CallRecordingStart {
        return capture::start(conn, event, commit, prepared).await;
    }
    if scope::eligible_realm(conn, &event_realm_id, commit.governance_generation)
        .await?
        .is_none()
    {
        return Err(invalid(
            "Call requires an accepted Collaboration or Direct Conversation Realm",
        ));
    }
    let payload: CallCreatePayload = serde_json::from_value(serde_json::json!(&event.payload))
        .map_err(|_| invalid("Call create payload is invalid"))?;
    crate::realm_authorization_cut::authorize_capability_gated_event_with_approvals(
        conn, event, commit, prepared,
    )
    .await?;
    if !crate::scope_access::scope_member_in_connection(
        conn,
        &event_realm_id,
        &event.scope_ref,
        &event.actor_id,
    )
    .await?
    {
        return Err(PersistenceError::Conflict(
            "capability_denied: Call creator lacks exact scope membership".to_owned(),
        ));
    }
    insert_call(conn, event, commit, payload).await
}

async fn insert_call(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    payload: CallCreatePayload,
) -> PersistenceResult<()> {
    let call_id = CallId::from_event_id(&event.event_id);
    let value = serde_json::to_value(CallStateCurrentValue {
        from: None,
        to: payload.initial_state.into(),
        failure_reason_code: None,
    })
    .map_err(PersistenceError::database)?;
    let stream = serde_json::to_value(&commit.stream_ref).map_err(PersistenceError::database)?;
    let position = i64::try_from(commit.stream_position)
        .map_err(|_| invalid("invalid Call stream position"))?;
    // Exact Event replays are handled before this writer by the authority UoW.
    // A duplicate genesis here must never overwrite a current Call state.
    sql_query("INSERT INTO call_state_current_states (realm_id,call_id,create_event_id,source_stream_ref,current_commit_id,current_stream_position,value,updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind::<diesel::sql_types::Nullable<Text>,_>(commit.realm_id().map(|r|r.as_str())).bind::<Text,_>(call_id.as_str())
        .bind::<Text,_>(event.event_id.as_str()).bind::<Jsonb,_>(&stream)
        .bind::<Text,_>(commit.commit_id.as_str()).bind::<BigInt,_>(position)
        .bind::<Jsonb,_>(&value).bind::<Timestamptz,_>(commit.committed_at)
        .execute(conn).await.map_err(PersistenceError::database)?;
    Ok(())
}

#[derive(QueryableByName)]
struct CurrentRow {
    #[diesel(sql_type=Text)]
    create_event_id: String,
    #[diesel(sql_type=Jsonb)]
    value: serde_json::Value,
    #[diesel(sql_type=Jsonb)]
    source_stream_ref: serde_json::Value,
    #[diesel(sql_type=Text)]
    current_commit_id: String,
    #[diesel(sql_type=BigInt)]
    current_stream_position: i64,
}

/// Only the same accepted focus-bound device can update an existing token binding.
fn occupies_answer_slot(
    active: &CallParticipant,
    joining: &CallParticipant,
    focus_bound: bool,
) -> bool {
    active.actor_id == joining.actor_id && (!focus_bound || active.endpoint != joining.endpoint)
}

async fn accept_direct_leg(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    call: &arkret_wire::CallId,
    participant: &CallParticipant,
    current: &coland_storage::CallCurrentCut,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let producer = event
        .account_device_producer()
        .map_err(PersistenceError::database)?
        .ok_or_else(|| invalid("P2P join requires an authenticated Account Device"))?;
    if event.executed_by.is_some()
        || event.applet_id.is_some()
        || event.actor_id != participant.actor_id
        || participant.actor_id.as_account_id() != Some(&producer.account_id)
        || participant.endpoint
            != (arkret_wire::EndpointId::Device {
                device_id: producer.device_id.clone(),
            })
        || participant.participant_id.is_some()
    {
        return Err(invalid(
            "P2P participant differs from the signing device or mode",
        ));
    }
    if current.moderation.iter().any(|r| {
        r.actor_id == participant.actor_id && r.action == CallParticipantRemovalAction::Ban
    }) {
        return Err(conflict("participant is banned"));
    }
    if let Some(answer) = &participant.answer_invitation {
        if event.created_at >= answer.expires_at
            || commit.committed_at >= answer.expires_at
            || arkret_canonical::Timestamp::now() >= answer.expires_at
        {
            return Err(conflict("P2P invitation has expired"));
        }
        #[derive(QueryableByName)]
        struct Used {
            #[diesel(sql_type=diesel::sql_types::Bool)]
            used: bool,
        }
        let used = sql_query(
            "SELECT EXISTS (
                SELECT 1 FROM canonical_events e JOIN stream_commits c ON e.pk=c.event_pk
                WHERE c.realm_id=$1 AND e.kind='ak.call.state' AND e.state='committed'
                  AND e.envelope->>'event_id'<>$2 AND e.envelope#>>'{payload,call_id}'=$3
                  AND e.envelope#>>'{payload,roster_delta,participant,answer_invitation,invitation_digest}'=$4
            ) AS used"
        )
            .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(event.event_id.as_str())
            .bind::<Text,_>(call.as_str()).bind::<Text,_>(&answer.invitation_digest)
            .get_result::<Used>(conn).await.map_err(PersistenceError::database)?;
        if used.used {
            return Err(PersistenceError::Conflict(
                coland_storage::ConflictCode::CallAlreadyAnswered.to_string(),
            ));
        }
    } else {
        #[derive(QueryableByName)]
        struct Original {
            #[diesel(sql_type=Jsonb)]
            envelope: serde_json::Value,
        }
        let original = sql_query(
            "SELECT e.envelope FROM call_state_current_states s JOIN canonical_events e
                ON e.realm_id=s.realm_id AND e.envelope->>'event_id'=s.create_event_id
             WHERE s.realm_id=$1 AND s.call_id=$2 AND e.kind='ak.call.create' AND e.state='committed'
               AND NOT EXISTS (
                 SELECT 1 FROM stream_commits c JOIN canonical_events j ON j.pk=c.event_pk
                 WHERE c.realm_id=s.realm_id AND j.kind='ak.call.state' AND j.state='committed'
                   AND j.envelope#>>'{payload,call_id}'=s.call_id AND j.envelope->>'event_id'<>$3
                   AND j.envelope#>>'{payload,roster_delta,operation}'='join'
                   AND j.envelope#>'{payload,roster_delta,participant,actor_id}'=e.envelope->'actor_id'
                   AND j.envelope#>'{payload,roster_delta,participant,endpoint}'=$4
               )"
        )
            .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(call.as_str())
            .bind::<Text,_>(event.event_id.as_str()).bind::<Jsonb,_>(serde_json::to_value(&participant.endpoint).map_err(PersistenceError::database)?)
            .get_result::<Original>(conn).await.optional().map_err(PersistenceError::database)?
            .ok_or_else(|| conflict("an established creator device needs a fresh invitation to return"))?;
        let create: Event =
            serde_json::from_value(original.envelope).map_err(PersistenceError::database)?;
        if create.executed_by.is_some()
            || create.applet_id.is_some()
            || create.actor_id != event.actor_id
            || !create
                .account_device_producer()
                .map_err(PersistenceError::database)?
                .is_some_and(|p| {
                    p.account_id == producer.account_id && p.device_id == producer.device_id
                })
        {
            return Err(conflict(
                "only the original calling device can join without an invitation",
            ));
        }
    }
    Ok(())
}

fn conflict(message: &str) -> PersistenceError {
    PersistenceError::Conflict(format!("failed_precondition: {message}"))
}

pub(crate) async fn media_plaintext_service_authorized_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    service_id: Option<&arkret_wire::DidCoreId>,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<bool> {
    #[derive(QueryableByName)]
    struct PolicyRow {
        #[diesel(sql_type = Jsonb)]
        value: serde_json::Value,
    }
    let Some(row) = sql_query(
        "SELECT value FROM realm_bootstrap_current_states \
         WHERE realm_id=$1 AND state_family='realm_settings' FOR SHARE",
    )
    .bind::<Text, _>(realm.as_str())
    .get_result::<PolicyRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    else {
        return Ok(false);
    };
    let payload: Vec<
        arkret_models_kernel::governance::plaintext_visibility::PlaintextVisibleService,
    > = serde_json::from_value(row.value["plaintext_visible_services"].clone())
        .map_err(PersistenceError::database)?;
    Ok(payload.iter().any(|svc| {
        service_id.is_none_or(|expected| &svc.service_id == expected)
            && svc
                .data_classes
                .contains(&arkret_wire::PlaintextDataClassKind::MediaPlaintext)
            && svc.expires_at.is_none_or(|exp| exp > at)
    }))
}

pub(crate) enum MediaDecryptionMlsContext<'a> {
    IssueToken {
        cut: &'a coland_storage::CallCurrentCut,
        request: &'a arkret_models_collaboration::objects::media::CallMediaTokenExchangeRequestBody,
    },
    RosterJoin {
        cut: &'a coland_storage::CallCurrentCut,
        participant: &'a CallParticipant,
        accepting_commit_id: &'a arkret_wire::StreamCommitId,
    },
    LiveMediaRelease,
    RecordingStart,
}

async fn scope_has_committed_mls_genesis(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    scope: &ScopeRef,
) -> PersistenceResult<bool> {
    let scope_json = serde_json::to_value(scope).map_err(PersistenceError::database)?;
    Ok(sql_query(
        "SELECT EXISTS (
            SELECT 1 FROM canonical_events e
            JOIN stream_commits c ON c.event_pk = e.pk
            WHERE e.realm_id = $1
              AND e.state = 'committed'
              AND e.kind = 'ak.mls.genesis'
              AND (e.envelope->'scope_ref' = $2 OR e.envelope#>'{payload,governance_binding,effective_scope}' = $2)
        ) AS present",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Jsonb, _>(scope_json)
    .get_result::<crate::query_rows::ExistsRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?
    .present)
}

async fn parent_scope_authoritatively_never_activated_mls(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    parent_scope: &ScopeRef,
) -> PersistenceResult<bool> {
    if scope_has_committed_mls_genesis(conn, realm, parent_scope).await? {
        return Ok(false);
    }
    #[derive(QueryableByName)]
    struct GenesisRow {
        #[diesel(sql_type = Jsonb)]
        object: serde_json::Value,
    }
    let Some(genesis) = sql_query(
        "SELECT e.envelope#>'{payload,object}' AS object
         FROM canonical_events e
         JOIN stream_commits c ON c.event_pk = e.pk
         WHERE e.realm_id = $1
           AND e.state = 'committed'
           AND e.kind = 'ak.realm.create'
         ORDER BY c.stream_position ASC
         LIMIT 1",
    )
    .bind::<Text, _>(realm.as_str())
    .get_result::<GenesisRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    else {
        return Ok(false);
    };
    Ok(genesis
        .object
        .get("encryption_mode")
        .and_then(|v| v.as_str())
        != Some("mls_required"))
}

async fn call_is_first_leg_bootstrap_eligible(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    call_id: &CallId,
    cut: &coland_storage::CallCurrentCut,
    caller_actor: &arkret_wire::ActorId,
    caller_endpoint: &arkret_wire::EndpointId,
    excluded_commit_id: Option<&arkret_wire::StreamCommitId>,
    voluntary: bool,
) -> PersistenceResult<bool> {
    let never_admitted = cut.participants.is_empty() && cut.roster_revision.is_none();
    if !never_admitted || !voluntary || cut.lifecycle != CallLifecycleState::Ringing {
        return Ok(false);
    }
    let prior_join = sql_query(
        "SELECT EXISTS (
            SELECT 1 FROM canonical_events e
            JOIN stream_commits c ON c.event_pk = e.pk
            WHERE e.realm_id = $1
              AND e.state = 'committed'
              AND e.kind = 'ak.call.state'
              AND e.envelope#>>'{payload,call_id}' = $2
              AND e.envelope#>>'{payload,roster_delta,operation}' = 'join'
              AND ($3::text IS NULL OR c.commit_id <> $3)
        ) AS present",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(call_id.as_str())
    .bind::<diesel::sql_types::Nullable<Text>, _>(excluded_commit_id.map(|id| id.as_str()))
    .get_result::<crate::query_rows::ExistsRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?
    .present;
    if prior_join {
        return Ok(false);
    }
    let Some((original, _)) =
        crate::boxed_future(|| scope::accepted_creation(conn, realm, call_id)).await?
    else {
        return Ok(false);
    };
    if &original.event.actor_id != caller_actor {
        return Ok(false);
    }
    use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact as Fact;
    let Some(source) = crate::producer_signer_keys::producer_source_for_commit_in_connection(
        conn,
        &original.event,
        &original.commit,
    )
    .await?
    else {
        return Ok(false);
    };
    let (origin_actor, origin_endpoint) = match source {
        Fact::AccountDevice(f) => (
            f.actor,
            arkret_wire::EndpointId::Device {
                device_id: f.device_id,
            },
        ),
        Fact::AgentRuntime(f) => (
            f.actor_id,
            arkret_wire::EndpointId::AgentRuntime {
                verification_method: f.verification_method,
            },
        ),
        Fact::RealmDevice(f) => (
            f.actor_id,
            arkret_wire::EndpointId::Device {
                device_id: f.device_id,
            },
        ),
        _ => return Ok(false),
    };
    Ok(call_media::first_leg(
        cut.lifecycle,
        never_admitted && !prior_join,
        &origin_actor == caller_actor,
        &origin_endpoint == caller_endpoint,
        voluntary,
    ))
}

async fn media_decryption_enabled(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
) -> PersistenceResult<bool> {
    #[derive(QueryableByName)]
    struct BundleRow {
        #[diesel(sql_type = Jsonb)]
        value: serde_json::Value,
    }
    let bundle = sql_query(
        "SELECT value FROM realm_policy_bundle_current_states WHERE realm_id=$1 FOR SHARE",
    )
    .bind::<Text, _>(realm.as_str())
    .get_result::<BundleRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .map(|row| {
        serde_json::from_value::<
            arkret_models_kernel::events_payloads::realm::RealmPolicyBundlePayload,
        >(row.value)
    })
    .transpose()
    .map_err(PersistenceError::database)?;
    Ok(bundle.is_some_and(|b| b.media_service_decryption_allowed == Some(true)))
}

// A stopped segment needs current permission, not a fresh media lease or a
// live MLS group. Keep the authorization rows locked through publication.
async fn media_capture_permitted(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    service: &arkret_wire::DidCoreId,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<bool> {
    Ok(media_decryption_enabled(conn, realm).await?
        && media_plaintext_service_authorized_in_connection(conn, realm, Some(service), at).await?)
}

fn refresh_leg<'a>(
    cut: &'a coland_storage::CallCurrentCut,
    request: &arkret_models_collaboration::objects::media::CallMediaTokenExchangeRequestBody,
    participant_id: &str,
) -> Option<&'a (CallParticipant, StreamCommit)> {
    cut.participants.iter().find(|(p, _)| {
        p.actor_id == request.actor_id
            && p.endpoint == request.endpoint
            && p.participant_id.as_deref() == Some(participant_id)
            && p.focus_handle.as_deref() == Some(request.focus_handle.as_str())
            && p.participant_binding.is_some()
    })
}

/// Three-layer governance gate for media service decryption (`media-service-binding.md` §8.2):
/// 1. `realm_policy_bundle.media_service_decryption_allowed == true`
/// 2. `plaintext_visible_services[]` grants `media_plaintext` to `media_service_id` with
///    `expires_at > committed_at`
/// 3. Independent parent-domain and Call-dedicated MLS group `covered_key_access_revision ==
///    current_key_access_revision`
pub(crate) async fn check_media_service_decryption_gate_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    call_scope: &ScopeRef,
    media_service_id: &arkret_wire::DidCoreId,
    committed_at: arkret_canonical::Timestamp,
    mls_context: MediaDecryptionMlsContext<'_>,
) -> PersistenceResult<()> {
    let decryption_allowed = media_decryption_enabled(conn, realm).await?;
    let require_decryption_allowed =
        matches!(mls_context, MediaDecryptionMlsContext::RecordingStart);
    if !decryption_allowed {
        if require_decryption_allowed {
            return Err(PersistenceError::Conflict(format!(
                "{}: media service decryption is not permitted by current realm policy bundle",
                arkret_wire::ReasonCode::MEDIA_PLAINTEXT_SERVICE_NOT_AUTHORISED,
            )));
        }
        return Ok(());
    }
    if !media_plaintext_service_authorized_in_connection(
        conn,
        realm,
        Some(media_service_id),
        committed_at,
    )
    .await?
    {
        return Err(PersistenceError::Conflict(format!(
            "{}: media service {} lacks an active media_plaintext entry in plaintext_visible_services",
            arkret_wire::ReasonCode::MEDIA_PLAINTEXT_SERVICE_NOT_AUTHORISED,
            media_service_id,
        )));
    }
    let conflict =
        |code: &str, detail: &str| PersistenceError::Conflict(format!("{code}: {detail}"));
    let ScopeRef::Call {
        parent_scope,
        call_id,
    } = call_scope
    else {
        return Err(conflict(
            arkret_wire::ReasonCode::MLS_GOVERNANCE_BINDING_STALE,
            "media decryption gate requires an explicit Call effective scope",
        ));
    };
    // A refresh cannot be promoted to a bootstrap request, even if the
    // creator is still ringing and no group exists yet.
    if let MediaDecryptionMlsContext::IssueToken { cut, request } = &mls_context
        && let arkret_models_collaboration::call_invitation::CallMediaJoinContext::Refresh(context) =
            &request.join_context
    {
        let leg = refresh_leg(cut, request, &context.participant_id);
        let escalated = if let Some((participant, _)) = leg {
            !request.invitation_media().is_subset_of(
                &participant
                    .signed_media()
                    .map_err(|e| invalid(&e.to_string()))?,
            )
        } else {
            false
        };
        call_media::token_preconditions(cut.lifecycle, Some((leg.is_some(), escalated))).map_err(
            |code| {
                conflict(
                    code,
                    "refresh requires the exact binding without media escalation",
                )
            },
        )?;
    }
    // Both reads stay locked until the accepting transaction commits. Never
    // infer permission from a missing projection alone.
    let parent_key = crate::mls_group_current_states::scope_key(parent_scope)?;
    let parent = match crate::mls_group_current_states::locked_group(conn, &parent_key).await? {
        Some(g) if g.value.covered_key_access_revision == g.value.current_key_access_revision => {
            ParentMls::Covered
        }
        Some(_) => ParentMls::Lagging,
        None if parent_scope_authoritatively_never_activated_mls(conn, realm, parent_scope)
            .await? =>
        {
            ParentMls::NeverActivatedPlaintextAllowed
        }
        None => ParentMls::Indeterminate,
    };
    call_media::check_parent(parent)
        .map_err(|code| conflict(code, "parent MLS coverage is not confirmed"))?;
    let call_key = crate::mls_group_current_states::scope_key(call_scope)?;
    let call = match crate::mls_group_current_states::locked_group(conn, &call_key).await? {
        Some(g) if g.value.covered_key_access_revision == g.value.current_key_access_revision => {
            CallMls::Covered
        }
        Some(_) => CallMls::Lagging,
        None if scope_has_committed_mls_genesis(conn, realm, call_scope).await? => {
            CallMls::Indeterminate
        }
        None => CallMls::Uncreated,
    };
    let purpose = match mls_context {
        MediaDecryptionMlsContext::RecordingStart => Purpose::Capture,
        MediaDecryptionMlsContext::LiveMediaRelease => Purpose::Release,
        MediaDecryptionMlsContext::IssueToken { cut, request } => {
            use arkret_models_collaboration::call_invitation::CallMediaJoinContext;
            let first_leg = call == CallMls::Uncreated
                && call_is_first_leg_bootstrap_eligible(
                    conn,
                    realm,
                    call_id,
                    cut,
                    &request.actor_id,
                    &request.endpoint,
                    None,
                    matches!(request.join_context, CallMediaJoinContext::Voluntary(_)),
                )
                .await?;
            Purpose::Admission { first_leg }
        }
        MediaDecryptionMlsContext::RosterJoin {
            cut,
            participant,
            accepting_commit_id,
        } => {
            let first_leg = call == CallMls::Uncreated
                && call_is_first_leg_bootstrap_eligible(
                    conn,
                    realm,
                    call_id,
                    cut,
                    &participant.actor_id,
                    &participant.endpoint,
                    Some(accepting_commit_id),
                    participant.answer_invitation.is_none(),
                )
                .await?;
            Purpose::Admission { first_leg }
        }
    };
    call_media::check_call(call, purpose).map_err(|code| {
        conflict(
            code,
            match purpose {
                Purpose::Release => {
                    "live media release requires an established Call-dedicated MLS group"
                }
                Purpose::Capture => "recording requires a covered Call-dedicated MLS group",
                Purpose::Admission { .. } => {
                    "Call-dedicated MLS group is required outside first-leg creator bootstrap"
                }
            },
        )
    })?;
    Ok(())
}

pub(crate) async fn media_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
) -> PersistenceResult<Option<arkret_models_kernel::events_payloads::realm::RealmMediaServiceValue>>
{
    #[derive(QueryableByName)]
    struct ValueRow {
        #[diesel(sql_type=Jsonb)]
        value: serde_json::Value,
    }
    sql_query("SELECT r.value FROM realm_media_service_current_states r WHERE r.realm_id=$1")
        .bind::<Text, _>(realm.as_str())
        .get_result::<ValueRow>(conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(|row| serde_json::from_value(row.value).map_err(PersistenceError::database))
        .transpose()
}

pub(crate) async fn read_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    call: &CallId,
    actor: &arkret_wire::ActorId,
) -> PersistenceResult<Option<coland_storage::CallCurrentCut>> {
    read_before_in_connection(conn, realm, call, actor, None, true).await
}

async fn read_before_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    call: &CallId,
    actor: &arkret_wire::ActorId,
    excluded: Option<&arkret_wire::EventId>,
    lock_authorization: bool,
) -> PersistenceResult<Option<coland_storage::CallCurrentCut>> {
    if lock_authorization {
        crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm).await?;
    }
    let Some(row) = sql_query("SELECT r.create_event_id,r.value,r.source_stream_ref,r.current_commit_id,r.current_stream_position FROM call_state_current_states r WHERE r.realm_id=$1 AND r.call_id=$2")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(call.as_str()).get_result::<CurrentRow>(&mut *conn).await.optional().map_err(PersistenceError::database)? else { return Ok(None) };
    let stream: StreamRef =
        serde_json::from_value(row.source_stream_ref).map_err(PersistenceError::database)?;
    // A received Snapshot may populate a cache before it has the original.
    // Such a row cannot authorize a live Call or media operation.
    let Some((original, purpose)) =
        crate::boxed_future(|| scope::accepted_creation(conn, realm, call)).await?
    else {
        return Ok(None);
    };
    let scope = original.event.scope_ref;
    if stream != original.commit.stream_ref
        || row.create_event_id != original.event.event_id.as_str()
        || u64::try_from(row.current_stream_position)
            .map_or(true, |p| original.commit.stream_position > p)
    {
        return Err(invalid("Call current differs from its accepted creation"));
    }
    if !crate::scope_access::scope_member_at_cut(conn, realm, &scope, actor, lock_authorization)
        .await?
    {
        return Ok(None);
    }
    #[derive(QueryableByName)]
    struct AxisRow {
        #[diesel(sql_type=Jsonb)]
        selector: serde_json::Value,
        #[diesel(sql_type=Jsonb)]
        value: serde_json::Value,
        #[diesel(sql_type=Jsonb)]
        source_stream_ref: serde_json::Value,
        #[diesel(sql_type=Text)]
        current_commit_id: String,
        #[diesel(sql_type=BigInt)]
        current_stream_position: i64,
    }
    let axes = sql_query("SELECT r.selector,r.value,r.source_stream_ref,r.current_commit_id,r.current_stream_position FROM call_component_current_states r WHERE r.realm_id=$1 AND r.call_id=$2")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(call.as_str()).get_results::<AxisRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let mut participants = Vec::new();
    let mut moderation = Vec::new();
    let mut focus = None;
    let mut roster_revision = None;
    let mut moderation_revision = None;
    let mut moderation_current = None;
    for axis in axes {
        let source: StreamRef =
            serde_json::from_value(axis.source_stream_ref).map_err(PersistenceError::database)?;
        if source != stream {
            return Err(invalid("Call axis source stream differs"));
        }
        let revision = arkret_wire::CurrentRevision {
            commit_id: arkret_wire::StreamCommitId::new(axis.current_commit_id)
                .map_err(PersistenceError::database)?,
            stream_position: u64::try_from(axis.current_stream_position)
                .map_err(PersistenceError::database)?,
        };
        match axis.selector.get("kind").and_then(|v| v.as_str()) {
            Some("call_focus") => {
                focus =
                    Some(serde_json::from_value(axis.value).map_err(PersistenceError::database)?)
            }
            Some("call_roster") => {
                let value: CallRosterCurrentValue =
                    serde_json::from_value(axis.value).map_err(PersistenceError::database)?;
                value
                    .validate_sources(&stream, &revision)
                    .map_err(|e| invalid(&e.to_string()))?;
                arkret_signatures::media::verify_call_roster_bindings(
                    &arkret_wire::ScopeRef::realm(realm.clone()),
                    call,
                    &value,
                )
                .map_err(|e| invalid(&e.to_string()))?;
                participants = value
                    .active_participants()
                    .map_err(|e| invalid(&e.to_string()))?;
                roster_revision = Some(revision);
            }
            Some("call_moderation") => {
                let value: CallModerationCurrentValue =
                    serde_json::from_value(axis.value).map_err(PersistenceError::database)?;
                value
                    .validate_sources(&stream, &revision)
                    .map_err(|e| invalid(&e.to_string()))?;
                moderation = value
                    .effective_removals()
                    .map_err(|e| invalid(&e.to_string()))?;
                moderation_current = Some(value);
                moderation_revision = Some(revision);
            }
            _ => {}
        }
    }
    #[derive(QueryableByName)]
    struct HeadRow {
        #[diesel(sql_type=Jsonb)]
        commit_json: serde_json::Value,
    }
    let head=sql_query("SELECT commit_json FROM stream_commits WHERE realm_id=$1 AND stream_key=$2 AND ($3::text IS NULL OR commit_json->>'event_id'<>$3) ORDER BY stream_position DESC LIMIT 1")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(crate::authority_commit::stream_key(&stream)?)
        .bind::<diesel::sql_types::Nullable<Text>,_>(excluded.map(|e|e.as_str())).get_result::<HeadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let head: StreamCommit =
        serde_json::from_value(head.commit_json).map_err(PersistenceError::database)?;
    if row.current_stream_position < 0
        || row.current_stream_position as u64 > head.stream_position
        || (row.current_stream_position as u64 == head.stream_position
            && row.current_commit_id != head.commit_id.as_str())
        || roster_revision
            .as_ref()
            .is_some_and(|r| r.stream_position > head.stream_position)
        || moderation_revision
            .as_ref()
            .is_some_and(|r| r.stream_position > head.stream_position)
    {
        return Err(conflict("Call current is ahead of its held namespace"));
    }

    #[derive(QueryableByName)]
    struct Generation {
        #[diesel(sql_type=BigInt)]
        generation: i64,
    }
    let generation = sql_query("SELECT generation FROM realm_authorities WHERE realm_id=$1")
        .bind::<Text, _>(realm.as_str())
        .get_result::<Generation>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?
        .generation;
    if purpose == arkret_models_kernel::events_payloads::realm::RealmPurpose::DirectConversation
        && generation != 0
    {
        return Ok(None);
    }
    let current: CallStateCurrentValue =
        serde_json::from_value(row.value).map_err(PersistenceError::database)?;
    current.validate().map_err(invalid)?;
    Ok(Some(coland_storage::CallCurrentCut {
        scope_ref: scope,
        head: arkret_wire::CommitStreamHead {
            stream_ref: stream,
            commit_id: head.commit_id,
            stream_position: head.stream_position,
        },
        generation: generation as u64,
        lifecycle: current.to,
        focus,
        participants,
        moderation,
        roster_revision,
        moderation_revision,
        moderation_current,
    }))
}

pub(crate) async fn write_axes(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    payload: &CallStatePayload,
    verified: Option<&arkret_signatures::media::VerifiedCallParticipant>,
) -> PersistenceResult<()> {
    payload.validate().map_err(invalid)?;
    let call = &payload.call_id;
    for (kind, value) in [
        (
            "call_focus",
            payload.focus.as_ref().map(serde_json::to_value),
        ),
        (
            "call_roster",
            payload.roster_delta.as_ref().map(serde_json::to_value),
        ),
        (
            "call_moderation",
            payload.moderation_delta.as_ref().map(serde_json::to_value),
        ),
    ] {
        let Some(value) = value else { continue };
        let mut value = value.map_err(PersistenceError::database)?;
        let selector = serde_json::json!({"kind":kind,"call_id":call});
        #[derive(QueryableByName)]
        struct Old {
            #[diesel(sql_type=Jsonb)]
            value: serde_json::Value,
            #[diesel(sql_type=Jsonb)]
            source_stream_ref: serde_json::Value,
            #[diesel(sql_type=Text)]
            current_commit_id: String,
            #[diesel(sql_type=BigInt)]
            current_stream_position: i64,
        }
        let old=sql_query("SELECT value,source_stream_ref,current_commit_id,current_stream_position FROM call_component_current_states WHERE source_stream_ref=$1 AND call_id=$2 AND selector=$3 FOR UPDATE")
        .bind::<Jsonb,_>(serde_json::json!(commit.stream_ref)).bind::<Text,_>(call.as_str()).bind::<Jsonb,_>(&selector)
        .get_result::<Old>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
        let stream =
            serde_json::to_value(&commit.stream_ref).map_err(PersistenceError::database)?;
        if old
            .as_ref()
            .is_some_and(|old| old.source_stream_ref != stream || old.current_stream_position < 0)
        {
            return Err(invalid("Call axis source or position differs"));
        }
        let rich = matches!(kind, "call_roster" | "call_moderation");
        if rich {
            let index = if kind == "call_roster" {
                CALL_ROSTER_WRITE_INDEX
            } else {
                CALL_MODERATION_WRITE_INDEX
            };
            let source = serde_json::json!({"tag_id":format!("{}:{index}",event.event_id),"source_commit":commit,"value":value});
            if let Some(old) = &old {
                if old.current_stream_position as u64 > commit.stream_position {
                    continue;
                }
                if old.current_stream_position as u64 == commit.stream_position {
                    if old.current_commit_id != commit.commit_id.as_str()
                        || old.value.get("last_source") != Some(&source)
                    {
                        return Err(invalid("Call effective axis forks its exact last source"));
                    }
                    continue;
                }
            }
            value = if kind == "call_roster" {
                let previous = old
                    .as_ref()
                    .map(|old| {
                        serde_json::from_value::<CallRosterCurrentValue>(old.value.clone())
                            .map_err(PersistenceError::database)
                    })
                    .transpose()?;
                let source: CallRosterSource =
                    serde_json::from_value(source).map_err(PersistenceError::database)?;
                let key = if let CallRosterDelta::Join { participant } = &source.value {
                    if let Some(binding) = &participant.participant_binding {
                        Some(
                            crate::call_participant_issuer_sources::for_join(
                                conn,
                                event,
                                commit,
                                call,
                                &binding.issuer_kid,
                                verified,
                            )
                            .await?,
                        )
                    } else {
                        None
                    }
                } else {
                    None
                };
                serde_json::to_value(
                    CallRosterCurrentValue::apply_delta(previous.as_ref(), source, key)
                        .map_err(|e| invalid(&e.to_string()))?,
                )
                .map_err(PersistenceError::database)?
            } else {
                let previous = old
                    .as_ref()
                    .map(|old| {
                        serde_json::from_value::<CallModerationCurrentValue>(old.value.clone())
                            .map_err(PersistenceError::database)
                    })
                    .transpose()?;
                let source = serde_json::from_value(source).map_err(PersistenceError::database)?;
                serde_json::to_value(
                    CallModerationCurrentValue::apply_delta(previous.as_ref(), source)
                        .map_err(|e| invalid(&e.to_string()))?,
                )
                .map_err(PersistenceError::database)?
            };
        } else if let Some(old) = &old {
            if old.current_stream_position as u64 > commit.stream_position {
                continue;
            }
            if old.current_stream_position as u64 == commit.stream_position {
                if old.current_commit_id != commit.commit_id.as_str() || old.value != value {
                    return Err(invalid("Call axis forks its current position"));
                }
                continue;
            }
        }
        sql_query("INSERT INTO call_component_current_states(realm_id,call_id,selector,source_stream_ref,current_commit_id,current_stream_position,value,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(source_stream_ref,call_id,selector) DO UPDATE SET source_stream_ref=EXCLUDED.source_stream_ref,current_commit_id=EXCLUDED.current_commit_id,current_stream_position=EXCLUDED.current_stream_position,value=EXCLUDED.value,updated_at=EXCLUDED.updated_at")
        .bind::<diesel::sql_types::Nullable<Text>,_>(commit.realm_id().map(|r|r.as_str())).bind::<Text,_>(call.as_str()).bind::<Jsonb,_>(selector)
        .bind::<Jsonb,_>(serde_json::to_value(&commit.stream_ref).map_err(PersistenceError::database)?)
        .bind::<Text,_>(commit.commit_id.as_str()).bind::<BigInt,_>(commit.stream_position as i64)
        .bind::<Jsonb,_>(value).bind::<Timestamptz,_>(commit.committed_at).execute(&mut *conn).await.map_err(PersistenceError::database)?;
        Box::pin(crate::mls_group_current_states::call::axis_changed(
            conn, event, commit, payload, kind,
        ))
        .await?;
    }
    if payload.roster_delta.is_some()
        || payload.moderation_delta.is_some()
        || payload.state_transition.is_some()
    {
        let scope = ScopeRef::call(event.scope_ref.clone(), call.clone())
            .map_err(PersistenceError::wire_validation)?;
        Box::pin(
            crate::mls_group_current_states::call::invalidate_ended_welcomes(conn, &scope, None),
        )
        .await?;
    }
    Ok(())
}

async fn commit_state(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
    verified: Option<&arkret_signatures::media::VerifiedCallParticipant>,
    verified_stop: Option<&coland_storage::VerifiedLiveKitStop>,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let payload: CallStatePayload = serde_json::from_value(
        serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
    )
    .map_err(PersistenceError::database)?;
    payload.validate().map_err(invalid)?;
    if payload
        .state_transition
        .as_ref()
        .is_some_and(|transition| transition.timeout_basis.is_some())
    {
        return Err(invalid(
            "Call timeout requires the native governance submission path",
        ));
    }
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &event_realm_id).await?;
    let cut =
        crate::realm_authorization_cut::RealmAuthorizationCut::read_for_event(conn, event).await?;
    let mut actions = Vec::new();
    if payload.state_transition.is_some()
        || payload.focus.is_some()
        || payload.roster_delta.is_some()
    {
        actions.push(arkret_wire::CapabilityActionId::CALL_JOIN);
    }
    if payload.moderation_delta.is_some() {
        actions.push(arkret_wire::CapabilityActionId::CALL_MODERATE);
    }
    if payload.recording_transition.is_some() {
        actions.push(arkret_wire::CapabilityActionId::CALL_RECORD);
    }
    if payload.transcript_transition.is_some() {
        actions.push(arkret_wire::CapabilityActionId::CALL_TRANSCRIBE);
    }
    if payload.roster_delta.as_ref().is_some_and(|delta| matches!(delta,CallRosterDelta::Join {participant} if participant.media.as_ref().is_some_and(|m|m.screen==Some(true)))) {
        actions.push(arkret_wire::CapabilityActionId::CALL_SCREEN_SHARE);
    }
    let reader = if event.applet_id.is_none()
        && matches!(event.actor_id, arkret_wire::ActorId::Service { .. })
    {
        // This branch confers no join or general Call authority. Only the
        // original assigned recorder may finish that exact pending result.
        // transitions() rechecks the signed Service fact, upload, deadline,
        // grant, retention and current policy in this same transaction.
        cut.require_open_lifecycle(event)?;
        let (segment, kind, action) = match (
            &payload.recording_transition,
            &payload.transcript_transition,
        ) {
            (Some(t), None)
                if t.to == CallRecordingState::Ready
                    && t.from == CallRecordingTransitionFrom::Stopped
                    && t.timeout_basis.is_none() =>
            {
                (
                    &t.recording_id,
                    RecordingCaptureKind::Recording,
                    arkret_wire::CapabilityActionId::CALL_RECORD,
                )
            }
            (None, Some(t))
                if t.to == CallTranscriptState::Ready
                    && t.from == CallTranscriptTransitionFrom::Stopped
                    && t.timeout_basis.is_none() =>
            {
                (
                    &t.recording_id,
                    RecordingCaptureKind::Transcript,
                    arkret_wire::CapabilityActionId::CALL_TRANSCRIBE,
                )
            }
            _ => {
                return Err(conflict(
                    "Service requires exactly one stopped capture Ready",
                ));
            }
        };
        if actions.as_slice() != [action]
            || payload.focus.is_some()
            || event.executed_by.is_some()
            || event.authorization_ref.is_some()
        {
            return Err(conflict("Mixed Service Call actions"));
        }
        let (start, opening) = Box::pin(capture::original_start(
            conn,
            &payload.call_id,
            segment,
            &commit.stream_ref,
        ))
        .await?;
        if !matches!(opening.capture_producer, CaptureProducer::MediaService { service_id }
            if event.actor_id == arkret_wire::ActorId::service(service_id.clone()))
            || opening.capture_kind != kind
            || start.scope_ref != event.scope_ref
            || start.authorization_ref.is_none()
        {
            return Err(conflict("Original recording assignment differs"));
        }
        start.actor_id
    } else {
        cut.require_call_actions(conn, event, commit, prepared, &actions)
            .await?;
        event.actor_id.clone()
    };
    let current = read_before_in_connection(
        conn,
        &event_realm_id,
        &payload.call_id,
        &reader,
        Some(&event.event_id),
        true,
    )
    .await?
    .ok_or_else(|| conflict("Call is not visible in exact scope"))?;
    if current.scope_ref != event.scope_ref || (current.generation != commit.governance_generation)
    {
        return Err(invalid("Call delta scope or current generation differs"));
    }
    let writes_capture_only = payload.state_transition.is_none()
        && payload.focus.is_none()
        && payload.roster_delta.is_none()
        && payload.moderation_delta.is_none();
    if !writes_capture_only
        && matches!(
            current.lifecycle,
            CallLifecycleState::Ended
                | CallLifecycleState::Missed
                | CallLifecycleState::Cancelled
                | CallLifecycleState::Failed
        )
    {
        return Err(conflict("call_state_terminal"));
    }
    let media = media_in_connection(conn, &event_realm_id).await?;
    let focus = payload.focus.as_ref().or(current.focus.as_ref());
    if let Some(CallModerationDelta::StopTrack {
        actor_id,
        endpoint,
        track_id,
        media: track_media,
    }) = &payload.moderation_delta
    {
        let proof = verified_stop.ok_or_else(|| {
            PersistenceError::Conflict(
                "unsupported_feature: the installed media backend cannot enforce exact-track stop"
                    .into(),
            )
        })?;
        let matches_focus = current
            .focus
            .as_ref()
            .and_then(|focus| focus.session_focus.as_ref())
            .is_some_and(|selected| selected.as_str() == proof.focus_handle);
        let matches_participant = current.participants.iter().any(|(participant, joined)| {
            &participant.actor_id == actor_id
                && &participant.endpoint == endpoint
                && participant.participant_id.as_deref() == Some(proof.participant_id.as_str())
                && participant.focus_handle.as_deref() == Some(proof.focus_handle.as_str())
                && joined.commit_id == proof.join_commit_id
        });
        if proof.event_id != event.event_id
            || proof.realm_id != event_realm_id
            || &proof.track_sid != track_id
            || &proof.media != track_media
            || proof.capture_ids.is_empty()
            || proof.capture_ids.len() > 16
            || proof
                .capture_ids
                .iter()
                .any(|cid| cid.is_empty() || cid.len() > 256)
            || !matches_focus
            || !matches_participant
            || proof.room
                != coland_storage::livekit_room_name(
                    event_realm_id.as_str(),
                    payload.call_id.as_str(),
                    &proof.focus_handle,
                )
            || !media.as_ref().is_some_and(|value| {
                value.foci.iter().any(|focus| {
                    focus.focus_handle.as_str() == proof.focus_handle
                        && focus.connect_url.as_str() == proof.connect_url
                        && focus.focus_kind
                            == arkret_models_kernel::objects::media_types::MediaBackendKind::Livekit
                })
            })
        {
            return Err(conflict(
                "media track control target changed before acceptance",
            ));
        }
        sql_query("INSERT INTO call_media_stop_intents (event_id, realm_id, call_id, commit_id, intent, accepted_at) VALUES($1,$2,$3,$4,$5,$6)")
            .bind::<Text, _>(event.event_id.as_str())
            .bind::<Text, _>(event_realm_id.as_str())
            .bind::<Text, _>(payload.call_id.as_str())
            .bind::<Text, _>(commit.commit_id.as_str())
            .bind::<Jsonb, _>(serde_json::to_value(proof).map_err(PersistenceError::database)?)
            .bind::<Timestamptz, _>(commit.committed_at)
            .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    }
    if let Some(next) = &payload.focus {
        if let Some(old) = &current.focus {
            if old.session_focus.is_some() && old.session_focus != next.session_focus {
                return Err(conflict("session_focus_already_committed"));
            }
            let rank = |m: CallMode| match m {
                CallMode::P2p => 0,
                CallMode::Mesh => 1,
                CallMode::Sfu => 2,
                CallMode::Mcu => 3,
            };
            if rank(next.mode) < rank(old.mode) {
                return Err(conflict("call mode cannot downgrade"));
            }
        }
        if next.session_focus.as_ref().is_some_and(|id| {
            media.as_ref().is_none_or(|m| {
                !m.foci
                    .iter()
                    .any(|f| f.focus_handle.as_str() == id.as_str())
            })
        }) {
            return Err(conflict("focus_mismatch"));
        }
    }
    if let Some(delta) = &payload.roster_delta {
        match delta {
            CallRosterDelta::Join { participant } => {
                if current.participants.len() >= 1000
                    && !current.participants.iter().any(|(p, _)| {
                        p.actor_id == participant.actor_id && p.endpoint == participant.endpoint
                    })
                {
                    return Err(conflict("Call roster limit exceeded"));
                }
                if participant.participant_binding.as_ref().is_some_and(|b| {
                    b.expires_at <= event.created_at || b.expires_at <= commit.committed_at
                }) {
                    return Err(conflict("participant_binding_invalid"));
                }
                let sfu = focus.is_some_and(|f| {
                    matches!(f.mode, CallMode::Sfu | CallMode::Mcu) || f.session_focus.is_some()
                });
                if current
                    .participants
                    .iter()
                    .any(|(leg, _)| occupies_answer_slot(leg, participant, sfu))
                {
                    return Err(PersistenceError::Conflict(
                        coland_storage::ConflictCode::CallAlreadyAnswered.to_string(),
                    ));
                }
                if sfu {
                    let service = &media
                        .as_ref()
                        .ok_or_else(|| conflict("media service current is missing"))?
                        .service_id;
                    if verified.is_none_or(|v| !v.binds(event, service, commit.committed_at))
                        || participant.focus_handle.as_deref()
                            != focus.and_then(|f| f.session_focus.as_ref().map(|v| v.as_str()))
                    {
                        return Err(conflict("participant_binding_invalid"));
                    }
                    let call_scope = ScopeRef::Call {
                        parent_scope: Box::new(current.scope_ref.clone()),
                        call_id: payload.call_id.clone(),
                    };
                    let join_realm_id = event
                        .require_realm_id()
                        .map_err(coland_storage::PersistenceError::wire_validation)?;
                    check_media_service_decryption_gate_in_connection(
                        conn,
                        &join_realm_id,
                        &call_scope,
                        service,
                        commit.committed_at,
                        MediaDecryptionMlsContext::RosterJoin {
                            cut: &current,
                            participant,
                            accepting_commit_id: &commit.commit_id,
                        },
                    )
                    .await?;
                    if let Some(identity) = participant.participant_id.as_deref()
                        && let Some((_, original)) =
                            first_media_join(conn, identity, Some(&commit.commit_id)).await?
                        && (original.stream_ref != commit.stream_ref
                            || !current.participants.iter().any(|(active, _)| {
                                active.participant_id.as_deref() == Some(identity)
                                    && active.actor_id == participant.actor_id
                                    && active.endpoint == participant.endpoint
                                    && active.focus_handle == participant.focus_handle
                            })
                            || closed_media_admission(
                                conn,
                                &payload.call_id,
                                participant,
                                &original,
                            )
                            .await?)
                    {
                        return Err(conflict("participant_binding_invalid"));
                    }
                } else {
                    accept_direct_leg(conn, event, commit, &payload.call_id, participant, &current)
                        .await?;
                }
            }
            CallRosterDelta::Leave {
                actor_id,
                endpoint,
                expected_commit_id,
                ..
            } => {
                let matches_endpoint = match endpoint {
                    arkret_wire::EndpointId::Device { device_id } => event
                        .account_device_producer()
                        .map_err(PersistenceError::database)?
                        .is_some_and(|producer| {
                            actor_id.as_account_id() == Some(&producer.account_id)
                                && &producer.device_id == device_id
                        }),
                    arkret_wire::EndpointId::AgentRuntime {
                        verification_method,
                    } => event
                        .producer_proof
                        .as_ref()
                        .is_some_and(|proof| &proof.verification_method == verification_method),
                };
                if event.actor_id != *actor_id || event.executed_by.is_some() || !matches_endpoint {
                    return Err(conflict(
                        "Call leave producer differs from the accepted leg",
                    ));
                }
                if !current
                    .participants
                    .iter()
                    .any(|(p, _)| &p.actor_id == actor_id && &p.endpoint == endpoint)
                {
                    return Err(conflict("active roster leg is absent"));
                }
                if current.roster_revision.as_ref().map(|r| &r.commit_id)
                    != Some(expected_commit_id)
                {
                    return Err(PersistenceError::Conflict(
                        "commit_revision_mismatch: roster revision changed".into(),
                    ));
                }
            }
        }
    }
    if let Some(CallModerationDelta::RestoreParticipant {
        actor_id,
        expected_commit_id,
        ..
    }) = &payload.moderation_delta
    {
        if !current
            .moderation
            .iter()
            .any(|r| &r.actor_id == actor_id && r.action == CallParticipantRemovalAction::Ban)
        {
            return Err(conflict("active ban changed"));
        }
        if current.moderation_revision.as_ref().map(|r| &r.commit_id) != Some(expected_commit_id) {
            return Err(PersistenceError::Conflict(
                "commit_revision_mismatch: call moderation revision changed".into(),
            ));
        }
    }
    if let Some(CallRosterDelta::Leave {
        end_if_empty: Some(flag),
        ..
    }) = &payload.roster_delta
    {
        if !*flag
            || payload.state_transition.is_some()
            || payload.focus.is_some()
            || payload.recording_transition.is_some()
            || payload.transcript_transition.is_some()
            || payload.moderation_delta.is_some()
        {
            return Err(conflict("conditional leave must be the sole Call delta"));
        }
        if current.participants.len() == 1 {
            write_lifecycle(
                conn,
                commit,
                &payload.call_id,
                &CallStateTransition {
                    from: current.lifecycle,
                    to: CallLifecycleState::Ended,
                    timeout_basis: None,
                    failure_reason_code: None,
                },
            )
            .await?;
        }
    }
    crate::boxed_future(|| capture::transitions(conn, event, commit, &payload, &current)).await?;
    if let Some(t) = &payload.state_transition {
        validate_transition(current.lifecycle, t)?;
        write_lifecycle(conn, commit, &payload.call_id, t).await?;
    }
    write_axes(conn, event, commit, &payload, verified).await?;
    Ok(())
}

fn validate_transition(
    lifecycle: CallLifecycleState,
    t: &CallStateTransition,
) -> PersistenceResult<()> {
    use CallLifecycleState as State;
    let legal = match t.from {
        State::Ringing => matches!(
            t.to,
            State::Connecting | State::Active | State::Missed | State::Cancelled | State::Failed
        ),
        State::Connecting => matches!(t.to, State::Active | State::Failed | State::Ended),
        State::Active => matches!(t.to, State::Ended | State::Failed),
        State::Ended | State::Missed | State::Failed | State::Cancelled => false,
    };
    if t.from != lifecycle || !legal {
        return Err(conflict("call_state_transition_invalid"));
    }
    Ok(())
}

async fn write_lifecycle(
    conn: &mut AsyncPgConnection,
    commit: &StreamCommit,
    call: &CallId,
    transition: &CallStateTransition,
) -> PersistenceResult<()> {
    sql_query("UPDATE call_state_current_states SET current_commit_id=$3,current_stream_position=$4,value=$5,updated_at=$6 WHERE source_stream_ref=$1 AND call_id=$2")
        .bind::<Jsonb,_>(serde_json::json!(commit.stream_ref)).bind::<Text,_>(call.as_str())
        .bind::<Text,_>(commit.commit_id.as_str()).bind::<BigInt,_>(commit.stream_position as i64)
        .bind::<Jsonb,_>(serde_json::to_value(CallStateCurrentValue::from(transition)).map_err(PersistenceError::database)?)
        .bind::<Timestamptz,_>(commit.committed_at).execute(conn).await.map_err(PersistenceError::database)?;
    Ok(())
}

/// A final independent media permission cut. No prepared token is stored here.
async fn closed_media_admission(
    conn: &mut AsyncPgConnection,
    call_id: &CallId,
    participant: &CallParticipant,
    joined: &StreamCommit,
) -> PersistenceResult<bool> {
    #[derive(QueryableByName)]
    struct Removal {
        #[diesel(sql_type = diesel::sql_types::Bool)]
        exists: bool,
    }
    // Accepted renewal and restoration never move the original closure boundary.
    let removed = sql_query(
        "SELECT (NOT EXISTS(SELECT 1 FROM member_state_current_states
         WHERE realm_id=$1 AND member_id=$7 AND membership='join' AND current_stream_position<=$3)
         OR EXISTS(SELECT 1 FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk
         WHERE c.realm_id=$1 AND c.stream_key=$2 AND c.stream_position>$3 AND e.realm_id=$1
           AND e.kind='ak.call.state' AND e.state='committed'
           AND e.envelope#>>'{payload,call_id}'=$4
           AND ((e.envelope#>>'{payload,moderation_delta,operation}'='remove_participant'
                AND e.envelope#>'{payload,moderation_delta,removal,actor_id}'=$5
                AND (e.envelope#>>'{payload,moderation_delta,removal,action}'='ban'
                     OR (e.envelope#>>'{payload,moderation_delta,removal,action}'='kick'
                         AND e.envelope#>'{payload,moderation_delta,removal,endpoint}'=$6)))
                OR (e.envelope#>>'{payload,roster_delta,operation}'='leave'
                    AND e.envelope#>'{payload,roster_delta,actor_id}'=$5
                    AND e.envelope#>'{payload,roster_delta,endpoint}'=$6)
                OR (e.envelope#>>'{payload,roster_delta,operation}'='join'
                    AND e.envelope#>'{payload,roster_delta,participant,actor_id}'=$5
                    AND e.envelope#>'{payload,roster_delta,participant,endpoint}'=$6
                    AND e.envelope#>>'{payload,roster_delta,participant,participant_id}' IS DISTINCT FROM $8)))
         ) AS exists",
    )
    .bind::<Text, _>(joined.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str())
    .bind::<Text, _>(crate::authority_commit::stream_key(&joined.stream_ref)?)
    .bind::<BigInt, _>(i64::try_from(joined.stream_position).map_err(PersistenceError::database)?)
    .bind::<Text, _>(call_id.as_str())
    .bind::<Jsonb, _>(serde_json::to_value(&participant.actor_id).map_err(PersistenceError::database)?)
    .bind::<Jsonb, _>(serde_json::to_value(&participant.endpoint).map_err(PersistenceError::database)?)
    .bind::<Text, _>(participant.actor_id.to_string())
    .bind::<diesel::sql_types::Nullable<Text>, _>(participant.participant_id.as_deref())
    .get_result::<Removal>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(removed.exists)
}

async fn first_media_join(
    conn: &mut AsyncPgConnection,
    identity: &str,
    exclude: Option<&arkret_wire::StreamCommitId>,
) -> PersistenceResult<Option<(Event, StreamCommit)>> {
    #[derive(QueryableByName)]
    struct Admission {
        #[diesel(sql_type = Jsonb)]
        envelope: serde_json::Value,
        #[diesel(sql_type = Jsonb)]
        commit_json: serde_json::Value,
    }

    let admission = sql_query(
        "SELECT e.envelope,c.commit_json FROM canonical_events e
         JOIN stream_commits c ON c.event_pk=e.pk
         WHERE e.kind='ak.call.state' AND e.state='committed'
           AND e.envelope#>>'{payload,roster_delta,operation}'='join'
           AND e.envelope#>>'{payload,roster_delta,participant,participant_id}'=$1
           AND ($2::text IS NULL OR c.commit_id<>$2)
         ORDER BY c.stream_key,c.stream_position LIMIT 1",
    )
    .bind::<Text, _>(identity)
    .bind::<diesel::sql_types::Nullable<Text>, _>(exclude.map(|commit| commit.as_str()))
    .get_result::<Admission>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    admission
        .map(|admission| {
            Ok((
                serde_json::from_value(admission.envelope).map_err(PersistenceError::database)?,
                serde_json::from_value(admission.commit_json)
                    .map_err(PersistenceError::database)?,
            ))
        })
        .transpose()
}

pub(crate) async fn livekit_admission_in_connection(
    conn: &mut AsyncPgConnection,
    cluster: Option<(&str, &str)>,
    room: &str,
    identity: &str,
    media: &arkret_models_collaboration::call_invitation::CallInvitationMedia,
    issuer: &arkret_wire::DidCoreId,
) -> PersistenceResult<Option<Vec<String>>> {
    use arkret_models_collaboration::call_invitation::{
        CallMediaJoinContext, CallRefreshJoinContext, CallRefreshJoinKind,
    };
    use arkret_models_collaboration::objects::media::{
        CallMediaDesiredMedia, CallMediaTokenExchangeRequestBody,
    };

    // Refresh retains the backend identity and the original device authority.
    let Some((event, commit)) = first_media_join(conn, identity, None).await? else {
        return Ok(None);
    };
    let payload: CallStatePayload = serde_json::from_value(
        serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
    )
    .map_err(PersistenceError::database)?;
    let Some(CallRosterDelta::Join { participant }) = payload.roster_delta else {
        return Ok(None);
    };
    let Some(focus) = participant.focus_handle.as_deref() else {
        return Ok(None);
    };
    // Authenticate the hook against the same snapshot as the join. A token
    // issued for one cluster must not authorize a participant on another.
    if let Some((expected_focus, expected_url)) = cluster {
        let realm = event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        if focus != expected_focus
            || !media_in_connection(conn, &realm)
                .await?
                .is_some_and(|service| {
                    service.foci.iter().any(|entry| {
                        entry.focus_handle.as_str() == focus
                            && entry.connect_url.as_str() == expected_url
                    })
                })
        {
            return Ok(None);
        }
    }
    if participant.participant_id.as_deref() != Some(identity)
        || event.event_id != commit.event_ref
        || event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != *commit
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
        || room
            != coland_storage::livekit_room_name(
                event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
                    .as_str(),
                payload.call_id.as_str(),
                focus,
            )
    {
        return Ok(None);
    }
    let Some(account) = participant.actor_id.as_account_id() else {
        return Ok(None);
    };
    let Some(original_device) =
        crate::producer_signer_keys::account_device_source_for_commit_in_connection(
            conn, &event, &commit,
        )
        .await?
    else {
        return Ok(None);
    };
    if original_device.actor != participant.actor_id
        || participant.endpoint
            != (arkret_wire::EndpointId::Device {
                device_id: original_device.device_id.clone(),
            })
    {
        return Ok(None);
    }
    let Some(device) = crate::device_revocations::current_device_binding_in_transaction(
        conn,
        &account.principal_id,
        &account.station_id,
        original_device.device_id.as_str(),
    )
    .await?
    else {
        return Ok(None);
    };
    if device.authorization_ref != original_device.key.authorization_ref {
        return Ok(None);
    }
    if crate::device_revocations::gate_status_in_transaction(conn, &device).await?
        != coland_storage::DeviceRevocationGateStatus::Active
    {
        return Ok(None);
    }

    let request = CallMediaTokenExchangeRequestBody {
        scope_ref: event.scope_ref.clone(),
        call_id: payload.call_id,
        actor_id: participant.actor_id,
        endpoint: participant.endpoint,
        focus_handle: focus.to_owned(),
        capability_refs: None,
        desired_media: Some(CallMediaDesiredMedia {
            audio: Some(media.audio),
            video: Some(media.video),
            screen: Some(media.screen),
        }),
        join_context: CallMediaJoinContext::Refresh(CallRefreshJoinContext {
            kind: CallRefreshJoinKind::Refresh,
            participant_id: identity.to_owned(),
        }),
    };
    if !release_in_connection(conn, &request, issuer, Some(&commit)).await? {
        return Ok(None);
    }
    #[derive(QueryableByName)]
    struct RetiredCapture {
        #[diesel(sql_type = Text)]
        cid: String,
    }
    let retired = sql_query(
        "SELECT DISTINCT cid FROM call_media_stop_intents
         CROSS JOIN LATERAL jsonb_array_elements_text(intent->'capture_ids') AS c(cid)
         WHERE realm_id=$1 AND call_id=$2 AND intent->>'participant_id'=$3
         AND intent->>'room'=$4 ORDER BY cid",
    )
    .bind::<Text, _>(
        request
            .scope_ref
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .as_str(),
    )
    .bind::<Text, _>(request.call_id.as_str())
    .bind::<Text, _>(identity)
    .bind::<Text, _>(room)
    .load::<RetiredCapture>(conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(Some(
        retired.into_iter().map(|capture| capture.cid).collect(),
    ))
}

pub(crate) async fn release_in_connection(
    conn: &mut AsyncPgConnection,
    request: &arkret_models_collaboration::objects::media::CallMediaTokenExchangeRequestBody,
    issuer: &arkret_wire::DidCoreId,
    livekit_join: Option<&StreamCommit>,
) -> PersistenceResult<bool> {
    let request_realm_id = request
        .scope_ref
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        .clone();
    let Some(cut) = read_before_in_connection(
        conn,
        &request_realm_id,
        &request.call_id,
        &request.actor_id,
        None,
        livekit_join.is_none(),
    )
    .await?
    else {
        return Ok(false);
    };
    if livekit_join.is_some_and(|join| join.stream_ref != cut.head.stream_ref)
        || call_media::token_preconditions(cut.lifecycle, None).is_err()
    {
        return Ok(false);
    };
    if let arkret_models_collaboration::call_invitation::CallMediaJoinContext::Invitation(invited) =
        &request.join_context
        && (invited.invitation.scope_ref != cut.scope_ref
            || invited.envelope.scope_ref != cut.scope_ref
            || request.scope_ref != cut.scope_ref
            || invited.invitation.call_id != request.call_id)
    {
        return Ok(false);
    }
    let Some(media) = media_in_connection(conn, &request_realm_id).await? else {
        return Ok(false);
    };
    let cut_time = livekit_join
        .map(|join| join.committed_at.max(arkret_canonical::Timestamp::now()))
        .unwrap_or_else(arkret_canonical::Timestamp::now);
    let call_scope = ScopeRef::Call {
        parent_scope: Box::new(cut.scope_ref.clone()),
        call_id: request.call_id.clone(),
    };
    let mls_context = if livekit_join.is_some() {
        MediaDecryptionMlsContext::LiveMediaRelease
    } else {
        MediaDecryptionMlsContext::IssueToken { cut: &cut, request }
    };
    check_media_service_decryption_gate_in_connection(
        conn,
        &request_realm_id,
        &call_scope,
        &media.service_id,
        cut_time,
        mls_context,
    )
    .await?;
    if &media.service_id != issuer
        || !media.foci.iter().any(|f| {
            f.focus_handle.as_str() == request.focus_handle
                && (livekit_join.is_none()
                    || f.focus_kind
                        == arkret_models_kernel::objects::media_types::MediaBackendKind::Livekit)
        })
        || cut
            .focus
            .as_ref()
            .and_then(|f| f.session_focus.as_ref())
            .is_some_and(|f| f.as_str() != request.focus_handle)
        || cut.moderation.iter().any(|r| {
            r.actor_id == request.actor_id && r.action == CallParticipantRemovalAction::Ban
        })
    {
        return Ok(false);
    };
    if let arkret_models_collaboration::call_invitation::CallMediaJoinContext::Voluntary(intent) =
        &request.join_context
        && (request.validate_join_context_at(cut_time).is_err()
            || intent.proof.is_some()
                != request.requires_voluntary_proof(
                    issuer,
                    cut.participants.iter().map(|(participant, _)| participant),
                    cut_time,
                ))
    {
        return Ok(false);
    }
    if let arkret_models_collaboration::call_invitation::CallMediaJoinContext::Refresh(context) =
        &request.join_context
    {
        let Some((participant, joined)) = refresh_leg(&cut, request, &context.participant_id)
        else {
            return Ok(false);
        };
        let original = if livekit_join.is_none() {
            first_media_join(conn, &context.participant_id, None)
                .await?
                .map(|(_, commit)| commit)
        } else {
            None
        };
        if Box::pin(departure::lost(
            conn,
            &request_realm_id,
            None,
            issuer,
            participant,
            joined,
            arkret_canonical::Timestamp::now(),
        ))
        .await?
        {
            return Ok(false);
        }
        let original = livekit_join.or(original.as_ref()).unwrap_or(joined);
        if original.stream_ref != joined.stream_ref
            || *original
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                != *joined
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
            || original.stream_position > joined.stream_position
            || closed_media_admission(conn, &request.call_id, participant, original).await?
        {
            return Ok(false);
        }
        if !request.invitation_media().is_subset_of(
            &participant
                .signed_media()
                .map_err(|e| invalid(&e.to_string()))?,
        ) {
            return Ok(false);
        }
    }
    let authorization = crate::realm_authorization_cut::RealmAuthorizationCut::read_accepted(
        conn,
        &request_realm_id,
        &request.actor_id,
    )
    .await?;
    let target: arkret_wire::WireResourceSelector = serde_json::from_value(match &cut.scope_ref {
        ScopeRef::Realm { realm_id } => serde_json::json!({"kind":"realm","realm_id":realm_id}),
        _ => return Ok(false),
    })
    .map_err(PersistenceError::database)?;
    let mut actions = vec![arkret_wire::CapabilityActionId::CALL_JOIN];
    if request
        .desired_media
        .as_ref()
        .is_some_and(|m| m.screen == Some(true))
    {
        actions.push(arkret_wire::CapabilityActionId::CALL_SCREEN_SHARE);
    }
    let actor = authorization
        .bounded_actor_authorization_in_connection(conn, arkret_canonical::Timestamp::now())
        .await?;
    for action in actions {
        let requested = [action];
        let facts = coland_storage::OperationFacts::default();
        let evaluation = actor.evaluate(&requested, &target, &facts);
        let owner = actor.holds_realm_owner()
            && arkret_policy::owner_may_author_action(action).unwrap_or(false);
        let permits = match &evaluation {
            coland_storage::GrantEvaluation::Allowed(_) => {
                !evaluation.unreserved().is_empty() || owner
            }
            coland_storage::GrantEvaluation::Unnamed
            | coland_storage::GrantEvaluation::Unsatisfied => owner,
            _ => false,
        };
        if !permits {
            return Ok(false);
        };
    }
    Ok(true)
}

#[cfg(test)]
mod direct_answer_tests {
    use super::*;

    #[test]
    fn admission_serializes_competing_devices_by_complete_account() {
        fn leg(station: &str, device: &str) -> CallParticipant {
            serde_json::from_value(serde_json::json!({
                "actor_id":{"kind":"account","account_id":{
                    "principal_id":"ak:did_core:web:alice.example","station_id":station}},
                "endpoint":{"kind":"device","device_id":device},
            }))
            .unwrap()
        }
        let first = leg(
            "ak:did_core:web:home.example",
            "ak:device:01964137-0000-7000-8000-000000000001",
        );
        let sibling = leg(
            "ak:did_core:web:home.example",
            "ak:device:01964137-0000-7000-8000-000000000002",
        );
        let other = leg(
            "ak:did_core:web:away.example",
            "ak:device:01964137-0000-7000-8000-000000000001",
        );
        for focus_bound in [false, true] {
            assert!(occupies_answer_slot(&first, &sibling, focus_bound));
            assert!(occupies_answer_slot(&sibling, &first, focus_bound));
            assert!(!occupies_answer_slot(&first, &other, focus_bound));
        }
        assert!(occupies_answer_slot(&first, &first, false));
        assert!(!occupies_answer_slot(&first, &first, true));
    }
}
