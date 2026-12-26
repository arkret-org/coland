//! Durable singleton current results established by an ordinary Realm bootstrap.

use arkret_event_draft::EventPayloadExt;
use diesel::sql_types::{BigInt, Jsonb, Text, Timestamptz};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension as _, RunQueryDsl};

#[cfg(test)]
use crate::historical_human::ordinary_realm;
use crate::{PersistenceError, PersistenceResult};

/// Read only the proven canonical policy row, including verified replica provenance.
pub(crate) async fn read_asset_privacy_policy_current(
    pool: &crate::PgPool,
    realm_id: &arkret_wire::RealmId,
) -> PersistenceResult<Option<arkret_wire::CurrentState>> {
    let mut conn = crate::pg_conn(pool).await?;
    asset_privacy_policy_at_snapshot(&mut conn, realm_id).await
}

pub(crate) async fn asset_privacy_policy_at_snapshot(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
) -> PersistenceResult<Option<arkret_wire::CurrentState>> {
    #[derive(diesel::QueryableByName)]
    struct PolicyRow {
        #[diesel(sql_type = Text)]
        current_commit_id: String,
        #[diesel(sql_type = BigInt)]
        current_stream_position: i64,
        #[diesel(sql_type = Jsonb)]
        value: serde_json::Value,
        #[diesel(sql_type = diesel::sql_types::Bool)]
        proved: bool,
    }
    let source = crate::object_projection_reads::current_source_sql(
        "r",
        "jsonb_build_object('kind','realm_settings')",
    );
    let row = diesel::sql_query(format!(
        "SELECT r.current_commit_id,r.current_stream_position,r.value, \
         COALESCE({source}=jsonb_build_object('kind','realm','realm_id',r.realm_id),false) AS proved \
         FROM realm_bootstrap_current_states r \
         WHERE r.realm_id=$1 AND r.state_family='realm_settings'"
    ))
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<PolicyRow>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    row.map(|row| {
        if !row.proved {
            return Err(PersistenceError::Internal(
                "asset privacy policy current has no accepted source cut".to_owned(),
            ));
        }
        serde_json::from_value::<
            arkret_models_kernel::governance::realm_lifecycle::RealmAssetPrivacyPolicyValue,
        >(row.value["asset_privacy_policy"].clone())
        .map_err(PersistenceError::database)?;
        Ok(arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::RealmSettings,
            revision: arkret_wire::CurrentRevision {
                commit_id: arkret_wire::StreamCommitId::new(row.current_commit_id)
                    .map_err(PersistenceError::database)?,
                stream_position: u64::try_from(row.current_stream_position)
                    .map_err(PersistenceError::database)?,
            },
            value: row.value,
        })
    })
    .transpose()
}

fn typed_payload<T>(
    event: &arkret_wire::Event,
    decode: fn(&arkret_wire::Event) -> arkret_wire::Result<T>,
) -> PersistenceResult<T> {
    decode(event).map_err(|error| {
        PersistenceError::SchemaViolation(format!(
            "ordinary Realm bootstrap payload is invalid: {error}"
        ))
    })
}

fn result_value<T: serde::Serialize>(value: &T) -> PersistenceResult<serde_json::Value> {
    serde_json::to_value(value).map_err(PersistenceError::database)
}

/// Materialize the signed bootstrap rows in a single transaction.
pub(crate) async fn commit_ordinary_bootstrap_singleton_current_state_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<()> {
    let rows = match event.kind {
        arkret_wire::EventKind::RealmCreate => {
            let genesis = typed_payload(event, EventPayloadExt::as_realm_create)?.object;
            vec![("realm_genesis", result_value(&genesis)?)]
        }
        arkret_wire::EventKind::RealmProfile => {
            return commit_realm_profile_current_state_in_connection(conn, event, commit).await;
        }
        arkret_wire::EventKind::RealmSettingsUpdate => {
            return commit_settings(conn, event, commit).await;
        }
        arkret_wire::EventKind::RealmAlias => vec![(
            "realm_alias",
            result_value(&typed_payload(event, EventPayloadExt::as_realm_alias)?)?,
        )],
        _ => return Ok(()),
    };
    for (family, value) in rows {
        insert_singleton(conn, event, commit, family, &value).await?;
    }
    Ok(())
}

#[derive(diesel::QueryableByName)]
pub(crate) struct SettingsRow {
    #[diesel(sql_type=Text)]
    pub current_commit_id: String,
    #[diesel(sql_type=Jsonb)]
    pub value: serde_json::Value,
}

pub(crate) async fn locked_configuration(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    family: &str,
) -> PersistenceResult<Option<SettingsRow>> {
    diesel::sql_query("SELECT current_commit_id,value FROM realm_bootstrap_current_states WHERE realm_id=$1 AND state_family=$2 FOR UPDATE")
        .bind::<Text,_>(event.require_realm_id().map_err(PersistenceError::wire_validation)?.as_str())
        .bind::<Text,_>(family).get_result::<SettingsRow>(conn).await.optional().map_err(PersistenceError::database)
}

pub(crate) async fn commit_settings(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<()> {
    let body =
        typed_payload(event, EventPayloadExt::as_realm_settings_update).map_err(|error| {
            // The Event decoder wraps domain errors with payload context. Preserve the
            // typed join-policy refusal without interpreting the wrapper's prose.
            if event.kind == arkret_wire::EventKind::RealmSettingsUpdate
                && let Ok(payload) = serde_json::from_value::<
                    arkret_models_collaboration::events_payloads::RealmSettingsUpdatePayload,
                >(serde_json::Value::Object(
                    event.payload.clone().into_iter().collect(),
                ))
                && let Err(arkret_wire::WireError::Protocol(reason)) = payload.validate()
                && reason == arkret_wire::ReasonCode::JOIN_RULE_POLICY_MISMATCH
            {
                return PersistenceError::Conflict(reason);
            }
            error
        })?;
    let realm = event
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    if event.scope_ref
        != (arkret_wire::ScopeRef::Realm {
            realm_id: realm.clone(),
        })
        || commit.stream_ref
            != (arkret_wire::StreamRef::Realm {
                realm_id: realm.clone(),
            })
        || commit.event_ref != event.event_id
    {
        return Err(PersistenceError::Conflict(
            "settings require exact Realm and Commit".into(),
        ));
    }
    let lifecycle = locked_configuration(conn, event, "realm_lifecycle").await?;
    let frozen = lifecycle
        .as_ref()
        .is_some_and(|row| row.value["frozen"] == true || row.value["archived"] == true);
    let locked = locked_configuration(conn, event, "realm_settings").await?;
    let current = locked
        .map(|row| -> PersistenceResult<_> {
            Ok((
                arkret_wire::StreamCommitId::new(row.current_commit_id)
                    .map_err(PersistenceError::database)?,
                serde_json::from_value(row.value).map_err(PersistenceError::database)?,
            ))
        })
        .transpose()?;
    // The authority has already authorized each changed field on this locked cut.
    // A replica admits only a verified Commit, never an unsigned settings patch.
    body.validate_transition(
        current.as_ref().map(|(id, value)| (id, value)),
        frozen,
        |_| true,
    )
    .map_err(|err| match err {
        arkret_wire::WireError::Protocol(reason)
            if matches!(
                reason.as_str(),
                arkret_wire::ReasonCode::COMMIT_REVISION_MISMATCH
                    | arkret_wire::ReasonCode::POLICY_REVISION_ROLLBACK
                    | arkret_wire::ReasonCode::POLICY_REVISION_GAP
                    | "realm_frozen"
                    | "capability_denied"
            ) =>
        {
            PersistenceError::Conflict(reason)
        }
        other => PersistenceError::Conflict(other.to_string()),
    })?;
    // During bootstrap the initial Strand is a later member of the same
    // validated atomic unit. All subsequent candidates must already exist.
    if current.is_some() {
        crate::realm_default_strand_current_states::validate_target(
            conn,
            &realm,
            body.settings.default_strand_id.as_ref(),
        )
        .await?;
    }
    let value = result_value(&body.settings)?;
    if value["join_rule"]
        .as_str()
        .is_some_and(coland_storage::join_rule_requires_an_automatic_gate)
        && !coland_storage::join_policy_declares_an_automatic_gate(
            value["policy_components"].get("join_policy"),
        )
    {
        return Err(PersistenceError::Conflict(
            "join_rule_policy_mismatch: automatic gate required".into(),
        ));
    }
    advance_singleton(conn, event, commit, "realm_settings", &value).await
}

/// Advance the complete profile value with its covering StreamCommit. Omitted
/// optional fields disappear; no previous value is merged into the new value.
pub(crate) async fn commit_realm_profile_authority_current_state_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<()> {
    if event.kind != arkret_wire::EventKind::RealmProfile {
        return Ok(());
    }
    crate::realm_authorization_cut::authorize_capability_gated_event_with_approvals(
        conn, event, commit, prepared,
    )
    .await?;
    commit_realm_profile_current_state_in_connection(conn, event, commit).await
}

/// Apply an already verified profile Commit to the typed current value.
pub(crate) async fn commit_realm_profile_current_state_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<()> {
    if event.kind != arkret_wire::EventKind::RealmProfile {
        return Ok(());
    }
    let body = typed_payload(event, EventPayloadExt::as_realm_profile)?;
    let prior = locked_configuration(conn, event, "realm_profile").await?;
    if prior.as_ref().map(|row| row.current_commit_id.as_str())
        != body.expected_commit_id.as_ref().map(|id| id.as_str())
    {
        return Err(PersistenceError::Conflict(
            "commit_revision_mismatch: Realm profile revision changed".to_owned(),
        ));
    }
    let value = body.profile.to_value().map_err(|error| {
        PersistenceError::SchemaViolation(format!("invalid Realm profile: {error}"))
    })?;
    advance_singleton(conn, event, commit, "realm_profile", &value).await
}

pub(crate) async fn commit_realm_alias_authority_current_state_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<()> {
    if event.kind != arkret_wire::EventKind::RealmAlias {
        return Ok(());
    }
    crate::realm_authorization_cut::authorize_capability_gated_event_with_approvals(
        conn, event, commit, prepared,
    )
    .await?;
    commit_realm_alias_current_state_in_connection(conn, event, commit).await
}

pub(crate) async fn commit_realm_alias_current_state_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<()> {
    if event.kind != arkret_wire::EventKind::RealmAlias {
        return Ok(());
    }
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    arkret_event_draft::validate_event_for_submit(event)
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    if event.scope_ref
        != (arkret_wire::ScopeRef::Realm {
            realm_id: event_realm_id.clone(),
        })
        || commit.stream_ref
            != (arkret_wire::StreamRef::Realm {
                realm_id: event_realm_id.clone(),
            })
        || *commit
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != event_realm_id
        || commit.event_ref != event.event_id
    {
        return Err(PersistenceError::SchemaViolation(
            "realm_alias requires its exact Realm Event and covering Commit".to_owned(),
        ));
    }
    let alias = typed_payload(event, EventPayloadExt::as_realm_alias)?;
    advance_singleton(conn, event, commit, "realm_alias", &result_value(&alias)?).await
}

async fn advance_singleton(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    family: &str,
    value: &serde_json::Value,
) -> PersistenceResult<()> {
    let position = i64::try_from(commit.stream_position).map_err(|_| {
        PersistenceError::SchemaViolation("Realm singleton position exceeds BIGINT".to_owned())
    })?;
    let changed = diesel::sql_query(
        "INSERT INTO realm_bootstrap_current_states \
         (realm_id,state_family,current_commit_id,current_stream_position,value,updated_at) \
         VALUES($1,$2,$3,$4,$5,$6) \
         ON CONFLICT(realm_id,state_family) DO UPDATE SET \
         current_commit_id=EXCLUDED.current_commit_id, \
         current_stream_position=EXCLUDED.current_stream_position, \
         value=EXCLUDED.value,updated_at=EXCLUDED.updated_at \
         WHERE realm_bootstrap_current_states.current_stream_position < EXCLUDED.current_stream_position",
    )
    .bind::<Text, _>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str())
    .bind::<Text, _>(family)
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<BigInt, _>(position)
    .bind::<Jsonb, _>(value)
    .bind::<Timestamptz, _>(commit.committed_at)
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    if changed != 1 {
        return Err(PersistenceError::Conflict(format!(
            "Realm singleton {family} cannot advance from this Commit"
        )));
    }
    Ok(())
}

async fn insert_singleton(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    family: &str,
    value: &serde_json::Value,
) -> PersistenceResult<()> {
    let position = i64::try_from(commit.stream_position).map_err(|_| {
        PersistenceError::SchemaViolation(
            "ordinary Realm bootstrap stream position exceeds PostgreSQL BIGINT".to_owned(),
        )
    })?;
    let inserted = diesel::sql_query(
        "INSERT INTO realm_bootstrap_current_states \
         (realm_id,state_family,current_commit_id,current_stream_position,value,updated_at) \
         VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
    )
    .bind::<Text, _>(
        event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .as_str(),
    )
    .bind::<Text, _>(family)
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<BigInt, _>(position)
    .bind::<Jsonb, _>(value)
    .bind::<Timestamptz, _>(commit.committed_at)
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    if inserted != 1 {
        return Err(PersistenceError::Conflict(format!(
            "ordinary Realm bootstrap current result {family} already exists"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use coland_storage::authority_ports::*;
    use coland_storage::{EventCommitUnitOfWork, EventStore};

    use super::*;

    #[derive(diesel::QueryableByName)]
    struct Row {
        #[diesel(sql_type = Text)]
        current_commit_id: String,
        #[diesel(sql_type = Jsonb)]
        value: serde_json::Value,
    }

    #[tokio::test]
    async fn join_rule_current_is_atomic_authorized_and_requires_automatic_gate() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let discussion =
            ordinary_realm::open_human_discussion(&pool, &uuid::Uuid::now_v7().to_string()).await;
        let mut previous = discussion.head.authority_commit;
        let founder = discussion.unit.transactions[0]
            .event
            .actor_id
            .signing_principal_id()
            .unwrap();
        let uow = crate::PgEventCommitUnitOfWork::new(pool.clone());
        for value in ["public", "invite"] {
            let request = ordinary_realm::next_request(
                &previous,
                arkret_wire::EventKind::RealmSettingsUpdate,
                founder,
                ordinary_realm::settings_update(&previous, "join_rule", serde_json::json!(value)),
                arkret_canonical::Timestamp::now(),
            );
            uow.commit_event(request.clone()).await.unwrap();
            uow.commit_event(request.clone()).await.unwrap();
            let material = crate::PgAuthorityCommitStore { pool: pool.clone() }
                .realm_state_snapshot_material(
                    &request
                        .authority_commit
                        .event
                        .require_realm_id()
                        .expect("Realm fixture"),
                )
                .await
                .unwrap()
                .unwrap();
            let row = material
                .current_state_entries
                .iter()
                .find(|entry| {
                    matches!(
                        entry,
                        arkret_wire::CurrentState::Value {
                            selector: arkret_wire::CurrentSelector::RealmSettings,
                            ..
                        }
                    )
                })
                .expect("confirmed join rule current");
            let arkret_wire::CurrentState::Value {
                revision,
                value: actual,
                ..
            } = row;
            assert_eq!(&actual["join_rule"], &serde_json::json!(value));
            assert_eq!(
                revision.commit_id,
                request.authority_commit.commit.commit_id
            );
            assert_eq!(
                revision.stream_position,
                request.authority_commit.commit.stream_position
            );
            previous = request.authority_commit;
        }
        let outsider = Box::pin(ordinary_realm::human_profile::admit(
            &pool,
            &ordinary_realm::station(),
            "join-rule-outsider",
        ))
        .await;
        let denied = ordinary_realm::next_request(
            &previous,
            arkret_wire::EventKind::RealmSettingsUpdate,
            &outsider.principal_id,
            ordinary_realm::settings_update(&previous, "join_rule", serde_json::json!("public")),
            arkret_canonical::Timestamp::now(),
        );
        let denied = Box::pin(ordinary_realm::source_request(&pool, denied)).await;
        let restricted = ordinary_realm::next_request(
            &previous,
            arkret_wire::EventKind::RealmSettingsUpdate,
            founder,
            ordinary_realm::settings_update(
                &previous,
                "join_rule",
                serde_json::json!("knock_restricted"),
            ),
            arkret_canonical::Timestamp::now(),
        );
        for (candidate, expected) in [
            (denied, coland_storage::ConflictCode::CapabilityDenied),
            (
                restricted,
                coland_storage::ConflictCode::JoinRulePolicyMismatch,
            ),
        ] {
            let error = uow.commit_event(candidate.clone()).await.unwrap_err();
            assert_eq!(error.conflict_code(), Some(expected), "{error:?}");
            assert!(
                crate::PgEventStore { pool: pool.clone() }
                    .get(candidate.authority_commit.event.event_id.as_str())
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                crate::PgAuthorityCommitStore { pool: pool.clone() }
                    .committed_event_by_commit_id(&candidate.authority_commit.commit.commit_id)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        let mut conn = pool.get().await.unwrap();
        let current = diesel::sql_query("SELECT current_commit_id,value FROM realm_bootstrap_current_states WHERE realm_id=$1 AND state_family='realm_settings'")
            .bind::<Text,_>(previous.event.require_realm_id().expect("Realm fixture").as_str()).get_result::<Row>(&mut *conn).await.unwrap();
        assert_eq!(
            current.current_commit_id,
            previous.commit.commit_id.as_str()
        );
        assert_eq!(current.value["join_rule"], serde_json::json!("invite"));
        drop(conn);
        let policy = ordinary_realm::next_request(
            &previous,
            arkret_wire::EventKind::RealmSettingsUpdate,
            founder,
            ordinary_realm::settings_update(
                &previous,
                "policy_components",
                serde_json::json!({"policy_revision":2,"federation_policy":"closed", "join_policy":{                "gates":[{"gate_key":"claim","kind":"claim_required","auto_resolve":true,                    "required_claims":["employee"],"trusted_issuer_ids":[ordinary_realm::station()]}],"combinator":"all"            }}),
            ),
            arkret_canonical::Timestamp::now(),
        );
        uow.commit_event(policy.clone()).await.unwrap();
        previous = policy.authority_commit;
        let knock = ordinary_realm::next_request(
            &previous,
            arkret_wire::EventKind::RealmSettingsUpdate,
            founder,
            ordinary_realm::settings_update(
                &previous,
                "join_rule",
                serde_json::json!("knock_restricted"),
            ),
            arkret_canonical::Timestamp::now(),
        );
        uow.commit_event(knock.clone()).await.unwrap();
        previous = knock.authority_commit;
        let erase = ordinary_realm::next_request(
            &previous,
            arkret_wire::EventKind::RealmSettingsUpdate,
            founder,
            ordinary_realm::settings_update(
                &previous,
                "policy_components",
                serde_json::json!({"policy_revision":3,"federation_policy":"closed"}),
            ),
            arkret_canonical::Timestamp::now(),
        );
        let error = uow.commit_event(erase.clone()).await.unwrap_err();
        assert_eq!(
            error.conflict_code(),
            Some(coland_storage::ConflictCode::JoinRulePolicyMismatch)
        );
        assert!(
            crate::PgEventStore { pool: pool.clone() }
                .get(erase.authority_commit.event.event_id.as_str())
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            crate::PgAuthorityCommitStore { pool: pool.clone() }
                .committed_event_by_commit_id(&erase.authority_commit.commit.commit_id)
                .await
                .unwrap()
                .is_none()
        );
        let mut conn = pool.get().await.unwrap();
        let current = diesel::sql_query("SELECT current_commit_id,value FROM realm_bootstrap_current_states WHERE realm_id=$1 AND state_family='realm_settings'")
            .bind::<Text,_>(previous.event.require_realm_id().expect("Realm fixture").as_str()).get_result::<Row>(&mut *conn).await.unwrap();
        assert_eq!(
            current.current_commit_id,
            previous.commit.commit_id.as_str()
        );
        assert_eq!(
            current.value["join_rule"],
            serde_json::json!("knock_restricted")
        );
    }

    #[tokio::test]
    async fn join_rule_replica_tail_preserves_covering_source_and_rejects_mismatched_commit() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let discussion =
            ordinary_realm::open_human_discussion(&pool, &uuid::Uuid::now_v7().to_string()).await;
        let previous = discussion.head.authority_commit;
        let founder = discussion.unit.transactions[0]
            .event
            .actor_id
            .signing_principal_id()
            .unwrap();
        let request = ordinary_realm::next_request(
            &previous,
            arkret_wire::EventKind::RealmSettingsUpdate,
            founder,
            ordinary_realm::settings_update(&previous, "join_rule", serde_json::json!("public")),
            arkret_canonical::Timestamp::now(),
        );
        // This projection input is downstream of source Commit verification;
        // it exercises the replica fold, not a live signer or HTTP admission.
        let source = &request.authority_commit;
        let mut conn = pool.get().await.unwrap();
        let mut wrong_commit = source.commit.clone();
        wrong_commit.event_ref = previous.event.event_id;
        assert!(
            crate::replica_current::advance_in_connection(&mut conn, &source.event, &wrong_commit)
                .await
                .is_err()
        );
        crate::replica_current::advance_in_connection(&mut conn, &source.event, &source.commit)
            .await
            .unwrap();
        let current = diesel::sql_query("SELECT current_commit_id,value FROM realm_bootstrap_current_states WHERE realm_id=$1 AND state_family='realm_settings'")
            .bind::<Text,_>(source.event.require_realm_id().expect("Realm fixture").as_str()).get_result::<Row>(&mut *conn).await.unwrap();
        assert_eq!(current.current_commit_id, source.commit.commit_id.as_str());
        assert_eq!(current.value["join_rule"], serde_json::json!("public"));
    }

    #[tokio::test]
    async fn preview_policy_current_is_atomic_authorized_and_excludes_audit_reason() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let discussion =
            ordinary_realm::open_human_discussion(&pool, &uuid::Uuid::now_v7().to_string()).await;
        let mut previous = discussion.head.authority_commit;
        let founder = discussion.unit.transactions[0]
            .event
            .actor_id
            .signing_principal_id()
            .unwrap();
        let uow = crate::PgEventCommitUnitOfWork::new(pool.clone());
        let mut first = None;
        for value in [
            serde_json::json!({"preview_kind":"directory_card","audiences":["invited"],"fields":["title"]}),
            serde_json::json!({"preview_kind":"none","audiences":["anonymous"],"fields":["title"]}),
        ] {
            let request = ordinary_realm::next_request(
                &previous,
                arkret_wire::EventKind::RealmSettingsUpdate,
                founder,
                ordinary_realm::settings_update(
                    &previous,
                    "preview_policy",
                    serde_json::json!(value),
                ),
                arkret_canonical::Timestamp::now(),
            );
            uow.commit_event(request.clone()).await.unwrap();
            if first.is_none() {
                first = Some(request.clone());
            }
            let material = crate::PgAuthorityCommitStore { pool: pool.clone() }
                .realm_state_snapshot_material(
                    &request
                        .authority_commit
                        .event
                        .require_realm_id()
                        .expect("Realm fixture"),
                )
                .await
                .unwrap()
                .unwrap();
            let row = material
                .current_state_entries
                .iter()
                .find(|entry| {
                    matches!(
                        entry,
                        arkret_wire::CurrentState::Value {
                            selector: arkret_wire::CurrentSelector::RealmSettings,
                            ..
                        }
                    )
                })
                .expect("confirmed preview current in material");
            let arkret_wire::CurrentState::Value {
                revision,
                value: actual,
                ..
            } = row;
            assert_eq!(&actual["preview_policy"], &value);
            assert_eq!(
                revision.commit_id,
                request.authority_commit.commit.commit_id
            );
            assert_eq!(
                revision.stream_position,
                request.authority_commit.commit.stream_position
            );
            previous = request.authority_commit;
        }
        uow.commit_event(first.unwrap()).await.unwrap();
        let legacy = ordinary_realm::next_request(
            &previous,
            arkret_wire::EventKind::RealmSettingsUpdate,
            founder,
            ordinary_realm::settings_update(
                &previous,
                "preview_policy",
                serde_json::json!({"mode":"directory_card","audiences":["anonymous"],"fields":["title"]}),
            ),
            arkret_canonical::Timestamp::now(),
        );
        let legacy_error = uow.commit_event(legacy.clone()).await.unwrap_err();
        assert!(
            matches!(
                &legacy_error,
                PersistenceError::SchemaViolation(detail)
                    if detail.contains("unknown field ") && detail.contains("mode")
            ),
            "retired preview discriminator must fail its closed schema: {legacy_error:?}"
        );
        assert!(
            crate::PgEventStore { pool: pool.clone() }
                .get(legacy.authority_commit.event.event_id.as_str())
                .await
                .unwrap()
                .is_none()
        );

        let outsider = Box::pin(ordinary_realm::human_profile::admit(
            &pool,
            &ordinary_realm::station(),
            "preview-outsider",
        ))
        .await;
        let denied = ordinary_realm::next_request(
            &previous,
            arkret_wire::EventKind::RealmSettingsUpdate,
            &outsider.principal_id,
            ordinary_realm::settings_update(
                &previous,
                "preview_policy",
                serde_json::json!({"preview_kind":"directory_card","audiences":["anonymous"],"fields":["title"]}),
            ),
            arkret_canonical::Timestamp::now(),
        );
        let denied = Box::pin(ordinary_realm::source_request(&pool, denied)).await;
        let denied_error = uow.commit_event(denied.clone()).await.unwrap_err();
        assert_eq!(
            denied_error.conflict_code(),
            Some(coland_storage::ConflictCode::CapabilityDenied),
            "accepted human without Realm authorization: {denied_error:?}"
        );
        assert!(
            crate::PgEventStore { pool: pool.clone() }
                .get(denied.authority_commit.event.event_id.as_str())
                .await
                .unwrap()
                .is_none()
        );

        let candidate = ordinary_realm::next_request(
            &previous,
            arkret_wire::EventKind::RealmSettingsUpdate,
            founder,
            ordinary_realm::settings_update(
                &previous,
                "preview_policy",
                serde_json::json!({"preview_kind":"directory_card","audiences":["invited"],"fields":["join_rule"]}),
            ),
            arkret_canonical::Timestamp::now(),
        );
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query("CREATE FUNCTION preview_policy_current_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.state_family='realm_settings' THEN RAISE EXCEPTION 'preview policy current fault'; END IF; RETURN NEW; END $$").execute(&mut *conn).await.unwrap();
        diesel::sql_query("CREATE TRIGGER preview_policy_current_fault BEFORE INSERT OR UPDATE ON realm_bootstrap_current_states FOR EACH ROW EXECUTE FUNCTION preview_policy_current_fault()").execute(&mut *conn).await.unwrap();
        drop(conn);
        let failed = uow.commit_event(candidate.clone()).await;
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query(
            "DROP TRIGGER preview_policy_current_fault ON realm_bootstrap_current_states",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
        diesel::sql_query("DROP FUNCTION preview_policy_current_fault()")
            .execute(&mut *conn)
            .await
            .unwrap();
        assert!(
            failed.is_err(),
            "the injected current write must actually fail"
        );
        let current = diesel::sql_query("SELECT current_commit_id,value FROM realm_bootstrap_current_states WHERE realm_id=$1 AND state_family='realm_settings'").bind::<Text,_>(candidate.authority_commit.event.require_realm_id().expect("Realm fixture").as_str()).get_result::<Row>(&mut *conn).await.unwrap();
        assert_eq!(
            current.current_commit_id,
            previous.commit.commit_id.as_str()
        );
        assert_eq!(
            current.value["preview_policy"],
            serde_json::json!({"preview_kind":"none","audiences":["anonymous"],"fields":["title"]})
        );
        drop(conn);
        assert!(
            crate::PgEventStore { pool: pool.clone() }
                .get(candidate.authority_commit.event.event_id.as_str())
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            crate::PgAuthorityCommitStore { pool }
                .committed_event_by_commit_id(&candidate.authority_commit.commit.commit_id)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn asset_privacy_policy_current_is_atomic_authorized_and_preserves_absence() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let discussion =
            ordinary_realm::open_human_discussion(&pool, &uuid::Uuid::now_v7().to_string()).await;
        let mut previous = discussion.head.authority_commit;
        let founder = discussion.unit.transactions[0]
            .event
            .actor_id
            .signing_principal_id()
            .unwrap();
        let uow = crate::PgEventCommitUnitOfWork::new(pool.clone());
        let mut first = None;
        for value in [
            serde_json::json!({"direct_download_allowed":true}),
            serde_json::json!({"client_digest_check_required":true}),
        ] {
            let request = ordinary_realm::next_request(
                &previous,
                arkret_wire::EventKind::RealmSettingsUpdate,
                founder,
                ordinary_realm::settings_update(
                    &previous,
                    "asset_privacy_policy",
                    serde_json::json!(value),
                ),
                arkret_canonical::Timestamp::now(),
            );
            uow.commit_event(request.clone()).await.unwrap();
            if first.is_none() {
                first = Some(request.clone());
            }
            let material = crate::PgAuthorityCommitStore { pool: pool.clone() }
                .realm_state_snapshot_material(
                    &request
                        .authority_commit
                        .event
                        .require_realm_id()
                        .expect("Realm fixture"),
                )
                .await
                .unwrap()
                .unwrap();
            let row = material
                .current_state_entries
                .iter()
                .find(|entry| {
                    matches!(
                        entry,
                        arkret_wire::CurrentState::Value {
                            selector: arkret_wire::CurrentSelector::RealmSettings,
                            ..
                        }
                    )
                })
                .expect("confirmed asset privacy current in material");
            let direct = crate::PgAuthorityCommitStore { pool: pool.clone() }
                .realm_asset_privacy_policy_current(
                    &request
                        .authority_commit
                        .event
                        .require_realm_id()
                        .expect("Realm fixture"),
                )
                .await
                .unwrap()
                .expect("direct policy reader requires an accepted source cut");
            assert_eq!(
                serde_json::to_value(&direct).unwrap(),
                serde_json::to_value(row).unwrap()
            );
            let arkret_wire::CurrentState::Value {
                revision,
                value: actual,
                ..
            } = row;
            assert_eq!(&actual["asset_privacy_policy"], &value);
            assert_eq!(
                revision.commit_id,
                request.authority_commit.commit.commit_id
            );
            assert_eq!(
                revision.stream_position,
                request.authority_commit.commit.stream_position
            );
            previous = request.authority_commit;
        }
        uow.commit_event(first.unwrap()).await.unwrap();
        let outsider = Box::pin(ordinary_realm::human_profile::admit(
            &pool,
            &ordinary_realm::station(),
            "asset-privacy-outsider",
        ))
        .await;
        let denied = ordinary_realm::next_request(
            &previous,
            arkret_wire::EventKind::RealmSettingsUpdate,
            &outsider.principal_id,
            ordinary_realm::settings_update(
                &previous,
                "asset_privacy_policy",
                serde_json::json!({"direct_download_allowed":true}),
            ),
            arkret_canonical::Timestamp::now(),
        );
        let denied = Box::pin(ordinary_realm::source_request(&pool, denied)).await;
        let denied_error = uow.commit_event(denied.clone()).await.unwrap_err();
        assert_eq!(
            denied_error.conflict_code(),
            Some(coland_storage::ConflictCode::CapabilityDenied),
            "accepted human without Realm authorization: {denied_error:?}"
        );
        assert!(
            crate::PgEventStore { pool: pool.clone() }
                .get(denied.authority_commit.event.event_id.as_str())
                .await
                .unwrap()
                .is_none()
        );

        let candidate = ordinary_realm::next_request(
            &previous,
            arkret_wire::EventKind::RealmSettingsUpdate,
            founder,
            ordinary_realm::settings_update(
                &previous,
                "asset_privacy_policy",
                serde_json::json!({"direct_download_allowed":false}),
            ),
            arkret_canonical::Timestamp::now(),
        );
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query("CREATE FUNCTION asset_privacy_policy_current_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.state_family='realm_settings' THEN RAISE EXCEPTION 'asset privacy policy current fault'; END IF; RETURN NEW; END $$").execute(&mut *conn).await.unwrap();
        diesel::sql_query("CREATE TRIGGER asset_privacy_policy_current_fault BEFORE INSERT OR UPDATE ON realm_bootstrap_current_states FOR EACH ROW EXECUTE FUNCTION asset_privacy_policy_current_fault()").execute(&mut *conn).await.unwrap();
        drop(conn);
        let failed = uow.commit_event(candidate.clone()).await;
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query(
            "DROP TRIGGER asset_privacy_policy_current_fault ON realm_bootstrap_current_states",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
        diesel::sql_query("DROP FUNCTION asset_privacy_policy_current_fault()")
            .execute(&mut *conn)
            .await
            .unwrap();
        assert!(
            failed.is_err(),
            "the injected current write must actually fail"
        );
        let current = diesel::sql_query("SELECT current_commit_id,value FROM realm_bootstrap_current_states WHERE realm_id=$1 AND state_family='realm_settings'").bind::<Text,_>(candidate.authority_commit.event.require_realm_id().expect("Realm fixture").as_str()).get_result::<Row>(&mut *conn).await.unwrap();
        assert_eq!(
            current.current_commit_id,
            previous.commit.commit_id.as_str()
        );
        assert_eq!(
            current.value["asset_privacy_policy"],
            serde_json::json!({"client_digest_check_required":true})
        );
        diesel::sql_query("UPDATE realm_bootstrap_current_states SET current_commit_id=$2 WHERE realm_id=$1 AND state_family='realm_settings'")
            .bind::<Text,_>(candidate.authority_commit.event.require_realm_id().expect("Realm fixture").as_str())
            .bind::<Text,_>(candidate.authority_commit.commit.commit_id.as_str())
            .execute(&mut *conn).await.unwrap();
        drop(conn);
        assert!(
            crate::PgAuthorityCommitStore { pool: pool.clone() }
                .realm_asset_privacy_policy_current(
                    &candidate.authority_commit.event.require_realm_id().unwrap()
                )
                .await
                .is_err(),
            "unproved mutable policy row must not grant direct download"
        );
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query("UPDATE realm_bootstrap_current_states SET current_commit_id=$2 WHERE realm_id=$1 AND state_family='realm_settings'")
            .bind::<Text,_>(candidate.authority_commit.event.require_realm_id().expect("Realm fixture").as_str())
            .bind::<Text,_>(previous.commit.commit_id.as_str())
            .execute(&mut *conn).await.unwrap();
        drop(conn);
        assert!(
            crate::PgEventStore { pool: pool.clone() }
                .get(candidate.authority_commit.event.event_id.as_str())
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            crate::PgAuthorityCommitStore { pool }
                .committed_event_by_commit_id(&candidate.authority_commit.commit.commit_id)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn read_receipt_policy_commits_exact_current_and_rejects_unauthorized_writes() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let discussion =
            ordinary_realm::open_human_discussion(&pool, &uuid::Uuid::now_v7().to_string()).await;
        let mut previous = discussion.head.authority_commit;
        let uow = crate::PgEventCommitUnitOfWork::new(pool.clone());
        let founder = discussion.unit.transactions[0]
            .event
            .actor_id
            .signing_principal_id()
            .unwrap();
        for payload in [
            serde_json::json!({"disclosure":"disabled","visibility":"private"}),
            serde_json::json!({"disclosure":"required"}),
        ] {
            let request = ordinary_realm::next_request(
                &previous,
                arkret_wire::EventKind::RealmSettingsUpdate,
                founder,
                ordinary_realm::settings_update(&previous, "read_receipt_policy", payload.clone()),
                arkret_canonical::Timestamp::now(),
            );
            uow.commit_event(request.clone()).await.unwrap();
            let mut conn = pool.get().await.unwrap();
            let current = diesel::sql_query("SELECT current_commit_id,value->'read_receipt_policy' AS value FROM realm_bootstrap_current_states WHERE realm_id=$1 AND state_family='realm_settings'")
                .bind::<Text, _>(request.authority_commit.event.require_realm_id().expect("Realm fixture").as_str()).get_result::<Row>(&mut *conn).await.unwrap();
            assert_eq!(
                current.current_commit_id,
                request.authority_commit.commit.commit_id.as_str()
            );
            assert_eq!(
                current.value, payload,
                "a successor replaces the entire policy value"
            );
            previous = request.authority_commit;
        }
        let outsider = arkret_wire::DidCoreId::new("ak:did_core:web:outsider.example").unwrap();
        let denied = ordinary_realm::next_request(
            &previous,
            arkret_wire::EventKind::RealmSettingsUpdate,
            &outsider,
            ordinary_realm::settings_update(
                &previous,
                "read_receipt_policy",
                serde_json::json!({"disclosure":"disabled"}),
            ),
            arkret_canonical::Timestamp::now(),
        );
        assert!(uow.commit_event(denied.clone()).await.is_err());
        let mut conn = pool.get().await.unwrap();
        let current = diesel::sql_query("SELECT current_commit_id,value->'read_receipt_policy' AS value FROM realm_bootstrap_current_states WHERE realm_id=$1 AND state_family='realm_settings'")
            .bind::<Text, _>(previous.event.require_realm_id().expect("Realm fixture").as_str()).get_result::<Row>(&mut *conn).await.unwrap();
        assert_eq!(
            current.current_commit_id,
            previous.commit.commit_id.as_str()
        );
        assert_eq!(current.value, serde_json::json!({"disclosure":"required"}));
        let stored = crate::PgEventStore { pool }
            .get(denied.authority_commit.event.event_id.as_ref())
            .await
            .unwrap();
        assert!(
            stored.is_none(),
            "an unauthorized policy must leave no canonical Event"
        );
    }
}
