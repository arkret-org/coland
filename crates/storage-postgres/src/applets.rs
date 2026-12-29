use coland_storage::{AppletReplayCursor, AppletReplayDecision};

use super::{
    AppletAuthoringPreviewRecord, AppletStore, AppletTransactionReplayBegin,
    AppletTransactionReplayRecord, AsyncConnection, ExistsRow, Jsonb, Nullable, OptionalExtension,
    PersistenceError, PersistenceResult, PgPool, PgTransactionError, QueryableByName, RunQueryDsl,
    Text, Timestamptz, Value, applet_registration_select_sql, applet_transaction_replay_select_sql,
    async_trait, pg_conn, sql_query,
};

#[derive(QueryableByName)]
struct ReplayClaim {
    #[diesel(sql_type = Text)]
    worker_token: String,
    #[diesel(sql_type = Jsonb)]
    progress: Value,
}

// The write both fences a superseded worker and journals the result. A
// business transaction must own the next position, never an earlier one.
// Only the outer worker may confirm an already journaled identical outcome.
pub(crate) async fn checkpoint(
    conn: &mut diesel_async::AsyncPgConnection,
    cursor: &AppletReplayCursor,
    decision: &AppletReplayDecision,
    confirm: bool,
) -> PersistenceResult<()> {
    let value = serde_json::to_value(decision).map_err(PersistenceError::database)?;
    let updated = sql_query(
        "UPDATE applet_transactions
        SET progress = CASE WHEN jsonb_array_length(progress) = $2
                THEN progress || jsonb_build_array($3::jsonb) ELSE progress END,
            worker_until = clock_timestamp() + interval '60 seconds'
        WHERE worker_token = $1 AND outcome IS NULL
          AND (jsonb_array_length(progress) = $2 OR
               ($4 AND jsonb_array_length(progress) = $2 + 1 AND progress -> $2 = $3))",
    )
    .bind::<Text, _>(&cursor.token)
    .bind::<diesel::sql_types::Integer, _>(cursor.offset)
    .bind::<Jsonb, _>(value)
    .bind::<diesel::sql_types::Bool, _>(confirm)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if updated != 1 {
        return Err(PersistenceError::Conflict(
            "failed_precondition: stale Applet transaction worker or position".into(),
        ));
    }
    Ok(())
}

#[derive(QueryableByName)]
struct AppletRegistrationRow {
    #[diesel(sql_type = Jsonb)]
    record: Value,
}

#[derive(QueryableByName)]
struct AppletTransactionReplayRow {
    #[diesel(sql_type = Text)]
    applet_id: String,
    #[diesel(sql_type = Text)]
    source_id: String,
    #[diesel(sql_type = Text)]
    idempotency_key: String,
    #[diesel(sql_type = Jsonb)]
    delivery_authentication_record: Value,
    #[diesel(sql_type = Text)]
    delivery_authentication_record_digest: String,
    #[diesel(sql_type = Text)]
    request_digest: String,
    #[diesel(sql_type = Nullable<Jsonb>)]
    outcome: Option<Value>,
    #[diesel(sql_type = Timestamptz)]
    received_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    completed_at: Option<arkret_canonical::Timestamp>,
}
#[derive(QueryableByName)]
struct AppletAuthoringPreviewRow {
    #[diesel(sql_type = Text)]
    subject_key: String,
    #[diesel(sql_type = Text)]
    status: String,
    #[diesel(sql_type = Text)]
    basis_digest: String,
    #[diesel(sql_type = Text)]
    request_digest: String,
    #[diesel(sql_type = Jsonb)]
    signed_request: Value,
    #[diesel(sql_type = Timestamptz)]
    issued_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Timestamptz)]
    expires_at: arkret_canonical::Timestamp,
}
impl From<AppletRegistrationRow> for Value {
    fn from(row: AppletRegistrationRow) -> Self {
        row.record
    }
}
impl From<AppletTransactionReplayRow> for AppletTransactionReplayRecord {
    fn from(row: AppletTransactionReplayRow) -> Self {
        Self {
            applet_id: arkret_wire::AppletId::new(row.applet_id)
                .expect("stored applet transaction id must be canonical"),
            source_id: row.source_id,
            idempotency_key: row.idempotency_key,
            delivery_authentication_record: row.delivery_authentication_record,
            delivery_authentication_record_digest: row.delivery_authentication_record_digest,
            request_digest: row.request_digest,
            outcome: row.outcome,
            received_at: row.received_at,
            completed_at: row.completed_at,
        }
    }
}
impl From<AppletAuthoringPreviewRow> for AppletAuthoringPreviewRecord {
    fn from(row: AppletAuthoringPreviewRow) -> Self {
        Self {
            subject_key: row.subject_key,
            basis_digest: row.basis_digest,
            request_digest: row.request_digest,
            signed_request: row.signed_request,
            issued_at: row.issued_at,
            expires_at: row.expires_at,
        }
    }
}
pub struct PgAppletStore {
    pub pool: PgPool,
}
#[async_trait]
impl AppletStore for PgAppletStore {
    /// Recheck current disclosure authority and resolve any retained install before
    /// doing package/network work. A fresh decision is checked again at commit.
    async fn preflight_applet_install(
        &self,
        request: &arkret_models_applet::AppletInstallRequestBody,
        key: &str,
    ) -> PersistenceResult<Option<coland_storage::AppletAuthoringUnitOutcome>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            Ok(crate::applet_admission::install_replay::preflight(conn, request, key).await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
    async fn applet_install_authority(
        &self,
        intent: &arkret_models_applet::AppletInstallIntent,
    ) -> PersistenceResult<
        Option<arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef>,
    > {
        use arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef;
        let realm = intent
            .effective_scope
            .require_realm_id()
            .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
        let actor =
            serde_json::to_value(&intent.install_actor_id).map_err(PersistenceError::database)?;
        let grant_id = arkret_wire::GrantId::from_event_id(&intent.authority_ref);
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        // One snapshot binds both the write precondition and the exact authority source.
        let row=sql_query("SELECT jsonb_build_object(
        'generation',(SELECT authority_generation FROM realm_authority_root_current_states
            WHERE realm_id=$1 AND authority_event_ref=$5 AND controller_actor_id=$6),
        'held',EXISTS(SELECT 1 FROM capability_grant_current_states
            WHERE realm_id=$1 AND grant_id=$7 AND current_event_id=$5 AND status='active' AND value->'subject'=$6)
        ) AS record WHERE (SELECT current_commit_id FROM applet_registration_current_states
            WHERE realm_id=$1 AND applet_id=$2 AND service_id=$3) IS NOT DISTINCT FROM $4::text")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(intent.applet_id.as_str()).bind::<Text,_>(intent.service_id.as_str())
        .bind::<Nullable<Text>,_>(intent.expected_commit_id.as_ref().map(|id|id.as_str()))
        .bind::<Text,_>(intent.authority_ref.as_str()).bind::<Jsonb,_>(actor).bind::<Text,_>(grant_id.as_str())
        .get_result::<AppletRegistrationRow>(&mut conn).await.optional().map_err(PersistenceError::database)?;
        let Some(row) = row else { return Ok(None) };
        match (
            row.record["generation"].as_u64(),
            row.record["held"].as_bool(),
        ) {
            (Some(authority_generation), Some(false)) => Ok(Some(IssuerAuthorityRef::RealmRoot {
                realm_id: realm.clone(),
                authority_event_ref: intent.authority_ref.clone(),
                authority_generation,
            })),
            (None, Some(true)) => Ok(Some(IssuerAuthorityRef::Grant { grant_id })),
            _ => Ok(None),
        }
    }

    async fn configuration_candidate_account(
        &self,
        event: &arkret_wire::Event,
    ) -> PersistenceResult<Option<arkret_wire::AccountId>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        crate::applet_configuration::candidate_account(&mut conn, event).await
    }

    async fn configuration_intent(
        &self,
        governor: &arkret_wire::DidCoreId,
        applet: &arkret_wire::AppletId,
        actor: &arkret_wire::ActorId,
        intent: &arkret_models_applet::AppletConfigurationIntent,
        current: &coland_storage::ManagementReviewCurrent,
    ) -> PersistenceResult<Option<arkret_models_applet::AppletConfigurationExecutionIntent>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            Ok(crate::applet_configuration::original_intent(
                conn, governor, applet, actor, intent, current,
            )
            .await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
    async fn configuration(
        &self,
        governor: &arkret_wire::DidCoreId,
        intent: &arkret_models_applet::AppletConfigurationExecutionIntent,
        command: arkret_models_applet::AppletConfigurationCommand,
        current: &coland_storage::ManagementReviewCurrent,
        ingress: &coland_storage::AppletConfigurationIngress,
    ) -> PersistenceResult<arkret_models_applet::AppletConfigurationResponseBody> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            Ok(crate::applet_configuration::command(
                conn, governor, intent, command, current, ingress,
            )
            .await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
    async fn retain_configuration_source(
        &self,
        governor: &arkret_wire::DidCoreId,
        intent: &arkret_models_applet::AppletConfigurationExecutionIntent,
        source: &arkret_models_applet::AppletConfigurationExecutionResponseBody,
        producer: &coland_storage::AppletEventProducerGuard,
        current: &coland_storage::ManagementReviewCurrent,
    ) -> PersistenceResult<arkret_models_applet::AppletConfigurationResponseBody> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            Ok(crate::applet_configuration::source(
                conn, governor, intent, source, producer, current,
            )
            .await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
    async fn authority_material(
        &self,
        applet: &arkret_wire::AppletId,
        service: &arkret_wire::DidCoreId,
        document: &arkret_identity::W3cDidDocument,
        station: &arkret_wire::DidCoreId,
        request: &arkret_models_applet::applet_installation_authority::AppletAuthorityMaterialRequestBody,
    ) -> PersistenceResult<
        arkret_models_applet::applet_installation_authority::AppletAuthorityMaterialResponseBody,
    > {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(&mut *conn)
                .await?;
            Ok(crate::applet_authority_material::read(
                conn, applet, service, document, station, request,
            )
            .await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn issue_widget_token(
        &self,
        record: coland_storage::AppletWidgetTokenRecord,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            crate::realm_authorization_cut::lock_realm_authorization_cut(
                conn,
                record
                    .install
                    .effective_scope
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
            )
            .await?;
            Ok(crate::applet_widget_tokens::issue(conn, &record).await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn widget_tokens(
        &self,
        install: &coland_storage::AppletWidgetInstallSelector,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Vec<coland_storage::AppletWidgetTokenRecord>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            Ok(crate::applet_widget_tokens::inventory(conn, install, at).await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn check_widget_token(
        &self,
        gate: &coland_storage::AppletWidgetTokenGateSelector,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<coland_storage::AppletWidgetTokenRecord> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            crate::realm_authorization_cut::lock_realm_authorization_cut(
                conn,
                gate.install
                    .effective_scope
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
            )
            .await?;
            Ok(crate::applet_widget_tokens::check(conn, gate, at).await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn invalidate_widget_token(
        &self,
        install: &coland_storage::AppletWidgetInstallSelector,
        token_ref: &str,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<coland_storage::AppletWidgetTokenInvalidation> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            Ok(crate::applet_widget_tokens::invalidate(conn, install, token_ref, at).await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn claim_authoring_completions(
        &self,
        limit: u32,
        token: &str,
    ) -> PersistenceResult<Vec<coland_storage::AppletAuthoringCompletion>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        crate::applet_completion::pending(&mut conn, limit, Some(token)).await
    }
    async fn retry_authoring_completions(&self, token: &str) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        crate::applet_completion::retry(&mut conn, token).await
    }
    async fn pending_authoring_completions(
        &self,
        limit: u32,
    ) -> PersistenceResult<Vec<coland_storage::AppletAuthoringCompletion>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        crate::applet_completion::pending(&mut conn, limit, None).await
    }
    async fn acknowledge_authoring_completion(
        &self,
        applet_id: &arkret_wire::AppletId,
        request_digest: &arkret_wire::Hash,
        idempotency_key: &str,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            Ok(crate::applet_completion::acknowledge(
                conn,
                applet_id,
                request_digest,
                idempotency_key,
                at,
            )
            .await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
    async fn admit_authoring_unit(
        &self,
        input: coland_storage::AppletAuthoringUnitWrite,
        author: coland_storage::AppletCommitAuthor,
        attester: coland_storage::AppletResolutionAttester,
        finalize: coland_storage::AppletUnitFinalizer,
    ) -> PersistenceResult<coland_storage::AppletAuthoringUnitOutcome> {
        // Own the aggregate independently of the HTTP middleware poll stack.
        // A disconnected caller can recover its committed outcome by exact
        // retry; all checks and writes still share the one SQL transaction.
        let pool = self.pool.clone();
        tokio::spawn(async move {
            crate::applet_admission::admit_authoring_unit(&pool, input, author, attester, finalize)
                .await
        })
        .await
        .map_err(|error| {
            PersistenceError::Internal(format!("Applet admission task failed: {error}"))
        })?
    }

    async fn get_identity(
        &self,
        applet_id: &str,
        target_station_id: &str,
    ) -> PersistenceResult<Option<Value>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT record FROM applet_managed_identities \
             WHERE applet_id = $1 AND target_station_id = $2",
        )
        .bind::<Text, _>(applet_id)
        .bind::<Text, _>(target_station_id)
        .get_result::<AppletRegistrationRow>(&mut conn)
        .await
        .optional()
        .map(|row| row.map(Value::from))
        .map_err(PersistenceError::database)
    }

    async fn get(
        &self,
        applet_id: &str,
        service_id: &str,
        effective_scope_key: &str,
    ) -> PersistenceResult<Option<Value>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(applet_registration_select_sql(
            "WHERE applet_id = $1 AND effective_scope_key = $2 AND service_id = $3",
        ))
        .bind::<Text, _>(applet_id)
        .bind::<Text, _>(effective_scope_key)
        .bind::<Text, _>(service_id)
        .get_result::<AppletRegistrationRow>(&mut conn)
        .await
        .optional()
        .map(|row| row.map(Value::from))
        .map_err(PersistenceError::database)
    }

    async fn compare_and_swap(
        &self,
        applet_id: &str,
        service_id: &str,
        effective_scope_key: &str,
        expected: &Value,
        replacement: Value,
    ) -> PersistenceResult<bool> {
        coland_storage::validate_applet_installation_record(expected)?;
        coland_storage::validate_applet_installation_record(&replacement)?;
        if expected
            .pointer("/package/service_id")
            .and_then(Value::as_str)
            != Some(service_id)
            || replacement
                .pointer("/package/service_id")
                .and_then(Value::as_str)
                != Some(service_id)
            || coland_storage::applet_id_from_record(expected)? != applet_id
            || expected.get("install_handle") != replacement.get("install_handle")
            || coland_storage::applet_id_from_record(&replacement)? != applet_id
            || expected.get("target_station_id") != replacement.get("target_station_id")
            || coland_storage::applet_effective_scope_key_from_record(expected)?
                != effective_scope_key
            || coland_storage::applet_effective_scope_key_from_record(&replacement)?
                != effective_scope_key
        {
            return Err(PersistenceError::Conflict(
                "schema_violation: Applet CAS cannot change applet_id or effective_scope"
                    .to_owned(),
            ));
        }
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let applet=arkret_wire::AppletId::new(applet_id.to_owned()).map_err(PersistenceError::database)?;
            let service=arkret_wire::DidCoreId::new(service_id.to_owned()).map_err(PersistenceError::database)?;
            let scope:arkret_wire::ScopeRef=serde_json::from_value(expected["effective_scope"].clone()).map_err(PersistenceError::database)?;
            let target=arkret_wire::DidCoreId::new(expected["target_station_id"].as_str().ok_or_else(||PersistenceError::SchemaViolation("Applet target Station is absent".into()))?.to_owned()).map_err(PersistenceError::database)?;
            let (_,current)=crate::applet_current_states::lock_installation_records(conn,&applet,&service,&scope,&target).await?;
            if current.as_ref()!=Some(expected){return Ok(false);}
            let updated=sql_query("UPDATE applet_installations SET record=$3,updated_at=NOW() WHERE applet_id=$1 AND effective_scope_key=$2 AND service_id=$4")
                .bind::<Text,_>(applet_id).bind::<Text,_>(effective_scope_key).bind::<Jsonb,_>(&replacement).bind::<Text,_>(service_id)
                .execute(conn).await.map_err(PersistenceError::database)?;
            Ok(updated==1)
        }).await.map_err(PgTransactionError::into_persistence)
    }

    async fn fence_installation(
        &self,
        applet_id: &str,
        service_id: &str,
        effective_scope_key: &str,
        target_station_id: &str,
        expected: &Value,
        replacement: Value,
        fenced_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<coland_storage::AppletInstallationFenceOutcome> {
        coland_storage::validate_applet_installation_record(expected)?;
        coland_storage::validate_applet_installation_record(&replacement)?;
        if expected
            .pointer("/package/service_id")
            .and_then(Value::as_str)
            != Some(service_id)
            || replacement
                .pointer("/package/service_id")
                .and_then(Value::as_str)
                != Some(service_id)
            || coland_storage::applet_id_from_record(expected)? != applet_id
            || expected.get("install_handle") != replacement.get("install_handle")
            || coland_storage::applet_id_from_record(&replacement)? != applet_id
            || expected.get("target_station_id") != replacement.get("target_station_id")
            || coland_storage::applet_effective_scope_key_from_record(expected)?
                != effective_scope_key
            || coland_storage::applet_effective_scope_key_from_record(&replacement)?
                != effective_scope_key
        {
            return Err(PersistenceError::Conflict(
                "schema_violation: Applet fence cannot change applet_id or effective_scope"
                    .to_owned(),
            ));
        }
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        let fenced_at = Value::String(arkret_canonical::format_timestamp_canonical(fenced_at));
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            // Serialize an installation fence with ordinary application sends
            // and MLS repair. A remote-only installation has no local Realm cut.
            let scope: arkret_wire::ScopeRef = serde_json::from_value(expected["effective_scope"].clone())
                .map_err(PersistenceError::database)?;
            if let Some(realm) = scope.realm_id() {
                sql_query("SELECT to_jsonb(a.realm_id) AS record FROM realm_authorities a WHERE realm_id=$1 FOR UPDATE")
                    .bind::<Text, _>(realm.as_str())
                    .get_result::<AppletRegistrationRow>(&mut *conn)
                    .await.optional()?;
            }
            // The durable identity winner is also the per-Applet revoke
            // linearization point. Without this row lock, concurrent revokes
            // of the last two active scopes can each observe the other scope
            // as active in its statement snapshot and neither would fence the
            // identity.
            let identity = sql_query(
                "SELECT record FROM applet_managed_identities \
                 WHERE applet_id = $1 AND target_station_id = $2 FOR UPDATE",
            )
            .bind::<Text, _>(applet_id)
            .bind::<Text, _>(target_station_id)
            .get_result::<AppletRegistrationRow>(&mut *conn)
            .await
            .optional()?;
            if identity.is_none() {
                return Err(PersistenceError::NotFound(format!(
                    "Applet identity winner missing for {applet_id}/{target_station_id}"
                ))
                .into());
            }

            let updated = sql_query(
                "UPDATE applet_installations SET record = $4, updated_at = NOW() \
                 WHERE applet_id = $1 AND effective_scope_key = $2 AND record = $3 AND service_id = $5",
            )
            .bind::<Text, _>(applet_id)
            .bind::<Text, _>(effective_scope_key)
            .bind::<Jsonb, _>(expected)
            .bind::<Jsonb, _>(&replacement)
            .bind::<Text, _>(service_id)
            .execute(&mut *conn)
            .await?;
            if updated == 0 {
                return Ok(coland_storage::AppletInstallationFenceOutcome {
                    updated: false,
                    globally_fenced: false,
                });
            }

            let has_active_scope = sql_query(
                "SELECT EXISTS (\
                     SELECT 1 FROM applet_installations \
                     WHERE applet_id = $1 AND record->>'revoked_at' IS NULL \
                       AND record->>'status' = 'installed'\
                 ) AS present",
            )
            .bind::<Text, _>(applet_id)
            .get_result::<ExistsRow>(&mut *conn)
            .await?
            .present;
            if has_active_scope {
                return Ok(coland_storage::AppletInstallationFenceOutcome {
                    updated: true,
                    globally_fenced: false,
                });
            }

            let globally_fenced = sql_query(
                "UPDATE applet_managed_identities \
                 SET record = jsonb_set(record, '{globally_fenced_at}', $3, true) \
                 WHERE applet_id = $1 AND target_station_id = $2",
            )
            .bind::<Text, _>(applet_id)
            .bind::<Text, _>(target_station_id)
            .bind::<Jsonb, _>(&fenced_at)
            .execute(&mut *conn)
            .await?;
            debug_assert_eq!(globally_fenced, 1);
            Ok(coland_storage::AppletInstallationFenceOutcome {
                updated: true,
                globally_fenced: true,
            })
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn list(&self) -> PersistenceResult<Vec<Value>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(applet_registration_select_sql(
            "ORDER BY record->>'registered_at', applet_id, effective_scope_key",
        ))
        .load::<AppletRegistrationRow>(&mut conn)
        .await
        .map(|rows| rows.into_iter().map(Value::from).collect())
        .map_err(PersistenceError::database)
    }

    async fn begin_transaction_replay(
        &self,
        record: AppletTransactionReplayRecord,
    ) -> PersistenceResult<AppletTransactionReplayBegin> {
        validate_delivery_binding(&record)?;
        let mut conn = pg_conn(&self.pool).await?;
        let inserted = sql_query(
            "INSERT INTO applet_transactions \
             (applet_id, source_id, idempotency_key, delivery_authentication_record, \
              delivery_authentication_record_digest, request_digest, outcome, received_at, completed_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
             ON CONFLICT (applet_id, source_id, idempotency_key) DO NOTHING",
        )
        .bind::<Text, _>(record.applet_id.as_str())
        .bind::<Text, _>(&record.source_id)
        .bind::<Text, _>(&record.idempotency_key)
        .bind::<Jsonb, _>(&record.delivery_authentication_record)
        .bind::<Text, _>(&record.delivery_authentication_record_digest)
        .bind::<Text, _>(&record.request_digest)
        .bind::<Nullable<Jsonb>, _>(&record.outcome)
        .bind::<Timestamptz, _>(record.received_at)
        .bind::<Nullable<Timestamptz>, _>(record.completed_at)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if inserted == 0 {
            let existing = existing_transaction_replay(&mut conn, &record)
                .await?
                .ok_or_else(|| {
                    PersistenceError::Internal("Applet replay record disappeared".into())
                })?;
            if existing.outcome.is_some() {
                return Ok(AppletTransactionReplayBegin::Existing(Box::new(existing)));
            }
        }
        let claim = sql_query(
            "UPDATE applet_transactions SET worker_token = gen_random_uuid()::text,
             worker_until = clock_timestamp() + interval '60 seconds'
             WHERE applet_id = $1 AND source_id = $2 AND idempotency_key = $3
             AND delivery_authentication_record_digest = $4 AND request_digest = $5
             AND outcome IS NULL AND completed_at IS NULL
             AND (worker_until IS NULL OR worker_until <= clock_timestamp())
             RETURNING worker_token, progress",
        )
        .bind::<Text, _>(record.applet_id.as_str())
        .bind::<Text, _>(&record.source_id)
        .bind::<Text, _>(&record.idempotency_key)
        .bind::<Text, _>(&record.delivery_authentication_record_digest)
        .bind::<Text, _>(&record.request_digest)
        .get_result::<ReplayClaim>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        if let Some(claim) = claim {
            return Ok(AppletTransactionReplayBegin::Claimed {
                token: claim.worker_token,
                progress: serde_json::from_value(claim.progress)
                    .map_err(PersistenceError::database)?,
            });
        }
        let existing = existing_transaction_replay(&mut conn, &record)
            .await?
            .ok_or_else(|| PersistenceError::Internal("Applet replay record disappeared".into()))?;
        Ok(AppletTransactionReplayBegin::Existing(Box::new(existing)))
    }

    async fn checkpoint_transaction_replay(
        &self,
        cursor: &AppletReplayCursor,
        decision: &AppletReplayDecision,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool).await?;
        checkpoint(&mut conn, cursor, decision, true).await
    }

    async fn complete_transaction_replay(
        &self,
        cursor: &AppletReplayCursor,
        outcome: Value,
    ) -> PersistenceResult<()> {
        let mut conn = crate::pg_db(&self.pool);
        let updated = sql_query("UPDATE applet_transactions
             SET outcome = $3, completed_at = NOW(), worker_token = NULL, worker_until = NULL, progress = '[]'
             WHERE worker_token = $1 AND jsonb_array_length(progress) = $2
               AND outcome IS NULL AND completed_at IS NULL")
        .bind::<Text, _>(&cursor.token)
        .bind::<diesel::sql_types::Integer, _>(cursor.offset)
        .bind::<Jsonb, _>(&outcome)
        .execute(&mut conn).await.map_err(PersistenceError::database)?;
        if updated != 1 {
            return Err(PersistenceError::Conflict(
                "failed_precondition: stale Applet transaction completion".into(),
            ));
        }
        Ok(())
    }

    async fn issue_authoring_preview(
        &self,
        candidate: AppletAuthoringPreviewRecord,
    ) -> PersistenceResult<AppletAuthoringPreviewRecord> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 1634758768))")
                .bind::<Text, _>(&candidate.subject_key)
                .execute(&mut *conn)
                .await?;
            let current = sql_query(
                "SELECT subject_key, status, basis_digest, request_digest, signed_request, issued_at, expires_at \
                 FROM applet_authoring_previews WHERE subject_key = $1 ORDER BY (status='current') DESC, issued_at DESC LIMIT 1",
            )
            .bind::<Text, _>(&candidate.subject_key)
            .get_result::<AppletAuthoringPreviewRow>(&mut *conn)
            .await
            .optional()?;
            if let Some(current) = &current
                && candidate.signed_request["purpose"] == "provision_bot"
                && ["service_id", "effective_scope", "display_name", "request_id", "applet_id"]
                    .iter().any(|key| current.signed_request["basis"].get(*key) != candidate.signed_request["basis"].get(*key))
            {
                return Err(PersistenceError::Conflict("duplicate_conflict: Bot preview request ID is already bound to different inputs".into()).into());
            }
            if let Some(current) = current
                && current.status == "current"
                && current.basis_digest == candidate.basis_digest
                && current.expires_at > candidate.issued_at
            {
                return Ok(current.into());
            }
            sql_query(
                "UPDATE applet_authoring_previews SET status = 'superseded', superseded_at = NOW() \
                 WHERE subject_key = $1 AND status = 'current'",
            )
            .bind::<Text, _>(&candidate.subject_key)
            .execute(&mut *conn)
            .await?;
            sql_query(
                "INSERT INTO applet_authoring_previews \
                 (subject_key, basis_digest, request_digest, signed_request, issued_at, expires_at, status) \
                 VALUES ($1, $2, $3, $4, $5, $6, 'current') \
                 ON CONFLICT (subject_key, request_digest) DO UPDATE SET \
                 basis_digest = EXCLUDED.basis_digest, signed_request = EXCLUDED.signed_request, \
                 issued_at = EXCLUDED.issued_at, expires_at = EXCLUDED.expires_at, \
                 status = 'current', superseded_at = NULL, committed_at = NULL",
            )
            .bind::<Text, _>(&candidate.subject_key)
            .bind::<Text, _>(&candidate.basis_digest)
            .bind::<Text, _>(&candidate.request_digest)
            .bind::<Jsonb, _>(&candidate.signed_request)
            .bind::<Timestamptz, _>(candidate.issued_at)
            .bind::<Timestamptz, _>(candidate.expires_at)
            .execute(&mut *conn)
            .await?;
            Ok(candidate)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn current_authoring_preview(
        &self,
        subject_key: &str,
    ) -> PersistenceResult<Option<AppletAuthoringPreviewRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT subject_key, status, basis_digest, request_digest, signed_request, issued_at, expires_at \
             FROM applet_authoring_previews WHERE subject_key = $1 AND status = 'current'",
        )
        .bind::<Text, _>(subject_key)
        .get_result::<AppletAuthoringPreviewRow>(&mut conn)
        .await
        .optional()
        .map(|row| row.map(AppletAuthoringPreviewRecord::from))
        .map_err(PersistenceError::database)
    }
}

fn require_same_delivery(
    record: &AppletTransactionReplayRecord,
    existing: &AppletTransactionReplayRecord,
) -> PersistenceResult<()> {
    validate_delivery_binding(existing)?;
    if record.delivery_authentication_record_digest
        != existing.delivery_authentication_record_digest
        || record.request_digest != existing.request_digest
    {
        return Err(PersistenceError::Conflict(
            "duplicate_conflict: Applet transaction body or authenticated identity changed"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Read-only preflight of the original replay slot. The mutating begin below
/// remains the unique first-owner race/CAS; this lookup never reserves a slot.
pub(crate) async fn existing_transaction_replay(
    conn: &mut diesel_async::AsyncPgConnection,
    record: &AppletTransactionReplayRecord,
) -> PersistenceResult<Option<AppletTransactionReplayRecord>> {
    validate_delivery_binding(record)?;
    let existing = sql_query(applet_transaction_replay_select_sql())
        .bind::<Text, _>(record.applet_id.as_str())
        .bind::<Text, _>(&record.source_id)
        .bind::<Text, _>(&record.idempotency_key)
        .get_result::<AppletTransactionReplayRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(AppletTransactionReplayRecord::from);
    if let Some(existing) = &existing {
        require_same_delivery(record, existing)?;
    }
    Ok(existing)
}

fn validate_delivery_binding(record: &AppletTransactionReplayRecord) -> PersistenceResult<()> {
    let typed: arkret_models_applet::AppletDeliveryAuthenticationRecord =
        serde_json::from_value(record.delivery_authentication_record.clone())
            .map_err(PersistenceError::database)?;
    let digest = typed.stable_digest().map_err(PersistenceError::database)?;
    if digest.as_str() != record.delivery_authentication_record_digest
        || typed.source_id.as_str() != record.source_id
        || typed.idempotency_key != record.idempotency_key
        || typed.operation != arkret_wire::ServiceOperationId::EdgeAppletTransactionCommandSubmitV1
        || typed.direction != arkret_models_applet::AppletDeliveryDirection::AppletToArkretInbound
    {
        return Err(PersistenceError::Conflict(
            "schema_violation: delivery record and stable replay binding disagree".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn transaction_replay_retains_verified_delivery_record() {
        let pool = crate::test_database::contract_pool().await;
        let store = PgAppletStore { pool };
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let idempotency_key = format!("delivery-record-{nonce}");
        let delivery_authentication_record = serde_json::json!({
            "operation": "ak.edge.applet.transaction.command.submit.v1",
            "direction": "applet_to_arkret_inbound",
            "source_id": "ak:did_core:web:applet.example",
            "destination_id": "ak:did_core:web:station.example",
            "signature_label": "sig1",
            "verification_method": "did:web:applet.example#key-1",
            "verification_key_digest": format!("sha256:{}", "a".repeat(64)),
            "signature_algorithm": "ed25519",
            "registration_epoch": format!("sha256:{}", "c".repeat(64)),
            "idempotency_key": idempotency_key,
            "content_digest": "sha-256=:Zm94:",
            "covered_components": [
                "@method", "@target-uri", "@authority", "content-digest",
        "source-service-id", "destination-service-id",
                "idempotency-key"
            ],
            "created": 1_790_000_000,
            "expires": 1_790_000_300,
        });
        let typed: arkret_models_applet::AppletDeliveryAuthenticationRecord =
            serde_json::from_value(delivery_authentication_record.clone()).unwrap();
        let delivery_authentication_record_digest = typed.stable_digest().unwrap().to_string();
        let record = AppletTransactionReplayRecord {
            applet_id: arkret_wire::AppletId::new("ak:applet:01974100-0000-7000-8000-000000000001")
                .unwrap(),
            source_id: "ak:did_core:web:applet.example".to_owned(),
            idempotency_key,
            delivery_authentication_record,
            delivery_authentication_record_digest,
            request_digest: format!("sha256:{}", "b".repeat(64)),
            outcome: None,
            received_at: arkret_canonical::Timestamp::now(),
            completed_at: None,
        };
        {
            let mut conn = pg_conn(&store.pool).await.unwrap();
            assert!(
                existing_transaction_replay(&mut conn, &record)
                    .await
                    .unwrap()
                    .is_none(),
                "preflight of a new identity must not allocate its replay slot"
            );
        }
        let AppletTransactionReplayBegin::Claimed { token, progress } = store
            .begin_transaction_replay(record.clone())
            .await
            .unwrap()
        else {
            panic!("first claim");
        };
        assert!(progress.is_empty());
        let prior = AppletReplayCursor { token, offset: 0 };
        let mut fresh = record.clone();
        fresh.delivery_authentication_record["created"] = serde_json::json!(1_790_000_060);
        fresh.delivery_authentication_record["expires"] = serde_json::json!(1_790_000_360);
        {
            let mut conn = pg_conn(&store.pool).await.unwrap();
            let pending = existing_transaction_replay(&mut conn, &fresh)
                .await
                .unwrap()
                .unwrap();
            assert!(
                pending.outcome.is_none(),
                "preflight preserves the actual pending state"
            );
            assert_eq!(
                pending.delivery_authentication_record, record.delivery_authentication_record,
                "fresh outer times do not replace the frozen original delivery record"
            );
        }
        let AppletTransactionReplayBegin::Existing(replay) =
            store.begin_transaction_replay(fresh.clone()).await.unwrap()
        else {
            panic!("the second delivery must read the durable replay record")
        };
        assert_eq!(
            replay.delivery_authentication_record,
            record.delivery_authentication_record
        );
        assert_eq!(
            replay.delivery_authentication_record_digest,
            record.delivery_authentication_record_digest
        );
        assert_eq!(replay.request_digest, record.request_digest);
        let mut changed_key = fresh.clone();
        changed_key.delivery_authentication_record["verification_key_digest"] =
            serde_json::json!(format!("sha256:{}", "d".repeat(64)));
        let typed: arkret_models_applet::AppletDeliveryAuthenticationRecord =
            serde_json::from_value(changed_key.delivery_authentication_record.clone()).unwrap();
        changed_key.delivery_authentication_record_digest =
            typed.stable_digest().unwrap().to_string();
        {
            let mut conn = pg_conn(&store.pool).await.unwrap();
            assert!(
                matches!(existing_transaction_replay(&mut conn,&changed_key).await,
                Err(PersistenceError::Conflict(detail)) if detail.starts_with("duplicate_conflict:")),
                "current-key rotation with the same identity is detected before any business preflight"
            );
        }
        assert!(
            matches!(store.begin_transaction_replay(changed_key.clone()).await,
            Err(PersistenceError::Conflict(detail)) if detail.starts_with("duplicate_conflict:"))
        );
        changed_key.delivery_authentication_record_digest =
            fresh.delivery_authentication_record_digest.clone();
        assert!(matches!(store.begin_transaction_replay(changed_key).await,
            Err(PersistenceError::Conflict(detail)) if detail.starts_with("schema_violation:")));
        let mut changed_body = fresh.clone();
        changed_body.request_digest = format!("sha256:{}", "e".repeat(64));
        {
            let mut conn = pg_conn(&store.pool).await.unwrap();
            assert!(
                matches!(existing_transaction_replay(&mut conn,&changed_body).await,
                Err(PersistenceError::Conflict(detail)) if detail.starts_with("duplicate_conflict:"))
            );
        }
        let complete = serde_json::to_value(
            arkret_models_applet::AppletTransactionResponseBody::Rejected {
                rejections: vec![arkret_models_applet::AppletEventRejection::for_signal(
                    arkret_wire::Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
                    arkret_wire::ReasonCode::from_wire(arkret_wire::ReasonCode::PROOF_INVALID),
                    None,
                )],
                retry_after_ms: None,
            },
        )
        .unwrap();
        store
            .checkpoint_transaction_replay(&prior, &AppletReplayDecision::Accepted)
            .await
            .unwrap();
        {
            let mut conn = pg_conn(&store.pool).await.unwrap();
            assert!(
                checkpoint(&mut conn, &prior, &AppletReplayDecision::Accepted, false)
                    .await
                    .is_err()
            );
            sql_query(
                "UPDATE applet_transactions SET worker_until = now() WHERE worker_token = $1",
            )
            .bind::<Text, _>(&prior.token)
            .execute(&mut *conn)
            .await
            .unwrap();
        }
        let AppletTransactionReplayBegin::Claimed { token, progress } =
            store.begin_transaction_replay(fresh.clone()).await.unwrap()
        else {
            panic!("recover abandoned worker");
        };
        assert!(matches!(
            progress.as_slice(),
            [AppletReplayDecision::Accepted]
        ));
        let stale = AppletReplayCursor {
            token: prior.token,
            offset: 1,
        };
        assert!(
            store
                .checkpoint_transaction_replay(&stale, &AppletReplayDecision::Accepted)
                .await
                .is_err()
        );
        assert!(
            store
                .complete_transaction_replay(&stale, complete.clone())
                .await
                .is_err()
        );
        let current = AppletReplayCursor { token, offset: 1 };
        store
            .complete_transaction_replay(&current, complete.clone())
            .await
            .unwrap();
        {
            let mut conn = pg_conn(&store.pool).await.unwrap();
            let accepted = existing_transaction_replay(&mut conn, &record)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(accepted.outcome, Some(complete.clone()));
            assert_eq!(
                accepted.delivery_authentication_record,
                record.delivery_authentication_record
            );
        }
        assert!(
            store
                .complete_transaction_replay(&current, serde_json::json!({}))
                .await
                .is_err(),
            "a second writer must not replace a terminal outcome"
        );
        let mut conn = pg_conn(&store.pool).await.unwrap();
        assert_eq!(
            existing_transaction_replay(&mut conn, &record)
                .await
                .unwrap()
                .unwrap()
                .outcome,
            Some(complete)
        );
        drop(conn);
        assert!(matches!(store.begin_transaction_replay(changed_body).await,
            Err(PersistenceError::Conflict(detail)) if detail.starts_with("duplicate_conflict:")));
    }
}
