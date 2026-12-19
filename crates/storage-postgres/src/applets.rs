use super::{
    AppletAuthoringPreviewRecord, AppletStore, AppletTransactionReplayBegin,
    AppletTransactionReplayRecord, AsyncConnection, ExistsRow, Jsonb, Nullable, OptionalExtension,
    PersistenceError, PersistenceResult, PgPool, PgTransactionError, QueryableByName, RunQueryDsl,
    Text, Timestamptz, Value, applet_registration_select_sql, applet_transaction_replay_select_sql,
    async_trait, pg_conn, sql_query,
};
#[derive(QueryableByName)]
struct AppletRegistrationRow {
    #[diesel(sql_type = Jsonb)]
    record: Value,
}

/// Recheck a durable uninstall member effect at the same accepting Realm cut.
/// An administrator's unrelated membership Event keeps its ordinary authority.
pub(crate) async fn require_revoke_member_current_in_connection(
    conn: &mut diesel_async::AsyncPgConnection,
    event: &arkret_wire::Event,
) -> PersistenceResult<()> {
    let Some(target) = event.payload.get("member_actor_id") else {
        return Ok(());
    };
    let target: arkret_wire::ActorId = serde_json::from_value(target.clone())
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    if !matches!(target, arkret_wire::ActorId::Realm { .. }) {
        return Ok(());
    }
    let matching = serde_json::json!({"revoke_execution":{"request":{
        "membership_state_events":[{"event":{"event_id":event.event_id}}]
    }}});
    let rows = sql_query("SELECT record FROM applet_installations WHERE record @> $1")
        .bind::<Jsonb, _>(&matching)
        .load::<AppletRegistrationRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    for row in rows {
        let request: arkret_models_applet::AppletRevokeRequestBody = serde_json::from_value(
            row.record
                .pointer("/revoke_execution/request")
                .cloned()
                .ok_or_else(|| {
                    PersistenceError::SchemaViolation("Applet revoke request is absent".into())
                })?,
        )
        .map_err(PersistenceError::database)?;
        let original = request
            .membership_state_events
            .iter()
            .find(|submission| submission.event.event_id == event.event_id)
            .ok_or_else(|| {
                PersistenceError::SchemaViolation("Applet revoke member original is absent".into())
            })?;
        if original.event != *event
            || request
                .effective_scope
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                != &event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
            || row.record.pointer("/package/service_id")
                != Some(&serde_json::json!(request.service_id))
        {
            return Err(PersistenceError::SchemaViolation(
                "Applet revoke member differs from its durable request".into(),
            ));
        }
        let (manager, _) = crate::realm_actor_control::current_source(
            conn,
            &target,
            serde_json::json!({"kind":"realm_actor_manager","actor_id":target}),
        )
        .await?;
        if manager.get("service_id") != Some(&serde_json::json!(request.service_id)) {
            return Err(PersistenceError::Conflict(
                "capability_denied: Applet revoke cannot remove a subject managed by another Service".into()));
        }
    }
    Ok(())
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

    async fn configuration_review_account(
        &self,
        request: &coland_storage::management_review::ManagementReviewRequestBody,
    ) -> PersistenceResult<Option<arkret_wire::AccountId>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        crate::applet_configuration::review_account(&mut conn, request).await
    }

    async fn configuration_review_id(
        &self,
        intent: &arkret_models_applet::AppletConfigurationExecutionIntent,
    ) -> PersistenceResult<Option<arkret_wire::RequestId>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        crate::applet_configuration::review_id(&mut conn, intent).await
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
            Ok(
                crate::applet_authority_material::read(conn, applet, service, station, request)
                    .await?,
            )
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

    async fn pending_authoring_completions(
        &self,
        limit: u32,
    ) -> PersistenceResult<Vec<coland_storage::AppletAuthoringCompletion>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        crate::applet_completion::pending(&mut conn, limit).await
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
            || expected.get("install_id") != replacement.get("install_id")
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
            if expected.get("revoke_execution")!=replacement.get("revoke_execution")
                && expected.pointer("/revoke_execution/outcome/operation_id") != replacement.pointer("/revoke_execution/outcome/operation_id")
                && let Some(plan)=replacement.pointer("/revoke_execution/revoke_plan") {
                    let plan:arkret_models_applet::AppletRevokePlan=serde_json::from_value(plan.clone()).map_err(PersistenceError::database)?;
                    if matches!(plan.revoke_mode,arkret_wire::AppletRevokeMode::RevokeAll|arkret_wire::AppletRevokeMode::RevokeWidgetOnly) {
                        let install=coland_storage::AppletWidgetInstallSelector {
                            applet_id:plan.applet_id,effective_scope:plan.effective_scope,registration_epoch:plan.registration_epoch,
                            registration_event_ref:serde_json::from_value(expected.pointer("/install_response/registration_event_id").cloned().ok_or_else(||PersistenceError::SchemaViolation("Applet registration Event is absent".into()))?).map_err(PersistenceError::database)?
                        };
                        let inventory=crate::applet_widget_tokens::inventory(conn,&install,arkret_canonical::Timestamp::now()).await?;
                        let actual=inventory.iter().map(|t|t.token_ref.as_str()).collect::<std::collections::BTreeSet<_>>();
                        let planned=plan.widget_token_refs.iter().map(|t|t.as_str()).collect::<std::collections::BTreeSet<_>>();
                        if actual!=planned {return Err(PersistenceError::Conflict("stale_state: widget inventory differs from the frozen revoke plan".into()).into());}
                    }
                }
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
            || expected.get("install_id") != replacement.get("install_id")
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
                       AND record->>'status' IN ('installed', 'partially_installed')\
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
        let mut conn = crate::pg_db(&self.pool);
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
        .execute(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
        if inserted == 1 {
            return Ok(AppletTransactionReplayBegin::Fresh);
        }
        let existing = sql_query(applet_transaction_replay_select_sql())
            .bind::<Text, _>(record.applet_id.as_str())
            .bind::<Text, _>(&record.source_id)
            .bind::<Text, _>(&record.idempotency_key)
            .get_result::<AppletTransactionReplayRow>(&mut conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .map(AppletTransactionReplayRecord::from)
            .ok_or_else(|| {
                PersistenceError::Internal(
                    "applet transaction conflict row disappeared after insert".to_owned(),
                )
            })?;
        require_same_delivery(&record, &existing)?;
        Ok(AppletTransactionReplayBegin::Existing(Box::new(existing)))
    }

    async fn complete_transaction_replay(
        &self,
        applet_id: &str,
        source_id: &str,
        idempotency_key: &str,
        outcome: Value,
    ) -> PersistenceResult<()> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "UPDATE applet_transactions \
             SET outcome = $4, completed_at = NOW() \
             WHERE applet_id = $1 AND source_id = $2 AND idempotency_key = $3",
        )
        .bind::<Text, _>(applet_id)
        .bind::<Text, _>(source_id)
        .bind::<Text, _>(idempotency_key)
        .bind::<Jsonb, _>(&outcome)
        .execute(&mut conn)
        .await
        .map_err(PersistenceError::database)
        .and_then(|updated| {
            if updated == 0 {
                Err(PersistenceError::NotFound(format!(
                    "applet transaction replay missing for {applet_id}/{source_id}/{idempotency_key}"
                )))
            } else {
                Ok(())
            }
        })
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
        || typed.operation_id
            != arkret_wire::ServiceOperationId::EdgeAppletTransactionCommandSubmitV1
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
            "operation_id": "ak.edge.applet.transaction.command.submit.v1",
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
        assert!(matches!(
            store
                .begin_transaction_replay(record.clone())
                .await
                .unwrap(),
            AppletTransactionReplayBegin::Fresh
        ));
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
        let mut changed_body = fresh;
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
                rejections: vec![arkret_models_applet::AppletEventRejection {
                    event_id: None,
                    reason_code: arkret_wire::ReasonCode::from_wire("applet_revoked"),
                    retry_after_ms: None,
                }],
                retry_after_ms: None,
            },
        )
        .unwrap();
        store
            .complete_transaction_replay(
                record.applet_id.as_str(),
                &record.source_id,
                &record.idempotency_key,
                complete.clone(),
            )
            .await
            .unwrap();
        {
            let mut conn = pg_conn(&store.pool).await.unwrap();
            let accepted = existing_transaction_replay(&mut conn, &record)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(accepted.outcome, Some(complete));
            assert_eq!(
                accepted.delivery_authentication_record,
                record.delivery_authentication_record
            );
        }
        assert!(matches!(store.begin_transaction_replay(changed_body).await,
            Err(PersistenceError::Conflict(detail)) if detail.starts_with("duplicate_conflict:")));
    }
}
