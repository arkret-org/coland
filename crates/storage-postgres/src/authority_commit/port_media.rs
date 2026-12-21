use super::*;

#[async_trait]
impl MediaPort for PgAuthorityCommitStore {
    async fn due_call_departures(
        &self,
        issuer: &arkret_wire::DidCoreId,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Vec<coland_storage::CallDeparture>> {
        let mut conn = pg_conn(&self.pool).await?;
        crate::call_state_current_states::departure::due_call_departures(&mut conn, issuer, now)
            .await
    }

    async fn due_call_deadlines(
        &self,
        issuer: &arkret_wire::DidCoreId,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Vec<coland_storage::CallDeadline>> {
        let mut conn = pg_conn(&self.pool).await?;
        crate::call_state_current_states::due_call_deadlines(&mut conn, issuer, now).await
    }

    async fn due_capture_closures(
        &self,
        issuer: &arkret_wire::DidCoreId,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Vec<coland_storage::CaptureClosure>> {
        let mut conn = pg_conn(&self.pool).await?;
        crate::call_state_current_states::deadline::due_capture_closures(&mut conn, issuer, now)
            .await
    }

    async fn check_call_media_release(
        &self,
        request: &arkret_models_collaboration::objects::media::CallMediaTokenExchangeRequestBody,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_,PgTransactionError,_>(async |conn| {
            if !crate::call_state_current_states::release_in_connection(conn,request,issuer,None).await? {
                return Ok(false);
            }
            // The release cut orders once-only voluntary intent with the
            // current permissions and exact accepted Call.
            if let arkret_models_collaboration::call_invitation::CallMediaJoinContext::Voluntary(intent)=&request.join_context {
                if intent.expires_at<=arkret_canonical::Timestamp::now() {return Ok(false)};
                let consumed=sql_query("INSERT INTO call_voluntary_join_nonces(subject_actor_id,subject_endpoint,nonce,expires_at) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING")
                    .bind::<Jsonb,_>(serde_json::to_value(&request.actor_id).map_err(PersistenceError::database)?)
                    .bind::<Jsonb,_>(serde_json::to_value(&request.endpoint).map_err(PersistenceError::database)?).bind::<Text,_>(&intent.nonce)
                    .bind::<Timestamptz,_>(intent.expires_at).execute(&mut *conn).await?;
                if consumed!=1 {return Ok(false)};
            }
            Ok(true)
        }).await.map_err(PgTransactionError::into_persistence)
    }

    async fn live_call_leases(
        &self,
        issuer: &str,
        actor: &arkret_wire::ActorId,
        endpoint: &arkret_wire::EndpointId,
        expires: arkret_canonical::Timestamp,
        scope: Option<(&[String], &arkret_models_identity::SessionGrantScope)>,
    ) -> PersistenceResult<Vec<arkret_models_collaboration::SignalStreamFrame>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            Ok(Box::pin(crate::call_state_current_states::lease::read(
                conn, issuer, actor, endpoint, expires, scope,
            ))
            .await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn record_call_lease(
        &self,
        frame: &arkret_models_collaboration::SignalStreamFrame,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            Ok(
                crate::call_state_current_states::lease::record_handoff_in_connection(conn, frame)
                    .await?,
            )
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn call_current_cut(
        &self,
        realm: &arkret_wire::RealmId,
        call: &arkret_wire::CallId,
        actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<Option<coland_storage::CallCurrentCut>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            crate::call_state_current_states::read_in_connection(conn, realm, call, actor)
                .await
                .map_err(Into::into)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn check_livekit_admission(
        &self,
        cluster: Option<(&str, &str)>,
        room: &str,
        identity: &str,
        media: &arkret_models_collaboration::call_invitation::CallInvitationMedia,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<Vec<String>>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            // Use one MVCC snapshot. The media gate also takes FOR SHARE
            // on policy rows, which PostgreSQL forbids in READ ONLY mode.
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *conn)
                .await?;
            crate::call_state_current_states::livekit_admission_in_connection(
                conn, cluster, room, identity, media, issuer,
            )
            .await
            .map_err(Into::into)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn claim_livekit_stops(
        &self,
        governor: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Vec<coland_storage::VerifiedLiveKitStop>> {
        let mut conn = pg_conn(&self.pool).await?;
        let rows = sql_query(
            "WITH due AS (SELECT i.event_id FROM call_media_stop_intents i
                JOIN realm_authorities a ON a.realm_id=i.realm_id
                WHERE a.service_id=$1 AND i.executed_at IS NULL AND i.next_attempt_at<=now()
                ORDER BY i.next_attempt_at, i.event_id LIMIT 8 FOR UPDATE OF i SKIP LOCKED)
             UPDATE call_media_stop_intents i SET next_attempt_at=now()+interval '30 seconds'
               FROM due WHERE i.event_id=due.event_id RETURNING i.intent AS payload",
        )
        .bind::<Text, _>(governor.as_str())
        .load::<crate::JsonPayloadRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        rows.into_iter()
            .map(|row| serde_json::from_value(row.payload).map_err(PersistenceError::database))
            .collect()
    }

    async fn confirm_livekit_stop(
        &self,
        governor: &arkret_wire::DidCoreId,
        event: &arkret_wire::EventId,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool).await?;
        sql_query(
            "UPDATE call_media_stop_intents i SET executed_at=now()
                   FROM realm_authorities a WHERE i.realm_id=a.realm_id AND a.service_id=$1
                   AND i.event_id=$2 AND i.executed_at IS NULL",
        )
        .bind::<Text, _>(governor.as_str())
        .bind::<Text, _>(event.as_str())
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        Ok(())
    }

    async fn realm_media_service_current(
        &self,
        realm: &arkret_wire::RealmId,
    ) -> PersistenceResult<
        Option<arkret_models_kernel::events_payloads::realm::RealmMediaServiceValue>,
    > {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        crate::call_state_current_states::media_in_connection(&mut conn, realm).await
    }

    async fn store_blob_presign_grant(
        &self,
        digest: &[u8; 32],
        grant: &coland_storage::BlobPresignGrant,
        purge_after: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        blob_presign::store(&self.pool, digest, grant, purge_after).await
    }

    async fn blob_presign_grant(
        &self,
        digest: &[u8; 32],
    ) -> PersistenceResult<Option<coland_storage::BlobPresignGrant>> {
        blob_presign::lookup(&self.pool, digest).await
    }

    async fn check_blob_presign(
        &self,
        station: &arkret_wire::DidCoreId,
        reference: &arkret_wire::BlobRef,
        blob: &coland_storage::BlobRecord,
        nonce: Option<&str>,
    ) -> PersistenceResult<Option<coland_storage::BlobPresignDenial>> {
        blob_presign::check(&self.pool, station, reference, blob, nonce).await
    }

    async fn acquire_mimi_public_blob_delivery(
        &self,
        station: &arkret_wire::DidCoreId,
        provider: &arkret_wire::DidCoreId,
        room: &arkret_wire::MimiRoomUri,
        strand: &arkret_wire::StrandId,
        reference: &arkret_wire::BlobRef,
    ) -> PersistenceResult<(
        coland_storage::BlobRecord,
        Box<dyn coland_storage::AccountContentDeliveryGuard>,
    )> {
        mimi_blob_delivery::acquire(&self.pool, station, provider, room, strand, reference).await
    }

    async fn acquire_committed_content_delivery(
        &self,
        account: &arkret_wire::AccountId,
        station: &arkret_wire::DidCoreId,
        input: &coland_storage::AccountContentDeliveryInput,
    ) -> PersistenceResult<Option<Box<dyn coland_storage::AccountContentDeliveryGuard>>> {
        crate::account_content_delivery::acquire(&self.pool, account, station, input).await
    }

    async fn acquire_realm_actor_content_delivery(
        &self,
        actor: &arkret_wire::ActorId,
        station: &arkret_wire::DidCoreId,
        input: &coland_storage::AccountContentDeliveryInput,
    ) -> PersistenceResult<Option<Box<dyn coland_storage::AccountContentDeliveryGuard>>> {
        let endpoint = input.applet_endpoint.as_ref().ok_or_else(|| {
            PersistenceError::Conflict(
                "capability_denied: native delivery endpoint is required".into(),
            )
        })?;
        crate::applet_content_delivery::acquire(&self.pool, actor, station, endpoint, input).await
    }

    async fn acquire_native_message_reply_preparation(
        &self,
        request: coland_storage::NativeMessageReplyPreparation<'_>,
    ) -> PersistenceResult<Box<dyn coland_storage::AccountContentDeliveryGuard>> {
        crate::account_content_delivery::acquire_native_message_reply_preparation(
            &self.pool, request,
        )
        .await
    }

    async fn has_accepted_call_creation(
        &self,
        realm: &arkret_wire::RealmId,
        call: &arkret_wire::CallId,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool).await?;
        Ok(
            crate::call_state_current_states::scope::accepted_creation(&mut conn, realm, call)
                .await?
                .is_some(),
        )
    }

    async fn realm_asset_privacy_policy_current(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<arkret_wire::CurrentState>> {
        crate::realm_bootstrap_current_states::read_asset_privacy_policy_current(
            &self.pool, realm_id,
        )
        .await
    }

    async fn protected_blob_access(
        &self,
        scope: &arkret_wire::ScopeRef,
        actor: &arkret_wire::ActorId,
        endpoint: &arkret_wire::EndpointId,
        reference: Option<&arkret_wire::BlobRef>,
        upload_encrypted: Option<bool>,
    ) -> PersistenceResult<Option<bool>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(conn)
                .await?;
            Ok(Box::pin(crate::blobs::protected_access(
                conn,
                scope,
                actor,
                endpoint,
                reference,
                upload_encrypted,
            ))
            .await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn media_service_anchor_for_account(
        &self,
        realm_id: &arkret_wire::RealmId,
        account: &arkret_wire::AccountId,
        issuer: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<coland_storage::MediaServiceAnchorRead> {
        crate::self_current_reads::media_service_anchor_for_account(
            &self.pool, realm_id, account, issuer,
        )
        .await
    }
}
