use super::*;

#[async_trait]
impl ActorControlPort for PgAuthorityCommitStore {
    async fn applet_revoke_inventory(
        &self,
        selector: &coland_storage::AppletWidgetInstallSelector,
        service: &arkret_wire::DidCoreId,
        mode: arkret_wire::AppletRevokeMode,
    ) -> PersistenceResult<coland_storage::AppletRevokeInventory> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_actor_creation::revoke_inventory(conn, selector, service, mode).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn applet_realm_actor_creations(
        &self,
        realm: &arkret_wire::RealmId,
        applet: &arkret_wire::AppletId,
        service: Option<&arkret_wire::DidCoreId>,
    ) -> PersistenceResult<Vec<arkret_wire::CommittedEventFullView>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_actor_creation::inventory(conn, realm, applet, service).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn realm_actor_creation_replay(
        &self,
        event: &arkret_wire::Event,
        digest: &arkret_wire::Hash,
        governor: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<arkret_wire::AuthoritySubmitResponseBody>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_actor_creation::replay(conn, event, digest, governor).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn admit_realm_actor_creation(
        &self,
        transaction: &AuthorityCommitTransaction,
        producer: &coland_storage::AppletEventProducerGuard,
        successor: Option<&arkret_identity::W3cDidDocument>,
        prepared: Option<&coland_storage::EventApprovalCommit>,
        digest: &arkret_wire::Hash,
    ) -> PersistenceResult<arkret_wire::AuthoritySubmitResponseBody> {
        transaction.validate().map_err(invalid)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            let result = crate::realm_actor_creation::admit(
                conn,
                transaction,
                producer,
                successor,
                prepared,
                digest,
            )
            .await?;
            if let Some(cursor) = &producer.replay {
                if result.is_some() {
                    crate::applets::checkpoint(conn, cursor, &coland_storage::AppletReplayDecision::Accepted, false).await?;
                } else {
                    // Even terminal expiry may mutate configuration. Fence the worker before commit.
                    let locked = sql_query("SELECT EXISTS (SELECT 1 FROM applet_transactions
                        WHERE worker_token = $1 AND jsonb_array_length(progress) = $2 FOR UPDATE) AS present")
                        .bind::<Text,_>(&cursor.token).bind::<diesel::sql_types::Integer,_>(cursor.offset)
                        .get_result::<PresenceRow>(&mut *conn).await?;
                    if !locked.present {
                        return Err(PersistenceError::Conflict("failed_precondition: stale Applet worker".into()).into());
                    }
                }
            }
            Ok(result)
        })
        .await
        .map_err(PgTransactionError::into_persistence)?
        // Commit the terminal configuration before reporting expiry to direct callers.
        .ok_or_else(|| {
            PersistenceError::Conflict("failed_precondition: Realm actor candidate expired".into())
        })
    }

    async fn agent_owner_direct_scope(
        &self,
        realm: &arkret_wire::RealmId,
        agent: &arkret_wire::AccountId,
        controller: &arkret_wire::AccountId,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool).await?;
        crate::agent_interaction_current_states::owner_direct_in_connection(
            &mut conn, realm, agent, controller,
        )
        .await
    }

    async fn current_agent_result(
        &self,
        realm_id: &arkret_wire::RealmId,
        selector: &arkret_wire::CurrentSelector,
    ) -> PersistenceResult<Option<arkret_wire::CurrentState>> {
        crate::agent_current_states::read_agent_current_state(&self.pool, realm_id, selector).await
    }
}
