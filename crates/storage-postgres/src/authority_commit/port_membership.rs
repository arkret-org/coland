use super::*;

#[async_trait]
impl MembershipPort for PgAuthorityCommitStore {
    async fn accepted_join_generation(
        &self,
        realm_id: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<Option<arkret_wire::EventId>> {
        #[derive(QueryableByName)]
        struct Generation {
            #[diesel(sql_type = Jsonb)]
            event_id: Value,
        }
        // Use the same typed member/Commit cut as verify_controller_generation.
        // Snapshot-only members without the original cannot prove an Event id.
        let mut conn = pg_conn(&self.pool).await?;
        let row = sql_query(
            "SELECT e.envelope->'event_id' AS event_id
             FROM member_state_current_states m
             JOIN stream_commits c ON c.commit_id=m.current_commit_id
             JOIN canonical_events e ON e.pk=c.event_pk
             WHERE m.realm_id=$1 AND m.member_id=$2 AND m.membership='join'
               AND member_join_eligible(m.realm_id,m.member_id,m.current_commit_id)
               AND c.realm_id=m.realm_id AND c.stream_position=m.current_stream_position
               AND c.stream_ref->>'kind'='realm' AND c.stream_ref->>'realm_id'=m.realm_id
               AND e.realm_id=m.realm_id AND e.state='committed' AND e.envelope->'event_id'=c.commit_json->'event_id'",
        )
        .bind::<Text, _>(realm_id.as_str())
        .bind::<Text, _>(actor.to_string())
        .get_result::<Generation>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        row.map(|row| serde_json::from_value(row.event_id).map_err(PersistenceError::database))
            .transpose()
    }

    async fn local_current_member_joined(
        &self,
        realm_id: &arkret_wire::RealmId,
        member: &arkret_wire::ActorId,
        service_id: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<bool> {
        let mut conn = crate::pg_db(&self.pool);
        let row = sql_query(
            "SELECT EXISTS (\
                SELECT 1 FROM realm_authorities a \
                JOIN member_state_current_states m ON m.realm_id = a.realm_id \
                JOIN stream_commits c ON c.commit_id = m.current_commit_id \
                WHERE a.realm_id = $1 AND a.service_id = $2 \
                  AND m.member_id = $3 AND m.membership = 'join' \
                  AND c.realm_id = m.realm_id \
                  AND c.stream_position = m.current_stream_position \
                  AND c.stream_ref->>'kind' = 'realm' \
                  AND c.stream_ref->>'realm_id' = m.realm_id\
             ) AS present",
        )
        .bind::<Text, _>(realm_id.as_str())
        .bind::<Text, _>(service_id.as_str())
        .bind::<Text, _>(member.to_string())
        .get_result::<PresenceRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
        Ok(row.present)
    }

    async fn accepted_current_member_joined(
        &self,
        realm_id: &arkret_wire::RealmId,
        member: &arkret_wire::ActorId,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool).await?;
        accepted_current_member_joined_in_connection(&mut conn, realm_id, member).await
    }

    async fn accepted_ordinary_realm(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool).await?;
        Ok(
            accepted_ordinary_realm_purpose_in_connection(&mut conn, realm_id)
                .await?
                .is_some(),
        )
    }

    async fn accepted_realm_roster(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<coland_storage::AcceptedRealmRoster>> {
        let mut conn = pg_conn(&self.pool).await?;
        accepted_realm_roster_in_connection(&mut conn, realm_id).await
    }

    async fn accepted_effective_agent_member_joined(
        &self,
        realm_id: &arkret_wire::RealmId,
        agent: &arkret_wire::ActorId,
        controller: &arkret_wire::AccountId,
    ) -> PersistenceResult<bool> {
        let mut conn = crate::pg_db(&self.pool);
        let controller_actor = arkret_wire::ActorId::account(controller.clone());
        let controller_value =
            serde_json::to_value(controller).map_err(PersistenceError::database)?;
        let row = sql_query(
            "SELECT EXISTS (\
               SELECT 1 FROM member_state_current_states agent_member \
               JOIN stream_commits agent_commit \
                 ON agent_commit.commit_id=agent_member.current_commit_id \
                AND agent_commit.realm_id=agent_member.realm_id \
                AND agent_commit.stream_position=agent_member.current_stream_position \
                AND agent_commit.stream_ref->>'kind'='realm' \
               JOIN canonical_events agent_event ON agent_event.pk=agent_commit.event_pk \
               JOIN member_state_current_states controller_member \
                 ON controller_member.realm_id=agent_member.realm_id \
               JOIN stream_commits controller_commit \
                 ON controller_commit.commit_id=controller_member.current_commit_id \
                AND controller_commit.realm_id=controller_member.realm_id \
                AND controller_commit.stream_position=controller_member.current_stream_position \
                AND controller_commit.stream_ref->>'kind'='realm' \
               JOIN canonical_events controller_event ON controller_event.pk=controller_commit.event_pk \
               WHERE agent_member.realm_id=$1 AND agent_member.member_id=$2 \
                 AND agent_member.membership='join' \
                 AND controller_member.member_id=$3 AND controller_member.membership='join' \
                 AND agent_event.envelope->'payload'->'agent_controller_binding'->'controller_account_id'=$4 \
                 AND agent_event.envelope->'payload'->'agent_controller_binding'->>'controller_membership_generation_event_id' \
                     =controller_event.envelope->>'event_id' \
                 AND agent_event.kind='ak.member.state' \
             ) AS present",
        )
        .bind::<Text, _>(realm_id.as_str())
        .bind::<Text, _>(agent.to_string())
        .bind::<Text, _>(controller_actor.to_string())
        .bind::<Jsonb, _>(controller_value)
        .get_result::<PresenceRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
        Ok(row.present)
    }

    async fn accepted_realm_reader(
        &self,
        realm_id: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(&mut *conn)
                .await?;
            Ok(accepted_realm_reader_in_connection(conn, realm_id, actor).await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn accepted_plaintext_visible_services(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<
        Option<
            Vec<arkret_models_kernel::governance::plaintext_visibility::PlaintextVisibleService>,
        >,
    > {
        #[derive(QueryableByName)]
        struct ValueRow {
            #[diesel(sql_type = Jsonb)]
            value: Value,
        }
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT b.value->'plaintext_visible_services' AS value FROM realm_bootstrap_current_states b \
             WHERE b.realm_id = $1 AND b.state_family = 'realm_settings' \
               AND (EXISTS (SELECT 1 FROM stream_commits c \
                            WHERE c.commit_id = b.current_commit_id \
                              AND c.realm_id = b.realm_id \
                              AND c.stream_position = b.current_stream_position \
                              AND c.stream_ref->>'kind' = 'realm' \
                              AND c.stream_ref->>'realm_id' = b.realm_id) \
                    OR EXISTS (SELECT 1 FROM replica_stream_anchors a \
                               WHERE a.realm_id = b.realm_id AND a.stream_key = $2 \
                                 AND a.anchor_stream_position >= b.current_stream_position))",
        )
        .bind::<Text, _>(realm_id.as_str())
        .bind::<Text, _>(stream_key(&arkret_wire::StreamRef::Realm {
            realm_id: realm_id.clone(),
        })?)
        .get_result::<ValueRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(|row| decode_json(row.value, "Realm plaintext-visible services"))
        .transpose()
    }

    async fn signal_scope_admission(
        &self,
        query: coland_storage::SignalScopeAuthorityQuery<'_>,
    ) -> PersistenceResult<coland_storage::SignalScopeDecision> {
        crate::signal_scope_authority::read(&self.pool, query).await
    }

    async fn signal_recipient_sidecars(
        &self,
        actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<Vec<arkret_wire::RealmId>> {
        crate::signal_scope_authority::private::streams(&self.pool, actor).await
    }

    async fn sidecar_private_realm_id(
        &self,
        scope: &arkret_wire::ScopeRef,
    ) -> PersistenceResult<Option<arkret_wire::RealmId>> {
        let mut conn = pg_conn(&self.pool).await?;
        crate::sidecar_authority_cut::private_id(&mut conn, scope).await
    }

    async fn signal_recipient_realms(
        &self,
        actor: &arkret_wire::ActorId,
    ) -> PersistenceResult<Vec<arkret_wire::RealmId>> {
        crate::signal_scope_authority::recipient_realms(&self.pool, actor).await
    }

    async fn device_directory_shared_realm(
        &self,
        requester: &arkret_wire::ActorId,
        target: &arkret_wire::ActorId,
    ) -> PersistenceResult<Option<arkret_wire::RealmId>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(&mut *conn)
                .await?;
            crate::realm_reads::device_directory_shared_realm_in_connection(conn, requester, target)
                .await
                .map_err(Into::into)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn accepted_realm_link_snapshot(
        &self,
        realm: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
        station: &arkret_wire::DidCoreId,
        direction: arkret_models_kernel::governance::realm_governance::RealmLinkDirection,
        allow: Option<&[String]>,
        frozen: Option<&[arkret_wire::StreamCommitId]>,
    ) -> PersistenceResult<
        Option<(
            arkret_models_kernel::governance::realm_governance::RealmLinkList,
            Vec<arkret_wire::StreamCommitId>,
        )>,
    > {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *conn)
                .await?;
            if !accepted_realm_reader_in_connection(conn, realm, actor).await? {
                return Ok(None);
            }
            crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm).await?;
            Ok(
                crate::object_projection_reads::realm_link_list_in_connection(
                    conn, realm, actor, station, direction, allow, frozen,
                )
                .await?
                .map(|(list, sources)| {
                    (
                        list,
                        sources
                            .into_iter()
                            .map(|full| full.commit.commit_id)
                            .collect(),
                    )
                }),
            )
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn accepted_realm_organization_read(
        &self,
        realm: &arkret_wire::RealmId,
        caller: &arkret_wire::ActorId,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<
        Option<
            arkret_models_kernel::governance::realm_governance::RealmOrganizationRelationshipList,
        >,
    > {
        crate::object_projection_reads::realm_organization_read(&self.pool, realm, caller, at).await
    }

    async fn authorized_plaintext_search(
        &self,
        realm: &arkret_wire::RealmId,
        actor: &arkret_wire::ActorId,
        station_service_id: &arkret_wire::DidCoreId,
        request: &arkret_models_collaboration::objects::queries::SearchRequestBody,
        evaluation_time: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<arkret_models_collaboration::objects::queries::SearchResponseBody>>
    {
        crate::realm_search::execute(
            &self.pool,
            realm,
            actor,
            station_service_id,
            request,
            evaluation_time,
        )
        .await
    }
}
