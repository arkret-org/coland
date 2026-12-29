use diesel::{BoolExpressionMethods, ExpressionMethods, QueryDsl, SelectableHelper};
use diesel_async::AsyncConnection;

use super::{
    AgentParticipationStore, AgentPrincipalRecord, AgentPrincipalRow, AgentRuntimeEnqueueOutcome,
    AgentRuntimeMessageRecord, AgentStore, BigInt, Bool, EnqueueAgentRuntimeMessage, Jsonb,
    OptionalExtension, PersistenceError, PersistenceResult, PgPool, PgTransactionError,
    QueryableByName, RunQueryDsl, Text, Timestamptz, Uuid, Value, async_trait, pg_conn, sql_query,
    sql_types,
};
use crate::schema::agent_principals;

#[derive(QueryableByName)]
struct AgentRuntimeMessageRow {
    #[diesel(sql_type = sql_types::Uuid)]
    message_id: Uuid,
    #[diesel(sql_type = Text)]
    request_key: String,
    #[diesel(sql_type = Text)]
    request_digest: String,
    #[diesel(sql_type = Text)]
    agent_id: String,
    #[diesel(sql_type = Text)]
    verification_method: String,
    #[diesel(sql_type = Text)]
    authorized_event_ref: String,
    #[diesel(sql_type = Jsonb)]
    content: Value,
    #[diesel(sql_type = Timestamptz)]
    enqueued_at: arkret_canonical::Timestamp,
}

impl From<AgentRuntimeMessageRow> for AgentRuntimeMessageRecord {
    fn from(row: AgentRuntimeMessageRow) -> Self {
        Self {
            message_id: row.message_id,
            request_key: row.request_key,
            request_digest: row.request_digest,
            agent_id: row.agent_id,
            verification_method: row.verification_method,
            authorized_event_ref: row.authorized_event_ref,
            content: row.content,
            enqueued_at: row.enqueued_at,
        }
    }
}
#[derive(QueryableByName)]
struct AgentParticipationRow {
    #[diesel(sql_type = Text)]
    agent_id: String,
    #[diesel(sql_type = Text)]
    scope_kind: String,
    #[diesel(sql_type = Text)]
    scope_key: String,
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = Jsonb)]
    scope: Value,
    #[diesel(sql_type = BigInt)]
    version: i64,
    #[diesel(sql_type = Bool)]
    message_creation_allowed: bool,
    #[diesel(sql_type = Bool)]
    reaction_addition_allowed: bool,
    #[diesel(sql_type = Bool)]
    reaction_removal_allowed: bool,
    #[diesel(sql_type = Bool)]
    third_party_mention_delivery_allowed: bool,
    #[diesel(sql_type = Bool)]
    acting_on_behalf_allowed: bool,
}
impl From<AgentParticipationRow> for Value {
    fn from(row: AgentParticipationRow) -> Self {
        serde_json::json!({
            "agent_id": row.agent_id,
            "scope_kind": row.scope_kind,
            "scope_key": row.scope_key,
            "realm_id": row.realm_id,
            "scope": row.scope,
            "version": row.version,
            "message_creation_allowed": row.message_creation_allowed,
            "reaction_addition_allowed": row.reaction_addition_allowed,
            "reaction_removal_allowed": row.reaction_removal_allowed,
            "third_party_mention_delivery_allowed": row.third_party_mention_delivery_allowed,
            "acting_on_behalf_allowed": row.acting_on_behalf_allowed,
        })
    }
}
#[derive(QueryableByName)]
struct ParticipationVersionRow {
    #[diesel(sql_type = BigInt)]
    version: i64,
}

pub struct PgAgentParticipationStore {
    pub pool: PgPool,
}
#[async_trait]
impl AgentParticipationStore for PgAgentParticipationStore {
    async fn compare_and_swap_selection(
        &self,
        record: Value,
        expected_version: u64,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        let get_str = |key: &str| -> PersistenceResult<String> {
            record
                .get(key)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| {
                    PersistenceError::Internal(format!("agent participation record missing {key}"))
                })
        };
        let get_bool = |key: &str| -> PersistenceResult<bool> {
            record.get(key).and_then(Value::as_bool).ok_or_else(|| {
                PersistenceError::SchemaViolation(format!(
                    "agent participation record missing boolean {key}"
                ))
            })
        };
        let bits = arkret_models_kernel::governance::agent_participation::ParticipationBits {
            message_creation_allowed: get_bool("message_creation_allowed")?,
            reaction_addition_allowed: get_bool("reaction_addition_allowed")?,
            reaction_removal_allowed: get_bool("reaction_removal_allowed")?,
            third_party_mention_delivery_allowed: get_bool("third_party_mention_delivery_allowed")?,
            acting_on_behalf_allowed: get_bool("acting_on_behalf_allowed")?,
        };
        let accepted_version = expected_version.checked_add(1).ok_or_else(|| {
            PersistenceError::Internal("agent participation version overflow".to_owned())
        })?;
        let accepted_version = i64::try_from(accepted_version).map_err(|_| {
            PersistenceError::Internal(
                "agent participation version exceeds storage range".to_owned(),
            )
        })?;
        let expected_version = i64::try_from(expected_version).map_err(|_| {
            PersistenceError::Internal(
                "agent participation version exceeds storage range".to_owned(),
            )
        })?;
        if record.get("version").and_then(Value::as_i64) != Some(accepted_version) {
            return Err(PersistenceError::Internal(
                "agent participation record has invalid next version".to_owned(),
            ));
        }
        let agent_id = get_str("agent_id")?;
        let scope_kind = get_str("scope_kind")?;
        let scope_key = get_str("scope_key")?;
        let realm_id = get_str("realm_id")?;
        let scope = record.get("scope").cloned().unwrap_or(Value::Null);
        (*conn).transaction::<bool, PgTransactionError, _>(async move |conn| {
            crate::agent_participation_admission::lock_selection(conn, &agent_id, false).await?;
            let present = sql_query("SELECT version FROM agent_participation WHERE agent_id=$1 AND scope_key=$2")
                .bind::<Text,_>(&agent_id).bind::<Text,_>(&scope_key)
                .get_result::<ParticipationVersionRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
            if present.map(|row| row.version).unwrap_or(0) != expected_version { return Ok(false); }
            crate::realm_identity::ensure_realm_pk(conn, &realm_id).await?;
        sql_query(
            "INSERT INTO agent_participation \
             (id, agent_id, scope_kind, scope_key, realm_id, scope, version, message_creation_allowed, \
               reaction_addition_allowed, reaction_removal_allowed, third_party_mention_delivery_allowed, acting_on_behalf_allowed, updated_at) \
             SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NOW() WHERE $13=0 OR EXISTS(SELECT 1 FROM agent_participation WHERE agent_id=$2 AND scope_key=$4 AND version=$13) \
             ON CONFLICT (agent_id, scope_key) DO UPDATE SET \
             scope_kind = EXCLUDED.scope_kind, realm_id = EXCLUDED.realm_id, \
             scope = EXCLUDED.scope, version = EXCLUDED.version, \
             message_creation_allowed = EXCLUDED.message_creation_allowed, reaction_addition_allowed = EXCLUDED.reaction_addition_allowed, \
             reaction_removal_allowed = EXCLUDED.reaction_removal_allowed, \
             third_party_mention_delivery_allowed = EXCLUDED.third_party_mention_delivery_allowed, \
             acting_on_behalf_allowed = EXCLUDED.acting_on_behalf_allowed, updated_at = NOW() \
             WHERE agent_participation.version = $13",
        )
        .bind::<diesel::sql_types::Uuid, _>(uuid::Uuid::now_v7())
        .bind::<Text, _>(&agent_id)
        .bind::<Text, _>(&scope_kind)
        .bind::<Text, _>(&scope_key)
        .bind::<Text, _>(&realm_id)
        .bind::<Jsonb, _>(&scope)
        .bind::<BigInt, _>(accepted_version)
        .bind::<Bool, _>(bits.message_creation_allowed)
        .bind::<Bool, _>(bits.reaction_addition_allowed)
        .bind::<Bool, _>(bits.reaction_removal_allowed)
        .bind::<Bool, _>(bits.third_party_mention_delivery_allowed)
        .bind::<Bool, _>(bits.acting_on_behalf_allowed)
        .bind::<BigInt, _>(expected_version)
        .execute(&mut *conn)
        .await
        .map(|affected| affected == 1)
        .map_err(PersistenceError::database).map_err(Into::into)
        }).await.map_err(PgTransactionError::into_persistence)
    }

    async fn list_selections(&self, agent_id: &str) -> PersistenceResult<Vec<Value>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT agent_id, scope_kind, scope_key, realm_id, scope, version, message_creation_allowed, \
             reaction_addition_allowed, reaction_removal_allowed, third_party_mention_delivery_allowed, acting_on_behalf_allowed \
             FROM agent_participation \
             WHERE agent_id = $1 ORDER BY scope_key",
        )
        .bind::<Text, _>(agent_id)
        .load::<AgentParticipationRow>(&mut conn)
        .await
        .map(|rows| rows.into_iter().map(Value::from).collect())
        .map_err(PersistenceError::database)
    }

    async fn ceilings_for_scope_keys(
        &self,
        scope_keys: &[String],
    ) -> PersistenceResult<Vec<Value>> {
        if scope_keys.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let mut rows = Vec::with_capacity(scope_keys.len());
            for scope in scope_keys {
                let locator = scope
                    .split_once(':')
                    .ok_or_else(|| {
                        PersistenceError::SchemaViolation("invalid participation scope key".into())
                    })?
                    .1;
                let realm = locator.split(":ak:strand:").next().unwrap_or(locator);
                let component =
                    crate::agent_participation_admission::governance_component(conn, realm, scope)
                        .await?;
                let mut value = serde_json::to_value(component.unwrap_or(
                    arkret_models_kernel::governance::agent_participation::ParticipationBits::ALL,
                ))
                .map_err(PersistenceError::database)?;
                value
                    .as_object_mut()
                    .expect("typed participation bits serialize to an object")
                    .insert("scope_key".into(), Value::String(scope.clone()));
                rows.push(value);
            }
            Ok(rows)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
}
pub struct PgAgentStore {
    pub pool: PgPool,
}

#[derive(QueryableByName)]
struct PrivateControllerSource {
    #[diesel(sql_type = Text)]
    principal_control_realm_id: String,
}

/// A full controller Account is recovered from the actual immutable accepted
/// provision. The principal-only projection and nullable Account PK do not
/// author this binding, and no private Agent row lock is acquired here.
async fn accepted_controller_account(
    conn: &mut super::AsyncPgConnection,
    agent_id: &str,
    agent_pcr: &str,
) -> PersistenceResult<arkret_wire::AccountId> {
    let pcr =
        arkret_wire::RealmId::new(agent_pcr.to_owned()).map_err(PersistenceError::database)?;
    let (_, provision, reference) =
        crate::agent_provisioning::declared_agent_provision_snapshot_in_connection(conn, &pcr)
            .await
            .map_err(PgTransactionError::into_persistence)?
            .ok_or_else(|| {
                PersistenceError::Conflict(
                    "failed_precondition: accepted Agent provision is unavailable".into(),
                )
            })?;
    let accepted =
        crate::committed_disclosure::accepted_full_event_in_connection(conn, &reference.event_id)
            .await?
            .ok_or_else(|| {
                PersistenceError::Conflict(
                    "failed_precondition: accepted Agent provision envelope is unavailable".into(),
                )
            })?;
    provision
        .validate_envelope(&accepted.event)
        .map_err(PersistenceError::database)?;
    let account = accepted.event.actor_id.as_account_id().ok_or_else(|| {
        PersistenceError::SchemaViolation("accepted Agent controller is not an Account".into())
    })?;
    if provision.agent_id.as_str() != agent_id
        || provision.controller_principal_id != account.principal_id
        || provision.principal_control_realm_id != pcr
    {
        return Err(PersistenceError::SchemaViolation(
            "accepted Agent private owner binding differs".into(),
        ));
    }
    Ok(account.clone())
}

pub(crate) async fn private_controller_account(
    conn: &mut super::AsyncPgConnection,
    agent_id: &str,
) -> PersistenceResult<Option<arkret_wire::AccountId>> {
    let row = sql_query("SELECT principal_control_realm_id FROM agent_principals WHERE id=$1")
        .bind::<Text, _>(agent_id)
        .get_result::<PrivateControllerSource>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
    if let Some(row) = row {
        accepted_controller_account(conn, agent_id, &row.principal_control_realm_id)
            .await
            .map(Some)
    } else {
        Ok(None)
    }
}

fn minimize_controller_private_state(principal: &mut AgentPrincipalRecord) {
    principal.requested_scope = None;
    principal.provision_event_refs = None;
}

async fn write_agent_principal(
    conn: &mut super::AsyncPgConnection,
    principal: AgentPrincipalRecord,
    owner: &arkret_wire::AccountId,
) -> PersistenceResult<()> {
    if principal.controller_principal_id != owner.principal_id.as_str() {
        return Err(PersistenceError::SchemaViolation(
            "Agent row differs from its accepted controller".into(),
        ));
    }
    if let Some(pk) = principal.controller_account_pk {
        #[derive(QueryableByName)]
        struct AccountBinding {
            #[diesel(sql_type=BigInt)]
            pk: i64,
        }
        let binding = sql_query("SELECT pk FROM accounts WHERE principal_id=$1 AND station_id=$2")
            .bind::<Text, _>(owner.principal_id.as_str())
            .bind::<Text, _>(owner.station_id.as_str())
            .get_result::<AccountBinding>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
        if !binding.is_some_and(|binding| binding.pk == pk.get()) {
            return Err(PersistenceError::SchemaViolation(
                "Agent local Account PK differs from its full accepted controller".into(),
            ));
        }
    }
    let principal = AgentPrincipalRow::try_from(principal)?;
    let agent_id = principal.id.clone();
    let upsert = diesel::insert_into(agent_principals::table)
        .values(&principal)
        .on_conflict(agent_principals::id)
        .do_update()
        .set(&principal);
    let affected = diesel::query_dsl::methods::FilterDsl::filter(
        upsert,
        agent_principals::controller_principal_id
            .eq(&principal.controller_principal_id)
            .and(
                agent_principals::principal_control_realm_id
                    .eq(&principal.principal_control_realm_id),
            ),
    )
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if affected == 1 {
        Ok(())
    } else {
        Err(PersistenceError::Conflict(format!(
            "Agent `{agent_id}` controller/PCR authorization binding is immutable"
        )))
    }
}

async fn persist_agent_principal(
    pool: &PgPool,
    mut principal: AgentPrincipalRecord,
    accepted_projection: bool,
) -> PersistenceResult<()> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        let owner =
            accepted_controller_account(conn, &principal.id, &principal.principal_control_realm_id)
                .await?;
        if owner.principal_id.as_str() != principal.controller_principal_id {
            return Err(PersistenceError::SchemaViolation(
                "Agent projection controller differs from accepted provision".into(),
            )
            .into());
        }
        if accepted_projection {
            if !crate::pcr_private_authority::is_active_human_account(conn, &owner).await? {
                minimize_controller_private_state(&mut principal);
            }
        } else {
            crate::pcr_private_authority::require_active_account_owner(conn, &owner).await?;
        }
        write_agent_principal(conn, principal, &owner)
            .await
            .map_err(Into::into)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

#[async_trait]
impl AgentStore for PgAgentStore {
    /// Resolve participants for the submitted candidate before current-account checks.
    async fn management_approval_accounts(
        &self,
        event: &arkret_wire::Event,
        signatures: &[arkret_wire::ApprovalSignature],
    ) -> coland_storage::PersistenceResult<Vec<arkret_wire::AccountId>> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            Ok(crate::agent_management_review::approval_accounts(conn, event, signatures).await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
    /// Match the authenticated actor and exact votes against a committed candidate.
    async fn accepted_management_votes(
        &self,
        event: &arkret_wire::Event,
        signatures: &[arkret_wire::ApprovalSignature],
        actor: &arkret_wire::ActorId,
    ) -> coland_storage::PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            Ok(crate::agent_management_review::accepted_management_votes(
                conn, event, signatures, actor,
            )
            .await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
    async fn put(&self, principal: AgentPrincipalRecord) -> PersistenceResult<()> {
        persist_agent_principal(&self.pool, principal, false).await
    }

    async fn put_accepted_projection(
        &self,
        principal: AgentPrincipalRecord,
    ) -> PersistenceResult<()> {
        persist_agent_principal(&self.pool, principal, true).await
    }

    async fn put_agent_provision(
        &self,
        principal: AgentPrincipalRecord,
        primary: &coland_storage::IdempotencyRecord,
    ) -> PersistenceResult<coland_storage::IdempotencyRecord> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            finish_provision_in_connection(conn, principal, primary).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn controller_account(
        &self,
        agent_id: &str,
    ) -> PersistenceResult<Option<arkret_wire::AccountId>> {
        let mut conn = pg_conn(&self.pool).await?;
        // Read-only accepted provenance. Terminal status does not rewrite the
        // controller of an already accepted independent Agent.
        private_controller_account(&mut conn, agent_id).await
    }

    async fn get(&self, agent_id: &str) -> PersistenceResult<Option<AgentPrincipalRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        let record = agent_principals::table
            .find(agent_id)
            .select(AgentPrincipalRow::as_select())
            .first::<AgentPrincipalRow>(&mut conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
        record.map(TryInto::try_into).transpose()
    }

    async fn page_for_controller(
        &self,
        controller_principal_id: &str,
        created_through: arkret_canonical::Timestamp,
        after: Option<(arkret_canonical::Timestamp, &str)>,
        limit: u16,
    ) -> PersistenceResult<Vec<AgentPrincipalRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        let mut query = agent_principals::table
            .filter(agent_principals::controller_principal_id.eq(controller_principal_id))
            .filter(agent_principals::created_at.le(created_through))
            .filter(diesel::dsl::sql::<Bool>(
                "COALESCE(provision_event_refs->'did_binding_accepted' = 'true'::jsonb, false)",
            ))
            .into_boxed();
        if let Some((created_at, id)) = after {
            query = query.filter(
                agent_principals::created_at
                    .gt(created_at)
                    .or(agent_principals::created_at
                        .eq(created_at)
                        .and(agent_principals::id.gt(id))),
            );
        }
        let records = query
            .order((
                agent_principals::created_at.asc(),
                agent_principals::id.asc(),
            ))
            .limit(i64::from(limit))
            .select(AgentPrincipalRow::as_select())
            .load::<AgentPrincipalRow>(&mut conn)
            .await
            .map_err(PersistenceError::database)?;
        records.into_iter().map(TryInto::try_into).collect()
    }

    async fn list_for_controller(
        &self,
        controller_principal_id: &str,
    ) -> PersistenceResult<Vec<AgentPrincipalRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        let records = agent_principals::table
            .filter(agent_principals::controller_principal_id.eq(controller_principal_id))
            .order(agent_principals::created_at.asc())
            .select(AgentPrincipalRow::as_select())
            .load::<AgentPrincipalRow>(&mut conn)
            .await
            .map_err(PersistenceError::database)?;
        records.into_iter().map(TryInto::try_into).collect()
    }

    async fn set_state(
        &self,
        agent_id: &str,
        state: arkret_models_collaboration::agent_operations::AgentLifecycleState,
        changed_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool> {
        let mut conn = crate::pg_db(&self.pool);
        let state = serde_json::to_value(state)
            .map_err(PersistenceError::database)?
            .as_str()
            .ok_or_else(|| {
                PersistenceError::Internal(
                    "Agent lifecycle state is not serialized as text".to_owned(),
                )
            })?
            .to_owned();
        let updated = diesel::update(agent_principals::table.find(agent_id))
            .set((
                agent_principals::state.eq(state),
                agent_principals::state_changed_at.eq(changed_at),
                agent_principals::updated_at.eq(changed_at),
            ))
            .execute(&mut conn)
            .await
            .map_err(PersistenceError::database)?;
        Ok(updated > 0)
    }

    async fn enqueue_runtime_message_if_current(
        &self,
        command: &EnqueueAgentRuntimeMessage,
    ) -> PersistenceResult<AgentRuntimeEnqueueOutcome> {
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        let command = command.clone();
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            // Exact replay is authoritative even if the runtime has since
            // rotated.  The row lock also serializes competing request-key
            // attempts before the active snapshot is inspected.
            let existing = sql_query(
                "SELECT message_id, request_key, request_digest, agent_id, \
                        verification_method, authorized_event_ref, content, enqueued_at \
                   FROM agent_runtime_messages WHERE request_key = $1 FOR UPDATE",
            )
            .bind::<Text, _>(&command.request_key)
            .get_result::<AgentRuntimeMessageRow>(conn)
            .await
            .optional()?;
            if let Some(existing) = existing {
                let existing = AgentRuntimeMessageRecord::from(existing);
                return Ok(
                    if existing.request_digest == command.request_digest
                        && existing.agent_id == command.snapshot.agent_id
                        && existing.content == command.content
                    {
                        AgentRuntimeEnqueueOutcome::Duplicate(existing)
                    } else {
                        AgentRuntimeEnqueueOutcome::RequestConflict
                    },
                );
            }

            let agent = agent_principals::table
                .find(&command.snapshot.agent_id)
                .for_update()
                .select(AgentPrincipalRow::as_select())
                .first::<AgentPrincipalRow>(conn)
                .await
                .optional()?;
            let Some(agent) = agent else {
                return Ok(AgentRuntimeEnqueueOutcome::SnapshotConflict);
            };
            let agent: AgentPrincipalRecord = agent.try_into()?;
            if agent.state
                != arkret_models_collaboration::agent_operations::AgentLifecycleState::Active
                || agent.authorized_verification_method.as_deref()
                    != Some(command.snapshot.verification_method.as_str())
                || agent.authorized_event_ref.as_deref()
                    != Some(command.snapshot.authorized_event_ref.as_str())
                || agent.updated_at != command.snapshot.updated_at
                || agent.authorized_key_event.is_none()
            {
                return Ok(AgentRuntimeEnqueueOutcome::SnapshotConflict);
            }

            let message_id = Uuid::now_v7();
            let stored = sql_query(
                "INSERT INTO agent_runtime_messages \
                    (message_id, request_key, request_digest, agent_id, verification_method, \
                     authorized_event_ref, content, enqueued_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
                 RETURNING message_id, request_key, request_digest, agent_id, \
                           verification_method, authorized_event_ref, content, enqueued_at",
            )
            .bind::<sql_types::Uuid, _>(message_id)
            .bind::<Text, _>(&command.request_key)
            .bind::<Text, _>(&command.request_digest)
            .bind::<Text, _>(&command.snapshot.agent_id)
            .bind::<Text, _>(&command.snapshot.verification_method)
            .bind::<Text, _>(&command.snapshot.authorized_event_ref)
            .bind::<Jsonb, _>(&command.content)
            .bind::<Timestamptz, _>(command.enqueued_at)
            .get_result::<AgentRuntimeMessageRow>(conn)
            .await?;
            Ok(AgentRuntimeEnqueueOutcome::Stored(stored.into()))
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
}

async fn finish_provision_in_connection(
    conn: &mut super::AsyncPgConnection,
    principal: AgentPrincipalRecord,
    primary: &coland_storage::IdempotencyRecord,
) -> Result<coland_storage::IdempotencyRecord, PgTransactionError> {
    let owner =
        accepted_controller_account(conn, &principal.id, &principal.principal_control_realm_id)
            .await?;
    if primary.authenticated_actor != arkret_wire::ActorId::account(owner.clone())
        || primary.operation
            != arkret_wire::ServiceOperationId::SelfAgentCommandProvisionV1.endpoint_id()
    {
        return Err(PersistenceError::SchemaViolation(
            "Agent provision differs from its actual owner".into(),
        )
        .into());
    }
    crate::pcr_private_authority::require_active_account_owner(conn, &owner).await?;
    let identity = arkret_canonical::canonical_json_string(&(
        &primary.authenticated_actor,
        &primary.operation,
        &primary.idempotency_key,
    ))
    .map_err(PersistenceError::database)?;
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind::<Text, _>(identity)
        .execute(&mut *conn)
        .await?;
    if let Some(original) = crate::idempotency::preparation_record(conn, primary).await? {
        if original.request_hash != primary.request_hash {
            return Err(PersistenceError::Conflict(
                "duplicate_conflict: Agent provision changed request".into(),
            )
            .into());
        }
        return Ok(original);
    }
    let outcome: arkret_models_collaboration::agent_operations::AgentProvisionResponseBody =
        serde_json::from_value(primary.response_body.clone())
            .map_err(PersistenceError::database)?;
    if outcome.agent_id.as_str() != principal.id
        || outcome.principal_control_realm_id.as_str() != principal.principal_control_realm_id
        || outcome.agent_account_id.principal_id != outcome.agent_id
        || outcome.agent_account_id.station_id != outcome.controller_account_id.station_id
        || outcome.controller_account_id.principal_id.as_str() != principal.controller_principal_id
        || primary.authenticated_actor.as_account_id() != Some(&outcome.controller_account_id)
    {
        return Err(PersistenceError::SchemaViolation(
            "Agent private projection differs from its first outcome".into(),
        )
        .into());
    }
    crate::idempotency::record_idempotency_in_connection(conn, primary).await?;
    let original = crate::idempotency::preparation_record(conn, primary)
        .await?
        .ok_or_else(|| PersistenceError::Internal("Agent provision was not stored".into()))?;
    if original.request_hash != primary.request_hash {
        return Err(PersistenceError::Conflict(
            "duplicate_conflict: Agent provision changed request".into(),
        )
        .into());
    }
    if original.response_status != primary.response_status
        || original.response_body != primary.response_body
    {
        return Ok(original);
    }
    write_agent_principal(conn, principal, &owner).await?;
    Ok(original)
}

pub(crate) async fn admit_owned_agent_in_connection(
    conn: &mut super::AsyncPgConnection,
    write: coland_storage::OwnedAgentProvisionAdmissionWrite,
) -> Result<coland_storage::IdempotencyRecord, PgTransactionError> {
    use coland_storage::{
        AgentPcrGenesisAdmissionOutcome, AgentProvisionAdmissionOutcome,
        OwnedAgentProvisionAdmissionWrite,
    };
    let OwnedAgentProvisionAdmissionWrite {
        request,
        provision,
        genesis,
        origin,
        principal,
        outcome,
    } = write;
    let controller = outcome.authenticated_actor.as_account_id().ok_or_else(|| {
        PersistenceError::SchemaViolation("Agent provision requires a controller account".into())
    })?;
    let hash = arkret_canonical::canonical_sha256(&request).map_err(PersistenceError::database)?;
    if outcome.operation
        != arkret_wire::ServiceOperationId::SelfAgentCommandProvisionV1.endpoint_id()
        || outcome.response_status != 200
        || hash != outcome.request_hash
        || provision.commit.event.actor_id != outcome.authenticated_actor
        || genesis.commit.event.executed_by.as_ref() != Some(&outcome.authenticated_actor)
        || request
            .agent_id()
            .map_err(|err| PersistenceError::SchemaViolation(err.to_string()))?
            .as_str()
            != principal.id
        || principal.agent_slug.as_deref() != Some(request.slug.as_str())
        || principal.requested_scope.as_ref()
            != Some(
                &serde_json::to_value(&request.requested_scope)
                    .map_err(PersistenceError::database)?,
            )
        || request.principal_control_realm_id().as_str() != principal.principal_control_realm_id
        || request.provision_event.approval_signatures.is_some()
        || request.genesis_event.approval_signatures.is_some()
        || arkret_canonical::canonical_json_bytes(&request.provision_event.event)
            .map_err(PersistenceError::database)?
            != arkret_canonical::canonical_json_bytes(&provision.commit.event)
                .map_err(PersistenceError::database)?
        || arkret_canonical::canonical_json_bytes(&request.genesis_event.event)
            .map_err(PersistenceError::database)?
            != arkret_canonical::canonical_json_bytes(&genesis.commit.event)
                .map_err(PersistenceError::database)?
    {
        return Err(PersistenceError::SchemaViolation(
            "Agent provision declaration, proofs and projection must agree".into(),
        )
        .into());
    }
    crate::pcr_private_authority::require_active_account_owner(conn, controller).await?;
    let identity = arkret_canonical::canonical_json_string(&(
        &outcome.authenticated_actor,
        &outcome.operation,
        &outcome.idempotency_key,
    ))
    .map_err(PersistenceError::database)?;
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind::<Text, _>(identity)
        .execute(&mut *conn)
        .await?;
    if let Some(original) = crate::idempotency::preparation_record(conn, &outcome).await? {
        if original.request_hash != outcome.request_hash {
            return Err(PersistenceError::Conflict(
                "duplicate_conflict: Agent provision request differs".into(),
            )
            .into());
        }
        return Ok(original);
    }
    let recovery_policy=sql_query("SELECT TRUE AS present FROM recovery_policies p JOIN policy_current_states c
        ON c.policy_id=('ak:policy:' || p.id::text) AND c.current_commit_id=(p.acceptance_basis #>> '{}')
        AND c.value=p.raw_payload WHERE p.principal_id=$1 AND p.station_id=$2
        ORDER BY p.version DESC,p.accepted_at DESC LIMIT 1 FOR SHARE OF p,c")
        .bind::<Text,_>(controller.principal_id.as_str()).bind::<Text,_>(controller.station_id.as_str())
        .get_result::<crate::ExistsRow>(&mut *conn).await.optional()?;
    if recovery_policy.is_none() {
        return Err(PersistenceError::Conflict(
            "failed_precondition: accepted controller recovery policy required".into(),
        )
        .into());
    }
    arkret_signatures::agent::verify_agent_provision(&request)
        .map_err(|err| PersistenceError::SchemaViolation(err.to_string()))?;
    provision
        .commit
        .validate()
        .map_err(|err| PersistenceError::SchemaViolation(err.to_string()))?;
    genesis
        .commit
        .validate()
        .map_err(|err| PersistenceError::SchemaViolation(err.to_string()))?;
    let response: arkret_models_collaboration::agent_operations::AgentProvisionResponseBody =
        serde_json::from_value(outcome.response_body.clone())
            .map_err(PersistenceError::database)?;
    let initial = genesis
        .commit
        .event
        .payload
        .get("object")
        .and_then(|obj| obj.get("initial_resolution"));
    let refs = principal.provision_event_refs.as_ref().ok_or_else(|| {
        PersistenceError::SchemaViolation("Agent provision projection is missing".into())
    })?;
    if response.validate_for_request(&request).is_err()
        || initial
            != Some(
                &serde_json::to_value(&response.initial_resolution)
                    .map_err(PersistenceError::database)?,
            )
        || refs.get("initial_resolution") != initial
        || refs.get("did").and_then(Value::as_str) != Some(request.did.as_str())
        || refs.get("provision_event_id").and_then(Value::as_str)
            != Some(provision.commit.event.event_id.as_str())
        || refs.get("pcr_genesis_accepted").and_then(Value::as_bool) != Some(true)
        || refs.get("did_binding_accepted").and_then(Value::as_bool) != Some(true)
    {
        return Err(PersistenceError::SchemaViolation(
            "Agent projection differs from the two signed originals".into(),
        )
        .into());
    }
    if let Some(binding) = refs.get("issuer_binding") {
        // Lock the exact controller registration while admitting the Agent.
        // Agent birth does not create or duplicate a human account_subject.
        #[derive(QueryableByName)]
        struct RegisteredIssuer {
            #[diesel(sql_type = Text)]
            account_authority_id: String,
        }
        let anchor = sql_query(
            "SELECT account_authority_id FROM identity_anchor_account_slots
             WHERE principal_id=$1 AND station_id=$2 AND realm_id=$3 FOR SHARE",
        )
        .bind::<Text, _>(controller.principal_id.as_str())
        .bind::<Text, _>(controller.station_id.as_str())
        .bind::<Text, _>(
            provision
                .commit
                .commit
                .require_realm_id()
                .map_err(|_| {
                    PersistenceError::SchemaViolation("Agent provision requires a PCR".into())
                })?
                .as_str(),
        )
        .get_result::<RegisteredIssuer>(&mut *conn)
        .await
        .optional()?
        .ok_or_else(|| PersistenceError::Conflict("controller registration unavailable".into()))?;
        if binding
            != &serde_json::json!({
                "account_authority_id": anchor.account_authority_id,
                "agent_account_id": response.agent_account_id,
                "controller_account_id": controller,
                "genesis_event_id": genesis.commit.event.event_id,
                "provision_event_id": provision.commit.event.event_id,
            })
        {
            return Err(PersistenceError::SchemaViolation(
                "Agent issuer binding differs from the accepted controller or genesis".into(),
            )
            .into());
        }
    }
    // The second admission reads the four provisional rows through this
    // same connection. A duplicate outside this key is not a continuation.
    if let AgentProvisionAdmissionOutcome::Duplicate(_) =
        crate::agent_provisioning::admit_agent_provision_in_connection(conn, &provision).await?
    {
        return Err(PersistenceError::Conflict(format!(
            "{}: Agent provision already declared",
            coland_storage::ConflictCode::AgentProvisioningAlreadyDeclared
        ))
        .into());
    }
    let (dependency, history) = origin;
    crate::agent_origin::stage_control_source_in_connection(
        conn,
        &arkret_wire::CommittedEventFullView {
            event: genesis.commit.event.clone(),
            commit: genesis.commit.commit.clone(),
        },
        &dependency,
        &history,
    )
    .await?;
    if let AgentPcrGenesisAdmissionOutcome::Duplicate(_) =
        crate::agent_pcr_genesis::admit_agent_pcr_genesis_in_connection(conn, &genesis).await?
    {
        return Err(PersistenceError::Conflict(format!(
            "{}: Agent PCR already declared",
            coland_storage::ConflictCode::AgentPcrGenesisDeclarationConflict
        ))
        .into());
    }
    finish_provision_in_connection(conn, principal, &outcome).await
}
