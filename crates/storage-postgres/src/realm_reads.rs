//! Caller-bound Realm projections and response-lifetime authorization cuts.
use arkret_wire::{ActorId, CommittedEventFullView, DidCoreId, RealmId};
use coland_storage::{
    AccountContentDeliveryGuard, AccountContentDeliveryInput, PersistenceError, PersistenceResult,
};
use diesel::sql_query;
use diesel::sql_types::Text;
use diesel_async::AsyncPgConnection;
use horme::RunQueryDsl;

fn unavailable(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("revision_unavailable: {detail}"))
}

pub(crate) async fn device_directory_shared_realm_in_connection(
    conn: &mut AsyncPgConnection,
    requester: &ActorId,
    target: &ActorId,
) -> PersistenceResult<Option<RealmId>> {
    #[derive(diesel::QueryableByName)]
    struct SharedRealm {
        #[diesel(sql_type = Text)]
        realm_id: String,
    }
    let candidates = sql_query(
        "SELECT r.realm_id FROM member_state_current_states r \
         JOIN member_state_current_states t ON t.realm_id=r.realm_id \
         WHERE r.member_id=$1 AND t.member_id=$2 \
           AND r.membership='join' AND t.membership='join' ORDER BY r.realm_id",
    )
    .bind::<Text, _>(requester.to_string())
    .bind::<Text, _>(target.to_string())
    .load::<SharedRealm>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let at = chrono::Utc::now();
    for row in candidates {
        let realm = RealmId::new(row.realm_id).map_err(unavailable)?;
        if !crate::authority_commit::accepted_current_member_joined_in_connection(
            conn, &realm, requester,
        )
        .await?
            || !crate::authority_commit::accepted_current_member_joined_in_connection(
                conn, &realm, target,
            )
            .await?
        {
            continue;
        }
        let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read_accepted(
            conn, &realm, requester,
        )
        .await?;
        if cut.require_realm_projection_read(at).is_ok() {
            return Ok(Some(realm));
        }
    }
    Ok(None)
}

/// Rebuild whole outputs on the held cut, including empty lists and withheld slots.
pub(crate) async fn revalidate_in_connection(
    conn: &mut AsyncPgConnection,
    actor: &ActorId,
    station: &DidCoreId,
    input: &AccountContentDeliveryInput,
) -> PersistenceResult<Vec<CommittedEventFullView>> {
    let mut sources = Vec::new();
    for (list, allow) in &input.realm_link_reads {
        let (fresh, originals) = crate::object_projection_reads::realm_link_list_in_connection(
            conn,
            &list.realm_id,
            actor,
            station,
            list.direction,
            allow.as_deref(),
        )
        .await?
        .ok_or_else(|| unavailable("Realm link reader changed"))?;
        if arkret_canonical::canonical_json_bytes(list).map_err(unavailable)?
            != arkret_canonical::canonical_json_bytes(&fresh).map_err(unavailable)?
        {
            return Err(unavailable("Realm link output changed"));
        }
        sources.extend(originals);
    }
    Ok(sources)
}

type Connection = diesel_async::pooled_connection::deadpool::Object<AsyncPgConnection>;
struct ReadGuard {
    connection: Option<Connection>,
    runtime: tokio::runtime::Handle,
    at: chrono::DateTime<chrono::Utc>,
    expires: chrono::DateTime<chrono::Utc>,
    proofs: Vec<(
        crate::realm_authorization_cut::RealmAuthorizationCut,
        Vec<arkret_wire::Event>,
    )>,
}
#[async_trait::async_trait]
impl AccountContentDeliveryGuard for ReadGuard {
    fn permits_handoff(&self) -> bool {
        let now = chrono::Utc::now();
        now >= self.at
            && now < self.expires
            && self.proofs.iter().all(|(cut, events)| {
                cut.time_sources_unchanged(self.at, now)
                    && cut.require_realm_projection_read(now).is_ok()
                    && events.iter().all(|event| {
                        cut.require_membership_read_constraints(event, now, None)
                            .is_ok()
                    })
            })
    }
    async fn finish(mut self: Box<Self>) -> PersistenceResult<()> {
        if let Some(conn) = self.connection.as_mut() {
            sql_query("ROLLBACK")
                .execute(&mut **conn)
                .await
                .map_err(PersistenceError::database)?;
        }
        drop(self.connection.take());
        Ok(())
    }
}
impl Drop for ReadGuard {
    fn drop(&mut self) {
        if let Some(conn) = self.connection.take() {
            let conn = Connection::take(conn);
            let cancel = conn.cancel_token();
            drop(conn);
            self.runtime.spawn(async move {
                let _ = cancel.cancel_query(tokio_postgres::NoTls).await;
            });
        }
    }
}

pub(crate) async fn ordinary_delivery_guard(
    pool: &crate::PgPool,
    account: &arkret_wire::AccountId,
    station: &DidCoreId,
    input: &AccountContentDeliveryInput,
) -> PersistenceResult<Option<Box<dyn AccountContentDeliveryGuard>>> {
    if input.realm_link_reads.is_empty() {
        return Ok(None);
    }
    if input.agent_endpoint.is_some()
        || input.agent_session_scope.is_some()
        || input.applet_endpoint.is_some()
    {
        return Err(unavailable("Realm reader requires its current managed cut"));
    }
    let mut guard = Box::new(ReadGuard {
        connection: Some(crate::pg_conn(pool).await?),
        runtime: tokio::runtime::Handle::current(),
        at: chrono::Utc::now(),
        expires: input
            .credential_expires_at
            .ok_or_else(|| unavailable("Realm reader credential expiry missing"))?,
        proofs: Vec::new(),
    });
    let conn = guard.connection.as_mut().unwrap();
    sql_query("BEGIN")
        .execute(&mut **conn)
        .await
        .map_err(PersistenceError::database)?;
    let pcr = crate::human_account_identity::human_realm_in_connection(conn, account).await?;
    let mut realms = input
        .realms
        .iter()
        .cloned()
        .chain(std::iter::once(pcr.clone()))
        .collect::<std::collections::BTreeSet<_>>();
    for (list, _) in &input.realm_link_reads {
        realms.insert(list.realm_id.clone());
        realms.extend(list.links.iter().map(|link| link.realm_id.clone()));
    }
    for realm in &realms {
        crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm).await?;
    }
    crate::human_account_identity::require_accepted_human_identity(
        conn,
        account,
        &pcr,
        station,
        input
            .account_status_observations
            .iter()
            .find(|observation| &observation.record().account_id == account),
    )
    .await?;
    let actor = ActorId::account(account.clone());
    let sources = Box::pin(revalidate_in_connection(conn, &actor, station, input)).await?;
    // The caller's PCR was locked for identity; it is not a requested business read.
    let business = input
        .realm_link_reads
        .iter()
        .flat_map(|(list, _)| {
            std::iter::once(list.realm_id.clone())
                .chain(list.links.iter().map(|link| link.realm_id.clone()))
        })
        .collect::<std::collections::BTreeSet<_>>();
    let at = chrono::Utc::now();
    for realm in business {
        let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read_accepted(
            conn, &realm, &actor,
        )
        .await?;
        cut.require_realm_projection_read(at)?;
        let events = sources
            .iter()
            .filter(|full| full.event.realm_id == realm)
            .map(|full| full.event.clone())
            .collect::<Vec<_>>();
        for event in &events {
            cut.require_membership_read_constraints(event, at, None)?;
        }
        guard.proofs.push((cut, events));
    }
    guard.at = at;
    if !guard.permits_handoff() {
        return Err(unavailable("Realm reader expired before handoff"));
    }
    Ok(Some(guard))
}
