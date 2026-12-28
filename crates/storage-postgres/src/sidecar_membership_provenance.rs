//! Home Station enrollment generations confirmed by one accepted Sidecar MLS state.
//!
//! These private originals do not reproduce H's native participant decision or
//! its digest preimage. Each real transition confirms only its resulting tree.

use std::collections::BTreeSet;

use arkret_models_collaboration::sidecar::{
    SidecarParticipantAuthorityAgent, SidecarParticipantAuthorityCut,
};
use arkret_wire::{
    AccountId, ActorId, CommittedEventFullView, EventId, EventKind, ReadableFloor,
    ReadableFloorReason, RealmId, ScopeRef, StreamRef,
};
use coland_storage::{
    AuthorityCommitTransaction, ConflictCode, MlsGroupCurrentRecord, MlsStateInstallation,
    PersistenceError, PersistenceResult,
};
use diesel::sql_types::{Jsonb, Nullable, Text};
use diesel_async::AsyncPgConnection;
use horme::RunQueryDsl;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{OptionalExtension, QueryableByName, sql_query};

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MembershipBasis {
    controller_join_event_ref: EventId,
    agents: Vec<SidecarParticipantAuthorityAgent>,
}

impl MembershipBasis {
    /// Only admit actors present in the verified tree. Keep the exact current
    /// project joins and local generation to prevent reusing a previous grant.
    fn for_actors(
        cut: &SidecarParticipantAuthorityCut,
        actors: &BTreeSet<ActorId>,
    ) -> Option<Self> {
        let owner = ActorId::account(cut.controller_account_id.clone());
        if !actors.contains(&owner) {
            return None;
        }
        let agents: Vec<_> = cut
            .desired_agents
            .iter()
            .filter(|a| actors.contains(&ActorId::account(a.agent_account_id.clone())))
            .cloned()
            .collect();
        if agents.len() + 1 != actors.len() {
            return None;
        }
        Some(Self {
            controller_join_event_ref: cut.controller_join_event_ref.clone(),
            agents,
        })
    }
}

#[derive(QueryableByName)]
struct OriginalRow {
    #[diesel(sql_type = Jsonb)]
    event: Value,
    #[diesel(sql_type = Jsonb)]
    commit: Value,
    #[diesel(sql_type = Nullable<Jsonb>)]
    basis: Option<Value>,
}

fn invalid(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::SchemaViolation(format!("Sidecar membership provenance: {detail}"))
}

fn unavailable(detail: &str) -> PersistenceError {
    PersistenceError::Conflict(format!(
        "{}: {detail}",
        ConflictCode::TemporarilyUnavailable
    ))
}

fn full(sidecar: &RealmId, row: &OriginalRow) -> PersistenceResult<CommittedEventFullView> {
    let full = CommittedEventFullView {
        event: serde_json::from_value(row.event.clone()).map_err(invalid)?,
        commit: serde_json::from_value(row.commit.clone()).map_err(invalid)?,
    };
    full.validate_shape().map_err(invalid)?;
    full.event
        .verify_event_id_matches_content_with_digest_suite(
            full.event.event_id.digest_suite_code().digest_suite(),
        )
        .map_err(invalid)?;
    full.commit.validate_content_address().map_err(invalid)?;
    if full.commit.stream_ref
        != (StreamRef::Realm {
            realm_id: sidecar.clone(),
        })
        || full.commit.stream_ref != full.event.stream_ref().map_err(invalid)?
    {
        return Err(invalid("original belongs to another private stream"));
    }
    Ok(full)
}

async fn original(
    conn: &mut AsyncPgConnection,
    sidecar: &RealmId,
    reference: &EventId,
) -> PersistenceResult<OriginalRow> {
    sql_query(
        "SELECT e.envelope AS event,c.commit_json AS commit,c.sidecar_membership_basis AS basis
        FROM stream_commits c JOIN canonical_events e ON c.event_pk=e.pk
        WHERE c.stream_ref=$1 AND e.envelope->>'event_id'=$2 AND e.state='committed'",
    )
    .bind::<Jsonb, _>(serde_json::json!(StreamRef::Realm {
        realm_id: sidecar.clone(),
    }))
    .bind::<Text, _>(reference.as_str())
    .get_result(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(|| unavailable("required accepted Full original is absent"))
}

pub(crate) async fn controller_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
) -> PersistenceResult<Option<AccountId>> {
    #[derive(QueryableByName)]
    struct Owner {
        #[diesel(sql_type = Jsonb)]
        controller: Value,
        #[diesel(sql_type = Text)]
        create_event_id: String,
    }
    let owner = sql_query("SELECT s.controller_account_id AS controller,s.create_event_id \
        FROM sidecar_current_states s JOIN stream_commits c ON c.realm_id IS NOT NULL \
          AND c.commit_id=s.current_commit_id AND c.stream_position=s.current_stream_position \
          AND c.stream_ref=s.source_stream_ref \
        JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' AND e.kind='ak.realm.create' AND e.envelope#>>'{payload,object,purpose}'='sidecar' \
        WHERE s.source_realm_id=$1 AND s.sidecar_id=$2 AND s.value->>'state'='active'")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(sidecar.as_str())
        .get_result::<Owner>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(owner) = owner else { return Ok(None) };
    let controller: AccountId = serde_json::from_value(owner.controller).map_err(invalid)?;
    let create = EventId::new(owner.create_event_id).map_err(invalid)?;
    let source = full(sidecar, &original(conn, sidecar, &create).await?)?;
    if RealmId::from_event_id(&create) != *sidecar
        || !source.event.is_sidecar_genesis()
        || source.event.actor_id.as_account_id() != Some(&controller)
        || source.event.scope_ref != ScopeRef::RealmGenesis
    {
        return Err(invalid("Create does not establish the stored controller"));
    }
    Ok(Some(controller))
}

/// Only a post-transition tree with no Agent leaves may use this cut.
/// Its controller binding is retained locally with the last MLS original.
pub(crate) async fn owner_only_cut(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    owner: &AccountId,
) -> PersistenceResult<SidecarParticipantAuthorityCut> {
    crate::pcr_private_authority::require_active_human_account(conn, owner).await?;
    owner_only_basis(conn, realm, sidecar, owner).await
}

/// Read-only preflight and listing share their caller's immutable snapshot.
/// Admission must still take the lifecycle lock in owner_only_cut.
pub(crate) async fn owner_only_snapshot(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    owner: &AccountId,
) -> PersistenceResult<SidecarParticipantAuthorityCut> {
    let active = sql_query("SELECT account_private_state_allowed($1,$2) AS present")
        .bind::<Text, _>(owner.principal_id.as_str())
        .bind::<Text, _>(owner.station_id.as_str())
        .get_result::<crate::query_rows::ExistsRow>(conn)
        .await
        .map_err(crate::persistence_query_error)?;
    if !active.present {
        return Err(unavailable("private owner Account is inactive"));
    }
    owner_only_basis(conn, realm, sidecar, owner).await
}

async fn owner_only_basis(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    owner: &AccountId,
) -> PersistenceResult<SidecarParticipantAuthorityCut> {
    if controller_in_connection(conn, realm, sidecar)
        .await?
        .as_ref()
        != Some(owner)
        || !crate::sidecar_access::is_owning_station_in_connection(conn, owner).await?
    {
        return Err(invalid("private owner or Station differs"));
    }
    let row = sql_query(
        "SELECT c.sidecar_membership_basis AS payload FROM stream_commits c
        JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
        WHERE c.stream_ref=$1 AND e.kind IN ('ak.mls.genesis','ak.mls.commit')
        AND c.sidecar_membership_basis IS NOT NULL ORDER BY c.stream_position DESC LIMIT 1",
    )
    .bind::<Jsonb, _>(serde_json::json!(StreamRef::Realm {
        realm_id: sidecar.clone()
    }))
    .get_result::<crate::JsonPayloadRow>(conn)
    .await
    .map_err(PersistenceError::database)?;
    let prior: MembershipBasis = serde_json::from_value(row.payload).map_err(invalid)?;
    Ok(SidecarParticipantAuthorityCut {
        realm_id: sidecar.clone(),
        source_realm_id: realm.clone(),
        controller_account_id: owner.clone(),
        controller_join_event_ref: prior.controller_join_event_ref,
        desired_agents: Vec::new(),
        visible_stream_heads: Vec::new(),
    })
}

/// Close delivery rights while the same private stream row is locked. The
/// generation separates future Adds from every earlier readable floor.
pub(crate) async fn close_removed_agents(
    conn: &mut AsyncPgConnection,
    scope: &ScopeRef,
    old: &MlsGroupCurrentRecord,
    next: &MlsStateInstallation,
    owner: &AccountId,
) -> PersistenceResult<()> {
    use diesel::sql_types::Text;
    let realm = scope.require_realm_id().map_err(invalid)?;
    let prior = tree_actors(scope, old.value.epoch, &old.public_state)?;
    for removed in prior.difference(&next.member_principals) {
        let account = removed
            .as_account_id()
            .ok_or_else(|| invalid("private leaf must be an Account"))?;
        if account == owner || account.station_id != owner.station_id {
            return Err(invalid("private transition cannot drop its controller"));
        }
        sql_query("INSERT INTO sidecar_admission_generations(sidecar_id,agent_account_id,generation)
            VALUES ($1,$2,2) ON CONFLICT (sidecar_id,agent_account_id)
            DO UPDATE SET generation=sidecar_admission_generations.generation+1,confirmed_project_position=NULL,confirmed_at=NULL")
            .bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(serde_json::json!(account))
            .execute(&mut *conn).await.map_err(PersistenceError::database)?;
        sql_query("UPDATE mls_welcome_deliveries SET state='invalidated'
            WHERE realm_id=$1 AND recipient=$2 AND recipient_endpoint_kind='agent_runtime' AND state IN ('queued','deferred')")
            .bind::<Text,_>(realm.as_str()).bind::<Text,_>(account.principal_id.as_str())
            .execute(&mut *conn).await.map_err(PersistenceError::database)?;
        sql_query(
            "DELETE FROM call_leases l USING stream_commits c,canonical_events e
            WHERE l.roster_join_commit_id=c.commit_id AND c.event_pk=e.pk AND c.realm_id=$1
            AND (e.envelope->'actor_id'=$2 OR e.envelope#>'{payload,participant,actor_id}'=$2)",
        )
        .bind::<Text, _>(realm.as_str())
        .bind::<Jsonb, _>(serde_json::json!(removed))
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    }
    Ok(())
}

async fn current_cut(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
) -> PersistenceResult<Option<SidecarParticipantAuthorityCut>> {
    let Some(controller) = controller_in_connection(conn, realm, sidecar).await? else {
        return Ok(None);
    };
    crate::sidecar_authority_cut::in_connection(conn, realm, sidecar, &controller).await
}

pub(crate) async fn actor_is_member_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    actor: &ActorId,
) -> PersistenceResult<bool> {
    let Some(cut) = current_cut(conn, realm, sidecar).await? else {
        return Ok(false);
    };
    Ok(actor.as_account_id() == Some(&cut.controller_account_id)
        || cut
            .desired_agents
            .iter()
            .any(|a| Some(&a.agent_account_id) == actor.as_account_id()))
}

fn tree_actors(scope: &ScopeRef, epoch: u64, state: &[u8]) -> PersistenceResult<BTreeSet<ActorId>> {
    let group_id = scope.canonical_mls_group_id().map_err(invalid)?;
    arkret_mls::MlsPublicGroupTracker::restore(state, group_id.as_str(), epoch)
        .and_then(|tracker| tracker.leaves())
        .map_err(invalid)
        .map(|leaves| leaves.into_iter().map(|leaf| leaf.actor_id).collect())
}

fn state_basis(
    source: &CommittedEventFullView,
    basis: Option<&Value>,
    scope: &ScopeRef,
) -> PersistenceResult<MembershipBasis> {
    if source.event.scope_ref != *scope
        || !matches!(
            source.event.kind,
            EventKind::MlsGenesis | EventKind::MlsCommit
        )
    {
        return Err(invalid("basis does not cover this Sidecar MLS original"));
    }
    serde_json::from_value(
        basis
            .cloned()
            .ok_or_else(|| unavailable("accepted MLS state lacks its original membership basis"))?,
    )
    .map_err(invalid)
}

/// Freeze the actual resulting membership, never H's full desired/native set.
pub(crate) async fn freeze_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    installation: &MlsStateInstallation,
) -> PersistenceResult<()> {
    freeze_original(conn, &transaction.event, &transaction.commit, installation).await
}

pub(crate) async fn freeze_original(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    installation: &MlsStateInstallation,
) -> PersistenceResult<()> {
    let private_id = crate::sidecar_authority_cut::private_id(conn, &event.scope_ref).await?;
    let Some(sidecar_id) = private_id.as_ref() else {
        return Ok(());
    };
    let realm = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
    let actors = &installation.member_principals;
    let cut = if actors.len() == 1
        && actors.contains(&event.actor_id)
        && event.kind == EventKind::MlsCommit
    {
        owner_only_cut(
            conn,
            &realm,
            sidecar_id,
            event
                .actor_id
                .as_account_id()
                .ok_or_else(|| invalid("missing controller"))?,
        )
        .await?
    } else {
        current_cut(conn, &realm, sidecar_id)
            .await?
            .ok_or_else(|| invalid("current project joins are unavailable"))?
    };
    if installation.effective_scope != event.scope_ref
        || (event.kind == EventKind::MlsGenesis && actors.len() != 1)
    {
        return Err(invalid(
            "verified tree differs from the Sidecar membership installation",
        ));
    }
    let basis = MembershipBasis::for_actors(&cut, actors)
        .ok_or_else(|| invalid("resulting tree contains an ineligible principal"))?;
    let row = original(conn, sidecar_id, &event.event_id).await?;
    let accepted = full(sidecar_id, &row)?;
    if serde_json::to_value(&accepted.event).map_err(invalid)?
        != serde_json::to_value(&event).map_err(invalid)?
        || serde_json::to_value(&accepted.commit).map_err(invalid)?
            != serde_json::to_value(&commit).map_err(invalid)?
    {
        return Err(invalid(
            "fresh transition cannot rebind an accepted original membership basis",
        ));
    }
    let supplied = serde_json::to_value(basis).map_err(invalid)?;
    match row.basis {
        None => attach(conn, &accepted.commit.commit_id, &supplied).await,
        Some(existing) if existing == supplied => Ok(()),
        Some(_) => Err(invalid(
            "accepted original already has a different membership basis",
        )),
    }
}

async fn attach(
    conn: &mut AsyncPgConnection,
    commit: &arkret_wire::StreamCommitId,
    basis: &Value,
) -> PersistenceResult<()> {
    let updated = sql_query(
        "UPDATE stream_commits SET sidecar_membership_basis=$1 \
        WHERE commit_id=$2 AND sidecar_membership_basis IS NULL",
    )
    .bind::<Jsonb, _>(basis)
    .bind::<Text, _>(commit.as_str())
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    if updated != 1 {
        return Err(invalid(
            "membership basis attachment lost its exact original",
        ));
    }
    Ok(())
}

/// A stale incarnation requires a real new transition; old leaf provenance stays intact.
pub(crate) async fn current_state_is_confirmed(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    current: &MlsGroupCurrentRecord,
) -> PersistenceResult<bool> {
    if current.value.effective_scope
        != (ScopeRef::Realm {
            realm_id: sidecar.clone(),
        })
    {
        return Err(invalid("group current belongs to another scope"));
    }
    let Some(cut) = current_cut(conn, realm, sidecar).await? else {
        return Ok(false);
    };
    let row = original(conn, sidecar, &current.value.current_mls_commit_event_ref).await?;
    let source = full(sidecar, &row)?;
    if source.commit.commit_id != current.current_commit_id {
        return Err(invalid("current state has a different covering Commit"));
    }
    let basis = state_basis(&source, row.basis.as_ref(), &current.value.effective_scope)?;
    let actors = tree_actors(
        &current.value.effective_scope,
        current.value.epoch,
        &current.public_state,
    )?;
    Ok(MembershipBasis::for_actors(&cut, &actors).as_ref() == Some(&basis))
}

/// Resolve the earliest confirmed MLS transition in this exact admission.
pub(crate) async fn agent_floor_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    actor: &ActorId,
) -> PersistenceResult<Option<ReadableFloor>> {
    let Some(cut) = current_cut(conn, realm, sidecar).await? else {
        return Ok(None);
    };
    let Some(agent) = cut
        .desired_agents
        .iter()
        .find(|a| actor.as_account_id() == Some(&a.agent_account_id))
    else {
        return Ok(None);
    };
    let scope = ScopeRef::Realm {
        realm_id: sidecar.clone(),
    };
    let row = sql_query(
        "SELECT e.envelope AS event,c.commit_json AS commit,c.sidecar_membership_basis AS basis
        FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
        WHERE c.stream_ref=$1 AND e.state='committed'
          AND e.kind IN ('ak.mls.genesis','ak.mls.commit')
          AND c.sidecar_membership_basis->>'controller_join_event_ref'=$2
          AND c.sidecar_membership_basis->'agents' @> $3
        ORDER BY c.stream_position LIMIT 1",
    )
    .bind::<Jsonb, _>(serde_json::json!(StreamRef::Realm {
        realm_id: sidecar.clone(),
    }))
    .bind::<Text, _>(cut.controller_join_event_ref.as_str())
    .bind::<Jsonb, _>(serde_json::json!([agent]))
    .get_result::<OriginalRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(None) };
    let source = full(sidecar, &row)?;
    let basis = state_basis(&source, row.basis.as_ref(), &scope)?;
    if basis.controller_join_event_ref != cut.controller_join_event_ref
        || !basis.agents.contains(agent)
    {
        return Ok(None);
    }
    Ok(Some(ReadableFloor {
        oldest_position: source.commit.stream_position,
        floor_commit_id: source.commit.commit_id,
        floor_reason: ReadableFloorReason::HistoryAccessPolicy,
    }))
}
