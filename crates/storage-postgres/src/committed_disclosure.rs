//! Per-Event disclosure of committed rows on caller-scoped read surfaces.
//!
//! A surface that pairs a StreamCommit with its Event returns the closed
//! withheld branch `{commit, event_disclosure: {status: "withheld"}}` whenever
//! the caller may not receive the complete canonical bytes
//! (`service-http-binding.md` §3.1, `relation.md`). Every committed-event
//! surface applies the same decision, which on this Station withholds:
//!
//! - an Event that local retention expired (`retention_tombstones`);
//! - a Message create or revise whose Message has an `object_redaction` assertion, and an Event
//!   that an `ak:event:` redaction subject names, because redacted content must not stay
//!   recoverable from another read path (`strand-and-message.md` §9.2, `event-and-patch.md`
//!   §4.2.4). The typed current is the only redaction input; no Event history is rescanned.
//!
//! A joined member reading the Realm stream additionally receives another
//! actor's Event in full only when its kind is disclosed to every member
//! ([`crate::snapshot_disclosure_gate::DISCLOSED_EVENT_KINDS`]); every other
//! kind (moderator-only or otherwise unproved records) is withheld unless the
//! caller authored it.
//!
//! The Commit slot is always kept, so the caller's chain stays verifiable.
//! Withholding is never a reducer input and creates no new object.

use arkret_wire::{
    CommittedEventFullView, CommittedEventView, CommittedEventWithheldView, EventDisclosure,
    EventDisclosureStatus,
};

use super::{
    Array, AsyncPgConnection, PersistenceError, PersistenceResult, QueryableByName, RunQueryDsl,
    Text, sql_query,
};

#[derive(QueryableByName)]
struct WithheldRow {
    #[diesel(sql_type = Text)]
    commit_id: String,
}

/// Complete canonical private sources cannot be redacted in place. Keep the
/// existing PolicyRef author-only boundary and the controller's private
/// confirmation nonce out of ordinary member disclosure and peer fanout.
pub(crate) fn author_private_source(event: &arkret_wire::Event) -> bool {
    matches!(event.scope_ref, arkret_wire::ScopeRef::RealmControl { .. })
        || event.kind == arkret_wire::EventKind::AgentActionApprove
        || (event.kind == arkret_wire::EventKind::PolicyAction
            && event.payload.contains_key("policy_id"))
}

/// Read an original accepted Commit/Event pair on the caller's existing cut.
pub(crate) async fn accepted_full_event_in_connection(
    conn: &mut AsyncPgConnection,
    event_id: &arkret_wire::EventId,
) -> PersistenceResult<Option<CommittedEventFullView>> {
    use horme::OptionalExtension;
    #[derive(QueryableByName)]
    struct Pair {
        #[diesel(sql_type = diesel::sql_types::Jsonb)]
        commit_json: serde_json::Value,
        #[diesel(sql_type = diesel::sql_types::Jsonb)]
        envelope: serde_json::Value,
    }
    let token = crate::ids::parse_event_id(event_id.as_str())
        .ok_or_else(|| PersistenceError::SchemaViolation("Event id is not canonical".into()))?;
    let row = sql_query("SELECT c.commit_json,e.envelope FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE e.id=$1 AND e.state='committed'")
        .bind::<diesel::sql_types::Binary,_>(token.to_vec())
        .get_result::<Pair>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let full = CommittedEventFullView {
        commit: serde_json::from_value(row.commit_json).map_err(PersistenceError::database)?,
        event: serde_json::from_value(row.envelope).map_err(PersistenceError::database)?,
    };
    if full.event.event_id != *event_id
        || full.commit.event_ref != *event_id
        || full.commit.stream_ref
            != full
                .event
                .stream_ref()
                .map_err(PersistenceError::wire_validation)?
    {
        return Err(PersistenceError::Conflict(
            "revision_unavailable: accepted content pair differs".into(),
        ));
    }
    Ok(Some(full))
}

/// The exact public founding original belongs to every current member's
/// authority bundle, independently of the ordinary business-history floor.
pub(crate) fn is_shared_realm_genesis(row: &CommittedEventFullView) -> bool {
    row.event.kind == arkret_wire::EventKind::RealmCreate
        && row.event.scope_ref == arkret_wire::ScopeRef::RealmGenesis
        && row.commit.event_ref == row.event.event_id
        && row.event.stream_ref().ok().as_ref() == Some(&row.commit.stream_ref)
        && row.commit.stream_position == 0
        && row.commit.previous_commit_ref.is_none()
        && row.commit.governance_generation == 0
        && matches!(
            arkret_wire::GenesisGovernance::from_genesis(&row.event),
            Ok(arkret_wire::GenesisGovernance::Collaboration
                | arkret_wire::GenesisGovernance::DirectConversation(_))
        )
}

/// Decide canonical byte visibility after the caller's stream interval is proved.
pub(crate) async fn full_event_for_member_in_connection(
    conn: &mut AsyncPgConnection,
    row: &CommittedEventFullView,
    caller: &arkret_wire::ActorId,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<bool> {
    if !crate::call_state_current_states::scope::disclose_original(
        conn,
        row,
        &mut Default::default(),
    )
    .await?
    {
        return Ok(false);
    }
    full_event_for_member(conn, row, caller, at, MemberReadSite::Local).await
}

pub(crate) async fn full_welcome_event_for_member_in_connection(
    conn: &mut AsyncPgConnection,
    row: &CommittedEventFullView,
    caller: &arkret_wire::ActorId,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<bool> {
    if row.event.kind != arkret_wire::EventKind::MlsCommit {
        return Ok(false);
    }
    full_event_for_member(conn, row, caller, at, MemberReadSite::ReplicaMls).await
}

/// The Account Station authorizes public material for the exact accepted MLS
/// target before forwarding the member request to current governance. Both
/// Stations independently enforce target disclosure, retention and redaction.
pub(crate) async fn mls_target_visible(
    conn: &mut AsyncPgConnection,
    row: &CommittedEventFullView,
    caller: &arkret_wire::ActorId,
    source_peer: Option<&arkret_wire::DidCoreId>,
) -> PersistenceResult<bool> {
    if !matches!(
        row.event.kind,
        arkret_wire::EventKind::MlsGenesis | arkret_wire::EventKind::MlsCommit
    ) || !withheld_commit_ids_in_connection(conn, &[row.commit.commit_id.to_string()])
        .await?
        .is_empty()
    {
        return Ok(false);
    }
    let site = match source_peer {
        Some(peer) if caller.fixed_route_service_id() == Some(peer) => {
            MemberReadSite::GoverningMlsPeer(peer)
        }
        Some(_) => return Ok(false),
        None => MemberReadSite::ReplicaMls,
    };
    full_event_for_member(conn, row, caller, arkret_canonical::Timestamp::now(), site).await
}

#[derive(Clone, Copy)]
enum MemberReadSite<'a> {
    Local,
    ReplicaMls,
    GoverningMlsPeer(&'a arkret_wire::DidCoreId),
}

async fn full_event_for_member(
    conn: &mut AsyncPgConnection,
    row: &CommittedEventFullView,
    caller: &arkret_wire::ActorId,
    at: arkret_canonical::Timestamp,
    site: MemberReadSite<'_>,
) -> PersistenceResult<bool> {
    if matches!(
        row.commit.stream_ref,
        arkret_wire::StreamRef::RealmControl { .. }
    ) {
        return Ok(false);
    }
    if crate::sidecar_authority_cut::private_id(conn, &row.commit.stream_ref.scope_ref())
        .await?
        .is_some()
    {
        return member_event_visible_in_connection(conn, row, caller, at).await;
    }
    let purpose = crate::account_stream_scan::realm_purpose(
        conn,
        &row.event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
    )
    .await?;
    if ordinary_agent_read_ceiling(purpose)
        && let Some(controller) =
            crate::realm_authorization_cut::owned_controller_snapshot_in_connection(
                conn,
                &row.event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
                caller,
                at,
            )
            .await
            .inspect_err(|_| {
                tracing::warn!(
                    disclosure_check = "owned_controller",
                    "member disclosure check unavailable"
                )
            })?
    {
        let agent = caller.as_account_id().ok_or_else(|| {
            PersistenceError::Conflict("failed_precondition: Agent account unavailable".into())
        })?;
        let owner = controller.as_account_id().ok_or_else(|| {
            PersistenceError::Conflict("failed_precondition: controller account unavailable".into())
        })?;
        let resources = crate::agent_management_admission::event_content_resources(&row.event)?;
        let recovery_reader =
            crate::policy_current_states::recovery_snapshot_reader(conn, &row.event, owner, agent)
                .await?;
        let replica_reader = recovery_reader
            .as_ref()
            .or_else(|| matches!(site, MemberReadSite::ReplicaMls).then_some(owner));
        let policy_snapshot = if let Some(reader) = replica_reader {
            crate::policy_current_states::read_replicated_mls_management_policies(
                conn,
                &row.event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
                reader,
            )
            .await
        } else {
            crate::policy_current_states::read_scoped_agent_management_policy_snapshot_in_connection(conn, &row.event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?).await
        };
        policy_snapshot
            .and_then(|policies| {
                crate::agent_management_admission::require_content_policy(
                    &policies,
                    &row.event
                        .require_realm_id()
                        .map_err(coland_storage::PersistenceError::wire_validation)?,
                    owner,
                    agent,
                    arkret_models_kernel::governance::operation_wire::AgentPolicyOperation::Read,
                    arkret_wire::CapabilityActionId::EventRead,
                    &resources,
                    at,
                )
            })
            .inspect_err(|_| {
                tracing::warn!(
                    disclosure_check = "content_policy",
                    "member disclosure check unavailable"
                )
            })?;
        if matches!(row.commit.stream_ref, arkret_wire::StreamRef::Realm { .. }) {
            let Some(floor) = crate::account_stream_scan::caller_realm_floor_in_connection(
                conn,
                &row.event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
                &controller,
            )
            .await
            .inspect_err(|_| {
                tracing::warn!(
                    disclosure_check = "controller_history_floor",
                    "member disclosure check unavailable"
                )
            })?
            else {
                return Ok(false);
            };
            if row.commit.stream_position < floor.oldest_position && !is_shared_realm_genesis(row) {
                return Ok(false);
            }
        }
        // Only the authenticated Account Station can request this exact MLS
        // target. Governance owns both current project joins; the Account
        // Station owns the foreign controller PCR and the endpoint session.
        let remote_source = if let MemberReadSite::GoverningMlsPeer(peer) = site {
            let pair = crate::realm_authorization_cut::foreign_project_read_pair(
                conn,
                &row.event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
                caller,
                at,
            )
            .await?;
            Some(
                governing_mls_source(peer, owner, agent, &row.commit, pair.as_ref()).ok_or_else(
                    || {
                        PersistenceError::Conflict(
                            "revision_unavailable: MLS peer member joins do not match the target"
                                .into(),
                        )
                    },
                )?,
            )
        } else {
            None
        };
        for recipient in [caller, &controller] {
            let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read_accepted(
                conn,
                &row.event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
                recipient,
            )
            .await
            .inspect_err(|_| {
                tracing::warn!(
                    disclosure_check = "membership_cut",
                    "member disclosure check unavailable"
                )
            })?;
            let checked = match &remote_source {
                Some(source) if recipient == caller => {
                    cut.require_membership_read_constraints(&row.event, at, Some(source.clone()))
                }
                _ => {
                    cut.require_membership_read_constraints_in_connection(conn, &row.event, at)
                        .await
                }
            };
            checked.inspect_err(|_| {
                tracing::warn!(
                    disclosure_check = "membership_constraints",
                    "member disclosure check unavailable"
                )
            })?;
        }
        // Membership-derived visibility is intersected on the same bytes,
        // not replaced with an explicit event.read capability requirement.
        if !crate::boxed_future(|| member_event_visible_in_connection(conn, row, &controller, at))
            .await
            .inspect_err(|_| {
                tracing::warn!(
                    disclosure_check = "controller_visibility",
                    "member disclosure check unavailable"
                )
            })?
        {
            return Ok(false);
        }
    } else if ordinary_agent_read_ceiling(purpose) && !is_shared_realm_genesis(row) {
        // Ordinary membership proves a read source. Current read constraints
        // can still withhold the canonical bytes while preserving their Commit.
        let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read_accepted(
            conn,
            &row.event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
            caller,
        )
        .await?;
        if let Err(error) = cut.require_membership_read_constraints(&row.event, at, None) {
            if error.conflict_code() == Some(coland_storage::ConflictCode::CapabilityDenied) {
                return Ok(false);
            }
            return Err(error);
        }
    }
    crate::boxed_future(|| member_event_visible_in_connection(conn, row, caller, at))
        .await
        .inspect_err(|_| {
            tracing::warn!(
                disclosure_check = "member_visibility",
                "member disclosure check unavailable"
            )
        })
}

fn governing_mls_source(
    peer: &arkret_wire::DidCoreId,
    owner: &arkret_wire::AccountId,
    agent: &arkret_wire::AccountId,
    target: &arkret_wire::StreamCommit,
    pair: Option<&crate::agent_interaction_current_states::GovernedJoinPair>,
) -> Option<arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef> {
    let target_realm_id = target.require_realm_id().ok()?.clone();
    use arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef;
    let pair = pair?;
    if target.stream_ref
        != (arkret_wire::StreamRef::Realm {
            realm_id: target_realm_id.clone(),
        })
        || &agent.station_id != peer
        || &owner.station_id != peer
        || agent == owner
        || owner != &pair.controller
        || pair.agent_commit.event_ref == pair.controller_commit.event_ref
        || [&pair.controller_commit, &pair.agent_commit]
            .iter()
            .any(|join| {
                join.realm_id() != Some(&target_realm_id)
                    || join.stream_ref
                        != (arkret_wire::StreamRef::Realm {
                            realm_id: target_realm_id.clone(),
                        })
                    || join.governance_generation != target.governance_generation
                    || join.authority_ref != target.authority_ref
                    || join.stream_position > target.stream_position
            })
    {
        return None;
    }
    Some(IssuerAuthorityRef::OwnedAgent {
        realm_id: target_realm_id.clone(),
        controller_account_id: owner.clone(),
        controller_join_event_id: pair.controller_commit.event_ref.clone(),
        agent_join_event_id: pair.agent_commit.event_ref.clone(),
    })
}

pub(crate) fn ordinary_agent_read_ceiling(
    purpose: Option<arkret_models_kernel::events_payloads::realm::RealmPurpose>,
) -> bool {
    use arkret_models_kernel::events_payloads::realm::RealmPurpose;
    // Independent Direct and control Realms retain their dedicated read source.
    // An unknown role cannot exempt a known Agent from current evidence checks.
    !matches!(
        purpose,
        Some(
            RealmPurpose::DirectConversation
                | RealmPurpose::PrincipalControl
                | RealmPurpose::AgentControl
        )
    )
}

pub(crate) async fn member_event_visible_in_connection(
    conn: &mut AsyncPgConnection,
    row: &CommittedEventFullView,
    caller: &arkret_wire::ActorId,
    _at: arkret_canonical::Timestamp,
) -> PersistenceResult<bool> {
    let event = &row.event;
    if matches!(
        event.kind,
        arkret_wire::EventKind::RelationCreate
            | arkret_wire::EventKind::RelationReplace
            | arkret_wire::EventKind::RelationUpdate
            | arkret_wire::EventKind::RelationTombstone
    ) && !crate::relation_disclosure::event_visible_in_connection(conn, event, caller).await?
    {
        return Ok(false);
    }
    if let Some(ref sidecar_id) =
        crate::sidecar_authority_cut::private_id(conn, &row.commit.stream_ref.scope_ref()).await?
    {
        if row.commit.stream_ref
            != event
                .stream_ref()
                .map_err(PersistenceError::wire_validation)?
        {
            return Ok(false);
        }
        let project = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
        let floor = crate::sidecar_authority_cut::caller_floor_in_connection(
            conn, &project, sidecar_id, caller,
        )
        .await?;
        if let Some(floor) = floor {
            return Ok(row.commit.stream_position >= floor.oldest_position);
        }
        return crate::sidecar_access::handshake_event_in_connection(conn, event, caller).await;
    }
    if author_private_source(event) {
        return Ok(&event.actor_id == caller);
    }
    if event.kind == arkret_wire::EventKind::StrandWatchSet {
        let watch: arkret_models_collaboration::events_payloads::strand::StrandWatchSetPayload =
            serde_json::from_value(
                serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
            )
            .map_err(PersistenceError::database)?;
        // Ordinary scans carry no accepted watch-audit read pairing. A public
        // new value does not publish a private CAS preimage in canonical bytes.
        use arkret_wire::StrandWatchLevel;
        let public = |level, level_public| {
            matches!(
                level,
                Some(StrandWatchLevel::All | StrandWatchLevel::Participating)
            ) && level_public == Some(true)
        };
        return Ok(&event.actor_id == caller
            || (public(watch.level, watch.level_public)
                && watch.expected_value.as_ref().is_none_or(|previous| {
                    previous
                        .as_option()
                        .is_some_and(|value| public(Some(value.level), value.level_public))
                })));
    }
    Ok(&event.actor_id == caller
        || crate::snapshot_disclosure_gate::member_shared_event_kind(&event.kind))
}

/// Commits among `$1` whose Event this Station withholds.
pub(crate) const WITHHELD_COMMITS_SQL: &str = "\
    SELECT commit_row.commit_id FROM stream_commits commit_row \
    JOIN canonical_events event_row ON event_row.pk = commit_row.event_pk \
    CROSS JOIN LATERAL (SELECT CASE event_row.kind \
        WHEN 'ak.message.create' \
          THEN 'ak:message:' || substr(event_row.envelope->>'event_id', 10) \
        WHEN 'ak.message.revise' \
          THEN event_row.envelope->'payload'->>'message_id' \
      END AS message_id) target \
    WHERE commit_row.commit_id = ANY($1) \
      AND (EXISTS (SELECT 1 FROM retention_tombstones tombstone \
                   WHERE tombstone.event_id = event_row.id) \
        OR EXISTS (SELECT 1 FROM object_redaction_current_states redaction \
                   WHERE redaction.realm_id = event_row.realm_id \
                     AND redaction.target_ref IN (target.message_id, \
                                                  event_row.envelope->>'event_id')))";

/// Apply the committed-event disclosure decision to rows read at the caller's
/// cut, preserving their order and every Commit.
pub(crate) async fn disclose_in_connection(
    conn: &mut AsyncPgConnection,
    rows: Vec<CommittedEventFullView>,
) -> PersistenceResult<Vec<CommittedEventView>> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let commit_ids = rows
        .iter()
        .map(|row| row.commit.commit_id.as_str().to_owned())
        .collect::<Vec<_>>();
    let withheld = withheld_commit_ids_in_connection(conn, &commit_ids).await?;
    let mut disclosed = Vec::with_capacity(rows.len());
    let mut call_facts = Default::default();
    for row in rows {
        disclosed.push(
            if withheld.contains(row.commit.commit_id.as_str())
                || !crate::call_state_current_states::scope::disclose_original(
                    conn,
                    &row,
                    &mut call_facts,
                )
                .await?
            {
                CommittedEventView::Withheld(CommittedEventWithheldView {
                    commit: row.commit,
                    event_disclosure: EventDisclosure {
                        status: EventDisclosureStatus::Withheld,
                    },
                })
            } else {
                CommittedEventView::Full(row)
            },
        );
    }
    Ok(disclosed)
}

/// Reuse the canonical byte withdrawal decision for content current carriers
/// without fetching or disclosing their Event bytes.
pub(crate) async fn withheld_commit_ids_in_connection(
    conn: &mut AsyncPgConnection,
    commit_ids: &[String],
) -> PersistenceResult<std::collections::BTreeSet<String>> {
    if commit_ids.is_empty() {
        return Ok(Default::default());
    }
    Ok(sql_query(WITHHELD_COMMITS_SQL)
        .bind::<Array<Text>, _>(commit_ids)
        .load::<WithheldRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?
        .into_iter()
        .map(|row| row.commit_id)
        .collect())
}

/// [`disclose_in_connection`] for a joined member of the Realm reading its
/// Realm stream: another actor's Event of a kind not disclosed to every
/// member is withheld as well.
pub(crate) async fn disclose_to_member_in_connection(
    conn: &mut AsyncPgConnection,
    rows: Vec<CommittedEventFullView>,
    caller: &arkret_wire::ActorId,
) -> PersistenceResult<Vec<CommittedEventView>> {
    let mut disclosed = Vec::with_capacity(rows.len());
    for item in disclose_in_connection(conn, rows).await? {
        let CommittedEventView::Full(row) = item else {
            disclosed.push(item);
            continue;
        };
        let full = crate::boxed_future(|| {
            full_event_for_member(
                conn,
                &row,
                caller,
                arkret_canonical::Timestamp::now(),
                MemberReadSite::Local,
            )
        })
        .await?;
        disclosed.push(if full {
            CommittedEventView::Full(row)
        } else {
            CommittedEventView::Withheld(CommittedEventWithheldView {
                commit: row.commit,
                event_disclosure: EventDisclosure {
                    status: EventDisclosureStatus::Withheld,
                },
            })
        });
    }
    Ok(disclosed)
}

#[cfg(test)]
mod tests {
    use arkret_models_kernel::events_payloads::realm::RealmPurpose;

    use super::ordinary_agent_read_ceiling;

    #[test]
    fn governing_peer_mls_requires_both_current_joins_on_the_target_cut() {
        use arkret_wire::{AccountId, StreamCommit};

        use crate::agent_interaction_current_states::GovernedJoinPair;
        let fixture = arkret_schema_conformance::spec_json_artifact(
            "fixtures/security-transaction-resilience-fixture.json",
        )
        .unwrap();
        let rows = &fixture["single_submit_recovery_kat"]["native_commits"];
        let owner: AccountId = serde_json::from_value(serde_json::json!({
            "principal_id":"ak:did_core:web:controller.example", "station_id":"ak:did_core:web:home.example"
        })).unwrap();
        let mut agent = owner.clone();
        agent.principal_id = "ak:did_core:web:agent.example".parse().unwrap();
        let controller_commit: StreamCommit = serde_json::from_value(rows[0].clone()).unwrap();
        let agent_commit: StreamCommit = serde_json::from_value(rows[1].clone()).unwrap();
        let target = agent_commit.clone();
        let mut pair = GovernedJoinPair {
            controller: owner.clone(),
            controller_commit,
            agent_commit,
        };
        let source = |peer, pair: Option<&GovernedJoinPair>| {
            super::governing_mls_source(peer, &owner, &agent, &target, pair)
        };
        assert!(source(&owner.station_id, Some(&pair)).is_some());
        assert!(source(&owner.station_id, None).is_none());
        assert!(source(&agent.principal_id, Some(&pair)).is_none());
        pair.agent_commit.governance_generation += 1;
        assert!(source(&owner.station_id, Some(&pair)).is_none());
        pair.agent_commit = target.clone();
        pair.controller_commit = target.clone();
        assert!(source(&owner.station_id, Some(&pair)).is_none());
    }

    #[test]
    fn collaboration_and_unknown_roles_do_not_bypass_agent_read_ceiling() {
        assert!(ordinary_agent_read_ceiling(Some(
            RealmPurpose::Collaboration
        )));
        assert!(ordinary_agent_read_ceiling(None));
        for purpose in [
            RealmPurpose::DirectConversation,
            RealmPurpose::PrincipalControl,
            RealmPurpose::AgentControl,
        ] {
            assert!(!ordinary_agent_read_ceiling(Some(purpose)));
        }
    }
}
