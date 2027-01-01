//! Caller-aware snapshots from one REPEATABLE READ authority cut.
//!
//! Realm membership and exact Sidecar authority determine visible streams;
//! hidden scope objects, member rows, heads and floors are omitted together.
//! Current rows retain their source stream and revision, including state
//! below that stream's history floor. Message content is constrained by its
//! original accepted scope, covering position, retention and redaction overlay.
//!
//! Every installed current family and the installed handoff tenure are audited.
//! Unsupported families remain unproved. Bootstrap changes only its own
//! join stream's history floor (`federation.md` section 4.1.1).

use arkret_wire::{
    AccountId, ActorId, CurrentSelector, CurrentState, EventKind, ReadableFloor, RealmId,
    StreamHistoryFloor, StreamRef,
};
use diesel::sql_types::Text as SqlText;
mod pins;

use super::{
    AsyncConnection, AsyncPgConnection, Bool, Jsonb, OptionalExtension, PersistenceError,
    PersistenceResult, PgPool, PgTransactionError, QueryableByName, RunQueryDsl, Text, pg_conn,
    sql_query,
};

#[cfg(test)]
/// Event kinds whose admission writes only disclosed current families. Any
/// other accepted kind refuses the cut rather than risk an omitted result.
pub(crate) const DISCLOSED_EVENT_KINDS: &[EventKind] = &[
    EventKind::RealmCreate,
    EventKind::ActorProfileCreate,
    EventKind::ActorProfileUpdate,
    EventKind::RealmProfile,
    EventKind::RealmSettingsUpdate,
    EventKind::RealmLifecycleSet,
    EventKind::PolicySet,
    EventKind::RealmAlias,
    EventKind::ActorProfileRealmOverride,
    EventKind::MemberState,
    EventKind::MemberIdentityUpdate,
    EventKind::AppletRegistration,
    EventKind::InviteCreate,
    EventKind::InviteRevoke,
    EventKind::InviteCancel,
    EventKind::InviteAccept,
    EventKind::RealmInviteLinkCreate,
    EventKind::RealmInviteLinkRevoke,
    EventKind::RealmInviteLinkAccept,
    EventKind::CapabilityGrant,
    EventKind::CapabilityRevoke,
    EventKind::CapabilityRelinquish,
    EventKind::StrandCreate,
    EventKind::StrandUpdate,
    EventKind::StrandTracksUpdate,
    EventKind::RsvpSet,
    EventKind::StrandArchive,
    EventKind::StrandRestore,
    EventKind::StrandStageSet,
    EventKind::StrandMove,
    EventKind::StrandReorder,
    EventKind::SpaceRebalanceRanks,
    EventKind::SpaceCreate,
    EventKind::SpaceUpdate,
    EventKind::SchemaDefine,
    EventKind::SpaceArchive,
    EventKind::SpaceRestore,
    EventKind::MessageCreate,
    EventKind::MessageRevise,
    EventKind::MessageRedact,
    EventKind::PollClose,
    EventKind::ReactionAdd,
    EventKind::ReactionRemove,
    EventKind::PinAdd,
    EventKind::PinRemove,
    EventKind::PinReorder,
    EventKind::MlsGenesis,
    EventKind::MlsCommit,
    EventKind::MimiRoomBinding,
    EventKind::ModerationDecision,
    EventKind::ModerationReviewResolve,
    EventKind::ModerationDecisionLift,
    EventKind::RealmOrganization,
    EventKind::CallCreate,
];

/// Registered shared durable kinds are admitted by their canonical contract,
/// rather than by the subset of writers installed on this Station. Private
/// source material keeps its kind-specific read boundary.
pub(crate) fn member_shared_event_kind(kind: &EventKind) -> bool {
    kind.descriptor().is_some_and(|descriptor| {
        descriptor.wire_scope == arkret_wire::EventWireScope::DurableEvent
    }) && !matches!(
        kind.as_str(),
        arkret_wire::event_kind_str::IDENTITY_ACCOUNTABILITY_GRANT
            | arkret_wire::event_kind_str::AGENT_PROVISION
            | arkret_wire::event_kind_str::AGENT_PAUSE
            | arkret_wire::event_kind_str::AGENT_RESUME
            | arkret_wire::event_kind_str::AGENT_DEACTIVATE
            | arkret_wire::CapabilityActionId::AGENT_KEY_AUTHORIZE
            | arkret_wire::CapabilityActionId::AGENT_KEY_REVOKE
    ) && !kind.as_str().starts_with("ak.realm.actor.")
        && !kind.as_str().starts_with("ak.realm.ghost.")
        && !kind.as_str().starts_with("ak.device.")
        && !kind.as_str().starts_with("ak.consent.")
}

/// Every typed-current table this Station installs. A new family could be
/// written by an admitted Event, so it must be classified here before any
/// Snapshot is signed again.
const AUDITED_FAMILIES: &[&str] = &[
    // Private control currents are excluded from ordinary snapshot SQL.
    "realm_actor_current_states",
    "realm_ghost_current_states",
    // Only private_current_rows reads these families for an authorized Sidecar
    // stream. A source Realm has no disclosure rights over its controllers' rows.
    "sidecar_current_states",
    "sidecar_context_current_states",
    "sidecar_exchange_controls_current_states",
    "relation_current_states",
    // A reaction set is state disclosed with its target Message's exact scope.
    "message_reactions_current_states",
    "pin_current_states",
    "realm_authority_root_current_states",
    "capability_grant_current_states",
    "realm_policy_bundle_current_states",
    "schema_definition_current_states",
    // Exact Realm-bound Access, Moderation and Agent policies are shared state.
    "policy_current_states",
    "policy_action_current_states",
    // Controller-PCR confirmation state has no ordinary Realm disclosure carrier.
    "agent_action_approval_current_states",
    "mimi_room_binding_current_states",
    "realm_link_current_states",
    "member_state_current_states",
    "member_identity_updates_current_states",
    "applet_registration_current_states",
    "call_state_current_states",
    "call_component_current_states",
    "realm_media_service_current_states",
    "strand_current_states",
    "strand_watch_current_states",
    "strand_position_current_states",
    "rsvp_current_states",
    "space_current_states",
    "space_parent_current_states",
    "message_revision_current_states",
    "mls_group_current_states",
    "object_redaction_current_states",
    "invite_lifecycle_current_states",
    "invite_live_target_current_states",
    "invite_directed_invitee_current_states",
    // Public link definition, lifecycle and uses follow the Realm stream boundary.
    "realm_invite_link_current_states",
    // Reports and proofs have a separate exact-scope moderator disclosure gate.
    "moderation_state_current_states",
    "realm_organization_current_states",
    "realm_bootstrap_current_states",
    "actor_profile_realm_override_current_states",
    "agent_status_current_states",
    "agent_interaction_current_states",
    "agent_key_current_states",
    "key_backup_active_series_current_states",
    // Principal resolution is private PCR state, never ordinary Realm disclosure.
    "principal_resolution_current_states",
    "pcr_device_generation_current_states",
    "pcr_device_authorization_current_states",
    // Ordinary scope Profiles are shared; PCR identity remains private.
    "actor_profile_current_states",
    "identity_accountability_current_states",
    // Controller-PCR Agent provisioning state: likewise never in an ordinary
    // collaboration Realm.
    "agent_provisioning_current_states",
    "agent_pcr_genesis_declaration_current_states",
    "agent_selector_claim_current_states",
    // Direct Conversation binding is visible only to its exact participants.
    "direct_conversation_binding_current_states",
    // Holder-private PCR Consent is outside ordinary Realm disclosure.
    "consent_current_states",
];

/// A committed kind of the Realm outside [`DISCLOSED_EVENT_KINDS`].
pub(crate) fn undisclosed_kind_sql() -> String {
    let disclosed_kinds = EventKind::ALL
        .iter()
        .filter(|kind| {
            kind.descriptor().is_some_and(|descriptor| {
                descriptor.wire_scope == arkret_wire::EventWireScope::DurableEvent
            })
        })
        .map(|kind| format!("'{}'", kind.as_str()))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "SELECT kind FROM stream_commit_event_kinds \
         WHERE realm_id=$1 AND kind NOT IN ({disclosed_kinds},'ak.strand.watch.set') LIMIT 1"
    )
}

/// Whether a StreamCommit of the Realm names an Event that is not committed.
pub(crate) const UNSETTLED_COMMIT_SQL: &str = "SELECT EXISTS(SELECT 1 FROM canonical_events \
     event_row JOIN stream_commits commit_row ON commit_row.event_pk = event_row.pk \
     WHERE event_row.realm_id=$1 AND event_row.state <> 'committed') AS present";

#[derive(QueryableByName)]
struct TableNameRow {
    #[diesel(sql_type = SqlText)]
    tablename: String,
}

#[derive(QueryableByName)]
struct TenureRow {
    #[diesel(sql_type = SqlText)]
    service_id: String,
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    generation: i64,
}

#[derive(QueryableByName)]
struct PresenceRow {
    #[diesel(sql_type = Bool)]
    present: bool,
}

#[derive(QueryableByName)]
struct KindRow {
    #[diesel(sql_type = SqlText)]
    kind: String,
}

/// What one cut says about the Realm and the caller beyond its candidate
/// material.
pub(crate) struct DisclosureFacts {
    readable_pin_notes: pins::ReadableNotes,
    /// Content carriers withheld by retention or redaction at this same cut.
    pub(crate) withheld_content_commits: std::collections::BTreeSet<String>,
    /// Original accepted Message creation scopes, including revised carriers.
    readable_targets: std::collections::BTreeSet<String>,
    pub(crate) message_streams: std::collections::BTreeMap<arkret_wire::MessageId, StreamRef>,
    pub(crate) call_creations: std::collections::BTreeMap<arkret_wire::CallId, CallCreationFact>,
    pub(crate) sidecar_floors: std::collections::BTreeMap<arkret_wire::RealmId, ReadableFloor>,
    /// Pending desired recipients may learn public MLS current, never content.
    pub(crate) sidecar_public_floors:
        std::collections::BTreeMap<arkret_wire::RealmId, ReadableFloor>,
    pub(crate) owned_sidecars: std::collections::BTreeSet<arkret_wire::RealmId>,
    /// Report subjects whose exact scope's moderator grant is proved at this cut.
    /// Encrypted target subjects authorized through their actual signed scopes.
    pub(crate) relation_subjects: std::collections::BTreeSet<arkret_wire::RelationId>,
    /// The caller's readable floor on the Realm stream, `None` when the caller
    /// is not a currently joined member or the floor is not provable.
    pub(crate) caller_floor: Option<ReadableFloor>,
    /// An accepted Event whose kind is outside [`DISCLOSED_EVENT_KINDS`].
    pub(crate) undisclosed_kind: Option<String>,
    /// A family without a disclosure rule holds a row of this Realm.
    pub(crate) undisclosed_family_row: bool,
}

pub(crate) struct CallCreationFact {
    stream: StreamRef,
    initial_state: arkret_models_collaboration::events_payloads::call::CallLifecycleState,
}

/// Read the candidate material and the disclosure facts from one MVCC cut.
pub async fn account_snapshot_material(
    pool: &PgPool,
    realm_id: &RealmId,
    account: &AccountId,
) -> PersistenceResult<Option<coland_storage::RealmStateSnapshotMaterial>> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        account_snapshot_material_in_connection(conn, realm_id, account)
            .await
            .map_err(Into::into)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

/// A continuation cannot mint a replacement window below its validated cut.
/// This check issues nothing and never classifies missing evidence as stale.
pub(crate) async fn account_continuation_heads_covered(
    pool: &PgPool,
    realm_id: &RealmId,
    account: &AccountId,
    minimum_heads: &[arkret_wire::CommitStreamHead],
) -> PersistenceResult<bool> {
    if minimum_heads.is_empty() {
        return Ok(true);
    }
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        let material = match account_snapshot_material_in_connection(conn, realm_id, account).await
        {
            Ok(Some(material)) => material,
            Ok(None) => return Ok(false),
            Err(error) => {
                // A proved membership loss must reach the ordinary unavailable
                // response, not be mistaken for an unproved storage failure.
                let Some(material) =
                    crate::authority_commit::realm_state_snapshot_material_in_connection(
                        conn, realm_id,
                    )
                    .await?
                else {
                    return Ok(false);
                };
                let caller = ActorId::account(account.clone());
                let membership = material
                    .current_state_entries
                    .iter()
                    .find_map(|entry| match entry {
                        CurrentState::Value {
                            selector: CurrentSelector::MemberState { actor_id },
                            value,
                            ..
                        } if actor_id == &caller => Some(value),
                        _ => None,
                    })
                    .map(|value| {
                        serde_json::from_value::<arkret_wire::MemberStateValue>(value.clone())
                    })
                    .transpose()
                    .map_err(PersistenceError::database)?;
                if membership
                    .is_some_and(|current| current.membership != arkret_wire::MembershipState::Join)
                    && continuation_heads_covered_in_material(
                        conn,
                        realm_id,
                        &material,
                        minimum_heads,
                    )
                    .await?
                {
                    return Ok(true);
                }
                return Err(error.into());
            }
        };
        continuation_heads_covered_in_material(conn, realm_id, &material, minimum_heads)
            .await
            .map_err(Into::into)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

pub(crate) async fn continuation_heads_covered_in_material(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    material: &coland_storage::RealmStateSnapshotMaterial,
    minimum_heads: &[arkret_wire::CommitStreamHead],
) -> PersistenceResult<bool> {
    for required in minimum_heads {
        let is_sidecar =
            crate::sidecar_authority_cut::private_id(conn, &required.stream_ref.scope_ref())
                .await?
                .is_some();
        if (is_sidecar
            && (material.visible_stream_heads.len() != 1
                || material.visible_stream_heads[0].stream_ref != required.stream_ref))
            || (!is_sidecar
                && required
                    .stream_ref
                    .realm_id()
                    .is_some_and(|id| id != realm_id))
        {
            return Ok(false);
        }
        let Some(current) = material
            .visible_stream_heads
            .iter()
            .find(|head| head.stream_ref == required.stream_ref)
        else {
            // A formerly visible private stream may no longer be owed.
            continue;
        };
        if current.stream_position < required.stream_position
            || (current.stream_position == required.stream_position
                && current.commit_id != required.commit_id)
        {
            return Ok(false);
        }
        if material
            .retention_and_history_floor
            .stream_floors
            .iter()
            .any(|floor| {
                floor.stream_ref == required.stream_ref
                    && required.stream_position < floor.oldest_position
            })
        {
            // Preserve the existing retained-floor/resync contract.
            continue;
        }
        let position = i64::try_from(required.stream_position)
            .map_err(|_| rejected("continuation head exceeds the stored position range"))?;
        let present = sql_query(
            "SELECT (EXISTS(SELECT 1 FROM stream_commits c \
                 LEFT JOIN canonical_events e ON e.pk=c.event_pk \
                 WHERE c.stream_key=$1 AND c.stream_position=$2 AND c.commit_id=$3 \
                   AND c.stream_ref=$4 \
                   AND c.commit_json->>'commit_id'=c.commit_id \
                   AND c.commit_json->>'stream_position'=c.stream_position::text \
                   AND c.commit_json->'stream_ref'=c.stream_ref \
                   AND (c.event_pk IS NULL OR (e.state='committed' \
                     AND c.commit_json->>'event_id'=e.envelope->>'event_id'))) \
                 OR EXISTS(SELECT 1 FROM replica_stream_anchors a \
                 WHERE a.stream_key=$1 AND a.anchor_stream_position=$2 \
                   AND a.anchor_commit_id=$3)) AS present",
        )
        .bind::<Text, _>(crate::authority_commit::stream_key(&required.stream_ref)?)
        .bind::<diesel::sql_types::BigInt, _>(position)
        .bind::<Text, _>(required.commit_id.as_str())
        .bind::<Jsonb, _>(
            serde_json::to_value(&required.stream_ref).map_err(PersistenceError::database)?,
        )
        .get_result::<PresenceRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?
        .present;
        if !present {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Issue the complete signed Snapshot to `account` at one durable cut. The
/// governing row is share-locked first, so no handoff can commit between the
/// tenure check, the disclosure proof, the signature, and the issuance write.
/// An unchanged cut returns the object already issued to the Account for it.
pub async fn issue_account_snapshot(
    pool: &PgPool,
    realm_id: &RealmId,
    account: &AccountId,
    issuer: &arkret_wire::DidCoreId,
    sign: coland_storage::RealmStateSnapshotSigner<'_>,
) -> PersistenceResult<Option<arkret_wire::RealmStateSnapshot>> {
    issue_snapshot(
        pool,
        realm_id,
        &ActorId::account(account.clone()),
        issuer,
        sign,
        None,
    )
    .await
}

/// Native scope selection is part of the material signed at this cut, never
/// a rewritten foreign Snapshot or a client-supplied authorization assertion.
pub(crate) async fn issue_native_snapshot(
    pool: &PgPool,
    endpoint: &coland_storage::AppletManagedDeviceScopeGuard,
    issuer: &arkret_wire::DidCoreId,
    expiry: arkret_canonical::Timestamp,
    sign: coland_storage::RealmStateSnapshotSigner<'_>,
) -> PersistenceResult<Option<arkret_wire::RealmStateSnapshot>> {
    let result = issue_snapshot(
        pool,
        endpoint
            .effective_scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &endpoint.authority.actor_id,
        issuer,
        sign,
        Some((endpoint, expiry)),
    )
    .await;
    tracing::debug!(target: "coland_storage_postgres::applet_content_delivery",
        available = result.as_ref().is_ok_and(|value| value.is_some()),
        reason = ?result.as_ref().err().map(ToString::to_string),
        "native snapshot issuance finished");
    result
}

async fn issue_snapshot(
    pool: &PgPool,
    realm_id: &RealmId,
    actor: &ActorId,
    issuer: &arkret_wire::DidCoreId,
    sign: coland_storage::RealmStateSnapshotSigner<'_>,
    native: Option<(
        &coland_storage::AppletManagedDeviceScopeGuard,
        arkret_canonical::Timestamp,
    )>,
) -> PersistenceResult<Option<arkret_wire::RealmStateSnapshot>> {
    let mut conn =
        crate::issued_realm_snapshots::SnapshotIssuanceConnection::acquire(pool, realm_id).await?;
    let result = conn
        .transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *conn)
                .await?;
            if let Some((endpoint, _)) = native {
                crate::boxed_future(|| {
                    crate::applet_content_delivery::lock_snapshot_device_authorities(
                        conn, issuer, endpoint,
                    )
                })
                .await?;
            }
            // Issuance and issued-snapshot GC exclude each other (0441).
            crate::sync_cursor::retention::lock(conn, false).await?;
            let Some(tenure) = sql_query(
                "SELECT service_id, generation FROM realm_authorities \
             WHERE realm_id=$1 FOR SHARE",
            )
            .bind::<Text, _>(realm_id.as_str())
            .get_result::<TenureRow>(&mut *conn)
            .await
            .optional()?
            else {
                return Ok(None);
            };
            crate::pcr_private_authority::validate_installed_governance(conn, realm_id).await?;
            let Some(material) =
                actor_snapshot_material_in_connection(conn, realm_id, actor).await?
            else {
                return Ok(None);
            };
            let (material, native_proofs) = if let Some((endpoint, expiry)) = native {
                let (material, proofs) = crate::boxed_future(|| {
                    crate::applet_content_delivery::snapshot_material_for_device(
                        conn, issuer, endpoint, expiry, material,
                    )
                })
                .await?;
                (material, Some(proofs))
            } else {
                (material, None)
            };
            if i64::try_from(material.governance_generation).ok() != Some(tenure.generation) {
                return Err(rejected("material generation differs from the locked tenure").into());
            }
            crate::issued_realm_snapshots::require_actor_snapshot_serving_cut(
                conn,
                actor,
                issuer,
                &tenure.service_id,
                &material,
            )
            .await?;
            if tenure.service_id != issuer.as_str() {
                return crate::issued_realm_snapshots::served_current_snapshot(
                    conn,
                    actor.as_account_id().ok_or_else(|| {
                        rejected("Realm actor reads require the governing Station")
                    })?,
                    issuer,
                    &material,
                )
                .await?
                .map(Some)
                .ok_or_else(|| {
                    rejected("the current governing Snapshot has not been installed").into()
                });
            }
            if material.governance_generation > 0 {
                let full = crate::authority_commit::realm_state_snapshot_material_in_connection(
                    conn, realm_id,
                )
                .await?
                .ok_or_else(|| rejected("the governing handoff material is unavailable"))?;
                prove_handoff_tenure_in_connection(conn, &full).await?;
            }
            if let Some(existing) =
                crate::issued_realm_snapshots::matching_actor_head(conn, actor, &material, None)
                    .await?
            {
                crate::issued_realm_snapshots::recheck_actor_disclosure_in_connection(
                    conn, actor, issuer, &existing,
                )
                .await?;
                if native_proofs.as_ref().is_some_and(|proofs| {
                    proofs
                        .iter()
                        .any(|proof| !proof.permits_at(arkret_canonical::Timestamp::now()))
                }) {
                    return Err(rejected("native snapshot permission expired before reuse").into());
                }
                return Ok(Some(existing));
            }
            let snapshot = sign(&material)?;
            if !coland_storage::signed_snapshot_matches_material(&snapshot, &material) {
                return Err(PersistenceError::Internal(
                    "snapshot signer changed the proved disclosure material".to_owned(),
                )
                .into());
            }
            coland_storage::enforce_inline_realm_state_snapshot_capacity(&snapshot)?;
            let issued = crate::issued_realm_snapshots::issue_actor_head_in_connection(
                conn, actor, &material, snapshot,
            )
            .await?;
            if native_proofs.as_ref().is_some_and(|proofs| {
                proofs
                    .iter()
                    .any(|proof| !proof.permits_at(arkret_canonical::Timestamp::now()))
            }) {
                return Err(rejected(
                    "native snapshot permission expired before issuance committed",
                )
                .into());
            }
            Ok(Some(issued))
        })
        .await
        .map_err(crate::issued_realm_snapshots::snapshot_transaction_error);
    conn.finish(result).await
}

#[derive(QueryableByName)]
struct JoinPositionRow {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    current_stream_position: i64,
    #[diesel(sql_type = diesel::sql_types::Jsonb)]
    stream_ref: serde_json::Value,
}

/// Material for `ak.peer.realm_join.read.bootstrap.v1` (`federation.md`
/// §4.1.1, member Station bootstrap): the member Account's complete
/// disclosure at one cut, with an ordinary join-position prefix or the exact
/// registered founding-unit position-zero prefix. `None` unless `membership_commit_id` is still the
/// member's current joined membership.
async fn current_bootstrap_join_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    account: &AccountId,
    membership_commit_id: &arkret_wire::StreamCommitId,
) -> PersistenceResult<Option<JoinPositionRow>> {
    sql_query(
        "SELECT membership.current_stream_position,covering.stream_ref FROM ( \
             SELECT current_stream_position,current_commit_id FROM member_state_current_states \
             WHERE realm_id=$1 AND member_id=$2 AND membership='join' AND current_commit_id=$3 \
             ) membership JOIN stream_commits covering ON covering.realm_id=$1 \
             AND covering.commit_id=membership.current_commit_id \
             AND covering.stream_position=membership.current_stream_position",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(ActorId::account(account.clone()).to_string())
    .bind::<Text, _>(membership_commit_id.as_str())
    .get_result::<JoinPositionRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)
}

pub(crate) async fn member_station_bootstrap_floor(
    pool: &PgPool,
    realm_id: &RealmId,
    account: &AccountId,
    membership_commit_id: &arkret_wire::StreamCommitId,
) -> PersistenceResult<Option<u64>> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        let current =
            current_bootstrap_join_in_connection(conn, realm_id, account, membership_commit_id)
                .await?;
        let Some(join) = current else {
            return Ok(None);
        };
        let stream: StreamRef =
            serde_json::from_value(join.stream_ref).map_err(PersistenceError::database)?;
        Ok(Some(
            crate::account_stream_scan::bootstrap_floor_in_connection(
                conn,
                realm_id,
                &stream,
                membership_commit_id.as_str(),
                join.current_stream_position,
            )
            .await?,
        ))
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

pub async fn member_station_bootstrap_material(
    pool: &PgPool,
    realm_id: &RealmId,
    account: &AccountId,
    membership_commit_id: &arkret_wire::StreamCommitId,
) -> PersistenceResult<Option<coland_storage::RealmStateSnapshotMaterial>> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        let Some(join) =
            current_bootstrap_join_in_connection(conn, realm_id, account, membership_commit_id)
                .await?
        else {
            return Ok(None);
        };
        let Some(mut material) =
            account_snapshot_material_in_connection(conn, realm_id, account).await?
        else {
            return Ok(None);
        };
        let join_position = u64::try_from(join.current_stream_position).map_err(|_| {
            PersistenceError::Internal("stored join position is negative".to_owned())
        })?;
        let stream: StreamRef =
            serde_json::from_value(join.stream_ref).map_err(PersistenceError::database)?;
        let floor = crate::account_stream_scan::bootstrap_floor_in_connection(
            conn,
            realm_id,
            &stream,
            membership_commit_id.as_str(),
            join.current_stream_position,
        )
        .await?;
        anchor_bootstrap_join(
            &mut material,
            &stream,
            membership_commit_id,
            join_position,
            floor,
        )?;
        Ok(Some(material))
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

/// A bootstrap prefix anchors only its exact stream; other readable streams
/// retain their independent positions and history floors.
fn anchor_bootstrap_join(
    material: &mut coland_storage::RealmStateSnapshotMaterial,
    stream: &StreamRef,
    commit_id: &arkret_wire::StreamCommitId,
    position: u64,
    floor_position: u64,
) -> PersistenceResult<()> {
    if stream
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != &material.realm_id
    {
        return Err(rejected("bootstrap join is outside its Realm"));
    }
    let head = material
        .visible_stream_heads
        .iter()
        .find(|head| &head.stream_ref == stream)
        .ok_or_else(|| rejected("bootstrap join stream is not visible"))?;
    if position > head.stream_position
        || (position == head.stream_position && commit_id != &head.commit_id)
    {
        return Err(rejected(
            "bootstrap join is outside the visible stream prefix",
        ));
    }
    let floor = material
        .retention_and_history_floor
        .stream_floors
        .iter_mut()
        .find(|floor| &floor.stream_ref == stream)
        .ok_or_else(|| rejected("bootstrap join stream has no authorized floor"))?;
    if floor_position > position || (floor_position != 0 && floor_position != position) {
        return Err(rejected(
            "bootstrap floor does not bind the registered opening unit",
        ));
    }
    floor.oldest_position = floor_position;
    material.current_state_entries.retain(|row| {
        !matches!(row,
            CurrentState::Value { selector: CurrentSelector::MessageRevision { .. }, revision, .. }
            if revision.stream_position < floor_position
        )
    });
    // This bootstrap narrows the reader's floor again. A prior carrier
    // verdict cannot prove disclosure at the new floor.
    pins::restrict(
        material,
        |_| false,
        |_, _, note| &note.stream_ref != stream || note.stream_position >= floor_position,
    )
}

/// The Account's disclosed material on the caller's cut.
async fn prove_handoff_tenure_in_connection(
    conn: &mut AsyncPgConnection,
    material: &coland_storage::RealmStateSnapshotMaterial,
) -> PersistenceResult<()> {
    let governance =
        crate::pcr_private_authority::validate_installed_governance(conn, &material.realm_id)
            .await?;
    if material.governance_generation != 0 {
        governance
            .require_transferable()
            .map_err(crate::pcr_private_authority::refused)?;
    }
    if material.governance_generation == 0 {
        return Ok(());
    }
    #[derive(QueryableByName)]
    struct InstalledHandoff {
        #[diesel(sql_type = Jsonb)]
        handoff_json: serde_json::Value,
        #[diesel(sql_type = Jsonb)]
        snapshot_json: serde_json::Value,
    }
    let row = sql_query(
        "SELECT h.handoff_json,s.snapshot_json FROM realm_authorities a \
         JOIN realm_authority_handoffs h ON h.handoff_id=a.last_handoff_ref \
           AND h.realm_id=a.realm_id AND h.to_generation=a.generation AND h.to_service_id=a.service_id \
         JOIN realm_state_snapshots s ON s.snapshot_id=h.handoff_json->>'snapshot_id' \
         WHERE a.realm_id=$1 AND a.generation=$2",
    )
    .bind::<Text, _>(material.realm_id.as_str())
    .bind::<super::BigInt, _>(i64::try_from(material.governance_generation).map_err(PersistenceError::database)?)
    .get_result::<InstalledHandoff>(&mut *conn).await.optional().map_err(PersistenceError::database)?
    .ok_or_else(|| rejected("the nonzero tenure has no complete installed handoff cut"))?;
    let handoff: arkret_wire::RealmAuthorityHandoff =
        serde_json::from_value(row.handoff_json).map_err(rejected)?;
    let snapshot: arkret_wire::RealmStateSnapshot =
        crate::issued_realm_snapshots::load_pages(&mut *conn, row.snapshot_json)
            .await
            .map_err(rejected)?;
    handoff.validate_shape().map_err(rejected)?;
    if snapshot.snapshot_id != handoff.snapshot_ref
        || snapshot.realm_id != material.realm_id
        || snapshot.governance_generation != handoff.from_generation
        || arkret_wire::Hash::new(
            arkret_canonical::canonical_sha256(&snapshot.visible_stream_heads).map_err(rejected)?,
        )
        .map_err(rejected)?
            != handoff.final_stream_heads_digest
        || !snapshot.visible_stream_heads.iter().all(|old| {
            material.visible_stream_heads.iter().any(|head| {
                head.stream_ref == old.stream_ref
                    && (head.stream_position > old.stream_position || head == old)
            })
        })
    {
        return Err(rejected(
            "the nonzero tenure does not extend the complete installed handoff cut",
        ));
    }
    Ok(())
}

/// The Account's disclosed material on the caller's cut.
pub(crate) async fn account_snapshot_material_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    account: &AccountId,
) -> PersistenceResult<Option<coland_storage::RealmStateSnapshotMaterial>> {
    actor_snapshot_material_in_connection(conn, realm_id, &ActorId::account(account.clone())).await
}

async fn require_audited_families_in_connection(
    conn: &mut AsyncPgConnection,
) -> PersistenceResult<()> {
    let families = sql_query(
        "SELECT tablename FROM pg_catalog.pg_tables \
         WHERE schemaname=current_schema() AND tablename LIKE '%_current_states'",
    )
    .load::<TableNameRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if families
        .iter()
        .any(|family| !AUDITED_FAMILIES.contains(&family.tablename.as_str()))
    {
        return Err(rejected("an unaudited typed-current family is installed"));
    }
    Ok(())
}

pub(crate) async fn actor_snapshot_material_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    actor: &ActorId,
) -> PersistenceResult<Option<coland_storage::RealmStateSnapshotMaterial>> {
    actor_snapshot_candidate_in_connection(conn, realm_id, actor, None).await
}

pub(crate) async fn actor_snapshot_candidate_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    actor: &ActorId,
    candidate: Option<coland_storage::RealmStateSnapshotMaterial>,
) -> PersistenceResult<Option<coland_storage::RealmStateSnapshotMaterial>> {
    let materials = crate::boxed_future(|| {
        actor_snapshot_candidates_in_connection(conn, realm_id, actor, vec![candidate])
    })
    .await?;
    match materials {
        None => Ok(None),
        Some(mut materials) if materials.len() == 1 => Ok(materials.pop()),
        Some(_) => Err(rejected(
            "the disclosure cut returned an unexpected candidate count",
        )),
    }
}

pub(crate) async fn actor_snapshot_candidates_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    actor: &ActorId,
    candidates: Vec<Option<coland_storage::RealmStateSnapshotMaterial>>,
) -> PersistenceResult<Option<Vec<coland_storage::RealmStateSnapshotMaterial>>> {
    if candidates.is_empty() {
        return Err(rejected("a disclosure cut requires at least one candidate"));
    }
    crate::agent_management_admission::read_controller_in_connection(
        conn,
        realm_id,
        &actor.clone(),
    )
    .await?;
    let Some(authority_material) =
        crate::authority_commit::realm_state_snapshot_material_in_connection(conn, realm_id)
            .await?
    else {
        return Ok(None);
    };
    crate::pcr_private_authority::validate_installed_governance(conn, realm_id).await?;
    require_audited_families_in_connection(conn).await?;
    let caller = actor.clone();
    let controller = if actor.as_account_id().is_some()
        && crate::committed_disclosure::ordinary_agent_read_ceiling(
            crate::account_stream_scan::realm_purpose(conn, realm_id).await?,
        ) {
        crate::realm_authorization_cut::owned_controller_snapshot_in_connection(
            conn,
            realm_id,
            &caller,
            arkret_canonical::Timestamp::now(),
        )
        .await?
        .map(|controller| {
            controller
                .as_account_id()
                .cloned()
                .ok_or_else(|| rejected("the Agent controller is not an Account"))
        })
        .transpose()?
    } else {
        None
    };
    let mut materials = Vec::with_capacity(candidates.len());
    let mut sources = Vec::new();
    let mut source_ids = std::collections::BTreeSet::new();
    let mut cached_disclosure: Option<(Vec<CurrentState>, SnapshotCandidateDisclosureFacts)> = None;
    for mut candidate in candidates {
        if let Some(candidate) = &mut candidate {
            if candidate.realm_id != *realm_id {
                return Err(rejected("candidate rows belong to another Realm"));
            }
            candidate.visible_stream_heads = authority_material.visible_stream_heads.clone();
        }
        // Exact row equality includes selector, source stream, revision and
        // complete value. Facts proved for these rows at this same cut cover
        // their subset; changed or newly requested rows require fresh facts.
        let reusable = cached_disclosure.as_ref().filter(|(rows, _)| {
            candidate.as_ref().is_some_and(|candidate| {
                candidate
                    .current_state_entries
                    .iter()
                    .all(|row| rows.contains(row))
            })
        });
        let (material, fresh_facts) = if let Some((_, facts)) = reusable {
            (
                disclose_snapshot_candidate_at_facts(actor, &authority_material, candidate, facts)?,
                None,
            )
        } else {
            let facts = crate::boxed_future(|| {
                snapshot_candidate_disclosure_facts_in_connection(
                    conn,
                    realm_id,
                    actor,
                    &authority_material,
                    candidate.as_ref().unwrap_or(&authority_material),
                    controller.as_ref(),
                )
            })
            .await?;
            let material = disclose_snapshot_candidate_at_facts(
                actor,
                &authority_material,
                candidate,
                &facts,
            )?;
            (material, Some(facts))
        };
        if cached_disclosure.is_none() {
            cached_disclosure = Some((
                material.current_state_entries.clone(),
                fresh_facts.expect("first candidate reads its disclosure facts"),
            ));
        }
        if controller.is_some() {
            for row in &material.current_state_entries {
                let CurrentState::Value { revision, .. } = row;
                let event =
                    crate::account_content_delivery::current_source_by_revision_in_connection(
                        conn, realm_id, revision,
                    )
                    .await?;
                if source_ids.insert(event.event_id.clone()) {
                    sources.push(event);
                }
            }
        }
        materials.push(material);
    }
    if let Some(controller) = controller.as_ref() {
        crate::account_content_delivery::require_owned_content_sources_in_connection(
            conn,
            &sources,
            controller,
            actor
                .as_account_id()
                .ok_or_else(|| rejected("owned Agent reader must be an Account"))?,
            arkret_canonical::Timestamp::now(),
            arkret_wire::CapabilityActionId::ObjectRead,
        )
        .await?;
    }
    Ok(Some(materials))
}

struct SnapshotCandidateDisclosureFacts {
    caller: DisclosureFacts,
    owner: Option<(AccountId, DisclosureFacts)>,
}

async fn snapshot_candidate_disclosure_facts_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    actor: &ActorId,
    authority_material: &coland_storage::RealmStateSnapshotMaterial,
    material: &coland_storage::RealmStateSnapshotMaterial,
    controller_account: Option<&AccountId>,
) -> PersistenceResult<SnapshotCandidateDisclosureFacts> {
    let mut facts =
        disclosure_facts_in_connection(conn, realm_id, actor, authority_material, material).await?;
    let owner = if let Some(controller_account) = controller_account {
        let owner_facts = disclosure_facts_in_connection(
            conn,
            realm_id,
            &ActorId::account(controller_account.clone()),
            authority_material,
            material,
        )
        .await?;
        let Some(owner_floor) = owner_facts.caller_floor.as_ref() else {
            return Err(rejected(
                "the Agent controller has no current readable floor",
            ));
        };
        if facts
            .caller_floor
            .as_ref()
            .is_none_or(|floor| floor.oldest_position < owner_floor.oldest_position)
        {
            facts.caller_floor = Some(owner_floor.clone());
        }
        for agent_floors in [&mut facts.sidecar_floors, &mut facts.sidecar_public_floors] {
            agent_floors.retain(|id, floor| {
                let owner_floor = owner_facts
                    .sidecar_floors
                    .get(id)
                    .or_else(|| owner_facts.sidecar_public_floors.get(id));
                let Some(owner_floor) = owner_floor else {
                    return false;
                };
                if floor.oldest_position < owner_floor.oldest_position {
                    *floor = owner_floor.clone();
                }
                true
            });
        }
        Some((controller_account.clone(), owner_facts))
    } else {
        None
    };
    Ok(SnapshotCandidateDisclosureFacts {
        caller: facts,
        owner,
    })
}

fn disclose_snapshot_candidate_at_facts(
    actor: &ActorId,
    authority_material: &coland_storage::RealmStateSnapshotMaterial,
    candidate: Option<coland_storage::RealmStateSnapshotMaterial>,
    facts: &SnapshotCandidateDisclosureFacts,
) -> PersistenceResult<coland_storage::RealmStateSnapshotMaterial> {
    let original_rows = candidate
        .as_ref()
        .map(|material| material.current_state_entries.clone());
    let mut material = candidate.unwrap_or_else(|| authority_material.clone());
    if original_rows.is_some() {
        // A historical slice can omit the membership row. Its current
        // authorization basis is read from the real authority cut, never
        // inferred from missing rows in the archived object. These internal
        // Realm rows are removed before returning the original row slice.
        for row in &authority_material.current_state_entries {
            let CurrentState::Value { selector, .. } = row;
            let required = matches!(
                selector,
                CurrentSelector::RealmGenesis
                    | CurrentSelector::RealmAuthorityRoot
                    | CurrentSelector::RealmSettings
            ) || matches!(selector, CurrentSelector::MemberState { actor_id }
                    if actor_id == actor
                        || facts.owner.as_ref().is_some_and(|(owner, _)| actor_id.as_account_id() == Some(owner)));
            if required
                && !material.current_state_entries.iter().any(|present| {
                    let CurrentState::Value {
                        selector: actual, ..
                    } = present;
                    actual == selector
                })
            {
                material.current_state_entries.push(row.clone());
            }
        }
    }
    let mut disclosed = if let Some((controller_account, owner_facts)) = &facts.owner {
        let owner_material =
            disclose_to_account(material.clone(), controller_account, owner_facts)?;
        // Pin rosters can have distinct authorized subsets at the same revision.
        // Start this family from the controller's entries, then narrow for the Agent.
        for row in &mut material.current_state_entries {
            let CurrentState::Value {
                selector: selector @ CurrentSelector::Pin { .. },
                value,
                ..
            } = row
            else {
                continue;
            };
            if let Some(owner_value) =
                owner_material
                    .current_state_entries
                    .iter()
                    .find_map(|owner| {
                        let CurrentState::Value {
                            selector: owner_selector,
                            value,
                            ..
                        } = owner;
                        (owner_selector == selector).then_some(value)
                    })
            {
                *value = owner_value.clone();
            }
        }
        let mut agent_material = disclose_to_actor(material, actor, &facts.caller)?;
        agent_material
            .visible_stream_heads
            .retain(|head| owner_material.visible_stream_heads.contains(head));
        agent_material.current_state_entries.retain(|row| {
            owner_material.current_state_entries.iter().any(|owner| {
                let CurrentState::Value { selector, .. } = row;
                let CurrentState::Value {
                    selector: owner_selector,
                    ..
                } = owner;
                row == owner
                    || (matches!(selector, CurrentSelector::Pin { .. })
                        && selector == owner_selector)
            })
        });
        // Even an exact row subset must independently retain its required
        // genesis, membership, subjects and complete current-family closure.
        disclose_to_actor(agent_material, actor, &facts.caller)?
    } else {
        disclose_to_actor(material, actor, &facts.caller)?
    };
    if let Some(original_rows) = original_rows {
        disclosed
            .current_state_entries
            .retain(|row| original_rows.contains(row));
    }
    Ok(disclosed)
}

async fn disclosure_facts_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    actor: &ActorId,
    authority_material: &coland_storage::RealmStateSnapshotMaterial,
    material: &coland_storage::RealmStateSnapshotMaterial,
) -> PersistenceResult<DisclosureFacts> {
    let undisclosed_family_row = sql_query(
        "SELECT (EXISTS(SELECT 1 FROM policy_current_states WHERE realm_id=$1 \
                AND (value->>'schema' IS DISTINCT FROM 'ak.schema.policy.v1' \
                    OR COALESCE(value->>'policy_kind','') NOT IN ('access','moderation','agent','applet') \
                    OR value->>'realm_id' IS DISTINCT FROM realm_id)) \
            OR EXISTS(SELECT 1 FROM agent_status_current_states WHERE realm_id=$1) \
            OR EXISTS(SELECT 1 FROM agent_key_current_states WHERE realm_id=$1) \
            OR EXISTS(SELECT 1 FROM key_backup_active_series_current_states WHERE realm_id=$1) \
            OR EXISTS(SELECT 1 FROM principal_resolution_current_states WHERE pcr_realm_id=$1) \
            OR EXISTS(SELECT 1 FROM pcr_device_generation_current_states WHERE realm_id=$1) \
            OR EXISTS(SELECT 1 FROM actor_profile_current_states p WHERE p.realm_id=$1 AND NOT EXISTS(SELECT 1 FROM realm_bootstrap_current_states g WHERE g.realm_id=$1 AND g.state_family='realm_genesis' AND g.value->>'purpose'='collaboration')) \
            OR EXISTS(SELECT 1 FROM agent_pcr_genesis_declaration_current_states WHERE realm_id=$1) \
            OR EXISTS(SELECT 1 FROM agent_selector_claim_current_states WHERE realm_id=$1) \
            OR EXISTS(SELECT 1 FROM pcr_device_authorization_current_states WHERE realm_id=$1) \
            OR EXISTS(SELECT 1 FROM pcr_device_revocations WHERE realm_id=$1) \
            OR EXISTS(SELECT 1 FROM consent_current_states WHERE realm_id=$1)) AS present",
    )
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<PresenceRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?
    .present;
    // Both reads are bounded by the Realm's distinct kinds and its unsettled
    // Events, never by its committed history (0436).
    let undisclosed_kind = sql_query(undisclosed_kind_sql())
        .bind::<Text, _>(realm_id.as_str())
        .get_result::<KindRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(|row| row.kind);
    let unsettled_commit = sql_query(UNSETTLED_COMMIT_SQL)
        .bind::<Text, _>(realm_id.as_str())
        .get_result::<PresenceRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?
        .present;
    if unsettled_commit {
        return Err(PersistenceError::SchemaViolation(
            "snapshot cut includes an uncommitted Event".to_owned(),
        ));
    }
    let caller_floor = if authority_material.visible_stream_heads.iter().any(|head| matches!(&head.stream_ref, StreamRef::Realm { realm_id: source } if source == realm_id)) {
        crate::account_stream_scan::snapshot_realm_floor_in_connection(conn, realm_id, actor).await?
    } else {
        None
    };
    let mut message_streams = std::collections::BTreeMap::new();
    for entry in &material.current_state_entries {
        let CurrentState::Value {
            selector: CurrentSelector::MessageRevision { message_id },
            ..
        } = entry
        else {
            continue;
        };
        message_streams.insert(
            message_id.clone(),
            message_creation_stream(conn, realm_id, message_id).await?,
        );
    }
    // models/pins.md §§3,5: visibility of a position follows the target,
    // independently of the history available for the Pin add or its note.
    for target in pins::message_targets(&material.current_state_entries)? {
        if let std::collections::btree_map::Entry::Vacant(entry) = message_streams.entry(target)
            && let Some(stream) = find_message_creation_stream(conn, realm_id, entry.key()).await?
        {
            entry.insert(stream);
        }
    }
    // A reaction set shares its target Message's exact scope
    // (`models/strand-and-message.md` section 9.8.2), so its disclosure
    // follows that Message's accepted creation stream.
    for entry in &material.current_state_entries {
        let CurrentState::Value {
            selector: CurrentSelector::MessageReactions { target_ref },
            ..
        } = entry
        else {
            continue;
        };
        let message_id = arkret_wire::MessageId::new(target_ref.as_str())
            .map_err(|_| rejected("a non-Message reaction target has no disclosure rule"))?;
        if let std::collections::btree_map::Entry::Vacant(entry) = message_streams.entry(message_id)
        {
            let stream = message_creation_stream(conn, realm_id, entry.key()).await?;
            entry.insert(stream);
        }
    }
    let mut call_creations = std::collections::BTreeMap::new();
    for entry in &material.current_state_entries {
        if let CurrentState::Value {
            selector:
                CurrentSelector::CallState { call_id }
                | CurrentSelector::CallFocus { call_id }
                | CurrentSelector::CallRoster { call_id }
                | CurrentSelector::CallModeration { call_id }
                | CurrentSelector::CallRecordingState { call_id, .. }
                | CurrentSelector::CallRecordingArtifact { call_id, .. }
                | CurrentSelector::CallTranscriptState { call_id, .. }
                | CurrentSelector::CallTranscriptArtifact { call_id, .. },
            ..
        } = entry
            && let std::collections::btree_map::Entry::Vacant(entry) =
                call_creations.entry(call_id.clone())
        {
            let fact = call_creation_fact(conn, realm_id, entry.key()).await?;
            entry.insert(fact);
        }
    }
    let caller = actor.clone();
    let mut sidecar_floors = std::collections::BTreeMap::new();
    let mut sidecar_public_floors = std::collections::BTreeMap::new();
    let mut owned_sidecars = std::collections::BTreeSet::new();
    if caller_floor.is_some() {
        for row in &authority_material.current_state_entries {
            if let CurrentState::Value {
                selector:
                    CurrentSelector::Sidecar {
                        realm_id: sidecar_id,
                    },
                value,
                ..
            } = row
            {
                let floor = crate::sidecar_authority_cut::caller_floor_in_connection(
                    conn, realm_id, sidecar_id, &caller,
                )
                .await?;
                if floor.is_none()
                    && let Some(public_floor) =
                        crate::sidecar_authority_cut::handshake_floor_in_connection(
                            conn, realm_id, sidecar_id, &caller,
                        )
                        .await?
                {
                    sidecar_public_floors.insert(sidecar_id.clone(), public_floor);
                }
                if floor.is_some()
                    || serde_json::from_value::<AccountId>(value["controller_account_id"].clone())
                        .ok()
                        .as_ref()
                        == actor.as_account_id()
                {
                    owned_sidecars.insert(sidecar_id.clone());
                    if let Some(floor) = floor {
                        sidecar_floors.insert(sidecar_id.clone(), floor);
                    }
                }
            }
        }
    }
    let mut relation_subjects = std::collections::BTreeSet::new();
    for entry in &material.current_state_entries {
        if let CurrentState::Value {
            selector:
                CurrentSelector::Relation {
                    primary_conflict_domain,
                },
            value,
            ..
        } = entry
        {
            let relation = arkret_wire::relation::Relation::from_materialized_current_value(
                value,
                realm_id,
                primary_conflict_domain,
            )
            .map_err(PersistenceError::database)?;
            if crate::relation_disclosure::relation_visible_in_connection(conn, &relation, &caller)
                .await?
            {
                relation_subjects.insert(relation.id.expect("validated current has a Relation id"));
            }
        }
    }
    let mut content_commits = material
        .current_state_entries
        .iter()
        .filter_map(|row| match row {
            CurrentState::Value {
                selector: CurrentSelector::MessageRevision { .. },
                revision,
                ..
            } => Some(revision.commit_id.as_str().to_owned()),
            _ => None,
        })
        .collect::<Vec<_>>();
    // Creation established scope above. Apply floor and retention to the
    // latest carrier only. This grants no access to a pre-floor original.
    let mut targets = Vec::new();
    for (id, stream) in &message_streams {
        let StreamRef::Realm { realm_id: source } = stream else {
            continue;
        };
        let Some(floor) = (if source == realm_id {
            caller_floor.as_ref()
        } else {
            sidecar_floors.get(source)
        }) else {
            continue;
        };
        let Some(row)=sql_query("SELECT to_jsonb(r.commit_id) AS payload
            FROM message_revision_current_states m
            JOIN stream_commits r ON r.realm_id=m.realm_id AND r.commit_id=m.current_commit_id AND r.stream_position=m.current_stream_position
            WHERE m.realm_id=$1 AND m.message_id=$2 AND r.stream_position >= $3 AND r.stream_ref=$4
            AND NOT EXISTS (SELECT 1 FROM object_redaction_current_states o WHERE o.realm_id=m.realm_id AND o.target_ref=m.message_id)")
            .bind::<Text,_>(realm_id.as_str()).bind::<Text,_>(id.as_str())
            .bind::<diesel::sql_types::BigInt,_>(i64::try_from(floor.oldest_position).map_err(PersistenceError::database)?)
            .bind::<diesel::sql_types::Jsonb,_>(serde_json::to_value(stream).map_err(PersistenceError::database)?)
            .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)? else {continue};
        let carrier: String =
            serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
        content_commits.push(carrier.clone());
        targets.push((id.to_string(), carrier));
    }
    let withheld_content_commits =
        crate::committed_disclosure::withheld_commit_ids_in_connection(conn, &content_commits)
            .await?;
    let readable_pin_notes = crate::boxed_future(|| {
        pins::readable_notes(
            conn,
            realm_id,
            &material.current_state_entries,
            actor,
            caller_floor.as_ref(),
            &sidecar_floors,
        )
    })
    .await?;
    let readable_targets = targets
        .into_iter()
        .filter_map(|(id, carrier)| (!withheld_content_commits.contains(&carrier)).then_some(id))
        .collect();
    Ok(DisclosureFacts {
        readable_targets,
        readable_pin_notes,
        withheld_content_commits,
        message_streams,
        call_creations,
        sidecar_floors,
        sidecar_public_floors,
        owned_sidecars,
        relation_subjects,
        caller_floor,
        undisclosed_kind,
        undisclosed_family_row,
    })
}

#[derive(QueryableByName)]
struct MessageCreationScopeRow {
    #[diesel(sql_type = diesel::sql_types::Jsonb)]
    envelope: serde_json::Value,
    #[diesel(sql_type = diesel::sql_types::Jsonb)]
    stream_ref: serde_json::Value,
}

pub(crate) async fn message_creation_stream(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    message_id: &arkret_wire::MessageId,
) -> PersistenceResult<StreamRef> {
    find_message_creation_stream(conn, realm_id, message_id)
        .await?
        .ok_or_else(|| rejected("Message current has no accepted creation"))
}

// An expired pinned target can outlive its retained original. Its missing
// evidence suppresses the position without blocking unrelated current rows.
async fn find_message_creation_stream(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    message_id: &arkret_wire::MessageId,
) -> PersistenceResult<Option<StreamRef>> {
    let event_id = message_id.event_id();
    let token = crate::ids::parse_event_id(event_id.as_str())
        .ok_or_else(|| rejected("Message creation identity is invalid"))?;
    let row = sql_query(
        "SELECT e.envelope,c.stream_ref FROM canonical_events e \
        JOIN stream_commits c ON c.event_pk=e.pk WHERE e.id=$1 AND e.realm_id=$2 \
        AND c.realm_id=$2 AND e.kind='ak.message.create' AND e.state='committed'",
    )
    .bind::<diesel::sql_types::Binary, _>(token.to_vec())
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<MessageCreationScopeRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(None) };
    let event: arkret_wire::Event =
        serde_json::from_value(row.envelope).map_err(PersistenceError::database)?;
    let stream: StreamRef =
        serde_json::from_value(row.stream_ref).map_err(PersistenceError::database)?;
    if event.event_id != event_id
        || event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != *realm_id
        || StreamRef::from_scope(&event.scope_ref, None).map_err(PersistenceError::database)?
            != stream
    {
        return Err(rejected("Message creation is bound to a different stream"));
    }
    Ok(Some(stream))
}

fn rejected(reason: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::SchemaViolation(format!("snapshot disclosure is unproved: {reason}"))
}

pub(crate) fn mimi_binding_current(
    row: &CurrentState,
) -> PersistenceResult<arkret_models_collaboration::events_payloads::mimi::CurrentMimiRoomBinding> {
    let binding: arkret_models_collaboration::events_payloads::mimi::CurrentMimiRoomBinding =
        serde_json::from_value(serde_json::to_value(row).map_err(PersistenceError::database)?)
            .map_err(PersistenceError::database)?;
    binding.validate().map_err(rejected)?;
    Ok(binding)
}

async fn call_creation_fact(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    call_id: &arkret_wire::CallId,
) -> PersistenceResult<CallCreationFact> {
    let (original, _) =
        crate::call_state_current_states::scope::accepted_creation(conn, realm_id, call_id)
            .await?
            .ok_or_else(|| rejected("Call current has no accepted ordinary-Realm creation"))?;
    let payload: arkret_models_collaboration::events_payloads::call::CallCreatePayload =
        serde_json::from_value(serde_json::json!(original.event.payload))
            .map_err(PersistenceError::database)?;
    Ok(CallCreationFact {
        stream: original.commit.stream_ref,
        initial_state: payload.initial_state.into(),
    })
}

/// An effective MLS floor is derived from the current private join original.
fn require_original_sidecar_enrollment(
    floors: &[arkret_wire::StreamHistoryFloor],
    target: &StreamRef,
    anchor: u64,
    effective_floor: u64,
) -> PersistenceResult<()> {
    if anchor < effective_floor
        || !floors
            .iter()
            .any(|f| &f.stream_ref == target && f.oldest_position == effective_floor)
    {
        return Err(rejected("the private history enrollment has changed"));
    }
    Ok(())
}

/// A private snapshot has one source stream. The remaining wire sort
/// coordinates are the kind and canonical selector, never the revision.
/// Include all current families before computing the signed page digests.
fn ordered_private_snapshot_rows(rows: Vec<CurrentState>) -> PersistenceResult<Vec<CurrentState>> {
    let mut ordered = std::collections::BTreeMap::new();
    for row in rows {
        let CurrentState::Value { selector, .. } = &row;
        let selector = serde_json::to_value(selector).map_err(PersistenceError::database)?;
        let kind = selector["kind"]
            .as_str()
            .ok_or_else(|| rejected("missing private selector kind"))?;
        let bytes = arkret_canonical::canonical_json_bytes(&selector)
            .map_err(PersistenceError::database)?;
        if ordered.insert((kind.to_owned(), bytes), row).is_some() {
            return Err(rejected("duplicate private snapshot selector"));
        }
    }
    Ok(ordered.into_values().collect())
}

/// Project one established personal stream and its creation dependency. The
/// reader, scope and the real PCR floor are checked again on every call.
pub(crate) async fn owner_history_material(
    conn: &mut AsyncPgConnection,
    reader: &coland_storage::OwnerSidecarHistoryReader,
    stream: &StreamRef,
    issuer: &arkret_wire::DidCoreId,
    original: Option<&arkret_wire::RealmStateSnapshot>,
) -> PersistenceResult<coland_storage::RealmStateSnapshotMaterial> {
    use arkret_event_draft::EventPayloadExt as _;
    let StreamRef::Realm {
        realm_id: private_realm,
    } = stream
    else {
        return Err(rejected("owner history requires an exact private stream"));
    };
    let sidecar_id = &crate::sidecar_authority_cut::private_id(conn, &stream.scope_ref())
        .await?
        .ok_or_else(|| rejected("private genesis required"))?;
    let realm_id =
        &crate::human_account_identity::human_realm_in_connection(conn, reader.controller())
            .await?;
    let project = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
    use crate::issued_realm_snapshots::owner::{agent_effective, qualify};
    qualify(conn, reader, realm_id, issuer).await?;
    let agent = reader.agent_credentials().is_some();
    if agent && !agent_effective(conn, reader, stream).await? {
        return Err(rejected(
            "current Agent endpoint is not effective on this Sidecar",
        ));
    }
    if !crate::self_current_reads::current_personal_stream_host(conn, realm_id, issuer).await? {
        return Err(rejected(
            "private history requires the active registered home PCR",
        ));
    }
    require_audited_families_in_connection(conn).await?;
    let owner = ActorId::account(reader.controller().clone());
    let caller = ActorId::account(reader.account().clone());
    let sidecar_floor = crate::sidecar_authority_cut::caller_floor_in_connection(
        conn, &project, sidecar_id, &caller,
    )
    .await?
    .ok_or_else(|| rejected("the active Sidecar has no owner floor"))?;
    let definition = CurrentSelector::Sidecar {
        realm_id: sidecar_id.clone(),
    };
    let latest = crate::authority_commit::stream_page_in_connection(
        conn,
        &arkret_wire::StreamScanRequestBody {
            stream_ref: stream.clone(),
            direction: arkret_wire::StreamScanDirection::Before(None),
            limit: 1,
        },
    )
    .await?;
    let head = latest
        .committed_events
        .first()
        .ok_or_else(|| rejected("missing private stream head"))?
        .commit();
    let mut anchor = arkret_wire::CommitStreamHead {
        stream_ref: stream.clone(),
        stream_position: head.stream_position,
        commit_id: head.commit_id.clone(),
    };
    let mut rows = private_current_rows(conn, stream, sidecar_floor.oldest_position, None).await?;
    let calls = private_call_rows(conn, stream, reader, sidecar_floor.oldest_position).await?;
    crate::call_state_current_states::validate_capture_current_pairs(&calls)?;
    rows.extend(calls);
    let rows = ordered_private_snapshot_rows(rows)?;
    let mut material = coland_storage::RealmStateSnapshotMaterial {
        realm_id: private_realm.clone(),
        governance_generation: 0,
        visible_stream_heads: vec![anchor.clone()],
        current_state_entries: rows,
        retention_and_history_floor: arkret_wire::RetentionAndHistoryFloor {
            history_access: arkret_wire::HistoryAccess::SinceJoin,
            stream_floors: vec![StreamHistoryFloor {
                stream_ref: stream.clone(),
                oldest_position: sidecar_floor.oldest_position,
            }],
        },
    };
    let creation = material
        .current_state_entries
        .iter()
        .find_map(|row| {
            let CurrentState::Value {
                selector,
                revision,
                value,
                ..
            } = row;
            (selector == &definition).then_some((revision.clone(), value))
        })
        .ok_or_else(|| rejected("the owner's accepted Sidecar definition is unavailable"))?;
    let defined: arkret_models_collaboration::sidecar::Sidecar =
        serde_json::from_value(creation.1.clone())
            .map_err(|_| rejected("invalid private history source"))?;
    defined
        .validate_shape()
        .map_err(|_| rejected("invalid private history source"))?;
    if &defined.controller_account_id != reader.controller()
        || defined.source_realm_id != project
        || &defined.id != sidecar_id
    {
        return Err(rejected("Sidecar definition differs from the native owner"));
    }
    let create_id = arkret_wire::EventId::from_token_bytes(sidecar_id.token_bytes())
        .map_err(|_| rejected("invalid Sidecar creation id"))?;
    let original_create =
        crate::committed_disclosure::accepted_full_event_in_connection(conn, &create_id)
            .await?
            .ok_or_else(|| rejected("Sidecar definition original is unavailable"))?;
    let create = &original_create;
    if !create.event.is_sidecar_genesis()
        || create.event.actor_id != owner
        || create.event.executed_by.is_some()
        || create.event.applet_id.is_some()
        || create
            .event
            .as_realm_create()
            .map_err(|_| rejected("invalid private history source"))?
            .object
            .source_realm_id
            .as_ref()
            != Some(&defined.source_realm_id)
        || defined.source_realm_id == *realm_id
        || defined.created_at != create.event.created_at
        || defined.state != arkret_models_collaboration::sidecar::SidecarState::Active
        || &create.commit.stream_ref != stream
        || create.event.scope_ref != arkret_wire::ScopeRef::RealmGenesis
        || arkret_wire::RealmId::from_event_id(&create.event.event_id) != *sidecar_id
        || create.commit.event_ref != create.event.event_id
        || create.commit.commit_id != creation.0.commit_id
        || create.commit.stream_position != creation.0.stream_position
    {
        return Err(rejected(
            "Sidecar definition does not match the accepted create",
        ));
    }
    if let Some(signed) = original {
        signed
            .validate_coverage()
            .map_err(|_| rejected("invalid private history source"))?;
        let [basis] = signed.visible_stream_heads.as_slice() else {
            return Err(rejected("expected a single current Sidecar head"));
        };
        if &signed.realm_id != private_realm
            || &basis.stream_ref != stream
            || basis.stream_position > anchor.stream_position
        {
            return Err(rejected(
                "the private history original is outside the current chain",
            ));
        }
        let prior = arkret_wire::CommitStreamHead {
            stream_ref: stream.clone(),
            stream_position: basis.stream_position,
            commit_id: basis.commit_id.clone(),
        };
        if !crate::issued_realm_snapshots::owner::accepted_head(conn, &prior).await? {
            return Err(rejected("the private history anchor is not held"));
        }
        for old in &signed.current_state_entries {
            let CurrentState::Value {
                selector, revision, ..
            } = old;
            let chat_group = matches!(selector,CurrentSelector::MlsGroup{scope_ref} if scope_ref==&stream.scope_ref());
            if (selector!=&definition && !chat_group && revision.stream_position<sidecar_floor.oldest_position)
                || !material.current_state_entries.iter().any(|row|matches!(row,CurrentState::Value{selector:current,..} if current==selector)) {
                return Err(rejected("private current subject is no longer visible"));
            }
        }
        use arkret_models_collaboration::sidecar::SidecarHistorySnapshotExt as _;
        crate::issued_realm_snapshots::owner::verify_create_commit(reader, create)?;
        signed
            .validate_sidecar_history_create(create)
            .map_err(|_| rejected("invalid private history source"))?;
        if crate::issued_realm_snapshots::owner::creation_signer(conn, create)
            .await?
            .is_none()
        {
            return Err(rejected("private creation signing fact is unavailable"));
        }
        require_original_sidecar_enrollment(
            &signed.retention_and_history_floor.stream_floors,
            stream,
            basis.stream_position,
            sidecar_floor.oldest_position,
        )?;
        anchor.stream_position = basis.stream_position;
        anchor.commit_id = basis.commit_id.clone();
        material.visible_stream_heads = signed.visible_stream_heads.clone();
        material.current_state_entries = signed.current_state_entries.clone();
    }
    Ok(material)
}

/// The chat group and a per-call group are distinct selectors on this
/// stream. Keep their full effective scopes, including the call parent.
async fn private_call_rows(
    conn: &mut AsyncPgConnection,
    stream: &StreamRef,
    reader: &coland_storage::OwnerSidecarHistoryReader,
    floor: u64,
) -> PersistenceResult<Vec<CurrentState>> {
    use arkret_models_collaboration::events_payloads::call::CallRosterCurrentValue;
    use serde_json::json;
    #[derive(QueryableByName)]
    struct CallRow {
        #[diesel(sql_type=SqlText)]
        call_id: String,
        #[diesel(sql_type=Jsonb)]
        selector: serde_json::Value,
        #[diesel(sql_type=Jsonb)]
        value: serde_json::Value,
        #[diesel(sql_type=SqlText)]
        commit_id: String,
        #[diesel(sql_type=diesel::sql_types::BigInt)]
        stream_position: i64,
        #[diesel(sql_type=diesel::sql_types::Nullable<diesel::sql_types::BigInt>)]
        segment_start: Option<i64>,
    }
    let agent = reader.agent_credentials();
    let rows=sql_query("WITH calls AS (
        SELECT s.* FROM call_state_current_states s
        JOIN canonical_events e ON e.envelope->>'event_id'=s.create_event_id AND e.kind='ak.call.create' AND e.state='committed'
        JOIN stream_commits birth ON birth.stream_ref=s.source_stream_ref AND birth.event_pk=e.pk
        WHERE s.source_stream_ref=$1 AND e.envelope->'scope_ref'=$1 AND birth.stream_position >= $2
    ), axes AS (
        SELECT call_id,jsonb_build_object('kind','call_state','call_id',call_id) AS selector,value,current_commit_id,current_stream_position
        FROM calls
        UNION ALL SELECT x.call_id,x.selector,x.value,x.current_commit_id,x.current_stream_position
        FROM call_component_current_states x JOIN calls c ON x.source_stream_ref=c.source_stream_ref AND x.call_id=c.call_id
        UNION ALL SELECT c.call_id,jsonb_build_object('kind','mls_group','scope_ref',g.value->'effective_scope'),g.value,g.current_commit_id,g.current_stream_position
        FROM mls_group_current_states g JOIN calls c
        ON g.value->'effective_scope'=jsonb_build_object('kind','call','parent_scope',c.source_stream_ref,'call_id',c.call_id)
    )
    SELECT a.call_id,a.selector,a.value,r.commit_id,r.stream_position,
      (SELECT t.stream_position FROM stream_commits t JOIN canonical_events e ON t.event_pk=e.pk
       WHERE t.stream_ref=$1 AND e.state='committed' AND e.kind='ak.call.recording.start'
       AND e.envelope#>>'{payload,call_id}'=a.call_id AND e.envelope#>>'{payload,recording_id}'=a.selector->>'recording_id') AS segment_start
    FROM axes a JOIN stream_commits r ON r.stream_ref=$1 AND r.commit_id=a.current_commit_id AND r.stream_position=a.current_stream_position
    JOIN canonical_events original ON original.pk=r.event_pk AND original.state='committed'
    ORDER BY r.stream_position,a.selector")
    .bind::<Jsonb,_>(json!(stream)).bind::<diesel::sql_types::BigInt,_>(i64::try_from(floor).map_err(PersistenceError::database)?)
    .load::<CallRow>(conn).await.map_err(PersistenceError::database)?;
    let mut legs = std::collections::BTreeMap::new();
    if let Some(credentials) = agent {
        let Some(key) = credentials.agent_endpoint.as_ref() else {
            return Ok(Vec::new());
        };
        let actor = ActorId::account(reader.account().clone());
        let sidecar_id = &crate::sidecar_authority_cut::private_id(conn, &stream.scope_ref())
            .await?
            .ok_or_else(|| rejected("private Call requires a Sidecar"))?;
        let Some((actions, session)) = credentials.agent_session_scope.as_ref() else {
            return Ok(Vec::new());
        };
        let project = crate::sidecar_access::session_project(credentials)?;
        let target = arkret_wire::WireResourceSelector::realm(project.clone());
        let facts = coland_storage::OperationFacts {
            object_kind: Some("call".into()),
            ..Default::default()
        };
        let operation = coland_storage::AuthorizationOperation {
            actor: &actor,
            target: &target,
            actions: &[arkret_wire::CapabilityActionId::CALL_JOIN],
            facts: &facts,
            at: arkret_canonical::Timestamp::now(),
        };
        if coland_storage::require_session_content_ceiling(actions, session, &operation).is_err() {
            return Ok(Vec::new());
        }
        let Some(cut) = crate::sidecar_access::cut_in_connection(conn, project, sidecar_id).await?
        else {
            return Ok(Vec::new());
        };
        let can_initiate =
            crate::call_state_current_states::private::permission(conn, &cut, reader.account())
                .await?
                .is_some_and(|p| p.call_initiate_allowed);
        let endpoint = arkret_wire::EndpointId::AgentRuntime {
            verification_method: key.verification_method.clone(),
        };
        for row in rows.iter().filter(|r| r.selector["kind"] == "call_roster") {
            let roster: CallRosterCurrentValue =
                serde_json::from_value(row.value.clone()).map_err(PersistenceError::database)?;
            for (participant, join) in roster
                .active_participants()
                .map_err(PersistenceError::database)?
            {
                if participant.actor_id == actor
                    && participant.endpoint == endpoint
                    && (participant.answer_invitation.is_some() || can_initiate)
                    && &join.stream_ref == stream
                    && join.stream_position >= floor
                {
                    legs.insert(row.call_id.clone(), join.stream_position);
                }
            }
        }
    }
    let mut disclosed = Vec::new();
    for row in rows {
        if agent.is_some() {
            let Some(join) = legs.get(&row.call_id) else {
                continue;
            };
            if row.selector.get("recording_id").is_some()
                && row
                    .segment_start
                    .and_then(|p| u64::try_from(p).ok())
                    .is_none_or(|start| start <= *join)
            {
                continue;
            }
        }
        disclosed.push(CurrentState::Value {
            selector: serde_json::from_value(row.selector).map_err(PersistenceError::database)?,
            revision: arkret_wire::CurrentRevision {
                commit_id: arkret_wire::StreamCommitId::new(row.commit_id)
                    .map_err(PersistenceError::database)?,
                stream_position: u64::try_from(row.stream_position)
                    .map_err(PersistenceError::database)?,
            },
            value: row.value,
        });
    }
    Ok(disclosed)
}

/// The private cut has one native stream. Definition carries its own genesis
/// revision. A current MLS row proves activation even before a reader's floor.
pub(crate) async fn private_current_rows(
    conn: &mut AsyncPgConnection,
    stream: &StreamRef,
    floor: u64,
    exact_control: Option<(&str, &str)>,
) -> PersistenceResult<Vec<CurrentState>> {
    #[derive(QueryableByName)]
    struct Row {
        #[diesel(sql_type=SqlText)]
        kind: String,
        #[diesel(sql_type=Jsonb)]
        context: serde_json::Value,
        #[diesel(sql_type=Jsonb)]
        value: serde_json::Value,
        #[diesel(sql_type=SqlText)]
        commit_id: String,
        #[diesel(sql_type=diesel::sql_types::BigInt)]
        stream_position: i64,
    }
    let sidecar_id = &crate::sidecar_authority_cut::private_id(conn, &stream.scope_ref())
        .await?
        .ok_or_else(|| rejected("private stream required"))?;
    let rows=sql_query("WITH subjects AS (
        SELECT 'definition' AS kind,'null'::jsonb AS context,value,current_commit_id,current_stream_position FROM sidecar_current_states WHERE sidecar_id=$1
        UNION ALL SELECT 'context',context_ref,value,current_commit_id,current_stream_position FROM sidecar_context_current_states WHERE sidecar_id=$1
        UNION ALL SELECT 'controls',jsonb_build_array(strand_id,control_event_id),value,current_commit_id,current_stream_position FROM sidecar_exchange_controls_current_states WHERE sidecar_id=$1 AND current_stream_position >= $3 AND ($4::text IS NULL OR (strand_id=$4 AND control_event_id=$5))
        UNION ALL SELECT 'mls','null'::jsonb,value,current_commit_id,current_stream_position FROM mls_group_current_states WHERE value->'effective_scope'=$2
        )
        SELECT s.kind,s.context,s.value,c.commit_id,c.stream_position FROM subjects s
        JOIN stream_commits c ON c.commit_id=s.current_commit_id AND c.stream_position=s.current_stream_position AND c.stream_ref=$2
        JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
        WHERE c.stream_position >= $3 OR s.kind='mls' OR (s.kind='definition' AND c.stream_position=0) ORDER BY c.stream_position,s.kind")
        .bind::<SqlText,_>(sidecar_id.as_str()).bind::<Jsonb,_>(serde_json::json!(stream))
        .bind::<diesel::sql_types::BigInt,_>(i64::try_from(floor).map_err(PersistenceError::database)?)
        .bind::<diesel::sql_types::Nullable<SqlText>,_>(exact_control.map(|key| key.0))
        .bind::<diesel::sql_types::Nullable<SqlText>,_>(exact_control.map(|key| key.1))
        .load::<Row>(conn).await.map_err(PersistenceError::database)?;
    rows.into_iter()
        .map(|row| {
            let selector = match row.kind.as_str() {
                "definition" => CurrentSelector::Sidecar {
                    realm_id: sidecar_id.clone(),
                },
                "context" => CurrentSelector::SidecarContext {
                    realm_id: sidecar_id.clone(),
                    source_context_ref: serde_json::from_value(row.context)
                        .map_err(PersistenceError::database)?,
                },
                "controls" => {
                    let (strand_id, control_event_id) =
                        serde_json::from_value(row.context).map_err(PersistenceError::database)?;
                    CurrentSelector::SidecarExchangeControls {
                        realm_id: sidecar_id.clone(),
                        strand_id,
                        control_event_id,
                    }
                }
                "mls" => CurrentSelector::MlsGroup {
                    scope_ref: stream.scope_ref(),
                },
                _ => return Err(rejected("unknown private projection")),
            };
            Ok(CurrentState::Value {
                selector,
                revision: arkret_wire::CurrentRevision {
                    commit_id: arkret_wire::StreamCommitId::new(row.commit_id)
                        .map_err(PersistenceError::database)?,
                    stream_position: u64::try_from(row.stream_position)
                        .map_err(PersistenceError::database)?,
                },
                value: row.value,
            })
        })
        .collect()
}

/// Decide the Account's complete disclosure of one candidate cut, or refuse
/// it whole. Invisible families are omitted, and content rows respect the
/// Account's independent readable floor on each disclosed stream.
pub(crate) fn disclose_to_account(
    material: coland_storage::RealmStateSnapshotMaterial,
    account: &AccountId,
    facts: &DisclosureFacts,
) -> PersistenceResult<coland_storage::RealmStateSnapshotMaterial> {
    disclose_to_actor(material, &ActorId::account(account.clone()), facts)
}

pub(crate) fn disclose_to_actor(
    material: coland_storage::RealmStateSnapshotMaterial,
    actor: &ActorId,
    facts: &DisclosureFacts,
) -> PersistenceResult<coland_storage::RealmStateSnapshotMaterial> {
    crate::call_state_current_states::validate_capture_current_pairs(
        &material.current_state_entries,
    )?;
    if facts.undisclosed_family_row {
        return Err(rejected(
            "a current family outside the disclosure subset has a row",
        ));
    }
    if let Some(kind) = &facts.undisclosed_kind {
        return Err(rejected(format!(
            "accepted Event kind {kind} is outside the disclosure subset"
        )));
    }
    let Some(floor) = &facts.caller_floor else {
        return Err(rejected(
            "the Account is not a joined member with a provable readable floor",
        ));
    };
    disclose_proved_rows(material, actor, facts, floor)
}

// Caller-specific admission has completed before this shared row/floor check.
fn disclose_proved_rows(
    mut material: coland_storage::RealmStateSnapshotMaterial,
    actor: &ActorId,
    facts: &DisclosureFacts,
    realm_floor: &ReadableFloor,
) -> PersistenceResult<coland_storage::RealmStateSnapshotMaterial> {
    let caller = actor.clone();
    let realm_stream = StreamRef::Realm {
        realm_id: material.realm_id.clone(),
    };
    // Private history is independently signed by the owner's station.
    // A visible private floor never adds a stream to project disclosure.
    material
        .visible_stream_heads
        .retain(|head| head.stream_ref == realm_stream);
    if material.visible_stream_heads.len() != 1 {
        return Err(rejected(
            "the disclosed cut needs exactly one Realm stream head",
        ));
    }
    let strands = material
        .current_state_entries
        .iter()
        .filter_map(|row| match row {
            CurrentState::Value {
                selector: CurrentSelector::Strand { strand_id },
                value,
                ..
            } => Some((strand_id.clone(), value.clone())),
            _ => None,
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut private_applet_policies = std::collections::BTreeSet::new();
    let mut agent_policies = std::collections::BTreeSet::new();
    let mut mimi_binding_scopes = std::collections::BTreeMap::new();
    let inline_messages = material
        .current_state_entries
        .iter()
        .filter_map(|row| match row {
            CurrentState::Value {
                selector: CurrentSelector::MessageRevision { message_id },
                ..
            } => Some(message_id.clone()),
            _ => None,
        })
        .collect::<std::collections::BTreeSet<_>>();
    let row_stream = |selector: &CurrentSelector| -> StreamRef {
        match selector {
            CurrentSelector::Sidecar { realm_id }
            | CurrentSelector::SidecarContext { realm_id, .. }
            | CurrentSelector::SidecarExchangeControls { realm_id, .. } => StreamRef::Realm {
                realm_id: realm_id.clone(),
            },
            CurrentSelector::MlsGroup { scope_ref } => {
                StreamRef::from_scope(scope_ref, None).unwrap_or_else(|_| realm_stream.clone())
            }
            CurrentSelector::MessageRevision { message_id } => facts
                .message_streams
                .get(message_id)
                .cloned()
                .unwrap_or_else(|| realm_stream.clone()),
            CurrentSelector::MessageReactions { target_ref } => {
                arkret_wire::MessageId::new(target_ref.as_str())
                    .ok()
                    .and_then(|message_id| facts.message_streams.get(&message_id))
                    .cloned()
                    .unwrap_or_else(|| realm_stream.clone())
            }
            CurrentSelector::CallState { call_id }
            | CurrentSelector::CallFocus { call_id }
            | CurrentSelector::CallRoster { call_id }
            | CurrentSelector::CallModeration { call_id }
            | CurrentSelector::CallRecordingState { call_id, .. }
            | CurrentSelector::CallRecordingArtifact { call_id, .. }
            | CurrentSelector::CallTranscriptState { call_id, .. }
            | CurrentSelector::CallTranscriptArtifact { call_id, .. } => facts
                .call_creations
                .get(call_id)
                .map(|creation| creation.stream.clone())
                .unwrap_or_else(|| realm_stream.clone()),
            _ => realm_stream.clone(),
        }
    };
    for row in &material.current_state_entries {
        let CurrentState::Value {
            selector, value, ..
        } = row;
        let source_stream_ref = &row_stream(selector);
        let object_scope = |value: &serde_json::Value| -> PersistenceResult<StreamRef> {
            if value.get("realm_id").and_then(serde_json::Value::as_str)
                != Some(material.realm_id.as_str())
            {
                return Err(rejected("object does not belong to snapshot Realm"));
            }
            Ok(realm_stream.clone())
        };
        let expected = match selector {
            CurrentSelector::MimiRoomBinding { mimi_room_uri } => {
                let binding = mimi_binding_current(row)?;
                let strand = strands
                    .get(&binding.value.binding_scope.strand_id)
                    .ok_or_else(|| rejected("MIMI binding has no accepted Strand current"))?;
                if binding.value.binding_scope.realm_id != material.realm_id
                    || strand.pointer("/tracks/discussion").is_none()
                    || strand
                        .pointer("/tracks/discussion/enabled")
                        .and_then(serde_json::Value::as_bool)
                        == Some(false)
                {
                    return Err(rejected(
                        "MIMI binding target is not this Realm's discussion Strand",
                    ));
                }
                mimi_binding_scopes.insert(mimi_room_uri.clone(), object_scope(strand)?);
                // The accepted Commit determines the source stream. The bound
                // Strand independently determines reference disclosure.
                Some(source_stream_ref.clone())
            }
            CurrentSelector::Pin { pin_scope } => Some(match pin_scope {
                arkret_wire::PinScope::Realm { id } if id == &material.realm_id => {
                    realm_stream.clone()
                }
                arkret_wire::PinScope::Strand { id } => object_scope(
                    strands
                        .get(id)
                        .ok_or_else(|| rejected("Pin home has no Strand current"))?,
                )?,
                arkret_wire::PinScope::Space { id } => {
                    let space = material
                        .current_state_entries
                        .iter()
                        .find_map(|row| match row {
                            CurrentState::Value {
                                selector: CurrentSelector::Space { space_id },
                                value,
                                ..
                            } if space_id == id => Some(value),
                            _ => None,
                        })
                        .ok_or_else(|| rejected("Pin home has no Space current"))?;
                    object_scope(space)?
                }
                _ => return Err(rejected("Pin home differs from its Realm")),
            }),
            CurrentSelector::SidecarContext { realm_id, .. }
            | CurrentSelector::SidecarExchangeControls { realm_id, .. } => Some(StreamRef::Realm {
                realm_id: realm_id.clone(),
            }),
            CurrentSelector::Strand { .. } | CurrentSelector::Space { .. } => {
                Some(object_scope(value)?)
            }
            CurrentSelector::Relation { .. } => Some(realm_stream.clone()),
            CurrentSelector::StrandWatch { strand_id, .. } => {
                Some(object_scope(strands.get(strand_id).ok_or_else(|| {
                    rejected("Watch target has no Strand current")
                })?)?)
            }
            CurrentSelector::Rsvp { event_ref, .. }
            | CurrentSelector::CalendarScheduleSource {
                strand_id: event_ref,
            } => {
                let strand = strands
                    .get(event_ref)
                    .ok_or_else(|| rejected("RSVP target has no disclosed Strand current"))?;
                Some(object_scope(strand)?)
            }
            CurrentSelector::RealmSettings | CurrentSelector::RealmLifecycle => {
                Some(realm_stream.clone())
            }
            CurrentSelector::MlsGroup { scope_ref } => {
                Some(StreamRef::from_scope(scope_ref, None).map_err(PersistenceError::database)?)
            }
            CurrentSelector::ActorProfile { .. } => {
                return Err(rejected("private profiles cannot enter Realm snapshots"));
            }
            CurrentSelector::Policy { policy_id } => {
                crate::policy_current_states::management_policy_scope_target(
                    &material.realm_id,
                    source_stream_ref,
                )
                .map_err(rejected)?;
                if value.get("policy_kind").and_then(serde_json::Value::as_str) == Some("applet") {
                    use arkret_models_kernel::governance::operation_wire::PolicySetValue;
                    let document: PolicySetValue =
                        serde_json::from_value(value.clone()).map_err(|_| {
                            rejected("private Applet Policy has an invalid closed value")
                        })?;
                    document.validate().map_err(rejected)?;
                    if !matches!(document, PolicySetValue::Governance(ref policy)
                        if policy.id == *policy_id
                            && policy.realm_id.as_ref() == Some(&material.realm_id)
                            && policy.policy_kind == arkret_wire::PolicyKind::Applet)
                    {
                        return Err(rejected(
                            "private Applet Policy has a different subject or scope",
                        ));
                    }
                    private_applet_policies.insert(policy_id.clone());
                } else if value.get("policy_kind").and_then(serde_json::Value::as_str)
                    == Some("agent")
                {
                    crate::policy_current_states::validate_disclosed_shared_policy(
                        &material.realm_id,
                        policy_id,
                        source_stream_ref,
                        value,
                    )
                    .map_err(rejected)?;
                    agent_policies.insert(policy_id.clone());
                }
                // Check the source before disclosure removes private Applet rows.
                if private_applet_policies.len()
                    > arkret_wire::RealmStateSnapshot::MANAGEMENT_POLICY_SLOTS
                    || agent_policies.len()
                        > arkret_wire::RealmStateSnapshot::MANAGEMENT_POLICY_SLOTS
                {
                    return Err(rejected(
                        "management Policy family exceeds permanent slot limit",
                    ));
                }
                Some(source_stream_ref.clone())
            }
            CurrentSelector::MessageRevision { message_id } => Some(
                facts
                    .message_streams
                    .get(message_id)
                    .ok_or_else(|| rejected("Message current has no accepted creation scope"))?
                    .clone(),
            ),
            CurrentSelector::MessageReactions { target_ref } => Some(
                arkret_wire::MessageId::new(target_ref.as_str())
                    .ok()
                    .and_then(|message_id| facts.message_streams.get(&message_id))
                    .ok_or_else(|| rejected("reaction target has no accepted creation scope"))?
                    .clone(),
            ),
            CurrentSelector::CallState { call_id }
            | CurrentSelector::CallFocus { call_id }
            | CurrentSelector::CallRoster { call_id }
            | CurrentSelector::CallModeration { call_id }
            | CurrentSelector::CallRecordingState { call_id, .. }
            | CurrentSelector::CallRecordingArtifact { call_id, .. }
            | CurrentSelector::CallTranscriptState { call_id, .. }
            | CurrentSelector::CallTranscriptArtifact { call_id, .. } => Some(
                facts
                    .call_creations
                    .get(call_id)
                    .ok_or_else(|| rejected("Call current has no accepted creation scope"))?
                    .stream
                    .clone(),
            ),
            CurrentSelector::AppletRegistration { .. }
            | CurrentSelector::ModerationState { .. }
            | CurrentSelector::CapabilityGrant { .. }
            | CurrentSelector::ObjectRedaction { .. } => None,
            _ => Some(realm_stream.clone()),
        };
        if source_stream_ref
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != &material.realm_id
            || expected
                .as_ref()
                .is_some_and(|expected| expected != source_stream_ref)
        {
            return Err(rejected(
                "a current family is bound to a different security scope",
            ));
        }
    }
    material.current_state_entries.retain(|row| match row {
        CurrentState::Value {
            selector,
            value,
            revision,
        } => {
            let source_stream_ref = row_stream(selector);
            source_stream_ref == realm_stream
                && match selector {
                    CurrentSelector::MimiRoomBinding { mimi_room_uri } => {
                        match mimi_binding_scopes.get(mimi_room_uri) {
                            Some(StreamRef::Realm { realm_id }) => realm_id == &material.realm_id,
                            _ => false,
                        }
                    }
                    // constraint-schema §9.2.6 makes the confirmation nonce
                    // private. Snapshot §3 and current-state §3 include only
                    // rows disclosed to the requester, never a redacted value.
                    CurrentSelector::AgentActionApproval { .. } => false,
                    // managed-governance section 1 restricts management Policy
                    // reads to authorized writers. Ordinary member snapshots
                    // must not enumerate these validated private rows.
                    CurrentSelector::Policy { policy_id }
                        if private_applet_policies.contains(policy_id)
                            || agent_policies.contains(policy_id) =>
                    {
                        false
                    }
                    CurrentSelector::PolicyAction {
                        subject: arkret_wire::PolicyActionSelector::PolicyRef { .. },
                    } => false,
                    CurrentSelector::Sidecar { realm_id }
                    | CurrentSelector::SidecarContext { realm_id, .. } => {
                        facts.owned_sidecars.contains(realm_id)
                    }
                    CurrentSelector::SidecarExchangeControls { realm_id, .. } => facts
                        .sidecar_floors
                        .get(realm_id)
                        .is_some_and(|floor| revision.stream_position >= floor.oldest_position),
                    CurrentSelector::Relation { .. } => {
                        serde_json::from_value::<arkret_wire::RelationId>(value["id"].clone())
                            .is_ok_and(|id| facts.relation_subjects.contains(&id))
                    }
                    _ => true,
                }
        }
    });
    arkret_models_applet::exact_current_state::validate_calendar_current_pairs(
        &material.realm_id,
        &material.current_state_entries,
    )
    .map_err(PersistenceError::database)?;
    let mut genesis = false;
    let mut direct = false;
    let mut root = false;
    let mut history_access = None;
    let mut own_join = false;
    let mut redacted = std::collections::BTreeSet::new();
    let mut below_floor = std::collections::BTreeSet::new();
    let mut hidden_call_groups = std::collections::BTreeSet::new();
    let mut space_families = std::collections::BTreeMap::new();
    let mut position_subjects = Vec::new();
    for row in &material.current_state_entries {
        let CurrentState::Value {
            selector,
            revision,
            value,
        } = row;
        let source_stream_ref = &row_stream(selector);
        let source_head = material
            .visible_stream_heads
            .iter()
            .find(|head| &head.stream_ref == source_stream_ref);
        {
            let source_head =
                source_head.ok_or_else(|| rejected("a current row has no visible source head"))?;
            if revision.stream_position > source_head.stream_position
                || (revision.stream_position == source_head.stream_position
                    && revision.commit_id != source_head.commit_id)
            {
                return Err(rejected(
                    "a current row is not sourced from its disclosed stream prefix",
                ));
            }
        }
        match selector {
            CurrentSelector::MimiRoomBinding { .. } => {
                let binding = mimi_binding_current(row)?;
                if !material.current_state_entries.iter().any(|entry| {
                    matches!(entry,
                    CurrentState::Value { selector: CurrentSelector::Strand { strand_id }, .. }
                    if strand_id == &binding.value.binding_scope.strand_id)
                }) {
                    return Err(rejected("MIMI binding target is not disclosed"));
                }
            }
            CurrentSelector::AgentInteraction { .. } => {
                let _: arkret_models_collaboration::agent_interaction::AgentInteractionCurrentValue = serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
                if source_stream_ref != &realm_stream {
                    return Err(rejected("Agent interaction current is not Realm scoped"));
                }
            }
            CurrentSelector::Sidecar { realm_id } => {
                let sidecar: arkret_models_collaboration::sidecar::Sidecar =
                    serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
                if sidecar.id != *realm_id
                    || !facts.owned_sidecars.contains(realm_id)
                    || source_stream_ref
                        != &(StreamRef::Realm {
                            realm_id: realm_id.clone(),
                        })
                {
                    return Err(rejected(
                        "Sidecar metadata differs from its accepted controller and Realm source",
                    ));
                }
            }
            CurrentSelector::SidecarContext {
                realm_id,
                source_context_ref,
            } => {
                let context: arkret_models_collaboration::events_payloads::sidecar::SidecarContextAttachPayload = serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
                context
                    .validate()
                    .map_err(|error| rejected(error.to_string()))?;
                if source_stream_ref
                    != &(StreamRef::Realm {
                        realm_id: realm_id.clone(),
                    })
                    || context.source_context_ref != *source_context_ref
                {
                    return Err(rejected("Sidecar context differs from its exact selector"));
                }
            }
            CurrentSelector::SidecarExchangeControls {
                realm_id,
                strand_id,
                ..
            } => {
                if source_stream_ref
                    != &(StreamRef::Realm {
                        realm_id: realm_id.clone(),
                    })
                {
                    return Err(rejected("Sidecar control differs from its stream"));
                }
                arkret_models_collaboration::events_payloads::sidecar::SidecarExchangeControlPayload {
                    strand_id: strand_id.clone(),
                    encrypted_payload: serde_json::from_value(value.clone()).map_err(PersistenceError::database)?,
                }.validate().map_err(|error| rejected(error.to_string()))?;
            }
            CurrentSelector::CallState { call_id } => {
                let current: arkret_models_collaboration::events_payloads::call::CallStateCurrentValue =
                    serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
                current.validate().map_err(rejected)?;
                let creation = facts
                    .call_creations
                    .get(call_id)
                    .ok_or_else(|| rejected("Call current has no accepted creation"))?;
                if current.from.is_none() && current.to != creation.initial_state {
                    return Err(rejected("Call current differs from its accepted creation"));
                }
            }
            CurrentSelector::CallFocus { .. } => {
                let _: arkret_models_collaboration::events_payloads::call::CallFocus =
                    serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
            }
            CurrentSelector::CallRoster { .. } => {
                let roster: arkret_models_collaboration::events_payloads::call::CallRosterCurrentValue =
                    serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
                roster
                    .validate_sources(source_stream_ref, revision)
                    .map_err(PersistenceError::database)?;
            }
            CurrentSelector::CallModeration { .. } => {
                let moderation: arkret_models_collaboration::events_payloads::call::CallModerationCurrentValue =
                    serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
                moderation
                    .validate_sources(source_stream_ref, revision)
                    .map_err(PersistenceError::database)?;
            }
            CurrentSelector::CallRecordingState { .. }
            | CurrentSelector::CallRecordingArtifact { .. }
            | CurrentSelector::CallTranscriptState { .. }
            | CurrentSelector::CallTranscriptArtifact { .. } => {
                crate::call_state_current_states::validate_capture_current(
                    &material.realm_id,
                    selector,
                    value,
                )?;
            }
            CurrentSelector::DirectConversationBinding { pair_key } => {
                let binding: arkret_models_collaboration::events_payloads::direct_conversation::DirectConversationBindingFacts =
                    serde_json::from_value(value.clone()).map_err(|_| {
                        rejected("Direct Conversation binding current value is not closed")
                    })?;
                if binding.validate_shape().is_err()
                    || binding.pair_key != *pair_key
                    || !binding.unordered_participant_ids.contains(&caller)
                {
                    return Err(rejected(
                        "Direct Conversation binding is not disclosed to this exact participant",
                    ));
                }
            }
            CurrentSelector::AppletRegistration {
                applet_id,
                service_id,
            } => {
                let registration: arkret_models_applet::AppletRegistrationPayload =
                    serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
                if registration.applet_id != *applet_id || registration.service_id != *service_id {
                    return Err(rejected(
                        "Applet registration differs from its current selector",
                    ));
                }
            }
            CurrentSelector::MemberIdentityUpdates { member_id, segment } => {
                let assertions = value
                    .get("assertions")
                    .and_then(serde_json::Value::as_array)
                    .ok_or_else(|| rejected("member identity current is not an assertion set"))?;
                let mut dots = std::collections::BTreeSet::new();
                for assertion in assertions {
                    let tag = assertion
                        .get("tag_id")
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| rejected("member identity assertion has no dot"))?;
                    let id = tag
                        .strip_suffix(":0")
                        .ok_or_else(|| rejected("member identity assertion has an invalid dot"))?;
                    arkret_wire::EventId::new(id).map_err(PersistenceError::database)?;
                    if !dots.insert(tag) {
                        return Err(rejected("member identity assertion repeats a dot"));
                    }
                    let payload: arkret_models_identity::MemberIdentityUpdatePayload =
                        serde_json::from_value(
                            assertion.get("value").cloned().ok_or_else(|| {
                                rejected("member identity assertion has no payload")
                            })?,
                        )
                        .map_err(PersistenceError::database)?;
                    if payload.member_id != *member_id || payload.segment != *segment {
                        return Err(rejected(
                            "member identity assertion differs from its current tuple",
                        ));
                    }
                }
            }
            CurrentSelector::RealmOrganization {
                organization_id,
                relationship,
            } => {
                let statement: arkret_models_kernel::events_payloads::realm::RealmOrganizationPayload =
                    serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
                if statement.organization_id != *organization_id
                    || statement.relationship != *relationship
                {
                    return Err(rejected(
                        "organization statement differs from its typed relationship cell",
                    ));
                }
            }
            CurrentSelector::ModerationState { .. } => {
                serde_json::from_value::<
                    arkret_models_applet::exact_current_state::ModerationStateValue,
                >(value.clone())
                .map_err(PersistenceError::database)?;
            }
            CurrentSelector::RealmGenesis => {
                genesis = true;
                if value["purpose"] == "direct_conversation" {
                    if revision.stream_position != 0
                        || value["initial_history_access"] != "since_join"
                    {
                        return Err(rejected("invalid Direct Conversation genesis history"));
                    }
                    direct = true;
                }
            }
            CurrentSelector::RealmTombstone | CurrentSelector::RealmLifecycle => {}
            CurrentSelector::RealmAuthorityRoot => root = true,
            CurrentSelector::RealmSettings => {
                let settings: arkret_models_collaboration::events_payloads::RealmSettings =
                    serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
                let update =
                    arkret_models_collaboration::events_payloads::RealmSettingsUpdatePayload {
                        expected_commit_id: None,
                        settings,
                    };
                update.validate().map_err(PersistenceError::database)?;
                history_access = Some(update.settings.history_access);
            }
            CurrentSelector::MemberState { actor_id } => {
                own_join |=
                    actor_id == &caller && value == &serde_json::json!({"membership":"join"});
            }
            CurrentSelector::StrandWatch { .. } => {
                let _: arkret_models_collaboration::strand_watch_operations::StrandWatchValue =
                    serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
            }
            CurrentSelector::Strand { .. } => {}
            CurrentSelector::CalendarScheduleSource { .. } => {}
            CurrentSelector::Relation {
                primary_conflict_domain,
            } => {
                let relation = arkret_wire::relation::Relation::from_materialized_current_value(
                    value,
                    &material.realm_id,
                    primary_conflict_domain,
                )
                .map_err(PersistenceError::database)?;
                if !relation
                    .id
                    .as_ref()
                    .is_some_and(|id| facts.relation_subjects.contains(id))
                {
                    return Err(rejected("Relation references have no disclosure proof"));
                }
            }
            CurrentSelector::Rsvp {
                event_ref,
                occurrence,
                responder_actor_id: _,
            } => {
                let entry: arkret_models_collaboration::objects::productivity::RsvpEntry =
                    serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
                entry
                    .validate()
                    .map_err(|error| rejected(error.to_string()))?;
                if let Some(occurrence) = occurrence {
                    arkret_models_collaboration::objects::productivity::validate_canonical_occurrence_key(occurrence)
                        .map_err(|error| rejected(error.to_string()))?;
                }
                let target = strands
                    .get(event_ref)
                    .ok_or_else(|| rejected("RSVP target has no disclosed Strand current"))?;
                if target
                    .get("state")
                    .and_then(serde_json::Value::as_str)
                    .is_none()
                {
                    return Err(rejected("RSVP target Strand state is malformed"));
                }
            }
            CurrentSelector::StrandPosition {
                board_space_id,
                strand_id,
            } => {
                let position: Option<
                    arkret_models_collaboration::objects::strand::StrandPositionCurrent,
                > = serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
                position_subjects.push((board_space_id, strand_id, position));
            }
            CurrentSelector::Pin { .. } => {
                let set: arkret_models_collaboration::objects::productivity::PinCurrentValue =
                    serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
                set.validate_at(source_stream_ref, revision)
                    .map_err(PersistenceError::database)?;
            }
            CurrentSelector::SchemaDefinition { schema } => {
                arkret_schema::validate_schema_definition_payload(
                    &serde_json::json!({"value":value}),
                )
                .map_err(rejected)?;
                if value.get("$id").and_then(serde_json::Value::as_str) != Some(schema.as_str())
                    || source_stream_ref != &realm_stream
                {
                    return Err(rejected("Schema definition differs from its Realm subject"));
                }
            }
            CurrentSelector::Space { space_id } => {
                let space: arkret_models_collaboration::objects::space::Space =
                    serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
                if space.id.as_ref() != Some(space_id)
                    || space.realm_id != material.realm_id
                    || space.parent_space_id.is_some()
                {
                    return Err(rejected(
                        "Space metadata is not a Realm-scoped registered value",
                    ));
                }
                *space_families.entry(space_id.clone()).or_insert(0_u8) |= 1;
            }
            CurrentSelector::SpaceParent { space_id } => {
                let parent = value
                    .as_object()
                    .filter(|object| object.len() == 1 && object.contains_key("parent_space_id"))
                    .ok_or_else(|| rejected("Space parent value is not closed"))?;
                if !parent["parent_space_id"].is_null() {
                    serde_json::from_value::<arkret_wire::SpaceId>(
                        parent["parent_space_id"].clone(),
                    )
                    .map_err(PersistenceError::database)?;
                }
                *space_families.entry(space_id.clone()).or_insert(0_u8) |= 2;
            }
            CurrentSelector::MessageRevision { message_id } => {
                let source_floor = match source_stream_ref {
                    StreamRef::Realm { realm_id } if realm_id == &material.realm_id => realm_floor,
                    StreamRef::Realm { realm_id } => facts
                        .sidecar_floors
                        .get(realm_id)
                        .ok_or_else(|| rejected("a Sidecar Message has no readable floor"))?,
                    _ => return Err(rejected("Message source visibility is not proved")),
                };
                if revision.stream_position < source_floor.oldest_position {
                    below_floor.insert(message_id.clone());
                }
            }
            // Active metadata is complete even when its add originals are
            // below the floor. Disclosure still follows the current target.
            CurrentSelector::MessageReactions { target_ref } => {
                let set: arkret_models_collaboration::events_payloads::reaction::MessageReactionsCurrentValue =
                    serde_json::from_value(value.clone())
                        .map_err(|_| rejected("reaction current value is not closed active metadata"))?;
                set.validate_installation(
                    target_ref,
                    source_stream_ref,
                    revision,
                    source_head
                        .ok_or_else(|| rejected("a reaction set has no visible source head"))?,
                    None,
                )
                .map_err(|_| rejected("reaction current source differs from its exact cut"))?;
            }
            CurrentSelector::RealmProfile
            | CurrentSelector::RealmAlias
            | CurrentSelector::RealmInviteLinkDefinition { .. }
            | CurrentSelector::RealmInviteLinkLifecycle { .. }
            | CurrentSelector::RealmInviteLinkUse { .. }
            | CurrentSelector::InviteLifecycle { .. }
            | CurrentSelector::InviteLiveTarget { .. }
            | CurrentSelector::InviteDirectedInvitee { .. }
            | CurrentSelector::CapabilityGrant { .. } => {}
            CurrentSelector::RealmLink {
                target_realm_id,
                link_kind,
            } => {
                let link: arkret_models_kernel::governance::realm_governance::RealmLinkPayload =
                    serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
                if &link.target_realm_id != target_realm_id
                    || &link.link_kind != link_kind
                    || source_stream_ref != &realm_stream
                {
                    return Err(rejected("Realm link differs from its Realm subject"));
                }
            }
            CurrentSelector::ActorProfileRealmOverride { actor_profile_id } => {
                crate::realm_metadata_current_states::validate_profile_realm_override_value(
                    value,
                    &material.realm_id,
                    actor_profile_id,
                )?;
                if source_stream_ref != &realm_stream {
                    return Err(rejected(
                        "ActorProfile realm override differs from its Realm subject",
                    ));
                }
            }
            CurrentSelector::ActorProfile { .. } => {
                return Err(rejected("private profiles cannot enter Realm snapshots"));
            }
            CurrentSelector::Policy { policy_id } => {
                crate::policy_current_states::validate_disclosed_shared_policy(
                    &material.realm_id,
                    policy_id,
                    source_stream_ref,
                    value,
                )?;
            }
            CurrentSelector::PolicyAction {
                subject: arkret_wire::PolicyActionSelector::RealmAction { .. },
            } => {
                let _: arkret_models_kernel::events_payloads::registry_state::PolicyActionDocument =
                    serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
            }
            CurrentSelector::MlsGroup { scope_ref } => {
                if let arkret_wire::ScopeRef::Call {
                    parent_scope,
                    call_id,
                } = scope_ref
                {
                    // Only a joined Account on the exact ordinary Realm call.
                    // Public MLS current never confers private key access.
                    let group: arkret_wire::MlsGroupValue = serde_json::from_value(value.clone())
                        .map_err(PersistenceError::database)?;
                    let mut rows = material.current_state_entries.iter().filter_map(|row| {
                        let CurrentState::Value { selector, value, .. } = row;
                        matches!(selector, CurrentSelector::CallRoster { call_id: id } if id == call_id)
                            .then_some(value)
                    });
                    let roster: arkret_models_collaboration::events_payloads::call::CallRosterCurrentValue =
                        serde_json::from_value(rows.next().ok_or_else(|| rejected("missing Call MLS roster"))?.clone())
                            .map_err(PersistenceError::database)?;
                    if rows.next().is_some()
                        || group.effective_scope != *scope_ref
                        || parent_scope.as_ref() != &realm_stream.scope_ref()
                        || source_stream_ref != &realm_stream
                        || facts
                            .call_creations
                            .get(call_id)
                            .is_none_or(|fact| fact.stream != realm_stream)
                    {
                        return Err(rejected("the Call MLS roster does not prove visibility"));
                    }
                    // An invitee must read the parent Call state before joining.
                    // Omit only the child MLS current; malformed evidence still
                    // rejects the complete snapshot during row validation.
                    if actor.as_account_id().is_none()
                        || !roster
                            .active_participants()
                            .map_err(PersistenceError::database)?
                            .into_iter()
                            .any(|(participant, join)| {
                                participant.actor_id == caller
                                    && join.stream_ref == realm_stream
                                    && join.stream_position >= realm_floor.oldest_position
                            })
                    {
                        hidden_call_groups.insert(call_id.clone());
                    }
                } else if !matches!(scope_ref, arkret_wire::ScopeRef::Realm { realm_id }
                    if realm_id == &material.realm_id
                        || facts.sidecar_floors.contains_key(realm_id)
                        || facts.sidecar_public_floors.contains_key(realm_id))
                {
                    return Err(rejected(
                        "the MLS group's exact scope visibility is not proved",
                    ));
                }
            }
            CurrentSelector::ObjectRedaction { target_ref } => {
                let value = serde_json::from_value::<
                    arkret_models_collaboration::events_payloads::redaction::ObjectRedactionCurrentValue,
                >(value.clone())
                .map_err(PersistenceError::database)?;
                value
                    .validate_at_revision(target_ref, revision)
                    .and_then(|()| value.validate_realm(&material.realm_id))
                    .map_err(PersistenceError::database)?;
                if arkret_wire::MessageId::new(target_ref.as_str()).is_ok() {
                    redacted.insert(target_ref.clone());
                }
            }
            _ => {
                return Err(rejected(
                    "a current row family has no disclosure rule for this Account",
                ));
            }
        }
    }
    if space_families.values().any(|families| *families != 3) {
        return Err(rejected(
            "a Space omits one of its registered sibling families",
        ));
    }
    for (board_id, strand_id, position) in position_subjects {
        let subject_value = |wanted: CurrentSelector| {
            material
                .current_state_entries
                .iter()
                .find_map(|row| match row {
                    CurrentState::Value {
                        selector, value, ..
                    } if selector == &wanted => Some(value.clone()),
                    _ => None,
                })
                .ok_or_else(|| rejected("a position subject has no disclosed metadata"))
        };
        let strand: arkret_models_collaboration::objects::strand::Strand =
            serde_json::from_value(subject_value(CurrentSelector::Strand {
                strand_id: strand_id.clone(),
            })?)
            .map_err(PersistenceError::database)?;
        if strand.id.as_ref() != Some(strand_id) || strand.realm_id != material.realm_id {
            return Err(rejected("position Strand visibility is not proved"));
        }
        let board: arkret_models_collaboration::objects::space::Space =
            serde_json::from_value(subject_value(CurrentSelector::Space {
                space_id: board_id.clone(),
            })?)
            .map_err(PersistenceError::database)?;
        if board.kind != "board" {
            return Err(rejected("position Board subject is not a Board"));
        }
        if let Some(position) = position {
            let list: arkret_models_collaboration::objects::space::Space =
                serde_json::from_value(subject_value(CurrentSelector::Space {
                    space_id: position.list_space_id,
                })?)
                .map_err(PersistenceError::database)?;
            if list.kind != "list" {
                return Err(rejected("position List subject is not a List"));
            }
        }
    }
    if direct {
        if history_access.is_some() {
            return Err(rejected("Direct Conversation history is fixed by genesis"));
        }
        history_access = Some(arkret_wire::HistoryAccess::SinceJoin);
    }
    let Some(history_access) = history_access else {
        return Err(rejected("the cut has no Realm history-access current"));
    };
    if !genesis || !root || !own_join {
        return Err(rejected(
            "the cut omits the genesis, authority root, or the Account's join",
        ));
    }
    let redacted_strands = strands
        .iter()
        .filter_map(|(strand_id, value)| {
            match value.get("state").and_then(serde_json::Value::as_str) {
                Some("redacted") => Some(strand_id.clone()),
                _ => None,
            }
        })
        .collect::<std::collections::BTreeSet<_>>();
    material.current_state_entries.retain(|row| {
        if let CurrentState::Value {
            selector:
                CurrentSelector::MlsGroup {
                    scope_ref: arkret_wire::ScopeRef::Call { call_id, .. },
                },
            ..
        } = row
        {
            return !hidden_call_groups.contains(call_id);
        }
        if let CurrentState::Value {
            selector:
                CurrentSelector::StrandWatch {
                    watcher_actor_id, ..
                },
            value,
            ..
        } = row
        {
            // This snapshot has no audit-read pairing. Only the exact watcher
            // or an explicit non-muted public opt-in may disclose the value.
            return watcher_actor_id == &caller
                || (value.get("level_public") == Some(&serde_json::json!(true))
                    && matches!(
                        value.get("level").and_then(serde_json::Value::as_str),
                        Some("all" | "participating")
                    ));
        }
        if matches!(row, CurrentState::Value {
            selector: CurrentSelector::Rsvp { event_ref, .. },
            ..
        } if redacted_strands.contains(event_ref))
        {
            return false;
        }
        !matches!(
            row,
            CurrentState::Value {
                selector: CurrentSelector::MessageRevision { message_id },
                revision,
                ..
            } if redacted.contains(message_id.as_str()) || below_floor.contains(message_id)
                || facts.withheld_content_commits.contains(revision.commit_id.as_str())
        )
    });
    // The target's current carrier must survive the same scope, floor,
    // retention and redaction filtering. A summary never makes an old
    // invisible Message visible, and it never opens its reaction originals.
    let visible_messages = material
        .current_state_entries
        .iter()
        .filter_map(|row| {
            if let CurrentState::Value {
                selector: CurrentSelector::MessageRevision { message_id },
                ..
            } = row
            {
                Some(message_id.to_string())
            } else {
                None
            }
        })
        .collect::<std::collections::BTreeSet<_>>();
    material.current_state_entries.retain(|row| {
        !matches!(row,
            CurrentState::Value {
                selector: CurrentSelector::MessageReactions { target_ref },
                ..
            } if redacted.contains(target_ref.as_str()) || (!visible_messages.contains(target_ref) && !facts.readable_targets.contains(target_ref))
        )
    });
    let stream_floors = vec![StreamHistoryFloor {
        stream_ref: realm_stream.clone(),
        oldest_position: realm_floor.oldest_position,
    }];
    material.retention_and_history_floor = arkret_wire::RetentionAndHistoryFloor {
        history_access,
        stream_floors,
    };
    // Only use the separately verified carrier for omitted rows. Never
    // revive an inline row removed by the membership or retention gates.
    pins::restrict(
        &mut material,
        |target| {
            facts.readable_targets.contains(target)
                && !redacted.contains(target)
                && arkret_wire::MessageId::new(target).is_ok_and(|id| {
                    !inline_messages.contains(&id)
                        && facts.message_streams.get(&id) == Some(&realm_stream)
                })
        },
        |home, target, source| {
            facts
                .readable_pin_notes
                .get(&source.commit_id)
                .is_some_and(|(scope, id, allowed)| {
                    scope == home && id == target && allowed == source
                })
        },
    )?;
    Ok(material)
}

#[cfg(test)]
mod tests {
    use arkret_wire::{
        CommitStreamHead, CurrentRevision, DidCoreId, HistoryAccess, MessageId,
        ReadableFloorReason, RetentionAndHistoryFloor, StrandId, StreamCommitId,
    };
    use serde_json::{Value, json};

    use super::*;

    fn account(name: &str) -> AccountId {
        AccountId::new(
            DidCoreId::new(format!("ak:did_core:web:{name}.example")).unwrap(),
            DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        )
    }

    fn event_id(byte: u8) -> arkret_wire::EventId {
        arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [byte; 32])
    }

    fn realm_id() -> RealmId {
        RealmId::from_event_id(&event_id(0x11))
    }

    #[test]
    fn later_effective_sidecar_enrollment_refuses_first_generation_snapshot() {
        let target = StreamRef::Realm {
            realm_id: RealmId::from_event_id(&event_id(0x71)),
        };
        let initial = arkret_wire::StreamHistoryFloor {
            stream_ref: target.clone(),
            oldest_position: 3,
        };
        let later = arkret_wire::StreamHistoryFloor {
            stream_ref: target.clone(),
            oldest_position: 11,
        };
        let check = |floor: &arkret_wire::StreamHistoryFloor, anchor, effective| {
            require_original_sidecar_enrollment(
                std::slice::from_ref(floor),
                &target,
                anchor,
                effective,
            )
        };
        assert!(check(&initial, 5, 3).is_ok());
        assert!(check(&initial, 5, 11).is_err());
        assert!(check(&initial, 12, 11).is_err());
        assert!(check(&later, 5, 11).is_err());
        assert!(check(&later, 12, 11).is_ok());
    }

    fn row(selector: CurrentSelector, position: u64, value: Value) -> CurrentState {
        CurrentState::Value {
            selector,
            revision: CurrentRevision {
                commit_id: StreamCommitId::from_digest([position as u8 + 1; 32]),
                stream_position: position,
            },
            value,
        }
    }

    #[test]
    fn private_snapshot_orders_mls_before_earlier_sidecar_and_rejects_duplicates() {
        let realm_id = realm_id();
        let definition = CurrentSelector::Sidecar {
            realm_id: realm_id.clone(),
        };
        let group = CurrentSelector::MlsGroup {
            scope_ref: StreamRef::Realm { realm_id }.scope_ref(),
        };
        let initial = row(definition.clone(), 0, json!({}));
        let activated = row(group, 2, json!({}));
        let sorted =
            ordered_private_snapshot_rows(vec![initial.clone(), activated.clone()]).unwrap();
        assert_eq!(sorted, vec![activated, initial.clone()]);
        assert!(
            ordered_private_snapshot_rows(vec![initial, row(definition, 3, json!({}))]).is_err()
        );
    }

    #[test]
    fn initial_schema_current_families_are_all_explicitly_classified() {
        let schema = include_str!("../migrations/00000000000000_initial/up.sql");
        for line in schema.lines() {
            let Some(table) = line.strip_prefix("CREATE TABLE ") else {
                continue;
            };
            let table = table
                .split_whitespace()
                .next()
                .unwrap()
                .trim_start_matches("public.");
            if table.ends_with("_current_states") {
                assert!(
                    AUDITED_FAMILIES.contains(&table),
                    "unclassified current family: {table}"
                );
            }
        }
    }

    fn add_mimi_binding(
        material: &mut coland_storage::RealmStateSnapshotMaterial,
        strand: &StrandId,
    ) {
        for entry in &mut material.current_state_entries {
            if let CurrentState::Value {
                selector: CurrentSelector::Strand { strand_id },
                value,
                ..
            } = entry
                && strand_id == strand
            {
                value["tracks"] = json!({"discussion":{"enabled":true}});
            }
        }
        material.current_state_entries.push(row(
            CurrentSelector::MimiRoomBinding { mimi_room_uri: arkret_wire::MimiRoomUri::new("mimi://binding.example/rooms/current").unwrap() },
            7,
            json!({"profile":"ak.profile.mimi_interop.v1", "mimi_room_uri":"mimi://binding.example/rooms/current",
                "binding_scope":{"realm_id":realm_id(), "strand_id":strand},
                "hub_provider_id":"ak:did_core:web:binding.example", "local_provider_role":"hub", "status":"accepted"}),
        ));
    }

    #[test]
    fn mimi_snapshot_preserves_full_current_and_refuses_invalid_target_or_source() {
        let (caller, mut material, facts) = fixture();
        let strand = StrandId::from_event_id(&event_id(0x22));
        add_mimi_binding(&mut material, &strand);
        let original = material.current_state_entries.last().unwrap().clone();
        assert!(
            disclose_to_account(material.clone(), &caller, &facts)
                .unwrap()
                .current_state_entries
                .contains(&original)
        );
        for mutation in ["uri", "realm", "strand", "disabled"] {
            let mut invalid = material.clone();
            let CurrentState::Value { value, .. } =
                invalid.current_state_entries.last_mut().unwrap();
            match mutation {
                "uri" => value["mimi_room_uri"] = json!("mimi://binding.example/rooms/other"),
                "realm" => {
                    value["binding_scope"]["realm_id"] =
                        json!(RealmId::from_event_id(&event_id(0x71)))
                }
                "strand" => {
                    value["binding_scope"]["strand_id"] =
                        json!(StrandId::from_event_id(&event_id(0x72)))
                }
                _ => {
                    for entry in &mut invalid.current_state_entries {
                        if let CurrentState::Value {
                            selector: CurrentSelector::Strand { strand_id },
                            value,
                            ..
                        } = entry
                            && strand_id == &strand
                        {
                            value["tracks"]["discussion"]["enabled"] = json!(false);
                        }
                    }
                }
            }
            assert!(
                disclose_to_account(invalid, &caller, &facts).is_err(),
                "{mutation}"
            );
        }
    }

    #[test]
    fn watch_snapshot_filters_private_muted_and_cleared_values_by_complete_actor() {
        for (value, public) in [
            (json!({"level":"all"}), false),
            (json!({"level":"all","level_public":false}), false),
            (json!({"level":"all","level_public":true}), true),
            (json!({"level":"participating","level_public":true}), true),
            (json!({"level":"muted","level_public":true}), false),
            (json!({"level":"mentions_only","level_public":true}), false),
            (serde_json::Value::Null, false),
        ] {
            let (caller, mut material, facts) = fixture();
            let strand = material
                .current_state_entries
                .iter()
                .find_map(|entry| match entry {
                    CurrentState::Value {
                        selector: CurrentSelector::Strand { strand_id },
                        ..
                    } => Some(strand_id.clone()),
                    _ => None,
                })
                .unwrap();
            let other = ActorId::account(account("bob"));
            material.current_state_entries.push(row(
                CurrentSelector::StrandWatch {
                    strand_id: strand.clone(),
                    watcher_actor_id: other,
                },
                7,
                value.clone(),
            ));
            material.current_state_entries.push(row(
                CurrentSelector::StrandWatch {
                    strand_id: strand,
                    watcher_actor_id: ActorId::account(caller.clone()),
                },
                7,
                value,
            ));
            let disclosed = disclose_to_account(material, &caller, &facts).unwrap();
            let watches = disclosed
                .current_state_entries
                .iter()
                .filter(|entry| {
                    matches!(
                        entry,
                        CurrentState::Value {
                            selector: CurrentSelector::StrandWatch { .. },
                            ..
                        }
                    )
                })
                .count();
            assert_eq!(watches, if public { 2 } else { 1 });
        }
    }

    /// The founder's cut after bootstrap, a default Strand and one message.
    fn fixture() -> (
        AccountId,
        coland_storage::RealmStateSnapshotMaterial,
        DisclosureFacts,
    ) {
        let founder = account("alice");
        let actor = ActorId::account(founder.clone());
        let strand = StrandId::from_event_id(&event_id(0x22));
        let rows = vec![
            row(
                CurrentSelector::RealmGenesis,
                0,
                json!({"purpose":"collaboration"}),
            ),
            row(
                CurrentSelector::RealmAuthorityRoot,
                0,
                json!({"controller_actor_id":actor,"controller_epoch":0,"authority_generation":"0"}),
            ),
            row(CurrentSelector::RealmProfile, 1, json!({"title":"Example"})),
            row(
                CurrentSelector::RealmSettings,
                2,
                json!({"join_rule":"invite","discoverability":{"discoverability":"invite_only"},"history_access":"since_join","schema_refs":["ak.schema.realm.v1"],"default_strand_id":strand,
    "preview_policy":{"preview_kind":"none","audiences":["invited"],"fields":["title"]},
    "asset_privacy_policy":{"download_mode":"provider_proxy","direct_download_allowed":false,"client_digest_check_required":true},
    "read_receipt_policy":{"disclosure":"disabled"},
    "search_policy":{"enabled_profile_refs":[],"allowed_service_ids":[],"data_classes":[]},
    "plaintext_visible_services":[],"media_service":null,"policy_components":{"policy_revision":1,"federation_policy":"closed"}}),
            ),
            row(
                CurrentSelector::MemberState {
                    actor_id: actor.clone(),
                },
                6,
                json!({"membership":"join"}),
            ),
            row(
                CurrentSelector::Strand {
                    strand_id: strand.clone(),
                },
                7,
                json!({ "id": strand, "realm_id": realm_id() }),
            ),
            row(
                CurrentSelector::MessageRevision {
                    message_id: MessageId::from_event_id(&event_id(0x33)),
                },
                9,
                json!({ "strand_id": strand }),
            ),
        ];
        let realm_stream = StreamRef::Realm {
            realm_id: realm_id(),
        };
        let material = coland_storage::RealmStateSnapshotMaterial {
            realm_id: realm_id(),
            governance_generation: 0,
            visible_stream_heads: vec![CommitStreamHead {
                stream_ref: realm_stream.clone(),
                stream_position: 9,
                commit_id: StreamCommitId::from_digest([10; 32]),
            }],
            current_state_entries: rows,
            retention_and_history_floor: RetentionAndHistoryFloor {
                history_access: HistoryAccess::AllHistoryForCurrentMembers,
                stream_floors: vec![StreamHistoryFloor {
                    stream_ref: realm_stream,
                    oldest_position: 3,
                }],
            },
        };
        let facts = DisclosureFacts {
            readable_pin_notes: Default::default(),
            readable_targets: Default::default(),
            withheld_content_commits: Default::default(),
            message_streams: [(
                MessageId::from_event_id(&event_id(0x33)),
                StreamRef::Realm {
                    realm_id: realm_id(),
                },
            )]
            .into(),
            sidecar_floors: Default::default(),
            sidecar_public_floors: Default::default(),
            owned_sidecars: Default::default(),
            relation_subjects: Default::default(),
            call_creations: Default::default(),
            caller_floor: Some(ReadableFloor {
                oldest_position: 0,
                floor_commit_id: StreamCommitId::from_digest([1; 32]),
                floor_reason: ReadableFloorReason::StreamStart,
            }),
            undisclosed_kind: None,
            undisclosed_family_row: false,
        };
        (founder, material, facts)
    }

    /// The fixture after Alice invites Bob (10), Bob accepts (11), Alice grants
    /// him `ak.message.create` (12) and Bob posts (13), with Bob's facts: his
    /// `since_join` floor is his accepting Commit.
    fn joined_fixture() -> (
        AccountId,
        coland_storage::RealmStateSnapshotMaterial,
        DisclosureFacts,
    ) {
        let (_, mut material, _) = fixture();
        let alice = ActorId::account(account("alice"));
        let bob_account = account("bob");
        let bob = ActorId::account(bob_account.clone());
        let invite_id = arkret_wire::InviteId::from_event_id(&event_id(0x44));
        let grant_id = arkret_wire::GrantId::from_event_id(&event_id(0x45));
        material.current_state_entries.extend([
            row(
                CurrentSelector::InviteDirectedInvitee {
                    invite_id: invite_id.clone(),
                },
                10,
                json!({ "invitee_account_id": bob_account }),
            ),
            row(
                CurrentSelector::InviteLifecycle {
                    invite_id: invite_id.clone(),
                },
                11,
                json!("accepted"),
            ),
            row(
                CurrentSelector::InviteLiveTarget {
                    invitee_account_id: bob_account.clone(),
                },
                11,
                Value::Null,
            ),
            row(
                CurrentSelector::MemberState { actor_id: bob },
                11,
                json!({"membership":"join"}),
            ),
            row(
                CurrentSelector::CapabilityGrant { grant_id },
                12,
                json!({ "issuer_actor_id": alice }),
            ),
            row(
                CurrentSelector::MessageRevision {
                    message_id: MessageId::from_event_id(&event_id(0x46)),
                },
                13,
                json!({ "strand_id": StrandId::from_event_id(&event_id(0x22)) }),
            ),
        ]);
        material.visible_stream_heads[0].stream_position = 13;
        material.visible_stream_heads[0].commit_id = StreamCommitId::from_digest([14; 32]);
        let facts = DisclosureFacts {
            readable_pin_notes: Default::default(),
            readable_targets: Default::default(),
            withheld_content_commits: Default::default(),
            message_streams: [
                (
                    MessageId::from_event_id(&event_id(0x33)),
                    StreamRef::Realm {
                        realm_id: realm_id(),
                    },
                ),
                (
                    MessageId::from_event_id(&event_id(0x46)),
                    StreamRef::Realm {
                        realm_id: realm_id(),
                    },
                ),
            ]
            .into(),
            sidecar_floors: Default::default(),
            sidecar_public_floors: Default::default(),
            owned_sidecars: Default::default(),
            relation_subjects: Default::default(),
            call_creations: Default::default(),
            caller_floor: Some(ReadableFloor {
                oldest_position: 11,
                floor_commit_id: StreamCommitId::from_digest([12; 32]),
                floor_reason: ReadableFloorReason::MembershipJoin,
            }),
            undisclosed_kind: None,
            undisclosed_family_row: false,
        };
        (bob_account, material, facts)
    }

    #[test]
    fn call_mls_is_private_to_current_participants_without_hiding_the_parent_cut() {
        use arkret_models_collaboration::events_payloads::call::{
            CALL_ROSTER_WRITE_INDEX, CallLifecycleState, CallRosterCurrentValue, CallRosterSource,
        };
        use arkret_wire::{CallId, MlsGroupValue, ScopeRef, StreamCommit};

        let (bob, mut material, mut facts) = joined_fixture();
        let stream = material.visible_stream_heads[0].stream_ref.clone();
        let call_id = CallId::from_event_id(&event_id(0x76));
        let scope = ScopeRef::call(stream.scope_ref(), call_id.clone()).unwrap();
        facts.call_creations.insert(
            call_id.clone(),
            CallCreationFact {
                stream: stream.clone(),
                initial_state: CallLifecycleState::Ringing,
            },
        );
        let mut source = json!({
            "stream_ref": stream, "stream_position": 15,
            "previous_commit_id": StreamCommitId::from_digest([15; 32]),
            "event_id": event_id(0x77), "governance_generation": "0",
            "authority_ref": event_id(0x11), "committed_at": "2026-10-15T00:00:00.000Z"
        });
        source["commit_id"] = json!(StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(&source).unwrap(),
        )));
        source["signature"] = json!({
            "verification_method": "did:web:station.example#authority",
            "created_at": "2026-10-15T00:00:00.000Z", "signature": "A".repeat(86)
        });
        let commit: StreamCommit = serde_json::from_value(source).unwrap();
        let roster = |account| {
            let source = CallRosterSource {
                tag_id: format!("{}:{CALL_ROSTER_WRITE_INDEX}", commit.event_ref),
                source_commit: commit.clone(),
                value: serde_json::from_value(json!({"operation":"join", "participant":{
                    "actor_id": ActorId::account(account),
                    "endpoint":{"kind":"device","device_id":"ak:device:01964137-0000-7000-8000-000000000001"}
                }})).unwrap(),
            };
            CurrentState::Value {
                selector: CurrentSelector::CallRoster {
                    call_id: call_id.clone(),
                },
                revision: CurrentRevision {
                    commit_id: commit.commit_id.clone(),
                    stream_position: commit.stream_position,
                },
                value: json!(CallRosterCurrentValue::apply_delta(None, source, None).unwrap()),
            }
        };
        let state = row(
            CurrentSelector::CallState {
                call_id: call_id.clone(),
            },
            14,
            json!({"from":null,"to":"ringing"}),
        );
        let group = row(
            CurrentSelector::MlsGroup {
                scope_ref: scope.clone(),
            },
            16,
            json!(MlsGroupValue {
                effective_scope: scope,
                genesis_event_ref: event_id(0x78),
                current_mls_commit_event_ref: event_id(0x78),
                cipher_suite: arkret_wire::NonEmptyString::new(
                    "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
                )
                .unwrap(),
                epoch: 0,
                current_key_access_revision: 0,
                covered_key_access_revision: 0,
                public_tree_ref: arkret_wire::BlobRef::new({
                    let mut token = [0x94_u8; 33];
                    token[0] = 1;
                    arkret_identifiers::encode_digest_token("ak:blob:", token)
                })
                .unwrap(),
            }),
        );
        material.visible_stream_heads[0].stream_position = 16;
        material.visible_stream_heads[0].commit_id = StreamCommitId::from_digest([17; 32]);
        material
            .current_state_entries
            .extend([state.clone(), group.clone()]);
        assert!(disclose_to_account(material.clone(), &bob, &facts).is_err());
        let alice = roster(account("alice"));
        material.current_state_entries.push(alice.clone());
        let disclosed = disclose_to_account(material.clone(), &bob, &facts).unwrap();
        assert_eq!(
            disclosed.visible_stream_heads,
            material.visible_stream_heads
        );
        assert!(disclosed.current_state_entries.contains(&state));
        assert!(disclosed.current_state_entries.contains(&alice));
        assert!(!disclosed.current_state_entries.contains(&group));
        material.current_state_entries.push(roster(bob.clone()));
        assert!(disclose_to_account(material.clone(), &bob, &facts).is_err());
        material
            .current_state_entries
            .retain(|entry| entry != &alice);
        let joined = disclose_to_account(material, &bob, &facts).unwrap();
        assert!(joined.current_state_entries.contains(&group));
    }

    #[test]
    fn joined_member_receives_state_rows_and_only_messages_from_its_floor() {
        let (bob, material, facts) = joined_fixture();
        let disclosed = disclose_to_account(material.clone(), &bob, &facts).unwrap();
        let mut expected = material.current_state_entries.clone();
        expected.retain(|state| !matches!(state,
            CurrentState::Value { selector: CurrentSelector::MessageRevision { message_id }, .. }
                if *message_id == MessageId::from_event_id(&event_id(0x33))
        ));
        assert_eq!(disclosed.current_state_entries, expected);
        assert_eq!(
            disclosed.retention_and_history_floor.stream_floors,
            vec![StreamHistoryFloor {
                stream_ref: StreamRef::Realm {
                    realm_id: realm_id()
                },
                oldest_position: 11,
            }]
        );
        // The founder's floor is the genesis Commit: every row, both Messages.
        let (founder, _, mut founder_facts) = fixture();
        founder_facts.message_streams.insert(
            MessageId::from_event_id(&event_id(0x46)),
            StreamRef::Realm {
                realm_id: realm_id(),
            },
        );
        let disclosed = disclose_to_account(material.clone(), &founder, &founder_facts).unwrap();
        assert_eq!(
            disclosed.current_state_entries,
            material.current_state_entries
        );
        // Bob's facts never serve an Account without its own join row.
        assert!(disclose_to_account(material, &account("carol"), &facts).is_err());
    }

    fn reaction_set(byte: u8) -> Value {
        json!({"entries": [{
            "actor_id": ActorId::account(account("alice")),
            "key": "+1",
            "source": {
                "event_id": event_id(byte),
                "commit_id": StreamCommitId::from_digest([byte; 32]),
                "stream_ref": {"kind":"realm", "realm_id": realm_id()},
                "stream_position": 1
            }
        }]})
    }

    #[test]
    fn pin_snapshot_preserves_visible_position_without_history_and_filters_note_separately() {
        let (bob, mut material, mut facts) = joined_fixture();
        let home = arkret_wire::PinScope::Realm { id: realm_id() };
        let visible = MessageId::from_event_id(&event_id(0x46));
        let hidden = MessageId::from_event_id(&event_id(0x33));
        let stream = StreamRef::Realm {
            realm_id: realm_id(),
        };
        let note = arkret_wire::CommittedEventRef {
            event_id: event_id(0x77),
            commit_id: StreamCommitId::from_digest([13; 32]),
            stream_ref: stream.clone(),
            stream_position: 12,
        };
        let pin = row(
            CurrentSelector::Pin {
                pin_scope: home.clone(),
            },
            13,
            json!({"entries":[{"rank":"a0","target_ref":hidden},
                              {"rank":"b0","target_ref":visible,"note_source":note}]}),
        );
        material.current_state_entries.push(pin.clone());
        let visible_only = json!({"entries":[{"rank":"b0","target_ref":visible}]});
        let get = |cut: &coland_storage::RealmStateSnapshotMaterial| {
            cut.current_state_entries
                .iter()
                .find_map(|row| match row {
                    CurrentState::Value {
                        selector: CurrentSelector::Pin { .. },
                        revision,
                        value,
                        ..
                    } => Some((revision.clone(), value.clone())),
                    _ => None,
                })
                .unwrap()
        };
        let disclosed = disclose_to_account(material.clone(), &bob, &facts).unwrap();
        let CurrentState::Value { revision, .. } = &pin;
        assert_eq!(get(&disclosed), (revision.clone(), visible_only.clone()));

        // A compact snapshot may omit the revision family. Only its
        // independently proved, same-stream carrier can restore a position.
        let mut compact = material.clone();
        compact.current_state_entries.retain(|entry| {
            !matches!(
                entry,
                CurrentState::Value {
                    selector: CurrentSelector::MessageRevision { .. },
                    ..
                }
            )
        });
        let targets = pins::message_targets(&compact.current_state_entries).unwrap();
        assert_eq!(targets, [hidden.clone(), visible.clone()].into());
        let denied = disclose_to_account(compact.clone(), &bob, &facts).unwrap();
        assert_eq!(get(&denied).1, json!({"entries":[]}));
        facts.readable_targets.insert(visible.to_string());
        let authorized = disclose_to_account(compact.clone(), &bob, &facts).unwrap();
        assert_eq!(get(&authorized).1, visible_only);
        let original = facts
            .message_streams
            .insert(
                visible.clone(),
                StreamRef::Realm {
                    realm_id: RealmId::from_event_id(&event_id(0x78)),
                },
            )
            .unwrap();
        let foreign = disclose_to_account(compact.clone(), &bob, &facts).unwrap();
        assert_eq!(get(&foreign).1, json!({"entries":[]}));
        facts.message_streams.remove(&visible);
        let unbound = disclose_to_account(compact, &bob, &facts).unwrap();
        assert_eq!(get(&unbound).1, json!({"entries":[]}));
        facts.message_streams.insert(visible.clone(), original);
        facts.readable_pin_notes.insert(
            note.commit_id.clone(),
            (home, visible.to_string(), note.clone()),
        );
        let mut disclosed = disclose_to_account(material.clone(), &bob, &facts).unwrap();
        assert_eq!(get(&disclosed).1["entries"][0]["note_source"], json!(note));
        let head = disclosed.visible_stream_heads[0].clone();
        anchor_bootstrap_join(&mut disclosed, &stream, &head.commit_id, 13, 13).unwrap();
        assert_eq!(get(&disclosed), (revision.clone(), visible_only));

        facts
            .withheld_content_commits
            .insert(StreamCommitId::from_digest([14; 32]).to_string());
        let disclosed = disclose_to_account(material, &bob, &facts).unwrap();
        assert_eq!(get(&disclosed), (revision.clone(), json!({"entries":[]})));
    }

    #[test]
    fn reaction_active_metadata_follows_visible_targets_without_fetching_old_adds() {
        let (bob, mut material, facts) = joined_fixture();
        let floored = MessageId::from_event_id(&event_id(0x33));
        let reactions = row(
            CurrentSelector::MessageReactions {
                target_ref: floored.to_string(),
            },
            12,
            reaction_set(0x55),
        );
        material.current_state_entries.push(reactions.clone());
        let disclosed = disclose_to_account(material.clone(), &bob, &facts).unwrap();
        // A reaction to a pre-join target is withheld.
        let reaction_rows = disclosed
            .current_state_entries
            .iter()
            .filter(|row| {
                matches!(
                    row,
                    CurrentState::Value {
                        selector: CurrentSelector::MessageReactions { .. },
                        ..
                    }
                )
            })
            .collect::<Vec<_>>();
        assert!(reaction_rows.is_empty());

        // A legitimate post-join revision makes the old target current
        // visible. Its active add remains below the floor and is not fetched.
        for entry in &mut material.current_state_entries {
            if let CurrentState::Value {
                selector: CurrentSelector::MessageRevision { message_id },
                revision,
                ..
            } = entry
                && message_id == &floored
            {
                revision.stream_position = 12;
                revision.commit_id = StreamCommitId::from_digest([13; 32]);
            }
        }
        let visible = disclose_to_account(material.clone(), &bob, &facts).unwrap();
        assert!(visible.current_state_entries.contains(&reactions));

        let mut empty = material.clone();
        let CurrentState::Value { value, .. } = empty
            .current_state_entries
            .iter_mut()
            .find(|entry| **entry == reactions)
            .unwrap();
        *value = json!({"entries": []});
        let empty = disclose_to_account(empty, &bob, &facts).unwrap();
        assert!(empty.current_state_entries.iter().any(|entry| matches!(entry,
            CurrentState::Value { selector: CurrentSelector::MessageReactions { .. }, value, .. }
            if value == &json!({"entries": []})
        )));

        for drift in [
            json!({"assertions": []}),
            json!({"reactions": [{"actor_id": ActorId::account(bob.clone()), "key": "+1"}]}),
            json!({"entries": [{"actor_id": ActorId::account(bob.clone()), "key": "+1"}]}),
            json!({"entries": [reaction_set(0x55)["entries"][0].clone(), reaction_set(0x55)["entries"][0].clone()]}),
        ] {
            let mut drifted = material.clone();
            let CurrentState::Value { value, .. } = drifted
                .current_state_entries
                .iter_mut()
                .find(|row| **row == reactions)
                .unwrap();
            *value = drift;
            assert!(disclose_to_account(drifted, &bob, &facts).is_err());
        }

        let mut redacted_material = material.clone();
        redacted_material
            .current_state_entries
            .push(redaction_row(floored.as_str(), &floored, 13));
        let redacted = disclose_to_account(redacted_material, &bob, &facts).unwrap();
        assert!(!redacted.current_state_entries.iter().any(|entry| matches!(
            entry,
            CurrentState::Value {
                selector: CurrentSelector::MessageReactions { .. },
                ..
            }
        )));
        let mut retained_out = DisclosureFacts {
            withheld_content_commits: [StreamCommitId::from_digest([13; 32]).to_string()].into(),
            ..facts
        };
        let retained = disclose_to_account(material.clone(), &bob, &retained_out).unwrap();
        assert!(!retained.current_state_entries.iter().any(|entry| matches!(
            entry,
            CurrentState::Value {
                selector: CurrentSelector::MessageReactions { .. },
                ..
            }
        )));

        retained_out.message_streams.insert(
            floored,
            StreamRef::Realm {
                realm_id: RealmId::from_event_id(&event_id(0x56)),
            },
        );
        assert!(disclose_to_account(material, &bob, &retained_out).is_err());
    }

    #[test]
    fn sole_founder_receives_every_row_with_the_genesis_floor() {
        let (founder, material, facts) = fixture();
        let disclosed = disclose_to_account(material.clone(), &founder, &facts).unwrap();
        assert_eq!(
            disclosed.current_state_entries,
            material.current_state_entries
        );
        assert_eq!(
            disclosed.retention_and_history_floor,
            RetentionAndHistoryFloor {
                history_access: HistoryAccess::SinceJoin,
                stream_floors: vec![StreamHistoryFloor {
                    stream_ref: StreamRef::Realm {
                        realm_id: realm_id()
                    },
                    oldest_position: 0,
                }],
            }
        );
    }

    #[test]
    fn position_disclosure_requires_visible_board_strand_and_list_subjects() {
        use arkret_models_collaboration::objects::space::Space;
        use arkret_models_collaboration::objects::strand::Strand;
        let (founder, mut material, facts) = fixture();
        let actor = ActorId::account(founder.clone());
        let strand_id = StrandId::from_event_id(&event_id(0x22));
        material.current_state_entries[5] = row(
            CurrentSelector::Strand {
                strand_id: strand_id.clone(),
            },
            7,
            serde_json::to_value(Strand::new(
                strand_id.clone(),
                realm_id(),
                "Card",
                actor.clone(),
            ))
            .unwrap(),
        );
        let board_id = arkret_wire::SpaceId::from_event_id(&event_id(0x66));
        let list_id = arkret_wire::SpaceId::from_event_id(&event_id(0x67));
        for (id, kind) in [(&board_id, "board"), (&list_id, "list")] {
            material.current_state_entries.extend([
                row(
                    CurrentSelector::Space {
                        space_id: id.clone(),
                    },
                    7,
                    serde_json::to_value(Space::new(
                        id.clone(),
                        realm_id(),
                        kind,
                        kind,
                        actor.clone(),
                    ))
                    .unwrap(),
                ),
                row(
                    CurrentSelector::SpaceParent {
                        space_id: id.clone(),
                    },
                    7,
                    json!({"parent_space_id":null}),
                ),
            ]);
        }
        material.current_state_entries.push(row(
            CurrentSelector::StrandPosition {
                board_space_id: board_id.clone(),
                strand_id: strand_id.clone(),
            },
            7,
            json!({"list_space_id":list_id,"rank":"a0"}),
        ));
        assert_eq!(
            disclose_to_account(material.clone(), &founder, &facts)
                .unwrap()
                .current_state_entries,
            material.current_state_entries
        );
        let mut null_position = material.clone();
        if let Some(CurrentState::Value { value, .. }) =
            null_position.current_state_entries.last_mut()
        {
            *value = Value::Null;
        }
        assert!(disclose_to_account(null_position, &founder, &facts).is_ok());
        for missing in [
            CurrentSelector::Strand {
                strand_id: strand_id.clone(),
            },
            CurrentSelector::Space { space_id: board_id },
            CurrentSelector::Space { space_id: list_id },
        ] {
            let mut incomplete = material.clone();
            incomplete.current_state_entries.retain(|entry| {
                !matches!(entry,
                CurrentState::Value { selector, .. } if selector == &missing)
            });
            assert!(disclose_to_account(incomplete, &founder, &facts).is_err());
        }
        let mut foreign = material;
        let CurrentState::Value { value, .. } = &mut foreign.current_state_entries[5];
        value["realm_id"] = json!(RealmId::from_event_id(&event_id(0x68)));
        assert!(disclose_to_account(foreign, &founder, &facts).is_err());
    }

    #[test]
    fn realm_space_disclosure_requires_complete_siblings() {
        use arkret_models_collaboration::objects::space::Space;
        let (founder, mut material, facts) = fixture();
        let space_id = arkret_wire::SpaceId::from_event_id(&event_id(0x66));
        let space = Space::new(
            space_id.clone(),
            realm_id(),
            "board",
            "Board",
            ActorId::account(founder.clone()),
        );
        material.current_state_entries.extend([
            row(
                CurrentSelector::Space {
                    space_id: space_id.clone(),
                },
                7,
                serde_json::to_value(&space).unwrap(),
            ),
            row(
                CurrentSelector::SpaceParent {
                    space_id: space_id.clone(),
                },
                7,
                json!({"parent_space_id":null}),
            ),
        ]);
        assert_eq!(
            disclose_to_account(material.clone(), &founder, &facts)
                .unwrap()
                .current_state_entries,
            material.current_state_entries,
        );
        let mut incomplete = material.clone();
        incomplete.current_state_entries.pop();
        assert!(disclose_to_account(incomplete, &founder, &facts).is_err());
    }

    fn redaction_row(target: &str, redacted: &MessageId, position: u64) -> CurrentState {
        row(
            CurrentSelector::ObjectRedaction {
                target_ref: target.to_owned(),
            },
            position,
            json!({"assertions": [{
                "tag_id": format!("{}:0", event_id(0x77)),
                "value": {"message_id": redacted, "reason": "retracted"}
            }],"redacted_message":{"id":redacted,"revision_root_id":redacted,
            "schema":"ak.schema.message.v1","state":"redacted","redaction_event_id":event_id(0x77),
            "state_changed_at":"2026-12-24T09:00:00.000Z","effective_scope":{"kind":"realm","realm_id":realm_id()},
            "strand_id":StrandId::from_event_id(&event_id(0x22))}}),
        )
    }

    #[test]
    fn a_redacted_message_is_disclosed_as_its_redaction_only() {
        let (founder, mut material, facts) = fixture();
        let message = MessageId::from_event_id(&event_id(0x33));
        material.current_state_entries[6] = row(
            CurrentSelector::MessageRevision {
                message_id: message.clone(),
            },
            8,
            json!({"message_id": message, "content": {"kind": "ak.content.text", "body": "x", "format": "plain"}}),
        );
        let redaction = redaction_row(message.as_str(), &message, 9);
        material.current_state_entries.push(redaction.clone());
        let disclosed = disclose_to_account(material.clone(), &founder, &facts).unwrap();
        assert!(
            !disclosed.current_state_entries.iter().any(|entry| matches!(
                entry,
                CurrentState::Value {
                    selector: CurrentSelector::MessageRevision { .. },
                    ..
                }
            ))
        );
        assert_eq!(disclosed.current_state_entries.last(), Some(&redaction));
        assert_eq!(
            disclosed.current_state_entries.len(),
            material.current_state_entries.len() - 1
        );

        let other = MessageId::from_event_id(&event_id(0x34));
        let (founder, mut foreign, facts) = fixture();
        foreign
            .current_state_entries
            .push(redaction_row(message.as_str(), &other, 9));
        assert!(disclose_to_account(foreign, &founder, &facts).is_err());
        let (founder, mut event_subject, facts) = fixture();
        let event_target = event_id(0x33).to_string();
        event_subject.current_state_entries.push(row(
            CurrentSelector::ObjectRedaction {
                target_ref: event_target.clone(),
            },
            9,
            json!({"assertions": [{
                "tag_id": format!("{}:0", event_id(0x77)),
                "value": {"target_ref": event_target}
            }],"redacted_event_stub":{"event_id":event_target,"kind":"ak.message.create",
                "scope_ref":{"kind":"realm","realm_id":realm_id()},
                "redaction_revision":{"commit_id":StreamCommitId::from_digest([10;32]),"stream_position":9}}}),
        ));
        // Cropping an Event does not retract the logical Message sharing
        // its digest. The signed disclosure retains only the Event selector.
        let disclosed = disclose_to_account(event_subject, &founder, &facts).unwrap();
        let subjects = disclosed
            .current_state_entries
            .iter()
            .filter_map(|row| match row {
                CurrentState::Value {
                    selector: CurrentSelector::ObjectRedaction { target_ref },
                    ..
                } => Some(target_ref.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(subjects, vec![event_target.as_str()]);
    }

    #[test]
    fn accounts_without_a_join_or_a_provable_floor_are_refused() {
        let (_, material, facts) = fixture();
        assert!(disclose_to_account(material, &account("mallory"), &facts).is_err());
        let (founder, material, mut facts) = fixture();
        facts.caller_floor = None;
        assert!(disclose_to_account(material, &founder, &facts).is_err());
        let (founder, mut material, facts) = fixture();
        let CurrentState::Value { value, .. } = &mut material.current_state_entries[4];
        *value = json!({"membership":"leave"});
        assert!(disclose_to_account(material, &founder, &facts).is_err());
    }

    #[test]
    fn schema_definition_disclosure_checks_nested_schema_and_subject() {
        let (caller, mut material, facts) = joined_fixture();
        let selector = CurrentSelector::SchemaDefinition {
            schema: "ak.schema.vendor.v1".into(),
        };
        let document = json!({
            "$schema":"https://json-schema.org/draft/2020-12/schema",
            "$id":"ak.schema.vendor.v1",
            "items":true
        });
        let definition = row(selector, 1, document);
        material.current_state_entries.push(definition.clone());
        let disclosed = disclose_to_account(material.clone(), &caller, &facts).unwrap();
        assert!(disclosed.current_state_entries.contains(&definition));
        for (key, invalid) in [
            ("items", json!({"type":0})),
            ("$id", json!("ak.schema.other.v1")),
        ] {
            let mut candidate = material.clone();
            let CurrentState::Value { value, .. } =
                candidate.current_state_entries.last_mut().unwrap();
            value[key] = invalid;
            assert!(matches!(
                disclose_to_account(candidate, &caller, &facts),
                Err(PersistenceError::SchemaViolation(_))
            ));
        }
    }

    #[test]
    fn ordinary_member_snapshot_hides_agent_policy_current() {
        let (caller, mut material, facts) = joined_fixture();
        let policy_id =
            arkret_wire::PolicyId::new("ak:policy:0198ff00-0000-7000-8000-000000000001").unwrap();
        let value = json!({"schema":"ak.schema.policy.v1","id":policy_id,"realm_id":realm_id(),
            "policy_kind":"agent","rules":[{"rule_key":"ban","kind":"agent","effect":"deny",
                "agent_target":{"kind":"all"},"agent_operations":["authorize","execute"]}],
            "default_effect":"allow","created_by":ActorId::account(account("alice")),
            "created_at":"2026-10-05T12:00:00.000Z"});
        let policy = row(CurrentSelector::Policy { policy_id }, 1, value);
        material.current_state_entries.push(policy.clone());
        let disclosed = disclose_to_account(material, &caller, &facts).unwrap();
        assert!(!disclosed.current_state_entries.contains(&policy));
        // A content floor never grants permission to enumerate hidden policies.
        let CurrentState::Value { revision, .. } = &policy;
        assert!(revision.stream_position < facts.caller_floor.as_ref().unwrap().oldest_position);
    }

    #[test]
    fn product_policy_disclosure_preserves_scope_and_signed_values_below_floor() {
        for kind in ["access", "moderation"] {
            let (caller, mut material, facts) = joined_fixture();
            let policy_id =
                arkret_wire::PolicyId::new("ak:policy:0198ff00-0000-7000-8000-000000000001")
                    .unwrap();
            let value = json!({"schema":"ak.schema.policy.v1","id":policy_id,
                    "realm_id":realm_id(),"policy_kind":kind,
                    "rules":[{"rule_key":"typing","kind":"action","effect":"deny",
                        "actions":["ak.typing.broadcast"]}],"default_effect":"allow",
                    "created_by":ActorId::account(caller.clone()),
                    "created_at":"2026-10-05T12:00:00.000Z"});
            let policy = row(CurrentSelector::Policy { policy_id }, 1, value);
            material.current_state_entries.push(policy.clone());
            let disclosed = disclose_to_account(material.clone(), &caller, &facts).unwrap();
            assert!(disclosed.current_state_entries.contains(&policy));
        }
    }

    #[test]
    fn applet_policy_is_private_without_blocking_ordinary_member_snapshots() {
        {
            let (caller, mut material, facts) = joined_fixture();
            let baseline = disclose_to_account(material.clone(), &caller, &facts).unwrap();
            for n in 1..=6 {
                let policy_id = arkret_wire::PolicyId::new(format!(
                    "ak:policy:0198ff00-0000-7000-8000-{n:012}"
                ))
                .unwrap();
                let value = json!({"schema":"ak.schema.policy.v1","id":policy_id,
                    "realm_id":realm_id(),"policy_kind":"applet",
                    "rules":[{"rule_key":"execute","kind":"applet","effect":"deny",
                        "applet_target":{"kind":"all"},"applet_operations":["execute"]}],
                    "default_effect":"allow","created_by":ActorId::account(caller.clone()),
                    "created_at":"2026-10-19T10:00:00.000Z"});
                material.current_state_entries.push(row(
                    CurrentSelector::Policy { policy_id },
                    1,
                    value,
                ));
            }
            let disclosed = disclose_to_account(material.clone(), &caller, &facts).unwrap();
            assert_eq!(
                disclosed.current_state_entries,
                baseline.current_state_entries
            );
            let CurrentState::Value { value, .. } =
                material.current_state_entries.last_mut().unwrap();
            value["id"] = json!("ak:policy:0198ff00-0000-7000-8000-000000000002");
            assert!(
                disclose_to_account(material, &caller, &facts).is_err(),
                "private classification must not hide malformed authority state"
            );
        }
    }

    #[test]
    fn agent_policy_disclosure_refuses_unbound_private_and_mismatched_values() {
        let (caller, base, facts) = fixture();
        let id =
            arkret_wire::PolicyId::new("ak:policy:0198ff00-0000-7000-8000-000000000001").unwrap();
        let value = json!({"schema":"ak.schema.policy.v1","id":id,"realm_id":realm_id(),
            "policy_kind":"agent","rules":[{"rule_key":"allow","kind":"agent","effect":"allow",
                "agent_target":{"kind":"all"},"agent_operations":["join"]}],
            "default_effect":"allow","created_by":ActorId::account(caller.clone()),
            "created_at":"2026-10-05T12:00:00.000Z"});
        let mut invalid = vec![json!({"schema":"ak.schema.recovery_policy.v1"})];
        for field in ["id", "realm_id", "policy_kind", "rules"] {
            let mut changed = value.clone();
            changed[field] = match field {
                "id" => json!("ak:policy:0198ff00-0000-7000-8000-000000000002"),
                "realm_id" => json!(null),
                "policy_kind" => json!("access"),
                _ => json!([]),
            };
            invalid.push(changed);
        }
        for value in invalid {
            let mut material = base.clone();
            material.current_state_entries.push(row(
                CurrentSelector::Policy {
                    policy_id: id.clone(),
                },
                1,
                value,
            ));
            assert!(disclose_to_account(material, &caller, &facts).is_err());
        }
        let _ = (base, id, value);
    }

    #[test]
    fn undisclosed_kinds_and_families_refuse_the_whole_cut() {
        let (founder, material, mut facts) = fixture();
        facts.undisclosed_kind = Some("ak.moderation.decision".to_owned());
        assert!(disclose_to_account(material, &founder, &facts).is_err());
        let (founder, material, mut facts) = fixture();
        facts.undisclosed_family_row = true;
        let error = disclose_to_account(material, &founder, &facts).unwrap_err();
        assert!(error.to_string().contains("outside the disclosure subset"));
    }

    #[test]
    fn private_confirmation_rows_are_omitted_without_refusing_shared_snapshot() {
        let (founder, mut material, facts) = fixture();
        let shared_count = material.current_state_entries.len();
        material.current_state_entries.push(row(
            CurrentSelector::AgentActionApproval {
                approval_handle: "private-controller-confirmation".into(),
            },
            9,
            json!({"approval_nonce":"private-controller-nonce"}),
        ));
        let disclosed = disclose_to_account(material, &founder, &facts).unwrap();
        assert_eq!(disclosed.current_state_entries.len(), shared_count);
        assert!(
            !disclosed.current_state_entries.iter().any(|entry| matches!(
                entry,
                CurrentState::Value {
                    selector: CurrentSelector::AgentActionApproval { .. },
                    ..
                }
            ))
        );
        assert!(
            !serde_json::to_string(&disclosed.current_state_entries)
                .unwrap()
                .contains("private-controller-nonce")
        );
        // Other unproved families still refuse the complete cut.
        let (founder, material, mut facts) = fixture();
        facts.undisclosed_family_row = true;
        assert!(disclose_to_account(material, &founder, &facts).is_err());
    }

    #[test]
    fn direct_conversation_binding_requires_exact_participant_and_selector() {
        use arkret_models_collaboration::events_payloads::direct_conversation::DirectConversationBindingFacts;

        let (alice, mut material, facts) = fixture();
        let pair_key = arkret_wire::Hash::new(format!("sha256:{}", "71".repeat(32))).unwrap();
        let bob = account("bob");
        let payload = DirectConversationBindingFacts {
            pair_key: pair_key.clone(),
            unordered_participant_ids: vec![
                ActorId::account(alice.clone()),
                ActorId::account(bob.clone()),
            ],
            main_strand_id: StrandId::from_event_id(&event_id(0x72)),
            founding_unit_digest: arkret_wire::Hash::new(format!("sha256:{}", "73".repeat(32))).unwrap(),
            authorization_basis: arkret_models_collaboration::objects::direct_conversation::DirectConversationAuthorizationBasis::accepted_contact(
                vec![event_id(0x74), event_id(0x75)],
            ),
            initial_exact_pair_group_state_ref: event_id(0x76),
        };
        let value = serde_json::to_value(payload).unwrap();
        material.current_state_entries.push(row(
            CurrentSelector::DirectConversationBinding {
                pair_key: pair_key.clone(),
            },
            9,
            value,
        ));
        assert!(disclose_to_account(material.clone(), &alice, &facts).is_ok());
        let carol = account("carol");
        let mut joined_outsider = material.clone();
        joined_outsider.current_state_entries.push(row(
            CurrentSelector::MemberState {
                actor_id: ActorId::account(carol.clone()),
            },
            9,
            json!({"membership":"join"}),
        ));
        let error = disclose_to_account(joined_outsider, &carol, &facts).unwrap_err();
        assert!(error.to_string().contains("exact participant"));
        let binding = material.current_state_entries.last_mut().unwrap();
        let CurrentState::Value { selector, .. } = binding;
        *selector = CurrentSelector::DirectConversationBinding {
            pair_key: arkret_wire::Hash::new(format!("sha256:{}", "78".repeat(32))).unwrap(),
        };
        assert!(disclose_to_account(material, &alice, &facts).is_err());
    }

    #[test]
    fn hidden_streams_are_omitted_and_foreign_sources_and_later_tenures_are_refused() {
        let private_stream = StreamRef::Realm {
            realm_id: RealmId::from_event_id(&event_id(0x55)),
        };
        let (founder, mut material, mut facts) = fixture();
        facts.sidecar_floors.insert(
            private_stream.require_realm_id().unwrap().clone(),
            facts.caller_floor.clone().unwrap(),
        );
        material.visible_stream_heads.push(CommitStreamHead {
            stream_ref: private_stream.clone(),
            stream_position: 0,
            commit_id: StreamCommitId::from_digest([0x66; 32]),
        });
        let disclosed = disclose_to_account(material, &founder, &facts).unwrap();
        assert_eq!(disclosed.visible_stream_heads.len(), 1);
        assert_eq!(disclosed.retention_and_history_floor.stream_floors.len(), 1);
        let _ = private_stream;
        let (founder, mut material, facts) = fixture();
        let CurrentState::Value { revision, .. } = &mut material.current_state_entries[6];
        revision.stream_position = 10;
        assert!(disclose_to_account(material, &founder, &facts).is_err());
        let (founder, mut material, facts) = fixture();
        material.governance_generation = 1;
        assert!(disclose_to_account(material, &founder, &facts).is_ok());
    }

    #[test]
    fn missing_anchor_rows_are_refused() {
        for missing in [0, 1, 3, 4] {
            let (founder, mut material, facts) = fixture();
            material.current_state_entries.remove(missing);
            assert!(
                disclose_to_account(material, &founder, &facts).is_err(),
                "row {missing}"
            );
        }
    }

    #[test]
    fn bootstrap_registered_zero_floor_preserves_complete_current_material() {
        let (caller, material, facts) = fixture();
        let disclosed = disclose_to_account(material, &caller, &facts).unwrap();
        let stream = StreamRef::Realm {
            realm_id: realm_id(),
        };
        let head = disclosed
            .visible_stream_heads
            .iter()
            .find(|head| head.stream_ref == stream)
            .unwrap()
            .clone();
        let mut retained = disclosed.clone();
        anchor_bootstrap_join(
            &mut retained,
            &stream,
            &head.commit_id,
            head.stream_position,
            0,
        )
        .unwrap();
        assert_eq!(retained, disclosed);
    }

    #[test]
    fn bootstrap_join_changes_only_its_own_stream_floor_and_content_interval() {
        let (caller, material, facts) = fixture();
        let mut disclosed = disclose_to_account(material, &caller, &facts).unwrap();
        let stream = StreamRef::RealmControl {
            realm_id: disclosed.realm_id.clone(),
        };
        disclosed
            .visible_stream_heads
            .push(arkret_wire::CommitStreamHead {
                stream_ref: stream.clone(),
                stream_position: 4,
                commit_id: StreamCommitId::from_digest([5; 32]),
            });
        disclosed
            .retention_and_history_floor
            .stream_floors
            .push(arkret_wire::StreamHistoryFloor {
                stream_ref: stream.clone(),
                oldest_position: 0,
            });
        anchor_bootstrap_join(
            &mut disclosed,
            &stream,
            &StreamCommitId::from_digest([4; 32]),
            3,
            3,
        )
        .unwrap();
        assert_eq!(
            disclosed
                .retention_and_history_floor
                .stream_floors
                .iter()
                .find(|floor| floor.stream_ref == stream)
                .unwrap()
                .oldest_position,
            3
        );
        assert_eq!(
            disclosed
                .retention_and_history_floor
                .stream_floors
                .iter()
                .find(|floor| matches!(floor.stream_ref, StreamRef::Realm { .. }))
                .unwrap()
                .oldest_position,
            0
        );
        assert!(
            anchor_bootstrap_join(
                &mut disclosed.clone(),
                &stream,
                &StreamCommitId::from_digest([4; 32]),
                3,
                2,
            )
            .is_err()
        );
        assert!(disclosed.current_state_entries.iter().any(|row| matches!(row,
            CurrentState::Value { selector: CurrentSelector::MessageRevision { message_id }, .. }
                if message_id==&MessageId::from_event_id(&event_id(0x33))
        )));
        assert!(
            anchor_bootstrap_join(
                &mut disclosed,
                &stream,
                &StreamCommitId::from_digest([9; 32]),
                4,
                4
            )
            .is_err()
        );
        assert!(
            anchor_bootstrap_join(
                &mut disclosed,
                &stream,
                &StreamCommitId::from_digest([9; 32]),
                5,
                5
            )
            .is_err()
        );
    }
}
