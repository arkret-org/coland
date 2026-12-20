//! A begin freezes the private stream until its matching solo confirmation.
//! The committed control is the journal. Reading it never allocates an admission.
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_collaboration::sidecar::{
    SIDECAR_PARTICIPANT_AUTHORITY_DOMAIN, Sidecar, SidecarAudienceMode, SidecarAudienceState,
    SidecarMlsContext, SidecarParticipantAuthorityPreimage, SidecarProjectResumeView,
};
use arkret_wire::{Event, EventKind};
use serde_json::json;

use super::*;

pub(crate) struct Solo {
    pub(crate) intent: EventId,
    pub(crate) revision: u64,
    pub(crate) confirmed: bool,
    pub(crate) genesis: Option<EventId>,
}

#[derive(QueryableByName)]
struct Document {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

pub(crate) async fn current(
    conn: &mut AsyncPgConnection,
    id: &RealmId,
) -> PersistenceResult<Option<Solo>> {
    at_position(conn, id, i64::MAX).await
}

pub(crate) async fn at_position(
    conn: &mut AsyncPgConnection,
    id: &RealmId,
    through: i64,
) -> PersistenceResult<Option<Solo>> {
    let row = sql_query(
        "SELECT e.envelope AS value FROM stream_commits c
         JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
         WHERE c.stream_ref=$1 AND c.stream_position<=$2 AND e.kind IN ('ak.sidecar.solo.begin','ak.sidecar.audience.confirm')
         ORDER BY c.stream_position DESC LIMIT 1",
    )
    .bind::<Jsonb, _>(json!(StreamRef::Realm {
        realm_id: id.clone()
    }))
    .bind::<BigInt,_>(through)
    .get_result::<Document>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(None) };
    let event: Event = serde_json::from_value(row.value).map_err(PersistenceError::database)?;
    if event.kind == EventKind::SidecarSoloBegin {
        let begin = event
            .as_sidecar_solo_begin()
            .map_err(PersistenceError::wire_validation)?;
        return Ok(Some(Solo {
            intent: event.event_id,
            revision: begin
                .expected_audience_revision
                .checked_add(1)
                .ok_or_else(|| invalid("solo revision exhausted"))?,
            confirmed: false,
            genesis: None,
        }));
    }
    let confirm = event
        .as_sidecar_audience_confirm()
        .map_err(PersistenceError::wire_validation)?;
    Ok(confirm
        .participant_authority
        .solo_intent_event_ref
        .map(|intent| Solo {
            intent,
            revision: confirm.expected_audience_revision,
            confirmed: true,
            genesis: confirm.genesis_event_ref,
        }))
}

pub(crate) fn preimage(
    cut: &SidecarParticipantAuthorityCut,
    solo: Option<&Solo>,
) -> SidecarParticipantAuthorityPreimage {
    SidecarParticipantAuthorityPreimage {
        domain: SIDECAR_PARTICIPANT_AUTHORITY_DOMAIN.to_owned(),
        realm_id: cut.realm_id.clone(),
        source_realm_id: cut.source_realm_id.clone(),
        controller_account_id: cut.controller_account_id.clone(),
        mode: if solo.is_some() {
            SidecarAudienceMode::Solo
        } else {
            SidecarAudienceMode::Project
        },
        solo_intent_event_ref: solo.map(|s| s.intent.clone()),
        controller_join_event_ref: solo
            .is_none()
            .then(|| cut.controller_join_event_ref.clone()),
        desired_agents: solo.is_none().then(|| cut.desired_agents.clone()),
    }
}

impl Solo {
    /// Called only for a fresh project and a group bound to the current
    /// solo digest. The listing transaction is read-only, so use the pure
    /// account predicate rather than the writer's account lock.
    pub(crate) async fn candidate(
        &self,
        conn: &mut AsyncPgConnection,
        sidecar: &Sidecar,
        audience: &SidecarAudienceState,
        mls: &SidecarMlsContext,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Option<SidecarProjectResumeView>> {
        let owner = &sidecar.controller_account_id;
        if !self.confirmed
            || audience.confirmation_pending
            || !mls.current_controller_device_ready
            || !crate::sidecar_access::is_owning_station_in_connection(conn, owner).await?
        {
            return Ok(None);
        }
        let eligible = sql_query("SELECT account_private_state_allowed($1,$2) AS present")
            .bind::<Text, _>(owner.principal_id.as_str())
            .bind::<Text, _>(owner.station_id.as_str())
            .get_result::<crate::query_rows::ExistsRow>(conn)
            .await
            .map_err(PersistenceError::database)?;
        if !eligible.present {
            return Ok(None);
        }
        let Some(target) =
            in_connection_for_state(conn, &sidecar.source_realm_id, &sidecar.id, owner, true, at)
                .await?
        else {
            return Ok(None);
        };
        Ok(Some(SidecarProjectResumeView {
            expected_audience_revision: self.revision,
            solo_intent_event_ref: self.intent.clone(),
            participant_authority: preimage(&target, None),
            encryption_mode:
                arkret_models_kernel::sidecar_types::SidecarEncryptionMode::MlsRequired,
            genesis_event_ref: mls.genesis_event_ref.clone(),
        }))
    }

    pub(crate) async fn cut(
        &self,
        conn: &mut AsyncPgConnection,
        realm: &RealmId,
        id: &RealmId,
        owner: &AccountId,
    ) -> PersistenceResult<Option<SidecarParticipantAuthorityCut>> {
        // Membership provenance keeps the last accepted owner join internally.
        // It is never transmitted as part of a solo preimage or used to admit an Agent.
        let row=sql_query("SELECT e.envelope->'event_id' AS value FROM sidecar_current_states s
            JOIN stream_commits c ON c.realm_id=s.source_realm_id AND c.stream_ref->>'kind'='realm'
            JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
            WHERE s.sidecar_id=$1 AND s.source_realm_id=$2 AND s.controller_account_id=$3 AND s.value->>'state'='active'
            AND ((e.kind='ak.member.state' AND e.envelope#>>'{payload,membership}'='join' AND e.envelope#>'{payload,member_actor_id}'=$4)
               OR (e.kind IN ('ak.invite.accept','ak.realm_invite_link.accept') AND e.envelope->'actor_id'=$4))
            ORDER BY c.stream_position DESC LIMIT 1")
            .bind::<Text,_>(id.as_str()).bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(json!(owner))
            .bind::<Jsonb,_>(json!(ActorId::account(owner.clone())))
            .get_result::<Document>(conn).await.optional().map_err(PersistenceError::database)?;
        let Some(row) = row else { return Ok(None) };
        let authority = SidecarParticipantAuthorityPreimage {
            domain: SIDECAR_PARTICIPANT_AUTHORITY_DOMAIN.to_owned(),
            realm_id: id.clone(),
            source_realm_id: realm.clone(),
            controller_account_id: owner.clone(),
            mode: SidecarAudienceMode::Solo,
            solo_intent_event_ref: Some(self.intent.clone()),
            controller_join_event_ref: None,
            desired_agents: None,
        };
        Ok(Some(SidecarParticipantAuthorityCut {
            realm_id: id.clone(),
            source_realm_id: realm.clone(),
            controller_account_id: owner.clone(),
            controller_join_event_ref: serde_json::from_value(row.value)
                .map_err(PersistenceError::database)?,
            desired_agents: vec![],
            visible_stream_heads: vec![],
            participant_authority_digest: authority.digest().map_err(PersistenceError::database)?,
        }))
    }
}

pub(crate) async fn has_prior_intent(
    conn: &mut AsyncPgConnection,
    id: &RealmId,
) -> PersistenceResult<bool> {
    Ok(sql_query("SELECT EXISTS(SELECT 1 FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
        WHERE c.stream_ref=$1 AND e.state='committed' AND e.kind='ak.sidecar.solo.begin') AS present")
        .bind::<Jsonb,_>(json!(StreamRef::Realm{realm_id:id.clone()}))
        .get_result::<crate::query_rows::ExistsRow>(conn).await.map_err(PersistenceError::database)?.present)
}
