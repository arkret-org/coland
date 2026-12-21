//! Per-join evidence is written by the accepting transaction alone.
use arkret_models_applet::exact_current_state::{
    CurrentMemberJoinOrigin, ExactCurrentState, ExactCurrentStateReadResponseBody as Outcome,
    MemberJoinAttribution as Attribution, MemberJoinMethod as Method, MemberJoinOriginSelector,
    MemberJoinOriginValue,
};
use arkret_models_kernel::governance::membership_invite::MembershipPayload;
use arkret_wire::{
    ActorId, CommitStreamHead, CurrentRevision, Event, EventKind, RealmId, StreamCommit,
};
use coland_storage::{PersistenceError, PersistenceResult, SelfExactCurrentRead};
use diesel::sql_types::{BigInt, Bool, Jsonb, Nullable, Text};
use diesel::{OptionalExtension, QueryableByName, sql_query};
use diesel_async::{AsyncPgConnection, RunQueryDsl};

fn missing() -> PersistenceError {
    PersistenceError::Conflict("revision_unavailable: membership evidence unavailable".into())
}

#[derive(QueryableByName)]
struct Context {
    #[diesel(sql_type=Bool)]
    creator: bool,
}
#[derive(QueryableByName)]
struct Origin {
    #[diesel(sql_type=Jsonb)]
    value: serde_json::Value,
    #[diesel(sql_type=Nullable<Jsonb>)]
    attribution: Option<serde_json::Value>,
    #[diesel(sql_type=Text)]
    current_commit_id: String,
    #[diesel(sql_type=BigInt)]
    current_stream_position: i64,
}

pub(crate) async fn record(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    realm: &RealmId,
    member: &str,
    previous: Option<&str>,
) -> PersistenceResult<()> {
    let context=sql_query("SELECT (b.commits_json='[]'::jsonb AND e.envelope->'actor_id'=$2) AS creator
        FROM ordinary_realm_bootstrap_units b JOIN stream_commits c ON c.realm_id=b.realm_id AND c.stream_position=0
        JOIN canonical_events e ON e.pk=c.event_pk AND e.kind='ak.realm.create' AND e.state='committed'
        WHERE b.realm_id=$1 AND e.envelope#>>'{payload,object,purpose}'='collaboration'")
        .bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(serde_json::json!(event.actor_id))
        .get_result::<Context>(conn).await.optional().map_err(PersistenceError::database)?;
    let Some(context) = context else {
        return Ok(());
    };
    let self_write = member == event.actor_id.to_string();
    let knock = previous == Some("knock");
    let (method, attribution) = match event.kind {
        EventKind::InviteAccept if self_write => {
            let invite: arkret_wire::InviteId = serde_json::from_value(
                event
                    .payload
                    .get("invite_id")
                    .cloned()
                    .ok_or_else(missing)?,
            )
            .map_err(PersistenceError::database)?;
            let source=sql_query("SELECT e.envelope->'actor_id' AS payload FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk
                WHERE c.realm_id=$1 AND c.commit_json->>'event_id'=$2 AND e.kind='ak.invite.create' AND e.state='committed'")
                .bind::<Text,_>(realm.as_str()).bind::<Text,_>(invite.event_id().as_str())
                .get_result::<crate::query_rows::JsonPayloadRow>(conn).await.optional().map_err(PersistenceError::database)?.ok_or_else(missing)?;
            let inviter: ActorId =
                serde_json::from_value(source.payload).map_err(PersistenceError::database)?;
            (
                Method::DirectInvite,
                inviter
                    .as_account_id()
                    .cloned()
                    .map(|inviter_account_id| Attribution::Inviter { inviter_account_id }),
            )
        }
        EventKind::RealmInviteLinkAccept if self_write => {
            let link = event
                .payload
                .get("realm_invite_link_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(missing)?;
            let source=sql_query("SELECT e.envelope->'actor_id' AS payload FROM realm_invite_link_current_states d
                JOIN stream_commits c ON c.commit_id=d.current_commit_id AND c.realm_id=d.realm_id
                JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
                WHERE d.realm_id=$1 AND d.realm_invite_link_id=$2 AND d.state_kind='realm_invite_link_definition'")
                .bind::<Text,_>(realm.as_str()).bind::<Text,_>(link).get_result::<crate::query_rows::JsonPayloadRow>(conn).await.optional().map_err(PersistenceError::database)?.ok_or_else(missing)?;
            let creator: ActorId =
                serde_json::from_value(source.payload).map_err(PersistenceError::database)?;
            (
                Method::InviteLink,
                creator
                    .as_account_id()
                    .cloned()
                    .map(|link_creator_account_id| Attribution::LinkCreator {
                        link_creator_account_id,
                    }),
            )
        }
        EventKind::MemberState if context.creator && self_write && previous.is_none() => {
            (Method::Creator, None)
        }
        EventKind::MemberState if !self_write && knock => (
            Method::KnockAdmitted,
            Some(Attribution::AdmittedBy {
                admitted_by_actor_id: event.actor_id.clone(),
            }),
        ),
        EventKind::MemberState if !self_write && !knock => {
            // Admission has already verified the exact controller and Agent
            // binding at this Commit, including a verified home-Station forward.
            // A remote governor has no native Agent PCR before the first join.
            let payload: MembershipPayload = serde_json::from_value(
                serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
            )
            .map_err(PersistenceError::database)?;
            let binding = payload
                .agent_controller_binding
                .as_ref()
                .ok_or_else(missing)?;
            if payload.member_id.to_string() != member
                || event.actor_id.as_account_id() != Some(&binding.controller_account_id)
            {
                return Err(missing());
            }
            (
                Method::ControllerAdded,
                Some(Attribution::Controller {
                    controller_actor_id: event.actor_id.clone(),
                }),
            )
        }
        EventKind::MemberState if self_write && matches!(previous, None | Some("leave")) => {
            (Method::SelfJoin, None)
        }
        _ => return Err(missing()),
    };
    sql_query("INSERT INTO member_join_origins(realm_id,member_id,join_commit_id,method,preceded_by_knock,attribution)
        VALUES($1,$2,$3,$4,$5,$6)")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(member).bind::<Text,_>(commit.commit_id.as_str())
        .bind::<Text,_>(serde_json::json!(method).as_str().ok_or_else(missing)?)
        .bind::<Bool,_>(knock).bind::<Nullable<Jsonb>,_>(attribution.map(|v|serde_json::json!(v)))
        .execute(conn).await.map_err(PersistenceError::database)?;
    Ok(())
}

pub(crate) async fn exact(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    actor: &ActorId,
    selector: &MemberJoinOriginSelector,
    generation: u64,
    head: CommitStreamHead,
) -> PersistenceResult<SelfExactCurrentRead<Outcome>> {
    let Some(reader) = actor.as_account_id() else {
        return Ok(SelfExactCurrentRead::NotFound);
    };
    if crate::realm_authorization_cut::is_owned_agent_in_connection(conn, realm, reader).await? {
        return Ok(SelfExactCurrentRead::NotFound);
    }
    let cut =
        crate::realm_authorization_cut::RealmAuthorizationCut::read(conn, realm, actor).await?;
    if !cut.actor_is_joined()
        || cut.is_direct_conversation()
        || cut.require_open_content_read().is_err()
    {
        return Ok(SelfExactCurrentRead::NotFound);
    }
    let own = actor == &selector.actor_id;
    if !own {
        let mut target = arkret_wire::WireResourceSelector::realm(realm.clone());
        target.kind = arkret_wire::ResourceSelectorKind::Actor;
        target.actor_id = Some(selector.actor_id.clone());
        if !cut.permits_unreserved_current_actions(
            &[arkret_wire::CapabilityActionId::REALM_MEMBER_ORIGIN_READ],
            &target,
            arkret_canonical::Timestamp::now(),
        ) {
            return Ok(SelfExactCurrentRead::NotFound);
        }
    }
    let row=sql_query("SELECT jsonb_build_object('method',o.method,'joined_at',c.commit_json->'committed_at','preceded_by_knock',o.preceded_by_knock) AS value,
        o.attribution,m.current_commit_id,m.current_stream_position
        FROM member_state_current_states m JOIN stream_commits c ON c.commit_id=m.current_commit_id AND c.realm_id=m.realm_id AND c.stream_position=m.current_stream_position
        LEFT JOIN member_join_origins o ON o.realm_id=m.realm_id AND o.member_id=m.member_id AND o.join_commit_id=m.current_commit_id
        WHERE m.realm_id=$1 AND m.member_id=$2 AND m.membership='join' AND member_join_eligible(m.realm_id,m.member_id,m.current_commit_id) AND c.stream_ref=$3")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(selector.actor_id.to_string()).bind::<Jsonb,_>(serde_json::json!(head.stream_ref))
        .get_result::<Origin>(conn).await.optional().map_err(PersistenceError::database)?;
    let Some(row) = row else {
        return Ok(SelfExactCurrentRead::NotFound);
    };
    let Ok(value) = serde_json::from_value::<MemberJoinOriginValue>(row.value) else {
        return Ok(SelfExactCurrentRead::Unresolved(
            "join evidence not available",
        ));
    };
    let attribution = if own && matches!(value.method, Method::DirectInvite | Method::KnockAdmitted)
    {
        row.attribution
            .map(serde_json::from_value)
            .transpose()
            .map_err(PersistenceError::database)?
    } else {
        None
    };
    let revision = CurrentRevision {
        commit_id: row
            .current_commit_id
            .parse()
            .map_err(PersistenceError::database)?,
        stream_position: u64::try_from(row.current_stream_position)
            .map_err(PersistenceError::database)?,
    };
    let current_state = ExactCurrentState::MemberJoinOrigin(CurrentMemberJoinOrigin {
        selector: selector.clone(),
        revision,
        value,
    });
    Ok(SelfExactCurrentRead::Answer(Outcome::Present {
        carrier_event_ref: None,
        governance_generation: generation,
        effective_stream_head: head,
        current_state,
        attribution,
    }))
}
