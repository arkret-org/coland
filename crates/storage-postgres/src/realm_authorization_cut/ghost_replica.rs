//! Authenticate a new held-stream Ghost original against its exact predecessor.
//! Duplicates are handled by the frozen original path before this point.
use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact;
use arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef;
use arkret_wire::{
    ActorId, CommittedEventFullView, CommittedEventRef, CurrentSelector, CurrentState, Event,
    EventKind, GrantId, StreamCommit,
};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Bool, Jsonb, Text};
use diesel_async::AsyncPgConnection;
use horme::RunQueryDsl;

use super::RealmAuthorizationCut;
use crate::{applet_current_states, applet_device_admission, replica_authorization};

fn missing() -> PersistenceError {
    PersistenceError::Conflict(
        "temporarily_unavailable: exact historical Ghost installation evidence unavailable".into(),
    )
}

fn denied() -> PersistenceError {
    PersistenceError::Conflict("capability_denied: Ghost replica authority differs".into())
}

impl RealmAuthorizationCut {
    pub(crate) async fn verify_managed_replica(
        conn: &mut AsyncPgConnection,
        event: &Event,
        commit: &StreamCommit,
        fact: Option<&HistoricalProducerSignerFact>,
        historical: bool,
    ) -> PersistenceResult<()> {
        crate::agent_producer_signer_keys::validate_producer_fact_binding(event, commit, fact)?;
        let Some(HistoricalProducerSignerFact::RealmDevice(fact)) = fact else {
            return Err(missing());
        };
        fact.validate_managed_binding(event).map_err(|_| denied())?;
        let admission = fact.applet_admission.as_ref().ok_or_else(missing)?;
        verify_public_sources(conn, event, commit, admission).await?;
        verify_mls_source(conn, event, commit, fact.public_key_base64url.as_str()).await?;
        if historical || event.actor_id.as_realm_ghost_id().is_none() {
            // A later head cannot authorize or invalidate a historical Event.
            return Ok(());
        }
        let gateway = event.ghost_gateway().ok_or_else(denied)?;
        let realm = event
            .require_realm_id()
            .map_err(PersistenceError::wire_validation)?;
        let applet = event.applet_id.as_ref().ok_or_else(denied)?;
        let id: GrantId = event
            .authorization_ref
            .as_ref()
            .ok_or_else(denied)?
            .as_str()
            .parse()
            .map_err(|_| denied())?;
        let action = applet_device_admission::business_action(event)?;
        let channel = crate::realm_ghost::signed_channel(conn, event).await?;
        let selector = CurrentSelector::AppletRegistration {
            applet_id: applet.clone(),
            service_id: admission.service_id.clone(),
        };
        let (head, rows) =
            replica_authorization::exact_current_evidence(conn, &commit.stream_ref, &[selector])
                .await?
                .ok_or_else(missing)?;
        let cut = Self::read(conn, &realm, gateway)
            .await?
            .with_replica_evidence(conn)
            .await?;
        let root = cut.root.as_ref().ok_or_else(missing)?;
        let child = cut.grants.get(&id).ok_or_else(missing)?;
        let ActorId::Service { service_id } = &child.issuer_id else {
            return Err(denied());
        };
        let [
            CurrentState::Value {
                value, revision, ..
            },
        ] = rows.as_slice()
        else {
            return Err(missing());
        };
        let predecessor = commit.previous_commit_ref.as_ref() == Some(&head.commit_id)
            && head.stream_position.checked_add(1) == Some(commit.stream_position);
        if !predecessor || revision.commit_id != admission.registration_commit_ref.commit_id {
            return Err(missing());
        }
        let registration: arkret_models_applet::AppletRegistrationPayload =
            serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
        if &registration.applet_id != applet || &registration.service_id != service_id {
            return Err(denied());
        }
        let target = cut.timeline_target(channel.strand_id.clone());
        arkret_policy::grant_authority::current_sources(
            child,
            action.as_str(),
            &target,
            &cut.grants,
            commit.committed_at,
            |source| {
                matches!(source, IssuerAuthorityRef::RealmRoot {
                realm_id, authority_event_ref, authority_generation
            } if realm_id == &realm && authority_event_ref == &root.authority_event_ref
                && authority_generation == &root.authority_generation)
            },
        )
        .map_err(|_| denied())?;
        let child_rule = applet_device_admission::gateway_authority(
            child,
            gateway,
            &registration,
            action,
            &channel,
        )?;
        let (original, body) = applet_current_states::original_grant(conn, &id, &realm).await?;
        applet_current_states::original_body_matches(child, body, &realm)?;
        if original.event.actor_id != child.issuer_id
            || original.event.applet_id.as_ref() != Some(applet)
            || original.commit.stream_position >= commit.stream_position
            || child.issuer_authority_refs.is_empty()
        {
            return Err(denied());
        }
        for reference in &child.issuer_authority_refs {
            let IssuerAuthorityRef::Grant { grant_id } = reference else {
                return Err(denied());
            };
            let parent = cut.grants.get(grant_id).ok_or_else(missing)?;
            let parent_rule = applet_device_admission::gateway_authority(
                parent,
                &child.issuer_id,
                &registration,
                action,
                &channel,
            )?;
            if !parent_rule.permits_gateway_child(child_rule) {
                return Err(denied());
            }
        }
        if child.issuer_authority_refs.len() != 1 {
            return Err(denied());
        }
        Ok(())
    }
}

async fn verify_mls_source(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    public_key: &str,
) -> PersistenceResult<()> {
    use arkret_event_draft::EventContentEnvelopesExt as _;
    use arkret_models_crypto::EncryptedEnvelopeEncryptionContext;
    let mut basis = None;
    for carrier in event.event_content_envelopes().map_err(|_| denied())? {
        let EncryptedEnvelopeEncryptionContext::EpochContent {
            epoch,
            group_state_ref,
            ..
        } = carrier.envelope.encryption_context;
        if basis
            .replace((epoch, group_state_ref.clone()))
            .is_some_and(|old| old != (epoch, group_state_ref))
        {
            return Err(denied());
        }
    }
    let Some((epoch, reference)) = basis else {
        return Ok(());
    };
    let full = crate::applet_authority_material::accepted(conn, &reference).await?;
    if full.event.scope_ref != event.scope_ref
        || full.commit.stream_ref != commit.stream_ref
        || full.commit.stream_position >= commit.stream_position
    {
        return Err(denied());
    }
    let (_, leaves) = crate::mls_roster_authority_read::installation::accepted_public_leaves(
        conn,
        &full.event,
        epoch,
    )
    .await?
    .ok_or_else(missing)?;
    let mut matching = leaves
        .iter()
        .filter(|leaf| &leaf.actor_id == event.actual_signer());
    if matching
        .next()
        .is_none_or(|leaf| leaf.signature_key.as_str() != public_key)
        || matching.next().is_some()
    {
        return Err(denied());
    }
    Ok(())
}

async fn authenticated_source(
    conn: &mut AsyncPgConnection,
    reference: &CommittedEventRef,
    at: &StreamCommit,
    kind: EventKind,
) -> PersistenceResult<CommittedEventFullView> {
    let full = crate::applet_authority_material::accepted(conn, &reference.event_id).await?;
    if full.event.kind != kind
        || reference.stream_ref != at.stream_ref
        || full.commit.stream_ref != reference.stream_ref
        || full.commit.commit_id != reference.commit_id
        || full.commit.stream_position != reference.stream_position
        || full.commit.stream_position >= at.stream_position
    {
        return Err(denied());
    }
    let source = crate::agent_producer_signer_keys::producer_source_for_commit_in_connection(
        conn,
        &full.event,
        &full.commit,
    )
    .await?
    .ok_or_else(missing)?;
    match source {
        HistoricalProducerSignerFact::AccountDevice(_) => {
            crate::account_device_committed_evidence::read(conn, &full.event, &full.commit)
                .await?
                .ok_or_else(missing)?;
        }
        HistoricalProducerSignerFact::Service(_) if kind == EventKind::CapabilityGrant => {}
        _ => return Err(denied()),
    }
    Ok(full)
}

async fn verify_public_sources(
    conn: &mut AsyncPgConnection,
    event: &Event,
    at: &StreamCommit,
    admission: &arkret_wire::AppletAdmission,
) -> PersistenceResult<()> {
    use arkret_models_kernel::governance::grant_constraint::{
        CapabilitySubject, GrantConstraintEffect, GrantConstraintKind, GrantConstraintSubkind,
        ManagedActorRole,
    };
    let reg = authenticated_source(
        conn,
        &admission.registration_commit_ref,
        at,
        EventKind::AppletRegistration,
    )
    .await?;
    let parent = authenticated_source(
        conn,
        &admission.parent_grant_commit_ref,
        at,
        EventKind::CapabilityGrant,
    )
    .await?;
    let realm = event
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    let parent_id = GrantId::from_event_id(&parent.event.event_id);
    let service = ActorId::service(admission.service_id.clone());
    let reg_value = serde_json::to_value(&reg.event.payload).map_err(PersistenceError::database)?;
    let registration: arkret_models_applet::AppletRegistrationPayload =
        serde_json::from_value(reg_value.clone()).map_err(PersistenceError::database)?;
    let (_, parent_body) = applet_current_states::original_grant(conn, &parent_id, &realm).await?;
    if registration.applet_id != admission.applet_id
        || registration.service_id != admission.service_id
        || parent.event.actor_id.as_account_id().is_none()
        || parent_body.issuer_id != parent.event.actor_id
        || !matches!(&parent_body.subject, CapabilitySubject::Actor(actor) if actor == &service)
        || parent_body.resources.is_empty()
        || !parent_body
            .resources
            .iter()
            .all(|r| r.is_exact_scope(&event.scope_ref))
        || parent_body.issued_at > at.committed_at
    {
        return Err(denied());
    }
    let action = applet_device_admission::action(event)?;
    let subject_only = matches!(
        action,
        arkret_wire::CapabilityActionId::AppletJoin
            | arkret_wire::CapabilityActionId::AppletPublish
    );
    let gateway = event.actual_signer();
    let child = match (&admission.child_grant_commit_ref, subject_only) {
        (None, true) => None,
        (Some(reference), false) => {
            let child =
                authenticated_source(conn, reference, at, EventKind::CapabilityGrant).await?;
            let id = GrantId::from_event_id(&child.event.event_id);
            let (_, body) = applet_current_states::original_grant(conn, &id, &realm).await?;
            if child.event.actor_id != service
                || body.issuer_id != service
                || child.event.applet_id != event.applet_id
                || child.event.authorization_ref.as_ref().map(|id| id.as_str())
                    != Some(parent_id.as_str())
                || !matches!(&body.subject, CapabilitySubject::Actor(actor) if actor == gateway)
                || !matches!(body.issuer_authority_refs.as_slice(), [IssuerAuthorityRef::Grant {grant_id}] if grant_id == &parent_id)
                || body.issued_at > at.committed_at
                || body
                    .actions
                    .iter()
                    .any(|item| !parent_body.actions.contains(item))
                || body.resources.is_empty()
                || !body
                    .resources
                    .iter()
                    .all(|r| r.is_exact_scope(&event.scope_ref))
            {
                return Err(denied());
            }
            Some((id, body))
        }
        _ => return Err(denied()),
    };
    let child_id = child.as_ref().map_or(&parent_id, |(id, _)| id);
    let channel = if event.actor_id.as_realm_ghost_id().is_some() {
        Some(crate::realm_ghost::signed_channel(conn, event).await?)
    } else {
        None
    };
    let mut rules = Vec::new();
    for (body, actor) in std::iter::once((&parent_body, &service))
        .chain(child.as_ref().map(|(_, body)| (body, gateway)))
    {
        let mut matching = body.constraints.iter().filter(|rule| {
            rule.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority)
        });
        let rule = matching.next().ok_or_else(denied)?;
        if matching.next().is_some()
            || rule.constraint_kind != GrantConstraintKind::AuthorityControl
            || rule.effect != GrantConstraintEffect::Allow
            || (!subject_only && !body.actions.iter().any(|item| item == action.as_str()))
            || rule.executed_by.as_ref() != Some(actor)
            || rule.applet_id.as_ref() != Some(&registration.applet_id)
            || rule.registration_epoch.as_ref() != Some(&registration.registration_epoch)
            || channel.as_ref().is_some_and(|binding| {
                !rule
                    .allowed_channel_bindings
                    .as_ref()
                    .is_some_and(|channels| channels.contains(binding))
            })
            || !(subject_only
                || rule.applies_to_actions.is_empty()
                || rule
                    .applies_to_actions
                    .iter()
                    .any(|item| item == action.as_str()))
        {
            return Err(denied());
        }
        if !subject_only {
            let mut controls = body
                .constraints
                .iter()
                .filter(|c| {
                    c.constraint_kind == GrantConstraintKind::AuthorityControl
                        && c.constraint_subkind.is_none()
                })
                .peekable();
            if controls.peek().is_none()
                || controls.any(|c| {
                    c.effect != GrantConstraintEffect::Allow
                        || if actor == &service {
                            c.allowed_managed_actor_roles != [ManagedActorRole::Bot]
                        } else {
                            c.max_authority_depth != Some(0)
                                || c.authority_regrant_allowed != Some(false)
                        }
                })
            {
                return Err(denied());
            }
        }
        rules.push(rule);
    }
    if channel.is_some()
        && !rules
            .get(1)
            .is_some_and(|child| rules[0].permits_gateway_child(child))
    {
        return Err(denied());
    }
    let initial = crate::applet_authority_material::accepted(
        conn,
        &admission.registration_instance_event_ref,
    )
    .await?;
    let start = initial.commit.stream_position;
    if initial.commit.stream_ref != at.stream_ref
        || initial.event.kind != EventKind::AppletRegistration
        || start >= parent.commit.stream_position
        || start > reg.commit.stream_position
    {
        return Err(denied());
    }
    // Every position must have a retained original. A gap cannot prove non-revocation.
    #[derive(diesel::QueryableByName)]
    struct Interval {
        #[diesel(sql_type = Bool)]
        valid: bool,
    }
    let interval=diesel::sql_query("SELECT (COUNT(*)=$3::bigint-$2::bigint AND NOT COALESCE(BOOL_OR(
        (e.kind IN ('ak.capability.revoke','ak.capability.relinquish') AND e.envelope#>>'{payload,grant_id}' IN ($4,$5))
        OR (e.kind='ak.applet.registration' AND e.envelope#>>'{payload,applet_id}'=$6
        AND e.envelope#>>'{payload,service_id}'=$7 AND (c.stream_position>$8 OR (e.envelope->'payload')-'proof'-'expected_commit_id'<>$9))
        ),false)) AS valid
        FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
        WHERE c.stream_key=$1 AND c.stream_position >= $2 AND c.stream_position < $3")
        .bind::<Text,_>(crate::authority_commit::stream_key(&at.stream_ref)?)
        .bind::<BigInt,_>(start as i64).bind::<BigInt,_>(at.stream_position as i64)
        .bind::<Text,_>(parent_id.as_str()).bind::<Text,_>(child_id.as_str())
        .bind::<Text,_>(admission.applet_id.as_str()).bind::<Text,_>(admission.service_id.as_str())
        .bind::<BigInt,_>(reg.commit.stream_position as i64)
        .bind::<Jsonb,_>(applet_current_states::registration_security_value(&reg_value))
        .get_result::<Interval>(&mut *conn).await.map_err(PersistenceError::database)?;
    if !interval.valid {
        return Err(missing());
    }
    Ok(())
}
