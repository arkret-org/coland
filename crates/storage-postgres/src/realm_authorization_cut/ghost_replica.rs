//! Authenticate a new held-stream Ghost original against its exact predecessor.
//! Duplicates are handled by the frozen original path before this point.
use super::RealmAuthorizationCut;
use crate::{applet_current_states, applet_device_admission, replica_authorization};
use arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef;
use arkret_wire::{ActorId, CurrentSelector, CurrentState, Event, GrantId, StreamCommit};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{Bool, Text};
use diesel_async::AsyncPgConnection;
use horme::RunQueryDsl;

fn missing() -> PersistenceError {
    PersistenceError::Conflict(
        "temporarily_unavailable: exact historical Ghost installation evidence unavailable".into(),
    )
}

fn denied() -> PersistenceError {
    PersistenceError::Conflict("capability_denied: Ghost replica authority differs".into())
}

impl RealmAuthorizationCut {
    pub(crate) async fn verify_ghost_replica(
        conn: &mut AsyncPgConnection,
        event: &Event,
        commit: &StreamCommit,
    ) -> PersistenceResult<()> {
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
        let cut = Self::read(conn, &realm, gateway)
            .await?
            .with_replica_evidence(conn)
            .await?;
        let root = cut.root.as_ref().ok_or_else(missing)?;
        let child = cut.grants.get(&id).ok_or_else(missing)?;
        let ActorId::Service { service_id } = &child.issuer_id else {
            return Err(denied());
        };
        let selector = CurrentSelector::AppletRegistration {
            applet_id: applet.clone(),
            service_id: service_id.clone(),
        };
        let (head, rows) =
            replica_authorization::exact_current_evidence(conn, &commit.stream_ref, &[selector])
                .await?
                .ok_or_else(missing)?;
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
        if !predecessor {
            // A covering snapshot can prove an earlier dependency only if its
            // last writer was already committed before the business Event.
            if head.stream_position < commit.stream_position
                || (head.stream_position == commit.stream_position
                    && head.commit_id != commit.commit_id)
                || revision.stream_position >= commit.stream_position
            {
                return Err(missing());
            }
            let (_, evidence) = replica_authorization::exact_current_evidence(
                conn,
                &commit.stream_ref,
                &[
                    CurrentSelector::RealmAuthorityRoot,
                    CurrentSelector::RealmPolicyBundle,
                ],
            )
            .await?
            .ok_or_else(missing)?;
            // Later changes can hide a second eligible gateway, even if
            // the selected child's own chain did not change.
            if cut
                .revisions
                .values()
                .any(|r| r.stream_position >= commit.stream_position)
                || evidence.iter().any(|CurrentState::Value { revision, .. }| {
                    revision.stream_position >= commit.stream_position
                })
            {
                return Err(missing());
            }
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
        // A public registration and shared service name cannot establish an
        // installation instance. Require the retained source of the exact grant.
        let frozen =
            applet_current_states::finite_source_for_event(conn, &original.event, &cut.grants)
                .await?
                .ok_or_else(missing)?;
        if frozen.scope != event.scope_ref
            || frozen.registration_epoch != registration.registration_epoch
        {
            return Err(denied());
        }
        // Match the predecessor registration instance, including same-epoch
        // reinstalls. A later installation cannot validate an old child.
        #[derive(diesel::QueryableByName)]
        struct Instance {
            #[diesel(sql_type = Bool)]
            present: bool,
        }
        let key = coland_storage::applet_effective_scope_key(&event.scope_ref)?;
        let instance = diesel::sql_query(
            "SELECT EXISTS (
                SELECT 1 FROM applet_installations i
                JOIN applet_registration_instances initial
                  ON initial.realm_id=$1 AND initial.applet_id=i.applet_id
                  AND initial.registration_event_ref=i.record#>>'{registration_event,event_id}'
                JOIN applet_registration_instances accepted
                  ON accepted.realm_id=initial.realm_id AND accepted.applet_id=initial.applet_id
                  AND accepted.instance_event_ref=initial.instance_event_ref
                  AND accepted.accepted_commit_id=$2
                WHERE i.applet_id=$3 AND i.service_id=$4 AND i.effective_scope_key=$5
                  AND i.record->>'install_id'=$6
                  AND i.record->>'status' IN ('installed','partially_installed')
                  AND i.record->>'revoked_at' IS NULL
                  AND i.record#>>'{package,registration_epoch}'=$7
                FOR SHARE OF i
            ) AS present",
        )
        .bind::<Text, _>(realm.as_str())
        .bind::<Text, _>(revision.commit_id.as_str())
        .bind::<Text, _>(applet.as_str())
        .bind::<Text, _>(service_id.as_str())
        .bind::<Text, _>(key)
        .bind::<Text, _>(&frozen.install_id)
        .bind::<Text, _>(frozen.registration_epoch.as_str())
        .get_result::<Instance>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if !instance.present {
            return Err(missing());
        }
        applet_device_admission::require_unique_gateway(
            conn,
            event,
            &registration,
            &frozen.install_id,
            &cut.grants,
            root,
            commit.committed_at,
        )
        .await
    }
}
