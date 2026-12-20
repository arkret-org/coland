//! Native Agent handoff of exact private originals and endpoint-bound Welcomes.
use arkret_wire::EndpointId;
use coland_storage::AccountContentDeliveryInput;

use super::*;

pub(super) async fn requested(
    conn: &mut AsyncPgConnection,
    input: &AccountContentDeliveryInput,
) -> PersistenceResult<bool> {
    for (r, _) in &input.stream_scans {
        if crate::sidecar_authority_cut::private_id(conn, &r.stream_ref.scope_ref())
            .await?
            .is_some()
        {
            return Ok(true);
        }
    }
    for r in &input.committed_events {
        if crate::sidecar_authority_cut::private_id(conn, &r.commit().stream_ref.scope_ref())
            .await?
            .is_some()
        {
            return Ok(true);
        }
    }
    for w in &input.future_materials {
        if crate::sidecar_authority_cut::private_id(conn, &w.effective_scope)
            .await?
            .is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) async fn acquire(
    mut guard: Box<DeliveryGuard>,
    account: &AccountId,
    station: &DidCoreId,
    input: &AccountContentDeliveryInput,
) -> PersistenceResult<Option<Box<dyn AccountContentDeliveryGuard>>> {
    let denied = || unavailable("current private Sidecar delivery authority is unavailable");
    let endpoint = input.agent_endpoint.as_ref().ok_or_else(denied)?;
    let owner = &input
        .qualified_agent_scope_evidence
        .as_ref()
        .ok_or_else(denied)?
        .accepted_binding()
        .controller_account;
    let expiry = input.credential_expires_at.ok_or_else(denied)?;
    if &account.station_id != station || &owner.station_id != station || account == owner {
        return Err(denied());
    }
    if input.agent_membership_list.is_some()
        || input.native_blob_upload.is_some()
        || input.realm_actor_material.is_some()
        || !input.keypackage_claims.is_empty()
        || !input.mls_group_material_reads.is_empty()
        || !input.mls_roster_reads.is_empty()
        || !input.current_views.is_empty()
        || !input.projection_lists.is_empty()
        || !input.account_status_observations.is_empty()
        || !input.realm_link_reads.is_empty()
        || !input.snapshots.is_empty()
        || !input.notifications.is_empty()
        || !input.exact_reads.is_empty()
        || !input.watch_reads.is_empty()
        || input.remote_watch_read.is_some()
        || input.governed_exact_read.is_some()
        || !input.blobs.is_empty()
        || input.applet_endpoint.is_some()
        || !input.unresolved_content_realms.is_empty()
    {
        return Err(denied());
    }
    let home =
        crate::human_account_identity::human_realm_in_connection(guard.connection(), owner).await?;
    let project = crate::sidecar_access::session_project(input)?;
    let actor = ActorId::account(account.clone());
    let mut scopes = std::collections::BTreeSet::new();
    for scope in input
        .stream_scans
        .iter()
        .map(|(r, _)| r.stream_ref.scope_ref())
        .chain(
            input
                .committed_events
                .iter()
                .map(|r| r.commit().stream_ref.scope_ref()),
        )
        .chain(
            input
                .future_materials
                .iter()
                .map(|w| w.effective_scope.clone()),
        )
    {
        let Some(sidecar_id) =
            crate::sidecar_authority_cut::private_id(guard.connection(), &scope).await?
        else {
            return Err(denied());
        };
        scopes.insert(sidecar_id);
    }
    // Device-message pages declare the physical private streams. The issuer
    // session remains bound to the source project, checked separately below.
    if input.realms.iter().any(|realm| {
        !scopes.contains(realm) && (realm != project || !input.future_materials.is_empty())
    }) {
        return Err(denied());
    }
    crate::realm_authorization_cut::lock_realm_authorization_cut(guard.connection(), &home).await?;
    let mut ready = std::collections::BTreeSet::new();
    let started = arkret_canonical::Timestamp::now();
    let mut policy_deadline = None;
    for id in scopes {
        if &crate::sidecar_authority_cut::source_project(guard.connection(), &id).await? != project
        {
            return Err(denied());
        }
        let cut = crate::sidecar_authority_cut::locked_in_connection(
            guard.connection(),
            project,
            &id,
            owner,
        )
        .await?
        .ok_or_else(denied)?;
        if policy_deadline.is_none() {
            let current = crate::policy_current_states::read_replicated_mls_management_policies(
                guard.connection(),
                project,
                owner,
            )
            .await?;
            if !crate::sidecar_authority_cut::project_management_allows(
                &current,
                project,
                owner,
                account,
                arkret_canonical::Timestamp::now(),
            )? {
                return Err(PersistenceError::Conflict(
                    "capability_denied: Agent management refuses content disclosure".into(),
                ));
            }
            // Crossing even a complete deny window invalidates the admission
            // used to acquire this guard. Reacquire at the next policy edge.
            policy_deadline = Some(
                current
                    .iter()
                    .flat_map(|policy| [policy.not_before, policy.expires_at])
                    .flatten()
                    .filter(|edge| *edge > started)
                    .fold(expiry, std::cmp::min),
            );
        }
        if !crate::sidecar_access::desired_participant(&cut, &actor) {
            return Err(denied());
        }
        if crate::sidecar_effective_access::effective_agents_for_endpoint_in_connection(
            guard.connection(),
            &cut,
            Some((
                &endpoint.agent_id,
                &endpoint.verification_method,
                Some(&endpoint.authorization_ref.event_id),
            )),
        )
        .await?
        .contains(&endpoint.agent_id)
        {
            ready.insert(id);
        }
    }
    let deadline = policy_deadline.ok_or_else(denied)?;
    validate_private_delivery_credentials(
        &mut guard,
        account,
        station,
        input,
        PrivateDeliveryOperation {
            target: arkret_wire::WireResourceSelector::realm(project.clone()),
            facts: Default::default(),
            action: CapabilityActionId::EventRead,
        },
        deadline,
    )
    .await?;
    let checked_at = guard.clock.as_ref().ok_or_else(denied)?.checked_at;
    if checked_at < started || checked_at >= deadline {
        return Err(denied());
    }
    let physical = EndpointId::AgentRuntime {
        verification_method: endpoint.verification_method.clone(),
    };
    for (request, page) in &input.stream_scans {
        let sidecar_id = crate::sidecar_authority_cut::private_id(
            guard.connection(),
            &request.stream_ref.scope_ref(),
        )
        .await?;
        if !sidecar_id.as_ref().is_some_and(|id| ready.contains(id)) {
            return Err(denied());
        }
        let live = crate::account_stream_scan::scan_stream_for_account_in_connection(
            guard.connection(),
            request,
            account,
            station,
        )
        .await
        .map_err(crate::PgTransactionError::into_persistence)?;
        if !matches!(live, coland_storage::AccountStreamScan::Page(ref current) if current == page)
        {
            return Err(denied());
        }
    }
    for row in input.committed_events.iter().chain(
        input
            .stream_scans
            .iter()
            .flat_map(|(_, page)| page.committed_events.iter()),
    ) {
        let Some(sidecar_id) = crate::sidecar_authority_cut::private_id(
            guard.connection(),
            &row.commit().stream_ref.scope_ref(),
        )
        .await?
        else {
            return Err(denied());
        };
        let live = crate::account_stream_scan::committed_event_for_member_in_connection(
            guard.connection(),
            &row.commit().event_ref,
            &actor,
            station,
        )
        .await
        .map_err(crate::PgTransactionError::into_persistence)?;
        if !matches!(live, coland_storage::MemberCommittedEventRead::Read(ref current) if current.as_ref() == row)
        {
            return Err(denied());
        }
        if !ready.contains(&sidecar_id) {
            let Some(event) = row.reducer_input() else {
                return Err(denied());
            };
            if !crate::sidecar_access::handshake_event_in_connection(
                guard.connection(),
                event,
                &actor,
            )
            .await?
            {
                return Err(denied());
            }
        }
    }
    for welcome in &input.future_materials {
        if welcome.recipient_actor_id != actor || welcome.recipient_endpoint != physical {
            return Err(denied());
        }
        let full = crate::committed_disclosure::accepted_full_event_in_connection(
            guard.connection(),
            &welcome.commit_event_ref,
        )
        .await?
        .ok_or_else(denied)?;
        if full.event.scope_ref != welcome.effective_scope
            || !crate::sidecar_access::handshake_event_in_connection(
                guard.connection(),
                &full.event,
                &actor,
            )
            .await?
        {
            return Err(denied());
        }
        let queued = sql_query("SELECT EXISTS(SELECT 1 FROM mls_welcome_deliveries WHERE welcome_id=$1 AND state='queued' AND delivery_json=$2) AS present")
            .bind::<Text,_>(welcome.welcome_id.as_str()).bind::<diesel::sql_types::Jsonb,_>(serde_json::json!(welcome))
            .get_result::<crate::query_rows::ExistsRow>(guard.connection()).await.map_err(PersistenceError::database)?.present;
        if !queued {
            return Err(denied());
        }
    }
    if !guard.permits_handoff() {
        return Err(denied());
    }
    Ok(Some(guard))
}
