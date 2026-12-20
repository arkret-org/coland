use super::*;

pub(super) fn parent_membership_dependencies(
    join_policy: &serde_json::Value,
) -> PersistenceResult<Option<ParentMembershipDependencies>> {
    let Some(gates) = join_policy
        .get("gates")
        .and_then(serde_json::Value::as_array)
    else {
        return Ok(None);
    };
    let mut source_groups = Vec::new();
    for gate in gates {
        if gate.get("kind").and_then(serde_json::Value::as_str) != Some("parent_membership") {
            continue;
        }
        let raw_sources = gate
            .get("membership_source_realm_ids")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(gate_check_failed)?;
        let mut group = Vec::with_capacity(raw_sources.len());
        for source in raw_sources {
            let source = source
                .as_str()
                .ok_or_else(gate_check_failed)
                .and_then(|source| {
                    arkret_wire::RealmId::new(source.to_owned()).map_err(|_| gate_check_failed())
                })?;
            group.push(source);
        }
        if group.is_empty() {
            return Err(gate_check_failed());
        }
        group.sort_by_key(arkret_wire::RealmId::token_bytes);
        group.dedup();
        source_groups.push(group);
    }
    if source_groups.is_empty() {
        return Ok(None);
    }
    let combinator = match join_policy
        .get("combinator")
        .and_then(serde_json::Value::as_str)
    {
        Some("all") => ParentMembershipCombinator::All,
        Some("any") => ParentMembershipCombinator::Any,
        _ => return Err(gate_check_failed()),
    };
    let mut sources = source_groups.iter().flatten().cloned().collect::<Vec<_>>();
    sources.sort_by_key(arkret_wire::RealmId::token_bytes);
    sources.dedup();
    Ok(Some(ParentMembershipDependencies {
        combinator,
        source_groups,
        sources,
    }))
}

pub(super) fn parent_membership_gate_satisfied(
    dependencies: &ParentMembershipDependencies,
    joined_sources: &std::collections::BTreeSet<arkret_wire::RealmId>,
) -> bool {
    let group_satisfied = |group: &Vec<arkret_wire::RealmId>| {
        group.iter().any(|source| joined_sources.contains(source))
    };
    match dependencies.combinator {
        ParentMembershipCombinator::All => dependencies.source_groups.iter().all(group_satisfied),
        ParentMembershipCombinator::Any => dependencies.source_groups.iter().any(group_satisfied),
    }
}

fn member_state_mutation(
    event: &arkret_wire::Event,
) -> PersistenceResult<Option<(String, String, serde_json::Value)>> {
    let (member_id, membership, value) = match event.kind {
        arkret_wire::EventKind::MemberState => {
            let member = event
                .payload
                .get("member_actor_id")
                .cloned()
                .ok_or_else(|| {
                    PersistenceError::SchemaViolation("member_state omits member_id".into())
                })?;
            let member: arkret_wire::ActorId = serde_json::from_value(member).map_err(|error| {
                PersistenceError::SchemaViolation(format!(
                    "member_state member_id is invalid: {error}"
                ))
            })?;
            let membership = event
                .payload
                .get("membership")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    PersistenceError::SchemaViolation("member_state omits membership".into())
                })?;
            (
                member.to_string(),
                membership.to_owned(),
                serde_json::json!({"membership": membership}),
            )
        }
        arkret_wire::EventKind::InviteAccept | arkret_wire::EventKind::RealmInviteLinkAccept => (
            event.actor_id.to_string(),
            "join".to_owned(),
            serde_json::json!({"membership":"join"}),
        ),
        _ => return Ok(None),
    };
    Ok(Some((member_id, membership, value)))
}

async fn lock_authorities_for_parent_membership(
    conn: &mut AsyncPgConnection,
    target: &arkret_wire::RealmId,
    sources: &[arkret_wire::RealmId],
    expected_target: &coland_storage::CurrentRealmAuthority,
) -> PersistenceResult<()> {
    let mut realms = sources.to_vec();
    realms.push(target.clone());
    realms.sort_by_key(arkret_wire::RealmId::token_bytes);
    realms.dedup();
    let mut service_id = None::<String>;
    for realm in realms {
        let row = sql_query(
            "SELECT generation,service_id FROM realm_authorities WHERE realm_id=$1 FOR UPDATE",
        )
        .bind::<Text, _>(realm.as_str())
        .get_result::<ParentMembershipAuthorityRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .ok_or_else(gate_check_failed)?;
        if realm == *target
            && (u64::try_from(row.generation).ok() != Some(expected_target.generation)
                || row.service_id != expected_target.service_id.as_str())
        {
            return Err(gate_check_failed());
        }
        match service_id.as_ref() {
            Some(expected) if expected != &row.service_id => return Err(gate_check_failed()),
            None => service_id = Some(row.service_id),
            _ => {}
        }
    }
    Ok(())
}

async fn locked_member_state(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    member_id: &str,
) -> PersistenceResult<Option<String>> {
    advisory_lock(
        conn,
        format!("parent-membership:member:{}:{member_id}", realm_id.as_str()),
    )
    .await?;
    sql_query(
        "SELECT membership FROM member_state_current_states \
         WHERE realm_id=$1 AND member_id=$2 FOR UPDATE",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(member_id)
    .get_result::<ParentMembershipMemberRow>(&mut *conn)
    .await
    .optional()
    .map(|row| row.map(|row| row.membership))
    .map_err(PersistenceError::database)
}

async fn validate_parent_membership_dependencies(
    conn: &mut AsyncPgConnection,
    target: &arkret_wire::RealmId,
    dependencies: &ParentMembershipDependencies,
    member_id: Option<&str>,
    require_parent_gate: bool,
) -> PersistenceResult<()> {
    for source in &dependencies.sources {
        advisory_lock(
            conn,
            format!(
                "parent-membership:link:{}:{}:join_gate_from",
                target.as_str(),
                source.as_str()
            ),
        )
        .await?;
        let row = sql_query(
            "SELECT status FROM realm_link_current_states \
             WHERE realm_id=$1 AND target_realm_id=$2 AND link_kind='join_gate_from' FOR UPDATE",
        )
        .bind::<Text, _>(target.as_str())
        .bind::<Text, _>(source.as_str())
        .get_result::<ParentMembershipLinkRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        if row.as_ref().map(|row| row.status.as_str()) != Some("active") {
            return Err(gate_check_failed());
        }
    }
    let Some(member_id) = member_id else {
        return Ok(());
    };
    let mut joined_sources = std::collections::BTreeSet::new();
    for source in &dependencies.sources {
        if locked_member_state(conn, source, member_id)
            .await?
            .as_deref()
            == Some("join")
        {
            joined_sources.insert(source.clone());
        }
    }
    let parent_gate_satisfied = parent_membership_gate_satisfied(dependencies, &joined_sources);
    if require_parent_gate && !parent_gate_satisfied {
        return Err(gate_check_failed());
    }
    Ok(())
}

/// Resolve the invitation's current policy, hard gates and parent dependencies in
/// a single authority cut. The same read is used before allocation and at admission.
pub(crate) async fn check_invitation_policy(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    expected: &coland_storage::CurrentRealmAuthority,
    cut_at: arkret_canonical::Timestamp,
    verified: Option<&coland_storage::VerifiedJoinProofs>,
) -> PersistenceResult<()> {
    let is_knock = event.kind == arkret_wire::EventKind::MemberState
        && event
            .payload
            .get("membership")
            .and_then(serde_json::Value::as_str)
            == Some("knock");
    let realm = &event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let candidate = crate::member_state_admission::join_policy_candidate(conn, realm).await?;
    let dependencies = candidate
        .as_ref()
        .map(parent_membership_dependencies)
        .transpose()?
        .flatten();
    let sources = dependencies
        .as_ref()
        .map(|d| d.sources.as_slice())
        .unwrap_or_default();
    lock_authorities_for_parent_membership(conn, realm, sources, expected).await?;
    advisory_lock(conn, format!("parent-membership:policy:{}", realm.as_str())).await?;
    let current = crate::member_state_admission::join_policy(conn, realm).await?;
    if candidate != current {
        return Err(gate_check_failed());
    }
    let rule =
        crate::member_state_admission::realm_current_value(conn, realm, "realm_join_rule").await?;
    let restricted = matches!(
        rule.as_ref().and_then(serde_json::Value::as_str),
        Some("restricted" | "knock_restricted")
    );
    let has_proofs = event
        .payload
        .get("gate_proofs")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|v| !v.is_empty());
    if verified.is_some() != has_proofs {
        return Err(gate_check_failed());
    }
    let Some(policy) = current else {
        return if restricted || has_proofs {
            Err(gate_check_failed())
        } else {
            Ok(())
        };
    };
    if let Some(snapshot) = verified
        && (snapshot.event_digest
            != arkret_canonical::canonical_sha256(event).map_err(PersistenceError::database)?
            || snapshot.policy_digest
                != arkret_canonical::canonical_sha256(&policy)
                    .map_err(PersistenceError::database)?)
    {
        return Err(gate_check_failed());
    }
    let member = event.actor_id.to_string();
    let account = event
        .actor_id
        .as_account_id()
        .ok_or_else(gate_check_failed)?;
    let gates = policy["gates"].as_array().ok_or_else(gate_check_failed)?;
    let mut automatic = Vec::new();
    for gate in gates {
        let fields = gate.as_object().ok_or_else(gate_check_failed)?;
        match gate["kind"].as_str() {
            Some("principal_admission") => {
                let did = if fields.contains_key("allowed_did_methods") {
                    let row = sql_query("SELECT v.value->'did' AS value FROM principal_resolution_current_states v JOIN stream_commits c ON c.commit_id=v.current_commit_id AND c.stream_position=v.current_stream_position WHERE v.principal_id=$1 AND v.station_id=$2 AND c.committed_at <= $3 FOR SHARE OF v")
                        .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(account.station_id.as_str()).bind::<diesel::sql_types::Timestamptz,_>(event.created_at)
                        .get_result::<ParentMembershipPolicyRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?.ok_or_else(gate_check_failed)?;
                    Some(
                        serde_json::from_value::<arkret_wire::Did>(row.value)
                            .map_err(|_| gate_check_failed())?,
                    )
                } else {
                    None
                };
                if !coland_domain::reducer::principal_admission_gate_allows(
                    fields,
                    &member,
                    coland_domain::reducer::PrincipalAdmissionSubjectClass::Human,
                    did.as_ref(),
                ) {
                    return Err(gate_check_failed());
                }
            }
            Some("cooldown") => {
                let interval = gate["min_interval_since_leave_ms"]
                    .as_u64()
                    .and_then(|ms| i64::try_from(ms).ok())
                    .map(jiff::SignedDuration::from_millis)
                    .ok_or_else(gate_check_failed)?;
                let threshold = cut_at.checked_sub(interval).ok_or_else(gate_check_failed)?;
                let denied = sql_query("SELECT EXISTS(SELECT 1 FROM stream_commits c JOIN canonical_events e ON c.event_pk=e.pk WHERE c.realm_id=$1 AND e.state='committed' AND e.kind='ak.member.state' AND e.envelope->'actor_id'=$2 AND e.envelope->'payload'->'member_actor_id'=$2 AND e.envelope->'payload'->>'membership'='leave' AND c.committed_at > $3) AS present")
                    .bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(serde_json::to_value(&event.actor_id).map_err(PersistenceError::database)?).bind::<diesel::sql_types::Timestamptz,_>(threshold)
                    .get_result::<crate::member_state_admission::PresentRow>(&mut *conn).await.map_err(PersistenceError::database)?;
                if denied.present {
                    return Err(gate_check_failed());
                }
            }
            Some("parent_membership") => {}
            Some("claim_required" | "challenge_response") => {
                let id = gate["gate_id"].as_str().ok_or_else(gate_check_failed)?;
                automatic.push(verified.is_some_and(|v| v.satisfied_gates.contains(id)));
            }
            _ => return Err(gate_check_failed()),
        }
    }
    let require_parent = if restricted && !is_knock {
        match policy["combinator"].as_str() {
            Some("all")
                if automatic.iter().all(|ok| *ok)
                    && (!automatic.is_empty() || dependencies.is_some()) =>
            {
                true
            }
            Some("any") if automatic.contains(&true) => false,
            Some("any") if dependencies.is_some() => true,
            _ => return Err(gate_check_failed()),
        }
    } else {
        false
    };
    if let Some(dependencies) = dependencies {
        validate_parent_membership_dependencies(
            conn,
            realm,
            &dependencies,
            Some(&member),
            require_parent,
        )
        .await?;
    }
    Ok(())
}

/// Lock and revalidate the complete co-governed `parent_membership` cut before
/// the canonical Event is queued. Any error therefore rolls back with zero
/// Event, StreamCommit, or current-state writes.
pub(super) async fn prepare_parent_membership_transaction(
    conn: &mut AsyncPgConnection,
    request: &EventCommitRequest,
) -> PersistenceResult<()> {
    let event = &request.authority_commit.event;
    if event.kind == arkret_wire::EventKind::RealmPolicyBundle {
        let Some(join_policy) = event.payload.get("join_policy") else {
            return Ok(());
        };
        let Some(dependencies) = parent_membership_dependencies(join_policy)? else {
            return Ok(());
        };
        lock_authorities_for_parent_membership(
            conn,
            &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
            &dependencies.sources,
            &request.authority_commit.expected_authority,
        )
        .await?;
        advisory_lock(
            conn,
            format!(
                "parent-membership:policy:{}",
                event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
                    .as_str()
            ),
        )
        .await?;
        validate_parent_membership_dependencies(
            conn,
            &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
            &dependencies,
            None,
            false,
        )
        .await?;
        return Ok(());
    }

    let invitation_accept = matches!(
        event.kind,
        arkret_wire::EventKind::InviteAccept | arkret_wire::EventKind::RealmInviteLinkAccept
    );
    let knock = event.kind == arkret_wire::EventKind::MemberState
        && event
            .payload
            .get("membership")
            .and_then(serde_json::Value::as_str)
            == Some("knock");
    if invitation_accept || knock {
        return check_invitation_policy(
            conn,
            event,
            &request.authority_commit.expected_authority,
            request.authority_commit.commit.committed_at,
            request.verified_join_proofs.as_ref(),
        )
        .await;
    }
    if event.kind != arkret_wire::EventKind::MemberState
        || event
            .payload
            .get("membership")
            .and_then(serde_json::Value::as_str)
            != Some("join")
    {
        if request.parent_membership_admission.is_some() {
            return Err(gate_check_failed());
        }
        return Ok(());
    }
    let member = {
        let value = event
            .payload
            .get("member_actor_id")
            .cloned()
            .ok_or_else(gate_check_failed)?;
        serde_json::from_value::<arkret_wire::ActorId>(value)
            .map_err(|_| gate_check_failed())?
            .to_string()
    };

    // An unlocked first read discovers the authority lock set. The later
    // advisory + row lock and digest comparison make a concurrent policy
    // change a fail-closed retry rather than a mixed transaction cut.
    let candidate =
        sql_query("SELECT value FROM realm_policy_bundle_current_states WHERE realm_id=$1")
            .bind::<Text, _>(
                event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
                    .as_str(),
            )
            .get_result::<ParentMembershipPolicyRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
    let candidate_join_policy = candidate
        .as_ref()
        .and_then(|row| row.value.get("join_policy"));
    let candidate_dependencies = candidate_join_policy
        .map(parent_membership_dependencies)
        .transpose()?
        .flatten();
    let Some(dependencies) = candidate_dependencies else {
        if request.parent_membership_admission.is_some() {
            return Err(gate_check_failed());
        }
        return Ok(());
    };
    lock_authorities_for_parent_membership(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &dependencies.sources,
        &request.authority_commit.expected_authority,
    )
    .await?;

    // Existing join -> join updates are not entry admissions. Recheck under
    // the same target authority and member-key locks used by the mutation.
    if locked_member_state(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &member,
    )
    .await?
    .as_deref()
        == Some("join")
    {
        return Ok(());
    }
    // Normal Self Event admission has no separately trusted service plan.
    // Derive its supported parent-only plan from the actual policy discovered
    // above, then re-prove that exact policy and every dependency under locks.
    let derived_plan;
    let plan = match request.parent_membership_admission.as_ref() {
        Some(plan) => plan,
        None => {
            let join_policy = candidate_join_policy.ok_or_else(gate_check_failed)?;
            let gates = join_policy
                .get("gates")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(gate_check_failed)?;
            if gates.is_empty()
                || gates.iter().any(|gate| {
                    gate.get("kind").and_then(serde_json::Value::as_str)
                        != Some("parent_membership")
                })
            {
                return Err(gate_check_failed());
            }
            derived_plan = coland_storage::ParentMembershipAdmissionCheck {
                expected_join_policy_digest: arkret_wire::Hash::new(
                    arkret_canonical::canonical_sha256(join_policy)
                        .map_err(PersistenceError::database)?,
                )
                .map_err(|_| gate_check_failed())?,
                require_joined_source: true,
            };
            &derived_plan
        }
    };
    advisory_lock(
        conn,
        format!(
            "parent-membership:policy:{}",
            event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                .as_str()
        ),
    )
    .await?;
    let current = sql_query(
        "SELECT value FROM realm_policy_bundle_current_states WHERE realm_id=$1 FOR UPDATE",
    )
    .bind::<Text, _>(
        event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .as_str(),
    )
    .get_result::<ParentMembershipPolicyRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(gate_check_failed)?;
    let join_policy = current
        .value
        .get("join_policy")
        .ok_or_else(gate_check_failed)?;
    let digest = arkret_wire::Hash::new(
        arkret_canonical::canonical_sha256(join_policy).map_err(PersistenceError::database)?,
    )
    .map_err(|_| gate_check_failed())?;
    if digest != plan.expected_join_policy_digest
        || parent_membership_dependencies(join_policy)?.as_ref() != Some(&dependencies)
    {
        return Err(gate_check_failed());
    }
    validate_parent_membership_dependencies(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &dependencies,
        Some(&member),
        plan.require_joined_source,
    )
    .await
}

pub(crate) async fn commit_parent_membership_current_states(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<()> {
    let resolved_event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let stream_position = i64::try_from(commit.stream_position).map_err(|_| {
        PersistenceError::Internal("current-state stream position exceeds PostgreSQL BIGINT".into())
    })?;
    let updated_at = std::cmp::max(event.created_at, commit.committed_at);
    let payload_value = serde_json::to_value(&event.payload).map_err(|error| {
        PersistenceError::Internal(format!("Event payload serialization failed: {error}"))
    })?;
    match event.kind {
        arkret_wire::EventKind::RealmPolicyBundle => {
            advisory_lock(
                conn,
                format!(
                    "parent-membership:policy:{}",
                    resolved_event_realm_id.as_str()
                ),
            )
            .await?;
            let bundle: arkret_models_kernel::events_payloads::realm::RealmPolicyBundlePayload =
                serde_json::from_value(payload_value.clone())
                    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            bundle
                .validate()
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            let previous = sql_query(
                "SELECT value FROM realm_policy_bundle_current_states WHERE realm_id=$1 FOR UPDATE",
            )
            .bind::<Text, _>(event_realm_id.as_str())
            .get_result::<ParentMembershipPolicyRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
            let previous = previous
                .map(|row| {
                    serde_json::from_value::<
                        arkret_models_kernel::events_payloads::realm::RealmPolicyBundlePayload,
                    >(row.value)
                })
                .transpose()
                .map_err(PersistenceError::database)?
                .map_or(0, |bundle| bundle.policy_revision);
            let expected = previous.checked_add(1).ok_or_else(|| {
                PersistenceError::Conflict(
                    "policy_revision_rollback: policy revision is exhausted".to_owned(),
                )
            })?;
            if bundle.policy_revision < expected {
                return Err(PersistenceError::Conflict(
                    "policy_revision_rollback: policy revision must advance by one".to_owned(),
                ));
            }
            if bundle.policy_revision > expected {
                return Err(PersistenceError::Conflict(
                    "policy_revision_gap: policy revision must advance by one".to_owned(),
                ));
            }
            let join_rule = sql_query("SELECT value FROM realm_bootstrap_current_states WHERE realm_id=$1 AND state_family='realm_join_rule' FOR SHARE")
                .bind::<Text,_>(event_realm_id.as_str()).get_result::<ParentMembershipPolicyRow>(&mut *conn)
                .await.optional().map_err(PersistenceError::database)?;
            if let Some(policy) = payload_value.get("join_policy") {
                coland_storage::validate_join_policy_payload(policy)
                    .map_err(|error| PersistenceError::SchemaViolation(error.to_owned()))?;
            }
            if join_rule
                .as_ref()
                .and_then(|row| row.value.as_str())
                .is_some_and(coland_storage::join_rule_requires_an_automatic_gate)
                && !coland_storage::join_policy_declares_an_automatic_gate(
                    payload_value.get("join_policy"),
                )
            {
                return Err(PersistenceError::Conflict(
                    "join_rule_policy_mismatch: restricted join rule requires an automatic gate"
                        .to_owned(),
                ));
            }
            let genesis = sql_query("SELECT value FROM realm_bootstrap_current_states WHERE realm_id=$1 AND state_family='realm_genesis' FOR SHARE")
                .bind::<Text,_>(event_realm_id.as_str()).get_result::<ParentMembershipPolicyRow>(&mut *conn)
                .await.optional().map_err(PersistenceError::database)?;
            if bundle.media_service_decryption_allowed == Some(true) {
                if genesis
                    .as_ref()
                    .and_then(|row| row.value.get("purpose"))
                    .and_then(serde_json::Value::as_str)
                    == Some("sidecar")
                    || crate::sidecar_authority_cut::private_id(conn, &event.scope_ref)
                        .await?
                        .is_some()
                {
                    return Err(PersistenceError::Conflict(
                        "failed_precondition: Sidecar Realms cannot enable media_service_decryption_allowed"
                            .to_owned(),
                    ));
                }
                let bound_media =
                    crate::call_state_current_states::media_in_connection(conn, &event_realm_id)
                        .await?;
                let authorized =
                    crate::call_state_current_states::media_plaintext_service_authorized_in_connection(
                        conn,
                        &event_realm_id,
                        bound_media.as_ref().map(|media| &media.service_id),
                        commit.committed_at,
                    )
                    .await?;
                if !authorized {
                    return Err(PersistenceError::Conflict(format!(
                        "{}: media_service_decryption_allowed=true requires an active media_plaintext entry in plaintext_visible_services",
                        arkret_wire::ReasonCode::MEDIA_PLAINTEXT_SERVICE_NOT_AUTHORISED,
                    )));
                }
            }
            if genesis
                .as_ref()
                .and_then(|row| row.value.get("security_class"))
                .and_then(serde_json::Value::as_str)
                == Some("high_assurance")
                && !matches!(
                    payload_value
                        .get("federation_policy")
                        .and_then(serde_json::Value::as_str),
                    Some("closed" | "restricted" | "quarantine")
                )
            {
                return Err(PersistenceError::Conflict(
                    "failed_precondition: high assurance federation policy is invalid".to_owned(),
                ));
            }
            sql_query(
                "INSERT INTO realm_policy_bundle_current_states \
                 (realm_id,current_commit_id,current_stream_position,value,updated_at) \
                 VALUES($1,$2,$3,$4,$5) ON CONFLICT(realm_id) DO UPDATE SET \
                 current_commit_id=EXCLUDED.current_commit_id, \
                 current_stream_position=EXCLUDED.current_stream_position, \
                 value=EXCLUDED.value,updated_at=EXCLUDED.updated_at",
            )
            .bind::<Text, _>(event_realm_id.as_str())
            .bind::<Text, _>(commit.commit_id.as_str())
            .bind::<BigInt, _>(stream_position)
            .bind::<Jsonb, _>(&payload_value)
            .bind::<Timestamptz, _>(updated_at)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
        }
        arkret_wire::EventKind::RealmLink => {
            let link =
                arkret_event_draft::EventPayloadExt::as_realm_link(event).map_err(|error| {
                    PersistenceError::SchemaViolation(format!(
                        "realm_link payload is invalid: {error}"
                    ))
                })?;
            let target_realm_id = link.target_realm_id.as_str();
            let link_kind = link.link_kind.as_str();
            let status = link.status.as_str();
            advisory_lock(
                conn,
                format!(
                    "parent-membership:link:{}:{target_realm_id}:{link_kind}",
                    resolved_event_realm_id.as_str()
                ),
            )
            .await?;
            sql_query(
                "INSERT INTO realm_link_current_states \
                 (realm_id,target_realm_id,link_kind,status,current_commit_id,current_stream_position,value,updated_at) \
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8) \
                 ON CONFLICT(realm_id,target_realm_id,link_kind) DO UPDATE SET \
                 status=EXCLUDED.status,current_commit_id=EXCLUDED.current_commit_id, \
                 current_stream_position=EXCLUDED.current_stream_position, \
                 value=EXCLUDED.value,updated_at=EXCLUDED.updated_at",
            )
            .bind::<Text, _>(event_realm_id.as_str())
            .bind::<Text, _>(target_realm_id)
            .bind::<Text, _>(link_kind)
            .bind::<Text, _>(status)
            .bind::<Text, _>(commit.commit_id.as_str())
            .bind::<BigInt, _>(stream_position)
            .bind::<Jsonb, _>(&payload_value)
            .bind::<Timestamptz, _>(updated_at)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
        }
        arkret_wire::EventKind::MemberState
        | arkret_wire::EventKind::InviteAccept
        | arkret_wire::EventKind::RealmInviteLinkAccept => {
            let Some((member_id, membership, value)) = member_state_mutation(event)? else {
                return Ok(());
            };
            let prior = locked_member_state(conn, &event_realm_id, &member_id).await?;
            if membership == "join" {
                Box::pin(crate::member_join_origin::record(
                    conn,
                    event,
                    commit,
                    &event_realm_id,
                    &member_id,
                    prior.as_deref(),
                ))
                .await?;
            }
            sql_query(
                "INSERT INTO member_state_current_states \
                 (realm_id,member_id,membership,current_commit_id,current_stream_position,value,updated_at) \
                 VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(realm_id,member_id) DO UPDATE SET \
                 membership=EXCLUDED.membership,current_commit_id=EXCLUDED.current_commit_id, \
                 current_stream_position=EXCLUDED.current_stream_position, \
                 value=EXCLUDED.value,updated_at=EXCLUDED.updated_at",
            )
            .bind::<Text, _>(event_realm_id.as_str())
            .bind::<Text, _>(&member_id)
            .bind::<Text, _>(&membership)
            .bind::<Text, _>(commit.commit_id.as_str())
            .bind::<BigInt, _>(stream_position)
            .bind::<Jsonb, _>(&value)
            .bind::<Timestamptz, _>(updated_at)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
        }
        _ => {}
    }
    Ok(())
}
