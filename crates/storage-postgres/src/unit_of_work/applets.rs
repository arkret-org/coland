use super::*;

/// Refuse an Applet-authored Event once its installation or managed identity is
/// fenced. The identity row is the same linearization point installation
/// revocation takes. Installation belongs only to its authoring aggregate.
pub(super) async fn ensure_applet_admission_in_transaction(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
) -> PersistenceResult<()> {
    if crate::realm_actor_governance::targets_applet(event) {
        return Ok(());
    }
    let fail = || conflict("applet_revoked");
    let grant_id = if matches!(
        event.kind,
        arkret_wire::EventKind::CapabilityRevoke | arkret_wire::EventKind::CapabilityRelinquish
    ) {
        event
            .payload
            .get("grant_id")
            .and_then(serde_json::Value::as_str)
    } else if event.applet_id.is_some() || event.kind == arkret_wire::EventKind::AppletBridgeError {
        event.authorization_ref.as_deref()
    } else {
        None
    };
    if let Some(grant_id) = grant_id {
        sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind::<Text, _>(format!("applet-grant:{grant_id}"))
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
    }
    let Some(applet_id) = &event.applet_id else {
        return Ok(());
    };
    let grants = crate::managed_message_actor::load_current_grants(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        false,
    )
    .await?;
    let finite =
        crate::applet_current_states::finite_source_for_event(conn, event, &grants).await?;
    // Original-issuer cleanup is sourced by the accepted child and frozen
    // parents. A closed business installation cannot block its revocation.
    // The Service producer/current pair and Realm lifecycle are independently
    // rechecked later in this same locked accepting transaction.
    if finite.is_some() && event.kind == arkret_wire::EventKind::CapabilityRevoke {
        return Ok(());
    }
    let scope = match &finite {
        Some(source) => source.scope.clone(),
        None => crate::realm_actor_control::effective_scope(event)?,
    };
    let service = crate::managed_message_actor::service_for_event(conn, event).await?;
    let (identity, install) =
        crate::applet_current_states::lock_existing_installation(conn, applet_id, &service, &scope)
            .await?;
    if let Some(source) = &finite
        && !source.matches_public_parent(conn, &install).await?
    {
        return Err(fail());
    }
    if identity
        .get("globally_fenced_at")
        .is_some_and(|value| !value.is_null())
        || install
            .get("revoked_at")
            .is_some_and(|value| !value.is_null())
        || !matches!(
            install.get("status").and_then(serde_json::Value::as_str),
            Some("installed")
        )
    {
        return Err(fail());
    }
    Ok(())
}

/// Install one Applet installation aggregate: the managed-identity winner, the
/// per-scope installation record, its namespace claims, and every managed
/// authority anchor it introduces.
pub(crate) async fn commit_applet_record(
    conn: &mut AsyncPgConnection,
    mutation: coland_storage::AppletRecordCommit,
) -> PersistenceResult<()> {
    coland_storage::validate_applet_installation_record(&mutation.record)?;
    if let Some(expected) = mutation.expected_record.as_ref() {
        coland_storage::validate_applet_installation_record(expected)?;
    }
    let replacing = mutation.expected_record.is_some();
    let effective_scope_key =
        coland_storage::applet_effective_scope_key_from_record(&mutation.record)?;
    if mutation
        .record
        .get("target_station_id")
        .and_then(serde_json::Value::as_str)
        != Some(mutation.identity.target_station_id.as_str())
        || coland_storage::applet_id_from_record(&mutation.record)? != mutation.applet_id.as_str()
        || coland_storage::applet_id_from_record(&mutation.identity.record)?
            != mutation.applet_id.as_str()
        || mutation
            .identity
            .record
            .get("target_station_id")
            .and_then(serde_json::Value::as_str)
            != Some(mutation.identity.target_station_id.as_str())
    {
        return Err(PersistenceError::SchemaViolation(
            "Applet identity/installation key does not match its record".to_owned(),
        ));
    }
    let identity_updated =
        if let Some(expected_identity) = mutation.identity.expected_record.as_ref() {
            let mut retained = expected_identity.clone();
            retained["globally_fenced_at"] = serde_json::Value::Null;
            if retained != mutation.identity.record {
                return Err(conflict(
                    "duplicate_conflict: Applet identity winner changed",
                ));
            }
            sql_query(
                "UPDATE applet_managed_identities SET record = $4 \
             WHERE applet_id = $1 AND target_station_id = $2 AND record = $3",
            )
            .bind::<Text, _>(mutation.applet_id.as_str())
            .bind::<Text, _>(mutation.identity.target_station_id.as_str())
            .bind::<Jsonb, _>(expected_identity)
            .bind::<Jsonb, _>(&mutation.identity.record)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?
        } else {
            sql_query(
                "INSERT INTO applet_managed_identities \
             (applet_id, target_station_id, record, accepted_at) \
             VALUES ($1, $2, $3, NOW()) \
             ON CONFLICT (applet_id, target_station_id) DO NOTHING",
            )
            .bind::<Text, _>(mutation.applet_id.as_str())
            .bind::<Text, _>(mutation.identity.target_station_id.as_str())
            .bind::<Jsonb, _>(&mutation.identity.record)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?
        };
    if identity_updated != 1 {
        return Err(conflict(
            "duplicate_conflict: Applet identity winner is not the accepted winner",
        ));
    }
    let canonical_namespaces = coland_storage::applet_namespaces_from_record(&mutation.record)?;
    if mutation.record.get("bots").is_some() || mutation.record.get("ghosts").is_some() {
        return Err(PersistenceError::SchemaViolation(
            "Applet installation cannot contain managed identity inventories".to_owned(),
        ));
    }
    let updated = if let Some(expected_record) = mutation.expected_record {
        sql_query(
            "UPDATE applet_installations SET record = $4, updated_at = NOW() \
             WHERE applet_id = $1 AND effective_scope_key = $2 AND service_id = $3#>>'{package,service_id}' AND record = $3 \
",
        )
        .bind::<Text, _>(mutation.applet_id.as_str())
        .bind::<Text, _>(&effective_scope_key)
        .bind::<Jsonb, _>(&expected_record)
        .bind::<Jsonb, _>(&mutation.record)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?
    } else {
        sql_query(
            "INSERT INTO applet_installations (applet_id, effective_scope_key, record, updated_at, service_id) \
             VALUES ($1, $2, $3, NOW(), $3#>>'{package,service_id}') ON CONFLICT (applet_id, service_id, effective_scope_key) DO NOTHING",
        )
        .bind::<Text, _>(mutation.applet_id.as_str())
        .bind::<Text, _>(&effective_scope_key)
        .bind::<Jsonb, _>(&mutation.record)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?
    };
    if updated != 1 {
        return Err(conflict(if replacing {
            "cas_conflict"
        } else {
            "duplicate_conflict"
        }));
    }

    let namespace_claims = [
        (
            arkret_models_applet::AppletNamespaceDomain::Realms,
            "realms",
            canonical_namespaces.realms,
        ),
        (
            arkret_models_applet::AppletNamespaceDomain::Handles,
            "handles",
            canonical_namespaces.handles,
        ),
    ];
    {
        sql_query(
            "SELECT pg_advisory_xact_lock(hashtextextended('arkret.applet.namespace.claims', 0))",
        )
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        let service = mutation
            .record
            .pointer("/package/service_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                PersistenceError::SchemaViolation("installation omits Service".into())
            })?;
        sql_query("DELETE FROM applet_namespace_claims WHERE applet_id=$1 AND service_id=$2")
            .bind::<Text, _>(mutation.applet_id.as_str())
            .bind::<Text, _>(service)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
        let existing = sql_query(
            "SELECT claims.domain, claims.pattern, claims.exclusive \
             FROM applet_namespace_claims claims WHERE claims.applet_id <> $1",
        )
        .bind::<Text, _>(mutation.applet_id.as_str())
        .load::<AppletNamespaceClaimRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        for (domain, domain_wire, claims) in &namespace_claims {
            for claim in claims {
                if existing.iter().any(|stored| {
                    stored.domain == *domain_wire
                        && (claim.exclusive || stored.exclusive)
                        && arkret_models_applet::namespace_patterns_overlap(
                            *domain,
                            &claim.pattern,
                            &stored.pattern,
                        )
                }) {
                    return Err(conflict("applet_namespace_conflict"));
                }
                sql_query(
                    "INSERT INTO applet_namespace_claims (applet_id, domain, pattern, exclusive, service_id) \
                     VALUES ($1, $2, $3, $4, $5) \
                     ON CONFLICT (applet_id, service_id, domain, pattern) DO NOTHING",
                )
                .bind::<Text, _>(mutation.applet_id.as_str())
                .bind::<Text, _>(*domain_wire)
                .bind::<Text, _>(&claim.pattern)
                .bind::<Bool, _>(claim.exclusive)
                .bind::<Text, _>(service)
                .execute(&mut *conn)
                .await
                .map_err(PersistenceError::database)?;
            }
        }
    }

    Ok(())
}

/// Revalidate the frozen Realm cut plus private manager and token inventories.
/// The Realm head CAS covers all public grant and membership revisions.
pub(super) async fn prepare_revoke(
    conn: &mut AsyncPgConnection,
    unit: &coland_storage::AppletRevokeCommit,
    events: &[EventCommitRequest],
) -> Result<(), PgTransactionError> {
    use arkret_wire::AppletRevokeMode::*;
    let plan = &unit.plan;
    let realm = plan
        .effective_scope
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    let stale = || conflict("failed_precondition: Applet revoke cut changed");
    let authority = crate::authority_commit::locked_authority(conn, realm)
        .await?
        .ok_or_else(stale)?;
    if unit.expected["target_station_id"] != serde_json::json!(authority.service_id)
        || !matches!(
            unit.expected["status"].as_str(),
            Some("installed" | "revoked")
        )
        || unit.expected["install_response"]["registration_event_id"]
            != serde_json::json!(plan.registration_event_id)
        || plan.planned_fence_refs
            != arkret_models_applet::AppletRevokePlan::fences(
                &plan.registration_event_id,
                plan.revoke_mode,
                unit.expected["status"] == "revoked",
                unit.expected["widget_fenced"] == true,
            )
        || unit.head.stream_ref
            != (arkret_wire::StreamRef::Realm {
                realm_id: realm.clone(),
            })
        || crate::applet_admission::stream_head_for(conn, &unit.head.stream_ref)
            .await?
            .as_ref()
            != Some(&unit.head)
        || unit.approvals.len() != events.len()
        || unit.budgets.len() != events.len()
        || events.len() != plan.capability_revocations.len() + plan.membership_removals.len()
        || (plan.revoke_mode == RevokeWidgetOnly && !events.is_empty())
        || (plan.revoke_mode == RevokeRuntimeOnly && !plan.widget_token_refs.is_empty())
    {
        return Err(stale().into());
    }
    let (_, current) = crate::applet_current_states::lock_installation_records(
        conn,
        &plan.applet_id,
        &plan.service_id,
        &plan.effective_scope,
        &authority.service_id,
    )
    .await?;
    if current.as_ref() != Some(&unit.expected) {
        return Err(stale().into());
    }
    let now = arkret_canonical::Timestamp::now();
    let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(
        conn,
        realm,
        &unit.idempotency.authenticated_actor,
    )
    .await?;
    cut.require_open_business_mutation()?;
    if !cut.actor_is_root_controller()
        && !cut.grants_cover_any(&[arkret_wire::CapabilityActionId::REALM_ADMIN], now)
    {
        return Err(conflict("capability_denied: Applet revoke requires Realm admin").into());
    }
    let selector = coland_storage::AppletWidgetInstallSelector {
        applet_id: plan.applet_id.clone(),
        effective_scope: plan.effective_scope.clone(),
        registration_event_ref: serde_json::from_value(
            unit.expected["install_response"]["registration_event_id"].clone(),
        )
        .map_err(PersistenceError::database)?,
        registration_epoch: plan.registration_epoch.clone(),
    };
    let inventory = crate::realm_actor_creation::revoke_inventory(
        conn,
        &selector,
        &plan.service_id,
        plan.revoke_mode,
    )
    .await?;
    if inventory
        .revisions
        .iter()
        .map(|(id, revision)| (id, revision))
        .ne(plan
            .capability_revocations
            .iter()
            .map(|intent| (&intent.grant_id, &intent.expected_commit_id)))
        || inventory.widget_tokens != plan.widget_token_refs
    {
        return Err(stale().into());
    }
    if plan.revoke_mode != RevokeWidgetOnly {
        let current = inventory.members;
        let mut members = Vec::new();
        for pair in current {
            if pair.event.applet_id.as_ref() != Some(&plan.applet_id)
                || pair.event.scope_ref != plan.effective_scope
            {
                continue;
            }
            members.push(if pair.event.kind == arkret_wire::EventKind::InviteAccept {
                pair.event.actor_id
            } else {
                serde_json::from_value(
                    pair.event
                        .payload
                        .get("member_actor_id")
                        .ok_or_else(stale)?
                        .clone(),
                )
                .map_err(PersistenceError::database)?
            });
        }
        members.sort();
        if members
            .iter()
            .ne(plan.membership_removals.iter().map(|x| &x.member_id))
        {
            return Err(stale().into());
        }
    }
    if plan.revoke_mode != RevokeRuntimeOnly {
        for token in &plan.widget_token_refs {
            crate::applet_widget_tokens::invalidate(conn, &selector, token, now).await?;
        }
    }
    Ok(())
}

pub(super) async fn finish_revoke(
    conn: &mut AsyncPgConnection,
    unit: &coland_storage::AppletRevokeCommit,
) -> Result<(), PgTransactionError> {
    use arkret_wire::AppletRevokeMode::*;
    let plan = &unit.plan;
    let mut record = unit.expected.clone();
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    if plan.revoke_mode != RevokeWidgetOnly && unit.expected["status"] != "revoked" {
        record["status"] = serde_json::json!("revoked");
        record["revoked_at"] = serde_json::json!(now);
    }
    if plan.revoke_mode != RevokeRuntimeOnly {
        record["widget_fenced"] = serde_json::json!(true);
    }
    if record == unit.expected {
        crate::idempotency::record_exact_idempotency_in_connection(conn, &unit.idempotency).await?;
        return Ok(());
    }
    let key = coland_storage::applet_effective_scope_key(&plan.effective_scope)?;
    let changed = sql_query("UPDATE applet_installations SET record=$4,updated_at=NOW() WHERE applet_id=$1 AND service_id=$2 AND effective_scope_key=$3 AND record=$5")
        .bind::<Text,_>(plan.applet_id.as_str()).bind::<Text,_>(plan.service_id.as_str()).bind::<Text,_>(key)
        .bind::<Jsonb,_>(&record).bind::<Jsonb,_>(&unit.expected).execute(&mut *conn).await?;
    if changed != 1 {
        return Err(conflict("failed_precondition: Applet revoke lost installation CAS").into());
    }
    if plan.revoke_mode != RevokeWidgetOnly && unit.expected["status"] != "revoked" {
        // Membership loss already advances the Realm group in the member
        // reducer. Also fence current managed leaves in subordinate groups
        // and leaves retained by a member with independent residency.
        let realm = plan
            .effective_scope
            .require_realm_id()
            .map_err(PersistenceError::wire_validation)?;
        let leaving: Vec<_> = plan
            .membership_removals
            .iter()
            .map(|member| &member.member_id)
            .collect();
        sql_query("WITH removed AS (
            UPDATE mls_endpoint_current_bindings b SET binding=NULL
            FROM realm_actor_current_states a, mls_group_current_states g
            WHERE a.realm_id=$1 AND a.selector->>'kind'='realm_actor_state'
              AND a.value->>'applet_id'=$2 AND a.value->>'service_id'=$3
              AND b.actor_id=a.actor_id AND b.scope_key=g.scope_key AND g.realm_id=a.realm_id
              AND b.epoch=(g.value->>'epoch')::bigint AND b.binding IS NOT NULL
            RETURNING b.scope_key,b.actor_id)
            UPDATE mls_group_current_states g SET value=jsonb_set(g.value,'{current_key_access_revision}',
                to_jsonb((((g.value->>'current_key_access_revision')::numeric+1)::text)))
            WHERE g.scope_key IN (SELECT scope_key FROM removed WHERE g.value#>>'{effective_scope,kind}'<>'realm'
                OR NOT ($4 @> jsonb_build_array(actor_id)))")
            .bind::<Text,_>(realm.as_str()).bind::<Text,_>(plan.applet_id.as_str())
            .bind::<Text,_>(plan.service_id.as_str()).bind::<Jsonb,_>(serde_json::json!(leaving)).execute(&mut *conn).await?;
        sql_query("UPDATE applet_managed_identities SET record=jsonb_set(record,'{globally_fenced_at}',$2,true) WHERE applet_id=$1 AND target_station_id=$3 AND NOT EXISTS(SELECT 1 FROM applet_installations WHERE applet_id=$1 AND record->>'status'='installed' AND record->>'revoked_at' IS NULL)")
        .bind::<Text,_>(plan.applet_id.as_str()).bind::<Jsonb,_>(serde_json::json!(now))
        .bind::<Text,_>(record["target_station_id"].as_str().ok_or_else(||conflict("Applet target absent"))?).execute(&mut *conn).await?;
    }
    crate::idempotency::record_exact_idempotency_in_connection(conn, &unit.idempotency).await?;
    Ok(())
}
