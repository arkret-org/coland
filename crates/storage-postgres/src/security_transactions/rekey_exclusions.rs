//! Durable exclusion facts from the governor's verified recovery transition.
use arkret_models_crypto::{ContentEndpoint, ContentSupersededEndpoint};
use arkret_wire::EventKind;
use coland_storage::{MlsStateInstallation, PersistenceError, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Jsonb, Text};
use horme::{OptionalExtension as _, RunQueryDsl as _};

use crate::{AsyncPgConnection, JsonPayloadRow};

/// Resolve an original authority in the accepted PCR chain, without inferring
/// replacement from leaf order, clocks or account identity.
pub(super) async fn replaced(
    conn: &mut AsyncPgConnection,
    before: &ContentEndpoint,
    after: &ContentEndpoint,
    predecessors: &[arkret_wire::EventId],
) -> PersistenceResult<bool> {
    if before.actor_id != after.actor_id
        || before.authorization_event_ref == after.authorization_event_ref
    {
        return Ok(false);
    }
    if predecessors.contains(&before.authorization_event_ref) {
        return Ok(true);
    }
    replaced_authorization(conn, &before.authorization_event_ref, after).await
}

pub(super) async fn replaced_authorization(
    conn: &mut AsyncPgConnection,
    prior: &arkret_wire::EventId,
    after: &ContentEndpoint,
) -> PersistenceResult<bool> {
    if prior == &after.authorization_event_ref {
        return Ok(false);
    }
    let row=sql_query("WITH RECURSIVE auth AS (
       SELECT e.envelope->>'event_id' AS id, e.kind, e.envelope->'payload' AS body, c.stream_ref,c.stream_position
       FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
       WHERE e.kind IN ('ak.device.authorize','ak.agent.key.authorize') AND e.state='committed' AND e.envelope->'actor_id'=$1
    ), chain AS (
       SELECT * FROM auth WHERE id=$3 AND kind='ak.agent.key.authorize'
       UNION
       SELECT a.* FROM chain p CROSS JOIN LATERAL jsonb_array_elements(p.body->'supersedes') prev
          JOIN auth a ON a.id=prev->>'authorized_event_id' AND a.body->>'key_id'=prev->>'key_id'
         WHERE a.stream_ref=p.stream_ref AND a.stream_position<p.stream_position AND a.kind=p.kind
    )
    SELECT to_jsonb(CASE WHEN old.kind='ak.device.authorize' THEN
       new.body->>'authorization_binding_kind'='pcr_recovery'
       AND (old.body->>'authorized_device_generation')::numeric < (new.body->>'authorized_device_generation')::numeric
       ELSE EXISTS(SELECT 1 FROM chain WHERE id=old.id) END) AS payload
    FROM auth old JOIN auth new ON new.stream_ref=old.stream_ref AND new.kind=old.kind
    WHERE old.id=$2 AND new.id=$3")
    .bind::<Jsonb,_>(serde_json::json!(after.actor_id))
    .bind::<Text,_>(prior.as_str()).bind::<Text,_>(after.authorization_event_ref.as_str())
    .get_result::<JsonPayloadRow>(conn).await.optional().map_err(PersistenceError::database)?;
    row.and_then(|v| v.payload.as_bool()).ok_or_else(|| {
        PersistenceError::Conflict(
            "revision_unavailable: missing native replacement relation".into(),
        )
    })
}

/// The origin signs the frozen causal association, including on a refused retirement.
/// Verify the held historical source at issuance, never against today's service key.
pub(super) struct VerifiedScopeCleanup {
    pub(super) predecessors: Vec<arkret_wire::EventId>,
    pub(super) superseded_endpoints: Option<Vec<ContentSupersededEndpoint>>,
}

pub(super) async fn verified_scope_cleanup(
    conn: &mut AsyncPgConnection,
    custodian: &str,
    binding: &arkret_models_crypto::ContentRecoveryBinding,
    entry: &arkret_models_crypto::ContentRecoveryInventoryEntry,
    destination: &arkret_wire::DidCoreId,
) -> PersistenceResult<VerifiedScopeCleanup> {
    use serde_json::json;
    let unavailable = || {
        PersistenceError::Conflict(
            "revision_unavailable: incomplete recovery predecessor coverage".into(),
        )
    };
    let row=sql_query("SELECT jsonb_build_object('source',convert_from(c.source_bytes,'UTF8')::jsonb,
        'refs',i.predecessor_authorization_event_refs,'superseded',i.superseded_endpoints,'nonce',i.nonce_base64url,'challenge',c.challenge_base64url) AS payload
        FROM content_recovery_cleanup_intents i JOIN content_recovery_cleanup_challenges c ON c.intent_id=i.id
        WHERE i.custodian=$1 AND i.replacement=$2 AND i.inventory_digest=$3 AND i.inventory_entry=$4
        AND convert_from(c.source_bytes,'UTF8')::jsonb->'attestation'->>'destination_service_id'=$5
        ORDER BY c.challenge_base64url LIMIT 1 FOR SHARE OF i,c")
        .bind::<Text,_>(custodian).bind::<Jsonb,_>(json!(binding.replacement)).bind::<Text,_>(binding.inventory_digest.as_str())
        .bind::<Jsonb,_>(json!(entry)).bind::<Text,_>(destination.as_str())
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let (refs, superseded_endpoints) = if let Some(row) = row {
        let source: coland_storage::RecoveryScopeCleanupSource =
            serde_json::from_value(row.payload["source"].clone())
                .map_err(PersistenceError::database)?;
        let a = &source.attestation;
        let owner = binding
            .replacement
            .actor_id
            .as_account_id()
            .ok_or_else(unavailable)?;
        arkret_identity::content_scope_cleanup::verify_content_recovery_scope_cleanup_source(
            &source,
            &owner.station_id,
            destination,
            a.attested_at,
        )
        .map_err(|_| unavailable())?;
        if a.replacement != binding.replacement
            || a.inventory_entry != *entry
            || a.inventory_digest != binding.inventory_digest
            || json!(a.predecessor_authorization_event_refs) != row.payload["refs"]
            || json!(a.superseded_endpoints) != row.payload["superseded"]
            || a.nonce_base64url != row.payload["nonce"]
            // H keys its original request by the client's nonce; G keys its
            // observation by the independently generated delivery challenge.
            || match custodian {
                "origin" => a.nonce_base64url != row.payload["challenge"],
                "governor" => a.delivery_challenge_base64url != row.payload["challenge"],
                _ => true,
            }
        {
            return Err(unavailable());
        }
        (
            a.predecessor_authorization_event_refs.clone(),
            Some(a.superseded_endpoints.clone()),
        )
    } else {
        (Vec::new(), None)
    };
    if custodian == "governor" {
        let ids = refs.iter().map(|id| id.as_str()).collect::<Vec<_>>();
        let row=sql_query("WITH prior AS (SELECT i.authorization_event_ref AS id,
          o.intent_id IS NOT NULL AND o.satisfaction IS NULL AND o.retirement_proof IS NULL AS pending
          FROM content_recovery_cleanup_intents i LEFT JOIN content_recovery_scope_obligations o ON i.id=o.intent_id
          WHERE i.custodian='governor' AND i.actor_id=$1 AND i.inventory_entry=$2 AND i.authorization_event_ref<>$3
          AND NOT $3=ANY(i.predecessor_authorization_event_refs)
          AND EXISTS(SELECT 1 FROM content_recovery_cleanup_challenges c WHERE c.intent_id=i.id))
          SELECT to_jsonb(NOT EXISTS(SELECT 1 FROM prior WHERE pending AND NOT id=ANY($4))
            AND NOT EXISTS(SELECT unnest($4::text[]) EXCEPT SELECT id FROM prior)) AS payload")
          .bind::<Jsonb,_>(json!(binding.replacement.actor_id)).bind::<Jsonb,_>(json!(entry))
          .bind::<Text,_>(binding.authorization_event_ref.as_str()).bind::<diesel::sql_types::Array<Text>,_>(ids)
          .get_result::<JsonPayloadRow>(conn).await.map_err(PersistenceError::database)?;
        if row.payload != true {
            return Err(unavailable());
        }
    }
    Ok(VerifiedScopeCleanup {
        predecessors: refs,
        superseded_endpoints,
    })
}

/// The governor verifies the signed origin census against its own exact
/// historical admissions, including authorizations that share one actor.
fn scope_replaced(
    before: &ContentEndpoint,
    replacement: &ContentEndpoint,
    superseded_endpoints: &[ContentSupersededEndpoint],
) -> PersistenceResult<bool> {
    if before.actor_id != replacement.actor_id
        || before.authorization_event_ref == replacement.authorization_event_ref
    {
        return Ok(false);
    }
    if let Some(item) = superseded_endpoints
        .iter()
        .find(|item| item.authorization_event_ref == before.authorization_event_ref)
    {
        if item.endpoint != before.endpoint {
            return Err(PersistenceError::Conflict(
                "revision_unavailable: signed endpoint differs from original admission".into(),
            ));
        }
        return Ok(true);
    }
    Ok(false)
}

/// A durable fence covers both the admitted key and later Update keys.
/// Resolve each authorization independently, including removed admissions.
pub(super) async fn accepted_endpoints(
    conn: &mut AsyncPgConnection,
    scope: &str,
    group: &arkret_wire::MlsGroupValue,
    replacement: &ContentEndpoint,
    leaves: &[arkret_mls::MlsPublicEndpointLeaf],
    superseded_endpoints: &[ContentSupersededEndpoint],
) -> PersistenceResult<Vec<ContentEndpoint>> {
    let mut excluded = Vec::new();
    let rows = sql_query(
        "SELECT binding AS payload FROM content_endpoint_admission_history
        WHERE effective_scope=$1 AND genesis_event_ref=$2 AND binding->'actor_id'=$3",
    )
    .bind::<Jsonb, _>(serde_json::json!(group.effective_scope))
    .bind::<Text, _>(group.genesis_event_ref.as_str())
    .bind::<Jsonb, _>(serde_json::json!(replacement.actor_id))
    .get_results::<JsonPayloadRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    for row in rows {
        let old: ContentEndpoint =
            serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
        if scope_replaced(&old, replacement, superseded_endpoints)? {
            excluded.push(old);
        }
    }
    for leaf in leaves.iter().filter(|l| l.actor_id == replacement.actor_id) {
        let row=sql_query("SELECT jsonb_build_array(binding,origin_signature_key) AS payload FROM mls_endpoint_current_bindings
           WHERE scope_key=$1 AND current_event_ref=$2 AND leaf_index=$3 AND actor_id=$4 AND leaf_signature_key=$5 AND binding IS NOT NULL FOR SHARE")
           .bind::<Text,_>(scope).bind::<Text,_>(group.current_mls_commit_event_ref.as_str())
           .bind::<BigInt,_>(i64::from(leaf.leaf_index)).bind::<Jsonb,_>(serde_json::json!(leaf.actor_id)).bind::<Text,_>(leaf.signature_key.as_str())
           .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
           .ok_or_else(||PersistenceError::Conflict("revision_unavailable: missing current leaf admission".into()))?;
        let (mut endpoint, original): (ContentEndpoint, String) =
            serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
        if endpoint.actor_id != leaf.actor_id
            || endpoint.signature_key_base64url != leaf.signature_key.as_str()
        {
            return Err(PersistenceError::Conflict(
                "revision_unavailable: inconsistent current leaf admission".into(),
            ));
        }
        if scope_replaced(&endpoint, replacement, superseded_endpoints)? {
            if !excluded.contains(&endpoint) {
                excluded.push(endpoint.clone());
            }
            endpoint.signature_key_base64url = original;
            if !excluded.contains(&endpoint) {
                excluded.push(endpoint);
            }
        }
    }
    Ok(excluded)
}

/// Leaf indices are computed only from the locked group's exact current
/// endpoint map. A retained historical index is never an instruction.
/// Resolve an exclusion to a *current* occupied leaf. The old gateway's
/// authorization or a reused leaf index alone never fences a successor.
/// Pending Device commands isolate credentials, but only an accepted
/// revocation (or an independent generation/status fence) enqueues removal.
pub(crate) async fn managed_exclusions(
    conn: &mut AsyncPgConnection,
    key: &str,
    head: &arkret_wire::EventId,
) -> PersistenceResult<std::collections::BTreeSet<u32>> {
    let rows = sql_query("WITH occupied AS (
        SELECT b.*,g.realm_id,g.mls_group_id,g.value->'effective_scope' AS scope
        FROM mls_endpoint_current_bindings b JOIN mls_group_current_states g USING(scope_key)
        WHERE b.scope_key=$1 AND b.current_event_ref=$2 AND b.actor_id->>'kind'='realm'
          AND b.epoch=(g.value->>'epoch')::bigint
    )
    SELECT to_jsonb(b.leaf_index) AS payload FROM occupied b
    WHERE EXISTS (
        SELECT 1 FROM realm_actor_mls_cleanup c
        WHERE c.realm_id=b.realm_id AND c.mls_group_id=b.mls_group_id AND c.actor_id=b.actor_id
          AND c.queue_state='pending' AND c.leaf_index=b.leaf_index
          AND c.device_id=b.binding#>>'{endpoint,device_id}'
          AND c.authorization_ref->>'event_id'=b.binding->>'authorization_event_id'
    ) OR EXISTS (
        SELECT 1 FROM member_state_current_states m
        JOIN stream_commits sc ON sc.realm_id=m.realm_id AND sc.commit_id=m.current_commit_id
        JOIN canonical_events e ON e.pk=sc.event_pk AND e.state='committed'
        JOIN applet_grant_registration_sources s ON s.realm_id=m.realm_id
            AND s.grant_id=e.envelope->>'authorization_ref' AND s.applet_id=e.envelope->>'applet_id'
        JOIN realm_actor_current_states manager ON manager.realm_id=m.realm_id AND manager.actor_id=b.actor_id
            AND manager.selector->>'kind'='realm_actor_manager' AND manager.value->>'service_id'=s.service_id
        WHERE m.realm_id=b.realm_id AND m.membership='join' AND e.envelope->'scope_ref'=b.scope
          AND e.envelope->'actor_id'=b.actor_id AND s.install_id IS NOT NULL
          AND e.kind IN ('ak.member.state','ak.invite.accept')
          AND EXISTS (
              SELECT 1 FROM applet_installations i
              WHERE i.applet_id=s.applet_id AND i.service_id=s.service_id
                AND i.record->'effective_scope'=b.scope
                AND (i.record->>'install_id'<>s.install_id OR i.record->>'revoked_at' IS NOT NULL
                     OR i.record->>'status'='revoked')
          )
    )")
        .bind::<Text,_>(key)
        .bind::<Text,_>(head.as_str())
        .get_results::<JsonPayloadRow>(&mut *conn)
        .await.map_err(PersistenceError::database)?;
    rows.into_iter()
        .map(|row| serde_json::from_value(row.payload).map_err(PersistenceError::database))
        .collect()
}

pub(crate) async fn pending_leaves(
    conn: &mut AsyncPgConnection,
    key: &str,
    head: &arkret_wire::EventId,
) -> PersistenceResult<std::collections::BTreeSet<u32>> {
    let rows=sql_query("WITH obligations AS (
       SELECT excluded_endpoints FROM content_recovery_scope_obligations WHERE scope_key=$1
       UNION ALL SELECT excluded_endpoints FROM content_recovery_group_commits WHERE scope_key=$1 AND step='external'
    ) SELECT DISTINCT to_jsonb(b.leaf_index) AS payload FROM obligations o CROSS JOIN LATERAL jsonb_array_elements(o.excluded_endpoints) old
    JOIN mls_endpoint_current_bindings b ON b.actor_id=old->'actor_id' AND b.binding->>'authorization_event_id'=old->>'authorization_event_id'
    WHERE b.scope_key=$1 AND b.current_event_ref=$2")
    .bind::<Text,_>(key).bind::<Text,_>(head.as_str()).get_results::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let mut wanted = rows
        .into_iter()
        .map(|r| serde_json::from_value(r.payload).map_err(PersistenceError::database))
        .collect::<PersistenceResult<std::collections::BTreeSet<u32>>>()?;
    // Native census obligations already exist before prepared. Their complete
    // authorization chain remains private at this Station.
    let active=sql_query("SELECT DISTINCT jsonb_build_array(b.leaf_index,b.binding,e.replacement) AS payload
        FROM mls_endpoint_current_bindings b JOIN mls_group_current_states g USING(scope_key)
        JOIN content_recovery_episodes e ON e.actor_id=b.actor_id
        JOIN content_recovery_census_sources s ON s.authorization_event_ref=e.authorization_event_ref
           AND s.effective_scope=g.value->'effective_scope'
        WHERE b.scope_key=$1 AND b.current_event_ref=$2 AND e.security_completed_at IS NULL")
        .bind::<Text,_>(key).bind::<Text,_>(head.as_str()).get_results::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    for row in active {
        let (index, old, replacement): (u32, ContentEndpoint, ContentEndpoint) =
            serde_json::from_value(row.payload).map_err(|_| {
                PersistenceError::Conflict("revision_unavailable: missing native admission".into())
            })?;
        if replaced(conn, &old, &replacement, &[]).await? {
            wanted.insert(index);
        }
    }
    wanted.extend(managed_exclusions(conn, key, head).await?);
    Ok(wanted)
}

/// Each row belongs to a winning recovery for this scope. Current endpoint
/// bindings may be replaced at every Commit; the excluded authorization cannot be.
pub(crate) async fn guard_transition(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    welcomes: &[coland_storage::VerifiedMlsWelcome],
    installation: &MlsStateInstallation,
) -> PersistenceResult<()> {
    if event.kind != EventKind::MlsCommit {
        return Ok(());
    }
    let scope = crate::mls_group_current_states::scope_key(&event.scope_ref)?;
    let terminal = sql_query(
        "SELECT to_jsonb(EXISTS(SELECT 1 FROM content_recovery_scope_obligations
        WHERE scope_key=$1 AND retirement_proof->>'state'='terminated')) AS payload",
    )
    .bind::<Text, _>(&scope)
    .get_result::<JsonPayloadRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if terminal.payload == true {
        return Err(PersistenceError::Conflict(
            "failed_precondition: the original MLS group is permanently terminated".into(),
        ));
    }
    // A local census is already a durable authorization fence before any
    // External Commit. A previously issued package cannot reopen its old key.
    for welcome in welcomes {
        if let Some(source) = &welcome.claim_source {
            require_unfenced_claim(conn, &source.claim_attestation).await?;
        }
        let actors = sql_query(
            "SELECT e.replacement AS payload FROM content_recovery_episodes e
            WHERE e.actor_id=$1 AND EXISTS(SELECT 1 FROM content_recovery_census_sources s
            WHERE s.authorization_event_ref=e.authorization_event_ref AND s.effective_scope=$2)",
        )
        .bind::<Jsonb, _>(serde_json::json!(welcome.delivery.recipient_actor_id))
        .bind::<Jsonb, _>(serde_json::json!(event.scope_ref))
        .get_results::<JsonPayloadRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        for row in actors {
            let replacement: ContentEndpoint =
                serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
            let claim = &welcome
                .claim_source
                .as_ref()
                .ok_or_else(|| {
                    PersistenceError::Conflict(
                        "revision_unavailable: missing local source of endpoint admission".into(),
                    )
                })?
                .claim_attestation;
            let endpoint = ContentEndpoint {
                actor_id: claim.actor_id.clone(),
                endpoint: claim.endpoint.clone(),
                authorization_event_ref: claim.authorization_event_ref.clone(),
                signature_key_base64url: claim.leaf_signature_key_base64url.to_string(),
            };
            if endpoint.actor_id != welcome.delivery.recipient_actor_id
                || replaced(conn, &endpoint, &replacement, &[]).await?
            {
                return Err(PersistenceError::Conflict(
                    "failed_precondition: superseded endpoint admission".into(),
                ));
            }
        }
    }
    let rows = sql_query(
        "SELECT excluded_endpoints AS payload FROM content_recovery_group_commits
         WHERE scope_key=$1 AND step='external' AND excluded_endpoints <> '[]'::jsonb
         UNION ALL SELECT excluded_endpoints AS payload FROM content_recovery_scope_obligations
         WHERE scope_key=$1",
    )
    .bind::<Text, _>(&scope)
    .get_results::<JsonPayloadRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if rows.is_empty() {
        return Ok(());
    }
    let base = crate::mls_group_current_states::locked_group(conn, &scope)
        .await?
        .ok_or_else(|| {
            PersistenceError::Conflict(
                "temporarily_unavailable: missing recovery group base".into(),
            )
        })?;
    let group_id = event
        .scope_ref
        .canonical_mls_group_id()
        .map_err(PersistenceError::database)?;
    let previous = arkret_mls::MlsPublicGroupTracker::restore(
        &base.public_state,
        group_id.as_str(),
        base.value.epoch,
    )
    .and_then(|tree| tree.leaves())
    .map_err(PersistenceError::database)?;
    let next = arkret_mls::MlsPublicGroupTracker::restore(
        &installation.public_state,
        group_id.as_str(),
        installation.epoch,
    )
    .and_then(|tree| tree.leaves())
    .map_err(PersistenceError::database)?;
    for row in rows {
        let excluded: Vec<ContentEndpoint> =
            serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
        for old in excluded {
            // An External Commit deliberately retains the old leaf until a Remove.
            // A new leaf, an Update or an inline Add cannot install its old signing key again.
            let reintroduced = next.iter().any(|l| {
                l.signature_key.as_str() == old.signature_key_base64url
                    && (!previous.contains(l)
                        || installation.consumed_proposals.iter().any(|p| {
                            p.proposal_type == 1
                                && p.target_after
                                    .as_ref()
                                    .is_some_and(|added| added.leaf_index == l.leaf_index)
                        }))
            });
            if reintroduced {
                return Err(PersistenceError::Conflict(
                    "failed_precondition: excluded recovery leaf signing key".into(),
                ));
            }
            for welcome in welcomes {
                if welcome.delivery.recipient_actor_id != old.actor_id
                    || welcome.delivery.recipient_endpoint != old.endpoint
                {
                    continue;
                }
                // The governor holds the authority attached to the consumed Add, including
                // when the package and its private delivery ledger live at another Station.
                let authority = welcome.claim_source.as_ref().ok_or_else(|| {
                    PersistenceError::Conflict(
                        "revision_unavailable: missing authority for fenced endpoint admission"
                            .into(),
                    )
                })?;
                let attestation = &authority.claim_attestation;
                if attestation.actor_id != old.actor_id
                    || attestation.endpoint != old.endpoint
                    || attestation.claim_id != welcome.delivery.keypackage_claim_ref
                    || attestation.authorization_event_ref == old.authorization_event_ref
                {
                    return Err(PersistenceError::Conflict(
                        "failed_precondition: excluded recovery endpoint authorization".into(),
                    ));
                }
                let Some(claim) = &welcome.claim else {
                    continue;
                };
                let outcome = sql_query("SELECT outcome AS payload FROM peer_keypackage_claims
                    WHERE source_id=$1 AND claim_request_id=$2 AND request_digest=$3 AND outcome IS NOT NULL")
                    .bind::<Text,_>(&claim.source_id).bind::<Text,_>(&claim.claim_request_id).bind::<Text,_>(&claim.request_digest)
                    .get_result::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
                let outcome: arkret_models_crypto::KeyPackagesClaimResponseBody =
                    serde_json::from_value(outcome.payload).map_err(PersistenceError::database)?;
                let fresh = outcome
                    .claims
                    .iter()
                    .find(|c| {
                        c.claim_id == welcome.delivery.keypackage_claim_ref.as_str()
                            && c.actor_id == old.actor_id
                    })
                    .and_then(|c| c.device_authorize_event_id.as_ref());
                if fresh.is_none_or(|auth| auth == &old.authorization_event_ref) {
                    return Err(PersistenceError::Conflict(
                        "failed_precondition: excluded recovery endpoint authorization".into(),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// The caller has installed every occupied leaf of the verified RFC tree under
/// the locked scope. A subsequent ordinary Remove can finish the same exclusion.
pub(crate) async fn record_isolation(
    conn: &mut AsyncPgConnection,
    key: &str,
) -> PersistenceResult<()> {
    let rows=sql_query("SELECT convert_from(recovery_source,'UTF8')::jsonb AS payload FROM content_recovery_group_commits
       WHERE scope_key=$1 AND step='external' AND isolation_commit_id IS NULL FOR UPDATE")
       .bind::<Text,_>(key).get_results::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    for row in rows {
        let source: arkret_models_kernel::content_history::ContentRecoverySource =
            serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
        let a = &source.attestation;
        if !super::recovery_scope_cleanup::governor::scope_admissions_closed(
            conn,
            &a.effective_scope,
            &a.replacement.actor_id,
            key,
        )
        .await?
        {
            continue;
        }
        sql_query(
        "UPDATE content_recovery_group_commits x SET isolation_commit_id=c.commit_id
         FROM mls_group_current_states g
         JOIN canonical_events e ON e.envelope->>'event_id'=g.value->>'current_mls_commit_event_id'
             AND e.kind='ak.mls.commit' AND e.state='committed'
         JOIN stream_commits c ON c.event_pk=e.pk AND c.stream_ref=g.value->'effective_scope'
         WHERE g.scope_key=$1 AND x.scope_key=g.scope_key AND x.step='external' AND x.isolation_commit_id IS NULL AND x.authorization_event_ref=$2
           AND NOT EXISTS (
               SELECT 1 FROM jsonb_array_elements(x.excluded_endpoints) old_endpoint
               JOIN mls_endpoint_current_bindings b ON b.scope_key=$1 AND
                   (b.leaf_signature_key=old_endpoint->>'signature_key_base64url' OR
                    (b.actor_id=old_endpoint->'actor_id' AND
                     (b.binding IS NULL OR b.binding->>'authorization_event_id'=old_endpoint->>'authorization_event_id')))
           )",
    )
    .bind::<Text,_>(key)
    .bind::<Text,_>(a.replacement.authorization_event_ref.as_str())
    .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    }
    Ok(())
}

// A claim-only endpoint has no RFC leaf, yet the same signed fence applies.
pub(crate) async fn require_unfenced_claim(
    conn: &mut AsyncPgConnection,
    proof: &arkret_wire::KeyPackageClaimAttestation,
) -> PersistenceResult<()> {
    use serde_json::json;
    let row = sql_query(
        "SELECT to_jsonb(EXISTS(SELECT 1 FROM content_recovery_cleanup_intents i
        JOIN content_recovery_scope_obligations o ON o.intent_id=i.id
        WHERE i.custodian='governor' AND i.actor_id=$1 AND i.effective_scope=$2
        AND i.superseded_endpoints @> $3)) AS payload",
    )
    .bind::<Jsonb, _>(json!(proof.actor_id))
    .bind::<Jsonb, _>(json!(proof.intended_scope))
    .bind::<Jsonb, _>(
        json!([{"endpoint":proof.endpoint,"authorization_event_id":proof.authorization_event_ref}]),
    )
    .get_result::<JsonPayloadRow>(conn)
    .await
    .map_err(PersistenceError::database)?;
    if row.payload != false {
        return Err(PersistenceError::Conflict(
            "failed_precondition: superseded endpoint authorization".into(),
        ));
    }
    Ok(())
}

pub(crate) async fn guard_allocation(
    conn: &mut AsyncPgConnection,
    ledger: &coland_storage::PeerKeyPackageClaimLedgerRecord,
) -> PersistenceResult<()> {
    if let Some(outcome) = &ledger.outcome {
        let batch: arkret_models_crypto::KeyPackagesClaimResponseBody =
            serde_json::from_value(outcome.clone()).map_err(PersistenceError::database)?;
        for claim in &batch.claims {
            require_unfenced_claim(conn, &claim.claim_attestation).await?;
        }
    }
    Ok(())
}
