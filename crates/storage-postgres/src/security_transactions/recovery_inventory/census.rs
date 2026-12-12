//! Exact group identities from the frozen census and reconciled native sources.
use super::*;

// An older inventory proves which exact groups must still be accounted for.
// Its epoch and leaf list belonged to that cut and cannot supply the new base.
enum PriorGroups {
    Prepared(BTreeSet<Vec<u8>>),
    Pending(ContentEndpoint),
}

async fn predecessor_groups(
    conn: &mut AsyncPgConnection,
    subject: &ContentEndpoint,
    parent_cut: &CommittedEventRef,
    source: &Value,
) -> PersistenceResult<Option<PriorGroups>> {
    let endpoint: ContentEndpoint =
        serde_json::from_value(source["replacement"].clone()).map_err(invalid)?;
    let cut: CommittedEventRef =
        serde_json::from_value(source["pcr_cut"].clone()).map_err(invalid)?;
    let id = &endpoint.authorization_event_ref;
    if endpoint.actor_id != subject.actor_id
        || source["authorization_event_ref"] != json!(id)
        || cut.event_id != *id
        || cut.stream_ref != parent_cut.stream_ref
        || cut.stream_position >= parent_cut.stream_position
    {
        return Err(invalid("invalid frozen predecessor identity or ordering"));
    }
    let row = sql_query("SELECT jsonb_build_object('state',state,'blob',inventory_blob_ref) AS payload
        FROM content_recovery_episodes WHERE authorization_event_ref=$1 AND actor_id=$2 AND replacement=$3 AND pcr_cut=$4 FOR SHARE")
        .bind::<Text,_>(id.as_str()).bind::<Jsonb,_>(json!(subject.actor_id))
        .bind::<Jsonb,_>(&source["replacement"]).bind::<Jsonb,_>(&source["pcr_cut"])
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(None) };
    super::super::recovery_predecessor::verify(conn, &endpoint, &cut, parent_cut).await?;
    if row.payload["state"] == "pending" {
        // Its frozen sources are reconciled by the same recursive traversal.
        return Ok(Some(PriorGroups::Pending(endpoint)));
    }
    let reference: BlobRef =
        serde_json::from_value(row.payload["blob"].clone()).map_err(invalid)?;
    let document = sql_query(format!("{DOCUMENT} SKIP LOCKED"))
        .bind::<Text, _>(id.as_str())
        .bind::<Text, _>(reference.as_str())
        .get_result::<Document>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
    let Some(document) = document else {
        return Ok(None);
    };
    let mut required = BTreeSet::new();
    for entry in document.verified(&endpoint, &cut, id, &reference)?.entries {
        required.insert(group_key(&entry.effective_scope, &entry.genesis_event_ref)?);
    }
    Ok(Some(PriorGroups::Prepared(required)))
}

pub(super) async fn groups(
    conn: &mut AsyncPgConnection,
    replacement: &ContentEndpoint,
) -> PersistenceResult<Option<BTreeMap<Vec<u8>, (ScopeRef, EventId)>>> {
    let authorization = &replacement.authorization_event_ref;
    // All prior unfinished cuts contribute obligations, even when today's tree is empty.
    let sources=sql_query(format!("{EPISODES} SELECT jsonb_build_object('kind',s.source_kind,'scope',s.effective_scope,'source',s.source,'parent_cut',p.pcr_cut) AS payload
        FROM episodes e JOIN content_recovery_episodes p ON p.authorization_event_ref=e.id
        JOIN content_recovery_census_sources s ON s.authorization_event_ref=e.id"))
        .bind::<Text,_>(authorization.as_str()).get_results::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let mut required = BTreeSet::new();
    let mut groups = BTreeMap::new();
    let mut intents = Vec::new();
    for row in sources {
        if row.payload["kind"] == "predecessor" {
            let parent =
                serde_json::from_value(row.payload["parent_cut"].clone()).map_err(invalid)?;
            match predecessor_groups(conn, replacement, &parent, &row.payload["source"]).await? {
                Some(PriorGroups::Prepared(keys)) => required.extend(keys),
                Some(PriorGroups::Pending(_)) => {}
                None => return Ok(None),
            }
            continue;
        }
        let scope: ScopeRef =
            serde_json::from_value(row.payload["scope"].clone()).map_err(invalid)?;
        if matches!(scope, ScopeRef::Call { .. }) {
            continue;
        }
        let source = &row.payload["source"];
        match row.payload["kind"].as_str() {
            Some("admission") => {
                let genesis: EventId =
                    serde_json::from_value(source["genesis_event_ref"].clone()).map_err(invalid)?;
                super::super::recovery_census_cut::verify_admission(
                    conn,
                    &replacement.actor_id,
                    &scope,
                    &genesis,
                    source,
                )
                .await?;
                let key = group_key(&scope, &genesis)?;
                groups.insert(key, (scope, genesis));
            }
            Some("outgoing_event") => {
                let event: EventId =
                    serde_json::from_value(source["event_ref"].clone()).map_err(invalid)?;
                // Only the durable, non-retryable decision for this exact
                // frozen submission discharges a forward without admission.
                let refused=sql_query("SELECT f.terminal_outcome_json AS payload FROM canonical_events e JOIN authority_forward_attempts f ON f.event_pk=e.pk JOIN (SELECT forward_event_pk AS event_pk,evidence_ref FROM account_device_signer_evidence UNION ALL SELECT event_pk,evidence_ref FROM agent_origin_forward_evidence) s ON s.event_pk=e.pk WHERE s.evidence_ref=$1 AND e.envelope->>'event_id'=$2 AND e.scope_ref=$3 AND (f.original_submission_json->'event'=e.envelope OR f.original_submission_json->'commit_event'=e.envelope) AND f.terminal_outcome_json->>'status'='rejected' AND NOT EXISTS(SELECT 1 FROM stream_commits c WHERE c.event_pk=e.pk)")
                    .bind::<Text,_>(field(source,"evidence_ref")?).bind::<Text,_>(event.as_str()).bind::<Jsonb,_>(json!(scope))
                    .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
                if let Some(row) = refused {
                    let outcome: arkret_wire::AuthoritySubmitResponseBody =
                        serde_json::from_value(row.payload).map_err(invalid)?;
                    outcome.validate_shape().map_err(invalid)?;
                    continue;
                }
                intents.push(scope);
            }
            Some("outgoing_claim" | "incoming_claim") => {
                intents.push(scope);
            }
            _ => return Err(invalid("unknown frozen source")),
        }
    }
    // A claim or a still in-flight forward is itself a risk. Use the
    // group's durable genesis even if there is not yet a winning Add.
    for scope in intents {
        if groups.values().any(|(s, _)| *s == scope) {
            continue;
        }
        let rows = sql_query("SELECT DISTINCT genesis AS payload FROM (
             SELECT value->'genesis_event_ref' AS genesis FROM mls_group_current_states WHERE scope_key=$1
             UNION ALL SELECT e.envelope->'event_id' FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk
               WHERE e.kind='ak.mls.genesis' AND e.state='committed' AND e.scope_ref=$2 AND c.stream_ref=$2
             UNION ALL SELECT value->'genesis_event_ref' FROM replica_authorization_rows WHERE selector->>'kind'='mls_group' AND selector->'scope_ref'=$2
             UNION ALL SELECT to_jsonb(genesis_event_ref) FROM content_endpoint_admission_history WHERE effective_scope=$2 AND binding->'actor_id'=$3
             ) AS native")
            .bind::<Text,_>(crate::mls_group_current_states::scope_key(&scope)?)
            .bind::<Jsonb,_>(json!(scope)).bind::<Jsonb,_>(json!(replacement.actor_id))
            .get_results::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        let [row] = rows.as_slice() else {
            return Ok(None);
        };
        let genesis = serde_json::from_value::<EventId>(row.payload.clone()).map_err(invalid)?;
        groups.insert(group_key(&scope, &genesis)?, (scope, genesis));
    }
    if required.iter().any(|key| !groups.contains_key(key)) {
        return Ok(None);
    }
    Ok(Some(groups))
}

/// Freeze only obligations that existed in the replacement census. Later
/// completion does not rewrite this association on retries or new challenges.
pub(in super::super) async fn predecessors(
    conn: &mut AsyncPgConnection,
    episode: &arkret_models_crypto::ContentRecoveryPreparation,
    entry: &ContentRecoveryInventoryEntry,
) -> PersistenceResult<Vec<EventId>> {
    predecessors_at(conn, &episode.replacement, &episode.pcr_cut, entry).await
}

pub(in super::super) async fn predecessors_at(
    conn: &mut AsyncPgConnection,
    replacement: &ContentEndpoint,
    cut: &CommittedEventRef,
    entry: &ContentRecoveryInventoryEntry,
) -> PersistenceResult<Vec<EventId>> {
    let sources = sql_query(
        "SELECT source AS payload FROM content_recovery_census_sources
        WHERE authorization_event_ref=$1 AND source_kind='predecessor' FOR SHARE",
    )
    .bind::<Text, _>(replacement.authorization_event_ref.as_str())
    .get_results::<JsonPayloadRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let key = group_key(&entry.effective_scope, &entry.genesis_event_ref)?;
    let mut refs = Vec::new();
    for source in sources {
        let source = source.payload;
        let prior = predecessor_groups(conn, replacement, cut, &source)
            .await?
            .ok_or_else(|| invalid("missing frozen predecessor"))?;
        let associated = match prior {
            PriorGroups::Prepared(keys) => keys.contains(&key),
            PriorGroups::Pending(endpoint) => groups(conn, &endpoint)
                .await?
                .ok_or_else(|| invalid("pending predecessor has incomplete native census"))?
                .contains_key(&key),
        };
        if associated {
            refs.push(
                serde_json::from_value::<EventId>(source["authorization_event_ref"].clone())
                    .map_err(invalid)?,
            );
        }
    }
    refs.sort_by(|a, b| a.as_str().as_bytes().cmp(b.as_str().as_bytes()));
    Ok(refs)
}
