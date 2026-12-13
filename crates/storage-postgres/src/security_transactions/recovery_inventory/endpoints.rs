//! The private endpoint manifest is frozen at preparation, separately from I.
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_crypto::ContentSupersededEndpoint as Instance;

use super::*;

pub(in super::super) async fn frozen_endpoints(
    conn: &mut AsyncPgConnection,
    replacement: &ContentEndpoint,
    entry: &ContentRecoveryInventoryEntry,
) -> PersistenceResult<Vec<Instance>> {
    let row = sql_query(
        "SELECT superseded_endpoints AS payload FROM content_recovery_endpoint_sets
        WHERE authorization_event_ref=$1 AND effective_scope=$2 AND genesis_event_ref=$3 FOR SHARE",
    )
    .bind::<Text, _>(replacement.authorization_event_ref.as_str())
    .bind::<Jsonb, _>(json!(entry.effective_scope))
    .bind::<Text, _>(entry.genesis_event_ref.as_str())
    .get_result::<JsonPayloadRow>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(|| invalid("missing frozen replacement set"))?;
    serde_json::from_value(row.payload).map_err(invalid)
}

pub(super) async fn collect(
    conn: &mut AsyncPgConnection,
    replacement: &ContentEndpoint,
    cut: &CommittedEventRef,
    entry: &ContentRecoveryInventoryEntry,
) -> PersistenceResult<Option<Vec<Instance>>> {
    let actor = &replacement.actor_id;
    let scope = &entry.effective_scope;
    let genesis = &entry.genesis_event_ref;
    let realm = cut
        .stream_ref
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    let mut candidates = BTreeMap::<EventId, Option<EndpointId>>::new();
    let mut proven_keys = BTreeSet::new();
    // Resolve only sources pinned at the PCR cut. A later admission on a new
    // generation must never broaden an earlier replacement.
    let rows=sql_query(format!("{EPISODES}
        SELECT jsonb_build_object('kind',s.source_kind,'source',s.source,
            'binding',h.binding,'origin',COALESCE(d.authorization_event_id,
                a.evidence_json#>>'{{agent_authority_state_evidence,state,key_authorization_event,event_id}}',
                e.envelope->>'event_id')) AS payload
        FROM episodes x JOIN content_recovery_census_sources s ON s.authorization_event_ref=x.id
        LEFT JOIN content_endpoint_admission_history h ON h.admission_key=s.source->>'admission_key'
            AND h.effective_scope=s.effective_scope AND h.genesis_event_ref=$3
        LEFT JOIN account_device_signer_evidence d ON d.evidence_ref=s.source->>'evidence_ref'
        LEFT JOIN agent_origin_forward_evidence a ON a.evidence_ref=s.source->>'evidence_ref'
            AND a.event_id=s.source->>'event_ref'
        LEFT JOIN ordinary_keypackage_claim_sources o ON o.source_id=s.source->>'source_id'
            AND o.claim_request_id=s.source->>'claim_request_id' AND o.request_digest=s.source->>'request_digest'
        LEFT JOIN canonical_events e ON e.pk=o.authorization_event_pk
        WHERE s.effective_scope=$2"))
        .bind::<Text,_>(replacement.authorization_event_ref.as_str()).bind::<Jsonb,_>(json!(scope))
        .bind::<Text,_>(genesis.as_str()).get_results::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    for row in rows {
        let source = &row.payload["source"];
        let kind = field(&row.payload, "kind")?;
        if kind == "admission" {
            if source["genesis_event_ref"] != json!(genesis) {
                continue;
            }
            let binding: ContentEndpoint =
                serde_json::from_value(row.payload["binding"].clone()).map_err(invalid)?;
            if &binding.actor_id != actor {
                return Err(invalid("foreign admission"));
            }
            proven_keys.insert(binding.signature_key_base64url);
            add(
                &mut candidates,
                binding.authorization_event_ref,
                binding.endpoint,
            )?;
        } else {
            if kind == "incoming_claim" {
                let Some(batch) = verified_allocation(conn, scope, source).await? else {
                    return Ok(None);
                };
                for claim in batch.claims {
                    let proof = claim.claim_attestation;
                    if &proof.actor_id != actor || proof.intended_scope != *scope {
                        return Err(invalid("foreign allocation"));
                    }
                    proven_keys.insert(proof.leaf_signature_key_base64url.as_str().to_owned());
                    add(
                        &mut candidates,
                        proof.authorization_event_ref,
                        proof.endpoint,
                    )?;
                }
            } else if matches!(kind, "outgoing_event" | "outgoing_claim") {
                let id = serde_json::from_value(row.payload["origin"].clone()).map_err(invalid)?;
                candidates.entry(id).or_default();
            } else {
                return Err(invalid("unknown source in replacement set"));
            }
        }
    }
    // A consumed Add can already have left the tree. Scope membership
    // alone does not prove that its particular leaf was accounted for.
    let consumed = sql_query(
        "SELECT DISTINCT to_jsonb(target_after_signature_key) AS payload
        FROM mls_consumed_proposal_provenance WHERE proposal_type=1 AND scope_key=$1
        AND target_after_actor_id=$2",
    )
    .bind::<Text, _>(crate::mls_group_current_states::scope_key(scope)?)
    .bind::<Jsonb, _>(json!(actor))
    .get_results::<JsonPayloadRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if consumed.iter().any(|row| {
        row.payload
            .as_str()
            .is_none_or(|key| !proven_keys.contains(key))
    }) {
        return Ok(None);
    }
    // Both settled and unsettled older recovery grants count. The independent
    // predecessor list only covers unfinished obligations.
    let prior=sql_query("SELECT p.replacement AS payload FROM content_recovery_episodes p
        WHERE p.actor_id=$1 AND p.pcr_cut->'stream_ref'=$2 AND (p.pcr_cut->>'stream_position')::bigint<$3
        AND (EXISTS(SELECT 1 FROM content_recovery_endpoint_sets f WHERE f.authorization_event_ref=p.authorization_event_ref AND f.effective_scope=$4 AND f.genesis_event_ref=$5)
          OR EXISTS(SELECT 1 FROM content_recovery_cleanup_intents i WHERE i.custodian='origin' AND i.authorization_event_ref=p.authorization_event_ref AND i.effective_scope=$4 AND i.genesis_event_ref=$5))")
        .bind::<Jsonb,_>(json!(actor)).bind::<Jsonb,_>(json!(cut.stream_ref)).bind::<BigInt,_>(i64::try_from(cut.stream_position).map_err(invalid)?)
        .bind::<Jsonb,_>(json!(scope)).bind::<Text,_>(genesis.as_str()).get_results::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    for row in prior {
        let old: ContentEndpoint = serde_json::from_value(row.payload).map_err(invalid)?;
        add(&mut candidates, old.authorization_event_ref, old.endpoint)?;
    }
    for id in census::predecessors_at(conn, replacement, cut, entry).await? {
        candidates.entry(id).or_default();
    }
    let mut sorted = BTreeMap::new();
    for (id, expected) in candidates {
        let (event, commit) =
            super::super::content_recovery_source::original(conn, &id, realm).await?;
        if event.actor_id != *actor
            || commit.stream_ref != cut.stream_ref
            || commit.stream_position > cut.stream_position
        {
            return Err(invalid("authorization outside the frozen PCR"));
        }
        let endpoint = match &replacement.endpoint {
            EndpointId::Device { .. } => {
                let payload = event.as_device_authorize().map_err(invalid)?;
                arkret_signatures::verify_device_authorize_possession(
                    &payload,
                    actor
                        .as_account_id()
                        .ok_or_else(|| invalid("missing account"))?,
                )
                .map_err(invalid)?;
                EndpointId::Device {
                    device_id: payload.device_id,
                }
            }
            EndpointId::AgentRuntime { .. } => {
                if super::super::agent_recovery_episode::receipt(conn, &event)
                    .await?
                    .as_deref()
                    != Some("active")
                {
                    return Ok(None);
                }
                super::super::agent_recovery_episode::endpoint(&event)?
                    .0
                    .endpoint
            }
        };
        if expected.is_some_and(|e| e != endpoint) {
            return Err(invalid("endpoint differs from its original grant"));
        }
        if super::super::rekey_exclusions::replaced_authorization(conn, &id, replacement).await? {
            let item = Instance {
                endpoint,
                authorization_event_ref: id,
            };
            sorted.insert(
                arkret_canonical::canonical_json_bytes(&item).map_err(invalid)?,
                item,
            );
        }
    }
    Ok(Some(sorted.into_values().collect()))
}

fn add(
    candidates: &mut BTreeMap<EventId, Option<EndpointId>>,
    id: EventId,
    endpoint: EndpointId,
) -> PersistenceResult<()> {
    if candidates
        .insert(id, Some(endpoint.clone()))
        .flatten()
        .is_some_and(|old| old != endpoint)
    {
        return Err(invalid("inconsistent endpoint for authorization"));
    }
    Ok(())
}
