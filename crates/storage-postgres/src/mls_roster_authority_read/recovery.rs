//! Recover leaf provenance from the winning External, never from a Member cleanup.
use std::collections::BTreeMap;

use arkret_event_draft::EventPayloadExt as _;
use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact;
use arkret_models_kernel::content_history::ContentRecoverySource;
use diesel::sql_types::Nullable;

use super::*;

#[derive(QueryableByName)]
struct Winner {
    #[diesel(sql_type = Text)]
    reference: String,
    #[diesel(sql_type = Nullable<Text>)]
    step: Option<String>,
    #[diesel(sql_type = Nullable<Binary>)]
    recovery_source: Option<Vec<u8>>,
    #[diesel(sql_type = Nullable<Binary>)]
    producer_signer_fact: Option<Vec<u8>>,
}

fn original<T: serde::de::DeserializeOwned + serde::Serialize>(bytes: Option<&[u8]>) -> Option<T> {
    let bytes = bytes?;
    let value = serde_json::from_slice(bytes).ok()?;
    (arkret_canonical::canonical_json_bytes(&value)
        .ok()?
        .as_slice()
        == bytes)
        .then_some(value)
}

pub(super) async fn merge(
    conn: &mut AsyncPgConnection,
    request: &MlsRosterAuthorityReadRequestBody,
    scope_key: &str,
    target: &arkret_wire::StreamCommit,
    records: &mut Vec<MlsRosterRecord>,
    service_resolutions: &mut BTreeMap<
        String,
        arkret_models_identity::AuthenticatedServiceResolution,
    >,
) -> PersistenceResult<bool> {
    // Start with accepted Events, so a missing provenance row cannot silently
    // turn a recovery into an ordinary Commit with no roster entry.
    let winners = sql_query(
        "SELECT COALESCE(r.event_ref,e.envelope->>'event_id') AS reference,
             CASE WHEN r.event_ref=e.envelope->>'event_id'
                 AND r.authorization_event_ref=e.envelope#>>'{payload,recovery_binding,replacement,authorization_event_id}' THEN r.step END AS step,
             r.recovery_source,r.producer_signer_fact
         FROM stream_commits c LEFT JOIN canonical_events e ON e.pk=c.event_pk
         LEFT JOIN content_recovery_group_commits r ON r.commit_id=c.commit_id AND r.scope_key=$2
         WHERE c.stream_ref=$1 AND c.stream_position<=$3 AND
             (r.event_ref IS NOT NULL OR (e.kind='ak.mls.commit' AND e.envelope->'payload' ? 'recovery_binding'))
         ORDER BY c.stream_position",
    )
    .bind::<Jsonb, _>(serde_json::json!(target.stream_ref))
    .bind::<Text, _>(scope_key)
    .bind::<BigInt, _>(i64::try_from(target.stream_position).map_err(PersistenceError::database)?)
    .load::<Winner>(&mut *conn).await.map_err(PersistenceError::database)?;
    let mut externals = BTreeMap::new();
    for winner in winners {
        let Ok(id) = EventId::new(winner.reference) else {
            return Ok(false);
        };
        let Some((event, commit)) = accepted(conn, &id).await? else {
            return Ok(false);
        };
        let Ok(mls) = event.as_mls_commit() else {
            return Ok(false);
        };
        let Some(binding) = mls.recovery_binding() else {
            return Ok(false);
        };
        if event.event_id != id
            || event.scope_ref != request.effective_scope
            || commit.event_ref != id
            || commit.stream_ref != target.stream_ref
            || mls.mls_group_id().ok().as_ref()
                != Some(
                    &request
                        .effective_scope
                        .canonical_mls_group_id()
                        .map_err(coland_storage::PersistenceError::wire_validation)?,
                )
            || mls.next_epoch() > request.target_epoch
        {
            return Ok(false);
        }
        match winner.step.as_deref() {
            Some("remove")
                if externals.get(&binding.replacement.authorization_event_ref)
                    == Some(mls.base_group_state_ref()) =>
            {
                continue;
            }
            Some("external") => {}
            _ => return Ok(false),
        }
        let Some((base, covering_base)) = accepted(conn, mls.base_group_state_ref()).await? else {
            return Ok(false);
        };
        if base.event_id != *mls.base_group_state_ref()
            || covering_base.event_ref != base.event_id
            || covering_base.stream_ref != commit.stream_ref
            || covering_base.stream_position >= commit.stream_position
            || base.scope_ref != event.scope_ref
            || base
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                != event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
        {
            return Ok(false);
        }
        let (info, tree) = match base.kind {
            EventKind::MlsGenesis
                if base.event_id == request.genesis_event_ref && mls.base_epoch() == 0 =>
            {
                let Ok(p) = base.as_mls_genesis() else {
                    return Ok(false);
                };
                (p.group_info_ref, p.ratchet_tree_ref)
            }
            EventKind::MlsCommit => {
                let Ok(p) = base.as_mls_commit() else {
                    return Ok(false);
                };
                if p.next_epoch() != mls.base_epoch()
                    || p.mls_group_id().ok().as_ref()
                        != Some(
                            &request
                                .effective_scope
                                .canonical_mls_group_id()
                                .map_err(coland_storage::PersistenceError::wire_validation)?,
                        )
                {
                    return Ok(false);
                }
                (p.group_info_ref().clone(), p.ratchet_tree_ref().clone())
            }
            _ => return Ok(false),
        };
        let Some(source) = original::<ContentRecoverySource>(winner.recovery_source.as_deref())
        else {
            return Ok(false);
        };
        let Some(fact) =
            original::<HistoricalProducerSignerFact>(winner.producer_signer_fact.as_deref())
        else {
            return Ok(false);
        };
        if externals
            .insert(binding.replacement.authorization_event_ref.clone(), id)
            .is_some()
        {
            return Ok(false);
        }
        let origin_resolution_digest =
            arkret_models_kernel::mls_roster_authority::resolution_digest(
                &source.origin_resolution,
            )
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        service_resolutions
            .entry(origin_resolution_digest.as_str().to_owned())
            .or_insert(source.origin_resolution);
        let record = MlsRosterRecord::Recovery {
            commit_event: event,
            covering_commit: commit,
            producer_signer_fact: fact,
            recovery_source: arkret_models_kernel::mls_roster_authority::MlsRosterRecoverySource {
                attestation: source.attestation,
                origin_resolution_digest,
            },
            base_group_info_ref: info,
            base_ratchet_tree_ref: tree,
        };
        if record.validate_shape().is_err() {
            return Ok(false);
        }
        records.push(record);
    }
    if !externals.is_empty() {
        records.sort_by_key(|record| match record {
            MlsRosterRecord::Genesis { .. } => (0, 0),
            MlsRosterRecord::Add {
                commit_stream_position,
                consumed_proposal_ordinal,
                ..
            } => (*commit_stream_position, *consumed_proposal_ordinal),
            MlsRosterRecord::Recovery {
                covering_commit, ..
            } => (covering_commit.stream_position, 0),
        });
    }
    Ok(true)
}
