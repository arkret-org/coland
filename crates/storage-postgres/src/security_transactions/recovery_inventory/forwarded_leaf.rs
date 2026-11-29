//! Reconcile a home Device admitted to a remote Realm by recovery External Commit.
use arkret_event_draft::EventPayloadExt as _;

use super::*;

pub(super) async fn resolve(
    conn: &mut AsyncPgConnection,
    cut: &CommittedEventRef,
    scope: &ScopeRef,
    genesis: &EventId,
    leaf: &arkret_mls::MlsPublicEndpointLeaf,
) -> PersistenceResult<Option<ContentEndpoint>> {
    // Only forwards already frozen at the new native recovery cut can contribute.
    // The private original distinguishes External from its later Remove.
    let rows = sql_query(
        "SELECT jsonb_build_object('event',ev.envelope->'event_id','cut',p.pcr_cut,'blob',p.inventory_blob_ref) AS payload
         FROM authority_forward_attempts f JOIN canonical_events ev ON ev.pk=f.event_pk
         JOIN content_recovery_episodes p ON p.authorization_event_ref=f.recovery_source_json#>>'{attestation,replacement,authorization_event_ref}'
         WHERE ev.scope_ref=$2 AND ev.state='committed' AND p.actor_id=$3 AND p.state='prepared'
         AND p.replacement=f.recovery_source_json#>'{attestation,replacement}'
         AND p.replacement->>'signature_key_base64url'=$4
         AND EXISTS(SELECT 1 FROM content_recovery_census_sources s
             WHERE s.authorization_event_ref=$1 AND s.source_kind='outgoing_event'
             AND s.effective_scope=ev.scope_ref AND s.source->>'event_ref'=ev.envelope->>'event_id')",
    )
    .bind::<Text, _>(cut.event_id.as_str())
    .bind::<Jsonb, _>(json!(scope))
    .bind::<Jsonb, _>(json!(leaf.actor_id))
    .bind::<Text, _>(leaf.signature_key.as_str())
    .get_results::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let mut admission = None;
    for row in rows {
        let id = serde_json::from_value(row.payload["event"].clone()).map_err(invalid)?;
        let prior: CommittedEventRef =
            serde_json::from_value(row.payload["cut"].clone()).map_err(invalid)?;
        let reference: BlobRef =
            serde_json::from_value(row.payload["blob"].clone()).map_err(invalid)?;
        let (event, winner) = original_in_scope(conn, &id, scope).await?;
        let payload = event.as_mls_commit().map_err(invalid)?;
        let binding = payload
            .recovery_binding()
            .ok_or_else(|| invalid("forward original has no recovery binding"))?;
        if prior.stream_ref != cut.stream_ref
            || prior.stream_position >= cut.stream_position
            || binding.authorization_event_ref != prior.event_id
            || binding.replacement.actor_id != leaf.actor_id
            || binding.replacement.signature_key_base64url != leaf.signature_key.as_str()
        {
            return Err(invalid(
                "forwarded recovery original differs from the earlier Device",
            ));
        }
        let document = sql_query(DOCUMENT)
            .bind::<Text, _>(prior.event_id.as_str())
            .bind::<Text, _>(reference.as_str())
            .get_result::<Document>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
        let Some(document) = document else {
            return Ok(None);
        };
        let inventory =
            document.verified(&binding.replacement, &prior, &prior.event_id, &reference)?;
        if document.inventory_digest != binding.inventory_digest.as_str() {
            return Err(invalid(
                "forwarded recovery digest differs from its private original",
            ));
        }
        if !inventory.entries.iter().any(|item| {
            &item.effective_scope == scope
                && &item.genesis_event_ref == genesis
                && item.base_group_state_ref == binding.base_group_state_ref
                && item.epoch == binding.expected_epoch
        }) {
            continue;
        }
        super::super::personal_rekey::forwarded_winner(conn, &event, &winner).await?;
        if admission.replace(binding.replacement.clone()).is_some() {
            return Err(invalid(
                "multiple External admissions for one recovery leaf",
            ));
        }
    }
    Ok(admission)
}
