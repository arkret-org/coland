//! Pick runnable boundaries before applying the dispatch limit. Blocked
//! results never enter the worker. A committed result awaiting delivery does.
use super::*;

#[derive(QueryableByName)]
struct WorkRow {
    #[diesel(embed)]
    source: RecordRow,
    #[diesel(sql_type = Jsonb)]
    boundaries: serde_json::Value,
    #[diesel(sql_type = Jsonb)]
    boundary: serde_json::Value,
}

pub(in crate::account_status) async fn pending(
    pool: &PgPool,
    limit: u16,
) -> PersistenceResult<Vec<coland_storage::AccountErasureWork>> {
    let mut conn = crate::pg_db(pool);
    let rows=sql_query(
        r#"SELECT r.record, r.receipt, job.boundaries, to_jsonb(job.boundary) AS boundary
           FROM account_status_replica_records r
           LEFT JOIN idempotency_keys h
              ON h.actor_key = '{"kind":"service","service_id":' || (r.receipt->'receiver_id')::text || '}'
             AND h.operation=$2 AND h.idempotency_key=r.record_id || ':legal_holds'
           CROSS JOIN LATERAL (
               SELECT 'account_private_store'::text AS boundary, '["account_private_store"]'::jsonb AS boundaries
               WHERE h.idempotency_key IS NULL
               UNION ALL
               SELECT b.name, h.response_body->'boundaries'
               FROM jsonb_array_elements_text(h.response_body->'boundaries') b(name)
               WHERE h.response_status=200 AND h.response_body->'account_id'=r.account_id
                 AND h.response_body->'receiver_id'=r.receipt->'receiver_id'
                 AND h.response_body->>'record_id'=r.record_id
                 AND b.name IN ('search_index')
                 AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(h.response_body->'holds') hold
                                 WHERE hold->>'boundary'=b.name)
           ) job
           WHERE r.record->>'status' = 'erasure_pending'
                 AND (r.receipt->>'receiver_id' <> r.account_id->>'station_id'
                      OR EXISTS (SELECT 1 FROM erasure_home_seals s
                                 WHERE s.account_status_record_id=r.record_id))
                 AND NOT EXISTS (
                     SELECT 1 FROM idempotency_keys i
                     WHERE i.authenticated_actor = jsonb_build_object('kind','service','service_id',r.receipt->'receiver_id')
                       AND i.operation = $2
                       AND i.response_body#>>'{package,subject,kind}'='principal'
                       AND i.response_body#>'{package,trigger}'=jsonb_build_object('kind','account_status_record','account_status_record_id',r.record_id)
                       AND i.response_body#>>'{package,subject,subject_ref}'=r.account_id->>'principal_id'
                       AND i.response_body#>'{package,issuer_id}'=r.receipt->'receiver_id'
                       AND i.response_body#>>'{package,outcome}'='no_applicable_boundaries'
                       AND i.response_body->>'authorized_requester_id'=r.account_authority_id
                       AND i.idempotency_key='erasure-receipt:lookup:' || (r.receipt->>'receiver_id') || ':' || (i.response_body#>>'{package,receipt_id}')
                 )
                 AND NOT EXISTS (
                     SELECT 1 FROM idempotency_keys i
                     WHERE i.actor_key = '{"kind":"service","service_id":' || (r.receipt->'receiver_id')::text || '}'
                       AND i.operation = $2
                       AND i.idempotency_key = r.record_id || ':' || job.boundary || ':fanout_enqueued'
                       AND i.authenticated_actor = jsonb_build_object('kind','service','service_id',r.receipt->'receiver_id')
                       AND i.response_status=200
                       AND i.response_body->>'state'='fanout_enqueued'
                       AND i.response_body->>'storage_boundary'=job.boundary
                       AND i.response_body->'receiver_id'=r.receipt->'receiver_id'
                       AND i.response_body->>'account_authority_id'=r.account_authority_id
                       AND i.response_body->'account_id'=r.account_id
                       AND i.response_body->>'triggering_status_record_id'=r.record_id
                 )
               ORDER BY r.accepted_at, r.account_authority_id, r.account_id, r.status_sequence, job.boundary LIMIT $1"#,
        )
        .bind::<BigInt, _>(i64::from(limit))
        .bind::<Text, _>(coland_storage::INTERNAL_IDEMPOTENCY_OPERATION)
        .load::<WorkRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
    rows.into_iter()
        .map(|row| {
            let record = decode_record(&row.source)?;
            let receipt = decode_receipt(&row.source)?;
            let mut pending = private_intent(&record, &receipt);
            pending.storage_boundary =
                serde_json::from_value(row.boundary).map_err(PersistenceError::database)?;
            let boundaries =
                serde_json::from_value(row.boundaries).map_err(PersistenceError::database)?;
            Ok(coland_storage::AccountErasureWork {
                record,
                pending,
                boundaries,
            })
        })
        .collect()
}
