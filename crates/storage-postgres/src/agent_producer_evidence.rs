//! Immutable verified Agent producer closure retained at the accepting cut.
use arkret_identity::agent_authority_evidence::VerifiedAgentProducer;
use arkret_models_identity::AgentProducerEvidence;
use arkret_wire::{AccountId, Event, SignerEvidenceRef, StreamCommit, StreamCommitId};
use coland_storage::{ConflictCode, PersistenceError, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::{Bool, Jsonb, Text};
use diesel_async::AsyncPgConnection;
use horme::RunQueryDsl;

pub(crate) async fn retain_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    producer: &VerifiedAgentProducer,
) -> PersistenceResult<()> {
    if !producer.matches_original(event) || commit.event_ref != event.event_id {
        return Err(PersistenceError::SchemaViolation(
            "Agent producer evidence differs from accepted Event".into(),
        ));
    }
    let endpoint = producer.endpoint_authority().ok_or_else(|| {
        PersistenceError::SchemaViolation("missing Agent certificate bundle".into())
    })?;
    let original = &producer.evidence().agent_authority_state_evidence.state;
    let controller = AccountId::new(
        original.authorization.controller_principal_id.clone(),
        producer.account().station_id.clone(),
    );
    let subject = endpoint
        .bundle
        .capability_certificates
        .last()
        .ok_or_else(|| PersistenceError::SchemaViolation("missing runtime capability".into()))?
        .endpoint_subject
        .clone();
    crate::endpoint_authority::retain_remote_subject(
        conn,
        endpoint,
        &controller,
        subject,
        &original.key_authorization_event.event_id,
        commit.committed_at,
    )
    .await
    .map_err(crate::PgTransactionError::into_persistence)?;
    retain_root(
        conn,
        &commit.commit_id,
        producer.reference(),
        producer.account(),
        producer.evidence(),
    )
    .await
}

// The accepting Commit, not the Agent key or the selector alone, fixes this
// observation. Other accepted cuts can legitimately use independent evidence.
async fn retain_root(
    conn: &mut AsyncPgConnection,
    commit_id: &StreamCommitId,
    reference: &SignerEvidenceRef,
    account: &AccountId,
    evidence: &AgentProducerEvidence,
) -> PersistenceResult<()> {
    let body = serde_json::to_value(evidence).map_err(PersistenceError::database)?;
    let inserted = sql_query(
        "INSERT INTO forwarded_producer_agent_evidence
         (commit_id,evidence_ref,principal_id,station_id,evidence_json)
         VALUES($1,$2,$3,$4,$5) ON CONFLICT (commit_id) DO NOTHING",
    )
    .bind::<Text, _>(commit_id.as_str())
    .bind::<Text, _>(reference.as_ref())
    .bind::<Text, _>(account.principal_id.as_str())
    .bind::<Text, _>(account.station_id.as_str())
    .bind::<Jsonb, _>(&body)
    .execute(&mut *conn)
    .await
    .map_err(crate::persistence_query_error)?;
    if inserted == 0 {
        #[derive(diesel::QueryableByName)]
        struct Match {
            #[diesel(sql_type = Bool)]
            identical: bool,
        }
        let row = sql_query(
            "SELECT evidence_ref=$2 AND principal_id=$3 AND station_id=$4 AND evidence_json=$5 AS identical
             FROM forwarded_producer_agent_evidence WHERE commit_id=$1 FOR SHARE")
            .bind::<Text, _>(commit_id.as_str())
            .bind::<Text, _>(reference.as_ref())
            .bind::<Text, _>(account.principal_id.as_str())
            .bind::<Text, _>(account.station_id.as_str())
            .bind::<Jsonb, _>(&body)
            .get_result::<Match>(conn)
            .await
            .map_err(crate::persistence_query_error)?;
        if !row.identical {
            return Err(PersistenceError::Conflict(format!(
                "{}: accepting Commit already binds different Agent signer evidence",
                ConflictCode::DuplicateConflict
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use diesel_async::AsyncConnection;

    use super::*;

    #[tokio::test]
    async fn exact_replay_retains_the_first_agent_root_per_accepting_commit() {
        let database = crate::test_database::TestDatabase::lease().await;
        let mut conn = crate::pg_conn(&database.pool()).await.unwrap();
        conn.transaction::<(), crate::PgTransactionError, _>(async |conn| {
            exercise_retention(conn).await;
            Ok(())
        })
        .await
        .map_err(crate::PgTransactionError::into_persistence)
        .unwrap();
    }

    async fn exercise_retention(conn: &mut AsyncPgConnection) {
        // Reuse the migrated table layout and unique index without fabricating
        // accepted production stream rows or admitting published test keys.
        sql_query(
            "CREATE TEMP TABLE forwarded_producer_agent_evidence
            (LIKE public.forwarded_producer_agent_evidence INCLUDING INDEXES) ON COMMIT DROP",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
        let doc = arkret_schema_conformance::spec_json_artifact(
            "fixtures/agent-authority-evidence-fixture.json",
        )
        .unwrap();
        let case = doc["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["case_id"] == "pause_resume_lifecycle_accept")
            .unwrap();
        let bundle_ref = {
            let method = case["authenticated_signer_evidence"]["verification_method"]
                .as_str()
                .unwrap();
            let mut token = [0_u8; 33];
            token[0] = 1;
            token[1..].copy_from_slice(&arkret_canonical::sha256_bytes(method.as_bytes()));
            arkret_identifiers::encode_digest_token("ak:endpoint_bundle:", token)
        };
        let evidence: AgentProducerEvidence = serde_json::from_value(serde_json::json!({
            "endpoint_bundle_ref": bundle_ref,
            "authenticated_signer_evidence": case["authenticated_signer_evidence"],
            "agent_authority_state_evidence": case["evidence"],
            "controller_account_gate_attestation": case["controller_account_gate_attestation"],
            "authority_resolution": case["evidence"]["state"]["authority_bundle"]["signer_histories"][0]
        })).unwrap();
        let account: AccountId =
            serde_json::from_value(case["producer_event"]["actor_id"]["account_id"].clone())
                .unwrap();
        let reference = evidence
            .authenticated_signer_evidence
            .signer_evidence_ref()
            .unwrap();
        let first = StreamCommitId::from_digest([31; 32]);
        let second = StreamCommitId::from_digest([32; 32]);
        for _ in 0..2 {
            retain_root(conn, &first, &reference, &account, &evidence)
                .await
                .unwrap();
        }
        let mut different = evidence.clone();
        different.agent_authority_state_evidence = serde_json::from_value(
            doc["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["case_id"] == "genesis_lifecycle_accept")
                .unwrap()["evidence"]
                .clone(),
        )
        .unwrap();
        let error = retain_root(conn, &first, &reference, &account, &different)
            .await
            .unwrap_err();
        assert_eq!(error.conflict_code(), Some(ConflictCode::DuplicateConflict));
        retain_root(conn, &first, &reference, &account, &evidence)
            .await
            .unwrap();
        retain_root(conn, &second, &reference, &account, &evidence)
            .await
            .unwrap();
    }
}
