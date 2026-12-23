//! Governor certification of a committed join outcome.
use coland_storage::PersistenceError;
use diesel::sql_query;
use diesel::sql_types::{Jsonb, Text};
use horme::{OptionalExtension as _, RunQueryDsl as _};
use serde_json::json;

use crate::PgTransactionError;

fn refused(reason: &str) -> PgTransactionError {
    PersistenceError::Conflict(format!("failed_precondition: {reason}")).into()
}

fn same_terminal(
    a: &arkret_wire::MlsJoinClaimTerminalReceipt,
    b: &arkret_wire::MlsJoinClaimTerminalReceipt,
) -> bool {
    a.realm_id == b.realm_id
        && a.join_commit_id == b.join_commit_id
        && a.claim_id == b.claim_id
        && a.keypackage_ref == b.keypackage_ref
        && a.winning_terminal_commit_id == b.winning_terminal_commit_id
        && a.terminal_outcome == b.terminal_outcome
}

impl crate::PgAuthorityCommitStore {
    pub(crate) async fn resolve_join_result(
        &self,
        station: &arkret_wire::DidCoreId,
        method: &arkret_wire::DidUrl,
        realm: &arkret_wire::RealmId,
        join: &arkret_wire::StreamCommitId,
        query: Option<&arkret_wire::MlsJoinFinalityRequestBody>,
        sign: impl Fn(&[u8]) -> coland_storage::PersistenceResult<String> + Sync + Send,
    ) -> coland_storage::PersistenceResult<Option<arkret_wire::MlsJoinClaimTerminalReceipt>> {
        use arkret_wire::{MlsJoinClaimTerminalOutcome, MlsJoinClaimTerminalReceipt};
        use diesel_async::AsyncConnection as _;
        let mut conn = crate::pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm).await?;
            let authority = crate::authority_commit::locked_authority(conn, realm).await?
                .filter(|a| &a.service_id == station)
                .ok_or_else(|| refused("only the current governor can certify a terminal"))?;
            let row = sql_query(
                "SELECT jsonb_build_object('grant',w.join_grant,'claim',a.claim_attestation,
                     'add',a.winning_add,'certificate',a.terminal_receipt,'generation',a.terminal_generation,
                     'add_commit',added.commit_id,'remove_commit',removed.commit_id) AS payload
                 FROM mls_join_activations a JOIN mls_join_winning_grants w USING(realm_id,join_commit_id)
                 LEFT JOIN stream_commits added ON added.realm_id=a.realm_id
                     AND added.commit_id=a.winning_add->>'commit_id'
                 LEFT JOIN membership_compensation_evidence b ON b.delegation_id=a.delegation_id
                     AND b.admission_id=a.admission_id
                 LEFT JOIN stream_commits removed ON removed.realm_id=a.realm_id AND removed.event_pk=b.event_pk
                 WHERE a.realm_id=$1 AND a.join_commit_id=$2
                 FOR UPDATE OF a",
            )
            .bind::<Text, _>(realm.as_str())
            .bind::<Text, _>(join.as_str())
            .get_result::<crate::JsonPayloadRow>(&mut *conn)
            .await.optional().map_err(PersistenceError::database)?
            .ok_or_else(|| refused("missing winning admission"))?;
            let grant: arkret_wire::MlsJoinKeypackageGrant =
                serde_json::from_value(row.payload["grant"].clone()).map_err(PersistenceError::database)?;
            if &grant.realm_id != realm {
                return Err(refused("wrong governance cut"));
            }

            let binding=if let Some(request)=query {
                request.validate().map_err(PersistenceError::database)?;
                let proof=&request.claim_attestation;
                if &request.join_commit_id!=join
                    || proof.actor_id!=grant.target.actor_id || proof.endpoint!=grant.target.endpoint
                    || proof.authorization_event_ref!=grant.target.authorization_event_ref
                    || proof.intended_scope!=grant.effective_scope
                    || proof.mls_group_id!=grant.effective_scope.canonical_mls_group_id().map_err(PersistenceError::database)?
                    || proof.leaf_allocation_digest.is_some()
                    || !arkret_wire::ProtocolTimeToleranceScenario::MlsJoinGrant.accepts_window(grant.issued_at,grant.expires_at,proof.claimed_at) {
                    return Err(refused("claim differs from grant"));
                }
                let value=json!(proof);
                if !row.payload["claim"].is_null() && row.payload["claim"]!=value {return Err(refused("different winning claim"));}
                value
            }else{row.payload["claim"].clone()};
            let winner=match (row.payload["add_commit"].as_str(),row.payload["remove_commit"].as_str()){
                (Some(id),None)=>(MlsJoinClaimTerminalOutcome::AdmittedAdd,id.to_owned()),
                (None,Some(id))=>(MlsJoinClaimTerminalOutcome::CompensatedTimeoutRemove,id.to_owned()),
                (None,None)=>{
                    if !row.payload["add"].is_null(){return Err(refused("missing winning commit"));}
                    let Some(member)=sql_query("SELECT jsonb_build_object('id',m.current_commit_id) AS payload
                        FROM member_state_current_states m JOIN stream_commits c ON c.commit_id=m.current_commit_id AND c.realm_id=m.realm_id
                        JOIN stream_commits j ON j.commit_id=$3 AND j.realm_id=m.realm_id
                        WHERE m.realm_id=$1 AND m.member_id=$2 AND c.stream_position>j.stream_position AND c.stream_key=j.stream_key")
                        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(grant.target.actor_id.to_string())
                        .bind::<Text,_>(join.as_str()).get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional()? else{return Ok(None);};
                    let id=member.payload["id"].as_str().ok_or_else(||refused("missing replacement Commit"))?;
                    let frozen=row.payload["certificate"]["winning_terminal_commit_id"].as_str().unwrap_or(id);
                    (MlsJoinClaimTerminalOutcome::Superseded,frozen.to_owned())
                },
                _=>return Err(refused("conflicting terminal commits")),
            };
            let (terminal_outcome,winner)=winner;
            let winning_terminal_commit_id = arkret_wire::StreamCommitId::new(winner.to_owned())
                .map_err(PersistenceError::database)?;
            let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
            let placeholder_signature = arkret_wire::Base64UrlString::new(
                arkret_canonical::base64url_encode([0u8; 64]),
            )
            .map_err(PersistenceError::database)?;
            let mut terminal = MlsJoinClaimTerminalReceipt {
                realm_id: realm.clone(),
                join_commit_id: join.clone(),
                keypackage_ref: serde_json::from_value(binding["keypackage_ref"].clone()).map_err(PersistenceError::database)?,
                claim_id: serde_json::from_value(binding["claim_id"].clone()).map_err(PersistenceError::database)?,
                terminal_outcome,
                winning_terminal_commit_id,
                governor_service_id: station.clone(),
                verification_method: method.clone(),
                created_at: now,
                signature: placeholder_signature,
            };
            if !row.payload["certificate"].is_null() {
                let old: MlsJoinClaimTerminalReceipt = serde_json::from_value(row.payload["certificate"].clone())
                    .map_err(PersistenceError::database)?;
                let generation = row.payload["generation"].as_u64().ok_or_else(|| refused("missing terminal tenure"))?;
                if !same_terminal(&old, &terminal) || generation > authority.generation {
                    return Err(refused("frozen terminal conflicts with the accepted winner"));
                }
                if generation == authority.generation {
                    if &old.governor_service_id != station {
                        return Err(refused("frozen terminal belongs to another authority"));
                    }
                    return Ok(Some(old));
                }
            }
            // After handoff only the signer changes. The winner is immutable.
            crate::realm_management_archive::require_unfrozen(conn, realm).await?;
            let sig = sign(
                &terminal
                    .signing_bytes()
                    .map_err(PersistenceError::database)?,
            )?;
            terminal.signature =
                arkret_wire::Base64UrlString::new(sig).map_err(PersistenceError::database)?;
            terminal
                .validate_shape()
                .map_err(PersistenceError::database)?;
            sql_query(
                "UPDATE mls_join_activations SET terminal_receipt=$3, terminal_generation=$4
                WHERE realm_id=$1 AND join_commit_id=$2",
            )
            .bind::<Text, _>(realm.as_str())
            .bind::<Text, _>(join.as_str())
            .bind::<Jsonb, _>(json!(terminal))
            .bind::<diesel::sql_types::BigInt, _>(i64::try_from(authority.generation).map_err(PersistenceError::database)?)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
            Ok(Some(terminal))
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
}
