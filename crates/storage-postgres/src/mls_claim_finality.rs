//! Original issuer only. Look up the exact native winning record at G's
//! serialized authority cut. Missing private history cannot authorize a proof.
use arkret_wire::{
    ClaimFinalityPending, DidCoreId, DidUrl, KeyOperationSignature, KeyPackageClaimAttestation,
    MlsClaimFinalityProof, MlsClaimFinalityResponseBody as Response,
};
use coland_storage::ClaimSigner;

use crate::*;

// PostgreSQL JSON timestamps use offsets and variable precision. Read the
// instant directly so database formatting never enters the wire decoder.
#[derive(diesel::QueryableByName)]
struct AdmissionClock {
    #[diesel(sql_type = Timestamptz)]
    floor_at: arkret_canonical::Timestamp,
}

#[derive(diesel::QueryableByName)]
struct HandoffCut {
    #[diesel(sql_type = diesel::sql_types::Nullable<Timestamptz>)]
    floor_at: Option<arkret_canonical::Timestamp>,
    #[diesel(sql_type = diesel::sql_types::Bool)]
    enabled: bool,
    #[diesel(sql_type = diesel::sql_types::Bool)]
    missing_winner: bool,
}

pub(crate) async fn read(
    pool: &PgPool,
    original: &KeyPackageClaimAttestation,
    governor: &DidCoreId,
    method: &DidUrl,
    sign: &ClaimSigner,
) -> PersistenceResult<Response> {
    let original_realm_id = original
        .intended_scope
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        .clone();
    let pending = Response::Pending {
        pending: ClaimFinalityPending,
    };
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_,PgTransactionError,_>(async |conn|{
        let Some(tenure)=sql_query("SELECT to_jsonb(generation) AS payload FROM realm_authorities WHERE realm_id=$1 AND service_id=$2 FOR SHARE")
            .bind::<Text,_>(original_realm_id.as_str()).bind::<Text,_>(governor.as_str()).get_result::<JsonPayloadRow>(&mut *conn).await.optional()? else {return Ok(pending)};
        if crate::realm_management_archive::is_frozen(conn,&original_realm_id).await? {return Ok(pending)}
        let scope=crate::mls_group_current_states::scope_key(&original.intended_scope)?;
        let winner=sql_query("SELECT jsonb_build_object('claim',claim_attestation,'event',commit_event_ref) AS payload FROM mls_roster_add_claims
            WHERE scope_key=$1 AND claim_id=$2").bind::<Text,_>(&scope).bind::<Text,_>(original.claim_id.as_str())
            .get_result::<JsonPayloadRow>(&mut *conn).await.optional()?;
        let generation:u64=serde_json::from_value(tenure.payload).map_err(PersistenceError::database)?;
        let Some(clock)=sql_query("SELECT floor_at FROM mls_admission_clocks
            WHERE realm_id=$1 AND governance_generation=$2")
            .bind::<Text,_>(original_realm_id.as_str()).bind::<BigInt,_>(i64::try_from(generation).map_err(PersistenceError::database)?)
            .get_result::<AdmissionClock>(&mut *conn).await.optional()? else {return Ok(pending)};
        let floor = clock.floor_at;
        let reference=if let Some(winner)=winner {
            if winner.payload["claim"]!=serde_json::json!(original) {return Ok(pending)}
            Some(serde_json::from_value(winner.payload["event"].clone()).map_err(PersistenceError::database)?)
        } else {
            if floor<original.expires_at || !matches!(original.intended_scope,arkret_wire::ScopeRef::Realm{..}) {return Ok(pending)}
            let account = original.actor_id.as_account_id();
            let realm_recipient = original.actor_id.as_realm_actor_id()
                .is_some_and(|actor| actor.realm_id == original_realm_id && original.claim_authority_ref.is_some());
            if !realm_recipient && !account.is_some_and(|a| a.station_id == original.issuer_station_id) {
                return Ok(pending);
            }
            let allowed=sql_query("SELECT to_jsonb(EXISTS(SELECT 1 FROM mls_group_current_states g
                WHERE g.scope_key=$1 AND g.mls_group_id=$2 AND
                (EXISTS (SELECT 1 FROM member_state_current_states m WHERE m.realm_id=g.realm_id AND m.member_id=$3 AND m.membership='join')
                 OR ($4 IS NOT NULL AND EXISTS (SELECT 1 FROM invite_directed_invitee_current_states i WHERE i.realm_id=g.realm_id AND i.value->'invitee_account_id'=$4)))
                AND NOT EXISTS(SELECT 1 FROM mls_consumed_proposal_provenance p LEFT JOIN mls_roster_add_claims c
                    USING(scope_key,commit_event_ref,consumed_proposal_ordinal) WHERE p.scope_key=g.scope_key AND p.proposal_type=1 AND c.claim_id IS NULL))) AS payload")
                .bind::<Text,_>(&scope).bind::<Text,_>(original.mls_group_id.as_str()).bind::<Text,_>(original.actor_id.to_string())
                .bind::<Nullable<Jsonb>,_>(account.map(|account|serde_json::json!(account))).get_result::<JsonPayloadRow>(&mut *conn).await?;
            if allowed.payload!=true {return Ok(pending)}
            None
        };
        let now=arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()).max(floor);
        let mut proof=MlsClaimFinalityProof {
            governance_station_id:governor.clone(),governance_generation:generation,
            claim_attestation:original.clone(),checked_at:now,commit_event_ref:reference,
            signature:KeyOperationSignature {kid:arkret_wire::NonEmptyString::new(method.as_str()).map_err(PersistenceError::database)?,
                signature_algorithm:None,
                signature:arkret_wire::Base64UrlString::new("AA").map_err(PersistenceError::database)?}
        };
        let bytes=proof.signing_bytes().map_err(PersistenceError::database)?;
        proof.signature.signature=arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(sign(&bytes))).map_err(PersistenceError::database)?;
        Ok(Response::Proof{proof:Box::new(proof)})
    }).await.map_err(PgTransactionError::into_persistence)
}

pub(crate) async fn admission_time(
    conn: &mut AsyncPgConnection,
    authority: &CurrentRealmAuthority,
) -> PersistenceResult<arkret_canonical::Timestamp> {
    let generation = i64::try_from(authority.generation).map_err(PersistenceError::database)?;
    let authority_row = sql_query(
        "SELECT to_jsonb(generation) AS payload FROM realm_authorities
        WHERE realm_id=$1 AND service_id=$2 AND generation=$3 FOR UPDATE",
    )
    .bind::<Text, _>(authority.realm_id.as_str())
    .bind::<Text, _>(authority.service_id.as_str())
    .bind::<BigInt, _>(generation)
    .get_result::<JsonPayloadRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    if authority_row.is_none() {
        return Err(PersistenceError::Conflict(
            "temporarily_unavailable: MLS governance changed".into(),
        ));
    }
    let at=sql_query("UPDATE mls_admission_clocks SET floor_at=GREATEST(floor_at,date_trunc('milliseconds',clock_timestamp()))
        WHERE realm_id=$1 AND governance_generation=$2 RETURNING floor_at")
        .bind::<Text,_>(authority.realm_id.as_str()).bind::<BigInt,_>(generation)
        .get_result::<AdmissionClock>(conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(||PersistenceError::Conflict("temporarily_unavailable: MLS admission clock is incomplete".into()))?;
    Ok(at.floor_at)
}

/// A background tick takes the authority lock used by admissions and handoff.
/// Read requests cannot advance a Realm clock.
pub(crate) async fn advance(pool: &PgPool, governor: &DidCoreId) -> PersistenceResult<()> {
    let mut conn = pg_conn(pool).await?;
    sql_query("WITH ready AS MATERIALIZED (
        SELECT a.realm_id,a.generation FROM realm_authorities a JOIN mls_admission_clocks f USING(realm_id)
        WHERE a.service_id=$1 AND a.generation=f.governance_generation AND f.floor_at<clock_timestamp()-interval '10 seconds'
        AND NOT EXISTS(SELECT 1 FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
            WHERE c.realm_id=a.realm_id AND c.governance_generation=a.generation AND e.kind='ak.realm.governance_station.change')
        ORDER BY f.floor_at,a.realm_id LIMIT 128 FOR UPDATE OF a SKIP LOCKED)
        UPDATE mls_admission_clocks f SET floor_at=GREATEST(f.floor_at,date_trunc('milliseconds',clock_timestamp()))
        FROM ready WHERE f.realm_id=ready.realm_id AND f.governance_generation=ready.generation")
        .bind::<Text,_>(governor.as_str()).execute(&mut conn).await.map_err(PersistenceError::database)?;
    Ok(())
}

/// Runs under the locked old authority after verification of the imported
/// private archive. A signed time alone cannot establish index coverage.
pub(crate) async fn install_handoff_clock(
    conn: &mut AsyncPgConnection,
    handoff: &arkret_wire::RealmAuthorityHandoff,
) -> PersistenceResult<()> {
    let cut = sql_query(
        "SELECT (SELECT floor_at FROM mls_admission_clocks WHERE realm_id=$1) AS floor_at,
            EXISTS(SELECT 1 FROM canonical_events WHERE realm_id=$1
                AND state='committed' AND kind='ak.mls.genesis' AND scope_ref->>'kind'='realm') AS enabled,
            EXISTS(SELECT 1 FROM mls_consumed_proposal_provenance p
                LEFT JOIN mls_roster_add_claims c USING(scope_key,commit_event_ref,consumed_proposal_ordinal)
                WHERE p.realm_id=$1 AND p.scope_key::jsonb->>'kind'='realm' AND p.proposal_type=1
                    AND c.claim_id IS NULL) AS missing_winner",
    )
    .bind::<Text, _>(handoff.realm_id.as_str())
    .get_result::<HandoffCut>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let imported = cut.floor_at;
    if imported != handoff.mls_admission_floor_at
        || (imported.is_none() && cut.enabled)
        || cut.missing_winner
    {
        return Err(PersistenceError::Conflict(
            "failed_precondition: signed MLS handoff floor or winning index differs from imported history".into(),
        ));
    }
    if let Some(floor) = imported {
        let installed = sql_query(
            "UPDATE mls_admission_clocks SET governance_generation=$3
             WHERE realm_id=$1 AND governance_generation=$2 AND floor_at=$4",
        )
        .bind::<Text, _>(handoff.realm_id.as_str())
        .bind::<BigInt, _>(
            i64::try_from(handoff.from_generation).map_err(PersistenceError::database)?,
        )
        .bind::<BigInt, _>(
            i64::try_from(handoff.to_generation).map_err(PersistenceError::database)?,
        )
        .bind::<Timestamptz, _>(floor)
        .execute(conn)
        .await
        .map_err(PersistenceError::database)?;
        if installed != 1 {
            return Err(PersistenceError::Conflict(
                "failed_precondition: imported MLS clock belongs to another tenure".into(),
            ));
        }
    }
    Ok(())
}
