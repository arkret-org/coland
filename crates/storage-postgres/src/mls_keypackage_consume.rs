//! Original native receipt cleanup under one current Realm control and claim transaction.
use arkret_models_crypto::KeyPackageConsumeReceipt;
use coland_storage::{AppletDeviceKeyPackageConsume, MlsKeyPackageConsumption};
use diesel_async::AsyncConnection;

use super::*;
use crate::mls::{MlsKeyPackagePgRow, PeerKeyPackageClaimPgRow, validated_keypackage_row};

fn conflict(detail: &str) -> PersistenceError {
    PersistenceError::Conflict(format!("conflict: {detail}"))
}
fn denied(detail: &str) -> PersistenceError {
    PersistenceError::Conflict(format!("capability_denied: {detail}"))
}
fn same(a: &impl serde::Serialize, b: &impl serde::Serialize) -> PersistenceResult<bool> {
    Ok(
        arkret_canonical::canonical_json_bytes(a).map_err(PersistenceError::database)?
            == arkret_canonical::canonical_json_bytes(b).map_err(PersistenceError::database)?,
    )
}
#[derive(QueryableByName)]
struct Clock {
    #[diesel(sql_type=diesel::sql_types::Timestamptz)]
    at: arkret_canonical::Timestamp,
}
async fn clock(conn: &mut AsyncPgConnection) -> PersistenceResult<arkret_canonical::Timestamp> {
    let at = sql_query("SELECT clock_timestamp() AS at")
        .get_result::<Clock>(conn)
        .await
        .map_err(PersistenceError::database)?
        .at;
    Ok(arkret_canonical::normalize_timestamp_canonical(at))
}
#[derive(QueryableByName)]
struct Binding {
    #[diesel(sql_type=Text)]
    source_id: String,
    #[diesel(sql_type=Text)]
    claim_request_token: String,
    #[diesel(sql_type=Text)]
    welcome_id: String,
    #[diesel(sql_type=Text)]
    welcome_digest: String,
    #[diesel(sql_type=Text)]
    commit_event_ref: String,
}

/// Even when there is no late-Add winner, a runtime receipt must retain
/// its exact authorization through the package and receipt writes.
pub(super) async fn lock_agent_consumer(
    conn: &mut AsyncPgConnection,
    request: &arkret_models_crypto::RecipientMlsDurableReceipt,
) -> PersistenceResult<Option<arkret_canonical::Timestamp>> {
    let arkret_wire::EndpointId::AgentRuntime {
        verification_method,
    } = &request.recipient_endpoint
    else {
        return Ok(None);
    };
    let source = crate::committed_disclosure::accepted_full_event_in_connection(
        conn,
        &request.authorization_event_id,
    )
    .await?
    .ok_or_else(|| denied("missing Agent authorization"))?;
    if source.event.actor_id != request.recipient_actor_id {
        return Err(denied(
            "Agent receipt does not bind its authorization Actor",
        ));
    }
    let controller = source
        .event
        .executed_by
        .as_ref()
        .and_then(arkret_wire::ActorId::as_account_id)
        .ok_or_else(|| denied("Agent authorization has no controller"))?;
    let agent = request
        .recipient_actor_id
        .as_account_id()
        .ok_or_else(|| denied("Agent receipt has no Account"))?;
    let endpoint = crate::mls_keypackage_claim_endpoints::agent(
        conn,
        &agent.principal_id,
        verification_method,
        &request.authorization_event_id,
    )
    .await?;
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, endpoint.realm()).await?;
    let end = crate::endpoint_authority::agent_consume_deadline(
        conn,
        controller,
        &agent.principal_id,
        verification_method,
        &request.authorization_event_id,
    )
    .await?;
    endpoint.require_current(conn).await?;
    Ok(Some(end))
}

pub(super) async fn finish_agent_consume(
    conn: &mut AsyncPgConnection,
    deadline: Option<arkret_canonical::Timestamp>,
) -> PersistenceResult<()> {
    if let Some(deadline) = deadline
        && clock(conn).await? >= deadline
    {
        return Err(PersistenceError::Conflict(
            coland_storage::ConflictCode::AgentKeyAuthorizationExpired.to_string(),
        ));
    }
    Ok(())
}

/// Recover an ordinary winning Add independently of the request's age. The
/// source Commit, current member generation and local endpoint share this cut.
pub(super) async fn ordinary_winner(
    conn: &mut AsyncPgConnection,
    package_id: &str,
    command: &arkret_models_crypto::RecipientMlsDurableReceipt,
) -> PersistenceResult<bool> {
    let receipt = command;
    let call = matches!(receipt.effective_scope, arkret_wire::ScopeRef::Call { .. });
    if !call
        && matches!(
            receipt.recipient_endpoint,
            arkret_wire::EndpointId::Device { .. }
        )
        && crate::sidecar_authority_cut::private_id(conn, &receipt.effective_scope)
            .await?
            .is_some()
    {
        let row=sql_query("SELECT convert_from(w.delivery_canonical_json,'UTF8')::jsonb AS payload
            FROM mls_welcome_provenance w JOIN keypackage_claim_welcome_bindings b USING(welcome_id,claim_id,commit_event_ref)
            JOIN peer_keypackage_claims p USING(source_id,claim_request_token)
            WHERE w.welcome_id=$1 AND w.claim_id=$2 AND p.keypackage_id=$3")
            .bind::<Text,_>(receipt.welcome_ref.as_str()).bind::<Text,_>(receipt.claim_id.as_str()).bind::<Text,_>(package_id)
            .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
            .ok_or_else(||conflict("missing original owner Welcome"))?;
        let welcome = serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
        Box::pin(
            crate::mls_keypackage_claim_admission::sidecar::require_owner_welcome(
                conn,
                &welcome,
                true,
                Some(receipt),
            ),
        )
        .await?;
        return Ok(false);
    }
    let row = sql_query(
        "SELECT jsonb_build_object('outcome',l.outcome,'commit',c.commit_json) AS payload
        FROM peer_keypackage_claims l
        JOIN keypackage_claim_welcome_bindings b USING (source_id,claim_request_token)
        JOIN canonical_events e ON e.envelope->>'event_id'=b.commit_event_ref
        JOIN stream_commits c ON c.event_pk=e.pk
        WHERE l.keypackage_id=$1 AND b.claim_id=$2 AND b.welcome_id=$3 AND b.welcome_digest=$4
          AND e.kind='ak.mls.commit' AND e.state='committed' AND l.key_package_use IN ('single_use','last_resort')",
    )
    .bind::<Text, _>(package_id)
    .bind::<Text, _>(command.claim_id.as_str())
    .bind::<Text, _>(receipt.welcome_ref.as_str())
    .bind::<Text, _>(receipt.welcome_digest.as_str())
    .get_result::<JsonPayloadRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let Some(row) = row else {
        if call {
            return Err(conflict("missing original Call Add"));
        }
        return Ok(false);
    };
    let outcome: arkret_models_crypto::KeyPackagesClaimResponseBody =
        serde_json::from_value(row.payload["outcome"].clone())
            .map_err(PersistenceError::database)?;
    outcome
        .validate_shape()
        .map_err(|_| conflict("invalid stored winning outcome"))?;
    let claim = outcome
        .claims
        .iter()
        .find(|c| c.claim_id == command.claim_id.as_str())
        .ok_or_else(|| conflict("winning claim is absent"))?;
    let proof = &claim.claim_attestation;
    let source: arkret_wire::StreamCommit = serde_json::from_value(row.payload["commit"].clone())
        .map_err(PersistenceError::database)?;
    if proof.intended_scope != receipt.effective_scope {
        return Err(conflict("consume scope differs from the winning Add"));
    }
    if !call
        && let Some(ref sidecar_id) =
            crate::sidecar_authority_cut::private_id(conn, &source.stream_ref.scope_ref()).await?
    {
        // A private Add has no Realm membership terminal or late-consume
        // exception. Keep the normal live claim deadline on this stream.
        if proof.intended_scope.realm_id() != Some(sidecar_id)
            || proof.intended_scope != receipt.effective_scope
            || proof.mls_group_id
                != receipt
                    .effective_scope
                    .canonical_mls_group_id()
                    .map_err(PersistenceError::database)?
            || proof.keypackage_ref != receipt.keypackage_ref
        {
            return Err(conflict("consume differs from the winning Sidecar Add"));
        }
        return Ok(false);
    }
    let Some(generation) = &proof.target_membership_commit_id else {
        if call {
            return Err(conflict("missing Call roster join"));
        }
        require_live_recipient(conn, &source, &proof.actor_id).await?;
        return Ok(false);
    };
    if *source
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != *proof
            .intended_scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
        || source.committed_at >= proof.expires_at
        || proof.mls_group_id
            != receipt
                .effective_scope
                .canonical_mls_group_id()
                .map_err(PersistenceError::database)?
        || proof.keypackage_ref != receipt.keypackage_ref
        || !matches!(
            proof.intended_scope,
            arkret_wire::ScopeRef::Realm { .. } | arkret_wire::ScopeRef::Call { .. }
        )
    {
        return Err(conflict("consume does not bind a timely original Add"));
    }
    let station = &outcome.claim_receipt.destination_id;
    let endpoints =
        crate::mls_keypackage_claim_endpoints::prepare(conn, &outcome, None, station, &[]).await?;
    if endpoints.is_empty() {
        return Err(denied("missing original consume endpoint"));
    }
    let mut realms: Vec<_> = proof
        .intended_scope
        .realm_id()
        .cloned()
        .into_iter()
        .collect();
    realms.extend(endpoints.iter().map(|e| e.realm().clone()));
    realms.sort();
    realms.dedup();
    for realm in realms {
        crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &realm).await?;
    }
    require_live_recipient(conn, &source, &proof.actor_id).await?;
    for endpoint in endpoints {
        endpoint.require_current(conn).await?;
    }
    if call {
        if proof.actor_id != receipt.recipient_actor_id
            || proof.endpoint != receipt.recipient_endpoint
            || proof.authorization_event_ref != receipt.authorization_event_id
            || proof.claim_request_token != receipt.claim_request_token
        {
            return Err(conflict("consume differs from the winning Call leg"));
        }
        Box::pin(
            crate::mls_group_current_states::call::require_current_claim(
                conn,
                &receipt.effective_scope,
                &source,
                proof,
            ),
        )
        .await?;
        return Ok(true);
    }
    crate::mls_keypackage_claim_admission::require_current_generation(
        conn,
        proof
            .intended_scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &proof.actor_id,
        generation,
        station,
        true,
    )
    .await?;
    Ok(true)
}

async fn require_live_recipient(
    conn: &mut AsyncPgConnection,
    source: &arkret_wire::StreamCommit,
    actor: &arkret_wire::ActorId,
) -> PersistenceResult<()> {
    if actor.as_account_id().is_none() {
        return Ok(());
    }
    crate::authority_commit::replica::own_terminal::lock_recipient(
        conn,
        source
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        actor,
    )
    .await?;
    let closed = sql_query(
        "SELECT to_jsonb(own_terminal_covers_commit(event_pk,$2)) AS payload
        FROM stream_commits WHERE commit_id=$1",
    )
    .bind::<Text, _>(source.commit_id.as_str())
    .bind::<Jsonb, _>(serde_json::json!(actor))
    .get_result::<JsonPayloadRow>(conn)
    .await
    .map_err(PersistenceError::database)?;
    if closed.payload == true {
        return Err(conflict("winning Add belongs to an ended membership"));
    }
    Ok(())
}

/// A claim may originate at another Station. Only the exact per-entry
/// terminal ledger determines the issuer and the accepted governance cut.
async fn verified_original(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    receipt: &KeyPackageConsumeReceipt,
) -> PersistenceResult<arkret_models_crypto::KeyPackageConsumeSigningKey> {
    let request = &receipt.recipient_durable_receipt;
    let recipient_actor_id = &request.recipient_actor_id;
    if recipient_actor_id
        .as_realm_actor_id()
        .map(|id| &id.realm_id)
        != Some(realm)
        || request.effective_scope.realm_id() != Some(realm)
    {
        return Err(conflict("consume original belongs to another Realm"));
    }
    let source = sql_query("SELECT jsonb_build_object(
            'history',b.consume_issuer_resolution,'tenure',b.consume_authority_ref) AS payload
        FROM keypackage_claim_welcome_bindings b
        JOIN peer_keypackage_claims c USING(source_id,claim_request_token)
        JOIN realm_claim_issuer_histories h USING(source_id,claim_request_token)
        WHERE b.claim_id=$1 AND b.claim_request_token=$2 AND b.welcome_id=$3
          AND b.welcome_digest=$4 AND b.consume_receipt=$5
          AND c.consume_receipt=b.consume_receipt AND c.consume_request_digest=$6
          AND c.state IN ('consumed','closed_consumed','closed_mixed')
          AND h.realm_id=$7 AND b.consume_authority_ref IS NOT NULL
          AND COALESCE(c.outcome,h.closed_claim_outcome)#>>'{claim_receipt,destination_id}'=$8
          AND EXISTS(SELECT 1 FROM jsonb_array_elements(COALESCE(c.outcome,h.closed_claim_outcome)->'claims') AS entry
              WHERE entry->>'claim_id'=b.claim_id AND entry->>'keypackage_ref'=$9
              AND entry->'actor_id'=$10)")
        .bind::<Text,_>(request.claim_id.as_str())
        .bind::<Text,_>(request.claim_request_token.as_str())
        .bind::<Text,_>(request.welcome_ref.as_str())
        .bind::<Text,_>(request.welcome_digest.as_str())
        .bind::<Jsonb,_>(serde_json::to_value(receipt).map_err(PersistenceError::database)?)
        .bind::<Text,_>(receipt.request_digest.as_str())
        .bind::<Text,_>(realm.as_str())
        .bind::<Text,_>(request.recipient_id.as_str())
        .bind::<Text,_>(request.keypackage_ref.as_str())
        .bind::<Jsonb,_>(serde_json::to_value(recipient_actor_id).map_err(PersistenceError::database)?)
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(||conflict("consume history does not match the original ledger"))?.payload;
    let history: arkret_models_identity::AuthenticatedServiceResolution =
        serde_json::from_value(source["history"].clone()).map_err(PersistenceError::database)?;
    let tenure: arkret_wire::StreamCommitAuthorityRef =
        serde_json::from_value(source["tenure"].clone()).map_err(PersistenceError::database)?;
    crate::realm_management_history::require_issuer(
        conn,
        realm,
        &history.service_id,
        Some(&tenure),
        receipt.consumed_at,
    )
    .await?;
    arkret_identity::keypackage_claim_receipt::verified_keypackage_consume_signing_key(
        receipt,
        &history.service_id,
        &history,
    )
    .map_err(PersistenceError::database)
}

/// Export and import run this same check under the frozen Realm cut. Start
/// at the ledger so a missing Welcome or missing history cannot hide a row.
pub(crate) async fn validate_archive(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
) -> PersistenceResult<()> {
    let rows = sql_query("SELECT jsonb_build_object('receipt',c.consume_receipt,
            'source',c.source_id,'request',c.claim_request_token) AS payload
        FROM peer_keypackage_claims c
        LEFT JOIN keypackage_claim_sources s USING(source_id,claim_request_token)
        LEFT JOIN realm_claim_issuer_histories h USING(source_id,claim_request_token)
        LEFT JOIN mls_key_packages k ON k.id=c.keypackage_id
        WHERE (s.governing_realm_id=$1 OR h.realm_id=$1 OR k.owner_actor_id#>>'{realm_actor_id,realm_id}'=$1)
        AND (c.consume_receipt IS NOT NULL OR c.state IN ('consumed','closed_consumed','closed_mixed')
          OR EXISTS(SELECT 1 FROM keypackage_claim_welcome_bindings b WHERE b.source_id=c.source_id
              AND b.claim_request_token=c.claim_request_token AND b.consume_receipt IS NOT NULL))")
        .bind::<Text,_>(realm.as_str()).get_results::<JsonPayloadRow>(&mut *conn)
        .await.map_err(PersistenceError::database)?;
    for row in rows {
        let value = row.payload;
        let receipt: KeyPackageConsumeReceipt =
            serde_json::from_value(value["receipt"].clone()).map_err(PersistenceError::database)?;
        let source = value["source"]
            .as_str()
            .ok_or_else(|| conflict("missing consume source"))?;
        let request = value["request"]
            .as_str()
            .ok_or_else(|| conflict("missing claim request"))?;
        crate::realm_claim_history::read(conn, source, request)
            .await?
            .ok_or_else(|| conflict("original claim history missing at handoff"))?;
        verified_original(conn, realm, &receipt).await?;
    }
    Ok(())
}

pub(crate) async fn consume(
    pool: &PgPool,
    input: AppletDeviceKeyPackageConsume<'_>,
) -> PersistenceResult<MlsKeyPackageConsumption> {
    let AppletDeviceKeyPackageConsume {
        body,
        authority,
        effective_scope: scope,
        transport_expires_at,
        issue_receipt,
        issuer_resolution,
    } = input;
    body.validate_shape()
        .map_err(|error| PersistenceError::SchemaViolation(error.into()))?;
    let receipt = body;
    let recipient_actor_id = &receipt.recipient_actor_id;
    let device_verification_method = &receipt.signature.kid;
    let arkret_wire::EndpointId::Device {
        device_id: recipient_device_id,
    } = &receipt.recipient_endpoint
    else {
        return Err(denied("native consume has no Device signer"));
    };
    if recipient_actor_id != &authority.actor_id
        || recipient_device_id != &authority.device_id
        || receipt.authorization_event_id != authority.authorization_ref.event_id
        || !matches!(scope, arkret_wire::ScopeRef::Realm { .. })
        || !authority.scopes.contains_scope(scope)
        || receipt
            .effective_scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != scope
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
        || receipt
            .effective_scope
            .canonical_mls_group_id()
            .map_err(PersistenceError::database)?
            != scope
                .canonical_mls_group_id()
                .map_err(PersistenceError::database)?
    {
        return Err(denied(
            "native consume differs from its original Realm Device and scope",
        ));
    }
    let method = device_verification_method.as_str();
    let key_did = format!(
        "did:key:{}",
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(&authority.public_key)
    );
    if method != format!("{key_did}#{}", authority.device_id) {
        return Err(denied(
            "native consume method differs from the endorsed endpoint",
        ));
    }
    let bytes = receipt
        .canonical_signing_bytes()
        .map_err(PersistenceError::database)?;
    arkret_signatures::keypackages::verify_keypackage_signing_input(
        &authority.public_key,
        method,
        &bytes,
        &receipt.signature,
    )
    .map_err(|_| denied("native consume original Device signature is invalid"))?;
    let digest = arkret_models_crypto::keypackages_consume_request_digest(body)
        .map_err(PersistenceError::database)?;
    let mut conn = pg_conn(pool).await.map_err(PersistenceError::database)?;
    conn.transaction::<_,PgTransactionError,_>(async move |conn| {
        // The same order as own revoke: PCR, package, then exact claim ledger.
        crate::realm_authorization_cut::lock_realm_authorization_cut(conn,&authority.realm_id).await?;
        let mut package=sql_query("SELECT id,keypackage_ref,keypackage_digest,owner_actor_id,effective_scope,actor_id,device_id,endpoint_verification_method,key_package_bytes,capabilities,capabilities_digest,last_resort,last_resort_realm_id,lifetime_not_before,lifetime_not_after,claimed_by_mls_group_id,device_authorize_event_id,agent_key_authorize_event_id,claimed_at,claim_expires_at_unix_ms,consumed_at,created_at FROM mls_key_packages WHERE keypackage_ref=$1 FOR UPDATE")
            .bind::<Text,_>(receipt.keypackage_ref.as_str()).get_result::<MlsKeyPackagePgRow>(&mut *conn).await.optional()?.map(validated_keypackage_row).transpose()?
            .ok_or_else(||conflict("consume package is unavailable"))?;
        if package.owner_actor_id!=authority.actor_id
            || package.actor_id!=crate::mls::actor_index(&authority.actor_id)?
            || package.device_id.as_deref()!=Some(authority.device_id.as_str())
            || package.device_authorize_event_id.as_deref()!=Some(authority.authorization_ref.event_id.as_str())
            || package.agent_key_authorize_event_id.is_some() || package.endpoint_verification_method.is_some()
            || package.effective_scope.as_ref()!=Some(scope) {
            return Err(conflict("consume package has another original endpoint or scope").into());
        }
        let ledger=sql_query("SELECT l.source_id,l.claim_request_token,l.request_digest,l.key_package_use,l.keypackage_id,COALESCE(l.outcome,h.closed_claim_outcome) AS outcome,l.terminal_receipt,l.consume_receipt,l.claim_expires_at_unix_ms,l.expires_at,l.state,l.updated_at FROM peer_keypackage_claims l JOIN realm_claim_issuer_histories h USING(source_id,claim_request_token) JOIN keypackage_claim_welcome_bindings b ON b.source_id=l.source_id AND b.claim_request_token=l.claim_request_token WHERE b.claim_id=$1 FOR UPDATE OF l")
            .bind::<Text,_>(body.claim_id.as_str()).get_result::<PeerKeyPackageClaimPgRow>(&mut *conn).await.optional()?
            .map(PeerKeyPackageClaimLedgerRecord::from).ok_or_else(||conflict("consume claim has no accepted Welcome ledger"))?;
        let binding=sql_query("SELECT source_id,claim_request_token,welcome_id,welcome_digest,commit_event_ref FROM keypackage_claim_welcome_bindings WHERE claim_id=$1 AND source_id=$2 AND claim_request_token=$3 FOR SHARE")
            .bind::<Text,_>(body.claim_id.as_str()).bind::<Text,_>(&ledger.source_id).bind::<Text,_>(&ledger.claim_request_token)
            .get_result::<Binding>(&mut *conn).await.optional()?.ok_or_else(||conflict("the accepted Welcome binding changed"))?;
        let at=clock(conn).await?;
        let current=crate::boxed_future(||crate::realm_actor_device_authority::current_in_connection(conn,&authority.actor_id,&authority.device_id,at)).await?
            .ok_or_else(||denied("consume Device is unavailable"))?;
        if &current!=authority || at>=transport_expires_at || at>=authority.expires_at
            || issuer_resolution.service_id != authority.governance_service_id {
            return Err(denied("consume Device instance or credential window changed").into());
        }
        let outcome:arkret_models_crypto::KeyPackagesClaimResponseBody=serde_json::from_value(ledger.outcome.clone().ok_or_else(||conflict("consume has no original claim outcome"))?).map_err(PersistenceError::database)?;
        // This checks the complete allocation, claim proofs and exact claiming tenure.
        crate::realm_claim_history::read(conn,&ledger.source_id,&ledger.claim_request_token)
            .await?.ok_or_else(||conflict("original claim issuer history is absent"))?;

        let claim=outcome.claims.iter().find(|claim|claim.claim_id==body.claim_id.as_str()).ok_or_else(||conflict("claim id is not in its original outcome"))?;
        if ledger.keypackage_id.as_deref()!=Some(package.id.as_str())
            || outcome.claim_receipt.claim_request_token.as_str()!=ledger.claim_request_token
            || outcome.claim_receipt.source_id.as_str()!=ledger.source_id
            || outcome.claim_receipt.request_digest.as_str()!=ledger.request_digest
            || outcome.claim_receipt.destination_id!=receipt.recipient_id
            || receipt.claim_request_token!=outcome.claim_receipt.claim_request_token
            || claim.actor_id!=authority.actor_id
            || claim.endpoint!=receipt.recipient_endpoint
            || claim.authorization_event_id!=receipt.authorization_event_id
            || claim.keypackage_ref!=package.keypackage_ref
            || claim.keypackage!=arkret_canonical::base64url_encode(&package.key_package_bytes)
            || claim.capabilities!=package.capabilities || claim.last_resort.unwrap_or(false)!=package.last_resort
            || arkret_canonical::sha256_digest(&package.key_package_bytes)!=package.keypackage_ref
            || package.keypackage_digest!=package.keypackage_ref
            || receipt.effective_scope!=claim.claim_attestation.intended_scope
            || receipt.effective_scope.canonical_mls_group_id().ok().as_ref()!=Some(&claim.claim_attestation.mls_group_id)
            || receipt.welcome_ref.as_str()!=binding.welcome_id || receipt.welcome_digest.as_str()!=binding.welcome_digest
            || ledger.claim_expires_at_unix_ms!=Some(outcome.claim_receipt.expires_at.as_millisecond()) {
            return Err(conflict("consume differs from its exact original claim and delivery").into());
        }
        let token=ids::event_token_part_or_schema_violation(&binding.commit_event_ref,"event")?;
        let accepted=sql_query("SELECT jsonb_build_object('event',e.envelope,'commit',c.commit_json) AS payload FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE e.id=$1 AND e.state='committed'")
            .bind::<Binary,_>(token.to_vec()).get_result::<JsonPayloadRow>(&mut *conn).await.optional()?
            .ok_or_else(||conflict("Welcome winning Commit is unavailable"))?;
        let accepted:arkret_wire::CommittedEventFullView=serde_json::from_value(accepted.payload).map_err(PersistenceError::database)?;
        if accepted.event.kind!=arkret_wire::EventKind::MlsCommit
            || &accepted.event.scope_ref!=scope || accepted.event.scope_ref!=receipt.effective_scope
            || accepted.event.event_id.as_str()!=binding.commit_event_ref || accepted.event.stream_ref().map_err(PersistenceError::wire_validation)?!=accepted.commit.stream_ref {
            return Err(conflict("consume differs from its accepted winning Add scope").into());
        }
        let payload:arkret_models_crypto::MlsCommitPayload=serde_json::from_value(serde_json::to_value(&accepted.event.payload).map_err(PersistenceError::database)?).map_err(PersistenceError::database)?;
        if payload.next_epoch()!=receipt.mls_epoch {
            return Err(conflict("consume epoch is not the accepted winning Add epoch").into());
        }
        let reusable=package.last_resort;
        if ledger.key_package_use!=if reusable {"last_resort"} else {"single_use"} {
            return Err(conflict("consume use class differs from its original package").into());
        }
        if matches!(ledger.state.as_str(),"consumed" | "closed_consumed" | "closed_mixed") {
            let stored:KeyPackageConsumeReceipt=serde_json::from_value(ledger.consume_receipt.ok_or_else(||conflict("consumed claim has no receipt"))?).map_err(PersistenceError::database)?;
            stored.validate_shape().map_err(|_|conflict("stored consume receipt is invalid"))?;
            if stored.request_digest.as_str()!=digest || !same(&stored.recipient_durable_receipt,receipt)?
                || (!reusable && (package.consumed_at.is_none() || package.claimed_by_mls_group_id.as_deref()!=Some(receipt.effective_scope.canonical_mls_group_id().map_err(PersistenceError::database)?.as_str()))) {
                return Err(conflict("consume retry differs from the first accepted signed command").into());
            }
            let consume_signing_key = verified_original(conn,&authority.realm_id,&stored).await?;
            return Ok(MlsKeyPackageConsumption {consume_signing_key,consume_receipt:stored,record:package});
        }
        let late_eligible = !reusable && claim.claim_attestation.target_membership_commit_id.is_some();
        if late_eligible {
            let proof = &claim.claim_attestation;
            if accepted.commit.committed_at >= proof.expires_at || proof.intended_scope != *scope
                || proof.authorization_event_ref != authority.authorization_ref.event_id {
                return Err(conflict("ordinary consume lacks its original timely winning Add").into());
            }
            if let Some(generation) = &proof.target_membership_commit_id {
                crate::mls_keypackage_claim_admission::require_current_generation(conn,scope.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?,
                    &authority.actor_id,generation,&authority.governance_service_id,true).await?;
            }
        }
        if ledger.state!=if reusable {"last_resort_claimed"} else {"claimed"}
            || (!late_eligible && (ledger.claim_expires_at_unix_ms.is_none_or(|end|at.as_millisecond()>=end)
                || ledger.expires_at<=at.as_second() || package.lifetime_not_after<=at.as_second()))
            || (!reusable && (package.claimed_by_mls_group_id.as_deref()!=Some(receipt.effective_scope.canonical_mls_group_id().map_err(PersistenceError::database)?.as_str()) || package.consumed_at.is_some()
                || package.claim_expires_at_unix_ms!=ledger.claim_expires_at_unix_ms))
            || (reusable && (!matches!(package.claimed_by_mls_group_id.as_deref(), None | Some("revoked")) || package.consumed_at.is_some() || package.last_resort_realm_id.as_deref()!=Some(scope.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()))) {
            return Err(conflict("consume has no live original claim").into());
        }
        if !reusable {
            let count=sql_query("UPDATE mls_key_packages SET consumed_at=$2 WHERE id=$1 AND consumed_at IS NULL AND claimed_by_mls_group_id=$3 AND ($5 OR claim_expires_at_unix_ms>$4) AND NOT last_resort")
                .bind::<Text,_>(&package.id).bind::<BigInt,_>(at.as_second()).bind::<Text,_>(receipt.effective_scope.canonical_mls_group_id().map_err(PersistenceError::database)?.as_str())
                .bind::<BigInt,_>(at.as_millisecond()).bind::<Bool,_>(late_eligible).execute(&mut *conn).await?;
            if count!=1 {return Err(conflict("consume package CAS changed").into());}
            package.consumed_at=Some(at.as_second());
        }
        // Issuance is not observable unless both transitions commit. Replays
        // above return the first receipt without invoking this issuer again.
        let generation = i64::try_from(authority.governance_generation)
            .map_err(|_| conflict("governance generation overflow"))?;
        let tenure = sql_query("SELECT authority_ref AS payload FROM realm_authorities
            WHERE realm_id=$1 AND generation=$2 AND service_id=$3 FOR SHARE")
            .bind::<Text,_>(authority.realm_id.as_str()).bind::<BigInt,_>(generation)
            .bind::<Text,_>(issuer_resolution.service_id.as_str())
            .get_result::<JsonPayloadRow>(&mut *conn).await.optional()?
            .ok_or_else(|| denied("no unique active governor for consumption"))?.payload;
        let signed=issue_receipt(body,at)?;
        signed.validate_shape().map_err(|_|conflict("consume issuer returned an invalid receipt"))?;
        if signed.request_digest.as_str()!=digest || signed.consumed_at!=at || !same(&signed.recipient_durable_receipt,receipt)? {
            return Err(conflict("consume issuer changed the original request").into());
        }
        let value=serde_json::to_value(&signed).map_err(PersistenceError::database)?;
        let recorded = sql_query("UPDATE keypackage_claim_welcome_bindings SET consume_receipt=$2,
            consume_issuer_resolution=$3,consume_authority_ref=$4
            WHERE claim_id=$1 AND consume_receipt IS NULL")
            .bind::<Text,_>(body.claim_id.as_str()).bind::<Jsonb,_>(&value)
            .bind::<Jsonb,_>(serde_json::to_value(issuer_resolution).map_err(PersistenceError::database)?)
            .bind::<Jsonb,_>(&tenure).execute(&mut *conn).await?;
        if recorded!=1 {return Err(conflict("original per-entry consumption already changed").into());}
        let count=sql_query("UPDATE peer_keypackage_claims SET state='consumed',consume_receipt=$3,consume_request_digest=$7,updated_at=$4 WHERE source_id=$1 AND claim_request_token=$2 AND state=$5 AND ($8 OR claim_expires_at_unix_ms>$6)")
            .bind::<Text,_>(&binding.source_id).bind::<Text,_>(&binding.claim_request_token).bind::<Jsonb,_>(value).bind::<BigInt,_>(at.as_second())
            .bind::<Text,_>(if reusable {"last_resort_claimed"}else{"claimed"}).bind::<BigInt,_>(at.as_millisecond()).bind::<Text,_>(&digest).bind::<Bool,_>(late_eligible).execute(&mut *conn).await?;
        if count!=1 {return Err(conflict("consume ledger CAS changed").into());}
        let consume_signing_key = verified_original(conn,&authority.realm_id,&signed).await?;
        let final_at=clock(conn).await?;
        if final_at>=authority.expires_at {
            return Err(PersistenceError::Conflict(format!("{}: consume Device expired before finalization",coland_storage::ConflictCode::DeviceUnauthorized)).into());
        }
        if final_at>=transport_expires_at || (!late_eligible && ledger.claim_expires_at_unix_ms.is_none_or(|end|final_at.as_millisecond()>=end)) {
            return Err(denied("consume authority expired before finalization").into());
        }
        Ok(MlsKeyPackageConsumption {consume_signing_key,consume_receipt:signed,record:package})
    }).await.map_err(PgTransactionError::into_persistence)
}
