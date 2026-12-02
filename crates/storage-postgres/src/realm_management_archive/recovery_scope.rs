//! Transfer only governor custody. The database-generated intent key is local
//! to one Station; resolve it again from the two natural unique bindings.
use arkret_models_crypto::{
    ContentEndpoint, ContentRecoveryInventoryEntry,
    ContentRecoveryScopeCleanupAuthorization as Auth,
    ContentRecoveryScopeCleanupResponseBody as Response, ContentRetiredScopeCleanup,
    ContentScopeRetirementProof,
};
use arkret_wire::{EventId, Hash, RealmId, ScopeRef};
use coland_storage::{PersistenceError, PersistenceResult, RecoveryScopeCleanupSource as Source};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Binary, Jsonb, Nullable, Text};
use horme::RunQueryDsl as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::invalid;
use crate::{AsyncPgConnection, JsonPayloadRow};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    challenge_base64url: String,
    authorization_digest: Hash,
    source: Source,
    observed_state: Option<String>,
    response: Option<Response>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Obligation {
    first_challenge: String,
    excluded_endpoints: Vec<ContentEndpoint>,
    first_native_evidence: Value,
    retirement_proof: Option<ContentRetiredScopeCleanup>,
    retirement_source: Option<Source>,
    retirement_resolution: Option<arkret_models_identity::AuthenticatedServiceResolution>,
    retirement_evidence: Option<Value>,
    satisfaction: Option<Value>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchivedIntent {
    replacement: ContentEndpoint,
    inventory_digest: Hash,
    inventory_entry: ContentRecoveryInventoryEntry,
    nonce_base64url: String,
    request_digest: Hash,
    basis_public_state: String,
    predecessors: Vec<EventId>,
    challenges: Vec<Challenge>,
    obligation: Option<Obligation>,
}

pub(super) async fn export(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
) -> PersistenceResult<Vec<Value>> {
    let rows=sql_query("SELECT jsonb_build_object('replacement',i.replacement,'inventory_digest',i.inventory_digest,
        'inventory_entry',i.inventory_entry,'basis_public_state',encode(i.basis_public_state,'hex'),'nonce_base64url',i.nonce_base64url,'request_digest',i.request_digest,
        'predecessors',i.predecessor_authorization_event_refs,'challenges',
        (SELECT jsonb_agg(jsonb_build_object('challenge_base64url',c.challenge_base64url,
            'authorization_digest',c.authorization_digest,'source',convert_from(c.source_bytes,'UTF8')::jsonb,
            'observed_state',c.observed_state,'response',convert_from(c.response_bytes,'UTF8')::jsonb)
            ORDER BY c.challenge_base64url COLLATE \"C\") FROM content_recovery_cleanup_challenges c WHERE c.intent_id=i.id),
        'obligation',(SELECT jsonb_build_object('first_challenge',o.first_challenge,'excluded_endpoints',o.excluded_endpoints,
            'first_native_evidence',o.first_native_evidence,'retirement_proof',o.retirement_proof,
            'retirement_source',convert_from(o.retirement_source,'UTF8')::jsonb,'retirement_resolution',o.retirement_resolution,
            'retirement_evidence',o.retirement_evidence,'satisfaction',o.satisfaction) FROM content_recovery_scope_obligations o WHERE o.intent_id=i.id))
        AS payload FROM content_recovery_cleanup_intents i WHERE i.custodian='governor' AND i.effective_scope=$1")
        .bind::<Jsonb,_>(json!(ScopeRef::realm(realm.clone()))).get_results::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let mut list = Vec::new();
    for row in rows {
        let intent: ArchivedIntent =
            serde_json::from_value(row.payload.clone()).map_err(invalid)?;
        intent.validate(realm)?;
        list.push((
            arkret_canonical::canonical_json_bytes(&row.payload).map_err(invalid)?,
            row.payload,
        ));
    }
    list.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(list.into_iter().map(|(_, value)| value).collect())
}

impl ArchivedIntent {
    fn bind_source(&self, source: &Source) -> PersistenceResult<()> {
        let a = &source.attestation;
        let owner = a
            .replacement
            .actor_id
            .as_account_id()
            .ok_or_else(|| invalid("cleanup source missing Station"))?;
        arkret_identity::content_scope_cleanup::verify_content_recovery_scope_cleanup_source(
            source,
            &owner.station_id,
            &a.destination_service_id,
            a.attested_at,
        )
        .map_err(invalid)?;
        if a.replacement != self.replacement
            || a.inventory_digest != self.inventory_digest
            || a.inventory_entry != self.inventory_entry
            || a.nonce_base64url != self.nonce_base64url
            || a.predecessor_authorization_event_refs != self.predecessors
            || a.intent_digest().map_err(invalid)? != self.request_digest
        {
            return Err(invalid("cleanup source differs from stable intent"));
        }
        Ok(())
    }

    fn validate(&self, realm: &RealmId) -> PersistenceResult<()> {
        if !matches!(&self.inventory_entry.effective_scope,ScopeRef::Realm{realm_id} if realm_id==realm)
            || self.challenges.is_empty()
            || self
                .challenges
                .windows(2)
                .any(|p| p[0].challenge_base64url >= p[1].challenge_base64url)
            || Auth::intent_digest_for(
                &self.replacement,
                &self.inventory_digest,
                &self.inventory_entry,
                &self.nonce_base64url,
            )
            .map_err(invalid)?
                != self.request_digest
        {
            return Err(invalid("foreign, unordered or incomplete cleanup custody"));
        }
        for c in &self.challenges {
            self.bind_source(&c.source)?;
            if c.source.attestation.delivery_challenge_base64url != c.challenge_base64url
                || arkret_canonical::canonical_sha256(&c.source.attestation).map_err(invalid)?
                    != c.authorization_digest.as_str()
            {
                return Err(invalid("changed governor challenge"));
            }
            match (c.observed_state.as_deref(), &c.response) {
                (None | Some("failed_precondition"), None) => {}
                (Some("pending"), Some(r @ Response::Pending(_)))
                | (Some("retired"), Some(r @ Response::Retired(_))) => {
                    r.validate_for_source(&c.source.attestation)
                        .map_err(invalid)?;
                }
                _ => return Err(invalid("cleanup observation has no matching original")),
            }
        }
        let Some(o) = &self.obligation else {
            return Ok(());
        };
        if !self
            .challenges
            .iter()
            .any(|c| c.challenge_base64url == o.first_challenge)
            || o.excluded_endpoints.is_empty()
            || !o.first_native_evidence.is_object()
        {
            return Err(invalid("missing governor obligation evidence"));
        }
        for endpoint in &o.excluded_endpoints {
            endpoint.validate().map_err(invalid)?;
            if endpoint.actor_id != self.replacement.actor_id
                || endpoint.authorization_event_ref == self.replacement.authorization_event_ref
            {
                return Err(invalid("fence crosses authorization or subject"));
            }
        }
        match (
            &o.retirement_proof,
            &o.retirement_source,
            &o.retirement_resolution,
            &o.retirement_evidence,
        ) {
            (None, None, None, None) => Ok(()),
            (Some(cleanup), Some(source), Some(resolution), Some(evidence)) => {
                self.bind_source(source)?;
                cleanup.validate_shape().map_err(invalid)?;
                let proof = &cleanup.retirement_proof;
                let (ContentScopeRetirementProof::Removed {
                    attested_at,
                    verification_method,
                    signature,
                    governance_station_id,
                    request_digest,
                    ..
                }
                | ContentScopeRetirementProof::Terminated {
                    attested_at,
                    verification_method,
                    signature,
                    governance_station_id,
                    request_digest,
                    ..
                }) = proof;
                if !evidence.is_object()
                    || request_digest != &self.request_digest
                    || resolution.service_kind != "station"
                    || resolution.service_id != *governance_station_id
                    || source.attestation.destination_service_id != *governance_station_id
                    || *attested_at < source.attestation.attested_at
                    || *attested_at >= source.attestation.expires_at
                    || !self.challenges.iter().any(|c| c.source == *source)
                {
                    return Err(invalid("incomplete original retirement source or method"));
                }
                let doc = arkret_identity::authenticated_service_document_at(
                    resolution,
                    governance_station_id,
                    *attested_at,
                )
                .map_err(invalid)?;
                arkret_identity::validate_verification_method_relationship(
                    &doc,
                    verification_method,
                    &doc.id,
                    arkret_identity::DidVerificationRelationship::AssertionMethod,
                )
                .map_err(invalid)?;
                let key =
                    arkret_identity::public_key_material_from_document(&doc, verification_method)
                        .map_err(invalid)?;
                if !arkret_signatures::proof::verify_detached_ed25519_signature(
                    &key,
                    &proof.signing_bytes().map_err(invalid)?,
                    signature.signature.as_str(),
                ) {
                    return Err(invalid("governor's archived retirement signature changed"));
                }
                Ok(())
            }
            _ => Err(invalid("partial archived retirement")),
        }
    }
}

pub(super) async fn import(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    value: &Value,
) -> PersistenceResult<()> {
    let intents: Vec<ArchivedIntent> = serde_json::from_value(value.clone()).map_err(invalid)?;
    if intents.is_empty() {
        return Err(invalid("empty cleanup archive section"));
    }
    for i in intents {
        i.validate(realm)?;
        let refs = i
            .predecessors
            .iter()
            .map(|id| id.as_str())
            .collect::<Vec<_>>();
        let found=sql_query("SELECT to_jsonb(reserve_content_recovery_cleanup_intent('governor',$1,$2,$3,$4,$5,$6)) AS payload")
            .bind::<Jsonb,_>(json!(i.replacement)).bind::<Text,_>(i.inventory_digest.as_str()).bind::<Jsonb,_>(json!(i.inventory_entry))
            .bind::<Text,_>(&i.nonce_base64url).bind::<Text,_>(i.request_digest.as_str()).bind::<Array<Text>,_>(&refs)
            .get_result::<JsonPayloadRow>(&mut *conn).await.map_err(invalid)?;
        let id = found
            .payload
            .as_i64()
            .ok_or_else(|| invalid("cleanup intent id missing"))?;
        sql_query("UPDATE content_recovery_cleanup_intents SET basis_public_state=decode($2,'hex') WHERE id=$1 AND basis_public_state IS NULL")
            .bind::<BigInt,_>(id).bind::<Text,_>(&i.basis_public_state).execute(&mut *conn).await.map_err(invalid)?;
        for c in &i.challenges {
            let bytes = arkret_canonical::canonical_json_bytes(&c.source).map_err(invalid)?;
            sql_query("SELECT bind_content_recovery_cleanup_challenge($1,$2,$3,$4)")
                .bind::<BigInt, _>(id)
                .bind::<Text, _>(&c.challenge_base64url)
                .bind::<Text, _>(c.authorization_digest.as_str())
                .bind::<Binary, _>(bytes)
                .execute(&mut *conn)
                .await
                .map_err(invalid)?;
            if let Some(state) = &c.observed_state {
                let bytes = c
                    .response
                    .as_ref()
                    .map(arkret_canonical::canonical_json_bytes)
                    .transpose()
                    .map_err(invalid)?;
                sql_query("SELECT record_content_recovery_cleanup_observation($1,$2,$3,$4,$5)")
                    .bind::<BigInt, _>(id)
                    .bind::<Text, _>(&c.challenge_base64url)
                    .bind::<Text, _>(c.authorization_digest.as_str())
                    .bind::<Text, _>(state)
                    .bind::<Nullable<Binary>, _>(bytes)
                    .execute(&mut *conn)
                    .await
                    .map_err(invalid)?;
            }
        }
        if let Some(o) = i.obligation {
            let key =
                crate::mls_group_current_states::scope_key(&i.inventory_entry.effective_scope)?;
            sql_query("INSERT INTO content_recovery_scope_obligations(intent_id,authorization_event_ref,scope_key,genesis_event_ref,
                first_challenge,excluded_endpoints,first_native_evidence,retirement_proof,retirement_source,retirement_resolution,retirement_evidence,satisfaction)
                VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT DO NOTHING")
                .bind::<BigInt,_>(id).bind::<Text,_>(i.replacement.authorization_event_ref.as_str()).bind::<Text,_>(key)
                .bind::<Text,_>(i.inventory_entry.genesis_event_ref.as_str()).bind::<Text,_>(o.first_challenge)
                .bind::<Jsonb,_>(json!(o.excluded_endpoints)).bind::<Jsonb,_>(o.first_native_evidence)
                .bind::<Nullable<Jsonb>,_>(o.retirement_proof.map(|p|json!(p)))
                .bind::<Nullable<Binary>,_>(o.retirement_source.as_ref().map(arkret_canonical::canonical_json_bytes).transpose().map_err(invalid)?)
                .bind::<Nullable<Jsonb>,_>(o.retirement_resolution.map(|r|json!(r))).bind::<Nullable<Jsonb>,_>(o.retirement_evidence).bind::<Nullable<Jsonb>,_>(o.satisfaction)
                .execute(&mut *conn).await.map_err(invalid)?;
        }
    }
    Ok(())
}
