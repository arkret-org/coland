//! Immutable projections of accepted user endpoint certificates. All mutations
//! occur in the PCR event transaction under an account scoped advisory lock.
use arkret_canonical::Timestamp;
use arkret_models_kernel::events_payloads::device_identity::{
    DeviceAuthorizationBindingKind, DeviceAuthorizePayload,
};
use arkret_signatures::PublicKeyMaterial;
use arkret_signatures::endpoint_auth::{
    AuthorityStatement, EndpointAuthorityVerifier, verify_endpoint_auth_bundle,
};
use arkret_wire::{
    AccountGenerationCert, AccountId, DeviceId, EndpointAuthBundle, EndpointAuthBundleEntry,
    EndpointAuthorityMethod, EndpointAuthorityProof, EndpointBundleRef, EndpointCapabilityCert,
    EndpointGenerationEntry, EndpointRecoveryPolicyCore, EndpointSubject, Event, EventId,
    RecoveryMethod, ResolutionMethodHistoryEvidence, WireError,
};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Jsonb, Text, Timestamptz};
use diesel::{OptionalExtension, sql_query};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde::{Deserialize, Serialize};

use crate::{PgPool, pg_conn};

mod remote_erasure;
mod window;
pub(crate) use window::EndpointWindow;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_authorization_history::DeviceHistoryFixture;

    #[test]
    fn first_disclosure_and_updates_distinguish_immediate_issue_from_scheduling() {
        let cut = Timestamp::UNIX_EPOCH;
        let future_skew = jiff::SignedDuration::from_secs(30);
        let tick = jiff::SignedDuration::from_millis(1);
        for update in [false, true] {
            let start = cut + future_skew;
            assert!(policy_start_allowed(start, start, cut, update));
            assert!(!policy_start_allowed(start, start, cut - tick, update));
            assert!(!policy_start_allowed(start, start - tick, cut, update));
            assert!(policy_start_allowed(start, start - tick, start, update));
        }
        // PolicyRepublication accepts offsets in (-300 s, +30 s].
        let old = cut - jiff::SignedDuration::from_secs(300);
        assert!(policy_start_allowed(old + tick, old + tick, cut, true));
        assert!(policy_start_allowed(old, old, cut, false));
        assert!(!policy_start_allowed(old, old, cut, true));
    }

    #[tokio::test]
    async fn delegated_device_requires_both_fresh_signatures_and_cannot_replay_after_renewal() {
        use arkret_models_kernel::events_payloads::device_identity::DeviceOrPrincipalRef;

        use crate::device_authorization_history::{
            DeviceAuthorizationSpec, device, possession_with,
        };
        let lease = crate::TestDatabase::lease().await;
        let mut conn = pg_conn(&lease.pool()).await.unwrap();
        let fixture =
            DeviceHistoryFixture::new(arkret_wire::Did::new("did:web:station.example").unwrap());
        let at = fixture.commits[1].committed_at;
        authorize_device(
            &mut conn,
            &fixture.events[1],
            at,
            Some(&fixture.registration_anchor),
        )
        .await
        .unwrap();
        let issue = |when| {
            possession_with(
                &fixture.account,
                DeviceAuthorizationSpec {
                    device_id: device(2),
                    signing_seed: [82; 32],
                    hpke_seed: [3; 32],
                    authorized_by: DeviceOrPrincipalRef::DeviceId(
                        fixture.founding_device_id.clone(),
                    ),
                    not_before: when,
                    expires_at: Some(when + jiff::SignedDuration::from_hours((30) * 24)),
                    binding: DeviceAuthorizationBindingKind::AcceptedDevice,
                    authorized_device_generation: 1,
                },
            )
        };
        let signed = |p: &DeviceAuthorizePayload| {
            fixture.event(
                arkret_wire::EventKind::DeviceAuthorize,
                serde_json::to_value(p).unwrap(),
            )
        };
        let first = at + jiff::SignedDuration::from_secs(1);
        let second = first + jiff::SignedDuration::from_secs(1);
        let original = issue(first);
        let replacement = issue(second);
        for candidate in [true, false] {
            let mut invalid = original.clone();
            let cert = invalid.endpoint_capability_certificate.as_mut().unwrap();
            let other = replacement
                .endpoint_capability_certificate
                .as_ref()
                .unwrap();
            if candidate {
                cert.candidate_pop_signature = other.candidate_pop_signature.clone()
            } else {
                cert.issuer_signature = other.issuer_signature.clone()
            }
            assert!(
                authorize_device(&mut conn, &signed(&invalid), first, None)
                    .await
                    .is_err()
            );
        }
        let a = signed(&original);
        let b = signed(&replacement);
        authorize_device(&mut conn, &a, first, None).await.unwrap();
        authorize_device(&mut conn, &b, second, None).await.unwrap();
        assert!(authorize_device(&mut conn, &a, second, None).await.is_err());
        assert!(
            resolve_in_connection(&mut conn, &fixture.account, &a.event_id, second)
                .await
                .is_err()
        );
        let before = resolve_in_connection(&mut conn, &fixture.account, &a.event_id, first)
            .await
            .unwrap();
        let current = resolve_in_connection(&mut conn, &fixture.account, &b.event_id, second)
            .await
            .unwrap();
        assert_ne!(before.endpoint_bundle_ref, current.endpoint_bundle_ref);
        use arkret_signatures::endpoint_auth::{
            generation_certificate_input, sign_endpoint_input, sign_generation_anchor_pop,
        };
        let third = second + jiff::SignedDuration::from_secs(1);
        let mut recovered = possession_with(
            &fixture.account,
            DeviceAuthorizationSpec {
                device_id: device(3),
                signing_seed: [83; 32],
                hpke_seed: [4; 32],
                authorized_by: DeviceOrPrincipalRef::Principal(
                    fixture.account.principal_id.clone(),
                ),
                not_before: third,
                expires_at: None,
                binding: DeviceAuthorizationBindingKind::PcrRecovery,
                authorized_device_generation: 2,
            },
        );
        let old = &current.bundle.generation_entries[0].certificate;
        let cert = recovered.account_generation_certificate.as_mut().unwrap();
        cert.initial_recovery_policy = old.initial_recovery_policy.clone();
        cert.previous_generation_cert_digest =
            Some(Hash::new(arkret_canonical::canonical_sha256(old).unwrap()).unwrap());
        cert.previous_policy_digest = Some(
            Hash::new(arkret_canonical::canonical_sha256(&old.initial_recovery_policy).unwrap())
                .unwrap(),
        );
        sign_generation_anchor_pop(cert, &[83; 32]).unwrap();
        cert.authority_proof.signatures = vec![
            sign_endpoint_input(&generation_certificate_input(cert).unwrap(), &[70; 32]).unwrap(),
        ];
        recovered.device_signature = None;
        // Even a valid new anchor PoP and root signature cannot install a
        // different policy. Reject before mutating the ledger or generation.
        let mut changed = recovered.clone();
        let bad = changed.account_generation_certificate.as_mut().unwrap();
        bad.initial_recovery_policy.policy_revision += 1;
        sign_generation_anchor_pop(bad, &[83; 32]).unwrap();
        bad.authority_proof.signatures = vec![
            sign_endpoint_input(&generation_certificate_input(bad).unwrap(), &[70; 32]).unwrap(),
        ];
        let before = snapshot(&mut conn, &fixture.account, third, false)
            .await
            .unwrap()
            .unwrap()
            .0;
        assert!(
            authorize_device(&mut conn, &signed(&changed), third, None)
                .await
                .is_err()
        );
        assert_eq!(
            snapshot(&mut conn, &fixture.account, third, false)
                .await
                .unwrap()
                .unwrap()
                .0,
            before
        );
        let recovery = signed(&recovered);
        authorize_device(&mut conn, &recovery, third, None)
            .await
            .unwrap();
        assert!(
            resolve_in_connection(&mut conn, &fixture.account, &b.event_id, third)
                .await
                .is_err()
        );
        drop(conn);
        let pool = lease.pool();
        let subject = current
            .bundle
            .capability_certificates
            .last()
            .unwrap()
            .endpoint_subject
            .clone();
        let propose = |time| EndpointCapabilityProposal {
            account_id: fixture.account.clone(),
            device_generation: 2,
            issuer_device_id: device(3),
            endpoint_subject: subject.clone(),
            delegation_depth: 1,
            candidate_issued_at: time,
            not_before: time,
            expires_at: time + jiff::SignedDuration::from_hours((5) * 24),
        };
        let proposal = propose(third);
        let pending = register_reconfirmation(&pool, &device(3), &proposal.pop_input(), third)
            .await
            .unwrap();
        assert!(pending.candidate_pop_signature.is_none());
        assert!(
            pending
                .current_endpoint_auth_bundle
                .capability_certificates
                .is_empty()
        );
        assert_eq!(
            pending
                .current_endpoint_auth_bundle
                .generation_entries
                .len(),
            2
        );
        let lookup = arkret_signatures::reconfirmation::sign_exchange(
            fixture.account.clone(),
            subject.clone(),
            arkret_canonical::normalize_timestamp_canonical(third),
            arkret_canonical::base64url_encode([18; 32]),
            None,
            &[82; 32],
        )
        .unwrap();
        for _ in 0..2 {
            let original = exchange(
                &pool,
                &fixture.account,
                &subject,
                None,
                None,
                Some((&lookup, "original-key")),
                || third,
            )
            .await
            .unwrap();
            assert_eq!(original.candidate_digest, pending.candidate_digest);
            assert!(original.candidate_pop_signature.is_none());
        }
        assert!(
            exchange(
                &pool,
                &fixture.account,
                &subject,
                None,
                None,
                Some((&lookup, "changed-key")),
                || third
            )
            .await
            .is_err()
        );
        let changed_nonce = arkret_signatures::reconfirmation::sign_exchange(
            fixture.account.clone(),
            subject.clone(),
            lookup.issued_at,
            arkret_canonical::base64url_encode([19; 32]),
            None,
            &[82; 32],
        )
        .unwrap();
        assert!(
            exchange(
                &pool,
                &fixture.account,
                &subject,
                None,
                None,
                Some((&changed_nonce, "original-key")),
                || third
            )
            .await
            .is_err()
        );
        let signature = sign_endpoint_input(&proposal.signing_input().unwrap(), &[82; 32]).unwrap();
        let forged = sign_endpoint_input(&proposal.signing_input().unwrap(), &[83; 32]).unwrap();
        assert!(
            reconfirmation(
                &pool,
                &fixture.account,
                &subject,
                Some(&pending.candidate_digest),
                Some(&forged),
                third
            )
            .await
            .is_err()
        );
        let accepted = reconfirmation(
            &pool,
            &fixture.account,
            &subject,
            Some(&pending.candidate_digest),
            Some(&signature),
            third,
        )
        .await
        .unwrap();
        assert_eq!(accepted.candidate_pop_signature.as_ref(), Some(&signature));
        let early = third + jiff::SignedDuration::from_millis(899_999);
        assert!(
            register_reconfirmation(&pool, &device(3), &propose(early).pop_input(), early)
                .await
                .is_err()
        );
        let later = third + jiff::SignedDuration::from_secs(900);
        assert!(
            reconfirmation(&pool, &fixture.account, &subject, None, None, later)
                .await
                .is_err()
        );
        let next = register_reconfirmation(&pool, &device(3), &propose(later).pop_input(), later)
            .await
            .unwrap();
        assert_ne!(pending.candidate_digest, next.candidate_digest);
        assert!(next.candidate_pop_signature.is_none());
        assert!(
            reconfirmation(
                &pool,
                &fixture.account,
                &subject,
                Some(&next.candidate_digest),
                Some(&signature),
                later
            )
            .await
            .is_err()
        );
        let fresh = propose(later);
        let pop = sign_endpoint_input(&fresh.signing_input().unwrap(), &[82; 32]).unwrap();
        reconfirmation(
            &pool,
            &fixture.account,
            &subject,
            Some(&next.candidate_digest),
            Some(&pop),
            later,
        )
        .await
        .unwrap();
        let proof = fresh.clone().with_candidate_pop(pop.clone()).unwrap();
        let counter = sign_endpoint_input(
            &proof.issuer_signing_input(&fresh, later).unwrap(),
            &[83; 32],
        )
        .unwrap();
        let issuer = next
            .current_endpoint_auth_bundle
            .generation_entries
            .last()
            .unwrap();
        let cert = proof
            .finish(
                &fresh,
                later,
                &issuer.certificate.anchor_signing_key,
                counter,
            )
            .unwrap();
        let mut final_payload = replacement.clone();
        final_payload.authorization_binding_kind = DeviceAuthorizationBindingKind::Reconfirmation;
        final_payload.authorized_by = DeviceOrPrincipalRef::DeviceId(device(3));
        final_payload.authorized_device_generation = 2;
        final_payload.not_before = later;
        final_payload.expires_at = Some(cert.expires_at);
        final_payload.device_signature = None;
        final_payload.endpoint_capability_certificate = Some(cert);
        final_payload.pairing_proof_context = None;
        final_payload.pairing_challenge_transcript_digest = None;
        arkret_signatures::verify_device_authorize_possession(&final_payload, &fixture.account)
            .unwrap();
        let approved = signed(&final_payload);
        let mut conn = pg_conn(&pool).await.unwrap();
        authorize_device(&mut conn, &approved, later, None)
            .await
            .unwrap();
        let restored =
            resolve_in_connection(&mut conn, &fixture.account, &approved.event_id, later)
                .await
                .unwrap();
        assert_eq!(restored.bundle.capability_certificates.len(), 1);
        assert_ne!(restored.endpoint_bundle_ref, current.endpoint_bundle_ref);
        assert!(
            authorize_device(&mut conn, &approved, later, None)
                .await
                .is_err()
        );
        drop(conn);
        assert!(
            reconfirmation(&pool, &fixture.account, &subject, None, None, later)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn founding_authority_is_immutable_and_revocation_preserves_historical_proof() {
        let lease = crate::TestDatabase::lease().await;
        let mut conn = pg_conn(&lease.pool()).await.unwrap();
        let fixture =
            DeviceHistoryFixture::new(arkret_wire::Did::new("did:web:station.example").unwrap());
        let event = &fixture.events[1];
        let account = &fixture.account;
        let at = fixture.commits[1].committed_at;
        assert!(authorize_device(&mut conn, event, at, None).await.is_err());
        authorize_device(&mut conn, event, at, Some(&fixture.registration_anchor))
            .await
            .unwrap();
        let entry = resolve_in_connection(&mut conn, account, &event.event_id, at)
            .await
            .unwrap();
        let id = &entry.endpoint_bundle_ref;
        assert_eq!(by_id_in_connection(&mut conn, id).await.unwrap(), entry);
        assert!(
            authorization_original(
                &mut conn,
                account,
                &event.event_id,
                at + jiff::SignedDuration::from_millis(1)
            )
            .await
            .is_err()
        );
        assert!(
            resolve_in_connection(&mut conn, account, &fixture.events[0].event_id, at)
                .await
                .is_err()
        );
        assert!(
            authorize_device(&mut conn, event, at, Some(&fixture.registration_anchor))
                .await
                .is_err()
        );
        let publication = arkret_models_crypto::RecoveryPolicySetPayload {
            policy_id: fixture.initial_policy.policy_id.clone(),
            value: fixture.initial_policy.clone(),
            recovery_policy_certificate: None,
        };
        let disclosure = fixture.event(
            arkret_wire::EventKind::PolicySet,
            serde_json::to_value(&publication).unwrap(),
        );
        let mut altered = publication.clone();
        altered.value.cooldown_ms = Some(0);
        assert!(
            policy(&mut conn, &disclosure, account, &altered, at)
                .await
                .is_err()
        );
        let mut successor = publication.clone();
        successor.value.policy_revision = 2;
        assert!(
            policy(&mut conn, &disclosure, account, &successor, at)
                .await
                .is_err()
        );
        policy(&mut conn, &disclosure, account, &publication, at)
            .await
            .unwrap();
        assert_eq!(
            resolve_in_connection(&mut conn, account, &event.event_id, at)
                .await
                .unwrap(),
            entry
        );
        let later = at + jiff::SignedDuration::from_secs(1);
        let revoke = fixture.event(arkret_wire::EventKind::DeviceRevoke,serde_json::json!({"device_id":fixture.founding_device_id,"revoked_by":account.principal_id,
        "revoked_at":arkret_canonical::format_timestamp_canonical(later),"reason":"device_lost"}));
        suspend(
            &mut conn,
            &revoke,
            account,
            &fixture.founding_device_id,
            later,
        )
        .await
        .unwrap();
        assert!(
            resolve_in_connection(&mut conn, account, &event.event_id, later)
                .await
                .is_err()
        );
        assert_eq!(
            resolve_in_connection(&mut conn, account, &event.event_id, at)
                .await
                .unwrap(),
            entry
        );
        assert_eq!(by_id_in_connection(&mut conn, id).await.unwrap(), entry);
        assert_eq!(
            authorization_original(&mut conn, account, &event.event_id, at)
                .await
                .unwrap(),
            entry
        );
    }
}

fn invalid(e: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::SchemaViolation(format!("endpoint authority: {e}"))
}
fn reject(e: impl std::fmt::Display) -> WireError {
    WireError::Protocol(format!("endpoint authority: {e}"))
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    authorization: EventId,
    generation: u64,
    subject: EndpointSubject,
    path: Vec<EndpointCapabilityCert>,
    valid_from: Timestamp,
    approval_issued_at: Timestamp,
    valid_until: Option<Timestamp>,
    suspended_at: Option<Timestamp>,
}

impl Grant {
    fn same_runtime(&self, replacement: &EndpointSubject) -> bool {
        matches!((&self.subject, replacement),
            (EndpointSubject::OwnedAgentRuntime {agent_id:a, key_id:k, signing_key:s, verification_method:m, ..},
             EndpointSubject::OwnedAgentRuntime {agent_id:b, key_id:l, signing_key:t, verification_method:n, ..})
            if (a,k,s,m)==(b,l,t,n))
    }

    fn active(&self, at: Timestamp) -> bool {
        (if self.path.is_empty() {
            arkret_wire::ProtocolTimeToleranceScenario::GenerationCert
                .accepts_at(self.valid_from, at)
        } else {
            self.path.last().is_some_and(|cert| {
                cert.not_before == self.valid_from
                    && cert.effective_at(at, Some(self.approval_issued_at))
            })
        }) && self.valid_until.is_none_or(|end| end > at)
            && self.suspended_at.is_none_or(|end| end > at)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    root: EndpointAuthBundle,
    grants: Vec<Grant>,
    // Never publish the private originals or include them in the ledger digest.
    // This cut can use only accepted PCR originals and its own validated write.
    #[serde(skip)]
    verified_policies: Vec<arkret_models_crypto::RecoveryPolicy>,
}
#[derive(diesel::QueryableByName)]
struct Snapshot {
    #[diesel(sql_type=BigInt)]
    revision: i64,
    #[diesel(sql_type=Timestamptz)]
    accepted_at: Timestamp,
    #[diesel(sql_type=Jsonb)]
    state: serde_json::Value,
    #[diesel(sql_type=Text)]
    state_digest: String,
}
#[derive(diesel::QueryableByName)]
struct Original {
    #[diesel(sql_type=Jsonb)]
    original: serde_json::Value,
}

async fn snapshot(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    at: Timestamp,
    write: bool,
) -> PersistenceResult<Option<(i64, Ledger)>> {
    if write {
        let key = arkret_canonical::canonical_json_string(account).map_err(invalid)?;
        sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 2159))")
            .bind::<Text, _>(key)
            .execute(conn)
            .await
            .map_err(PersistenceError::database)?;
    }
    let rows = sql_query(
        "SELECT revision, accepted_at, state, state_digest FROM endpoint_authority_history
         WHERE principal_id=$1
         AND station_id=$2
         AND ($3 OR accepted_at<=$4)
         ORDER BY revision DESC LIMIT 1",
    )
    .bind::<Text, _>(account.principal_id.as_str())
    .bind::<Text, _>(account.station_id.as_str())
    .bind::<diesel::sql_types::Bool, _>(write)
    .bind::<Timestamptz, _>(at)
    .load::<Snapshot>(conn)
    .await
    .map_err(PersistenceError::database)?;
    let Some(row) = rows.into_iter().next() else {
        return Ok(None);
    };
    let revision = row.revision;
    Ok(Some((
        revision,
        checked_ledger(conn, account, at, row).await?,
    )))
}

async fn checked_ledger(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    at: Timestamp,
    row: Snapshot,
) -> PersistenceResult<Ledger> {
    if row.accepted_at > at
        || row.state_digest != arkret_canonical::canonical_sha256(&row.state).map_err(invalid)?
    {
        return Err(invalid("ledger digest or time fence mismatch"));
    }
    let mut ledger: Ledger = serde_json::from_value(row.state).map_err(invalid)?;
    if &ledger.root.account_id != account || !ledger.root.capability_certificates.is_empty() {
        return Err(invalid("account mismatch"));
    }
    ledger.root.validate_shape().map_err(invalid)?;
    if ledger.root.generation_entries.iter().any(|generation| {
        generation
            .policy_updates
            .iter()
            .any(|update| update.policy.not_before > at)
    }) {
        // A read or another write during the skew window reuses the accepted
        // original. A missing or mismatched row cannot establish early effect.
        let originals = sql_query(
            "SELECT raw_payload AS original FROM recovery_policies
             WHERE principal_id=$1 AND station_id=$2 AND accepted_at <= $3 AND issued_at > $3",
        )
        .bind::<Text, _>(account.principal_id.as_str())
        .bind::<Text, _>(account.station_id.as_str())
        .bind::<Timestamptz, _>(at)
        .load::<Original>(conn)
        .await
        .map_err(PersistenceError::database)?;
        for row in originals {
            ledger
                .verified_policies
                .push(serde_json::from_value(row.original).map_err(invalid)?);
        }
    }
    Ok(ledger)
}

/// Select the authorization revision itself. A policy committed later, even
/// in the same millisecond, must not replace a Device's historical original.
/// Callers separately verify current eligibility at the business cut.
pub(crate) async fn authorization_original(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    authorization: &EventId,
    accepted_at: Timestamp,
) -> PersistenceResult<EndpointAuthBundleEntry> {
    let row = sql_query(
        "SELECT revision, accepted_at, state, state_digest FROM endpoint_authority_history
         WHERE source_event_id=$1 AND principal_id=$2 AND station_id=$3 AND accepted_at=$4",
    )
    .bind::<Text, _>(authorization.as_str())
    .bind::<Text, _>(account.principal_id.as_str())
    .bind::<Text, _>(account.station_id.as_str())
    .bind::<Timestamptz, _>(accepted_at)
    .get_result::<Snapshot>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let ledger = checked_ledger(conn, account, accepted_at, row).await?;
    let grant = ledger
        .grants
        .iter()
        .find(|g| &g.authorization == authorization)
        .ok_or_else(|| invalid("missing original authorization"))?;
    let original = ledger.verified_entry(grant, accepted_at)?;
    by_id_in_connection(conn, &original.endpoint_bundle_ref).await
}

pub(crate) async fn resolve(
    pool: &PgPool,
    account: &AccountId,
    authorization: &EventId,
    at: Timestamp,
) -> PersistenceResult<EndpointAuthBundleEntry> {
    let mut conn = pg_conn(pool).await?;
    resolve_in_connection(&mut conn, account, authorization, at).await
}
pub(crate) async fn resolve_in_connection(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    authorization: &EventId,
    at: Timestamp,
) -> PersistenceResult<EndpointAuthBundleEntry> {
    let (_, ledger) = snapshot(conn, account, at, false)
        .await?
        .ok_or_else(|| invalid("no accepted account generation"))?;
    let grant = ledger
        .grants
        .iter()
        .find(|g| &g.authorization == authorization)
        .ok_or_else(|| invalid("unknown endpoint authorization"))?;
    ledger.verified_entry(grant, at)
}
pub(crate) async fn by_id(
    pool: &PgPool,
    id: &EndpointBundleRef,
) -> PersistenceResult<EndpointAuthBundleEntry> {
    let mut conn = pg_conn(pool).await?;
    by_id_in_connection(&mut conn, id).await
}
pub(crate) async fn by_id_in_connection(
    conn: &mut AsyncPgConnection,
    id: &EndpointBundleRef,
) -> PersistenceResult<EndpointAuthBundleEntry> {
    let row = sql_query(
        "SELECT original FROM endpoint_authority_bundles
         WHERE endpoint_bundle_ref=$1
         UNION SELECT original FROM endpoint_remote_bundles
         WHERE endpoint_bundle_ref=$1",
    )
    .bind::<Text, _>(id.as_str())
    .get_result::<Original>(conn)
    .await
    .map_err(PersistenceError::database)?;
    let entry: EndpointAuthBundleEntry = serde_json::from_value(row.original).map_err(invalid)?;
    entry.validate_content_address().map_err(invalid)?;
    if &entry.endpoint_bundle_ref != id {
        return Err(invalid("stored bundle ID differs"));
    }
    Ok(entry)
}
const INSERT_AUTHORITY_HISTORY: &str = "
    INSERT INTO endpoint_authority_history(principal_id, station_id, revision, accepted_at, source_event_id, state, state_digest)
    VALUES($1,$2,$3,$4,$5,$6,$7)";

impl Ledger {
    fn generation(&self) -> PersistenceResult<u64> {
        self.root
            .generation_entries
            .last()
            .map(|g| g.certificate.device_generation)
            .ok_or_else(|| invalid("missing generation"))
    }
    fn verified_entry(
        &self,
        grant: &Grant,
        at: Timestamp,
    ) -> PersistenceResult<EndpointAuthBundleEntry> {
        if grant.generation != self.generation()? || !grant.active(at) {
            return Err(invalid("inactive endpoint"));
        }
        let mut bundle = self.root.clone();
        bundle.capability_certificates = grant.path.clone();
        let entry = EndpointAuthBundleEntry {
            endpoint_bundle_ref: bundle.content_ref().map_err(invalid)?,
            bundle,
        };
        let pins = arkret_wire::EndpointAuthPins::default();
        let shared =
            arkret_identity::WebvhEndpointVerifier::new(&entry, &self.root.account_id, at, &pins)
                .map_err(invalid)?;
        let verifier = AcceptedVerifier {
            shared: shared.with_verified_recovery_policies(&self.verified_policies),
            ledger: self,
            cut: at,
        };
        verify_endpoint_auth_bundle(&entry, &self.root.account_id, &grant.subject, at, &verifier)
            .map_err(invalid)?;
        Ok(entry)
    }
    async fn persist(
        &self,
        conn: &mut AsyncPgConnection,
        event: &Event,
        at: Timestamp,
        revision: i64,
    ) -> PersistenceResult<()> {
        let account = &self.root.account_id;
        let state = serde_json::to_value(self).map_err(invalid)?;
        let digest = arkret_canonical::canonical_sha256(&state).map_err(invalid)?;
        sql_query(INSERT_AUTHORITY_HISTORY)
            .bind::<Text, _>(account.principal_id.as_str())
            .bind::<Text, _>(account.station_id.as_str())
            .bind::<BigInt, _>(
                revision
                    .checked_add(1)
                    .ok_or_else(|| invalid("revision exhausted"))?,
            )
            .bind::<Timestamptz, _>(at)
            .bind::<Text, _>(event.event_id.as_str())
            .bind::<Jsonb, _>(state)
            .bind::<Text, _>(digest)
            .execute(conn)
            .await
            .map_err(PersistenceError::database)?;
        let current = self.generation()?;
        for grant in &self.grants {
            if grant.generation != current
                || !grant.active(at)
                || grant.path.iter().any(|cert| cert.expires_at <= at)
            {
                continue;
            }
            let entry = self.verified_entry(grant, at)?;
            let original = serde_json::to_value(&entry).map_err(invalid)?;
            let written = sql_query(
                "INSERT INTO endpoint_authority_bundles(endpoint_bundle_ref, original, source_event_id)
         VALUES($1,$2,$3)
         ON CONFLICT(endpoint_bundle_ref)
         DO UPDATE SET original=EXCLUDED.original
         WHERE endpoint_authority_bundles.original=EXCLUDED.original",
            )
            .bind::<Text, _>(entry.endpoint_bundle_ref.as_str())
            .bind::<Jsonb, _>(original)
            .bind::<Text, _>(event.event_id.as_str())
            .execute(conn)
            .await
            .map_err(PersistenceError::database)?;
            if written != 1 {
                return Err(invalid("conflicting bundle original"));
            }
        }
        Ok(())
    }
}

fn subject_device(s: &EndpointSubject) -> Option<&DeviceId> {
    if let EndpointSubject::HumanDevice { device_id, .. } = s {
        Some(device_id)
    } else {
        None
    }
}

struct AcceptedVerifier<'a> {
    shared: arkret_identity::WebvhEndpointVerifier<'a>,
    ledger: &'a Ledger,
    cut: Timestamp,
}
impl EndpointAuthorityVerifier for AcceptedVerifier<'_> {
    fn approval_issued_at(&self, cert: &EndpointCapabilityCert) -> Option<Timestamp> {
        self.ledger
            .grants
            .iter()
            .find(|grant| grant.path.last() == Some(cert))
            .map(|grant| grant.approval_issued_at)
    }
    fn verify_control_history(
        &self,
        account: &AccountId,
        history: &ResolutionMethodHistoryEvidence,
    ) -> arkret_wire::Result<()> {
        self.shared.verify_control_history(account, history)
    }
    fn verify_generation_fence(&self, cert: &AccountGenerationCert) -> arkret_wire::Result<()> {
        self.shared.verify_generation_fence(cert)
    }
    fn verify_policy_fence(
        &self,
        account: &AccountId,
        policy: &EndpointRecoveryPolicyCore,
    ) -> arkret_wire::Result<()> {
        self.shared.verify_policy_fence(account, policy)
    }
    fn verify_device_at(
        &self,
        account: &AccountId,
        generation: u64,
        device: &DeviceId,
        at: Timestamp,
    ) -> arkret_wire::Result<()> {
        self.shared
            .verify_device_at(account, generation, device, at)?;
        if !self.ledger.grants.iter().any(|g| {
            g.generation == generation
                && subject_device(&g.subject) == Some(device)
                && g.active(at)
                && (at <= self.cut || g.active(self.cut))
        }) {
            return Err(reject("device authority inactive"));
        }
        Ok(())
    }
    fn authorized_keys(
        &self,
        account: &AccountId,
        statement: AuthorityStatement<'_>,
        previous: Option<&EndpointRecoveryPolicyCore>,
        proof: &EndpointAuthorityProof,
    ) -> arkret_wire::Result<Vec<PublicKeyMaterial>> {
        let (at, generation) = match &statement {
            AuthorityStatement::Generation(cert) => (
                cert.issued_at,
                cert.device_generation
                    .checked_sub(1)
                    .ok_or_else(|| reject("zero generation"))?,
            ),
            AuthorityStatement::Policy(cert) => (cert.policy.not_before, cert.device_generation),
        };
        if previous.is_none()
            && (generation != 0 || proof.method != EndpointAuthorityMethod::DidRoot)
        {
            return Err(reject("initial authorization requires DID update keys"));
        }
        for witness in &proof.device_witnesses {
            if !self.ledger.grants.iter().any(|g| {
                g.generation == generation
                    && g.active(at)
                    && g.path == *witness
                    && subject_device(&g.subject).is_some()
            }) {
                return Err(reject("quorum witness not accepted"));
            }
        }
        self.shared
            .authorized_keys(account, statement, previous, proof)
    }
}

pub(crate) async fn authorize_device(
    conn: &mut AsyncPgConnection,
    event: &Event,
    at: Timestamp,
    anchor: Option<&arkret_models_identity::PrincipalRegistrationAnchor>,
) -> PersistenceResult<()> {
    let account = event
        .actor_id
        .as_account_id()
        .ok_or_else(|| invalid("not an account"))?;
    let p: DeviceAuthorizePayload =
        serde_json::from_value(serde_json::to_value(&event.payload).map_err(invalid)?)
            .map_err(invalid)?;
    let signing_key = arkret_canonical::decode_ed25519_multibase(
        p.device_public_key_did
            .as_str()
            .strip_prefix("did:key:")
            .ok_or_else(|| invalid("missing did:key"))?,
    )
    .map_err(invalid)?;
    let hpke =
        arkret_canonical::decode_multibase_base58btc(p.hpke_key.as_str()).map_err(invalid)?;
    let key = hpke
        .strip_prefix(&[0xec, 0x01])
        .filter(|bytes| bytes.len() == 32)
        .ok_or_else(|| invalid("invalid X25519 multikey"))?;
    let subject = EndpointSubject::HumanDevice {
        device_id: p.device_id.clone(),
        signing_key: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            signing_key,
        ))
        .map_err(invalid)?,
        hpke_key: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(key))
            .map_err(invalid)?,
        algorithms: p.algorithms.iter().map(|v| v.as_str().to_owned()).collect(),
    };
    let previous = snapshot(conn, account, at, true).await?;
    let (revision, mut ledger) = match (previous, anchor) {
        (
            None,
            Some(arkret_models_identity::PrincipalRegistrationAnchor::WebvhRegistration {
                normalized_did_document,
                log_entries,
                witness_records,
                ..
            }),
        ) if p.authorization_binding_kind == DeviceAuthorizationBindingKind::RegistrationAnchor => {
            let history = arkret_identity::build_webvh_method_history_evidence(
                normalized_did_document,
                log_entries
                    .iter()
                    .map(serde_json::to_value)
                    .collect::<Result<_, _>>()
                    .map_err(invalid)?,
                witness_records
                    .iter()
                    .map(serde_json::to_value)
                    .collect::<Result<_, _>>()
                    .map_err(invalid)?,
            )
            .map_err(invalid)?;
            (
                0,
                Ledger {
                    root: EndpointAuthBundle {
                        service_resolutions: Vec::new(),
                        account_id: account.clone(),
                        did_webvh_control_proof: history,
                        generation_entries: Vec::new(),
                        capability_certificates: Vec::new(),
                    },
                    grants: Vec::new(),
                    verified_policies: Vec::new(),
                },
            )
        }
        (Some(old), None) => old,
        _ => return Err(invalid("missing or conflicting registration anchor")),
    };
    let path = match (
        p.authorization_binding_kind,
        p.account_generation_certificate,
        p.endpoint_capability_certificate,
    ) {
        (
            DeviceAuthorizationBindingKind::RegistrationAnchor
            | DeviceAuthorizationBindingKind::PcrRecovery,
            Some(cert),
            None,
        ) => {
            if cert.issued_at != p.not_before
                || cert.account_id != *account
                || cert.device_generation != p.authorized_device_generation
                || cert.device_generation
                    != u64::try_from(ledger.root.generation_entries.len()).map_err(invalid)? + 1
            {
                return Err(invalid("generation or issuance mismatch"));
            }
            if let Some(prior) = ledger.root.generation_entries.last() {
                let inherited = prior
                    .policy_updates
                    .last()
                    .map_or(&prior.certificate.initial_recovery_policy, |update| {
                        &update.policy
                    });
                let digest =
                    Hash::new(arkret_canonical::canonical_sha256(inherited).map_err(invalid)?)
                        .map_err(invalid)?;
                if &cert.initial_recovery_policy != inherited
                    || cert.previous_policy_digest.as_ref() != Some(&digest)
                {
                    return Err(invalid(
                        "generation change cannot modify the accepted recovery policy",
                    ));
                }
            }
            append_service_history(
                conn,
                &mut ledger.root,
                &cert.authority_proof,
                cert.issued_at,
            )
            .await?;
            ledger
                .root
                .generation_entries
                .push(EndpointGenerationEntry {
                    certificate: cert,
                    policy_updates: Vec::new(),
                });
            Vec::new()
        }
        (
            DeviceAuthorizationBindingKind::AcceptedDevice
            | DeviceAuthorizationBindingKind::Reconfirmation,
            None,
            Some(cert),
        ) => {
            let reconfirmation =
                p.authorization_binding_kind == DeviceAuthorizationBindingKind::Reconfirmation;
            let survivor = ledger
                .grants
                .iter()
                .rev()
                .find(|g| subject_device(&g.subject) == Some(&p.device_id))
                .is_some_and(|g| g.generation < p.authorized_device_generation);
            if reconfirmation != survivor {
                return Err(invalid("wrong device authorization branch for survivor"));
            }
            if !matches!(&p.authorized_by,arkret_models_kernel::events_payloads::device_identity::DeviceOrPrincipalRef::DeviceId(issuer) if issuer==&cert.issuer_device_id)
                || cert.device_generation != p.authorized_device_generation
                || ledger.generation()? != p.authorized_device_generation
                || cert.not_before != p.not_before
                || p.expires_at != Some(cert.expires_at)
            {
                return Err(invalid("device window differs"));
            }
            validate_frozen_approval(conn, &cert, at, reconfirmation).await?;
            ledger.delegation(cert, at, event.created_at)?
        }
        _ => return Err(invalid("wrong certificate branch")),
    };
    let grant = Grant {
        authorization: event.event_id.clone(),
        generation: p.authorized_device_generation,
        subject,
        path,
        valid_from: p.not_before,
        approval_issued_at: event.created_at,
        valid_until: p.expires_at,
        suspended_at: None,
    };
    let renewing = ledger.replace_device(&grant, at)?;
    ledger.insert_grant(grant, at, renewing)?;
    ledger.persist(conn, event, at, revision).await
}
impl Ledger {
    fn delegation(
        &self,
        cert: EndpointCapabilityCert,
        at: Timestamp,
        approval_issued_at: Timestamp,
    ) -> PersistenceResult<Vec<EndpointCapabilityCert>> {
        let issuer = self
            .grants
            .iter()
            .find(|g| {
                g.generation == cert.device_generation
                    && subject_device(&g.subject) == Some(&cert.issuer_device_id)
                    && g.active(at)
                    && g.active(cert.not_before)
            })
            .ok_or_else(|| invalid("unknown or inactive issuer"))?;
        cert.validate_approved_acceptance(
            at,
            issuer.path.len(),
            issuer.valid_until,
            None,
            Some(approval_issued_at),
        )
        .map_err(invalid)?;
        self.verified_entry(issuer, at)?;
        let mut path = issuer.path.clone();
        path.push(cert);
        Ok(path)
    }
    // A fresh candidate PoP and issuer signature are checked by insert_grant.
    // Neither a stale certificate nor an approval by a former parent can be
    // carried through a generation change. Preserve every previous cut.
    fn replace_device(&mut self, grant: &Grant, at: Timestamp) -> PersistenceResult<bool> {
        let Some(device) = subject_device(&grant.subject) else {
            return Ok(false);
        };
        let Some(prior) = self
            .grants
            .iter()
            .rev()
            .find(|g| subject_device(&g.subject) == Some(device))
        else {
            return Ok(false);
        };
        if prior.subject != grant.subject
            || prior.suspended_at.is_some()
            || grant.path.is_empty()
            || prior.valid_from >= grant.valid_from
            || prior.generation > grant.generation
            || prior.generation == grant.generation && (prior.path.is_empty() || !prior.active(at))
        {
            return Err(invalid(
                "device replacement requires a fresh, independently approved active identity",
            ));
        }
        let previous = prior.generation;
        for existing in &mut self.grants {
            if existing.generation == previous
                && existing.suspended_at.is_none()
                && (subject_device(&existing.subject) == Some(device)
                    || existing.path.iter().any(|c| &c.issuer_device_id == device))
            {
                existing.suspended_at = Some(at);
            }
        }
        Ok(true)
    }

    fn insert_grant(
        &mut self,
        grant: Grant,
        at: Timestamp,
        renewal: bool,
    ) -> PersistenceResult<()> {
        if let Some(previous) = self
            .grants
            .iter()
            .rev()
            .find(|g| g.subject.signing_key() == grant.subject.signing_key())
        {
            if !renewal
                || previous.suspended_at != Some(at)
                || (previous.subject != grant.subject && !previous.same_runtime(&grant.subject))
            {
                return Err(invalid("duplicate key or endpoint"));
            }
        }
        self.grants.push(grant);
        self.verified_entry(
            self.grants.last().ok_or_else(|| invalid("missing grant"))?,
            at,
        )?;
        Ok(())
    }
}

fn policy_start_allowed(
    start: Timestamp,
    issued_at: Timestamp,
    cut: Timestamp,
    update: bool,
) -> bool {
    use arkret_wire::ProtocolTimeToleranceScenario as Clock;
    // Initial disclosure may follow the already signed founding generation.
    // A signed update, including revocation, must fit both sides of the window.
    if start == issued_at && (update || start > cut) {
        Clock::PolicyRepublication.accepts_at(start, cut)
    } else {
        Clock::ScheduledAuthorization.accepts_at(start, cut)
    }
}

pub(crate) async fn policy(
    conn: &mut AsyncPgConnection,
    event: &Event,
    account: &AccountId,
    p: &arkret_models_crypto::RecoveryPolicySetPayload,
    at: Timestamp,
) -> PersistenceResult<()> {
    let (revision, mut ledger) = snapshot(conn, account, at, true)
        .await?
        .ok_or_else(|| invalid("no accepted account generation"))?;
    let value = &p.value;
    let generation = ledger.generation()?;
    let current = ledger
        .root
        .generation_entries
        .last()
        .ok_or_else(|| invalid("missing account generation"))?;
    // The first PCR publication discloses the signed policy already committed
    // by the founding root. Only a successor advances the certificate chain.
    let core = match &p.recovery_policy_certificate {
        None if generation == 1
            && current.policy_updates.is_empty()
            && value.policy_revision == 1
            && value.supersedes_id.is_none() =>
        {
            &current.certificate.initial_recovery_policy
        }
        Some(cert) if cert.account_id == *account && cert.device_generation == generation => {
            &cert.policy
        }
        _ => return Err(invalid("missing or mismatched recovery policy certificate")),
    };
    let custody = if value
        .methods
        .iter()
        .any(|m| matches!(m, RecoveryMethod::TrustedRecoveryService { .. }))
    {
        arkret_wire::EndpointCustodyMode::EnterpriseCustodial
    } else {
        arkret_wire::EndpointCustodyMode::SelfCustodial
    };
    if value.account_id != *account
        || p.policy_id != value.policy_id
        || core.policy_revision != value.policy_revision
        || core.policy_digest.as_str()
            != arkret_canonical::canonical_sha256(value).map_err(invalid)?
        || core.custody_mode != custody
        || core.methods != value.methods
        || core.cooldown_ms != value.cooldown_ms.unwrap_or(0)
        || core.not_before != value.not_before.unwrap_or(value.issued_at)
        || core.expires_at != value.expires_at
        || !policy_start_allowed(
            core.not_before,
            value.issued_at,
            at,
            p.recovery_policy_certificate.is_some(),
        )
    {
        return Err(invalid("policy projection differs"));
    }
    if let Some(cert) = &p.recovery_policy_certificate {
        let prior = current
            .policy_updates
            .last()
            .map_or(&current.certificate.initial_recovery_policy, |previous| {
                &previous.policy
            });
        if prior.methods.is_empty() && !cert.policy.methods.is_empty() {
            let approval = cert
                .republication_device_approval
                .as_ref()
                .ok_or_else(|| invalid("missing independent republication approval"))?;
            let path = &approval.capability_path;
            let accepted = (0..=path.len()).all(|depth| {
                let device = if depth == 0 {
                    &current.certificate.anchor_device_id
                } else {
                    let hop = &path[depth - 1];
                    if at < hop.not_before || at >= hop.expires_at {
                        return false;
                    }
                    let EndpointSubject::HumanDevice { device_id, .. } = &hop.endpoint_subject else {
                        return false;
                    };
                    device_id
                };
                (depth != path.len() || device == &approval.approver_device_id)
                    && ledger.grants.iter().any(|grant| {
                        grant.generation == generation
                            && grant.active(at)
                            && grant.path.as_slice() == &path[..depth]
                            && matches!(&grant.subject, EndpointSubject::HumanDevice { device_id, .. } if device_id == device)
                    })
            });
            if !accepted {
                return Err(invalid(
                    "republication approval device or delegation inactive at acceptance",
                ));
            }
        }
        append_service_history(
            conn,
            &mut ledger.root,
            &cert.authority_proof,
            cert.policy.not_before,
        )
        .await?;
        ledger
            .root
            .generation_entries
            .last_mut()
            .ok_or_else(|| invalid("empty history"))?
            .policy_updates
            .push(cert.clone());
    }
    // Both verified_entry and persist revalidate the whole chain before the
    // enclosing transaction inserts the immutable recovery_policies row.
    ledger.verified_policies.push(value.clone());
    let current = ledger.generation()?;
    let anchor = ledger
        .grants
        .iter()
        .find(|g| g.generation == current && g.path.is_empty())
        .ok_or_else(|| invalid("no current anchor"))?;
    ledger.verified_entry(anchor, at)?;
    ledger.persist(conn, event, at, revision).await
}

pub(crate) async fn suspend(
    conn: &mut AsyncPgConnection,
    event: &Event,
    account: &AccountId,
    device: &DeviceId,
    at: Timestamp,
) -> PersistenceResult<()> {
    let Some((revision, mut ledger)) = snapshot(conn, account, at, true).await? else {
        return Ok(());
    };
    let generation = ledger.generation()?;
    let anchor = &ledger
        .root
        .generation_entries
        .last()
        .ok_or_else(|| invalid("missing generation"))?
        .certificate
        .anchor_device_id;
    let mut changed = false;
    for g in &mut ledger.grants {
        if g.generation == generation
            && g.suspended_at.is_none()
            && (device == anchor
                || subject_device(&g.subject) == Some(device)
                || g.path.iter().any(|c| &c.issuer_device_id == device))
        {
            g.suspended_at = Some(at);
            changed = true
        }
    }
    if changed {
        ledger.persist(conn, event, at, revision).await?;
    }
    Ok(())
}

/// Hold the same controller lock as grant, revoke and generation changes until
/// the consume transaction commits. An older instance never inherits renewal.
pub(crate) async fn agent_consume_deadline(
    conn: &mut AsyncPgConnection,
    controller: &AccountId,
    agent_id: &arkret_wire::DidCoreId,
    method: &arkret_wire::DidUrl,
    authorization: &EventId,
) -> PersistenceResult<Timestamp> {
    let denied =
        || PersistenceError::Conflict(coland_storage::ConflictCode::DeviceUnauthorized.to_string());
    let (_, ledger) = snapshot(conn, controller, Timestamp::now(), true)
        .await?
        .ok_or_else(denied)?;
    let generation = ledger.generation()?;
    let grant = ledger
        .grants
        .iter()
        .find(|grant| {
            grant.authorization == *authorization
                && grant.generation == generation
                && grant.suspended_at.is_none()
                && matches!(&grant.subject, EndpointSubject::OwnedAgentRuntime {
                agent_id: id, verification_method, ..
            } if id == agent_id && verification_method == method)
        })
        .ok_or_else(denied)?;
    let end = grant
        .path
        .iter()
        .map(|cert| cert.expires_at)
        .chain(grant.valid_until)
        .min()
        .ok_or_else(denied)?;
    let at = Timestamp::now();
    if at >= end {
        return Err(PersistenceError::Conflict(
            coland_storage::ConflictCode::AgentKeyAuthorizationExpired.to_string(),
        ));
    }
    ledger.verified_entry(grant, at)?;
    Ok(end)
}

pub(crate) async fn agent(
    conn: &mut AsyncPgConnection,
    event: &Event,
    controller: &AccountId,
    at: Timestamp,
) -> PersistenceResult<()> {
    use arkret_models_collaboration::events_payloads::agent::{
        AgentKeyAuthorizePayload, AgentKeyRevokePayload,
    };
    let (revision, mut ledger) = snapshot(conn, controller, at, true)
        .await?
        .ok_or_else(|| invalid("missing controller generation"))?;
    let generation = ledger.generation()?;
    let value = serde_json::to_value(&event.payload).map_err(invalid)?;
    match event.kind {
        arkret_wire::EventKind::AgentKeyAuthorize => {
            let p: AgentKeyAuthorizePayload = serde_json::from_value(value).map_err(invalid)?;
            let cert = p
                .endpoint_capability_certificate
                .ok_or_else(|| invalid("missing runtime certificate"))?;
            let subject = cert.endpoint_subject.clone();
            let EndpointSubject::OwnedAgentRuntime {
                agent_id,
                key_id,
                verification_method,
                signing_key,
                agent_key_scope_digest,
            } = &subject
            else {
                return Err(invalid("not an Agent capability"));
            };
            if agent_id != &p.agent_id
                || key_id.as_str() != p.key_id.as_str()
                || verification_method != &p.public_key.verification_method
                || signing_key != &p.public_key.key
                || agent_key_scope_digest.as_str()
                    != arkret_canonical::canonical_sha256(&p.agent_key_scope).map_err(invalid)?
                || cert.not_before != p.issued_at
                // The signed authorization may be shorter than the certificate
                // or omit its own limit. The ledger also verifies the full path.
                || p.expires_at.is_some_and(|end| end <= p.issued_at || at >= end)
                || p.accountable_principal_id != controller.principal_id
            {
                return Err(invalid("Agent capability binding differs"));
            }
            let survivor = ledger
                .grants
                .iter()
                .rev()
                .find(|g| g.subject.signing_key() == subject.signing_key())
                .is_some_and(|g| g.generation < generation);
            validate_frozen_approval(conn, &cert, at, survivor).await?;
            let path = ledger.delegation(cert, at, p.issued_at)?;
            let mut renewal = false;
            for g in &mut ledger.grants {
                let active = g.suspended_at.is_none()
                    && matches!(&g.subject,EndpointSubject::OwnedAgentRuntime{agent_id:previous,..} if previous==agent_id);
                let survivor = g.generation < generation
                    && g.suspended_at.is_none()
                    && g.same_runtime(&subject);
                if active || survivor {
                    renewal |= g.same_runtime(&subject) && p.issued_at > g.valid_from;
                    g.suspended_at = Some(at)
                }
            }
            ledger.insert_grant(
                Grant {
                    authorization: event.event_id.clone(),
                    generation,
                    subject,
                    path,
                    valid_from: p.issued_at,
                    approval_issued_at: p.issued_at,
                    valid_until: p.expires_at,
                    suspended_at: None,
                },
                at,
                renewal,
            )?;
        }
        arkret_wire::EventKind::AgentKeyRevoke => {
            let p: AgentKeyRevokePayload = serde_json::from_value(value).map_err(invalid)?;
            for g in &mut ledger.grants {
                if g.generation == generation
                    && g.suspended_at.is_none()
                    && matches!(&g.subject,EndpointSubject::OwnedAgentRuntime{agent_id,key_id,..} if *agent_id==p.agent_id && key_id.as_str()==p.key_id.as_str())
                {
                    g.suspended_at = Some(at)
                }
            }
        }
        _ => return Err(invalid("unexpected Agent event")),
    }
    ledger.persist(conn, event, at, revision).await
}

pub(crate) async fn cache_remote(
    pool: &PgPool,
    entry: &EndpointAuthBundleEntry,
    account: &AccountId,
    device: &DeviceId,
    authorization: &EventId,
    at: Timestamp,
) -> PersistenceResult<()> {
    use crate::{AsyncConnection, PgTransactionError};
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        retain_remote(conn, entry, account, device, authorization, at).await
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}
const RETAIN_REMOTE: &str = "
    INSERT INTO endpoint_remote_bundles(endpoint_bundle_ref, account_key, authorization_ref, original, observed_at)
    VALUES($1,$2,$3,$4,$5)
    ON CONFLICT(endpoint_bundle_ref)
    DO UPDATE SET observed_at=GREATEST(endpoint_remote_bundles.observed_at,EXCLUDED.observed_at)
    WHERE endpoint_remote_bundles.original=EXCLUDED.original
    AND endpoint_remote_bundles.authorization_ref=EXCLUDED.authorization_ref";

pub(crate) fn remote_subject(
    entry: &EndpointAuthBundleEntry,
) -> PersistenceResult<EndpointSubject> {
    let anchor = &entry
        .bundle
        .generation_entries
        .last()
        .ok_or_else(|| invalid("empty generation history"))?
        .certificate;
    let subject = match entry.bundle.capability_certificates.last() {
        Some(cert) => cert.endpoint_subject.clone(),
        None => EndpointSubject::HumanDevice {
            device_id: anchor.anchor_device_id.clone(),
            signing_key: anchor.anchor_signing_key.clone(),
            hpke_key: anchor.anchor_hpke_key.clone(),
            algorithms: anchor.anchor_algorithms.clone(),
        },
    };
    Ok(subject)
}

/// Archive the exact dictionary with the verified relay history. Roster reads
/// must still be able to prove the Add after the claim ledger expires.
pub(crate) async fn retain_claim_bundles(
    conn: &mut AsyncPgConnection,
    outcome: &arkret_models_crypto::KeyPackagesClaimResponseBody,
) -> Result<(), crate::PgTransactionError> {
    arkret_wire::validate_endpoint_auth_dictionary(
        &outcome.endpoint_auth_bundles,
        outcome
            .claims
            .iter()
            .filter_map(|r| r.claim_attestation.endpoint_bundle_ref.as_ref()),
    )
    .map_err(invalid)?;
    for record in &outcome.claims {
        let proof = &record.claim_attestation;
        let bytes = arkret_canonical::base64url_decode(&record.keypackage).map_err(invalid)?;
        let entry = outcome
            .endpoint_auth_bundles
            .iter()
            .find(|e| Some(&e.endpoint_bundle_ref) == proof.endpoint_bundle_ref.as_ref());
        retain_claim_endpoint(conn, proof, &bytes, entry).await?;
    }
    Ok(())
}

pub(crate) async fn retain_claim_endpoint(
    conn: &mut AsyncPgConnection,
    proof: &arkret_wire::KeyPackageClaimAttestation,
    bytes: &[u8],
    entry: Option<&EndpointAuthBundleEntry>,
) -> Result<(), crate::PgTransactionError> {
    let leaf = arkret_mls::endpoint_bundle_ref_from_key_package_bytes(bytes).map_err(invalid)?;
    if leaf != proof.endpoint_bundle_ref || leaf.as_ref() != entry.map(|e| &e.endpoint_bundle_ref) {
        return Err(invalid("claim and KeyPackage endpoint differ").into());
    }
    let Some(actor) = proof.actor_id.as_account_id() else {
        if leaf.is_some() {
            return Err(invalid("unexpected Realm endpoint bundle").into());
        }
        return Ok(());
    };
    let entry = entry.ok_or_else(|| invalid("missing claim endpoint bundle"))?;
    entry.validate_content_address().map_err(invalid)?;
    let account = &entry.bundle.account_id;
    let subject = remote_subject(entry)?;
    match (&subject, &proof.endpoint) {
        (
            EndpointSubject::HumanDevice { device_id, .. },
            arkret_wire::EndpointId::Device { device_id: target },
        ) if actor == account && target == device_id => {}
        (
            EndpointSubject::OwnedAgentRuntime {
                agent_id,
                verification_method,
                ..
            },
            arkret_wire::EndpointId::AgentRuntime {
                verification_method: target,
            },
        ) if &actor.principal_id == agent_id
            && actor.station_id == account.station_id
            && target == verification_method => {}
        _ => return Err(invalid("claim endpoint subject differs").into()),
    }
    retain_remote_subject(
        conn,
        entry,
        account,
        subject,
        &proof.authorization_event_ref,
        proof.claimed_at,
    )
    .await
}

pub(crate) async fn retain_remote(
    conn: &mut AsyncPgConnection,
    entry: &EndpointAuthBundleEntry,
    account: &AccountId,
    device: &DeviceId,
    authorization: &EventId,
    at: Timestamp,
) -> Result<(), crate::PgTransactionError> {
    let subject = remote_subject(entry)?;
    if subject_device(&subject) != Some(device) {
        return Err(invalid("remote device differs").into());
    }

    retain_remote_subject(conn, entry, account, subject, authorization, at).await
}

pub(crate) async fn retain_remote_subject(
    conn: &mut AsyncPgConnection,
    entry: &EndpointAuthBundleEntry,
    account: &AccountId,
    subject: EndpointSubject,
    authorization: &EventId,
    at: Timestamp,
) -> Result<(), crate::PgTransactionError> {
    let account_key = arkret_canonical::canonical_json_string(account).map_err(invalid)?;
    let original = serde_json::to_value(entry).map_err(invalid)?;
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,2159))")
        .bind::<Text, _>(&account_key)
        .execute(conn)
        .await?;
    let prev = sql_query(
        "SELECT original FROM endpoint_remote_bundles
         WHERE account_key=$1
         ORDER BY observed_at DESC, revision DESC LIMIT 1",
    )
    .bind::<Text, _>(&account_key)
    .load::<Original>(conn)
    .await?;
    let mut pins = arkret_wire::EndpointAuthPins::default();
    if let Some(row) = prev.into_iter().next() {
        let prior: EndpointAuthBundleEntry =
            serde_json::from_value(row.original).map_err(invalid)?;
        prior.validate_content_address().map_err(invalid)?;
        pins.advance(&prior).map_err(invalid)?;
    }
    let verifier =
        arkret_identity::WebvhEndpointVerifier::new(entry, account, at, &pins).map_err(invalid)?;
    verify_endpoint_auth_bundle(entry, account, &subject, at, &verifier).map_err(invalid)?;
    pins.advance(entry).map_err(invalid)?;
    if remote_erasure::sealed(conn, account, &subject, None).await? {
        return Err(remote_erasure::erased().into());
    }
    let affected = sql_query(RETAIN_REMOTE)
        .bind::<Text, _>(entry.endpoint_bundle_ref.as_str())
        .bind::<Text, _>(&account_key)
        .bind::<Text, _>(authorization.as_str())
        .bind::<Jsonb, _>(&original)
        .bind::<Timestamptz, _>(at)
        .execute(conn)
        .await?;
    if affected != 1 {
        return Err(invalid("conflicting peer endpoint original").into());
    }
    Ok(())
}

pub(crate) async fn stream_bundles(
    conn: &mut AsyncPgConnection,
    events: &[arkret_wire::CommittedEventView],
) -> PersistenceResult<Vec<EndpointAuthBundleEntry>> {
    let mut ids = std::collections::BTreeSet::new();
    for view in events {
        if let arkret_wire::CommittedEventView::Full(full) = view
            && full.commit.producer_signer_fact_digest.is_some()
        {
            let fact = crate::producer_signer_keys::producer_source_for_commit_in_connection(
                conn,
                &full.event,
                &full.commit,
            )
            .await?
            .ok_or_else(|| invalid("missing committed producer source"))?;
            if let Some(id) = fact.user_bundle_ref() {
                ids.insert(id.clone());
            }
        }
    }
    let mut entries = Vec::with_capacity(ids.len());
    for id in ids {
        entries.push(by_id_in_connection(conn, &id).await?)
    }
    Ok(entries)
}

/// Verify the certificate at the covering Commit, independent of current
/// account status. A previously seen later authorization remains the fence.
const RETAIN_REPLICA: &str = "
    INSERT INTO endpoint_remote_bundles(endpoint_bundle_ref, account_key, authorization_ref, original, observed_at)
    VALUES($1,$2,$3,$4,$5)
    ON CONFLICT(endpoint_bundle_ref)
    DO UPDATE SET original=EXCLUDED.original
    WHERE endpoint_remote_bundles.original=EXCLUDED.original
    AND endpoint_remote_bundles.authorization_ref=EXCLUDED.authorization_ref";

pub(crate) async fn cached_refs_for_account(
    pool: &PgPool,
    account: &arkret_wire::AccountId,
) -> PersistenceResult<Vec<arkret_wire::EndpointBundleRef>> {
    #[derive(diesel::QueryableByName)]
    struct RefRow {
        #[diesel(sql_type = Text)]
        endpoint_bundle_ref: String,
    }
    let key = arkret_canonical::canonical_json_string(account).map_err(invalid)?;
    let mut conn = pg_conn(pool).await?;
    let rows = sql_query(
        "SELECT endpoint_bundle_ref FROM endpoint_remote_bundles
         WHERE account_key=$1
         ORDER BY endpoint_bundle_ref ASC LIMIT 64",
    )
    .bind::<Text, _>(&key)
    .load::<RefRow>(&mut conn)
    .await
    .map_err(PersistenceError::database)?;
    rows.into_iter()
        .map(|row| arkret_wire::EndpointBundleRef::new(row.endpoint_bundle_ref).map_err(invalid))
        .collect()
}

pub(crate) async fn verify_replica(
    conn: &mut AsyncPgConnection,
    replica: &coland_storage::CommittedReplica,
) -> Result<(), crate::PgTransactionError> {
    verify_replica_endpoint(
        conn,
        replica.producer_signer_fact.as_ref(),
        replica.endpoint_auth_bundle.as_ref(),
        &replica.event,
        &replica.commit,
    )
    .await
}

pub(crate) async fn verify_replica_endpoint(
    conn: &mut AsyncPgConnection,
    fact: Option<&arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>,
    bundle: Option<&EndpointAuthBundleEntry>,
    event: &Event,
    commit: &arkret_wire::StreamCommit,
) -> Result<(), crate::PgTransactionError> {
    verify_replica_endpoint_at_cut(conn, fact, bundle, event, commit, None).await
}

pub(crate) async fn verify_replica_endpoint_at_cut(
    conn: &mut AsyncPgConnection,
    fact: Option<&arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>,
    bundle: Option<&EndpointAuthBundleEntry>,
    event: &Event,
    commit: &arkret_wire::StreamCommit,
    locks: Option<&crate::issued_realm_snapshots::SnapshotEndpointLocks>,
) -> Result<(), crate::PgTransactionError> {
    use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact as Fact;
    let at = commit.committed_at;
    let Some((fact, id)) = fact.and_then(|f| Some((f, f.user_bundle_ref()?))) else {
        if bundle.is_some() {
            return Err(invalid("unrelated replica endpoint evidence").into());
        }
        return Ok(());
    };
    let cached;
    let entry = if let Some(entry) = bundle {
        entry
    } else {
        cached = by_id_in_connection(conn, id).await?;
        &cached
    };
    if &entry.endpoint_bundle_ref != id {
        return Err(invalid("replica certificate ID differs").into());
    }
    entry.validate_content_address().map_err(invalid)?;
    let account = &entry.bundle.account_id;
    let subject = remote_subject(entry)?;
    let authorization =
        match (fact, &subject) {
            (
                Fact::AccountDevice(f),
                EndpointSubject::HumanDevice {
                    device_id,
                    signing_key,
                    ..
                },
            ) if f.actor.as_account_id() == Some(account)
                && &f.device_id == device_id
                && &f.key.public_key_base64url == signing_key =>
            {
                &f.key.authorization_ref.event_id
            }
            (
                Fact::AgentRuntime(f),
                EndpointSubject::OwnedAgentRuntime {
                    agent_id,
                    verification_method,
                    signing_key,
                    ..
                },
            ) if f.actor_id.as_account_id().is_some_and(|a| {
                &a.principal_id == agent_id && a.station_id == account.station_id
            }) && &f.verification_method == verification_method
                && f.public_key_base64url == signing_key.as_str() =>
            {
                &f.authorization_event_ref
            }
            _ => return Err(invalid("replica signer and user certificate differ").into()),
        };
    let key = arkret_canonical::canonical_json_string(account).map_err(invalid)?;
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,2159))")
        .bind::<Text, _>(&key)
        .execute(conn)
        .await?;
    let mut pins = arkret_wire::EndpointAuthPins::default();
    let archived = sql_query(
        "SELECT original FROM endpoint_remote_bundles
         WHERE account_key=$1
         ORDER BY observed_at ASC, revision ASC",
    )
    .bind::<Text, _>(&key)
    .load::<Original>(conn)
    .await?;
    for row in archived {
        let prior: EndpointAuthBundleEntry =
            serde_json::from_value(row.original).map_err(invalid)?;
        prior.validate_content_address().map_err(invalid)?;
        pins.observe_authenticated_history(&prior)
            .map_err(invalid)?;
    }
    match fact {
        Fact::AccountDevice(f) => {
            arkret_identity::account_device_signer_evidence::verify_historical_account_device_user_chain_dual_cut(
                f,
                entry,
                at,
                &pins,
            )
            .map_err(invalid)?;
        }
        Fact::AgentRuntime(f) => {
            if f.accepted_at != at {
                return Err(
                    invalid("Agent runtime fact accepted_at differs from covering Commit").into(),
                );
            }
            let verifier =
                arkret_identity::WebvhEndpointVerifier::new_historical(entry, account, at, &pins)
                    .map_err(invalid)?;
            verify_endpoint_auth_bundle(entry, account, &subject, at, &verifier)
                .map_err(invalid)?;
        }
        _ => return Err(invalid("unexpected user bundle on non-user signer fact").into()),
    }
    pins.observe_authenticated_history(entry).map_err(invalid)?;
    if remote_erasure::sealed(conn, account, &subject, locks).await? {
        return remote_erasure::verify_retained(conn, event, commit, fact, entry, authorization)
            .await;
    }
    let written = sql_query(RETAIN_REPLICA)
        .bind::<Text, _>(id.as_str())
        .bind::<Text, _>(&key)
        .bind::<Text, _>(authorization.as_str())
        .bind::<Jsonb, _>(serde_json::to_value(entry).map_err(invalid)?)
        .bind::<Timestamptz, _>(at)
        .execute(conn)
        .await?;
    if written != 1 {
        return Err(invalid("replica endpoint archive conflict").into());
    }
    Ok(())
}

use arkret_signatures::endpoint_auth::candidate::EndpointCapabilityProposal;
use arkret_signatures::reconfirmation::{
    candidate_pop_digest, candidate_pop_signing_input, verify_response_binding,
};
use arkret_wire::{
    Base64UrlString, EndpointCapabilityCandidatePopInput as WireCandidate,
    EndpointReconfirmationResponseBody, Hash,
};
use coland_storage::EndpointReconfirmation;

#[derive(diesel::QueryableByName)]
struct ReconfirmationRow {
    #[diesel(sql_type=Jsonb)]
    candidate: serde_json::Value,
    #[diesel(sql_type=Text)]
    candidate_digest: String,
    #[diesel(sql_type=diesel::sql_types::Nullable<Text>)]
    candidate_pop_signature: Option<String>,
}

/// Caller holds the PCR authority lock. Keep the account ledger locked until
/// first admission commits. The survivor must not depend on the target.
pub(crate) async fn require_revoke_devices(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    actor: &DeviceId,
    target: &DeviceId,
    at: Timestamp,
) -> PersistenceResult<()> {
    let denied =
        || PersistenceError::Conflict("capability_denied: unauthorized revoke device pair".into());
    let (_, ledger) = snapshot(conn, account, at, true)
        .await?
        .ok_or_else(denied)?;
    let generation = ledger.generation()?;
    let active = |id: &DeviceId| {
        ledger.grants.iter().find(|g| {
            g.generation == generation && g.active(at) && subject_device(&g.subject) == Some(id)
        })
    };
    let author = active(actor).ok_or_else(denied)?;
    let victim = active(target).ok_or_else(denied)?;
    if actor == target
        || !(1..=2).contains(&victim.path.len())
        || author.path.len() > victim.path.len()
    {
        return Err(denied());
    }
    ledger.verified_entry(author, at).map_err(|_| denied())?;
    ledger.verified_entry(victim, at).map_err(|_| denied())?;
    // A qualified author is itself a surviving active Human. Reject a
    // purported author whose delegation depends on the device being removed.
    if author.path.iter().any(|c| &c.issuer_device_id == target) {
        return Err(PersistenceError::Conflict(
            "failed_precondition: no independent authorizing device".into(),
        ));
    }
    Ok(())
}

/// Return only the policy signer's historical authorization, never the active
/// directory. A subsequent revocation does not erase an accepted signature.
pub(crate) async fn recovery_policy_evidence(
    pool: &PgPool,
    policy: &arkret_models_crypto::RecoveryPolicy,
    accepted_at: Timestamp,
    at: Timestamp,
) -> PersistenceResult<(EndpointAuthBundle, Vec<EndpointCapabilityCert>)> {
    let mut conn = pg_conn(pool).await?;
    let (_, ledger) = snapshot(&mut conn, &policy.account_id, at, false)
        .await?
        .ok_or_else(|| invalid("missing recovery policy ledger"))?;
    let generation = policy
        .publishing_generation(&ledger.root)
        .map_err(invalid)?;
    let anchor = &generation.certificate;
    let (_, signer) = policy
        .signature_proof
        .verification_method
        .as_str()
        .split_once('#')
        .ok_or_else(|| invalid("invalid policy signer"))?;
    if signer == anchor.anchor_device_id.as_str() {
        return Ok((ledger.root, vec![]));
    }
    // Reconstruct at acceptance, not at the current cut. Later generation
    // changes and revocations may have removed this grant from the live set.
    let (_, historical) = snapshot(&mut conn, &policy.account_id, accepted_at, false)
        .await?
        .ok_or_else(|| invalid("missing policy signer history"))?;
    let mut matching = historical.grants.iter().filter(|grant| {
        grant.generation == anchor.device_generation
            && grant.active(accepted_at)
            && subject_device(&grant.subject).is_some_and(|id| id.as_str() == signer)
            && !grant.path.is_empty()
            && grant.path.iter().all(|cert| {
                cert.not_before <= policy.issued_at && policy.issued_at < cert.expires_at
            })
    });
    let grant = matching
        .next()
        .ok_or_else(|| invalid("missing historical policy signer path"))?;
    if matching.next().is_some() {
        return Err(invalid("ambiguous policy signer path"));
    }
    historical.verified_entry(grant, accepted_at)?;
    anchor.validate_path(&grant.path).map_err(invalid)?;
    Ok((ledger.root, grant.path.clone()))
}

pub(crate) async fn current_bundle(
    pool: &PgPool,
    account: &AccountId,
    at: Timestamp,
) -> PersistenceResult<EndpointAuthBundle> {
    let mut conn = pg_conn(pool).await?;
    let (_, ledger) = snapshot(&mut conn, account, at, false)
        .await?
        .ok_or_else(|| invalid("missing recovery history"))?;
    let generation = ledger.generation()?;
    let anchor = ledger
        .grants
        .iter()
        .find(|g| g.generation == generation && g.path.is_empty())
        .ok_or_else(|| invalid("current generation lacks anchor"))?;
    // The independently checked immutable prefix remains available for recovery
    // after the anchor was suspended. It never authorizes an operational read.
    ledger.root.validate_shape().map_err(invalid)?;
    if !ledger.root.capability_certificates.is_empty() || anchor.generation != generation {
        return Err(invalid("invalid recovery prefix"));
    }
    Ok(ledger.root)
}

pub(crate) async fn register_reconfirmation(
    pool: &PgPool,
    issuer_device_id: &DeviceId,
    candidate: &WireCandidate,
    at: Timestamp,
) -> PersistenceResult<EndpointReconfirmation> {
    exchange(
        pool,
        &candidate.account_id,
        &candidate.endpoint_subject,
        Some((issuer_device_id, candidate)),
        None,
        None,
        || at,
    )
    .await
}
pub(crate) async fn reconfirmation_request(
    pool: &PgPool,
    request: &arkret_wire::EndpointReconfirmationExchangeRequestBody,
    key: &str,
) -> PersistenceResult<EndpointReconfirmation> {
    let signed = request
        .candidate_digest
        .as_ref()
        .zip(request.candidate_pop_signature.as_ref());
    exchange(
        pool,
        &request.account_id,
        &request.endpoint_subject,
        None,
        signed,
        Some((request, key)),
        Timestamp::now,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn reconfirmation(
    pool: &PgPool,
    account: &AccountId,
    subject: &EndpointSubject,
    digest: Option<&Hash>,
    pop: Option<&Base64UrlString>,
    at: Timestamp,
) -> PersistenceResult<EndpointReconfirmation> {
    let signed = match (digest, pop) {
        (Some(d), Some(p)) => Some((d, p)),
        (None, None) => None,
        _ => return Err(invalid("incomplete candidate confirmation")),
    };
    exchange(pool, account, subject, None, signed, None, || at).await
}

const FREEZE_EXCHANGE: &str = "
    INSERT INTO endpoint_reconfirmations(account_key, generation, subject_digest, candidate, candidate_digest)
    VALUES($1,$2,$3,$4,$5)
    ON CONFLICT(account_key, generation, subject_digest)
    DO UPDATE SET candidate=EXCLUDED.candidate,
    candidate_digest=EXCLUDED.candidate_digest,
    candidate_pop_signature=CASE WHEN endpoint_reconfirmations.candidate=EXCLUDED.candidate
    THEN endpoint_reconfirmations.candidate_pop_signature ELSE NULL END
    WHERE (endpoint_reconfirmations.candidate=EXCLUDED.candidate
    AND endpoint_reconfirmations.candidate_digest=EXCLUDED.candidate_digest)
    OR (endpoint_reconfirmations.candidate->>'candidate_issued_at')::timestamptz <= $6";

const LOAD_EXCHANGE: &str = "
    SELECT candidate, candidate_digest, candidate_pop_signature FROM endpoint_reconfirmations
    WHERE account_key=$1
    AND generation=$2
    AND subject_digest=$3 FOR UPDATE";

const STORE_CONFIRMATION: &str = "
    UPDATE endpoint_reconfirmations SET candidate_pop_signature=$4
    WHERE account_key=$1
    AND generation=$2
    AND subject_digest=$3";

async fn exchange(
    pool: &PgPool,
    account: &AccountId,
    subject: &EndpointSubject,
    proposal: Option<(&DeviceId, &WireCandidate)>,
    signed: Option<(&Hash, &Base64UrlString)>,
    replay: Option<(
        &arkret_wire::EndpointReconfirmationExchangeRequestBody,
        &str,
    )>,
    clock: impl Fn() -> Timestamp + Send + Sync,
) -> PersistenceResult<EndpointReconfirmation> {
    use crate::{AsyncConnection, PgTransactionError};
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        let at = clock();
        let (_, ledger) = snapshot(conn, account, at, true)
            .await?
            .ok_or_else(|| invalid("missing current generation"))?;
        let generation = ledger.generation()?;
        let previous = ledger
            .grants
            .iter()
            .rev()
            .find(|g| g.subject.signing_key() == subject.signing_key())
            .ok_or_else(|| invalid("unknown survivor"))?;
        if generation <= 1
            || previous.generation + 1 != generation
            || previous.suspended_at.is_some()
            || previous.subject != *subject
            || previous.path.is_empty()
            || matches!(subject, EndpointSubject::EphemeralSession { .. })
        {
            return Err(invalid("survivor is not eligible for reconfirmation").into());
        }
        let account_key = arkret_canonical::canonical_json_string(account).map_err(invalid)?;
        let subject_digest = arkret_canonical::canonical_sha256(subject).map_err(invalid)?;
        let generation_key = i64::try_from(generation).map_err(invalid)?;
        if let Some((issuer_device_id, candidate)) = proposal {
            if matches!(
                &candidate.endpoint_subject,
                EndpointSubject::HumanDevice { device_id, .. } if device_id == issuer_device_id
            ) {
                return Err(invalid("issuer cannot reconfirm itself").into());
            }
            let issuer = ledger
                .grants
                .iter()
                .rev()
                .find(|g| {
                    g.generation == generation
                        && subject_device(&g.subject) == Some(issuer_device_id)
                        && g.active(at)
                })
                .ok_or_else(|| invalid("issuer is not active"))?;
            ledger.verified_entry(issuer, at)?;
            if issuer.path.len() >= 2 {
                return Err(invalid("issuer cannot approve candidate window").into());
            }
            candidate_pop_signing_input(candidate).map_err(invalid)?;
            if candidate.device_generation != generation
                || !arkret_wire::ProtocolTimeToleranceScenario::CandidateExchange.accepts_at(candidate.candidate_issued_at,at)
            {
                return Err(invalid("stale or future candidate or rejected generation").into());
            }
            let original = serde_json::to_value(candidate).map_err(invalid)?;
            let digest = candidate_pop_digest(candidate).map_err(invalid)?;
            let written = sql_query(FREEZE_EXCHANGE)
                .bind::<Text, _>(&account_key)
                .bind::<BigInt, _>(generation_key)
                .bind::<Text, _>(&subject_digest)
                .bind::<Jsonb, _>(original)
                .bind::<Text, _>(digest.as_str())
                .bind::<Timestamptz, _>(at + jiff::SignedDuration::from_millis(arkret_wire::ProtocolTimeToleranceScenario::CandidateExchange.rule().min_delta_ms.expect("candidate exchange lower bound")))
                .execute(conn)
                .await?;
            if written != 1 {
                return Err(
                    PersistenceError::Conflict("different pending reconfirmation".into()).into(),
                );
            }
        }
        let row = sql_query(LOAD_EXCHANGE)
            .bind::<Text, _>(&account_key)
            .bind::<BigInt, _>(generation_key)
            .bind::<Text, _>(&subject_digest)
            .load::<ReconfirmationRow>(conn)
            .await?
            .pop()
            .ok_or_else(|| invalid("no pending reconfirmation"))?;
        let candidate: WireCandidate = serde_json::from_value(row.candidate).map_err(invalid)?;
        let digest = candidate_pop_digest(&candidate).map_err(invalid)?;
        if !arkret_wire::ProtocolTimeToleranceScenario::CandidateExchange.accepts_at(candidate.candidate_issued_at,at)
            || candidate.account_id != *account
            || candidate.device_generation != generation
            || candidate.endpoint_subject != *subject
            || digest.as_str() != row.candidate_digest
        {
            return Err(invalid("candidate identity differs").into());
        }
        let mut pop = row
            .candidate_pop_signature
            .map(Base64UrlString::new)
            .transpose()
            .map_err(invalid)?;
        if let Some((expected, signature)) = signed {
            if &digest != expected || pop.as_ref().is_some_and(|p| p != signature) {
                return Err(invalid("conflicting candidate proof").into());
            }
            verify_response_binding(
                &EndpointReconfirmationResponseBody {
                    candidate: candidate.clone(),
                    current_endpoint_auth_bundle: ledger.root.clone(),
                    candidate_pop_signature: Some(signature.clone()),
                },
                at,
            )
            .map_err(invalid)?;
            if pop.is_none() {
                sql_query(STORE_CONFIRMATION)
                    .bind::<Text, _>(&account_key)
                    .bind::<BigInt, _>(generation_key)
                    .bind::<Text, _>(&subject_digest)
                    .bind::<Text, _>(signature.as_str())
                    .execute(conn)
                    .await?;
                pop = Some(signature.clone());
            }
        }
        verify_response_binding(
            &EndpointReconfirmationResponseBody {
                candidate: candidate.clone(),
                current_endpoint_auth_bundle: ledger.root.clone(),
                candidate_pop_signature: pop.clone(),
            },
            at,
        )
        .map_err(invalid)?;
        if let Some((request, key)) = replay {
            // The current survivor and approval were checked under the same ledger lock.
            let now = clock();
            arkret_signatures::reconfirmation::verify_exchange(request, now).map_err(invalid)?;
            let request_digest = arkret_canonical::canonical_sha256(request).map_err(invalid)?;
            let key_digest = arkret_canonical::canonical_sha256(&key).map_err(invalid)?;
            sql_query("DELETE FROM endpoint_reconfirmation_replays WHERE account_key=$1 AND expires_at < $2")
                .bind::<Text,_>(&account_key).bind::<Timestamptz,_>(now).execute(conn).await?;
            let original = EndpointReconfirmationResponseBody {
                candidate: candidate.clone(),
                current_endpoint_auth_bundle: ledger.root.clone(), candidate_pop_signature: pop.clone(),
            };
            #[derive(diesel::QueryableByName)]
            struct Replay { #[diesel(sql_type=Jsonb)] response: serde_json::Value }
            let stored = sql_query("INSERT INTO endpoint_reconfirmation_replays
                (account_key,subject_digest,nonce,key_digest,request_digest,response,expires_at)
                VALUES ($1,$2,$3,$4,$5,$6,$7::timestamptz + interval '60 seconds')
                ON CONFLICT DO NOTHING RETURNING response")
                .bind::<Text,_>(&account_key).bind::<Text,_>(&subject_digest)
                .bind::<Text,_>(&request.nonce).bind::<Text,_>(&key_digest)
                .bind::<Text,_>(&request_digest).bind::<Jsonb,_>(serde_json::to_value(&original).map_err(invalid)?)
                .bind::<Timestamptz,_>(request.issued_at).get_result::<Replay>(conn).await.optional()?;
            let stored = match stored {
                Some(r) => r,
                None => sql_query("SELECT response FROM endpoint_reconfirmation_replays
                    WHERE account_key=$1 AND subject_digest=$2 AND nonce=$3 AND key_digest=$4 AND request_digest=$5")
                    .bind::<Text,_>(&account_key).bind::<Text,_>(&subject_digest)
                    .bind::<Text,_>(&request.nonce).bind::<Text,_>(&key_digest)
                    .bind::<Text,_>(&request_digest).get_result::<Replay>(conn).await.optional()?
                    .ok_or_else(|| invalid("conflicting reconfirmation replay"))?,
            };
            let prior: EndpointReconfirmationResponseBody = serde_json::from_value(stored.response).map_err(invalid)?;
            if prior.candidate != original.candidate || prior.current_endpoint_auth_bundle != original.current_endpoint_auth_bundle {
                return Err(invalid("reconfirmation approval changed").into());
            }
            verify_response_binding(&prior, now).map_err(invalid)?;
            pop = prior.candidate_pop_signature;
        }
        Ok(EndpointReconfirmation {
            candidate,
            candidate_digest: digest,
            current_endpoint_auth_bundle: ledger.root,
            candidate_pop_signature: pop,
        })
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

async fn validate_frozen_approval(
    conn: &mut AsyncPgConnection,
    cert: &EndpointCapabilityCert,
    at: Timestamp,
    required: bool,
) -> PersistenceResult<()> {
    let proposal = EndpointCapabilityProposal {
        account_id: cert.account_id.clone(),
        device_generation: cert.device_generation,
        issuer_device_id: cert.issuer_device_id.clone(),
        delegation_depth: cert.delegation_depth,
        endpoint_subject: cert.endpoint_subject.clone(),
        candidate_issued_at: cert.candidate_issued_at,
        not_before: cert.not_before,
        expires_at: cert.expires_at,
    };
    proposal
        .validate_exchange(at, cert.device_generation)
        .map_err(invalid)?;
    let pop_input = proposal.pop_input();
    let account_key = arkret_canonical::canonical_json_string(&cert.account_id).map_err(invalid)?;
    let subject_digest =
        arkret_canonical::canonical_sha256(&cert.endpoint_subject).map_err(invalid)?;
    let rows = sql_query(
        "DELETE FROM endpoint_reconfirmations
         WHERE account_key=$1
         AND generation=$2
         AND subject_digest=$3 RETURNING candidate, candidate_digest, candidate_pop_signature",
    )
    .bind::<Text, _>(account_key)
    .bind::<BigInt, _>(i64::try_from(cert.device_generation).map_err(invalid)?)
    .bind::<Text, _>(subject_digest)
    .load::<ReconfirmationRow>(conn)
    .await
    .map_err(PersistenceError::database)?;
    if required && rows.is_empty() {
        return Err(invalid("missing pending reconfirmation"));
    }
    if let Some(row) = rows.as_slice().first() {
        if row.candidate != serde_json::to_value(&pop_input).map_err(invalid)?
            || row.candidate_digest != candidate_pop_digest(&pop_input).map_err(invalid)?.as_str()
            || row.candidate_pop_signature.as_deref() != Some(cert.candidate_pop_signature.as_str())
        {
            return Err(invalid(
                "certificate does not match the confirmed frozen candidate",
            ));
        }
    }
    Ok(())
}

// A service cache is only a source of immutable method history. No current
// service key, PCR challenge or session credential enters the user bundle.
async fn append_service_history(
    conn: &mut AsyncPgConnection,
    root: &mut EndpointAuthBundle,
    proof: &EndpointAuthorityProof,
    at: Timestamp,
) -> PersistenceResult<()> {
    if proof.method != EndpointAuthorityMethod::TrustedRecoveryService {
        return Ok(());
    }
    let [kid] = proof.signer_kids.as_slice() else {
        return Err(invalid("expected one recovery service signer"));
    };
    let (did, _) = kid
        .as_str()
        .split_once('#')
        .ok_or_else(|| invalid("missing recovery method fragment"))?;
    let id = arkret_wire::project_did_to_core_id(&arkret_wire::Did::new(did).map_err(invalid)?)
        .map_err(invalid)?;
    let rows = sql_query(
        "SELECT h.evidence AS original FROM service_resolution_histories h
         JOIN service_method_states s USING (service_id, service_kind)
         WHERE h.service_id=$1
         AND NOT EXISTS(SELECT 1 FROM service_resolution_fork_quarantine q
         WHERE q.service_id=h.service_id) FOR SHARE OF h, s",
    )
    .bind::<Text, _>(id.as_str())
    .load::<Original>(conn)
    .await
    .map_err(PersistenceError::database)?;
    let [row] = rows.as_slice() else {
        return Err(invalid("missing or ambiguous recovery service history"));
    };
    let resolution: arkret_models_identity::AuthenticatedServiceResolution =
        serde_json::from_value(row.original.clone()).map_err(invalid)?;
    arkret_identity::authenticated_service_document_at(&resolution, &id, at).map_err(invalid)?;
    root.service_resolutions.retain(|row| row.service_id != id);
    root.service_resolutions.push(resolution.into());
    root.service_resolutions
        .sort_by(|a, b| a.service_id.as_str().cmp(b.service_id.as_str()));
    Ok(())
}
