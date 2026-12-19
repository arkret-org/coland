//! Signed, complete MLS roster pages over one governing read cut.

use arkret_canonical::Timestamp;
use arkret_models_crypto::KeyOperationSignature;
use arkret_models_kernel::mls_roster_authority::{
    MlsRosterAuthorityManifest, MlsRosterAuthorityReadRequestBody,
    MlsRosterAuthorityReadResponseBody, MlsRosterInstallation, MlsRosterInstallationManifest,
    MlsRosterInstallationSource, MlsRosterRecord,
};
use arkret_wire::{
    ActorId, Base64UrlString, Did, DidCoreId, DidUrl, EventId, Hash, NonEmptyString,
    project_did_to_core_id,
};
use coland_storage::{MlsRosterAuthorityFacts, MlsRosterAuthorityRead};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use super::AuthorityCommitApplication;
use crate::{ServiceError, ServiceResult};

const PAGE_SIZE: usize = 256;
const MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "Preserve the public roster read API and complete signed page outcome."
)]
pub enum MlsRosterAuthorityApplicationRead {
    NotFound,
    CursorInvalid,
    RevisionUnavailable,
    /// The Account Station proved its local member cut. The self route must
    /// forward to governance and verify the signed complete result there.
    ForwardRequired,
    Page(MlsRosterAuthorityReadResponseBody),
}

pub use coland_storage::MlsRosterAuthorityPreflight;

/// Private page marker retained behind the Station's public cursor handle.
/// Every page reruns database authorization and checks its frozen history cut.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    request_digest: Hash,
    caller_actor_id: ActorId,
    authority_head_commit_event_ref: EventId,
    records_digest: Hash,
    page_index: u64,
    next_record_offset: u64,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    issued_at: Timestamp,
}

fn invalid(detail: impl Into<String>) -> ServiceError {
    ServiceError::SchemaViolation(detail.into())
}

fn internal(detail: impl Into<String>) -> ServiceError {
    ServiceError::Internal(detail.into())
}

fn cursor_request_digest(request: &MlsRosterAuthorityReadRequestBody) -> ServiceResult<Hash> {
    let mut selector = request.clone();
    selector.cursor = None;
    Hash::new(
        arkret_canonical::canonical_sha256(&selector)
            .map_err(|error| internal(error.to_string()))?,
    )
    .map_err(|error| internal(error.to_string()))
}

fn decode_cursor(value: &str) -> Option<Cursor> {
    let value = value.strip_prefix("ak:cursor:")?;
    if value.len() > arkret_wire::CURSOR_MAX_SUFFIX_LEN {
        return None;
    }
    let bytes = arkret_canonical::base64url::base64url_decode(value.as_bytes()).ok()?;
    if arkret_canonical::base64url::base64url_encode(&bytes) != value {
        return None;
    }
    let cursor: Cursor = serde_json::from_slice(&bytes).ok()?;
    (arkret_canonical::canonical_json_bytes(&cursor).ok()? == bytes).then_some(cursor)
}

fn encode_cursor(cursor: &Cursor) -> ServiceResult<String> {
    let bytes = arkret_canonical::canonical_json_bytes(cursor)
        .map_err(|error| internal(error.to_string()))?;
    if bytes.len() > arkret_wire::CURSOR_MAX_BODY_BYTES {
        return Err(internal(
            "MLS roster continuation exceeds its private byte bound",
        ));
    }
    Ok(format!(
        "ak:cursor:{}",
        arkret_canonical::base64url::base64url_encode(&bytes)
    ))
}

fn signing_method_belongs_to_issuer(method: &DidUrl, issuer: &DidCoreId) -> bool {
    let Some((did, fragment)) = method.as_str().split_once('#') else {
        return false;
    };
    !fragment.is_empty()
        && Did::new(did.to_owned())
            .ok()
            .and_then(|did| project_did_to_core_id(&did).ok())
            .as_ref()
            == Some(issuer)
}

impl AuthorityCommitApplication {
    pub async fn mls_member_roster_selector(
        &self,
        request: &arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody,
        issuer: &DidCoreId,
    ) -> ServiceResult<coland_storage::MlsMemberRosterSelectorRead> {
        request
            .validate()
            .map_err(|error| invalid(error.to_string()))?;
        Ok(self
            .store()
            .mls_member_roster_selector(request, issuer)
            .await?)
    }

    pub async fn mls_roster_authority_attestors(
        &self,
        request: &MlsRosterAuthorityReadRequestBody,
        issuer: &DidCoreId,
        source_peer: Option<&DidCoreId>,
    ) -> ServiceResult<MlsRosterAuthorityPreflight> {
        request
            .validate()
            .map_err(|error| invalid(error.to_string()))?;
        Ok(self
            .store()
            .mls_roster_authority_preflight(request, issuer, source_peer)
            .await?)
    }

    /// Build one signed page from a freshly reauthorized and fully verified
    /// historical set. `now` comes from the serving Station clock; subsequent
    /// pages carry the first page's issuance instant in the opaque cursor.
    #[expect(
        clippy::too_many_arguments,
        reason = "The authenticated roster read binds the request, issuer, signature, station, cursor and current cut."
    )]
    pub async fn mls_roster_authority_read(
        &self,
        request: &MlsRosterAuthorityReadRequestBody,
        issuer: &DidCoreId,
        source_peer: Option<&DidCoreId>,
        preflight_head_commit_event_ref: &EventId,
        verification_method: &DidUrl,
        signing_key: &SigningKey,
        now: Timestamp,
    ) -> ServiceResult<MlsRosterAuthorityApplicationRead> {
        request
            .validate()
            .map_err(|error| invalid(error.to_string()))?;
        if !signing_method_belongs_to_issuer(verification_method, issuer) {
            return Err(invalid(
                "MLS roster signing method belongs to another Station",
            ));
        }
        let facts = match self
            .store()
            .mls_roster_authority_read(request, issuer, source_peer)
            .await?
        {
            MlsRosterAuthorityRead::NotFound => {
                return Ok(MlsRosterAuthorityApplicationRead::NotFound);
            }
            MlsRosterAuthorityRead::RevisionUnavailable => {
                return Ok(MlsRosterAuthorityApplicationRead::RevisionUnavailable);
            }
            MlsRosterAuthorityRead::Authorized { facts: None } => {
                return Ok(MlsRosterAuthorityApplicationRead::ForwardRequired);
            }
            MlsRosterAuthorityRead::Authorized { facts: Some(facts) } => facts,
        };
        if &facts.authority_head_commit_event_ref != preflight_head_commit_event_ref
            || !self.roster_read_cache.verifies(&facts)?
        {
            return Ok(MlsRosterAuthorityApplicationRead::RevisionUnavailable);
        }
        if request.full_manifest_digest.is_none() && request.installation_nonce.is_none() {
            return sign_selected_with_cache(
                request,
                issuer,
                verification_method,
                signing_key,
                now,
                facts,
                Selection {
                    frozen: None,
                    projection: None,
                },
                Some(&self.roster_read_cache),
            );
        }
        let frozen = self
            .store()
            .mls_roster_frozen_manifest(request, None)
            .await?;
        if frozen.is_none()
            && (request.full_manifest_digest.is_some()
                || request.cursor.is_some()
                || facts.authority_head_commit_event_ref != request.target_commit_event_ref)
        {
            return Ok(MlsRosterAuthorityApplicationRead::RevisionUnavailable);
        }
        let projection = if request.installation_nonce.is_some() {
            let Some(selected) = self
                .store()
                .mls_roster_projection(request, &facts.records)
                .await?
            else {
                return Ok(MlsRosterAuthorityApplicationRead::RevisionUnavailable);
            };
            Some(selected)
        } else {
            None
        };
        let first = frozen.is_none();
        let result = sign_selected_with_cache(
            request,
            issuer,
            verification_method,
            signing_key,
            now,
            facts,
            Selection { frozen, projection },
            Some(&self.roster_read_cache),
        )?;
        if first && let MlsRosterAuthorityApplicationRead::Page(page) = &result {
            let issued = self
                .store()
                .mls_roster_frozen_manifest(request, Some(&page.manifest))
                .await?;
            if issued.is_none_or(|signed| signed.signature != page.manifest.signature) {
                return Ok(MlsRosterAuthorityApplicationRead::RevisionUnavailable);
            }
        }
        Ok(result)
    }

    pub async fn mls_roster_retained_allocation(
        &self,
        claim: &arkret_wire::KeyPackageClaimAttestation,
    ) -> ServiceResult<Option<coland_storage::MlsRosterAllocationOrigin>> {
        Ok(self.store().mls_roster_retained_allocation(claim).await?)
    }

    /// Recompute this Station's selected original positions from the complete
    /// verified roster; a remote projection is never used as its own proof.
    pub async fn verify_roster_projection(
        &self,
        request: &MlsRosterAuthorityReadRequestBody,
        full:&[arkret_models_kernel::mls_roster_authority::MlsSelfRosterAuthorityReadResponseBody],
        selected:&[arkret_models_kernel::mls_roster_authority::MlsSelfRosterAuthorityReadResponseBody],
        independently_replayed: Option<coland_storage::MlsRosterProjection>,
    ) -> ServiceResult<bool> {
        let records: Vec<_> = full
            .iter()
            .flat_map(|p| p.roster.records.iter().cloned())
            .collect();
        let projection = match independently_replayed {
            Some(projection) => projection,
            None => match self
                .store()
                .mls_roster_projection(request, &records)
                .await?
            {
                Some(projection) => projection,
                None => return Ok(false),
            },
        };
        let Some(manifest) = full.first().map(|p| &p.roster.manifest) else {
            return Ok(false);
        };
        let Some(view) = selected
            .first()
            .and_then(|p| p.roster.installation.as_ref())
        else {
            return Ok(false);
        };
        let digest = cursor_request_digest(request)?;
        let Some(expected) = project_records(&records, &projection.sources) else {
            return Ok(false);
        };
        let plan = MlsRosterInstallation {
            manifest: view.manifest.clone(),
            sources: projection.sources,
        };
        if plan.manifest.governance_generation != projection.governance_generation
            || plan.manifest.target_ratchet_tree_ref != projection.target_ratchet_tree_ref
            || plan.manifest.full_manifest_digest.as_str()
                != arkret_canonical::canonical_sha256(manifest)
                    .map_err(|e| internal(e.to_string()))?
        {
            return Ok(false);
        }
        let bundles = full
            .iter()
            .flat_map(|page| page.roster.endpoint_auth_bundles.clone())
            .collect::<Vec<_>>();
        let Some(spans) = self.roster_read_cache.partition(
            &bundles,
            &expected,
            manifest,
            &digest,
            Some(&plan),
        )?
        else {
            return Ok(false);
        };
        if spans.len() != selected.len() {
            return Ok(false);
        }
        for ((start, end), page) in spans.into_iter().zip(selected) {
            let Some(selection) = page.roster.installation.as_ref() else {
                return Ok(false);
            };
            if page.roster.endpoint_auth_bundles != page_bundles(&expected[start..end], &bundles)
                || selection.sources != plan.sources[start..end]
                || arkret_canonical::canonical_json_bytes(&page.roster.records)
                    .map_err(|e| internal(e.to_string()))?
                    != arkret_canonical::canonical_json_bytes(&expected[start..end].to_vec())
                        .map_err(|e| internal(e.to_string()))?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

struct Selection {
    frozen: Option<MlsRosterAuthorityManifest>,
    projection: Option<coland_storage::MlsRosterProjection>,
}

fn project_records(
    full: &[MlsRosterRecord],
    sources: &[MlsRosterInstallationSource],
) -> Option<Vec<MlsRosterRecord>> {
    sources
        .iter()
        .map(|s| full.get(usize::try_from(s.record_index).ok()?).cloned())
        .collect()
}

/// Reuse only deterministic verification of immutable original bytes. The
/// storage read and current/cut authorization always run before this lookup.
/// Bound the retained keys; the cache contains neither user records nor a
/// decision to allow a particular caller to read them.
#[derive(Default)]
pub(super) struct RosterReadCache {
    recent: std::sync::Mutex<std::collections::VecDeque<VerifiedHistoryKey>>,
    page_plans: std::sync::Mutex<std::collections::VecDeque<(String, PageSpans)>>,
}

type VerifiedHistoryKey = (String, std::sync::Arc<std::sync::OnceLock<bool>>);
type PageSpans = Vec<(usize, usize)>;

impl RosterReadCache {
    fn verifies(&self, facts: &MlsRosterAuthorityFacts) -> ServiceResult<bool> {
        let digest =
            arkret_canonical::canonical_sha256(&(&facts.records, &facts.endpoint_auth_bundles))
                .map_err(|error| internal(error.to_string()))?;
        let cell = {
            let mut recent = self
                .recent
                .lock()
                .map_err(|_| internal("roster verification cache unavailable"))?;
            if let Some(position) = recent.iter().position(|(key, _)| key == &digest) {
                let entry = recent.remove(position).expect("located cache entry");
                let cell = entry.1.clone();
                recent.push_back(entry);
                cell
            } else {
                let cell = std::sync::Arc::new(std::sync::OnceLock::new());
                if recent.len() >= 64 {
                    recent.pop_front();
                }
                recent.push_back((digest, cell.clone()));
                cell
            }
        };
        Ok(*cell.get_or_init(|| verify_historical_proofs(facts)))
    }

    fn partition(
        &self,
        bundles: &[arkret_wire::EndpointAuthBundleEntry],
        records: &[MlsRosterRecord],
        manifest: &MlsRosterAuthorityManifest,
        request_digest: &Hash,
        selection: Option<&MlsRosterInstallation>,
    ) -> ServiceResult<Option<PageSpans>> {
        // Include original bytes, manifest signature/issuance, selector and
        // projection. This is a byte-budget plan, never a cached grant.
        let digest = arkret_canonical::canonical_sha256(&(
            bundles,
            records,
            manifest,
            request_digest,
            selection,
        ))
        .map_err(|error| internal(error.to_string()))?;
        {
            let mut plans = self
                .page_plans
                .lock()
                .map_err(|_| internal("roster page plan cache unavailable"))?;
            if let Some(position) = plans.iter().position(|(key, _)| key == &digest) {
                let entry = plans.remove(position).expect("located page plan");
                let spans = entry.1.clone();
                plans.push_back(entry);
                return Ok(Some(spans));
            }
        }
        let Some(spans) = partition_pages(bundles, records, manifest, request_digest, selection)?
        else {
            return Ok(None);
        };
        let mut plans = self
            .page_plans
            .lock()
            .map_err(|_| internal("roster page plan cache unavailable"))?;
        if !plans.iter().any(|(key, _)| key == &digest) {
            if plans.len() >= 64 {
                plans.pop_front();
            }
            plans.push_back((digest, spans.clone()));
        }
        Ok(Some(spans))
    }
}

fn verify_historical_proofs(facts: &MlsRosterAuthorityFacts) -> bool {
    let mut claims = std::collections::BTreeSet::new();
    for record in &facts.records {
        if let MlsRosterRecord::Recovery {
            commit_event,
            recovery_source,
            producer_signer_fact,
            ..
        } = record
            && (record.validate_shape().is_err()
                || arkret_identity::content_scope_cleanup::verify_mls_recovery_source(recovery_source).is_err()
                || arkret_identity::account_device_signer_evidence::verify_historical_producer_event_signature(
                    commit_event, producer_signer_fact, commit_event.event_id.digest_suite_code().digest_suite()
                ).is_err())
        {
            return false;
        }
        if let MlsRosterRecord::Add {
            claim_attestation,
            claim_issuer_resolution,
            proposal_wire_base64url,
            ..
        } = record
            && (!claims.insert(claim_attestation.claim_id.as_str())
                || record.validate_shape().is_err()
                || arkret_mls::roster_authority::verify_mls_claim_add_proposal(
                    proposal_wire_base64url,
                    claim_attestation,
                )
                .is_err()
                || arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation(
                    claim_attestation,
                    &claim_attestation.issuer_station_id,
                    claim_issuer_resolution,
                )
                .is_err())
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
fn facts_match_preflight(
    facts: &MlsRosterAuthorityFacts,
    preflight_head_commit_event_ref: &EventId,
) -> bool {
    &facts.authority_head_commit_event_ref == preflight_head_commit_event_ref
        && verify_historical_proofs(facts)
}

fn signed_manifest(
    manifest: &mut MlsRosterAuthorityManifest,
    request: &MlsRosterAuthorityReadRequestBody,
    verification_method: &DidUrl,
    signing_key: &SigningKey,
) -> ServiceResult<()> {
    manifest
        .validate_for_request(request)
        .map_err(|error| internal(error.to_string()))?;
    manifest.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &signing_key.to_bytes(),
        verification_method.as_str(),
        &manifest
            .signing_bytes()
            .map_err(|error| internal(error.to_string()))?,
    )
    .map_err(|error| internal(error.to_string()))?;
    Ok(())
}

fn page_bundles(
    records: &[MlsRosterRecord],
    entries: &[arkret_wire::EndpointAuthBundleEntry],
) -> Vec<arkret_wire::EndpointAuthBundleEntry> {
    use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact as Fact;
    let mut chosen = std::collections::BTreeMap::new();
    for entry in entries {
        let id = &entry.endpoint_auth_bundle_id;
        let selected = records.iter().any(|record| match record {
            MlsRosterRecord::Genesis {
                leaf_signature_key_base64url,
                ..
            } => {
                entry
                    .bundle
                    .capability_certificates
                    .last()
                    .map(|c| c.endpoint_subject.signing_key())
                    .or_else(|| {
                        entry
                            .bundle
                            .generation_entries
                            .last()
                            .map(|g| &g.certificate.anchor_signing_key)
                    })
                    == Some(leaf_signature_key_base64url)
            }
            MlsRosterRecord::Add {
                claim_attestation, ..
            } => claim_attestation.endpoint_auth_bundle_id.as_ref() == Some(id),
            MlsRosterRecord::Recovery {
                producer_signer_fact,
                ..
            } => match producer_signer_fact {
                Fact::AgentRuntime(f) => &f.endpoint_auth_bundle_id == id,
                Fact::AccountDevice(f) => &f.endpoint_auth_bundle_id == id,
                _ => false,
            },
        });
        if selected {
            chosen.insert(id, entry.clone());
        }
    }
    chosen.into_values().collect()
}

fn roster_page(
    bundles: &[arkret_wire::EndpointAuthBundleEntry],
    records: &[MlsRosterRecord],
    manifest: &MlsRosterAuthorityManifest,
    request_digest: &Hash,
    selection: Option<&MlsRosterInstallation>,
    start: usize,
    end: usize,
    page_index: usize,
) -> ServiceResult<MlsRosterAuthorityReadResponseBody> {
    let next_cursor = if end < records.len() {
        Some(encode_cursor(&Cursor {
            request_digest: request_digest.clone(),
            caller_actor_id: manifest.caller_actor_id.clone(),
            authority_head_commit_event_ref: manifest.authority_head_commit_event_ref.clone(),
            records_digest: manifest.records_digest.clone(),
            page_index: u64::try_from(page_index + 1)
                .map_err(|_| internal("MLS roster page index exceeds u64"))?,
            next_record_offset: selection.map_or(end as u64, |view| view.sources[end].record_index),
            issued_at: manifest.issued_at,
        })?)
    } else {
        None
    };
    Ok(MlsRosterAuthorityReadResponseBody {
        endpoint_auth_bundles: page_bundles(&records[start..end], bundles),
        installation: selection.map(|view| MlsRosterInstallation {
            manifest: view.manifest.clone(),
            sources: view.sources[start..end].to_vec(),
        }),
        manifest: manifest.clone(),
        page_index: u64::try_from(page_index)
            .map_err(|_| internal("MLS roster page index exceeds u64"))?,
        records: records[start..end].to_vec(),
        has_more: next_cursor.is_some(),
        next_cursor,
    })
}

/// Find the longest complete prefix fitting the signed, canonical response.
/// `None` means even one complete record cannot fit the wire bound.
fn partition_pages(
    bundles: &[arkret_wire::EndpointAuthBundleEntry],
    records: &[MlsRosterRecord],
    manifest: &MlsRosterAuthorityManifest,
    request_digest: &Hash,
    selection: Option<&MlsRosterInstallation>,
) -> ServiceResult<Option<Vec<(usize, usize)>>> {
    let mut pages = Vec::new();
    let mut start = 0;
    while start < records.len() {
        let fits = |end: usize| -> ServiceResult<bool> {
            let page = roster_page(
                bundles,
                records,
                manifest,
                request_digest,
                selection,
                start,
                end,
                pages.len(),
            )?;
            Ok(arkret_canonical::canonical_json_bytes(&page)
                .map_err(|e| internal(e.to_string()))?
                .len()
                <= MAX_PAGE_BYTES
                && arkret_mls::roster_authority::mls_self_roster_authority_page_encoded_size(&page)
                    .map_err(|e| internal(e.to_string()))?
                    <= MAX_PAGE_BYTES)
        };
        // The final page omits its cursor and can fit even if a shorter
        // page would exceed the limit. Check the entire candidate first.
        let mut hi = (start + PAGE_SIZE).min(records.len());
        let selected = if fits(hi)? {
            Some(hi)
        } else {
            let mut lo = start;
            while hi - lo > 1 {
                let mid = lo + (hi - lo) / 2;
                if fits(mid)? { lo = mid } else { hi = mid }
            }
            (lo > start).then_some(lo)
        };
        let Some(end) = selected else {
            return Ok(None);
        };
        pages.push((start, end));
        start = end;
    }
    Ok(Some(pages))
}

#[cfg(test)]
fn sign_page(
    request: &MlsRosterAuthorityReadRequestBody,
    issuer: &DidCoreId,
    verification_method: &DidUrl,
    signing_key: &SigningKey,
    now: Timestamp,
    facts: MlsRosterAuthorityFacts,
) -> ServiceResult<MlsRosterAuthorityApplicationRead> {
    sign_selected(
        request,
        issuer,
        verification_method,
        signing_key,
        now,
        facts,
        Selection {
            frozen: None,
            projection: None,
        },
    )
}

#[cfg(test)]
fn sign_selected(
    request: &MlsRosterAuthorityReadRequestBody,
    issuer: &DidCoreId,
    verification_method: &DidUrl,
    signing_key: &SigningKey,
    now: Timestamp,
    facts: MlsRosterAuthorityFacts,
    selection: Selection,
) -> ServiceResult<MlsRosterAuthorityApplicationRead> {
    sign_selected_with_cache(
        request,
        issuer,
        verification_method,
        signing_key,
        now,
        facts,
        selection,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn sign_selected_with_cache(
    request: &MlsRosterAuthorityReadRequestBody,
    issuer: &DidCoreId,
    verification_method: &DidUrl,
    signing_key: &SigningKey,
    now: Timestamp,
    facts: MlsRosterAuthorityFacts,
    selection: Selection,
    cache: Option<&RosterReadCache>,
) -> ServiceResult<MlsRosterAuthorityApplicationRead> {
    let partition = |bundles: &[arkret_wire::EndpointAuthBundleEntry],
                     records: &[MlsRosterRecord],
                     manifest: &MlsRosterAuthorityManifest,
                     request_digest: &Hash,
                     installation: Option<&MlsRosterInstallation>| {
        if let Some(cache) = cache {
            cache.partition(bundles, records, manifest, request_digest, installation)
        } else {
            partition_pages(bundles, records, manifest, request_digest, installation)
        }
    };
    if facts.records.is_empty() {
        return Ok(MlsRosterAuthorityApplicationRead::RevisionUnavailable);
    }
    let records_digest = Hash::new(
        arkret_canonical::canonical_sha256(&facts.records)
            .map_err(|error| internal(error.to_string()))?,
    )
    .map_err(|error| internal(error.to_string()))?;
    let request_digest = cursor_request_digest(request)?;
    let cursor = if let Some(value) = request.cursor.as_deref() {
        let Some(cursor) = decode_cursor(value) else {
            return Ok(MlsRosterAuthorityApplicationRead::CursorInvalid);
        };
        if cursor.request_digest != request_digest
            || cursor.caller_actor_id != request.caller_actor_id
            || cursor.page_index == 0
            || cursor.next_record_offset == 0
            || cursor.issued_at > now
        {
            return Ok(MlsRosterAuthorityApplicationRead::CursorInvalid);
        }
        if &cursor.authority_head_commit_event_ref
            != selection
                .frozen
                .as_ref()
                .map_or(&facts.authority_head_commit_event_ref, |f| {
                    &f.authority_head_commit_event_ref
                })
            || cursor.records_digest != records_digest
        {
            return Ok(MlsRosterAuthorityApplicationRead::RevisionUnavailable);
        }
        Some(cursor)
    } else {
        None
    };
    let issued_at = cursor.as_ref().map_or(now, |cursor| cursor.issued_at);
    let total_record_count = facts.records.len();
    let mut manifest = MlsRosterAuthorityManifest {
        governance_station_id: issuer.clone(),

        effective_scope: request.effective_scope.clone(),
        genesis_event_ref: request.genesis_event_ref.clone(),
        group_info_ref: facts.group_info_ref,
        ratchet_tree_ref: facts.ratchet_tree_ref,
        target_commit_event_ref: request.target_commit_event_ref.clone(),
        target_epoch: request.target_epoch,
        authority_head_commit_event_ref: facts.authority_head_commit_event_ref.clone(),
        caller_actor_id: request.caller_actor_id.clone(),
        total_record_count: u64::try_from(total_record_count)
            .map_err(|_| internal("MLS roster record count exceeds u64"))?,
        page_count: u64::try_from(total_record_count)
            .map_err(|_| internal("MLS roster page count exceeds u64"))?,
        records_digest: records_digest.clone(),
        issued_at,
        signature: KeyOperationSignature {
            kid: NonEmptyString::new(verification_method.as_str().to_owned())
                .map_err(|error| internal(error.to_string()))?,
            signature_algorithm: None,
            signature: Base64UrlString::new("AA").expect("canonical placeholder"),
        },
    };
    // `page_count` is included in the signed manifest and therefore in the
    // response size. Start with the upper bound and repeat until it agrees
    // with the deterministic longest-prefix partition.
    let pages = if let Some(saved) = selection.frozen {
        if saved.validate_for_request(request).is_err()
            || saved.governance_station_id != *issuer
            || saved.records_digest != manifest.records_digest
            || saved.total_record_count != manifest.total_record_count
            || saved.group_info_ref != manifest.group_info_ref
            || saved.ratchet_tree_ref != manifest.ratchet_tree_ref
            || request.full_manifest_digest.as_ref().is_some_and(|digest| {
                arkret_canonical::canonical_sha256(&saved).ok().as_deref() != Some(digest.as_str())
            })
            || request.installation_nonce.is_some()
                && arkret_signatures::keypackages::verify_keypackage_signing_input(
                    &signing_key.verifying_key().to_bytes(),
                    verification_method.as_str(),
                    &saved.signing_bytes().map_err(|e| internal(e.to_string()))?,
                    &saved.signature,
                )
                .is_err()
        {
            return Ok(MlsRosterAuthorityApplicationRead::RevisionUnavailable);
        }
        manifest = saved;
        let Some(pages) = partition(
            &facts.endpoint_auth_bundles,
            &facts.records,
            &manifest,
            &request_digest,
            None,
        )?
        else {
            return Ok(MlsRosterAuthorityApplicationRead::RevisionUnavailable);
        };
        if pages.len() as u64 != manifest.page_count {
            return Ok(MlsRosterAuthorityApplicationRead::RevisionUnavailable);
        }
        pages
    } else {
        loop {
            signed_manifest(&mut manifest, request, verification_method, signing_key)?;
            let Some(pages) = partition(
                &facts.endpoint_auth_bundles,
                &facts.records,
                &manifest,
                &request_digest,
                None,
            )?
            else {
                return Ok(MlsRosterAuthorityApplicationRead::RevisionUnavailable);
            };
            let actual = u64::try_from(pages.len())
                .map_err(|_| internal("MLS roster page count exceeds u64"))?;
            if actual == manifest.page_count {
                break pages;
            }
            if actual > manifest.page_count {
                return Err(internal("MLS roster page partition did not converge"));
            }
            manifest.page_count = actual;
        }
    };
    let (records, pages, installation) = if let Some(projection) = selection.projection {
        let Some(records) = project_records(&facts.records, &projection.sources) else {
            return Ok(MlsRosterAuthorityApplicationRead::RevisionUnavailable);
        };
        let mut view = MlsRosterInstallation {
            manifest: MlsRosterInstallationManifest {
                installation_nonce: request
                    .installation_nonce
                    .clone()
                    .ok_or_else(|| internal("missing installation nonce"))?,
                full_manifest_digest: Hash::new(
                    arkret_canonical::canonical_sha256(&manifest)
                        .map_err(|e| internal(e.to_string()))?,
                )
                .map_err(|e| internal(e.to_string()))?,
                governance_generation: projection.governance_generation,
                target_ratchet_tree_ref: projection.target_ratchet_tree_ref,
                total_record_count: records.len() as u64,
                page_count: records.len() as u64,
                records_digest: manifest.records_digest.clone(),
                signature: manifest.signature.clone(),
            },
            sources: projection.sources,
        };
        let spans = loop {
            let Some(spans) = partition(
                &facts.endpoint_auth_bundles,
                &records,
                &manifest,
                &request_digest,
                Some(&view),
            )?
            else {
                return Ok(MlsRosterAuthorityApplicationRead::RevisionUnavailable);
            };
            if spans.len() as u64 == view.manifest.page_count {
                break spans;
            }
            if spans.len() as u64 > view.manifest.page_count {
                return Err(internal("installation page partition failed to converge"));
            }
            view.manifest.page_count = spans.len() as u64;
        };
        let mut transcript = Vec::with_capacity(records.len());
        for (page_index, (start, end)) in spans.iter().copied().enumerate() {
            for (source, record) in view.sources[start..end].iter().zip(&records[start..end]) {
                transcript.push((
                    page_index as u64,
                    source.record_index,
                    &source.purpose,
                    record,
                ));
            }
        }
        view.manifest.records_digest = Hash::new(
            arkret_canonical::canonical_sha256(&transcript).map_err(|e| internal(e.to_string()))?,
        )
        .map_err(|e| internal(e.to_string()))?;
        view.manifest.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
            &signing_key.to_bytes(),
            verification_method.as_str(),
            &view
                .manifest
                .signing_bytes()
                .map_err(|e| internal(e.to_string()))?,
        )
        .map_err(|e| internal(e.to_string()))?;
        (records, spans, Some(view))
    } else {
        (facts.records, pages, None)
    };
    let page_index = cursor
        .as_ref()
        .map(|cursor| usize::try_from(cursor.page_index))
        .transpose()
        .map_err(|_| internal("MLS roster cursor page index exceeds usize"))?
        .unwrap_or(0);
    let Some(&(start, end)) = pages.get(page_index) else {
        return Ok(MlsRosterAuthorityApplicationRead::CursorInvalid);
    };
    if cursor.as_ref().is_some_and(|cursor| {
        cursor.next_record_offset
            != installation
                .as_ref()
                .map_or(start as u64, |view| view.sources[start].record_index)
    }) {
        return Ok(MlsRosterAuthorityApplicationRead::CursorInvalid);
    }
    let page = roster_page(
        &facts.endpoint_auth_bundles,
        &records,
        &manifest,
        &request_digest,
        installation.as_ref(),
        start,
        end,
        page_index,
    )?;
    if arkret_canonical::canonical_json_bytes(&page)
        .map_err(|error| internal(error.to_string()))?
        .len()
        > MAX_PAGE_BYTES
        || arkret_mls::roster_authority::mls_self_roster_authority_page_encoded_size(&page)
            .map_err(|error| internal(error.to_string()))?
            > MAX_PAGE_BYTES
    {
        return Ok(MlsRosterAuthorityApplicationRead::RevisionUnavailable);
    }
    Ok(MlsRosterAuthorityApplicationRead::Page(page))
}

#[cfg(test)]
mod tests {
    use arkret_identity::{DidKeyResolver, DidResolver};
    use arkret_models_identity::{
        AuthenticatedServiceResolution, DidBindingEvidenceKind, DidBindingEvidenceReceipt,
        ResolutionMethodEvidenceBoundary, ResolutionMethodHistoryEvidence,
    };
    use arkret_models_kernel::mls_roster_authority::MlsRosterRecord;
    use arkret_wire::{
        AccountId, BlobRef, Did, EndpointId, RealmId, ScopeRef, project_did_to_core_id,
    };

    use super::*;

    fn event(seed: u8) -> EventId {
        EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [seed; 32])
    }

    fn page(result: MlsRosterAuthorityApplicationRead) -> MlsRosterAuthorityReadResponseBody {
        match result {
            MlsRosterAuthorityApplicationRead::Page(page) => page,
            _ => panic!("complete historical facts must produce a signed page"),
        }
    }

    fn signed_add_facts() -> MlsRosterAuthorityFacts {
        let seed = [41_u8; 32];
        let signer = SigningKey::from_bytes(&seed);
        let multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            signer.verifying_key().as_bytes(),
        );
        let did = Did::new(format!("did:key:{multibase}")).unwrap();
        let station = project_did_to_core_id(&did).unwrap();
        let method = DidUrl::new(format!("{}#{multibase}", did.as_str())).unwrap();
        let document = DidKeyResolver::new().resolve_did(&did).unwrap().document;
        let head = arkret_canonical::sha256_digest(did.as_str().as_bytes());
        let version = format!(
            "synthetic-did-sha256:{}",
            head.trim_start_matches("sha256:")
        );
        let resolution = AuthenticatedServiceResolution {
            service_id: station.clone(),
            service_kind: "station".to_owned(),
            method_history_evidence: ResolutionMethodHistoryEvidence::DidKeyExpansion {
                boundary: ResolutionMethodEvidenceBoundary {
                    from_method_history_head: head.clone(),
                    to_method_history_head: head,
                    from_version_id: version.clone(),
                    to_version_id: version,
                },
                evidence: DidBindingEvidenceReceipt {
                    kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                    method: "key".to_owned(),
                    document_digest: arkret_models_identity::normalized_did_document_digest(
                        &document,
                    )
                    .unwrap(),
                    method_proofs: vec![],
                },
            },
            normalized_did_document: document.try_into().unwrap(),
        };
        let genesis = event(11);
        let commit = event(12);
        let realm_id = RealmId::from_event_id(&event(13));
        let scope = ScopeRef::Realm {
            realm_id: realm_id.clone(),
        };
        let group = scope.canonical_mls_group_id().unwrap();
        let at = Timestamp::now();
        let fixture = arkret_test_kit::pcr_genesis::HumanPcrOriginalsFixture::webvh(
            arkret_test_kit::pcr_genesis::HumanPcrFixtureInput {
                station_id: &station,
                endpoint: &"https://member.example/".parse().unwrap(),
                root_seed: [7; 32],
                next_root_seed: [8; 32],
                device_seed: seed,
                device_hpke_private_key: [51; 32],
                device_id: "ak:device:01904100-0000-7000-8000-000000000001"
                    .parse()
                    .unwrap(),
                genesis_salt: arkret_wire::GenesisSalt::new(arkret_canonical::base64url_encode(
                    [61; 32],
                ))
                .unwrap(),
                created_at: at - jiff::SignedDuration::from_hours(1),
            },
        )
        .unwrap();
        let actor = ActorId::account(fixture.account.clone());
        let claim_id = arkret_wire::KeypackageClaimId::new(
            "ak:keypackage_claim:01904100-0000-7000-8000-000000000073".to_owned(),
        )
        .unwrap();
        let endpoint = EndpointId::Device {
            device_id: fixture.device_id.clone(),
        };
        let authorization = fixture.unit.founding_authorize().event_id.clone();
        let identity = arkret_mls::ArkretMlsIdentity::new_human_device(
            actor.clone(),
            fixture.device_id.clone(),
            arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(signer.clone()),
        )
        .unwrap()
        .with_endpoint_auth_bundle(fixture.endpoint_auth_bundle.clone())
        .unwrap();
        let package = identity.key_package_record().unwrap();
        let mut wire = vec![0, 1];
        wire.extend(arkret_canonical::base64url_decode(&package.keypackage).unwrap());
        let mut attestation = arkret_wire::KeyPackageClaimAttestation {
            endpoint_auth_bundle_id: Some(
                fixture.endpoint_auth_bundle.endpoint_auth_bundle_id.clone(),
            ),
            issuer_station_id: station.clone(),
            source_station_id: station.clone(),
            claim_request_id: Base64UrlString::new("0123456789012345678901").unwrap(),
            request_digest: Hash::new(arkret_canonical::sha256_digest(b"original request"))
                .unwrap(),
            claim_id,
            intended_scope: scope.clone(),
            mls_group_id: group,
            target_membership_commit_id: None,
            requester_actor_id: actor.clone(),
            actor_id: actor.clone(),
            endpoint: endpoint.clone(),
            authorization_event_ref: authorization.clone(),
            keypackage_ref: NonEmptyString::new(package.keypackage_ref.as_str()).unwrap(),
            leaf_signature_key_base64url: Base64UrlString::new(arkret_canonical::base64url_encode(
                signer.verifying_key().to_bytes(),
            ))
            .unwrap(),
            claim_authority_ref: None,
            claimed_at: at,
            expires_at: at + jiff::SignedDuration::from_hours(1),
            leaf_allocation_digest: None,
            signature: KeyOperationSignature {
                kid: NonEmptyString::new(method.as_str()).unwrap(),
                signature_algorithm: None,
                signature: Base64UrlString::new("AQ").unwrap(),
            },
        };
        attestation.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
            &seed,
            &method,
            &attestation.signing_bytes().unwrap(),
        )
        .unwrap();

        MlsRosterAuthorityFacts {
            endpoint_auth_bundles: vec![fixture.endpoint_auth_bundle],
            group_info_ref: BlobRef::new(format!("ak:blob:sha256:{}", "3".repeat(64))).unwrap(),
            ratchet_tree_ref: BlobRef::new(format!("ak:blob:sha256:{}", "4".repeat(64))).unwrap(),
            authority_head_commit_event_ref: commit.clone(),
            records: vec![
                MlsRosterRecord::Genesis {
                    committed_at: at,
                    genesis_event_ref: genesis,
                    actor_id: actor.clone(),
                    leaf_signature_key_base64url: Base64UrlString::new(
                        arkret_canonical::base64url_encode([5; 32]),
                    )
                    .unwrap(),
                    endpoint,
                    authorization_event_ref: authorization.clone(),
                },
                MlsRosterRecord::Add {
                    committed_at: at,
                    commit_event_ref: commit,
                    consumed_proposal_ordinal: 0,
                    sender_actor_id: actor,
                    proposal_wire_base64url: Base64UrlString::new(
                        arkret_canonical::base64url_encode(wire),
                    )
                    .unwrap(),
                    claim_attestation: attestation,
                    commit_stream_position: 2,
                    epoch: 1,
                    claim_issuer_resolution: resolution,
                },
            ],
        }
    }

    #[test]
    fn roster_signing_requires_original_historical_signatures_and_resolutions() {
        let facts = signed_add_facts();
        let cache = RosterReadCache::default();
        assert!(cache.verifies(&facts).unwrap());
        assert!(cache.verifies(&facts).unwrap());
        assert_eq!(cache.recent.lock().unwrap().len(), 1);
        assert!(verify_historical_proofs(&facts));
        assert!(facts_match_preflight(
            &facts,
            &facts.authority_head_commit_event_ref,
        ));
        assert!(!facts_match_preflight(&facts, &event(99)));
        let mut absent_resolution = facts.clone();
        if let MlsRosterRecord::Add {
            claim_issuer_resolution,
            ..
        } = &mut absent_resolution.records[1]
        {
            claim_issuer_resolution.service_kind = "other".to_owned();
        }
        assert!(!verify_historical_proofs(&absent_resolution));
        let mut altered = facts.clone();
        if let MlsRosterRecord::Add {
            claim_attestation, ..
        } = &mut altered.records[1]
        {
            claim_attestation.signature.signature = Base64UrlString::new("AQ").unwrap();
        }
        assert!(!verify_historical_proofs(&altered));
        assert!(!cache.verifies(&altered).unwrap());
        assert_eq!(cache.recent.lock().unwrap().len(), 2);
        let mut wrong_package = facts.clone();
        if let MlsRosterRecord::Add {
            proposal_wire_base64url,
            ..
        } = &mut wrong_package.records[1]
        {
            *proposal_wire_base64url = Base64UrlString::new("AAE").unwrap();
        }
        assert!(!verify_historical_proofs(&wrong_package));
        let mut duplicate = facts;
        duplicate.records.push(duplicate.records[1].clone());
        assert!(!verify_historical_proofs(&duplicate));
    }

    #[test]
    fn signed_roster_pages_bind_the_cut_and_reject_bad_cursors() {
        let genesis = event(1);
        let target = event(2);
        let realm_id = RealmId::from_event_id(&event(3));
        let scope = ScopeRef::Realm {
            realm_id: realm_id.clone(),
        };
        let issuer = DidCoreId::new("ak:did_core:web:station.example".to_owned()).unwrap();
        let method = DidUrl::new("did:web:station.example#station-signing".to_owned()).unwrap();
        let actor = ActorId::account(AccountId::new(
            DidCoreId::new("ak:did_core:web:alice.example".to_owned()).unwrap(),
            issuer.clone(),
        ));
        let mut request = MlsRosterAuthorityReadRequestBody {
            installation_nonce: None,
            full_manifest_digest: None,
            effective_scope: scope,
            genesis_event_ref: genesis.clone(),
            target_commit_event_ref: target.clone(),
            target_epoch: 1,
            caller_actor_id: actor.clone(),
            cursor: None,
        };
        let facts = MlsRosterAuthorityFacts {
            endpoint_auth_bundles: Vec::new(),
            group_info_ref: BlobRef::new(format!("ak:blob:sha256:{}", "1".repeat(64))).unwrap(),
            ratchet_tree_ref: BlobRef::new(format!("ak:blob:sha256:{}", "2".repeat(64))).unwrap(),
            authority_head_commit_event_ref: target.clone(),
            records: (0..257)
                .map(|_| MlsRosterRecord::Genesis {
                    committed_at: "2026-09-29T00:00:00Z".parse().unwrap(),
                    genesis_event_ref: genesis.clone(),
                    actor_id: actor.clone(),
                    leaf_signature_key_base64url: Base64UrlString::new("AQ".to_owned()).unwrap(),
                    endpoint: EndpointId::AgentRuntime {
                        verification_method: method.clone(),
                    },
                    authorization_event_ref: genesis.clone(),
                })
                .collect(),
        };
        let key = SigningKey::from_bytes(&[0x44; 32]);
        let now = "2026-09-29T00:00:00Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let first = page(sign_page(&request, &issuer, &method, &key, now, facts.clone()).unwrap());
        let cache = RosterReadCache::default();
        let signed_with_cache = || {
            page(
                sign_selected_with_cache(
                    &request,
                    &issuer,
                    &method,
                    &key,
                    now,
                    facts.clone(),
                    Selection {
                        frozen: None,
                        projection: None,
                    },
                    Some(&cache),
                )
                .unwrap(),
            )
        };
        assert_eq!(
            arkret_canonical::canonical_json_bytes(&first).unwrap(),
            arkret_canonical::canonical_json_bytes(&signed_with_cache()).unwrap()
        );
        let cached_plans = cache.page_plans.lock().unwrap().len();
        assert!(cached_plans > 0);
        assert_eq!(
            arkret_canonical::canonical_json_bytes(&first).unwrap(),
            arkret_canonical::canonical_json_bytes(&signed_with_cache()).unwrap()
        );
        assert_eq!(cache.page_plans.lock().unwrap().len(), cached_plans);

        assert_eq!((first.page_index, first.records.len()), (0, 256));
        assert_eq!(
            (first.manifest.total_record_count, first.manifest.page_count),
            (257, 2)
        );
        arkret_signatures::keypackages::verify_keypackage_signing_input(
            &key.verifying_key().to_bytes(),
            method.as_str(),
            &first.manifest.signing_bytes().unwrap(),
            &first.manifest.signature,
        )
        .unwrap();
        request.cursor = first.next_cursor.clone();
        let second = page(sign_page(&request, &issuer, &method, &key, now, facts.clone()).unwrap());
        assert_eq!((second.page_index, second.records.len()), (1, 1));
        assert!(second.next_cursor.is_none());
        assert_eq!(
            arkret_canonical::canonical_json_bytes(&first.manifest).unwrap(),
            arkret_canonical::canonical_json_bytes(&second.manifest).unwrap(),
        );
        let original_cursor = request.cursor.clone().unwrap();
        request.cursor = Some(format!("{original_cursor}!"));
        assert!(matches!(
            sign_page(&request, &issuer, &method, &key, now, facts.clone()).unwrap(),
            MlsRosterAuthorityApplicationRead::CursorInvalid
        ));
        request.cursor = Some(original_cursor);
        request.caller_actor_id = ActorId::service(issuer.clone());
        assert!(matches!(
            sign_page(&request, &issuer, &method, &key, now, facts.clone()).unwrap(),
            MlsRosterAuthorityApplicationRead::CursorInvalid
        ));
        request.caller_actor_id = actor;
        let mut changed_head = facts;
        changed_head.authority_head_commit_event_ref = event(4);
        assert!(matches!(
            sign_page(&request, &issuer, &method, &key, now, changed_head).unwrap(),
            MlsRosterAuthorityApplicationRead::RevisionUnavailable
        ));
    }

    #[test]
    fn installation_binds_original_sources_then_serves_frozen_full_manifest_after_advance() {
        use arkret_models_kernel::mls_roster_authority::MlsRosterInstallationPurpose as Purpose;
        let mut facts = signed_add_facts();
        let MlsRosterRecord::Add {
            claim_attestation: claim,
            claim_issuer_resolution: resolution,
            ..
        } = &facts.records[1]
        else {
            panic!("fixture Add")
        };
        let issuer = claim.issuer_station_id.clone();
        let method = DidUrl::new(claim.signature.kid.as_str().to_owned()).unwrap();
        let key = SigningKey::from_bytes(&[41; 32]);
        let now = claim.claimed_at;
        let resolution = resolution.clone();
        let mut request = MlsRosterAuthorityReadRequestBody {
            installation_nonce: Some(arkret_canonical::base64url_encode([37; 32])),
            full_manifest_digest: None,
            effective_scope: claim.intended_scope.clone(),
            genesis_event_ref: event(11),
            target_commit_event_ref: event(12),
            target_epoch: 1,
            caller_actor_id: claim.actor_id.clone(),
            cursor: None,
        };
        let projection = coland_storage::MlsRosterProjection {
            governance_generation: 1,
            target_ratchet_tree_ref: BlobRef::new(format!("ak:blob:sha256:{}", "6".repeat(64)))
                .unwrap(),
            sources: vec![
                MlsRosterInstallationSource {
                    record_index: 0,
                    purpose: Purpose::Genesis,
                },
                MlsRosterInstallationSource {
                    record_index: 1,
                    purpose: Purpose::ActiveEndpoint,
                },
            ],
        };
        let selected = page(
            sign_selected(
                &request,
                &issuer,
                &method,
                &key,
                now,
                facts.clone(),
                Selection {
                    frozen: None,
                    projection: Some(projection),
                },
            )
            .unwrap(),
        );
        arkret_mls::roster_authority::verify_mls_roster_authority_pages(
            std::slice::from_ref(&selected),
            &request,
            &issuer,
            &event(12),
            &resolution,
        )
        .unwrap();
        request.installation_nonce = None;
        request.full_manifest_digest =
            Some(selected.installation.unwrap().manifest.full_manifest_digest);
        facts.authority_head_commit_event_ref = event(23);
        let full = page(
            sign_selected(
                &request,
                &issuer,
                &method,
                &key,
                now + jiff::SignedDuration::from_hours(1),
                facts,
                Selection {
                    frozen: Some(selected.manifest.clone()),
                    projection: None,
                },
            )
            .unwrap(),
        );
        assert_eq!(full.manifest.signature, selected.manifest.signature);
        arkret_mls::roster_authority::verify_mls_roster_authority_pages(
            &[full],
            &request,
            &issuer,
            &event(12),
            &resolution,
        )
        .unwrap();
    }

    #[test]
    fn signed_roster_pages_pack_complete_closures_under_two_mib() {
        let mut facts = signed_add_facts();
        let MlsRosterRecord::Genesis {
            genesis_event_ref, ..
        } = &facts.records[0]
        else {
            panic!("fixture starts with Genesis")
        };
        let MlsRosterRecord::Add {
            claim_attestation: attestation,
            commit_event_ref,
            epoch,
            ..
        } = &facts.records[1]
        else {
            panic!("fixture has one Add")
        };
        let attestation = attestation.clone();
        let issuer = attestation.issuer_station_id.clone();
        let method = DidUrl::new(attestation.signature.kid.as_str().to_owned()).unwrap();
        let mut request = MlsRosterAuthorityReadRequestBody {
            installation_nonce: None,
            full_manifest_digest: None,
            effective_scope: attestation.intended_scope.clone(),
            genesis_event_ref: genesis_event_ref.clone(),
            target_commit_event_ref: commit_event_ref.clone(),
            target_epoch: *epoch,
            caller_actor_id: attestation.actor_id.clone(),
            cursor: None,
        };
        let padding = "x".repeat(1_100_000);
        if let MlsRosterRecord::Add {
            claim_issuer_resolution,
            ..
        } = &mut facts.records[1]
        {
            let mut document = claim_issuer_resolution
                .normalized_did_document
                .to_w3c()
                .unwrap();
            document.raw_properties.insert(
                "roster_padding".to_owned(),
                serde_json::Value::String(padding),
            );
            claim_issuer_resolution.normalized_did_document = document.try_into().unwrap();
        }
        assert!(
            arkret_canonical::canonical_json_bytes(&facts.records[1])
                .unwrap()
                .len()
                > 1_000_000
        );
        let second_add = facts.records[1].clone();
        facts.records.push(second_add);
        let key = SigningKey::from_bytes(&[41; 32]);
        let now = attestation.claimed_at;
        let first = page(sign_page(&request, &issuer, &method, &key, now, facts.clone()).unwrap());
        assert_eq!((first.records.len(), first.manifest.page_count), (2, 2));
        assert!(
            arkret_canonical::canonical_json_bytes(&first)
                .unwrap()
                .len()
                <= MAX_PAGE_BYTES
        );
        request.cursor = first.next_cursor.clone();
        let second = page(sign_page(&request, &issuer, &method, &key, now, facts.clone()).unwrap());
        assert_eq!((second.page_index, second.records.len()), (1, 1));
        assert!(second.next_cursor.is_none());
        assert_eq!(
            arkret_canonical::canonical_json_bytes(&first.manifest).unwrap(),
            arkret_canonical::canonical_json_bytes(&second.manifest).unwrap()
        );

        let mut changed = facts.clone();
        if let MlsRosterRecord::Add {
            claim_issuer_resolution,
            ..
        } = &mut changed.records[2]
        {
            let mut document = claim_issuer_resolution
                .normalized_did_document
                .to_w3c()
                .unwrap();
            document.raw_properties.insert(
                "roster_padding".to_owned(),
                serde_json::Value::String("y".repeat(1_100_000)),
            );
            claim_issuer_resolution.normalized_did_document = document.try_into().unwrap();
        }
        assert!(matches!(
            sign_page(&request, &issuer, &method, &key, now, changed).unwrap(),
            MlsRosterAuthorityApplicationRead::RevisionUnavailable
        ));

        let mut oversized = facts;
        oversized.records.truncate(2);
        if let MlsRosterRecord::Add {
            claim_issuer_resolution,
            ..
        } = &mut oversized.records[1]
        {
            let mut document = claim_issuer_resolution
                .normalized_did_document
                .to_w3c()
                .unwrap();
            document.raw_properties.insert(
                "roster_padding".to_owned(),
                serde_json::Value::String("z".repeat(MAX_PAGE_BYTES)),
            );
            claim_issuer_resolution.normalized_did_document = document.try_into().unwrap();
        }
        request.cursor = None;
        assert!(matches!(
            sign_page(&request, &issuer, &method, &key, now, oversized).unwrap(),
            MlsRosterAuthorityApplicationRead::RevisionUnavailable
        ));
    }
}
