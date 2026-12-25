//! MLS content fixtures derive material from the local group and accepted epoch context.

use anyhow::{Context as _, Result, ensure};
use arkret_mls::ArkretMlsGroup;
use arkret_models_crypto::*;
use arkret_wire::{Event, EventId};

/// Opaque shape/gate tests only. Changing these coordinates does not claim a
/// valid ciphertext, native epoch installation, root custody, or producer.
pub fn envelope_shape(epoch: u64, reference: &EventId) -> EncryptedEnvelope {
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")
            .unwrap();
    let mut envelope: EncryptedEnvelope =
        serde_json::from_value(fixture["kat"]["envelope"].clone()).unwrap();
    let EncryptedEnvelopeEncryptionContext::EpochContent {
        epoch: stored,
        group_state_ref,
        ..
    } = &mut envelope.encryption_context;
    *stored = epoch;
    *group_state_ref = reference.clone();
    envelope
}

pub fn pending_public_refs(
    group: &ArkretMlsGroup,
    commit: &MlsCommitEnvelope,
    binding: &MlsGovernanceBindingPayload,
) -> Result<(arkret_wire::BlobRef, arkret_wire::BlobRef)> {
    let (info, tree) = group.pending_public_group_state_bytes(commit, binding)?;
    let reference = |bytes: &[u8]| {
        let mut token = [0_u8; 33];
        token[0] = 1;
        token[1..].copy_from_slice(&arkret_canonical::sha256_bytes(bytes));
        arkret_wire::BlobRef::new(arkret_identifiers::encode_digest_token("ak:blob:", token))
    };
    Ok((reference(&info)?, reference(&tree)?))
}

pub fn commit_payload(
    group: &ArkretMlsGroup,
    base: EventId,
    revision: u64,
    commit: &MlsCommitEnvelope,
    binding: MlsGovernanceBindingPayload,
) -> Result<MlsCommitPayload> {
    let (info, tree) = pending_public_refs(group, commit, &binding)?;
    Ok(MlsCommitPayload::new(
        base, revision, commit, binding, info, tree,
    )?)
}

pub fn material(
    group: &ArkretMlsGroup,
    event: &Event,
    context: ContentRootContext,
) -> Result<EventContentMaterial> {
    ensure!(
        event.scope_ref == *group.scope() && event.actual_signer() == group.local_actor_id(),
        "content fixture differs from actual producer"
    );
    let root = group.export_content_root(&context)?;
    let root_ref = arkret_crypto::content_history::content_root_ref(&root, &context)?;
    let content_context = ContentKdfContext {
        root_ref,
        purpose: ContentPurpose::EventBody,
        encryption_scheme: arkret_wire::EncryptedPayloadScheme::EpochContentAead,
        encryption_algorithm: ContentEncryptionAlgorithm::Aes128Gcm,
        producer: group.local_content_endpoint()?,
        content_key_salt: arkret_crypto::content_history::fresh_content_key_salt()?,
    }
    .resolve(context)?;
    let key = arkret_crypto::content_history::derive_content_key(&root, &content_context)?;
    Ok(EventContentMaterial {
        key_commitment: arkret_crypto::content_history::content_key_commitment(
            &content_context,
            &key,
        )?,
        content_context,
        outer_event: EventContentMaterial::outer_event_for(event)?,
    })
}

/// Standalone AEAD tests only; its local backup selector is not a server receipt.
pub fn local_material(
    group: &ArkretMlsGroup,
    kind: &str,
    reference: &EventId,
) -> Result<EventContentMaterial> {
    let realm = group.scope().require_realm_id()?;
    let backup_strategy_ref = realm.event_id();
    let context = ContentRootContext {
        effective_scope: group.scope().clone(),
        genesis_event_ref: reference.clone(),
        epoch: group.epoch(),
        group_state_ref: reference.clone(),
        cipher_suite: group.group_ciphersuite_canonical_id()?.to_owned(),
        encryption_backup_strategy: arkret_wire::EncryptionBackupStrategy::EpochContentRoots,
        backup_strategy_ref,
    };
    let event = arkret_wire::test_support::raw_event_for_actor_at(
        kind,
        group.scope().clone(),
        group.local_actor_id().clone(),
        serde_json::json!({}),
        "2026-11-09T00:00:00.000Z".parse()?,
    )?;
    material(group, &event, context)
}

pub fn resign(event: &mut Event, seed: [u8; 32]) -> Result<()> {
    let method = event
        .producer_proof
        .as_ref()
        .context("original signer absent")?
        .verification_method
        .clone();
    let did = method
        .as_str()
        .split_once('#')
        .context("original signer controller absent")?
        .0;
    let signer = arkret_signatures::Ed25519PayloadSigner::from_did_key_seed(
        seed,
        arkret_wire::Did::new(did)?,
        method,
    );
    event.producer_proof = None;
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        event.clone(),
        event.event_id.digest_suite_code().digest_suite(),
    )?;
    arkret_signatures::sign_event(
        &mut authored,
        &signer,
        arkret_signatures::SignEventOptions::new().with_created_at(event.created_at),
    )?;
    *event = authored.into_event();
    Ok(())
}
