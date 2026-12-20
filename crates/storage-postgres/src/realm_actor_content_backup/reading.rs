//! Native predecessor and manager inventory have disjoint disclosure bounds.

use arkret_models_applet::{RealmActorManagerValue, RealmActorRecoveryValue};
use arkret_models_crypto::{
    BackupActiveSeriesPointer, RealmActorBackupActiveSeriesState, RealmActorBackupHeadEntry,
    RealmActorBackupMetadata, RealmActorBackupSeriesHeadResponseBody,
    RealmActorBackupSeriesHeadResponseBodyPurpose,
};
use arkret_wire::ActorId;
use coland_storage::{
    PersistenceResult, RealmActorBackupManagerReader, RealmActorBackupPutContext,
};
use diesel::sql_types::{Jsonb, Text, Uuid};
use diesel::{QueryableByName, sql_query};
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::{Value, json};

use super::{AsyncPgConnection, PersistenceError, unavailable};
use crate::{PgPool, PgTransactionError};

pub(crate) struct NativeDelivery {
    held: Box<crate::account_content_delivery::DeliveryGuard>,
    expires_at: arkret_canonical::Timestamp,
    reader: coland_storage::RealmActorBackupReader,
    action: &'static str,
    expected_head: Option<arkret_wire::BackupId>,
}

impl NativeDelivery {
    pub(crate) fn boxed_guard(
        held: Box<crate::account_content_delivery::DeliveryGuard>,
        reader: coland_storage::RealmActorBackupReader,
        action: &'static str,
        expected_head: Option<arkret_wire::BackupId>,
    ) -> Box<dyn coland_storage::AccountContentDeliveryGuard> {
        let expires_at = match &reader {
            coland_storage::RealmActorBackupReader::Device(context) => context
                .credential_expires_at
                .min(context.endpoint.authority.expires_at),
            coland_storage::RealmActorBackupReader::Manager(reader) => reader.transport_expires_at,
        };
        Box::new(Self {
            held,
            expires_at,
            reader,
            action,
            expected_head,
        })
    }
}

#[async_trait::async_trait]
impl coland_storage::AccountContentDeliveryGuard for NativeDelivery {
    fn permits_handoff(&self) -> bool {
        arkret_canonical::Timestamp::now() < self.expires_at
    }
    async fn prepare_handoff(&mut self) -> bool {
        if arkret_canonical::Timestamp::now() >= self.expires_at {
            return false;
        }
        let valid = match &self.reader {
            coland_storage::RealmActorBackupReader::Device(context) => {
                match head_for_action(self.held.connection(), context, self.action).await {
                    Ok(head) => {
                        head.items.first().map(|entry| &entry.metadata.backup_id)
                            == self.expected_head.as_ref()
                    }
                    Err(_) => false,
                }
            }
            coland_storage::RealmActorBackupReader::Manager(reader) => {
                qualify_manager(self.held.connection(), reader)
                    .await
                    .is_ok()
            }
        };
        valid
            && self.held.probe().await.is_ok()
            && arkret_canonical::Timestamp::now() < self.expires_at
    }
    async fn finish(self: Box<Self>) -> PersistenceResult<()> {
        coland_storage::AccountContentDeliveryGuard::finish(self.held).await
    }
}

pub(crate) async fn require_authority_cut(
    conn: &mut AsyncPgConnection,
    authority: &arkret_identity::VerifiedRealmAuthority,
) -> PersistenceResult<()> {
    #[derive(QueryableByName)]
    struct Cut {
        #[diesel(sql_type=diesel::sql_types::BigInt)]
        generation: i64,
        #[diesel(sql_type=Text)]
        service_id: String,
    }
    let cut = sql_query(
        "SELECT generation,service_id FROM realm_authorities WHERE realm_id=$1 FOR SHARE",
    )
    .bind::<Text, _>(authority.realm_id().as_str())
    .get_result::<Cut>(conn)
    .await
    .map_err(PersistenceError::database)?;
    if u64::try_from(cut.generation).map_err(unavailable)? != authority.current_generation()
        || cut.service_id != authority.current_service_id().as_str()
    {
        return Err(unavailable(
            "native backup independently verified governance cut changed",
        ));
    }
    Ok(())
}

#[derive(QueryableByName)]
struct PacketRow {
    #[diesel(sql_type=Uuid)]
    id: uuid::Uuid,
    #[diesel(sql_type=Jsonb)]
    source: Value,
    #[diesel(sql_type=Jsonb)]
    metadata: Value,
}

pub(crate) async fn qualify_manager(
    conn: &mut AsyncPgConnection,
    reader: &RealmActorBackupManagerReader,
) -> PersistenceResult<(
    arkret_wire::CommittedEventRef,
    arkret_wire::CommittedEventRef,
)> {
    let actor = ActorId::realm(reader.actor.clone());
    require_authority_cut(conn, &reader.authority).await?;
    if arkret_canonical::Timestamp::now() >= reader.transport_expires_at
        || reader.authority.realm_id() != &reader.actor.realm_id
    {
        return Err(unavailable("native archive transport or authority expired"));
    }
    // The shared authority cut already checks this same Realm's exact service
    // and generation. Do not upgrade a manager's read to the writer lock.
    crate::realm_management_archive::require_unfrozen(conn, &reader.actor.realm_id).await?;
    let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(
        conn,
        &reader.actor.realm_id,
        &actor,
    )
    .await?;
    cut.require_native_archive_lifecycle()?;
    let creation = crate::realm_actor_control::creation_source(conn, &actor).await?;
    let registration = crate::managed_message_actor::registration_for_scope(
        conn,
        &reader.actor.realm_id,
        &creation.applet_id,
        &reader.service_id,
    )
    .await?;
    if registration.webhook_signature_policy.key_ref != reader.verification_method {
        return Err(unavailable(
            "native archive Service method differs from current registration",
        ));
    }
    registration
        .manifest
        .registration_epoch_evidence
        .validate_against_did_document(&reader.service_did_document)
        .map_err(unavailable)?;
    arkret_identity::validate_verification_method_relationship(
        &reader.service_did_document,
        &reader.verification_method,
        &reader.service_did_document.id,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(unavailable)?;
    let (manager, manager_ref) = crate::realm_actor_control::current_source(
        conn,
        &actor,
        json!(arkret_wire::CurrentSelector::RealmActorManager {
            actor_id: actor.clone()
        }),
    )
    .await?;
    let manager: RealmActorManagerValue = serde_json::from_value(manager).map_err(unavailable)?;
    if manager.binding_ref != manager_ref || manager.service_id != reader.service_id {
        return Err(unavailable(
            "native archive requester is no longer the exact current manager",
        ));
    }
    for gate in [
        arkret_wire::RealmActorStatusGate::Owner,
        arkret_wire::RealmActorStatusGate::Governance,
    ] {
        let (status, _) = crate::realm_actor_control::current_source(
            conn,
            &actor,
            json!(arkret_wire::CurrentSelector::RealmActorStatus {
                actor_id: actor.clone(),
                gate
            }),
        )
        .await?;
        if status == "retired" {
            return Err(unavailable(
                "retired actor has no native archive maintenance authority",
            ));
        }
    }
    let (recovery, recovery_ref) = crate::realm_actor_control::current_source(
        conn,
        &actor,
        json!(arkret_wire::CurrentSelector::RealmActorRecovery {
            actor_id: actor.clone()
        }),
    )
    .await?;
    let _: RealmActorRecoveryValue = serde_json::from_value(recovery).map_err(unavailable)?;
    Ok((manager_ref, recovery_ref))
}

pub(crate) async fn head_in_connection(
    conn: &mut AsyncPgConnection,
    context: &RealmActorBackupPutContext,
) -> PersistenceResult<RealmActorBackupSeriesHeadResponseBody> {
    head_for_action(
        conn,
        context,
        arkret_wire::ServiceOperationId::SELF_KEYS_BACKUP_READ_LIST_V1,
    )
    .await
}

pub(crate) async fn head_for_action(
    conn: &mut AsyncPgConnection,
    context: &RealmActorBackupPutContext,
    operation: &str,
) -> PersistenceResult<RealmActorBackupSeriesHeadResponseBody> {
    let endpoint = &context.endpoint;
    require_authority_cut(conn, &context.authority).await?;
    let actor = &endpoint.authority.actor_id;
    let scope = &endpoint.effective_scope;
    if arkret_canonical::Timestamp::now() >= context.credential_expires_at {
        return Err(unavailable("native predecessor transport expired"));
    }
    let current = crate::realm_actor_device_authority::current_in_connection(
        conn,
        actor,
        &endpoint.authority.device_id,
        arkret_canonical::Timestamp::now(),
    )
    .await
    .map_err(PgTransactionError::into_persistence)?
    .ok_or_else(|| unavailable("native predecessor Device unavailable"))?;
    let action = arkret_wire::CapabilityActionId::from_wire(operation)
        .ok_or_else(|| unavailable("native predecessor action is not registered"))?;
    if current != endpoint.authority || !current.scopes.permits(scope, &[action]) {
        return Err(unavailable(
            "native predecessor original Device or exact scope changed",
        ));
    }
    let (registration, installation) = crate::applet_device_admission::installation_for_device(
        conn,
        &current,
        scope,
        &endpoint.service_did_document,
        &[action],
        arkret_canonical::Timestamp::now(),
        false,
    )
    .await?;
    crate::applet_e2ee::require_current_consent(
        conn,
        &registration,
        &installation,
        scope,
        arkret_canonical::Timestamp::now(),
    )
    .await?;
    for operation in [
        arkret_models_kernel::governance::operation_wire::AppletPolicyOperation::Read,
        arkret_models_kernel::governance::operation_wire::AppletPolicyOperation::Deliver,
    ] {
        super::publication::require_publication_policy(
            conn,
            &registration,
            actor,
            scope,
            action,
            operation,
            arkret_canonical::Timestamp::now(),
        )
        .await?;
    }
    let cut =
        crate::realm_authorization_cut::RealmAuthorizationCut::read(conn, &current.realm_id, actor)
            .await?;
    cut.require_open_content_read()?;

    let preparation = super::prepare_input_in_connection(conn, &current, scope).await?;
    let record = &preparation.record;
    let row=sql_query("SELECT b.id,a.source,b.metadata FROM key_backups b JOIN realm_actor_backup_admissions a ON a.backup_id=b.id WHERE a.realm_id=$1 AND a.actor_id=$2 AND a.effective_scope=$3 AND b.payload->>'series_id'=$4 ORDER BY (b.payload->>'series_sequence')::bigint DESC LIMIT 1 FOR SHARE OF b,a")
        .bind::<Text,_>(current.realm_id.as_str()).bind::<Jsonb,_>(json!(actor)).bind::<Jsonb,_>(json!(scope))
        .bind::<Text,_>(record.active_series_id.as_str()).get_result::<PacketRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let mut items = Vec::new();
    if let Some(row) = row {
        let backup = crate::content_root_packages::read_retained_envelope(
            conn,
            &arkret_wire::BackupId::new(format!("ak:backup:{}", row.id)).map_err(unavailable)?,
        )
        .await?;
        let source: arkret_models_applet::RealmActorContentBackupSource =
            serde_json::from_value(row.source).map_err(unavailable)?;
        arkret_identity::realm_actor_content_backup::verify_realm_actor_content_backup_source(
            &backup,
            &source,
            &context.authority,
        )
        .map_err(unavailable)?;
        let metadata: RealmActorBackupMetadata =
            serde_json::from_value(row.metadata).map_err(unavailable)?;
        if metadata.backup_id != backup.backup_id
            || metadata.ciphertext_digest != backup.ciphertext_digest
        {
            return Err(unavailable(
                "native predecessor metadata differs from retained original",
            ));
        }
        items.push(RealmActorBackupHeadEntry {
            metadata,
            admission: source.admission,
        });
    }
    #[derive(QueryableByName)]
    struct TailRevRow {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        rev: i64,
    }
    let tail_rev = sql_query(
        "SELECT COALESCE((SELECT r.series_tail_mutation_revision FROM key_backup_tail_revisions r \
          WHERE r.actor_id=$1 AND r.series_id=$2), 0) AS rev",
    )
    .bind::<Text, _>(actor.to_string())
    .bind::<Text, _>(record.active_series_id.as_str())
    .get_result::<TailRevRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let series_tail_mutation_revision =
        u64::try_from(tail_rev.rev).map_err(|_| unavailable("negative tail mutation revision"))?;
    Ok(RealmActorBackupSeriesHeadResponseBody {
        purpose: RealmActorBackupSeriesHeadResponseBodyPurpose::Value,
        realm_actor_id: actor
            .as_realm_actor_id()
            .ok_or_else(|| unavailable("native predecessor actor absent"))?
            .clone(),
        effective_scope: scope.clone(),
        active_series: RealmActorBackupActiveSeriesState {
            realm_actor_id: actor
                .as_realm_actor_id()
                .ok_or_else(|| unavailable("native actor absent"))?
                .clone(),
            effective_scope: scope.clone(),
            manager_ref: preparation.input.authorization_binding.manager_ref,
            recovery_ref: preparation.input.authorization_binding.recovery_ref,
            recipient_ref: preparation.input.authorization_binding.recipient_ref,
            authority_commit_id: preparation.selection_ref.commit_id,
            secret_storage: BackupActiveSeriesPointer::Active {
                active_series_id: record.active_series_id.clone(),
                series_pointer_revision: record.series_pointer_revision,
                series_tail_mutation_revision,
            },
        },
        items,
    })
}

pub(crate) async fn native_head(
    pool: &PgPool,
    context: &RealmActorBackupPutContext,
) -> PersistenceResult<(
    RealmActorBackupSeriesHeadResponseBody,
    Box<dyn coland_storage::AccountContentDeliveryGuard>,
)> {
    let mut held = crate::account_content_delivery::DeliveryGuard::begin(pool).await?;
    let value = {
        let conn = held.connection();
        require_authority_cut(conn, &context.authority).await?;
        super::read_namespace(conn, &context.endpoint.authority.actor_id).await?;
        head_in_connection(conn, context).await?
    };
    let expected_head = value
        .items
        .first()
        .map(|entry| entry.metadata.backup_id.clone());
    Ok((
        value,
        NativeDelivery::boxed_guard(
            held,
            coland_storage::RealmActorBackupReader::Device(Box::new(context.clone())),
            arkret_wire::ServiceOperationId::SELF_KEYS_BACKUP_READ_LIST_V1,
            expected_head,
        ),
    ))
}

/// Both key preflight and final verification read the same qualified complete
/// collector. No second inventory query or independently trusted list exists.
async fn qualified_inventory_in_connection(
    conn: &mut AsyncPgConnection,
    reader: &RealmActorBackupManagerReader,
) -> PersistenceResult<arkret_models_applet::RealmActorArchiveInventoryManifest> {
    qualify_manager(conn, reader).await?;
    super::inventory_for_delivery(conn, &ActorId::realm(reader.actor.clone())).await
}

/// Extract the exact external Gov Commit dependencies of the existing SDK
/// inventory verifier. This only identifies key-material requirements, never
/// grants disclosure or validates an inventory. Portable foreign histories in
/// Backup.native_source retain their independent source verifier.
fn inventory_original_commits(
    manifest: &arkret_models_applet::RealmActorArchiveInventoryManifest,
) -> PersistenceResult<Vec<arkret_wire::StreamCommit>> {
    use arkret_models_applet::RealmActorArchiveInventoryEntry;
    let mut commits = std::collections::BTreeMap::new();
    for entry in &manifest.entries {
        let originals: Vec<_> = match entry {
            RealmActorArchiveInventoryEntry::Backup(_) => Vec::new(),
            RealmActorArchiveInventoryEntry::Series(entry) => vec![&entry.source.commit],
            RealmActorArchiveInventoryEntry::Recipient(entry) => {
                std::iter::once(&entry.declaration.commit)
                    .chain(entry.recovery_begin.as_ref().map(|begin| &begin.commit))
                    .collect()
            }
        };
        for commit in originals {
            commit
                .validate_content_address()
                .map_err(|error| unavailable(error.to_string()))?;
            let bytes = arkret_canonical::canonical_json_bytes(commit)
                .map_err(|error| unavailable(error.to_string()))?;
            if let Some((original_bytes, _)) = commits.get(&commit.commit_id) {
                if original_bytes != &bytes {
                    return Err(unavailable(
                        "native inventory has conflicting complete original Commits",
                    ));
                }
            } else {
                commits.insert(commit.commit_id.clone(), (bytes, commit.clone()));
            }
        }
    }
    Ok(commits.into_values().map(|(_, commit)| commit).collect())
}

/// Finish and release every transaction/connection before the HTTP layer may
/// resolve these locators. No partial inventory is an externally usable result.
pub(crate) async fn native_inventory_commits(
    pool: &PgPool,
    reader: &RealmActorBackupManagerReader,
) -> PersistenceResult<Vec<arkret_wire::StreamCommit>> {
    let mut held = crate::account_content_delivery::DeliveryGuard::begin(pool).await?;
    let commits = {
        let conn = held.connection();
        let manifest = qualified_inventory_in_connection(conn, reader).await?;
        let commits = inventory_original_commits(&manifest)?;
        qualify_manager(conn, reader).await?;
        commits
    };
    coland_storage::AccountContentDeliveryGuard::finish(held).await?;
    Ok(commits)
}

/// Pin only original Commit signers to independently retained governor
/// histories. Archive entries cannot introduce another issuer or a resolver hint.
fn insert_archive_signature_key(
    keys: &mut arkret_identity::RealmAuthorityKeyMap,
    histories: &[arkret_models_identity::AuthenticatedServiceResolution],
    signature: &arkret_wire::DetachedObjectSignature,
) -> PersistenceResult<()> {
    use arkret_identity::RealmAuthorityKeyDirectory as _;

    let issuer = arkret_wire::detached_signature_service_id(signature).map_err(unavailable)?;
    let mut selected: Option<arkret_signatures::PublicKeyMaterial> = None;
    for history in histories.iter().filter(|history| {
        history.service_id == issuer
            && history.service_kind == arkret_wire::ServiceKind::Station.as_str()
    }) {
        // A retained carrier can end before this original. Another independently
        // authenticated carrier for the same governor may cover its own time.
        let Ok(document) = arkret_identity::authenticated_service_document_at(
            history,
            &issuer,
            signature.created_at,
        ) else {
            continue;
        };
        if arkret_identity::validate_verification_method_relationship(
            &document,
            &signature.verification_method,
            &document.id,
            arkret_identity::DidVerificationRelationship::AssertionMethod,
        )
        .is_err()
        {
            continue;
        }
        let key = arkret_identity::public_key_material_from_document(
            &document,
            &signature.verification_method,
        )
        .map_err(unavailable)?;
        if selected.as_ref().is_some_and(|existing| existing != &key) {
            return Err(unavailable(
                "conflicting authenticated archive signer histories",
            ));
        }
        selected = Some(key);
    }
    let key = selected.ok_or_else(|| {
        unavailable("archive signer has no authenticated governor history at signature time")
    })?;
    if let Some(existing) = keys.public_key_at(&signature.verification_method, signature.created_at)
        && existing.ed25519_bytes().map_err(unavailable)?
            != key.ed25519_bytes().map_err(unavailable)?
    {
        return Err(unavailable(
            "archive signer conflicts with the pinned authority key",
        ));
    }
    keys.insert_at(&signature.verification_method, signature.created_at, key);
    Ok(())
}

fn inventory_authority_keys(
    manifest: &arkret_models_applet::RealmActorArchiveInventoryManifest,
    reader: &RealmActorBackupManagerReader,
) -> PersistenceResult<arkret_identity::RealmAuthorityKeyMap> {
    use arkret_models_applet::RealmActorArchiveInventoryEntry;

    let mut keys = reader.authority_keys.clone();
    let mut pin = |original: &arkret_models_applet::RealmActorBackupEventMaterial| {
        insert_archive_signature_key(
            &mut keys,
            &reader.authority_service_resolutions,
            &original.commit.signature,
        )
    };
    for entry in &manifest.entries {
        match entry {
            // First-PUT material carries its own complete native source verifier.
            RealmActorArchiveInventoryEntry::Backup(_) => {}
            RealmActorArchiveInventoryEntry::Series(entry) => pin(&entry.source)?,
            RealmActorArchiveInventoryEntry::Recipient(entry) => {
                pin(&entry.declaration)?;
                if let Some(begin) = &entry.recovery_begin {
                    pin(begin)?;
                }
            }
        }
    }
    Ok(keys)
}

pub(crate) async fn native_inventory(
    pool: &PgPool,
    reader: &RealmActorBackupManagerReader,
) -> PersistenceResult<arkret_models_applet::RealmActorArchiveInventoryManifest> {
    let mut held = crate::account_content_delivery::DeliveryGuard::begin(pool).await?;
    let manifest = {
        let conn = held.connection();
        let manifest = qualified_inventory_in_connection(conn, reader).await?;
        let keys = inventory_authority_keys(&manifest, reader)?;
        arkret_identity::realm_actor_content_backup::verify_realm_actor_archive_inventory(
            &manifest,
            &reader.authority,
            &keys,
        )
        .map_err(unavailable)?;
        qualify_manager(conn, reader).await?;
        manifest
    };
    coland_storage::AccountContentDeliveryGuard::finish(held).await?;
    Ok(manifest)
}

/// Cursor persistence uses its own transaction before this final acquisition.
/// Holding a namespace while waiting for another pooled connection would let
/// concurrent page requests exhaust the pool behind the same row lock.
pub(crate) async fn native_inventory_delivery(
    pool: &PgPool,
    reader: &RealmActorBackupManagerReader,
    manifest: &arkret_models_applet::RealmActorArchiveInventoryManifest,
) -> PersistenceResult<Box<dyn coland_storage::AccountContentDeliveryGuard>> {
    let mut held = crate::account_content_delivery::DeliveryGuard::begin(pool).await?;
    let (manager, _) = qualify_manager(held.connection(), reader).await?;
    let revision =
        super::read_namespace(held.connection(), &ActorId::realm(reader.actor.clone())).await?;
    if manifest.realm_actor_id != reader.actor
        || manifest.manager_ref != manager
        || manifest.archive_revision != revision
    {
        return Err(unavailable(
            "native archive cut changed before physical page delivery",
        ));
    }
    Ok(NativeDelivery::boxed_guard(
        held,
        coland_storage::RealmActorBackupReader::Manager(Box::new(reader.clone())),
        arkret_wire::ServiceOperationId::SELF_KEYS_BACKUP_READ_LIST_V1,
        None,
    ))
}

#[cfg(test)]
#[path = "reading_tests.rs"]
mod tests;
