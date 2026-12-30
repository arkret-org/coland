//! Inspect the local copies behind an accepted, fenced Account terminal.
//! The status chain, its receipts and the deny-only projection are evidence
//! of the barrier itself. None is an Account data copy.

use arkret_wire::{AccountDataKey, AccountId, ActorId, RealmId};
use diesel::sql_types::{Array, Bool};

use super::*;

mod query;
#[cfg(test)]
mod tests;

#[derive(Debug, QueryableByName)]
pub(super) struct Inventory {
    #[diesel(sql_type = Bool)]
    canonical_log_minimization: bool,
    #[diesel(sql_type = Bool)]
    blob_store: bool,
    #[diesel(sql_type = Bool)]
    projection_store: bool,
    #[diesel(sql_type = Bool)]
    account_private_store: bool,
    #[diesel(sql_type = Bool)]
    pub(super) search_index: bool,
    #[diesel(sql_type = Bool)]
    push_routes: bool,
    #[diesel(sql_type = Bool)]
    device_secret_store: bool,
    #[diesel(sql_type = Bool)]
    media_derivatives: bool,
    #[diesel(sql_type = Bool)]
    service_defined: bool,
    #[diesel(sql_type = Array<Text>)]
    held_blobs: Vec<String>,
    #[diesel(sql_type = Array<Text>)]
    held_media: Vec<String>,
    #[diesel(sql_type = Array<Text>)]
    held_backups: Vec<String>,
    #[diesel(sql_type = Bool)]
    unresolved: bool,
}

pub(super) fn search_prefix() -> String {
    format!("{}.", AccountDataKey::SEARCH_INDEX_MANIFEST)
}

impl Inventory {
    pub(super) fn holds(&self) -> impl Iterator<Item = (ErasureStorageBoundary, &[String])> {
        use ErasureStorageBoundary::*;
        [
            (BlobStore, self.held_blobs.as_slice()),
            (DeviceSecretStore, self.held_backups.as_slice()),
            (MediaDerivatives, self.held_media.as_slice()),
        ]
        .into_iter()
        .filter(|(_, items)| !items.is_empty())
    }

    pub(super) fn boundaries(&self) -> impl Iterator<Item = ErasureStorageBoundary> {
        use ErasureStorageBoundary::*;
        [
            (AccountPrivateStore, self.account_private_store),
            (BlobStore, self.blob_store),
            (CanonicalLogMinimization, self.canonical_log_minimization),
            (DeviceSecretStore, self.device_secret_store),
            (MediaDerivatives, self.media_derivatives),
            (ProjectionStore, self.projection_store),
            (PushRoutes, self.push_routes),
            (SearchIndex, self.search_index),
            (ServiceDefined, self.service_defined),
        ]
        .into_iter()
        .filter_map(|(boundary, present)| present.then_some(boundary))
    }

    pub(super) fn is_empty(&self) -> Result<bool, PgTransactionError> {
        if self.unresolved {
            return Err(refused("Account inventory has an unproved local owner").into());
        }
        Ok(self.boundaries().next().is_none() && self.holds().next().is_none())
    }
}

/// The caller has authenticated the affected receiver, locked the full private
/// tuple and installed its permanent barrier in this same transaction.
pub(super) async fn under_fence(
    conn: &mut AsyncPgConnection,
    record: &AccountStatusRecord,
) -> Result<Inventory, PgTransactionError> {
    if record.status != arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending
    {
        return Err(refused("Account inventory requires a terminal record").into());
    }
    inspect(conn, &record.account_id, &record.principal_control_realm_id).await
}

async fn inspect(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    pcr: &RealmId,
) -> Result<Inventory, PgTransactionError> {
    let actor = ActorId::account(account.clone());
    // A fresh statement after waiting for the tuple lock sees pre-cut writes.
    // The inner join deliberately returns no row for a missing barrier.
    let mut inventory = sql_query(query::INVENTORY)
        .bind::<Jsonb, _>(serde_json::to_value(account).map_err(PersistenceError::database)?)
        .bind::<Jsonb, _>(serde_json::to_value(&actor).map_err(PersistenceError::database)?)
        .bind::<Text, _>(account.canonical_key()?)
        .bind::<Text, _>(actor.canonical_key()?)
        .bind::<Text, _>(account.principal_id.as_str())
        .bind::<Text, _>(account.station_id.as_str())
        .bind::<Text, _>(pcr.as_str())
        .bind::<Text, _>(search_prefix())
        .get_result::<Inventory>(&mut *conn)
        .await?;
    // These two stores index by principal only. Resolve candidates against
    // the same typed originals the private eraser requires before mutation.
    let agents = sql_query(
        "SELECT id FROM agent_principals WHERE controller_principal_id=$1
        AND (requested_scope IS NOT NULL OR provision_event_refs IS NOT NULL)",
    )
    .bind::<Text, _>(account.principal_id.as_str())
    .load::<Agent>(&mut *conn)
    .await?;
    for agent in agents {
        let owner = crate::agents::private_controller_account(conn, &agent.id)
            .await?
            .ok_or_else(|| refused("Account inventory lost Agent provenance"))?;
        if &owner == account {
            inventory.account_private_store = true;
        }
    }
    let mirrors = sql_query(
        "SELECT source_receipt FROM contact_verified_mirrors WHERE target_holder_principal_id=$1",
    )
    .bind::<Text, _>(account.principal_id.as_str())
    .load::<Mirror>(&mut *conn)
    .await?;
    for mirror in mirrors {
        let receipt: arkret_models_collaboration::contact_operations::RequestAcceptanceReceipt =
            serde_json::from_value(mirror.source_receipt).map_err(PersistenceError::database)?;
        let peer = receipt.core.peer.contact_actor_id();
        let owner = peer
            .as_account_id()
            .filter(|peer| peer.principal_id == account.principal_id)
            .ok_or_else(|| refused("Account inventory has an inconsistent Contact mirror"))?;
        if owner == account {
            inventory.account_private_store = true;
        }
    }
    Ok(inventory)
}

#[derive(QueryableByName)]
struct Agent {
    #[diesel(sql_type = Text)]
    id: String,
}

#[derive(QueryableByName)]
struct Mirror {
    #[diesel(sql_type = Jsonb)]
    source_receipt: serde_json::Value,
}
