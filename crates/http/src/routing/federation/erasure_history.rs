//! Register local Account coordinates before the transport is allowed to
//! send. Never infer a Station from a principal, URL, free text or a DID.
use std::collections::BTreeSet;

use arkret_wire::{AccountId, DidCoreId};
use serde_json::Value;

use crate::state::AppState;

fn accounts(value: &Value, local: &DidCoreId, found: &mut BTreeSet<AccountId>) {
    match value {
        Value::Array(items) => {
            for item in items {
                accounts(item, local, found)
            }
        }
        Value::Object(fields) => {
            if fields.len() == 2
                && fields.contains_key("principal_id")
                && fields.contains_key("station_id")
            {
                if let Ok(account) = serde_json::from_value::<AccountId>(value.clone())
                    && account.station_id == *local
                {
                    found.insert(account);
                }
                return;
            }
            for (name, item) in fields {
                // Detached user data is not a routing or identity assertion.
                if matches!(
                    name.as_str(),
                    "content"
                        | "extensions"
                        | "metadata"
                        | "external_ref"
                        | "encrypted_payload"
                        | "profile"
                        | "data"
                        | "body"
                        | "custom"
                        | "unsigned"
                ) {
                    continue;
                }
                if name == "payload" {
                    for field in [
                        "member_actor_id",
                        "target_actor_id",
                        "account_id",
                        "recipient_account_id",
                        "sender_account_id",
                        "requester_account_id",
                        "target_account_id",
                        "controller_account_id",
                    ] {
                        if let Some(account) = item.get(field) {
                            accounts(account, local, found);
                        }
                    }
                } else {
                    accounts(item, local, found);
                }
            }
        }
        _ => {}
    }
}

pub(crate) async fn before_send(
    state: &AppState,
    destination: &str,
    path: &str,
    body: &[u8],
) -> Result<(), String> {
    if destination == state.service_id() || !path.starts_with("/_arkret/peer/") || body.is_empty() {
        return Ok(());
    }
    // An outbox row may survive a restart. Recheck its exact terminal
    // record and frozen destination just before signing every attempt.
    if path == "/_arkret/peer/account-status" {
        let publication:arkret_models_kernel::account_lifecycle::AccountStatusPublicationRequestBody =
            serde_json::from_slice(body).map_err(|error|error.to_string())?;
        if publication.record.status
            == arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending
        {
            return require_frozen_destination(state, &publication.record, destination).await;
        }
    }
    if path == "/_arkret/peer/erasure-receipts" {
        let package: arkret_models_kernel::governance::erasure::ErasureReceiptPackage =
            serde_json::from_slice(body).map_err(|error| error.to_string())?;
        if let arkret_models_kernel::events_payloads::event_wire::ErasureTrigger::AccountStatusRecord{account_status_record_id}=&package.receipt.trigger {
            let record=state.account_lifecycle().erasure_account_record(account_status_record_id)
                .await.map_err(|error|error.to_string())?.ok_or("missing terminal receipt trigger")?;
            if package.receipt.issuer_id!=state.service_core_id() ||
                package.receipt.subject.subject_ref!=record.account_id.principal_id.as_str(){
                return Err("account receipt sender or subject mismatch".into());
            }
            if record.account_id.station_id==state.service_core_id() {
                return require_frozen_destination(state,&record,destination).await;
            }
            if destination!=record.account_authority_id.as_str(){
                return Err("non-origin receipt must return only to its authority".into());
            }
        }
        return Ok(());
    }
    let document: Value =
        serde_json::from_slice(body).map_err(|_| "invalid outbound peer body".to_string())?;
    let mut identities = BTreeSet::new();
    accounts(&document, &state.service_core_id(), &mut identities);
    if identities.is_empty() {
        return Ok(());
    }
    let destination = DidCoreId::new(destination.to_owned()).map_err(|e| e.to_string())?;
    let identities = identities.into_iter().collect::<Vec<_>>();
    state
        .account_lifecycle()
        .register_erasure_peer(&identities, &destination)
        .await
        .map_err(|e| e.to_string())
}

async fn require_frozen_destination(
    state: &AppState,
    record: &arkret_models_kernel::account_status::AccountStatusRecord,
    destination: &str,
) -> Result<(), String> {
    if record.account_id.station_id == state.service_core_id()
        && state
            .account_lifecycle()
            .erasure_home_seal(record)
            .await
            .map_err(|e| e.to_string())?
            .is_some_and(|seal| {
                seal.peers
                    .iter()
                    .any(|peer| peer.service_id.as_str() == destination)
            })
    {
        return Ok(());
    }
    Err("destination is outside the sealed erasure history".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn history_never_combines_stations_or_trusts_payload_content() {
        let home = DidCoreId::new("ak:did_core:web:home.example").unwrap();
        let local = AccountId::new(
            DidCoreId::new("ak:did_core:web:alex.example").unwrap(),
            home.clone(),
        );
        let other = AccountId::new(
            local.principal_id.clone(),
            DidCoreId::new("ak:did_core:web:other.example").unwrap(),
        );
        let hidden = AccountId::new(other.station_id.clone(), home.clone());
        let mut actual = BTreeSet::new();
        accounts(
            &serde_json::json!({"signals":[{"sender_actor_id":arkret_wire::ActorId::account(local.clone())}],
            "other":other,"payload":{"content":{"account_id":hidden}},"data":hidden}),
            &home,
            &mut actual,
        );
        assert_eq!(actual, BTreeSet::from([local]));
    }
}
