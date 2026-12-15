use std::collections::{BTreeMap, BTreeSet};

use arkret_event_draft::ProjectedEventOperation as Operation;
use arkret_models_collaboration::governance::plaintext_visibility::{
    PlaintextServiceVisibility, PlaintextVisibleService, PlaintextVisibleServicesPayload,
};
use arkret_wire::PlaintextDataClassKind;

pub(super) fn plaintext_services_from_operation(operation: &Operation) -> Vec<String> {
    plaintext_service_grants_from_operation(operation)
        .into_iter()
        .filter(|service| {
            service
                .expires_at
                .is_none_or(|expires| expires > operation.created_at)
        })
        .map(|service| service.service_id.as_str().to_owned())
        .collect()
}

pub(super) fn plaintext_service_classes_from_operation(
    operation: &Operation,
) -> BTreeMap<String, BTreeSet<PlaintextDataClassKind>> {
    let mut by_service: BTreeMap<String, BTreeSet<PlaintextDataClassKind>> = BTreeMap::new();
    for service in plaintext_service_grants_from_operation(operation) {
        if service
            .expires_at
            .is_some_and(|expires| expires <= operation.created_at)
        {
            continue;
        }
        let allowed_classes: BTreeSet<PlaintextDataClassKind> = service
            .data_classes
            .into_iter()
            .filter(|class| {
                *class != PlaintextDataClassKind::MessageContent
                    || service.visibility == PlaintextServiceVisibility::PrivatePlaintext
            })
            .collect();
        if !allowed_classes.is_empty() {
            by_service
                .entry(service.service_id.as_str().to_owned())
                .or_default()
                .extend(allowed_classes);
        }
    }
    by_service
}

pub(super) fn plaintext_service_grants_from_operation(
    operation: &Operation,
) -> Vec<PlaintextVisibleService> {
    plaintext_visible_services_payload(operation)
        .map(|payload| payload.services)
        .unwrap_or_default()
}

fn plaintext_visible_services_payload(
    operation: &Operation,
) -> Option<PlaintextVisibleServicesPayload> {
    let payload = if let Some(services) = operation.payload.get("services") {
        serde_json::json!({ "services": services })
    } else {
        let services = operation
            .payload
            .pointer("/object/plaintext_visible_services")?
            .clone();
        serde_json::json!({ "services": services })
    };
    serde_json::from_value(payload).ok()
}
