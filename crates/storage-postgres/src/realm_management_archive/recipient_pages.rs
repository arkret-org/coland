//! The handover digest preserves byte order. Check the managed-device
//! originals and the frozen acknowledgement references before accepting it.
use std::collections::{BTreeMap, BTreeSet};

use arkret_wire::{EndpointId, MlsWelcomeDelivery};

use super::*;

pub(super) fn validate(
    realm: &RealmId,
    tables: &serde_json::Map<String, Value>,
) -> PersistenceResult<()> {
    let mut originals = BTreeMap::new();
    for row in tables["mls_welcome_deliveries"]
        .as_array()
        .ok_or_else(|| invalid("missing managed Welcomes"))?
    {
        let delivery: MlsWelcomeDelivery =
            serde_json::from_value(row["delivery_json"].clone()).map_err(invalid)?;
        delivery.validate_shape().map_err(invalid)?;
        let EndpointId::Device { device_id } = &delivery.recipient_endpoint else {
            return Err(invalid("managed Welcome requires a Device"));
        };
        let actor = &delivery.recipient_actor_id;
        let subject =
            String::from_utf8(arkret_canonical::canonical_json_bytes(actor).map_err(invalid)?)
                .map_err(invalid)?;
        let binding = &row["recipient_device_authorization"];
        let position = row["position"]
            .as_i64()
            .filter(|n| *n > 0)
            .ok_or_else(|| invalid("invalid managed position"))?;
        if actor.as_realm_actor_id().is_none()
            || binding["actor_id"]["realm_actor_id"]["realm_id"] != json!(realm)
            || binding["actor_id"] != json!(actor)
            || binding["device_id"] != json!(device_id)
            || binding["authorization_ref"]["event_id"] != row["recipient_authorization_event_ref"]
            || row["recipient_endpoint_kind"] != "device"
            || row["recipient_device_id"] != json!(device_id)
            || row["recipient"] != subject
            || row["welcome_id"] != json!(delivery.welcome_id)
            || row["keypackage_claim_ref"] != json!(delivery.keypackage_claim_ref)
            || row["commit_event_pk"] != json!(delivery.commit_event_ref)
            || row["realm_id"] != json!(delivery.effective_scope.realm_id())
            || originals
                .insert((subject, device_id.to_string(), position), row)
                .is_some()
        {
            return Err(invalid("misbound or duplicate managed Welcome"));
        }
    }
    for token in tables["device_message_ack_tokens"]
        .as_array()
        .ok_or_else(|| invalid("missing managed page mappings"))?
    {
        let positions = token["delivered_positions"]
            .as_array()
            .ok_or_else(|| invalid("missing frozen page"))?;
        if !(1..=100).contains(&positions.len())
            || token["acknowledgement_token"]
                .as_str()
                .is_none_or(|s| !(1..=1024).contains(&s.chars().count()))
        {
            return Err(invalid("invalid managed acknowledgement page"));
        }
        let mut seen = BTreeSet::new();
        for position in positions {
            let position = position
                .as_i64()
                .ok_or_else(|| invalid("invalid frozen position"))?;
            let key = (
                token["recipient"].as_str().unwrap_or_default().to_owned(),
                token["device_id"].as_str().unwrap_or_default().to_owned(),
                position,
            );
            let original = originals
                .get(&key)
                .ok_or_else(|| invalid("missing managed page original"))?;
            if !seen.insert(position)
                || token["recipient_device_authorization"]
                    != original["recipient_device_authorization"]
                || token["effective_scope"] != original["delivery_json"]["effective_scope"]
            {
                return Err(invalid(
                    "managed acknowledgement mapping crosses authorization or scope",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_queues_and_dangling_page_references_are_rejected() {
        let realm = RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [11; 32],
        ));
        for tables in [
            json!({"mls_welcome_deliveries":[{"delivery_json":{"delivery_kind":"device_message"}}],"device_message_ack_tokens":[]}),
            json!({"mls_welcome_deliveries":[],"device_message_ack_tokens":[{"acknowledgement_token":"page","delivered_positions":[24]}]}),
        ] {
            assert!(validate(&realm, tables.as_object().unwrap()).is_err());
        }
    }
}
