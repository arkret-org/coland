//! Project the closed v1 peer request fields after admission, before signing.
//! These are transport participants, not a search for Account-shaped JSON.
//! A pointer denotes one specific protocol role. In particular never descend
//! into arbitrary content, constraints, metadata, extension maps or ciphertext.
use std::collections::BTreeSet;

use arkret_wire::{AccountId, ActorId, DidCoreId};
use serde_json::Value;

#[derive(Default)]
struct Participants(BTreeSet<AccountId>);

fn items(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

impl Participants {
    fn account(&mut self, value: &Value) -> Result<(), String> {
        if !value.is_null() {
            let account: AccountId = serde_json::from_value(value.clone())
                .map_err(|_| "invalid outbound Account coordinate")?;
            account.validate().map_err(|e| e.to_string())?;
            self.0.insert(account);
        }
        Ok(())
    }

    fn actor(&mut self, value: &Value) -> Result<(), String> {
        if !value.is_null() {
            let actor: ActorId = serde_json::from_value(value.clone())
                .map_err(|_| "invalid outbound Actor coordinate")?;
            if let ActorId::Account { account_id } = actor {
                account_id.validate().map_err(|e| e.to_string())?;
                self.0.insert(account_id);
            }
        }
        Ok(())
    }

    fn contact_party(&mut self, party: &Value) -> Result<(), String> {
        self.account(&party["account_id"])?;
        self.actor(&party["actor_id"])?;
        self.account(&party["controller_account_id"])
    }

    fn contact_operation(&mut self, op: &Value) -> Result<(), String> {
        self.event(&op["signed_event"])?;
        self.contact_party(&op["lineage"]["issuer"])?;
        self.contact_party(&op["lineage"]["peer"])?;
        for receipt in [op, &op["response_receipt"], &op["reject_receipt"]] {
            let core = &receipt["request_receipt"]["core"];
            self.contact_party(&core["holder"])?;
            self.contact_party(&core["peer"])?;
        }
        Ok(())
    }

    fn introduction(&mut self, evidence: &Value) -> Result<(), String> {
        self.account(&evidence["principal_locator"]["account_id"])?;
        self.account(&evidence["handle_claim"]["claim"]["subject_account_id"])?;
        self.account(&evidence["handle_claim"]["revocation"]["revoker"]["subject_account_id"])
    }

    fn invitation(&mut self, delivery: &Value) -> Result<(), String> {
        self.event(&delivery["invite_event"])?;
        self.account(&delivery["invite_address"]["account_id"])?;
        self.account(&delivery["producer_signer_fact"]["actor"]["account_id"])?;
        self.introduction(&delivery["introduction_evidence"])
    }

    fn leaf(&mut self, allocation: &Value) -> Result<(), String> {
        self.actor(&allocation["committer"]["actor_id"])?;
        self.actor(&allocation["target"]["actor_id"])
    }

    fn call(&mut self, request: &Value) -> Result<(), String> {
        self.actor(&request["envelope"]["sender_actor_id"])?;
        self.account(&request["invitation"]["holder_account_id"])?;
        self.actor(&request["invitation"]["inviter_actor_id"])
    }

    // Only the kind that owns a closed payload member can expose that role.
    // Message content, mentions, external_ref and custom payloads never do.
    fn event(&mut self, event: &Value) -> Result<(), String> {
        self.actor(&event["actor_id"])?;
        self.actor(&event["executed_by"])?;
        let payload = &event["payload"];
        match event["kind"].as_str().unwrap_or_default() {
            arkret_wire::event_kind_str::MEMBER_STATE => {
                self.actor(&payload["member_actor_id"])?;
                self.account(&payload["agent_controller_binding"]["controller_account_id"])?;
            }
            arkret_wire::event_kind_str::MEMBER_IDENTITY_UPDATE => {
                self.actor(&payload["member_actor_id"])?
            }
            arkret_wire::event_kind_str::INVITE_CREATE
            | arkret_wire::event_kind_str::INVITE_CANCEL
            | arkret_wire::event_kind_str::INVITE_REVOKE => {
                self.account(&payload["invitee_account_id"])?
            }
            arkret_wire::event_kind_str::AGENT_ACTION_REQUEST => {
                self.account(&payload["controller_account_id"])?
            }
            arkret_wire::event_kind_str::AGENT_INTERACTION_SET
            | arkret_wire::event_kind_str::SIDECAR_PERMISSION_SET => {
                self.account(&payload["agent_account_id"])?
            }
            arkret_wire::event_kind_str::DEVICE_PUSH_ROUTE => {
                self.account(&payload["account_id"])?
            }
            arkret_wire::event_kind_str::REALM_OWNER_TRANSFER => {
                self.actor(&payload["patch"]["controller_actor_id"])?
            }
            arkret_wire::event_kind_str::REACTION_REMOVE => {
                self.actor(&payload["reaction_actor_id"])?
            }
            arkret_wire::event_kind_str::CONSENT_REPLACE => {
                self.actor(&payload["peer"]["actor_id"])?
            }
            arkret_wire::event_kind_str::CONTACT_REQUESTED
            | arkret_wire::event_kind_str::CONTACT_ACCEPTED
            | arkret_wire::event_kind_str::CONTACT_REJECTED
            | arkret_wire::event_kind_str::CONTACT_TOMBSTONE
            | arkret_wire::event_kind_str::CONTACT_SCOPE_UPDATE => {
                self.contact_party(&payload["peer"])?
            }
            _ => {}
        }
        Ok(())
    }

    fn approvals(&mut self, submission: &Value) -> Result<(), String> {
        for approval in items(&submission["approval_signatures"]) {
            self.actor(&approval["input"]["initiating_actor_id"])?;
        }
        Ok(())
    }

    fn submission(&mut self, submission: &Value) -> Result<(), String> {
        self.event(&submission["event"])?;
        self.approvals(submission)?;
        self.account(&submission["agent_runtime_key_claim"]["agent_account_id"])?;
        self.account(&submission["agent_runtime_key_claim"]["controller_account_id"])?;
        self.account(&submission["device_revoke_approval"]["account_id"])?;
        self.account(&submission["recovery_policy_approval"]["core"]["account_id"])?;
        self.account(&submission["request_attestation"]["controller_account_id"])?;
        self.actor(&submission["mls_join_keypackage_grant"]["target"]["actor_id"])
    }

    fn welcomes(&mut self, source: &Value) -> Result<(), String> {
        for welcome in items(&source["welcomes"]) {
            self.actor(&welcome["recipient_actor_id"])?;
        }
        Ok(())
    }

    fn replication(&mut self, replication: &Value) -> Result<(), String> {
        self.submission(&replication["event_submission"])?;
        self.actor(&replication["join_grant"]["target"]["actor_id"])?;
        self.account(&replication["producer_signer_fact"]["actor"]["account_id"])?;
        self.actor(&replication["producer_signer_fact"]["actor_id"])?;
        self.welcomes(replication)
    }

    fn direct(&mut self, unit: &Value) -> Result<(), String> {
        let evidence = &unit["founding_authority_evidence"]["contact_round_evidence"];
        for actor in items(&evidence["contact_round"]["sorted_pair_member_ids"]) {
            self.actor(actor)?;
        }
        for operation in
            items(&evidence["current_operations"]).chain(items(&evidence["scope_grants"]))
        {
            self.contact_operation(operation)?;
        }
        Ok(())
    }

    fn endpoint_bundles(&mut self, request: &Value) -> Result<(), String> {
        for entry in items(&request["endpoint_auth_bundles"]) {
            self.account(&entry["bundle"]["account_id"])?;
        }
        Ok(())
    }

    fn events(&mut self, request: &Value) -> Result<(), String> {
        match request["submission_kind"].as_str() {
            Some("authority_forward") if request.get("event_submission").is_some() => {
                self.submission(&request["event_submission"])?
            }
            Some("authority_forward") if request.get("mls_submission").is_some() => {
                let mls = &request["mls_submission"];
                self.event(&mls["commit_event"])?;
                self.approvals(mls)?;
                self.welcomes(mls)?;
                self.actor(&mls["recovery_source"]["attestation"]["replacement"]["actor_id"])?;
                for source in items(&request["mls_add_claim_sources"]) {
                    self.leaf(&source["leaf_allocation"])?;
                    self.actor(&source["claim_attestation"]["actor_id"])?;
                    self.actor(&source["claim_attestation"]["requester_actor_id"])?;
                }
            }
            Some("authority_forward")
                if request
                    .get("direct_conversation_founding_forward")
                    .is_some() =>
            {
                let direct = &request["direct_conversation_founding_forward"];
                self.direct(direct)?;
                for submission in items(&direct["unit"]["events"]) {
                    self.submission(submission)?;
                }
            }
            Some("committed_replication") => {
                for replication in items(&request["replications"]) {
                    self.replication(replication)?;
                }
            }
            Some("registered_atomic_unit") => {
                let unit = &request["unit"];
                self.direct(unit)?;
                for committed in items(&unit["committed_events"]) {
                    self.replication(committed)?;
                }
            }
            _ => return Err("unrecognized peer Event submission branch".into()),
        }
        self.endpoint_bundles(request)
    }
}

/// Use only operation-specific role fields of the validated outbound body.
/// Account status and erasure delivery have additional sealing gates in the caller.
pub(super) fn accounts(
    path: &str,
    body: &Value,
    local: &DidCoreId,
) -> Result<BTreeSet<AccountId>, String> {
    let mut parties = Participants::default();
    let Some(route) = path.strip_prefix("/_arkret/peer/") else {
        return Ok(parties.0);
    };
    match route {
        "account-status" => parties.account(&body["record"]["account_id"])?,
        "account-status/resolve" => parties.account(&body["account_id"])?,
        "events" => parties.events(body)?,
        "signals/relay" => {
            for signal in items(&body["signals"]) {
                parties.actor(&signal["sender_actor_id"])?;
            }
        }
        "realm-joins/preview" => parties.account(&body["requester_account_id"])?,
        "realm-joins/bootstrap" | "streams/scan" => {
            parties.account(&body["member_account_id"])?;
            parties.account(&body["content_intent"]["controller_account_id"])?;
        }
        "realm-authority/handoff" => {
            let bundle = &body["authority_bundle"];
            parties.event(&bundle["genesis_event"])?;
            for change in items(&bundle["authority_transitions"]) {
                parties.event(&change["change_event"])?;
            }
        }
        "agent-action-requests/settle" => {
            parties.account(&body["attestation"]["controller_account_id"])?
        }
        "realm-actors/material/resolve" => {
            parties.account(&body["requester_account_id"])?;
            parties.actor(&body["request"]["actor_id"])?;
            parties.actor(&body["request"]["selector"]["actor_id"])?;
        }
        "current-state/exact" => {
            parties.account(&body["requester_account_id"])?;
            let selector = &body["selector"];
            parties.account(&selector["agent_account_id"])?;
            for role in ["actor_id", "controller_actor_id", "watcher_actor_id"] {
                parties.actor(&selector[role])?;
            }
            // A conflict domain can also use resource refs unrelated to Actors.
            for role in ["from_ref", "to_ref"] {
                let endpoint = &selector["primary_conflict_domain"][role];
                if endpoint["kind"] == "account" {
                    parties.actor(endpoint)?;
                }
            }
        }
        "calls/invitations/admission/resolve" => {
            parties.actor(&body["audience_actor_id"])?;
            parties.actor(&body["subject_actor_id"])?;
            parties.call(body)?;
        }
        "calls/invitations/relay" => parties.call(body)?,
        "calls/media-tokens/issue" => {
            parties.actor(&body["request"]["actor_id"])?;
            parties.call(&body["request"]["join_context"])?;
        }
        "invites" => parties.invitation(body)?,
        "contacts" => {
            parties.contact_party(&body["requester"])?;
            parties.contact_party(&body["contact_address"]["recipient"])?;
            parties.introduction(&body["introduction_evidence"])?;
            parties.contact_operation(body)?;
            let proof = &body["current_proof"];
            parties.contact_party(&proof["holder"])?;
            parties.contact_party(&proof["peer"])?;
            parties.contact_operation(&proof["closed_round"]["operation"])?;
        }
        "consents/current" => {
            parties.account(&body["holder_account_id"])?;
            parties.actor(&body["audience_actor_id"])?;
            parties.actor(&body["peer"]["actor_id"])?;
        }
        "consents/request" | "mimi/consents/request" => {
            parties.account(&body["holder_account_id"])?;
            parties.actor(&body["requester_actor_id"])?;
        }
        "consents/effects/publish" => {
            parties.account(&body["holder_account_id"])?;
            let effects = &body["effects"];
            let quarantine = &effects["holder_quarantine"]["content"];
            parties.actor(&quarantine["last_invalidation"]["peer_actor_id"])?;
            for entry in items(&quarantine["quarantine_entries"]) {
                parties.account(&entry["account_id"])?;
                parties.actor(&entry["source_peer_actor_id"])?;
            }
            for entry in items(&effects["invite_delivery"]["content"]["delivery_entries"]) {
                parties.account(&entry["inviter_account_id"])?;
            }
            let policy = &effects["invite_receive_policy"]["content"];
            parties.account(&policy["account_id"])?;
            for actor in items(&policy["denied_actor_ids"]) {
                parties.actor(actor)?;
            }
        }
        "consents/proxy" => {
            parties.account(&body["holder_account_id"])?;
            parties.actor(&body["context"]["actor_id"])?;
            let command = &body["command"]["body"];
            parties.invitation(&command["delivery"])?;
            parties.account(&command["account_id"])?;
            parties.actor(&command["requester_actor_id"])?;
            parties.account(&command["request"]["holder_account_id"])?;
            for actor in items(&command["denied_actor_ids"]) {
                parties.actor(actor)?;
            }
        }
        "keys/keypackages/claim" | "mimi/key-material/request" => {
            parties.account(&body["requester_account_id"])?;
            parties.actor(&body["requester_actor_id"])?;
            parties.account(&body["target_account_id"])?;
            parties.account(&body["target_agent_account_id"])?;
            parties.actor(&body["target_actor_id"])?;
            parties.leaf(&body["leaf_allocation"])?;
        }
        "keys/lookup" => {
            parties.account(&body["requester_account_id"])?;
            parties.actor(&body["requester_actor_id"])?;
            for selector in items(&body["device_key_selectors"]) {
                parties.account(&selector["account_id"])?;
            }
            let intent = &body["owner_transfer_acceptance"]["intent"];
            parties.actor(&intent["actor_id"])?;
            parties.actor(
                &intent["payload_without_successor_acceptance"]["patch"]["controller_actor_id"],
            )?;
        }
        "mls/claim-finality/resolve" => {
            parties.actor(&body["claim_attestation"]["actor_id"])?;
            parties.actor(&body["claim_attestation"]["requester_actor_id"])?;
        }
        "mls/first-leaves/reconcile" => {
            parties.actor(&body["caller"]["actor_id"])?;
            parties.leaf(&body["leaf_allocation"])?;
        }
        "mls/group-state-material/resolve"
        | "mls/removal-targets/resolve"
        | "mls/roster-authority/resolve" => parties.actor(&body["caller_actor_id"])?,
        "mls/recovery-scopes/reconcile" => {
            parties.actor(&body["attestation"]["replacement"]["actor_id"])?;
            parties.actor(&body["intent"]["replacement"]["actor_id"])?;
        }
        "mimi/consents/update" => {
            parties.actor(&body["actor_id"])?;
            parties.submission(&body["consent_event"])?;
        }
        _ => {
            let segments = route.split('/').collect::<Vec<_>>();
            match segments.as_slice() {
                ["applets", _, "configurations"] => {
                    parties.account(&body["requester_account_id"])?;
                    parties.actor(&body["request"]["intent"]["selection"]["actor_id"])?;
                    parties.approvals(&body["request"])?;
                }
                ["mimi", "strands", _, "messages"] => {
                    parties.submission(&body["event_submission"])?;
                    parties.endpoint_bundles(body)?;
                }
                ["mimi", "strands", _, "update"] => {
                    parties.actor(&body["sender_actor_id"])?;
                    parties.submission(&body["room_binding_event"])?;
                }
                // Token-only acknowledgements carry no new Account coordinate.
                // Never interpret an unrelated route's JSON as trusted roles.
                _ => {}
            }
        }
    }
    parties.0.retain(|account| account.station_id == *local);
    Ok(parties.0)
}
