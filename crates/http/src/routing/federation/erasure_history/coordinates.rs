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
            account.validate().map_err(|e|e.to_string())?;
            self.0.insert(account);
        }
        Ok(())
    }

    fn actor(&mut self, value: &Value) -> Result<(), String> {
        if !value.is_null() {
            let actor: ActorId = serde_json::from_value(value.clone())
                .map_err(|_| "invalid outbound Actor coordinate")?;
            if let ActorId::Account { account_id } = actor {
                account_id.validate().map_err(|e|e.to_string())?;
                self.0.insert(account_id);
            }
        }
        Ok(())
    }

    fn contact_party(&mut self, party: &Value) -> Result<(),String> {
        self.account(&party["account_id"])?;
        self.actor(&party["actor_id"])?;
        self.account(&party["controller_account_id"])
    }

    fn contact_operation(&mut self, op:&Value) -> Result<(),String> {
        self.event(&op["signed_event"])?;
        self.contact_party(&op["lineage"]["issuer"])?;
        self.contact_party(&op["lineage"]["peer"])?;
        for receipt in [op,&op["response_receipt"],&op["reject_receipt"]] {
            let core=&receipt["request_receipt"]["core"];
            self.contact_party(&core["holder"])?;
            self.contact_party(&core["peer"])?;
        }
        Ok(())
    }

    fn introduction(&mut self, evidence:&Value) -> Result<(),String> {
        self.account(&evidence["principal_locator"]["account_id"])?;
        self.account(&evidence["handle_claim"]["claim"]["subject_account_id"])?;
        self.account(&evidence["handle_claim"]["revocation"]["revoker"]["subject_account_id"])
    }

    fn invitation(&mut self, delivery:&Value) -> Result<(),String> {
        self.event(&delivery["invite_event"])?;
        self.account(&delivery["invite_address"]["account_id"])?;
        self.account(&delivery["producer_signer_fact"]["actor"]["account_id"])?;
        self.introduction(&delivery["introduction_evidence"])
    }

    fn leaf(&mut self, allocation:&Value) -> Result<(),String> {
        self.actor(&allocation["committer"]["actor_id"])?;
        self.actor(&allocation["target"]["actor_id"])
    }

    fn call(&mut self, request:&Value) -> Result<(),String> {
        self.actor(&request["envelope"]["sender_actor_id"])?;
        self.account(&request["invitation"]["holder_account_id"])?;
        self.actor(&request["invitation"]["inviter_actor_id"])
    }

    // Only the kind that owns a closed payload member can expose that role.
    // Message content, mentions, external_ref and custom payloads never do.
    fn event(&mut self, event:&Value) -> Result<(),String> {
        self.actor(&event["actor_id"])?;
        self.actor(&event["executed_by"])?;
        let payload=&event["payload"];
        match event["kind"].as_str().unwrap_or_default() {
            "ak.member.state" => {
                self.actor(&payload["member_actor_id"])?;
                self.account(&payload["agent_controller_binding"]["controller_account_id"])?;
            }
            "ak.member.identity.update" => self.actor(&payload["member_actor_id"])?,
            "ak.invite.create" | "ak.invite.cancel" | "ak.invite.revoke" =>
                self.account(&payload["invitee_account_id"])?,
            "ak.agent.action_request" => self.account(&payload["controller_account_id"])?,
            "ak.agent.interaction.set" | "ak.sidecar.permission.set" =>
                self.account(&payload["agent_account_id"])?,
            "ak.device.push_route" => self.account(&payload["account_id"])?,
            "ak.realm.owner.transfer" => self.actor(&payload["patch"]["controller_actor_id"])?,
            "ak.reaction.remove" => self.actor(&payload["reaction_actor_id"])?,
            "ak.consent.replace" => self.actor(&payload["peer"]["actor_id"])?,
            "ak.contact.requested" | "ak.contact.accepted" | "ak.contact.rejected"
            | "ak.contact.tombstone" | "ak.contact.scope.update" => self.contact_party(&payload["peer"])?,
            _ => {}
        }
        Ok(())
    }

    fn approvals(&mut self, submission:&Value) -> Result<(),String> {
        for approval in items(&submission["approval_signatures"]) {
            self.actor(&approval["input"]["initiating_actor_id"])?;
        }
        Ok(())
    }

    fn submission(&mut self, submission:&Value) -> Result<(),String> {
        self.event(&submission["event"])?;
        self.approvals(submission)?;
        self.account(&submission["agent_runtime_key_claim"]["agent_account_id"])?;
        self.account(&submission["agent_runtime_key_claim"]["controller_account_id"])?;
        self.account(&submission["device_revoke_approval"]["account_id"])?;
        self.account(&submission["recovery_policy_approval"]["core"]["account_id"])?;
        self.account(&submission["request_attestation"]["controller_account_id"])?;
        self.actor(&submission["mls_join_keypackage_grant"]["target"]["actor_id"])
    }

    fn welcomes(&mut self, source:&Value) -> Result<(),String> {
        for welcome in items(&source["welcomes"]) {
            self.actor(&welcome["recipient_actor_id"])?;
        }
        Ok(())
    }

    fn replication(&mut self, replication:&Value) -> Result<(),String> {
        self.submission(&replication["event_submission"])?;
        self.actor(&replication["join_grant"]["target"]["actor_id"])?;
        self.account(&replication["producer_signer_fact"]["actor"]["account_id"])?;
        self.actor(&replication["producer_signer_fact"]["actor_id"])?;
        self.welcomes(replication)
    }

    fn direct(&mut self, unit:&Value) -> Result<(),String> {
        let evidence = &unit["founding_authority_evidence"]["contact_round_evidence"];
        for actor in items(&evidence["contact_round"]["sorted_pair_member_ids"]) {
            self.actor(actor)?;
        }
        for operation in items(&evidence["current_operations"]).chain(items(&evidence["scope_grants"])) {
            self.contact_operation(operation)?;
        }
        Ok(())
    }

    fn endpoint_bundles(&mut self, request:&Value) -> Result<(),String> {
        for entry in items(&request["endpoint_auth_bundles"]) {
            self.account(&entry["bundle"]["account_id"])?;
        }
        Ok(())
    }

    fn events(&mut self, request:&Value) -> Result<(),String> {
        match request["submission_kind"].as_str() {
            Some("authority_forward") if request.get("event_submission").is_some() =>
                self.submission(&request["event_submission"])?,
            Some("authority_forward") if request.get("mls_submission").is_some() => {
                let mls=&request["mls_submission"];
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
            Some("authority_forward") if request.get("direct_conversation_founding_forward").is_some() => {
                let direct=&request["direct_conversation_founding_forward"];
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
                let unit=&request["unit"];
                self.direct(unit)?;
                for committed in items(&unit["committed_events"]) {
                    self.replication(committed)?;
                }
            }
            _ => return Err("unrecognized peer Event submission branch".into())
        }
        self.endpoint_bundles(request)
    }
}
