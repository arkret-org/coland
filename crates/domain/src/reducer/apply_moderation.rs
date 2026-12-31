//! Commit-ordered moderation cache by target.
use super::*;

fn payload_str(operation: &Operation, field: &str) -> Option<String> {
    operation
        .payload
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(ToOwned::to_owned)
}

/// The canonical issuer named by the accepted moderation decision payload.
fn decision_issuer(operation: &Operation) -> Option<String> {
    payload_str(operation, "issuer_id")
}

fn moderation_request_canonical_digest(operation: &Operation) -> Option<String> {
    payload_str(operation, "request_canonical_digest")
}

fn moderation_state(
    items: &Value,
) -> Option<arkret_models_applet::exact_current_state::ModerationStateValue> {
    serde_json::from_value(serde_json::json!({"active_decisions":items})).ok()
}

impl ProjectionState {
    fn project_moderation(
        &mut self,
        realm: &str,
        target: &str,
        operation: &Operation,
    ) -> Result<(), &'static str> {
        let reject = || "invalid_moderation_transition";
        let state = moderation_state(&Value::Array(self.moderation_entries(realm, target)))
            .ok_or_else(reject)?;
        let assertion = serde_json::from_value(operation.payload.clone()).map_err(|_| reject())?;
        let next = state
            .apply(
                &operation.context.event_id,
                &assertion,
                operation
                    .context
                    .committed_at
                    .unwrap_or(operation.created_at),
            )
            .map_err(|_| reject())?;
        self.set_facet(
            realm,
            FacetRef::new(facet::MODERATION_STATE, target),
            serde_json::json!(next.active_decisions),
        );
        Ok(())
    }

    pub(crate) fn apply_moderation_review(&mut self, operation: &Operation) -> ProjectionEffect {
        use arkret_models_kernel::events_payloads::moderation::ModerationReviewResolvePayload;
        let Ok(realm) = operation.require_realm_id() else {
            return ProjectionEffect::Rejected {
                reason: "realm_scope_required".into(),
            };
        };
        let Ok(review) =
            serde_json::from_value::<ModerationReviewResolvePayload>(operation.payload.clone())
        else {
            return ProjectionEffect::Rejected {
                reason: "schema_violation".into(),
            };
        };
        if review.validate().is_err() {
            return ProjectionEffect::Rejected {
                reason: "schema_violation".into(),
            };
        }
        let decision_id = operation.context.event_id.to_string();
        let realm_id = realm.to_string();
        if let Err(error) =
            self.project_moderation(&realm_id, review.target_ref.as_str(), operation)
        {
            return ProjectionEffect::Rejected {
                reason: error.into(),
            };
        }
        ProjectionEffect::ModerationDecisionProjected {
            decision_id,
            realm_id,
        }
    }

    /// Every accepted entry on one target's moderation-state facet.
    ///
    /// Each entry retains the accepted decision Event ID.
    fn moderation_entries(&self, realm_id: &str, target_ref: &str) -> Vec<Value> {
        self.facet_value(
            realm_id,
            &FacetRef::new(facet::MODERATION_STATE, target_ref),
        )
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    }

    /// Fold every live decision for one target using the normative tightening
    /// order `hard_deny > quarantine > require_review > none`.
    pub fn effective_moderation_verdict(&self, target_ref: &str) -> &'static str {
        let now = arkret_canonical::Timestamp::now();
        let mut rank = 0;
        for (key, settled) in &self.facets {
            if key.1.facet() != facet::MODERATION_STATE
                || message_event_id_from_ref(key.1.subject())
                    != message_event_id_from_ref(target_ref)
            {
                continue;
            }
            let Some(state) = moderation_state(&settled.value) else {
                return "hard_deny";
            };
            for entry in &state.active_decisions {
                rank = rank.max(
                    match state.active_decision_at(&entry.decision_event_id, now) {
                        Some("quarantine") => 2,
                        Some("require_review") => 1,
                        Some("dismiss" | "soft_deny" | "allow") | None => 0,
                        Some(_) => 3,
                    },
                );
            }
        }
        match rank {
            3 => "hard_deny",
            2 => "quarantine",
            1 => "require_review",
            _ => "none",
        }
    }

    #[cfg(test)]
    fn moderation_items_for_decision(&self, decision_id: &str) -> Vec<Value> {
        let mut items = Vec::new();
        for (key, settled) in &self.facets {
            if key.1.facet() != facet::MODERATION_STATE {
                continue;
            }
            let state = moderation_state(&settled.value).unwrap();
            for entry in &state.active_decisions {
                let id = &entry.decision_event_id;
                if id.as_str() == decision_id
                    && state
                        .active_decision_at(id, arkret_canonical::Timestamp::now())
                        .is_some()
                {
                    items.push(serde_json::json!(entry));
                }
            }
        }
        items
    }

    /// True when a live entry for `decision_id` is present on its target's
    /// moderation-state facet. Used by the `modify` atomicity check (the new
    /// decision MUST already be present).
    #[cfg(test)]
    pub(crate) fn moderation_decision_is_live(&self, decision_id: &str) -> bool {
        !self.moderation_items_for_decision(decision_id).is_empty()
    }

    /// True when a decision this Station projected has since been lifted: the
    /// decision remains in the audit set but no longer contributes.
    #[cfg(test)]
    pub(crate) fn moderation_decision_is_lifted(&self, decision_id: &str) -> bool {
        self.moderation_decisions.contains_key(decision_id)
            && self.moderation_items_for_decision(decision_id).is_empty()
    }

    /// Reverse-resolve the issuer of the decision named by `decision_id` from
    /// the moderation-state facet. Returns `None` when the decision was never
    /// projected here (causal / backfill tolerance — separation-of-duties is
    /// only enforced when we can observe the original decision's issuer).
    #[cfg(test)]
    pub(crate) fn moderation_decision_issuer(&self, decision_id: &str) -> Option<String> {
        if let Some(decision) = self.moderation_decisions.get(decision_id) {
            return Some(decision.issuer_id.to_string());
        }
        let items = self.moderation_items_for_decision(decision_id);
        items.iter().rev().find_map(|item| {
            let value = item.get("value").unwrap_or(item);
            value
                .get("issuer_id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(ToOwned::to_owned)
        })
    }

    /// Project `ak.moderation.decision` on the
    /// moderation_state cell keyed by `payload.target_ref`.
    pub(crate) fn apply_moderation_decision(&mut self, operation: &Operation) -> ProjectionEffect {
        let Ok(operation_realm) = operation.require_realm_id() else {
            return ProjectionEffect::Rejected {
                reason: "realm_scope_required".to_owned(),
            };
        };

        let decision_id = operation.context.event_id.to_string();
        let Some(target_ref) = payload_str(operation, "target_ref") else {
            return ProjectionEffect::Rejected {
                reason: "moderation_decision_target_ref_missing".to_owned(),
            };
        };
        let Some(decision_kind) = payload_str(operation, "decision") else {
            return ProjectionEffect::Rejected {
                reason: "moderation_decision_kind_missing".to_owned(),
            };
        };
        if !matches!(
            decision_kind.as_str(),
            "hard_deny" | "quarantine" | "require_review" | "dismiss"
        ) {
            return ProjectionEffect::Rejected {
                reason: "moderation_decision_kind_invalid".to_owned(),
            };
        }
        // Structural acceptance: a sealed decision MUST name its issuer.
        let Some(_) = decision_issuer(operation) else {
            return ProjectionEffect::Rejected {
                reason: "moderation_decision_issuer_missing".to_owned(),
            };
        };
        let Some(_) = moderation_request_canonical_digest(operation) else {
            return ProjectionEffect::Rejected {
                reason: "moderation_request_canonical_digest_missing".to_owned(),
            };
        };
        let realm_id = operation_realm.to_string();
        if decision_kind == "dismiss" {
            if arkret_identifiers::EventId::new(target_ref.as_str()).is_err() {
                return ProjectionEffect::Rejected {
                    reason: "moderation_dismiss_target_event_invalid".to_owned(),
                };
            }
            let Ok(decision) =
                operation.typed_payload::<arkret_wire::event_spec::ModerationDecision>()
            else {
                return ProjectionEffect::Rejected {
                    reason: "moderation_decision_payload_invalid".to_owned(),
                };
            };
            self.moderation_decisions
                .insert(decision_id.clone(), decision);
            return ProjectionEffect::ModerationDecisionProjected {
                decision_id,
                realm_id,
            };
        }
        let Ok(decision) = operation.typed_payload::<arkret_wire::event_spec::ModerationDecision>()
        else {
            return ProjectionEffect::Rejected {
                reason: "moderation_decision_payload_invalid".to_owned(),
            };
        };
        if let Err(error) = self.project_moderation(&realm_id, &target_ref, operation) {
            return ProjectionEffect::Rejected {
                reason: error.into(),
            };
        }
        self.moderation_decisions
            .insert(decision_id.clone(), decision);
        ProjectionEffect::ModerationDecisionProjected {
            decision_id,
            realm_id,
        }
    }

    /// Remove the named live decision.
    pub(crate) fn apply_moderation_decision_lift(
        &mut self,
        operation: &Operation,
        _now: arkret_canonical::Timestamp,
    ) -> ProjectionEffect {
        let Ok(operation_realm) = operation.require_realm_id() else {
            return ProjectionEffect::Rejected {
                reason: "realm_scope_required".to_owned(),
            };
        };

        let Some(decision_id) = payload_str(operation, "decision_event_id") else {
            return ProjectionEffect::Rejected {
                reason: "moderation_lift_decision_ref_missing".to_owned(),
            };
        };
        let Some(target_ref) = payload_str(operation, "target_ref") else {
            return ProjectionEffect::Rejected {
                reason: "moderation_lift_target_ref_missing".to_owned(),
            };
        };
        // `expected_commit_id` is the exact source Commit identity of
        // the durable `moderation_state` result. The governing Station
        // compares it at the accepting Commit cut; this cache only removes the
        // lifted decision from the active set it folds.
        if operation
            .payload
            .get("expected_commit_id")
            .and_then(Value::as_str)
            .and_then(|value| value.parse::<arkret_wire::StreamCommitId>().ok())
            .is_none()
        {
            return ProjectionEffect::Rejected {
                reason: "moderation_lift_expected_revision_missing".to_owned(),
            };
        }
        let realm_id = operation_realm.to_string();
        if let Err(error) = self.project_moderation(&realm_id, &target_ref, operation) {
            return ProjectionEffect::Rejected {
                reason: error.into(),
            };
        }
        ProjectionEffect::ModerationDecisionLifted {
            decision_id,
            realm_id,
        }
    }
}
