use arkret_models_collaboration::events_payloads::sidecar::{
    SidecarContextAttachPayload, SidecarExchangeControlPayload,
};
use arkret_models_collaboration::sidecar::SidecarState;
use arkret_models_collaboration::sidecar_operations::SidecarContextRef;

use super::*;

fn event_derived_sidecar_id(event_ref: &str) -> Option<String> {
    let event_id = arkret_identifiers::EventId::new(event_ref.to_owned()).ok()?;
    Some(arkret_identifiers::RealmId::from_event_id(&event_id).into_string())
}

fn context_key(context_ref: &SidecarContextRef) -> String {
    match context_ref {
        SidecarContextRef::Relation { relation_id } => format!("relation:{relation_id}"),
        SidecarContextRef::Strand { strand_id } => format!("strand:{strand_id}"),
    }
}

impl ProjectionState {
    pub(crate) fn apply_sidecar_create(&mut self, operation: &Operation) -> ProjectionEffect {
        if operation.context.accepted_scope_ref != arkret_wire::ScopeRef::RealmGenesis {
            return ProjectionEffect::Rejected {
                reason: "sidecar_genesis_required".to_owned(),
            };
        }
        let event_ref = operation.context.accepted_event_id.as_str();
        let Some(sidecar_id) = event_derived_sidecar_id(event_ref) else {
            return ProjectionEffect::Rejected {
                reason: "sidecar_create_invalid".to_owned(),
            };
        };
        let Some(controller_account_id) = operation.context.sender.as_account_id() else {
            return ProjectionEffect::Rejected {
                reason: "sidecar_create_invalid".to_owned(),
            };
        };
        let Ok(payload) = serde_json::from_value::<
            arkret_models_kernel::events_payloads::realm::RealmCreatePayload,
        >(operation.payload.clone()) else {
            return ProjectionEffect::Rejected {
                reason: "sidecar_create_invalid".to_owned(),
            };
        };
        if payload.object.purpose
            != arkret_models_kernel::events_payloads::realm::RealmPurpose::Sidecar
            || payload.object.validate().is_err()
        {
            return ProjectionEffect::Rejected {
                reason: "sidecar_create_invalid".into(),
            };
        }
        let Some(source) = payload.object.source_realm_id else {
            return ProjectionEffect::Rejected {
                reason: "sidecar_create_invalid".into(),
            };
        };
        if let Some(existing) = self.sidecars.values().find(|existing| {
            existing.source_realm_id == source.as_str()
                && existing.controller_account_id == *controller_account_id
                && existing.state != SidecarState::Tombstoned
        }) {
            return if existing.sidecar_id == sidecar_id {
                ProjectionEffect::Ignored
            } else {
                ProjectionEffect::Rejected {
                    reason: "sidecar_singleton_conflict".to_owned(),
                }
            };
        }
        self.sidecars.insert(
            sidecar_id.clone(),
            SidecarProjection {
                sidecar_id: sidecar_id.clone(),
                source_realm_id: source.to_string(),
                controller_account_id: controller_account_id.clone(),
                state: SidecarState::Active,
                state_changed_at: None,
                created_at: operation.created_at,
                updated_at: None,
            },
        );
        self.sidecar_create_refs
            .insert(sidecar_id, event_ref.to_owned());
        ProjectionEffect::Ignored
    }

    pub(crate) fn apply_sidecar_context_attach(
        &mut self,
        operation: &Operation,
    ) -> ProjectionEffect {
        let attach_event_ref = operation.context.event_id.as_str();
        if arkret_identifiers::EventId::new(attach_event_ref.to_owned()).is_err() {
            return ProjectionEffect::Rejected {
                reason: "sidecar_context_attach_invalid".to_owned(),
            };
        }
        let Ok(payload) =
            serde_json::from_value::<SidecarContextAttachPayload>(operation.payload.clone())
        else {
            return ProjectionEffect::Rejected {
                reason: "sidecar_context_attach_invalid".to_owned(),
            };
        };
        // `version` 1 opens the chain and carries no predecessor; every later
        // version names the attach Event it supersedes.
        if (payload.version == 1) != payload.predecessor_event_ref.is_none() {
            return ProjectionEffect::Rejected {
                reason: "sidecar_context_attach_invalid".to_owned(),
            };
        }
        let arkret_wire::ScopeRef::Realm {
            realm_id: sidecar_id,
        } = &operation.context.accepted_scope_ref
        else {
            return ProjectionEffect::Rejected {
                reason: "sidecar_scope_required".to_owned(),
            };
        };
        let Some(sidecar) = self.sidecars.get(sidecar_id.as_str()) else {
            return ProjectionEffect::Rejected {
                reason: "sidecar_context_attach_invalid".to_owned(),
            };
        };
        if operation.context.sender.as_account_id() != Some(&sidecar.controller_account_id) {
            return ProjectionEffect::Rejected {
                reason: "sidecar_context_attach_invalid".to_owned(),
            };
        }
        // Durable admission at H checked the source binding. A remote project may be absent from
        // this cache.
        let source_matches_project = match &payload.source_context_ref {
            SidecarContextRef::Relation { relation_id } => self
                .relations
                .get(relation_id.as_str())
                .is_none_or(|relation| relation.realm_id == sidecar.source_realm_id),
            SidecarContextRef::Strand { strand_id } => self
                .strands
                .get(strand_id.as_str())
                .is_none_or(|strand| strand.realm_id == sidecar.source_realm_id),
        };
        if !source_matches_project {
            return ProjectionEffect::Rejected {
                reason: "sidecar_context_attach_invalid".to_owned(),
            };
        }

        let key = (
            sidecar_id.to_string(),
            context_key(&payload.source_context_ref),
        );
        match self.sidecar_contexts.get(&key) {
            None if payload.version != 1 || payload.predecessor_event_ref.is_some() => {
                return ProjectionEffect::Rejected {
                    reason: "sidecar_context_attach_invalid".to_owned(),
                };
            }
            Some(previous)
                if payload.version != previous.version + 1
                    || payload
                        .predecessor_event_ref
                        .as_ref()
                        .map(ToString::to_string)
                        != Some(previous.attach_event_ref.clone()) =>
            {
                return ProjectionEffect::Rejected {
                    reason: "sidecar_context_attach_invalid".to_owned(),
                };
            }
            _ => {}
        }
        let normalized_context_ref = serde_json::to_value(&payload.source_context_ref)
            .expect("SidecarContextRef serialization is infallible");
        self.sidecar_contexts.insert(
            key,
            SidecarContextProjection {
                sidecar_id: sidecar_id.to_string(),
                normalized_context_ref,
                version: payload.version,
                predecessor_event_ref: payload.predecessor_event_ref.map(|id| id.to_string()),
                attach_event_ref: attach_event_ref.to_owned(),
                created_at: operation.created_at,
            },
        );
        ProjectionEffect::Ignored
    }

    /// The encrypted exchange log is projection-free. Admission binds it to
    /// an existing native Sidecar context mapping; no secondary Strand
    /// is consulted or created.
    pub(crate) fn apply_sidecar_exchange_control(
        &mut self,
        operation: &Operation,
    ) -> ProjectionEffect {
        const REASON: &str = "sidecar_exchange_control_forbidden";
        let Ok(payload) =
            serde_json::from_value::<SidecarExchangeControlPayload>(operation.payload.clone())
        else {
            return ProjectionEffect::Rejected {
                reason: REASON.to_owned(),
            };
        };
        let arkret_wire::ScopeRef::Realm {
            realm_id: sidecar_id,
        } = &operation.context.accepted_scope_ref
        else {
            return ProjectionEffect::Rejected {
                reason: "sidecar_scope_required".to_owned(),
            };
        };
        let Some(sidecar) = self.sidecars.get(sidecar_id.as_str()) else {
            return ProjectionEffect::Rejected {
                reason: REASON.to_owned(),
            };
        };
        if operation.context.sender.as_account_id() != Some(&sidecar.controller_account_id)
            || payload.validate().is_err()
            || !self.sidecar_contexts.contains_key(&(
                sidecar_id.to_string(),
                context_key(&payload.strand_context()),
            ))
        {
            return ProjectionEffect::Rejected {
                reason: REASON.to_owned(),
            };
        }
        ProjectionEffect::Ignored
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create(event_suffix: &str) -> Operation {
        let owner = arkret_wire::AccountId::new(
            arkret_identifiers::DidCoreId::new("ak:did_core:web:example.com:users:alice").unwrap(),
            arkret_identifiers::DidCoreId::new("ak:did_core:web:example.com").unwrap(),
        );
        let genesis = arkret_models_kernel::events_payloads::realm::RealmGenesis::sidecar(
            arkret_wire::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned())
                .unwrap(),
            arkret_identifiers::TrustDomainId::new("ak:trust_domain:sidecar-test".to_owned())
                .unwrap(),
            arkret_wire::SecurityClass::Standard,
            &owner,
            arkret_identifiers::RealmId::new(
                "ak:realm:AUbhLbszCE22Bm-rjOxxh9NLjudxjc1Jm38OX5PZttdw",
            )
            .unwrap(),
            arkret_models_kernel::sidecar_types::SidecarEncryptionMode::PlaintextAllowed,
        )
        .unwrap();
        let payload =
            arkret_models_kernel::events_payloads::realm::RealmCreatePayload::new(genesis)
                .to_value()
                .unwrap();
        let mut op = arkret_event_draft::test_support::raw_projected_operation(
            arkret_identifiers::OperationId::new(
                "ak:operation:01964137-0000-7000-8000-000000000040",
            )
            .unwrap(),
            arkret_identifiers::RealmId::new(
                "ak:realm:AQcksDTzb8Sxrn1BUVVlHtH4vBOy99RKUB4EwOq_413b",
            )
            .unwrap(),
            arkret_wire::EventKind::RealmCreate.as_str(),
            payload,
        );
        op.context.accepted_event_id =
            arkret_identifiers::EventId::new(format!("ak:event:{event_suffix}")).unwrap();
        op.context.sender = arkret_wire::ActorId::account(owner);
        op.context.accepted_scope_ref = arkret_wire::ScopeRef::RealmGenesis;
        op
    }

    #[test]
    fn sidecar_create_retypes_the_accepted_event() {
        let mut state = ProjectionState::default();
        let first = create("AUbhLbszCE22Bm-rjOxxh9NLjudxjc1Jm38OX5PZttdw");
        match state.apply(
            &first,
            &ServerHlc::new(
                &"ak:did_core:web:sidecar-test.example".parse().unwrap(),
                &[1; 32],
            )
            .unwrap(),
        ) {
            ProjectionEffect::Ignored => {}
            other => panic!("expected the create to be accepted, got {other:?}"),
        }
        assert!(
            state
                .sidecars
                .contains_key("ak:realm:AUbhLbszCE22Bm-rjOxxh9NLjudxjc1Jm38OX5PZttdw")
        );
        assert_eq!(
            state
                .sidecar_create_refs
                .get("ak:realm:AUbhLbszCE22Bm-rjOxxh9NLjudxjc1Jm38OX5PZttdw")
                .map(String::as_str),
            Some("ak:event:AUbhLbszCE22Bm-rjOxxh9NLjudxjc1Jm38OX5PZttdw")
        );

        let second = create("AQcksDTzb8Sxrn1BUVVlHtH4vBOy99RKUB4EwOq_413b");
        match state.apply(
            &second,
            &ServerHlc::new(
                &"ak:did_core:web:sidecar-test.example".parse().unwrap(),
                &[1; 32],
            )
            .unwrap(),
        ) {
            ProjectionEffect::Rejected { reason } => {
                assert_eq!(reason, "sidecar_singleton_conflict");
            }
            other => panic!("expected sidecar_singleton_conflict, got {other:?}"),
        }
    }
}
