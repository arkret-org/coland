//! Wire and storage types for the applet bridge surface.

use std::collections::BTreeSet;
use std::ops::Deref;

use arkret_models_collaboration::governance::grant_constraint::{
    CapabilitySubject, GrantConstraint, GrantConstraintSubkind, IssuerAuthorityRef,
};
use arkret_models_integration::{
    AppletInstallEffectiveStatus, AppletInstallResponseBody, AppletPackage,
};
use arkret_wire::{
    ActorId, AppletId, DidCoreId, Event, GrantId, Hash, RealmId, ScopeRef, WireResourceSelector,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub(super) const COLAND_EDGE_APPLET_ID: &str = "ak:applet:00000000-0000-7000-8000-000000000000";

fn event_payload_value(event: &Event) -> Value {
    Value::Object(event.payload.clone().into_iter().collect())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppletIdentityRecord {
    pub applet_id: AppletId,
    pub registry_id: DidCoreId,
    pub target_station_id: DidCoreId,
    pub initial_package: AppletPackage,
    pub initial_owner_actor_id: ActorId,
    pub initial_effective_scope: ScopeRef,
    pub initial_registration_event: Event,
    pub initial_capability_grant_refs: Vec<GrantId>,
    #[serde(
        default,
        with = "arkret_canonical::serde_helpers::optional_canonical_timestamp"
    )]
    pub globally_fenced_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Clone, Debug)]
pub struct AppletRecord {
    pub identity: AppletIdentityRecord,
    pub applet_id: AppletId,
    pub owner_actor_id: ActorId,
    pub portal_realm_id: RealmId,
    pub effective_scope: ScopeRef,
    pub capabilities: Vec<String>,
    pub package: AppletPackage,
    pub ghost_actors_allowed: bool,
    pub status: String,
    pub registered_at: chrono::DateTime<chrono::Utc>,
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
    pub idempotency_key: String,
    pub install_body_digest: Hash,
    pub install_id: String,
    pub install_response: AppletInstallResponseBody,
    pub registration_event: Event,
    pub capability_grant_events: Vec<Event>,
    pub install_execution: Value,
    pub revoke_execution: Option<Value>,
    pub bots: Vec<BotActorRecord>,
    pub ghosts: Vec<GhostActorRecord>,
}

/// Exact per-scope durable projection. Managed-actor identity anchors live in
/// the independent `(applet_id, target_station_id)` winner record and
/// are deliberately not serialized into every installation.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AppletInstallationRecord {
    pub applet_id: AppletId,
    pub target_station_id: DidCoreId,
    pub owner_actor_id: ActorId,
    pub portal_realm_id: RealmId,
    pub effective_scope: ScopeRef,
    pub capabilities: Vec<String>,
    pub package: AppletPackage,
    pub ghost_actors_allowed: bool,
    pub status: String,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    pub registered_at: chrono::DateTime<chrono::Utc>,
    #[serde(
        default,
        with = "arkret_canonical::serde_helpers::optional_canonical_timestamp"
    )]
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
    pub idempotency_key: String,
    pub install_body_digest: Hash,
    pub install_id: String,
    pub install_response: AppletInstallResponseBody,
    pub registration_event: Event,
    pub capability_grant_events: Vec<Event>,
    pub install_execution: Value,
    #[serde(default)]
    pub revoke_execution: Option<Value>,
}

impl AppletRecord {
    pub(super) fn from_stored(
        identity: AppletIdentityRecord,
        installation: AppletInstallationRecord,
    ) -> Self {
        Self {
            identity,
            applet_id: installation.applet_id,
            owner_actor_id: installation.owner_actor_id,
            portal_realm_id: installation.portal_realm_id,
            effective_scope: installation.effective_scope,
            capabilities: installation.capabilities,
            package: installation.package,
            ghost_actors_allowed: installation.ghost_actors_allowed,
            status: installation.status,
            registered_at: installation.registered_at,
            revoked_at: installation.revoked_at,
            idempotency_key: installation.idempotency_key,
            install_body_digest: installation.install_body_digest,
            install_id: installation.install_id,
            install_response: installation.install_response,
            registration_event: installation.registration_event,
            capability_grant_events: installation.capability_grant_events,
            install_execution: installation.install_execution,
            revoke_execution: installation.revoke_execution,
            bots: Vec::new(),
            ghosts: Vec::new(),
        }
    }

    pub(super) fn stored_installation(&self) -> AppletInstallationRecord {
        AppletInstallationRecord {
            applet_id: self.applet_id.clone(),
            target_station_id: self.identity.target_station_id.clone(),
            owner_actor_id: self.owner_actor_id.clone(),
            portal_realm_id: self.portal_realm_id.clone(),
            effective_scope: self.effective_scope.clone(),
            capabilities: self.capabilities.clone(),
            package: self.package.clone(),
            ghost_actors_allowed: self.ghost_actors_allowed,
            status: self.status.clone(),
            registered_at: self.registered_at,
            revoked_at: self.revoked_at,
            idempotency_key: self.idempotency_key.clone(),
            install_body_digest: self.install_body_digest.clone(),
            install_id: self.install_id.clone(),
            install_response: self.install_response.clone(),
            registration_event: self.registration_event.clone(),
            capability_grant_events: self.capability_grant_events.clone(),
            install_execution: self.install_execution.clone(),
            revoke_execution: self.revoke_execution.clone(),
        }
    }
}

impl Deref for AppletRecord {
    type Target = AppletIdentityRecord;

    fn deref(&self) -> &Self::Target {
        &self.identity
    }
}

pub(crate) fn registration_epoch_evidence_from_event(
    event: &Event,
) -> Result<arkret_models_integration::AppletRegistrationEpochEvidence, String> {
    let evidence = event
        .payload
        .get("manifest")
        .and_then(Value::as_object)
        .and_then(|manifest| manifest.get("registration_epoch_evidence"))
        .cloned()
        .ok_or_else(|| {
            "registration Event payload.manifest.registration_epoch_evidence is missing".to_owned()
        })?;
    serde_json::from_value(evidence)
        .map_err(|error| format!("registration Event epoch evidence is invalid: {error}"))
}

#[derive(Clone, Debug)]
pub struct BotActorRecord {
    pub bot_actor_id: ActorId,
    pub creation_ref: arkret_wire::CommittedEventRef,
}
#[derive(Clone, Debug)]
pub struct GhostActorRecord {
    pub ghost_actor_id: ActorId,
    pub external_ref: arkret_models_integration::GhostExternalTuple,
    pub display_name: Option<String>,
    pub creation_ref: arkret_wire::CommittedEventRef,
}

fn validate_stored_event(event: &Event, label: &str) -> Result<(), String> {
    let digest_suite = event
        .event_id
        .event_digest()
        .digest_suite()
        .map_err(|error| format!("stored {label} Event digest suite is invalid: {error}"))?;
    event
        .validate_for_submit_structural()
        .map_err(|error| format!("stored {label} Event envelope is invalid: {error}"))?;
    event
        .verify_event_id_matches_content_with_digest_suite(digest_suite)
        .map_err(|error| format!("stored {label} Event identity is invalid: {error}"))?;
    event
        .validate_proof_bindings_with_digest_suite(digest_suite)
        .map_err(|error| format!("stored {label} Event proof binding is invalid: {error}"))
}

// The approval request is not a stored original. Check the invariants of its
// signed projection without inventing approvals or re-resolving live authority.
#[derive(Default)]
struct InstallGrantProjection {
    common: Option<(chrono::DateTime<chrono::Utc>, IssuerAuthorityRef)>,
    payloads: BTreeSet<Vec<u8>>,
    actions: BTreeSet<String>,
}

impl InstallGrantProjection {
    fn observe(
        &mut self,
        realm: &RealmId,
        sources: &[IssuerAuthorityRef],
        issued_at: chrono::DateTime<chrono::Utc>,
        actions: &[String],
        payload: Vec<u8>,
    ) -> Result<(), String> {
        let [source] = sources else {
            return Err("stored grant requires one installation authority".into());
        };
        let requires_admin = actions.iter().any(|a| {
            a == arkret_wire::CapabilityActionId::REALM_GHOST_CREATE
                || a == arkret_wire::CapabilityActionId::REALM_GHOST_RESOLVE
        });
        match source {
            IssuerAuthorityRef::Grant { .. } => (),
            IssuerAuthorityRef::RealmRoot { realm_id, .. }
                if !requires_admin && realm_id == realm =>
            {
                ()
            }
            _ => return Err("invalid installation authority for stored grant".into()),
        }
        let pair = (issued_at, source.clone());
        if self.common.as_ref().is_some_and(|prior| prior != &pair) {
            return Err("inconsistent stored installation authority or timestamp".into());
        }
        if !(1..=64).contains(&actions.len())
            || actions.windows(2).any(|a| a[0] >= a[1])
            || !self.payloads.insert(payload)
        {
            return Err("duplicate or non-normalized stored installation grant".into());
        }
        self.common = Some(pair);
        self.actions.extend(actions.iter().cloned());
        Ok(())
    }
}

impl AppletRecord {
    pub(crate) fn validate_stored_bindings(&self) -> Result<(), String> {
        let original_status = match self.install_response.effective_status {
            AppletInstallEffectiveStatus::Installed => "installed",
            AppletInstallEffectiveStatus::PartiallyInstalled => "partially_installed",
        };
        if self.applet_id != self.package.applet_id
            || self.applet_id != self.identity.initial_package.applet_id
            || self.applet_id != self.install_response.applet_id
            || self.registry_id != self.package.controller_principal_id
            || self.package.controller_principal_id == self.package.service_id
            || self.package.controller_principal_id
                != self.identity.initial_package.controller_principal_id
            || self.package.service_id != self.install_response.service_id
            || &self.portal_realm_id
                != self
                    .effective_scope
                    .require_realm_id()
                    .map_err(|e| e.to_string())?
            || self.install_id != self.install_response.install_id
            || self.install_response.registration_epoch != self.package.registration_epoch
            || !applet_lifecycle_mirrors_match(
                self.status.as_str(),
                self.revoked_at.is_some(),
                original_status,
            )
            || (self.status == "revoking" && self.revoke_execution.is_none())
        {
            return Err(
                "stored Applet record coordinate mirrors drift from the accepted package/outcome"
                    .to_owned(),
            );
        }
        validate_stored_event(
            &self.identity.initial_registration_event,
            "initial registration",
        )?;
        let initial_registration: arkret_models_integration::AppletRegistrationPayload =
            serde_json::from_value(event_payload_value(
                &self.identity.initial_registration_event,
            ))
            .map_err(|error| {
                format!("stored initial registration Event payload is invalid: {error}")
            })?;
        let initial_evidence =
            registration_epoch_evidence_from_event(&self.identity.initial_registration_event)?;
        self.identity
            .initial_package
            .validate_with_epoch_evidence(&initial_evidence)
            .map_err(|error| format!("stored initial Applet package is invalid: {error}"))?;
        let expected_initial_registration = self
            .identity
            .initial_package
            .to_registration(
                &initial_evidence,
                initial_registration.expected_commit_id.clone(),
            )
            .map_err(|error| {
                format!("stored initial Applet package cannot derive registration: {error}")
            })?;
        if self.identity.initial_registration_event.kind
            != arkret_wire::EventKind::AppletRegistration
            || self.identity.initial_registration_event.actor_id
                != self.identity.initial_owner_actor_id
            || self.identity.initial_registration_event.scope_ref
                != arkret_wire::ScopeRef::realm(
                    self.identity
                        .initial_effective_scope
                        .require_realm_id()
                        .map_err(|e| e.to_string())?
                        .clone(),
                )
            || self
                .identity
                .initial_registration_event
                .require_realm_id()
                .map_err(|e| e.to_string())?
                != *self
                    .identity
                    .initial_effective_scope
                    .require_realm_id()
                    .map_err(|e| e.to_string())?
            || initial_registration != expected_initial_registration
        {
            return Err("stored Applet identity bootstrap registration is invalid".to_owned());
        }
        validate_stored_event(&self.registration_event, "registration")?;
        let registration: arkret_models_integration::AppletRegistrationPayload =
            serde_json::from_value(event_payload_value(&self.registration_event)).map_err(
                |error| format!("stored registration Event payload is invalid: {error}"),
            )?;
        let evidence = registration_epoch_evidence_from_event(&self.registration_event)?;
        self.package
            .validate_with_epoch_evidence(&evidence)
            .map_err(|error| format!("stored Applet package is invalid: {error}"))?;
        let expected_registration = self
            .package
            .to_registration(&evidence, registration.expected_commit_id.clone())
            .map_err(|error| {
                format!("stored Applet package cannot derive registration: {error}")
            })?;
        if self.registration_event.kind != arkret_wire::EventKind::AppletRegistration
            || self.registration_event.actor_id != self.owner_actor_id
            || self
                .registration_event
                .require_realm_id()
                .map_err(|e| e.to_string())?
                != self.portal_realm_id
            || self.registration_event.scope_ref != ScopeRef::realm(self.portal_realm_id.clone())
            || registration != expected_registration
            || self.install_response.registration_event_ref != self.registration_event.event_id
        {
            return Err(
                "stored registration Event is not the exact accepted Applet package projection"
                    .to_owned(),
            );
        }
        let expected_resource = match &self.effective_scope {
            ScopeRef::Realm { realm_id } => WireResourceSelector::realm(realm_id.clone()),
            _ => return Err("stored Applet effective scope is unsupported".to_owned()),
        };
        let expected_constraint = GrantConstraint::applet_authority(
            self.applet_id.clone(),
            arkret_wire::ActorId::service(self.package.service_id.clone()),
            self.package.registration_epoch.clone(),
        );
        let requested_actions = self
            .package
            .requested_scopes
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        let mut projection = InstallGrantProjection::default();
        let mut grant_event_ids = BTreeSet::new();
        let mut accepted_grants = Vec::with_capacity(self.capability_grant_events.len());
        if !(1..=256).contains(&self.capability_grant_events.len()) {
            return Err("invalid stored Applet capability grant count".to_owned());
        }
        for event in &self.capability_grant_events {
            validate_stored_event(event, "capability grant")?;
            if event.kind != arkret_wire::EventKind::CapabilityGrant
                || event.actor_id != self.owner_actor_id
                || event.require_realm_id().map_err(|e| e.to_string())? != self.portal_realm_id
                || event.scope_ref != ScopeRef::realm(self.portal_realm_id.clone())
                || !grant_event_ids.insert(event.event_id.clone())
            {
                return Err("stored capability grant Event envelope is invalid".to_owned());
            }
            let payload: arkret_models_collaboration::events_payloads::CapabilityGrantPayload =
                serde_json::from_value(event_payload_value(event)).map_err(|error| {
                    format!("stored capability grant payload is invalid: {error}")
                })?;
            payload
                .validate_identifiers()
                .map_err(|error| error.to_string())?;
            let grant = payload.grant;
            let applet_authority_constraints = grant
                .constraints
                .iter()
                .filter(|constraint| {
                    constraint.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority)
                })
                .collect::<Vec<_>>();
            let creates_ghost = grant
                .actions
                .iter()
                .any(|action| action == arkret_wire::CapabilityActionId::REALM_GHOST_CREATE);
            let mut expected_binding = expected_constraint.clone();
            if let [binding] = applet_authority_constraints.as_slice() {
                binding
                    .validate_identifiers()
                    .map_err(|error| error.to_string())?;
                expected_binding
                    .allowed_channel_bindings
                    .clone_from(&binding.allowed_channel_bindings);
                expected_binding
                    .ghost_lookup_namespaces
                    .clone_from(&binding.ghost_lookup_namespaces);
            }
            if creates_ghost {
                let [binding] = applet_authority_constraints.as_slice() else {
                    return Err("stored Ghost grant has no exact Applet authority binding".into());
                };
                let namespace = binding
                    .ghost_external_namespace
                    .as_ref()
                    .ok_or_else(|| "stored Ghost grant has no external namespace".to_owned())?;
                namespace.validate().map_err(|error| error.to_string())?;
                expected_binding.ghost_external_namespace = Some(namespace.clone());
            }
            let resolves_ghost = grant
                .actions
                .iter()
                .any(|action| action == arkret_wire::CapabilityActionId::REALM_GHOST_RESOLVE);
            let constraints = grant
                .constraints
                .iter()
                .map(arkret_wire::canonical::canonical_json_bytes)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            if grant.schema != arkret_wire::SchemaId::CAPABILITY_V1
                || grant.issuer_id != self.owner_actor_id
                || grant.realm_id.as_ref() != Some(&self.portal_realm_id)
                || !matches!(&grant.subject, CapabilitySubject::Actor(subject)
                if subject == &ActorId::service(self.package.service_id.clone()))
                || grant.resources.as_slice() != [expected_resource.clone()]
                || applet_authority_constraints.as_slice() != [&expected_binding]
                || constraints.windows(2).any(|c| c[0] >= c[1])
                || resolves_ghost != expected_binding.ghost_lookup_namespaces.is_some()
                || (resolves_ghost && grant.actions.len() != 1)
                || grant
                    .actions
                    .iter()
                    .any(|action| !requested_actions.contains(action))
            {
                return Err(
                    "stored capability grant authority, resource, or constraint is invalid"
                        .to_owned(),
                );
            }
            projection.observe(
                &self.portal_realm_id,
                &grant.issuer_authority_refs,
                grant.issued_at,
                &grant.actions,
                arkret_wire::canonical::canonical_json_bytes(&event.payload)
                    .map_err(|e| e.to_string())?,
            )?;
            accepted_grants.push(GrantId::from_event_id(&event.event_id));
        }
        if accepted_grants != self.install_response.capability_grant_refs
            || self.capabilities != projection.actions.into_iter().collect::<Vec<_>>()
            || self.ghost_actors_allowed
                != self
                    .capabilities
                    .iter()
                    .any(|action| action == arkret_wire::CapabilityActionId::REALM_GHOST_CREATE)
        {
            return Err(
                "stored capability grant Events drift from the install outcome or projection"
                    .to_owned(),
            );
        }

        let mut all_event_ids = BTreeSet::from([self.registration_event.event_id.clone()]);
        for event in &self.capability_grant_events {
            if !all_event_ids.insert(event.event_id.clone()) {
                return Err("stored Applet Event set reuses an Event id".to_owned());
            }
        }
        Ok(())
    }
}

fn applet_lifecycle_mirrors_match(
    status: &str,
    has_revoked_at: bool,
    original_status: &str,
) -> bool {
    if has_revoked_at {
        matches!(status, "revoking" | "revoked")
    } else {
        status == original_status
    }
}

#[cfg(test)]
mod tests {
    use arkret_wire::{DidUrl, EventId, ProducerEventProof};
    use serde_json::json;

    use super::*;

    #[test]
    fn install_source_tests_require_one_accepted_origin_and_time() {
        let event = |n| EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [n; 32]);
        let realm = RealmId::from_event_id(&event(1));
        let root = IssuerAuthorityRef::RealmRoot {
            realm_id: realm.clone(),
            authority_event_ref: realm.event_id(),
            authority_generation: 0,
        };
        let admin = |n| IssuerAuthorityRef::Grant {
            grant_id: GrantId::from_event_id(&event(n)),
        };
        let now = chrono::Utc::now();
        let plain = ["ak.realm.read".to_owned()];
        let mut projection = InstallGrantProjection::default();
        projection
            .observe(&realm, std::slice::from_ref(&root), now, &plain, vec![1])
            .unwrap();
        assert!(
            projection
                .observe(&realm, &[], now, &plain, vec![2])
                .is_err()
        );
        assert!(
            projection
                .observe(&realm, &[root.clone(), admin(2)], now, &plain, vec![2])
                .is_err()
        );
        assert!(
            projection
                .observe(&realm, &[admin(2)], now, &plain, vec![2])
                .is_err()
        );
        assert!(
            projection
                .observe(
                    &realm,
                    std::slice::from_ref(&root),
                    now + chrono::Duration::seconds(1),
                    &plain,
                    vec![2]
                )
                .is_err()
        );
        assert!(
            InstallGrantProjection::default()
                .observe(
                    &RealmId::from_event_id(&event(4)),
                    std::slice::from_ref(&root),
                    now,
                    &plain,
                    vec![2]
                )
                .is_err()
        );
        for action in [
            arkret_wire::CapabilityActionId::REALM_GHOST_CREATE,
            arkret_wire::CapabilityActionId::REALM_GHOST_RESOLVE,
        ] {
            let mut projection = InstallGrantProjection::default();
            let ghost = [action.to_owned()];
            assert!(
                projection
                    .observe(&realm, std::slice::from_ref(&root), now, &ghost, vec![2])
                    .is_err()
            );
            projection
                .observe(&realm, &[admin(2)], now, &ghost, vec![2])
                .unwrap();
            projection
                .observe(&realm, &[admin(2)], now, &plain, vec![3])
                .unwrap();
            assert!(
                projection
                    .observe(&realm, &[admin(3)], now, &plain, vec![4])
                    .is_err()
            );
        }
    }

    #[test]
    fn install_source_tests_deduplicate_full_grants_not_shared_actions() {
        let id = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [1; 32]);
        let realm = RealmId::from_event_id(&id);
        let admin = [IssuerAuthorityRef::Grant {
            grant_id: GrantId::from_event_id(&id),
        }];
        let now = chrono::Utc::now();
        let actions = ["ak.realm.read".to_owned()];
        let mut projection = InstallGrantProjection::default();
        let payload = |n| {
            arkret_wire::canonical::canonical_json_bytes(
                &json!({"grant":{"actions":actions,"constraints":[{"quota":n}]}}),
            )
            .unwrap()
        };
        for n in [2, 1] {
            projection
                .observe(&realm, &admin, now, &actions, payload(n))
                .unwrap();
        }
        assert_eq!(projection.actions.len(), 1);
        assert_eq!(projection.payloads.len(), 2);
        assert!(
            projection
                .observe(&realm, &admin, now, &actions, payload(2))
                .is_err()
        );
        assert!(
            projection
                .observe(
                    &realm,
                    &admin,
                    now,
                    &[actions[0].clone(), actions[0].clone()],
                    payload(3)
                )
                .is_err()
        );
    }
    fn structural_only_fixture_event() -> Event {
        let realm_id = RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x51; 32],
        ));
        let mut event = arkret_wire::test_support::raw_event(
            "ak.test.stored_record_fixture",
            ScopeRef::Realm { realm_id },
            DidCoreId::new("ak:did_core:webvh:z6mkstoredactor").unwrap(),
            DidCoreId::new("ak:did_core:webvh:z6mkstoredserver").unwrap(),
            json!({"content": {"kind": "ak.content.text", "body": "stored"}}),
        )
        .unwrap();
        let event_digest = Hash::new(
            event
                .event_digest_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
                .unwrap(),
        )
        .unwrap();
        event.producer_proof = Some(ProducerEventProof {
            verification_method: DidUrl::new(
                "did:webvh:z6mkstoredactor:example.test#key-1".to_owned(),
            )
            .unwrap(),
            created_at: event.created_at,
            domain: None,
            audience: None,
            proof_purpose: None,
            signature: None,
            jws: Some(arkret_wire::test_support::structural_only_detached_jws(
                &event_digest,
            )),
        });
        event
    }

    #[test]
    fn stored_event_validation_rejects_canonical_content_tampering() {
        let event = structural_only_fixture_event();
        validate_stored_event(&event, "fixture").unwrap();

        let mut tampered = event;
        tampered.payload.insert("tampered".to_owned(), json!(true));
        let error = validate_stored_event(&tampered, "fixture")
            .expect_err("stored canonical Event content must be immutable");
        assert!(error.contains("identity") || error.contains("proof binding"));
    }

    #[test]
    fn stored_applet_lifecycle_accepts_only_closed_durable_states() {
        for original_status in ["installed", "partially_installed"] {
            assert!(applet_lifecycle_mirrors_match(
                original_status,
                false,
                original_status
            ));
            assert!(applet_lifecycle_mirrors_match(
                "revoking",
                true,
                original_status
            ));
            assert!(applet_lifecycle_mirrors_match(
                "revoked",
                true,
                original_status
            ));

            for (status, has_revoked_at) in [
                (original_status, true),
                ("revoking", false),
                ("revoked", false),
                ("unknown", false),
                ("unknown", true),
            ] {
                assert!(!applet_lifecycle_mirrors_match(
                    status,
                    has_revoked_at,
                    original_status
                ));
            }
        }
    }
}
