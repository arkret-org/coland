use arkret_canonical::Timestamp;
use arkret_identifiers::DidCoreId;
use coland_storage::{AccountPk, AgentPrincipalRecord, PersistenceError};
use diesel::{AsChangeset, Insertable, Queryable, Selectable};
use serde_json::Value;

use crate::schema::agent_principals;

#[derive(Clone, Debug, PartialEq, Queryable, Selectable, Insertable, AsChangeset)]
#[diesel(table_name = agent_principals)]
#[diesel(check_for_backend(diesel::pg::Pg))]
#[diesel(treat_none_as_null = true)]
pub(crate) struct AgentPrincipalRow {
    #[diesel(skip_update)]
    pub id: DidCoreId,
    #[diesel(skip_update)]
    pub controller_principal_id: DidCoreId,
    #[diesel(skip_update)]
    pub principal_control_realm_id: String,
    pub display_name: Option<String>,
    pub agent_slug: Option<String>,
    pub avatar_blob_ref: Option<String>,
    pub state: String,
    #[diesel(skip_update)]
    pub requested_scope: Option<Value>,
    pub accountability: Option<Value>,
    pub provision_event_refs: Option<Value>,
    pub controller_account_pk: Option<i64>,
    pub authorized_event_ref: Option<String>,
    pub authorized_verification_method: Option<String>,
    pub authorized_public_key_digest: Option<String>,
    pub authorized_key_event: Option<Value>,
    pub state_changed_at: Option<Timestamp>,
    #[diesel(skip_update)]
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorizedKeyMaterial {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event: Option<arkret_wire::Event>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signer_resolution_evidence_ref: Option<arkret_wire::SignerEvidenceRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    current_signer_evidence: Option<
        arkret_models_identity::authenticated_signer_resolution_evidence::AuthenticatedSignerResolutionEvidence,
    >,
}

pub(crate) fn pack_authorized_key_material(
    event: Option<arkret_wire::Event>,
    signer_resolution_evidence_ref: Option<arkret_wire::SignerEvidenceRef>,
    current_signer_evidence: Option<
        arkret_models_identity::authenticated_signer_resolution_evidence::AuthenticatedSignerResolutionEvidence,
    >,
) -> Result<Option<Value>, PersistenceError> {
    let presence = [
        event.is_some(),
        signer_resolution_evidence_ref.is_some(),
        current_signer_evidence.is_some(),
    ];
    if presence.iter().any(|present| *present) && !presence.iter().all(|present| *present) {
        return Err(PersistenceError::SchemaViolation(
            "active Agent authorization material is partial".to_owned(),
        ));
    }
    if !presence[0] {
        return Ok(None);
    }
    serde_json::to_value(AuthorizedKeyMaterial {
        event,
        signer_resolution_evidence_ref,
        current_signer_evidence,
    })
    .map(Some)
    .map_err(|error| {
        PersistenceError::Internal(format!("encode Agent authorization material: {error}"))
    })
}

fn unpack_authorized_key_material(
    material: Option<Value>,
) -> Result<AuthorizedKeyMaterial, PersistenceError> {
    material
        .map(serde_json::from_value::<AuthorizedKeyMaterial>)
        .transpose()
        .map_err(|error| {
            PersistenceError::SchemaViolation(format!(
                "stored Agent authorization material is invalid: {error}"
            ))
        })
        .map(Option::unwrap_or_default)
}

impl TryFrom<AgentPrincipalRecord> for AgentPrincipalRow {
    type Error = PersistenceError;

    fn try_from(record: AgentPrincipalRecord) -> Result<Self, Self::Error> {
        validate_owned_binding(&record)?;
        let id = DidCoreId::new(record.id).map_err(|error| {
            PersistenceError::SchemaViolation(format!("Agent id is not a did_core_id: {error}"))
        })?;
        let controller_principal_id =
            DidCoreId::new(record.controller_principal_id).map_err(|error| {
                PersistenceError::SchemaViolation(format!(
                    "Agent controller_principal_id is not a did_core_id: {error}"
                ))
            })?;
        Ok(Self {
            id,
            controller_principal_id,
            principal_control_realm_id: record.principal_control_realm_id,
            display_name: record.display_name,
            agent_slug: record.agent_slug,
            avatar_blob_ref: record.avatar_blob_ref,
            state: serde_json::to_value(record.state)
                .map_err(PersistenceError::database)?
                .as_str()
                .ok_or_else(|| {
                    PersistenceError::Internal(
                        "Agent lifecycle state is not serialized as text".to_owned(),
                    )
                })?
                .to_owned(),
            requested_scope: record.requested_scope,
            accountability: record.accountability,
            provision_event_refs: record.provision_event_refs,
            controller_account_pk: record.controller_account_pk.map(AccountPk::get),
            authorized_event_ref: record.authorized_event_ref,
            authorized_verification_method: record.authorized_verification_method,
            authorized_public_key_digest: record.authorized_public_key_digest,
            authorized_key_event: pack_authorized_key_material(
                record.authorized_key_event,
                record.signer_resolution_evidence_ref,
                record.current_signer_evidence,
            )?,
            state_changed_at: record.state_changed_at,
            created_at: record.created_at,
            updated_at: record.updated_at,
        })
    }
}

impl TryFrom<AgentPrincipalRow> for AgentPrincipalRecord {
    type Error = PersistenceError;

    fn try_from(row: AgentPrincipalRow) -> Result<Self, Self::Error> {
        let authorized = unpack_authorized_key_material(row.authorized_key_event)?;
        let record = Self {
            id: row.id.to_string(),
            controller_principal_id: row.controller_principal_id.to_string(),
            principal_control_realm_id: row.principal_control_realm_id,
            display_name: row.display_name,
            agent_slug: row.agent_slug,
            avatar_blob_ref: row.avatar_blob_ref,
            state: serde_json::from_value(Value::String(row.state.clone())).map_err(|error| {
                PersistenceError::SchemaViolation(format!(
                    "stored Agent lifecycle state is invalid ({}): {error}",
                    row.state
                ))
            })?,
            requested_scope: row.requested_scope,
            accountability: row.accountability,
            provision_event_refs: row.provision_event_refs,
            controller_account_pk: row.controller_account_pk.map(AccountPk),
            authorized_event_ref: row.authorized_event_ref,
            authorized_verification_method: row.authorized_verification_method,
            authorized_public_key_digest: row.authorized_public_key_digest,
            authorized_key_event: authorized.event,
            signer_resolution_evidence_ref: authorized.signer_resolution_evidence_ref,
            current_signer_evidence: authorized.current_signer_evidence,
            state_changed_at: row.state_changed_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        };
        validate_owned_binding(&record)?;
        Ok(record)
    }
}

fn validate_owned_binding(record: &AgentPrincipalRecord) -> Result<(), PersistenceError> {
    if record.birth_did().is_none() || record.genesis_event_id().is_none() {
        return Err(PersistenceError::SchemaViolation(
            "owned Agent requires did:key and a valid PCR genesis".into(),
        ));
    }
    Ok(())
}
