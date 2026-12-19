//! Coland adapters for the SDK-owned did:webvh verifier.
//!
//! Cryptographic construction and verification live in `arkret-identity`.
//! This module only preserves Coland's HTTP error mapping and the small
//! `WebvhLogEntry` wrapper used by routing code.

use coland_http::error::{AppError, ErrorCode};
use salvo::http::StatusCode;
use serde_json::Value;

#[derive(Clone, Debug)]
pub struct WebvhLogEntry {
    pub payload: Value,
}

impl WebvhLogEntry {
    pub fn new(payload: Value) -> Self {
        Self { payload }
    }

    pub fn version_id(&self) -> Option<&str> {
        self.payload.get("versionId").and_then(Value::as_str)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebvhValidationError {
    SdkRejection {
        code: ErrorCode,
        reason: String,
    },
    ChainBreak {
        at_index: usize,
        expected: String,
        actual: String,
    },
    ScidMismatch {
        in_did: String,
        derived: String,
    },
    WitnessProofsUnavailable {
        version_id: String,
    },
    WitnessSignatureInvalid {
        reason: String,
    },
    WitnessQuorumNotMet {
        at_index: usize,
        required: usize,
        valid: usize,
    },
    WitnessEvidenceExpired {
        at_index: usize,
        age_secs: i64,
        max_secs: i64,
    },
    RotationWitnessQuorumMissing {
        at_index: usize,
        required: usize,
        valid: usize,
    },
    RotationNotAuthorized {
        at_index: usize,
        reason: String,
    },
    GovernanceQuorumNotMet {
        at_index: usize,
        required: usize,
        valid: usize,
    },
    ResidualScidPlaceholder {
        at_index: usize,
    },
    EmptyLog,
    MalformedEntry {
        at_index: usize,
        reason: String,
    },
}

impl WebvhValidationError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::SdkRejection { code, .. } => code.as_str(),
            Self::ChainBreak { .. } => "webvh_chain_break",
            Self::ScidMismatch { .. } => "webvh_scid_mismatch",
            Self::WitnessProofsUnavailable { .. } => "webvh_witness_proofs_unavailable",
            Self::WitnessSignatureInvalid { .. } => "webvh_witness_proof_invalid",
            Self::WitnessQuorumNotMet { .. } => "webvh_witness_threshold_not_met",
            Self::WitnessEvidenceExpired { .. } => "webvh_witness_evidence_stale",
            Self::RotationWitnessQuorumMissing { .. } => "webvh_witness_threshold_not_met",
            Self::RotationNotAuthorized { .. } => "webvh_rotation_not_authorized",
            Self::GovernanceQuorumNotMet { .. } => "webvh_governance_quorum_not_met",
            Self::ResidualScidPlaceholder { .. } => "param_invalid",
            Self::EmptyLog => "webvh_empty_log",
            Self::MalformedEntry { .. } => "webvh_witness_parameter_malformed",
        }
    }

    pub fn http_status(&self) -> StatusCode {
        match self {
            Self::SdkRejection { code, .. } => coland_http::error::error_http_status(*code),
            Self::WitnessSignatureInvalid { .. } | Self::RotationNotAuthorized { .. } => {
                StatusCode::UNAUTHORIZED
            }
            _ => StatusCode::UNPROCESSABLE_ENTITY,
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::SdkRejection { reason, .. } => reason.clone(),
            Self::WitnessProofsUnavailable { version_id } => {
                format!("no published witness proof covering {version_id}")
            }
            Self::ChainBreak {
                at_index,
                expected,
                actual,
            } => format!(
                "did:webvh log chain break at index {at_index}: expected {expected}, got {actual}"
            ),
            Self::ScidMismatch { in_did, derived } => {
                format!("did:webvh SCID mismatch: DID embeds {in_did}, derived {derived}")
            }
            Self::WitnessSignatureInvalid { reason } => {
                format!("did:webvh witness proof invalid: {reason}")
            }
            Self::WitnessQuorumNotMet {
                at_index,
                required,
                valid,
            }
            | Self::RotationWitnessQuorumMissing {
                at_index,
                required,
                valid,
            } => format!(
                "did:webvh witness threshold not met at index {at_index}: required {required}, valid {valid}"
            ),
            Self::WitnessEvidenceExpired {
                at_index,
                age_secs,
                max_secs,
            } => format!(
                "did:webvh witness evidence stale at index {at_index}: age {age_secs}s exceeds {max_secs}s"
            ),
            Self::RotationNotAuthorized { at_index, reason } => {
                format!("did:webvh rotation at index {at_index} is not authorized: {reason}")
            }
            Self::GovernanceQuorumNotMet {
                at_index,
                required,
                valid,
            } => format!(
                "did:webvh governance quorum not met at index {at_index}: required {required}, valid {valid}"
            ),
            Self::ResidualScidPlaceholder { at_index } => format!(
                "did:webvh log entry at index {at_index} retains a literal {{SCID}} placeholder"
            ),
            Self::EmptyLog => "did:webvh log is empty".to_owned(),
            Self::MalformedEntry { at_index, reason } => {
                format!("did:webvh log entry at index {at_index} is malformed: {reason}")
            }
        }
    }
}

impl std::fmt::Display for WebvhValidationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message())
    }
}

impl std::error::Error for WebvhValidationError {}

impl From<WebvhValidationError> for AppError {
    fn from(error: WebvhValidationError) -> Self {
        let status = error.http_status();
        let code = match &error {
            WebvhValidationError::SdkRejection { code, .. } => *code,
            _ if status == StatusCode::UNAUTHORIZED => ErrorCode::SignatureInvalid,
            _ => ErrorCode::SchemaViolation,
        };
        AppError::from_rejection(code, error.message()).with_rejection_code(error.code())
    }
}

fn sdk_validation_error(
    error: arkret_identity::IdentityError,
    at_index: usize,
) -> WebvhValidationError {
    match error.error_code() {
        Some(code) => WebvhValidationError::SdkRejection {
            code,
            reason: error.to_string(),
        },
        None => WebvhValidationError::MalformedEntry {
            at_index,
            reason: error.to_string(),
        },
    }
}

fn did_from_log(log: &[WebvhLogEntry]) -> Result<arkret_wire::Did, WebvhValidationError> {
    let head = log.last().ok_or(WebvhValidationError::EmptyLog)?;
    let at_index = log.len() - 1;
    let did = head
        .payload
        .pointer("/state/id")
        .and_then(Value::as_str)
        .ok_or_else(|| WebvhValidationError::MalformedEntry {
            at_index,
            reason: "state.id is required".to_owned(),
        })?;
    arkret_wire::Did::new(did).map_err(|error| WebvhValidationError::MalformedEntry {
        at_index,
        reason: error.to_string(),
    })
}

fn raw_log(log: &[WebvhLogEntry]) -> Vec<Value> {
    log.iter().map(|entry| entry.payload.clone()).collect()
}

pub fn verify_log_and_witness_bytes(
    did: &arkret_wire::Did,
    did_jsonl: &[u8],
    did_witness_json: &[u8],
) -> Result<arkret_identity::VerifiedDidWebvhWitnessLog, WebvhValidationError> {
    arkret_identity::verify_did_webvh_v1_chain_and_witness_bytes(
        did,
        did_jsonl,
        Some(did_witness_json),
    )
    .map_err(|error| match error {
        arkret_identity::DidWebvhWitnessValidationError::ParameterMalformed(reason) => {
            WebvhValidationError::MalformedEntry {
                at_index: 0,
                reason,
            }
        }
        arkret_identity::DidWebvhWitnessValidationError::ProofsUnavailable { version_id } => {
            WebvhValidationError::WitnessProofsUnavailable { version_id }
        }
        arkret_identity::DidWebvhWitnessValidationError::ThresholdNotMet {
            required,
            verified,
            ..
        } => WebvhValidationError::WitnessQuorumNotMet {
            at_index: 0,
            required,
            valid: verified,
        },
        arkret_identity::DidWebvhWitnessValidationError::ProofInvalid(reason) => {
            WebvhValidationError::WitnessSignatureInvalid { reason }
        }
        arkret_identity::DidWebvhWitnessValidationError::Log(error) => {
            sdk_validation_error(error, 0)
        }
    })
}

fn verify_sdk_chain(log: &[WebvhLogEntry]) -> Result<(), WebvhValidationError> {
    if let Some(at_index) = log
        .iter()
        .position(|entry| arkret_signatures::webvh::webvh_scid_placeholder_present(&entry.payload))
    {
        return Err(WebvhValidationError::ResidualScidPlaceholder { at_index });
    }
    let did = did_from_log(log)?;
    arkret_identity::verify_did_webvh_v1_chain(&did, &raw_log(log))
        .map_err(|error| sdk_validation_error(error, 0))?;
    Ok(())
}

pub fn validate_log_chain(log: &[WebvhLogEntry]) -> Result<(), WebvhValidationError> {
    verify_sdk_chain(log)
}

pub fn derive_scid_from_genesis(genesis: &WebvhLogEntry) -> Result<String, WebvhValidationError> {
    arkret_identity::derive_did_webvh_scid(&genesis.payload).map_err(|error| {
        WebvhValidationError::MalformedEntry {
            at_index: 0,
            reason: error.to_string(),
        }
    })
}

pub fn scid_from_did(did: &str) -> Option<&str> {
    did.strip_prefix("did:webvh:")?.split(':').next()
}

pub fn verify_scid_against_did(
    did: &str,
    genesis: &WebvhLogEntry,
) -> Result<(), WebvhValidationError> {
    let in_did = scid_from_did(did).unwrap_or_default();
    let derived = derive_scid_from_genesis(genesis)?;
    if in_did != derived {
        return Err(WebvhValidationError::ScidMismatch {
            in_did: in_did.to_owned(),
            derived,
        });
    }
    Ok(())
}

pub fn verify_log_subject(did: &str, log: &[WebvhLogEntry]) -> Result<(), WebvhValidationError> {
    if log
        .iter()
        .all(|entry| entry.payload.pointer("/state/id").and_then(Value::as_str) == Some(did))
    {
        return Ok(());
    }
    // A changed hosting location is admissible only through the method's full
    // portability transition, never merely because its service core matches.
    let did = arkret_wire::Did::new(did).map_err(|e| WebvhValidationError::MalformedEntry {
        at_index: 0,
        reason: e.to_string(),
    })?;
    let entries = log
        .iter()
        .map(|entry| entry.payload.clone())
        .collect::<Vec<_>>();
    arkret_identity::verify_did_webvh_v1_chain(&did, &entries)
        .map(|_| ())
        .map_err(|error| sdk_validation_error(error, log.len().saturating_sub(1)))
}

/// Verify any declared witness policy on `log` against supplied `did-witness.json` bytes.
///
/// Validate the complete policy timeline, including delayed activation and disablement.
pub fn validate_witness_policy_for_log_with_bytes(
    log: &[WebvhLogEntry],
    witness_bytes: Option<&[u8]>,
) -> Result<(), WebvhValidationError> {
    verified_witness_records_for_log(log, witness_bytes).map(|_| ())
}

pub fn verified_witness_records_for_log(
    log: &[WebvhLogEntry],
    witness_bytes: Option<&[u8]>,
) -> Result<Vec<serde_json::Value>, WebvhValidationError> {
    let did = did_from_log(log)?;
    let mut jsonl = Vec::new();
    for (at_index, entry) in log.iter().enumerate() {
        serde_json::to_writer(&mut jsonl, &entry.payload).map_err(|error| {
            WebvhValidationError::MalformedEntry {
                at_index,
                reason: error.to_string(),
            }
        })?;
        jsonl.push(b'\n');
    }
    verify_log_and_witness_bytes(&did, &jsonl, witness_bytes.unwrap_or(b"[]"))
        .map(|verified| verified.matched_witness_records)
}

pub fn validate_witness_policy_for_log(log: &[WebvhLogEntry]) -> Result<(), WebvhValidationError> {
    validate_witness_policy_for_log_with_bytes(log, None)
}

pub fn validate_rotation_authorization_for_log(
    log: &[WebvhLogEntry],
) -> Result<(), WebvhValidationError> {
    verify_sdk_chain(log)
}

pub fn verify_webvh_log_proof(entry: &Value) -> Result<(), String> {
    arkret_identity::verify_did_webvh_entry_controller_proofs(entry)
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{
        WebvhLogEntry, WebvhValidationError, validate_log_chain, validate_witness_policy_for_log,
        validate_witness_policy_for_log_with_bytes, verify_log_and_witness_bytes,
    };

    #[test]
    fn residual_scid_placeholder_has_param_invalid_discriminator() {
        let log = [WebvhLogEntry::new(json!({
            "versionId": "1-zQmPublished",
            "versionTime": "2026-08-16T00:00:00Z",
            "parameters": {
                "method": "did:webvh:1.0",
                "scid": "zQmPublished",
                "updateKeys": ["z6MkFixture"]
            },
            "state": {
                "id": "did:webvh:zQmPublished:example.com:webvh:alice",
                "alsoKnownAs": ["literal {SCID} must be rejected"]
            }
        }))];

        let error = validate_log_chain(&log).expect_err("residual placeholder must fail closed");
        assert_eq!(error.code(), "param_invalid");
        assert_eq!(
            error,
            WebvhValidationError::ResidualScidPlaceholder { at_index: 0 }
        );
    }

    #[test]
    fn coland_adapter_accepts_standard_did_webvh_witness_documents() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/did-webvh-witness-official.json"
        ))
        .expect("official fixture must decode");
        let did = arkret_wire::Did::new(
            fixture["did"]
                .as_str()
                .expect("official fixture contains the DID"),
        )
        .expect("official fixture DID is valid");
        let did_jsonl = fixture["did_log_entries"]
            .as_array()
            .expect("official fixture contains log entries")
            .iter()
            .map(|entry| serde_json::to_string(entry).expect("entry serializes"))
            .collect::<Vec<_>>()
            .join("\n");
        let did_witness_json =
            serde_json::to_vec(&fixture["did_witness_json"]).expect("witness file serializes");

        let verified = verify_log_and_witness_bytes(&did, did_jsonl.as_bytes(), &did_witness_json)
            .expect("Coland must consume the SDK verifier for standard witness documents");

        let mut published = fixture["did_witness_json"].as_array().unwrap().clone();
        let mut candidate = published[0].clone();
        candidate["versionId"] = json!("2-unpublished");
        published.insert(0, candidate.clone());
        let observed = verify_log_and_witness_bytes(
            &did,
            did_jsonl.as_bytes(),
            &serde_json::to_vec(&published).unwrap(),
        )
        .unwrap();
        assert_eq!(
            observed.matched_witness_records,
            verified.matched_witness_records
        );
        let missing = verify_log_and_witness_bytes(
            &did,
            did_jsonl.as_bytes(),
            &serde_json::to_vec(&[candidate]).unwrap(),
        )
        .unwrap_err();
        assert_eq!(missing.code(), "webvh_witness_proofs_unavailable");
        assert_eq!(verified.log.entries.len(), 1);
        assert_eq!(verified.witness_sets[0].threshold, 1);
        assert_eq!(verified.witness_sets[0].verified_witnesses.len(), 1);

        let entries: Vec<WebvhLogEntry> = did_jsonl
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| WebvhLogEntry::new(serde_json::from_str(line).unwrap()))
            .collect();
        validate_witness_policy_for_log_with_bytes(&entries, Some(&did_witness_json))
            .expect("validate_witness_policy_for_log_with_bytes must accept valid witness bytes");
        assert!(matches!(
            validate_witness_policy_for_log(&entries),
            Err(WebvhValidationError::WitnessProofsUnavailable { .. })
        ));
    }

    #[test]
    fn arkret_observation_receipt_cannot_replace_method_witness_proof() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/did-webvh-witness-official.json"
        ))
        .expect("official fixture must decode");
        let did = arkret_wire::Did::new(
            fixture["did"]
                .as_str()
                .expect("official fixture contains the DID"),
        )
        .expect("official fixture DID is valid");
        let did_jsonl = fixture["did_log_entries"]
            .as_array()
            .expect("official fixture contains log entries")
            .iter()
            .map(|entry| serde_json::to_string(entry).expect("entry serializes"))
            .collect::<Vec<_>>()
            .join("\n");
        let observation_only = serde_json::to_vec(&json!([{
            "schema": "ak.schema.did_webvh_witness_receipt.v1",
            "did": did,
            "version_id": fixture["did_witness_json"][0]["versionId"],
            "threshold_met": true
        }]))
        .expect("observation serializes");

        let error =
            verify_log_and_witness_bytes(&did, did_jsonl.as_bytes(), observation_only.as_slice())
                .expect_err("Arkret observation cannot replace did-witness.json proofs");
        assert!(matches!(
            error,
            super::WebvhValidationError::WitnessSignatureInvalid { .. }
        ));
    }
}
