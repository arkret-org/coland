//! Local operator grants for the authenticated peer receipt GET. An inventory
//! declares obligations, never authority to read the other signed originals.
use std::io::Read;
use std::path::Path;

use arkret_canonical::Timestamp;
use arkret_models_kernel::governance::erasure::{ErasureStorageBoundary, ErasureSubject};
use serde::Deserialize;

use super::{AppState, DidCoreId, ErasureReceipt, ErasureTrigger};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    receiver_id: DidCoreId,
    grants: Vec<Grant>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    auditor_id: DidCoreId,
    issuer_id: DidCoreId,
    trigger: ErasureTrigger,
    subject: ErasureSubject,
    access: Access,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    not_before: Timestamp,
    #[serde(with = "arkret_canonical::serde_helpers::canonical_timestamp")]
    expires_at: Timestamp,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Access {
    Boundary {
        storage_boundary: ErasureStorageBoundary,
    },
    WholeSubject {},
}

impl Access {
    fn covers(&self, actual: Option<ErasureStorageBoundary>) -> bool {
        match self {
            Self::Boundary { storage_boundary } => actual == Some(*storage_boundary),
            Self::WholeSubject {} => true,
        }
    }
}

fn read_policy(path: &Path) -> Option<Policy> {
    const MAX_BYTES: u64 = 1024 * 1024;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_BYTES {
        return None;
    }
    let policy: Policy = serde_json::from_slice(&bytes).ok()?;
    policy
        .grants
        .iter()
        .all(|grant| grant.not_before < grant.expires_at)
        .then_some(policy)
}

pub(super) async fn allows(state: &AppState, source: &str, receipt: &ErasureReceipt) -> bool {
    let Some(path) = state.config().erasure_audit_policy.clone() else {
        return false;
    };
    // No positive cache. Removal, malformed content and I/O errors all
    // withdraw auditor access without affecting other authorized readers.
    let Ok(Some(policy)) = tokio::task::spawn_blocking(move || read_policy(&path)).await else {
        return false;
    };
    let now = Timestamp::now();
    policy.receiver_id == state.service_core_id()
        && policy.grants.iter().any(|grant| {
            grant.auditor_id.as_str() == source
                && grant.issuer_id == receipt.issuer_id
                && grant.trigger == receipt.trigger
                && grant.subject == receipt.subject
                && grant.not_before <= now
                && now < grant.expires_at
                && grant
                    .access
                    .covers(receipt.scope.as_ref().map(|s| s.storage_boundary))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_evidence_requires_explicit_whole_subject_authority() {
        let boundary = Access::Boundary {
            storage_boundary: ErasureStorageBoundary::SearchIndex,
        };
        assert!(boundary.covers(Some(ErasureStorageBoundary::SearchIndex)));
        assert!(!boundary.covers(Some(ErasureStorageBoundary::BlobStore)));
        assert!(!boundary.covers(None));
        assert!(Access::WholeSubject {}.covers(None));
        for raw in [
            r#"{"kind":"boundary"}"#,
            r#"{"kind":"whole_subject","storage_boundary":"search_index"}"#,
            r#"{"kind":"boundary","storage_boundary":null}"#,
        ] {
            assert!(serde_json::from_str::<Access>(raw).is_err());
        }
    }
}
