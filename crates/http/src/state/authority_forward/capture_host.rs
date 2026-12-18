//! Local operator-owned handoff for an independent recorder. The only
//! network request is the existing signed authority_forward operation.
use std::path::Path;

use arkret_wire::{ActorId, EventKind};
use coland_storage::{CaptureHostCheck, CaptureHosting};

use super::*;

pub(super) fn check(
    state: &AppState,
    peer: &AuthenticatedPeerContext,
    event: &Event,
) -> ServiceResult<Option<CaptureHostCheck>> {
    if event.kind != EventKind::CallState
        || event.applet_id.is_some()
        || !matches!(event.actual_signer(), ActorId::Service { .. })
    {
        return Ok(None);
    }
    let denied = || {
        ServiceError::Conflict("capability_denied: current media hosting authority required".into())
    };
    let binding = CaptureHostCheck {
        path: state
            .config()
            .capture_host_policy
            .clone()
            .ok_or_else(denied)?,
        host: peer.source_service_id.clone(),
        governor: state.service_core_id(),
    };
    if !binding.allows(event) {
        return Err(denied());
    }
    Ok(Some(binding))
}

// Single-flight, one private deployment inbox per hosted producer. Publish
// input and consume output by rename. A restart can only retry the same Event.
pub(crate) fn start(state: &AppState) {
    let (Some(dir), Some(policy)) = (
        state.config().capture_host_inbox.clone(),
        state.config().capture_host_policy.clone(),
    ) else {
        return;
    };
    if !dir.is_absolute()
        || !policy.is_absolute()
        || policy.starts_with(&dir)
        || !state.config().public_base_url.starts_with("https://")
    {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        let input = dir.join("ready.json");
        let output = dir.join("result.json");
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            if output.exists()
                || !input
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_file() && m.len() <= 1048576)
            {
                continue;
            }
            let Ok(bytes) = std::fs::read(&input) else {
                continue;
            };
            let result = match crate::boxed_future(|| forward(&state, &policy, &bytes)).await {
                Ok(value) => value,
                Err(error) => {
                    tracing::warn!(%error,"capture forward refused");
                    serde_json::json!({"local_refusal":true})
                }
            };
            let pending = dir.join("result.tmp");
            if std::fs::write(&pending, result.to_string()).is_ok() {
                let _ = std::fs::rename(pending, &output);
            }
        }
    });
}

async fn forward(state: &AppState, path: &Path, bytes: &[u8]) -> anyhow::Result<serde_json::Value> {
    let policy =
        CaptureHosting::read(path).ok_or_else(|| anyhow::anyhow!("host policy unavailable"))?;
    let binding = CaptureHostCheck {
        path: path.into(),
        host: state.service_core_id(),
        governor: policy.governor,
    };
    let event: Event = serde_json::from_slice(bytes)?;
    anyhow::ensure!(
        binding.allows(&event) && event.payload["recording_transition"]["to"] == "ready",
        "host assignment mismatch"
    );
    let (_, key) = resolve_service_producer(state, &event)
        .await?
        .ok_or_else(|| anyhow::anyhow!("missing service"))?;
    let proof = event
        .producer_proof
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("missing proof"))?;
    arkret_identity::VerifiedProducerEvent::verify(
        event.clone(),
        &arkret_identity::ProducerVerificationContext {
            actor: event.actor_id.clone(),
            verification_method: proof.verification_method.clone(),
            public_key: key,
            digest_suite: arkret_canonical::DigestSuite::Sha256,
        },
    )?;
    let request = PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(
        PeerAuthorityForwardEventRequestBody::new(
            EventAdmissionSubmission::new(event.clone()),
            None,
            None,
            None,
            vec![],
        )?,
    );
    let body = arkret_canonical::canonical_json_bytes(&request)?;
    anyhow::ensure!(binding.allows(&event), "host authorization changed");
    let response = crate::routing::federation::outbox::submit_authority_forward(
        state,
        binding.governor.as_str(),
        &body,
    )
    .await
    .map_err(anyhow::Error::msg)?;
    let reply: serde_json::Value = serde_json::from_slice(&response.body)?;
    Ok(serde_json::json!({"event_id":event.event_id,"status":response.status,"response":reply}))
}
