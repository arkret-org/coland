//! Local operator-owned handoff for an independent recorder. The only
//! network request is the existing signed authority_forward operation.
mod inbox;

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

/// Local recorder inbox result. The forwarded reply is decoded as the exact
/// peer authority response or the registered HTTP Problem before persistence.
#[derive(serde::Serialize)]
#[serde(untagged)]
enum CaptureForwardResult {
    Refused {
        local_refusal: bool,
    },
    Forwarded {
        event_id: arkret_wire::EventId,
        status: u16,
        response: CaptureForwardReply,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        transient_attempts: Vec<TransientAttempt>,
    },
}

#[derive(serde::Serialize)]
struct TransientAttempt {
    status: u16,
    code: String,
    stream_head_advanced: bool,
    body_sha256: String,
    delay_ms: u64,
}

impl TransientAttempt {
    fn new(problem: &arkret_wire::Problem, body: &[u8], delay: std::time::Duration) -> Self {
        Self {
            status: problem.status,
            code: problem.code().to_owned(),
            stream_head_advanced: problem
                .detail
                .starts_with("stream head advanced to position "),
            body_sha256: arkret_canonical::sha256_hex(body),
            delay_ms: delay.as_millis() as u64,
        }
    }
}

#[derive(serde::Serialize)]
#[serde(untagged)]
enum CaptureForwardReply {
    Authority(arkret_models_kernel::authority_commit::PeerAuthorityForwardResponseBody),
    Problem(arkret_wire::Problem),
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
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let Some(delivery) = inbox::Delivery::claim(&dir) else {
                continue;
            };
            let result =
                match crate::boxed_future(|| forward(&state, &policy, &delivery.bytes)).await {
                    Ok(value) => value,
                    Err(error) => {
                        tracing::warn!(%error,"capture forward refused");
                        CaptureForwardResult::Refused {
                            local_refusal: true,
                        }
                    }
                };
            let bytes = match serde_json::to_vec(&result) {
                Ok(bytes) => bytes,
                Err(error) => {
                    tracing::warn!(%error, "capture result serialization failed");
                    continue;
                }
            };
            if let Err(error) = delivery.publish(&bytes) {
                tracing::warn!(%error, "capture result publication failed");
            }
        }
    });
}

async fn forward(
    state: &AppState,
    path: &Path,
    bytes: &[u8],
) -> anyhow::Result<CaptureForwardResult> {
    let policy =
        CaptureHosting::read(path).ok_or_else(|| anyhow::anyhow!("host policy unavailable"))?;
    let binding = CaptureHostCheck {
        path: path.into(),
        host: state.service_core_id(),
        governor: policy.governor,
    };
    let event: Event = serde_json::from_slice(bytes)?;
    anyhow::ensure!(
        binding.allows(&event)
            && matches!(
                (event.payload.get("recording_transition"), event.payload.get("transcript_transition")),
                (Some(t), None) | (None, Some(t)) if t["to"] == "ready"
            ),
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
    // Keep both the selected governor and the canonical signed submission fixed.
    // The outbox authenticates each HTTP attempt with fresh transport credentials.
    let mut attempts = 0;
    let mut transient_attempts = Vec::new();
    let response = loop {
        anyhow::ensure!(binding.allows(&event), "host authorization changed");
        let response = crate::routing::federation::outbox::submit_authority_forward(
            state,
            binding.governor.as_str(),
            &body,
        )
        .await
        .map_err(anyhow::Error::msg)?;
        if response.status != 503 {
            break response;
        }
        let problem: arkret_wire::Problem = serde_json::from_slice(&response.body)?;
        let Some(delay) = retry_delay(&problem, attempts) else {
            break response;
        };
        transient_attempts.push(TransientAttempt::new(&problem, &body, delay));
        attempts += 1;
        tracing::info!(attempts, "retrying temporary Ready refusal");
        tokio::time::sleep(delay).await;
    };
    let reply = if (200..=299).contains(&response.status) {
        let reply: arkret_models_kernel::authority_commit::PeerAuthorityForwardResponseBody =
            serde_json::from_slice(&response.body)?;
        reply.response_body.validate_shape()?;
        CaptureForwardReply::Authority(reply)
    } else {
        let problem: arkret_wire::Problem = serde_json::from_slice(&response.body)?;
        anyhow::ensure!(
            problem.status == response.status,
            "conflicting forward Problem status"
        );
        CaptureForwardReply::Problem(problem)
    };
    Ok(CaptureForwardResult::Forwarded {
        event_id: event.event_id,
        status: response.status,
        response: reply,
        transient_attempts,
    })
}

fn retry_delay(problem: &arkret_wire::Problem, attempts: u8) -> Option<std::time::Duration> {
    if attempts >= 2 || problem.status != 503 || problem.code() != "temporarily_unavailable" {
        return None;
    }
    let millis = problem.retry_after_ms().unwrap_or(0).max(100 << attempts);
    (millis <= 1000).then(|| std::time::Duration::from_millis(millis))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use arkret_wire::Problem;

    use super::retry_delay;

    #[test]
    fn ready_retry_is_bounded_and_never_turns_a_denial_into_a_retry() {
        let transient = Problem::from_code("temporarily_unavailable", "head advanced");
        assert_eq!(retry_delay(&transient, 0), Some(Duration::from_millis(100)));
        assert_eq!(retry_delay(&transient, 1), Some(Duration::from_millis(200)));
        assert_eq!(retry_delay(&transient, 2), None);
        assert_eq!(
            retry_delay(&transient.with_retry_after_ms(Some(1500)), 0),
            None
        );
        for code in ["capability_denied", "failed_precondition"] {
            assert_eq!(retry_delay(&Problem::from_code(code, "denied"), 0), None);
        }
    }
}
