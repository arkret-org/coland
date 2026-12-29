//! Private single-job supervisor channel. The operator restricts the directory
//! to the issuer and supervisor. No bearer credential is placed on disk.
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::state::AppState;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    start: arkret_wire::EventId,
    cut: arkret_wire::StreamCommitId,
    service: arkret_wire::DidCoreId,
    focus: String,
    port: u16,
    challenge: String,
}

pub(crate) fn start(state: &AppState) {
    let Some(dir) = state.config().capture_lease_inbox.clone() else {
        return;
    };
    if !state.config().capture_blob_upload
        || !dir.is_absolute()
        || !dir.symlink_metadata().is_ok_and(|m| m.is_dir())
        || state.config().capture_host_inbox.as_ref() == Some(&dir)
        || !state.config().public_base_url.starts_with("https://")
    {
        return;
    }
    let source = dir.join("lease.json");
    let claimed = dir.join(format!("claimed-{}", uuid::Uuid::new_v4()));
    let state = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if !source.exists() || std::fs::rename(&source, &claimed).is_err() {
                continue;
            }
            let request = claimed
                .symlink_metadata()
                .ok()
                .filter(|m| m.is_file() && m.len() <= 8192)
                .and_then(|_| std::fs::read(&claimed).ok())
                .and_then(|bytes| serde_json::from_slice::<Request>(&bytes).ok());
            if let Err(error) = std::fs::remove_file(&claimed) {
                metrics::counter!("coland_recording_lease_failures_total", "stage" => "cleanup")
                    .increment(1);
                tracing::error!(%error, "recording lease inbox stopped");
                break;
            }
            let stage = match request {
                None => "decode",
                Some(job) => {
                    match tokio::time::timeout(Duration::from_secs(4), serve(&state, job)).await {
                        Ok(Ok(())) => continue,
                        Ok(Err(_)) => "serve",
                        Err(_) => "timeout",
                    }
                }
            };
            metrics::counter!("coland_recording_lease_failures_total", "stage" => stage)
                .increment(1);
            tracing::warn!(stage, "recording lease request failed");
        }
    });
}

async fn serve(state: &AppState, job: Request) -> anyhow::Result<()> {
    anyhow::ensure!(
        job.port >= 1024
            && job.challenge.len() == 64
            && job.challenge.bytes().all(|b| b.is_ascii_hexdigit())
    );
    let mut pipe =
        tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, job.port)).await?;
    let mut challenge = [0; 64];
    pipe.read_exact(&mut challenge).await?;
    anyhow::ensure!(challenge == job.challenge.as_bytes());
    let config = state
        .config()
        .livekit_for(&job.focus)
        .ok_or_else(|| anyhow::anyhow!("no credentials for selected focus"))?;
    let key = config
        .api_key
        .as_deref()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| anyhow::anyhow!("issuer absent"))?;
    let secret = config
        .api_secret
        .as_deref()
        .filter(|v| v.len() >= 32)
        .ok_or_else(|| anyhow::anyhow!("secret absent"))?;
    let issue = |room: String, until: arkret_canonical::Timestamp| {
        let now = arkret_canonical::Timestamp::now().as_second();
        let expiry = until.as_second();
        if expiry <= now || expiry > now + coland_storage::RECORDING_SUBSCRIBER_LEASE_SECS {
            return Vec::new();
        }
        let participant = uuid::Uuid::new_v4().to_string();
        let claims = json!({"iss":key,"sub":participant,"nbf":now,"iat":now,"exp":expiry,
            "video":{"roomJoin":true,"room":room,"canSubscribe":true,"canPublish":false,
                "canPublishData":false,"hidden":false,"recorder":false}});
        let header = arkret_canonical::base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let body = arkret_canonical::base64url_encode(claims.to_string().as_bytes());
        let signed = format!("{header}.{body}");
        let mac = arkret_canonical::base64url_encode(super::hmac_sha256(
            secret.as_bytes(),
            signed.as_bytes(),
        ));
        json!({"start":job.start,"cut":job.cut,"service":job.service,"room":room,"issuer":key,
            "participant":participant,"until":expiry,"token":format!("{signed}.{mac}")})
        .to_string()
        .into_bytes()
    };
    let value = state
        .persistence()
        .capture_uploads()
        .recording_lease(
            &job.start,
            &job.cut,
            &state.service_core_id(),
            &job.service,
            &job.focus,
            &issue,
        )
        .await;
    let bytes = zeroize::Zeroizing::new(value.unwrap_or_default());
    if bytes.is_empty() {
        pipe.write_all(b"null").await?;
    } else {
        pipe.write_all(&bytes).await?;
    }
    pipe.shutdown().await?;
    Ok(())
}
