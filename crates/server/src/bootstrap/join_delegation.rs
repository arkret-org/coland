//! Import material delivered privately to the reservation's issuing Station.
use anyhow::Context as _;
use coland_http::config::AppConfig;
use coland_storage_postgres::Db;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Import {
    submission: arkret_wire::EventAdmissionSubmission,
    author_public_key_base64url: arkret_wire::Base64UrlString,
}

pub async fn import(config: &AppConfig, db: Db, path: &str) -> anyhow::Result<serde_json::Value> {
    let input: Import = serde_json::from_reader(
        std::fs::File::open(path).context("open private delegation file")?,
    )?;
    let public_key: [u8; 32] =
        arkret_canonical::base64url_decode(input.author_public_key_base64url.as_str())?
            .try_into()
            .map_err(|_| anyhow::anyhow!("expected a 32-byte original author key"))?;
    let (state, store) = super::operator::load_existing_state(config, db).await?;
    let digest = store
        .import_join_compensation_delegation(
            &state.service_core_id(),
            &input.submission,
            &public_key,
        )
        .await?;
    let receipt = input
        .submission
        .mls_join_admission_receipt
        .context("missing admission receipt")?;
    let compensation = input
        .submission
        .mls_join_timeout_compensation
        .context("missing timeout compensation")?;
    Ok(serde_json::json!({
        "admission_id": receipt.reservation.admission_id,
        "claim_id": compensation.claim_id,
        "signed_original_digest": digest,
    }))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TerminalRequest {
    realm_id: arkret_wire::RealmId,
    admission_id: String,
    join_commit_ref: arkret_wire::StreamCommitId,
}

/// The original executor receives the output on the same private operator channel.
pub async fn certify(config: &AppConfig, db: Db, path: &str) -> anyhow::Result<serde_json::Value> {
    let input: TerminalRequest =
        serde_json::from_reader(std::fs::File::open(path).context("open terminal request")?)?;
    let (state, store) = super::operator::load_existing_state(config, db).await?;
    let key = state.station_signing_key();
    let method = arkret_wire::DidUrl::new(format!("{}#station-signing", state.service_did()))
        .map_err(anyhow::Error::msg)?;
    let cert = store
        .certify_join_compensation(
            &state.service_core_id(),
            &method,
            &input.realm_id,
            &input.admission_id,
            &input.join_commit_ref,
            &|bytes| {
                use ed25519_dalek::Signer as _;
                Ok(arkret_canonical::base64url_encode(
                    key.sign(bytes).to_bytes(),
                ))
            },
        )
        .await?;
    Ok(serde_json::to_value(cert)?)
}
