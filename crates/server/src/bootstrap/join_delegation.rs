//! Operator-only access to the private first-join ledgers of G and C.
use anyhow::Context as _;
use coland_http::config::AppConfig;
use coland_storage_postgres::Db;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TerminalRequest {
    realm_id: arkret_wire::RealmId,
    admission_id: String,
    join_commit_ref: arkret_wire::StreamCommitId,
}

/// The committer Station receives the signed terminal, never the escrow itself.
pub async fn certify(config: &AppConfig, db: Db, path: &str) -> anyhow::Result<serde_json::Value> {
    let input: TerminalRequest =
        serde_json::from_reader(std::fs::File::open(path).context("open terminal request")?)?;
    let (state, store) = super::operator::load_existing_state(config, db).await?;
    let key = state.station_signing_key();
    let method = state
        .service_verification_method("station-signing")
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

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Settlement {
    admission_id: String,
    terminal: arkret_wire::MlsJoinClaimTerminalReceipt,
}

/// Resolve the signer from C's own authenticated authority view and consume
/// only the exact matching private claim. No caller-provided keys are used.
pub async fn settle(config: &AppConfig, db: Db, path: &str) -> anyhow::Result<serde_json::Value> {
    let input: Settlement =
        serde_json::from_reader(std::fs::File::open(path).context("open signed terminal")?)?;
    let (state, store) = super::operator::load_existing_state(config, db).await?;
    let history = state.join_claim_governor_history(&input.terminal).await?;
    store
        .settle_join_claim_terminal_receipt(
            &state.service_core_id(),
            &input.admission_id,
            &input.terminal,
            &history,
        )
        .await?;
    Ok(serde_json::to_value(input.terminal)?)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Escrow {
    submission: arkret_wire::EventAdmissionSubmission,
    claim_attestation: arkret_wire::KeyPackageClaimAttestation,
}

/// No public admission route can import an escrow. The existing Commit is
/// returned only after its signed claim is durably bound.
pub async fn escrow(config: &AppConfig, db: Db, path: &str) -> anyhow::Result<serde_json::Value> {
    let input: Escrow =
        serde_json::from_reader(std::fs::File::open(path).context("open join escrow")?)?;
    let (state, store) = super::operator::load_existing_state(config, db).await?;
    let history = state.join_claim_issuer_history(&input.submission).await?;
    let commit = store
        .escrow_join_compensation(
            &input.submission,
            &input.claim_attestation,
            &history,
            &state.service_core_id(),
        )
        .await?;
    Ok(serde_json::to_value(commit)?)
}
