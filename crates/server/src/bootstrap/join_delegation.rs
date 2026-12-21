//! Operator-only access to the private first-join ledgers of the claiming Station and governor.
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

/// G signs the terminal result for settlement by the claiming Station.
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

/// H recovers C's frozen issuance evidence locally. Only G may confirm J.
pub async fn escrow(config: &AppConfig, db: Db, path: &str) -> anyhow::Result<serde_json::Value> {
    let input: arkret_wire::EventAdmissionSubmission =
        serde_json::from_reader(std::fs::File::open(path).context("open join escrow")?)?;
    let (state, _) = super::operator::load_existing_state(config, db).await?;
    Ok(serde_json::to_value(state.escrow_join(input).await?)?)
}
