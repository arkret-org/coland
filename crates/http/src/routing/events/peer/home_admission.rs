//! Deployment-private Account Authority / home Station coordination.
use arkret_canonical::Timestamp;
use arkret_models_kernel::account_status::{AccountStatusReceipt, AccountStatusRecord};
use arkret_models_kernel::governance::erasure::{AccountErasureHomeSeal, ErasureReceiptPackage};
use arkret_models_kernel::objects::account_status::AccountStatus;

use super::*;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Admission {
    publication: AccountStatusPublicationRequestBody,
    retention_expires_at: Option<Timestamp>,
}

pub(super) struct HomeContext {
    retention_expires_at: Option<Timestamp>,
}

#[derive(serde::Serialize)]
pub(crate) struct HomeAdmission {
    pub(super) outcome: AccountStatusPublicationResponseBody,
    pub(super) seal: Option<AccountErasureHomeSeal>,
}

#[salvo::handler]
pub(crate) async fn admit_home_erasure(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<HomeAdmission> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    authenticate_account_authority_private_request(state, req)?;
    required_header(req, "idempotency-key")?;
    let admission: Admission = req
        .parse_json()
        .await
        .map_err(|_| AppError::json_invalid("invalid private erasure admission"))?;
    let record = admission.publication.record();
    if record.account_id.station_id != state.service_core_id()
        || record.status != AccountStatus::ErasurePending
        || admission
            .retention_expires_at
            .is_some_and(|t| t <= record.issued_at)
    {
        return Err(AppError::capability_denied(
            "erasure admission requires the local terminal record",
        ));
    }
    let issuer = trusted_account_authority_id(state).await?;
    admit_status(
        state,
        issuer.as_str(),
        admission.publication,
        Some(HomeContext {
            retention_expires_at: admission.retention_expires_at,
        }),
    )
    .await
    .map(Json)
}

pub(super) async fn seal(
    state: &AppState,
    record: &AccountStatusRecord,
    receipt: &AccountStatusReceipt,
    home: HomeContext,
) -> Result<AccountErasureHomeSeal, AppError> {
    let sign = |peers| {
        arkret_signatures::account_status::sign_erasure_home_seal(
            record,
            receipt,
            peers,
            state.station_signing_key().as_ref(),
        )
        .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
    };
    let window_ms = i64::try_from(state.config().deactivation_propagation_window_ms)
        .map_err(|_| AppError::internal("deactivation propagation window exceeds i64"))?;
    let deadline = Timestamp::now()
        .checked_add(SignedDuration::from_millis(window_ms))
        .ok_or_else(|| AppError::internal("deactivation propagation deadline out of range"))?;
    state
        .account_lifecycle()
        .seal_erasure_history(record, receipt, home.retention_expires_at, deadline, &sign)
        .await
        .map_err(|err| {
            tracing::warn!(%err,"home erasure seal unavailable");
            account_status_revision_unavailable()
        })
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateRead {
    account_authority_id: DidCoreId,
    account_id: arkret_wire::AccountId,
    account_status_record_id: arkret_wire::AccountStatusRecordId,
}

#[salvo::handler]
pub(crate) async fn read_home_receipt(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<Vec<ErasureReceiptPackage>> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    authenticate_account_authority_private_request(state, req)?;
    let read: PrivateRead = req
        .parse_json()
        .await
        .map_err(|_| AppError::json_invalid("invalid private erasure receipt request"))?;
    let hidden = || AppError::not_found("erasure receipt unavailable");
    if read.account_id.station_id != state.service_core_id()
        || read.account_authority_id != trusted_account_authority_id(state).await?
    {
        return Err(hidden());
    }
    let record = state
        .account_lifecycle()
        .erasure_account_record(&read.account_status_record_id)
        .await
        .map_err(|_| account_status_revision_unavailable())?
        .ok_or_else(hidden)?;
    if record.account_id != read.account_id
        || record.account_authority_id != read.account_authority_id
    {
        return Err(hidden());
    }
    let seal = state
        .account_lifecycle()
        .erasure_home_seal(&record)
        .await
        .map_err(|_| account_status_revision_unavailable())?
        .ok_or_else(hidden)?;
    let packages = state
        .account_lifecycle()
        .erasure_evidence(&record)
        .await
        .map_err(|_| account_status_revision_unavailable())?;
    let allowed = seal
        .peers
        .iter()
        .map(|peer| &peer.service_id)
        .collect::<std::collections::BTreeSet<_>>();
    for package in &packages {
        let issuer = &package.receipt.issuer_id;
        if issuer != &record.account_id.station_id
            && issuer != &record.account_authority_id
            && !allowed.contains(issuer)
        {
            return Err(account_status_revision_unavailable());
        }
    }
    json_ok(packages)
}
