//! A private signer lookup uses the same disclosure as the recipient's normal
//! Sidecar scan. Neither a supplied EventId nor the creation dependency can
//! authorize the application's producer key.
use arkret_models_identity::{
    AuthenticatedServiceResolution, SignerKeyQuerySelector, SignerKeyResolution,
};
use arkret_wire::{
    AccountId, CommittedEventRef, CommittedEventView, DidCoreId, StreamScanDirection,
    StreamScanRequestBody,
};

use super::*;

pub(super) async fn from_scan(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    issuer: &DidCoreId,
    history: &AuthenticatedServiceResolution,
    selector: &SignerKeyQuerySelector,
    target: &CommittedEventRef,
) -> PersistenceResult<Option<SignerKeyResolution>> {
    if i64::try_from(target.stream_position).is_err() {
        return Ok(None);
    }
    let request = StreamScanRequestBody {
        realm_id: target.stream_ref.realm_id().clone(),
        stream_ref: target.stream_ref.clone(),
        direction: StreamScanDirection::After(target.stream_position.checked_sub(1)),
        limit: 1,
    };
    let coland_storage::AccountStreamScan::Page(page) =
        crate::account_stream_scan::scan_stream_for_account_in_connection(
            conn, &request, account, issuer,
        )
        .await
        .map_err(PgTransactionError::into_persistence)?
    else {
        return Ok(None);
    };
    let [CommittedEventView::Full(row)] = page.committed_events.as_slice() else {
        return Ok(None);
    };
    if row.commit.stream_ref != target.stream_ref
        || row.commit.stream_position != target.stream_position
        || row.commit.commit_id != target.commit_id
        || row.event.event_id != target.event_id
    {
        return Ok(None);
    }
    row.validate_shape().map_err(PersistenceError::database)?;
    super::agent::verify_home_commit(history, issuer, row)?;
    crate::agent_producer_signer_keys::private_business_key(conn, row, selector).await
}
