//! Frozen holder-private list values; every page is authorized by the enclosing PCR cut.
use arkret_models_collaboration::consent_operations::{ConsentPage, ConsentView};
use arkret_server::{
    CursorAuthority, CursorAuthorityError, CursorBindingContext, CursorBindingRecord,
};
use serde::{Deserialize, Serialize};

use super::*;

#[derive(Serialize, Deserialize)]
struct FrozenConsents {
    rows: Vec<ConsentView>,
    offset: usize,
}

fn cursor_error(error: CursorAuthorityError) -> PersistenceError {
    match error {
        CursorAuthorityError::Expired => PersistenceError::Conflict(
            "cursor_expired: restart the private list from its first page".into(),
        ),
        CursorAuthorityError::IntegrityInvalid => PersistenceError::Conflict(
            "cursor_integrity_invalid: private list binding differs".into(),
        ),
        CursorAuthorityError::ParamInvalid(error) => {
            PersistenceError::Conflict(format!("param_invalid: invalid_cursor: {error}"))
        }
    }
}

pub(super) async fn page(
    conn: &mut AsyncPgConnection,
    holder: &AccountId,
    realm: &arkret_wire::RealmId,
    context: &ConsentPrivateContext,
    body: &ConsentPrivateListBody,
    acceptor: &DidCoreId,
) -> Result<ConsentPage, PgTransactionError> {
    let ConsentPrivateContext::HolderSession(holder_session) = context else {
        return Err(invalid("private list requires its original holder Device").into());
    };
    let limit = body.limit.unwrap_or(100);
    if !(1..=200).contains(&limit) {
        return Err(invalid("private list limit must be in 1..=200").into());
    }
    let binding = CursorBindingContext::new(
        arkret_canonical::canonical_json_string(holder).map_err(invalid)?,
        Some(holder_session.device_id.to_string()),
        acceptor.clone(),
        arkret_server::cursor_filter_digest(&(
            arkret_wire::ServiceOperationId::SELF_CONSENT_READ_LIST_V1,
            realm,
            context,
            limit,
        ))
        .map_err(cursor_error)?,
    );
    let mut inputs = Vec::new();
    let (snapshot, expiry) = if let Some(token) = &body.cursor {
        let cursor = CursorAuthority::decode_stream(token).map_err(cursor_error)?;
        let stored = crate::sync_cursor::get_in_connection(conn, &cursor.h)
            .await?
            .ok_or_else(|| cursor_error(CursorAuthorityError::Expired))?;
        let record = CursorBindingRecord {
            handle: stored.handle.clone(),
            context: CursorBindingContext::new(
                stored
                    .binding_subject
                    .clone()
                    .ok_or_else(|| cursor_error(CursorAuthorityError::IntegrityInvalid))?,
                stored.device_id.clone(),
                stored.service_id.clone(),
                stored
                    .filter_digest
                    .clone()
                    .ok_or_else(|| cursor_error(CursorAuthorityError::IntegrityInvalid))?,
            ),
            purpose: arkret_server::cursor::CursorPurpose::Stream,
            positions: stored
                .positions
                .clone()
                .ok_or_else(|| cursor_error(CursorAuthorityError::IntegrityInvalid))?,
            issued_at_ms: stored.issued_at_ms,
            expires_at_ms: stored.expires_at_ms,
        };
        let position = CursorAuthority::resolve_stream(&cursor, &binding, Some(&record))
            .map_err(cursor_error)?;
        crate::sync_cursor::validate_issuance_inputs(conn, std::slice::from_ref(&stored)).await?;
        let snapshot: FrozenConsents = serde_json::from_value(position).map_err(invalid)?;
        let expiry = stored.expires_at_ms;
        inputs.push(stored);
        (snapshot, expiry)
    } else {
        let records = crate::consent_current::records_in_connection(conn, holder, realm).await?;
        let mut rows = records
            .into_iter()
            .map(|record| {
                let view = record.view();
                arkret_canonical::canonical_json_bytes(&view.peer)
                    .map(|key| (key, view))
                    .map_err(invalid)
            })
            .collect::<PersistenceResult<Vec<_>>>()?;
        rows.sort_by(|left, right| left.0.cmp(&right.0));
        (
            FrozenConsents {
                rows: rows.into_iter().map(|(_, view)| view).collect(),
                offset: 0,
            },
            arkret_canonical::Timestamp::now().as_millisecond() + 3_600_000,
        )
    };
    if snapshot.offset > snapshot.rows.len() {
        return Err(cursor_error(CursorAuthorityError::IntegrityInvalid).into());
    }
    let mut count = (snapshot.rows.len() - snapshot.offset).min(limit as usize);
    loop {
        let next = snapshot.offset + count;
        let more = next < snapshot.rows.len();
        let staged = if more {
            let position = serde_json::to_value(FrozenConsents {
                rows: snapshot.rows.clone(),
                offset: next,
            })
            .map_err(invalid)?;
            Some(
                CursorAuthority::mint_stream_until(binding.clone(), position, expiry)
                    .map_err(cursor_error)?,
            )
        } else {
            None
        };
        let page = ConsentPage {
            consents: snapshot.rows[snapshot.offset..next].to_vec(),
            next_cursor: staged.as_ref().map(|(token, _)| token.clone()),
            has_more: more,
        };
        if arkret_canonical::canonical_json_bytes(&page)
            .map_err(invalid)?
            .len()
            <= arkret_wire::cursor::MAX_SELF_READ_PAGE_BYTES
        {
            if let Some((_, record)) = staged {
                let stored = coland_storage::SyncCursorRecord {
                    handle: record.handle,
                    binding_subject: Some(record.context.binding_subject),
                    device_id: record.context.device_id,
                    session_chain_handle: None,
                    service_id: record.context.service_id,
                    filter_digest: Some(record.context.filter_digest),
                    purpose: "stream".into(),
                    positions: Some(record.positions),
                    target: None,
                    issued_at_ms: record.issued_at_ms,
                    expires_at_ms: record.expires_at_ms,
                };
                crate::sync_cursor::upsert_in_connection(conn, &stored, &inputs).await?;
            }
            page.validate().map_err(invalid)?;
            return Ok(page);
        }
        if count <= 1 {
            return Err(PersistenceError::Conflict(
                "payload_too_large: one Consent item exceeds the complete canonical page budget"
                    .into(),
            )
            .into());
        }
        count /= 2;
    }
}
