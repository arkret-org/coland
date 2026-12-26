//! Native WebVH publishing and authenticated same-Station account hosting.
use arkret_deployment_contracts::webvh::{WebvhAdmitRequest, WebvhReadRequest, WebvhReceipt};
use arkret_models_identity::{IdentityCreationOperationStatus, PrincipalRegistrationAnchor};
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use coland_services::identity::{
    DidDocumentState as WebvhDocumentRecord, DidLogCommitResult as WebvhLogCommitOutcome,
    DidLogEvent as WebvhLogRecord,
};
use salvo::http::{StatusCode, header};
use salvo::prelude::*;
use serde_json::{Value, json};

use super::render_error;
use crate::routing::events::peer::{
    authenticate_account_authority_private_request, trusted_account_authority_id,
};
use crate::state::AppState;

mod document;
mod endpoints;
mod webvh;
use document::render_json_bytes;
pub(in crate::routing) use endpoints::{admit_webvh, read_webvh};
pub(super) use endpoints::{
    embedded_webvh_document, embedded_webvh_log, embedded_webvh_witness, native_log, native_witness,
};
use webvh::embedded_webvh_record_for_request;
