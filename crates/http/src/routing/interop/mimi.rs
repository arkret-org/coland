//! MIMI (Messaging Layer Interop) provider-facade handlers.
//!
//! The signed room transport carries the original participant Event. The governor
//! admits it together with a facade-signed receipt in controlled audit storage.

use arkret_identifiers::{EventId, Hash};
use arkret_models_collaboration::events_payloads::consent::ConsentPeer;
use arkret_models_collaboration::mimi_operations::{
    MimiContentMappingReceipt, MimiIdentifierQueryRequestBody, MimiIdentifierQueryResponseBody,
    MimiNotifyRequestBody, MimiNotifyResponseBody, MimiProxyDownloadRequestBody,
    MimiProxyDownloadResponseBody, MimiRequestConsentRequestBody, MimiRequestConsentResponseBody,
    MimiRoomUpdateRequestBody, MimiRoomUpdateResponseBody, MimiSubmitMessageRequestBody,
    MimiSubmitMessageResponseBody, MimiUpdateConsentRequestBody, MimiUpdateConsentResponseBody,
};
use arkret_models_collaboration::objects::mimi::{
    MimiConsentPurpose, MimiDelivery, MimiDeliveryStatus, MimiIdentifierMatch, MimiOpaquePayload,
};
use arkret_signatures::http_signature::{
    HttpMessageVerificationError, HttpSignatureScenario, SignatureError, SignatureInput,
    SignaturePolicyError, SignatureVerificationPolicy,
};
use arkret_wire::{Audience, MimiRoomUri, MimiUri};
use coland_http::error::AppError;
use coland_http::http_signature;
use coland_http::result::{JsonResult, json_ok};
use coland_services::identity::MimiConsentCorrelation;
use salvo::extract::{JsonBody, PathParam};
use salvo::prelude::*;
use serde::Serialize;
use serde_json::{Value, json};

use super::{append_audit_log, now};
use crate::ids;
use crate::routing::system::extract::AuthArgs;
use crate::state::AppState;

struct MimiRoomBindingProjection {
    event_id: String,
    realm_id: String,
    binding: Value,
}

mod binding;
mod handlers;
mod payload;
mod proxy_download;
mod signature;

use binding::*;
use handlers::*;
use payload::*;
use signature::*;

pub(super) fn router() -> Router {
    Router::with_path("mimi")
        .push(Router::with_path("provider-directory").get(mimi_provider_directory))
        .push(Router::with_path("identifiers/lookup").post(mimi_identifiers_query))
}

pub(super) fn peer_router() -> Router {
    Router::with_path("mimi")
        .push(Router::with_path("key-material/request").post(mimi_key_material))
        .push(Router::with_path("strands/{strand_id}/update").post(mimi_room_update))
        .push(Router::with_path("strands/{strand_id}/notify").post(mimi_notify))
        .push(Router::with_path("strands/{strand_id}/messages").post(mimi_room_message))
        .push(Router::with_path("consents/request").post(mimi_consent_request))
        .push(Router::with_path("consents/update").post(mimi_consent_update))
        .push(Router::with_path("media/proxy-download").post(mimi_proxy_download))
}

pub(super) fn well_known_router() -> Router {
    Router::with_path(".well-known/mimi-protocol-directory").get(mimi_protocol_directory)
}
