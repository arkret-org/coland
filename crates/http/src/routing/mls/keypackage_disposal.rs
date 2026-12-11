//! Only the authenticated original endpoint can recover its package disposal proof.
use arkret_wire::{
    KeyPackageDisposalRequestBody, KeyPackageDisposalResponseBody, MlsJoinSigner,
    MlsWelcomeRecipientEndpoint,
};

use super::*;

#[cfg_attr(feature = "openapi", salvo::oapi::endpoint(operation_id="ak.self.keys.keypackages.read.disposal", request_body=serde_json::Value, tags("mls.rs")))]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub(super) async fn read(req: &mut Request, depot: &mut Depot) -> JsonResult<serde_json::Value> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let request = req
        .parse_json::<KeyPackageDisposalRequestBody>()
        .await
        .map_err(|_| AppError::schema_violation("invalid package disposal request"))?;
    let pending = || serde_json::json!({"pending":true});
    let (owner, expires_at, native) = if let Ok(verified) = depot.get_typed::<crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice>() {
        let authority = &verified.authority;
        let method = arkret_wire::DidUrl::new(format!("{}#{}",authority.native_did,authority.device_id))
            .map_err(|error| AppError::internal(error.to_string()))?;
        let owner = MlsJoinSigner {actor_id:authority.actor_id.clone(),
            endpoint:MlsWelcomeRecipientEndpoint::Device{device_id:authority.device_id.clone()},
            authorization_event_ref:authority.authorization_ref.event_id.clone(), verification_method:method};
        let guard = crate::routing::identity::applet_managed_device::scope_guard(state, verified).await?;
        (owner, verified.transport_expires_at, Some(guard))
    } else {
        let session=AuthArgs.authenticated_session(state,req).await?;
        let actor=crate::routing::identity::session_actor::validated_session_actor(state,&session).await?;
        let Some(reader)=claim_reader(state,&session).await else {return json_ok(pending())};
        let owner=match reader {
            ClaimReader::Device{actor,device_id}=>{
                let Some(account)=actor.as_account_id() else {return json_ok(pending())};
                let Some(principal)=state.persistence().principal_resolution_by_account_id(account).await
                    .map_err(|e|AppError::internal(e.to_string()))? else {return json_ok(pending())};
                let binding=current_keypackage_trust_binding(state,&account.principal_id,&device_id).await?;
                let Some(original)=binding.device_authorize_event_id else {return json_ok(pending())};
                let method=arkret_wire::DidUrl::new(format!("{}#{}",principal.projection.did,device_id)).map_err(|error| AppError::internal(error.to_string()))?;
                MlsJoinSigner{actor_id:actor,endpoint:MlsWelcomeRecipientEndpoint::Device{device_id:arkret_wire::DeviceId::new(device_id).map_err(|error| AppError::internal(error.to_string()))?},
                    authorization_event_ref:arkret_wire::EventId::new(original).map_err(|error| AppError::internal(error.to_string()))?,verification_method:method}
            }
            ClaimReader::Agent{agent_id,verification_method,authorize_event_id}=>{
                if actor.signing_principal_id().as_str()!=agent_id{return json_ok(pending())}
                let method=arkret_wire::DidUrl::new(verification_method).map_err(|error| AppError::internal(error.to_string()))?;
                MlsJoinSigner{actor_id:actor, endpoint:MlsWelcomeRecipientEndpoint::AgentRuntime{verification_method:method.clone()},
                    authorization_event_ref:arkret_wire::EventId::new(authorize_event_id).map_err(|error| AppError::internal(error.to_string()))?,verification_method:method}
            }
        };
        (owner,session.expires_at,None)
    };
    let key = state.notary_signing_key();
    let method = state
        .service_verification_method("notary-key")
        .map_err(|error| AppError::internal(error.to_string()))?;
    let result: KeyPackageDisposalResponseBody = state
        .persistence()
        .keypackage_disposal(coland_storage::KeyPackageDisposalRead {
            reference: &request.keypackage_ref,
            owner: &owner,
            issuer: &state.service_core_id(),
            method: &method,
            expires_at,
            native: native.as_ref(),
            sign: &move |bytes| key.sign(bytes).to_bytes(),
        })
        .await
        .map_err(|e| AppError::internal(e.to_string()))?;
    json_ok(serde_json::to_value(result).map_err(|e| AppError::internal(e.to_string()))?)
}
