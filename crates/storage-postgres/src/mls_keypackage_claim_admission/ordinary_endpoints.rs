//! Ordinary local endpoints share the same authority cut as recovery/pairing.

use arkret_models_crypto::{
    KeyPackagesClaimResponseBody, PeerKeyPackageClaimPurpose, PeerKeyPackageRequesterAuthorization,
};
use arkret_models_kernel::events_payloads::realm::RealmPurpose;
use arkret_wire::DidCoreId;
use coland_storage::{PeerKeyPackageClaimAttempt, PersistenceError, PersistenceResult};
use diesel::sql_types::Text;
use diesel::{QueryableByName, sql_query};
use horme::{OptionalExtension as _, RunQueryDsl as _};

use crate::AsyncPgConnection;

/// Called before touching the KeyPackage row and again before finalization.
/// Recovery and endpoint supersession own the same PCR authority locks, so
/// neither can pass between the final current check and the allocation CAS.
pub(super) async fn require_current(
    conn: &mut AsyncPgConnection,
    attempt: &PeerKeyPackageClaimAttempt<'_>,
) -> PersistenceResult<()> {
    let admission = attempt
        .admission
        .as_ref()
        .ok_or_else(|| super::denied("new claim has no original command"))?;
    let request = &admission.request;
    #[derive(QueryableByName)]
    struct Station {
        #[diesel(sql_type = Text)]
        station_id: DidCoreId,
    }
    let station = sql_query("SELECT station_id FROM device_inventory_station WHERE singleton")
        .get_result::<Station>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .ok_or_else(|| super::denied("claim has no native local Station"))?
        .station_id;
    if request.service_binding.destination_id != station {
        return Err(super::denied(
            "claim destination is not this native Station",
        ));
    }
    if request.target_actor_id.is_some()
        || (request.requester_actor_id.is_some() && request.service_binding.source_id == station)
    {
        return Err(super::denied(
            "local Realm endpoint claim requires its native managed scope guard",
        ));
    }
    require_allocation_basis(conn, admission).await?;
    let outcome: KeyPackagesClaimResponseBody = serde_json::from_value(
        attempt
            .ledger
            .outcome
            .clone()
            .ok_or_else(|| super::denied("claim outcome is absent"))?,
    )
    .map_err(super::denied)?;
    let counterparts = crate::boxed_future(|| {
        crate::mls_keypackage_claim_endpoints::prepare(conn, &outcome, Some(request), &station, &[])
    })
    .await?;
    if counterparts.is_empty() {
        return Err(super::denied("claim has no native local endpoint"));
    }
    let mut realms = counterparts
        .iter()
        .map(|endpoint| endpoint.realm().clone())
        .collect::<Vec<_>>();
    realms.sort();
    realms.dedup();
    for realm in realms {
        crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &realm).await?;
        crate::realm_management_archive::require_unfrozen(conn, &realm).await?;
        let authority = crate::authority_commit::locked_authority(conn, &realm)
            .await
            .map_err(crate::PgTransactionError::into_persistence)?
            .ok_or_else(|| super::denied("claim endpoint PCR authority is absent"))?;
        if authority.service_id != station {
            return Err(super::denied("claim endpoint PCR is not governed here"));
        }
    }
    for endpoint in &counterparts {
        crate::boxed_future(|| endpoint.require_current(conn)).await?;
    }
    if super::personal_claim(conn, request).await? == Some(false) {
        return Err(super::denied(
            "personal group or Agent enrollment changed before allocation",
        ));
    }
    if request.service_binding.source_id == station {
        crate::mls_keypackage_claim_endpoints::require_local_requester_signature(conn, request)
            .await?;
    }
    if arkret_canonical::Timestamp::now() >= request.expires_at {
        return Err(super::denied("claim command expired before allocation"));
    }
    Ok(())
}

async fn require_allocation_basis(
    conn: &mut AsyncPgConnection,
    admission: &coland_storage::MlsKeyPackageClaimAdmission,
) -> PersistenceResult<()> {
    let request = &admission.request;
    // The generic membership check does not authorize an ordinary Human
    // allocation. Only an independently established Realm profile can use
    // its own contract instead of the winning join grant or leaf grant.
    if request.sidecar_device_allocation.is_some() {
        if admission.post_join.is_some()
            || admission.mimi_room_uri.is_some()
            || crate::sidecar_authority_cut::private_id(conn, &request.intended_scope)
                .await?
                .is_none()
        {
            return Err(super::denied("not a local Sidecar device claim"));
        }
        // require_current revalidates the complete private cut after locking
        // both PCR endpoints. No ordinary membership grant is applicable.
        return Ok(());
    }
    if request.claim_purpose == PeerKeyPackageClaimPurpose::RealmMembership
        && matches!(request.intended_scope, arkret_wire::ScopeRef::Realm { .. })
        && matches!(
            request.requester_authorization,
            PeerKeyPackageRequesterAuthorization::Device { .. }
        )
        && request.requester_account_id.is_some()
        && request.target_account_id.is_some()
        && admission.post_join.is_none()
    {
        match crate::account_stream_scan::realm_purpose(
            conn,
            request
                .intended_scope
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
        )
        .await?
        {
            Some(RealmPurpose::Sidecar) => {
                return Err(super::denied(
                    "Sidecar keys cannot be allocated by an ordinary peer",
                ));
            }
            Some(RealmPurpose::Collaboration) => {
                return Err(super::denied(
                    "ordinary Human allocation requires the winning grant or a leaf authorization",
                ));
            }
            None => return Err(super::denied("no verified Realm profile for allocation")),
            Some(
                RealmPurpose::PrincipalControl
                | RealmPurpose::AgentControl
                | RealmPurpose::DirectConversation,
            ) => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use coland_storage::MlsKeyPackageClaimAdmission;

    use super::*;

    #[tokio::test]
    async fn ordinary_membership_cannot_replace_private_allocation_authority() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../../arkret/spec/v1/artifacts/fixtures/keypackage-lifecycle-fixture.json"
        ))
        .unwrap();
        let request = vectors["schema_validation_cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| {
                case["case_id"] == "local_and_remote_claim_share_closed_authorization_carrier"
            })
            .unwrap()["instance"]
            .clone();
        let admission = MlsKeyPackageClaimAdmission {
            request: serde_json::from_value(request).unwrap(),
            post_join: None,
            sign_claim: Arc::new(|_| panic!("an eligibility check must not sign")),
            requester: None,
            mimi_room_uri: None,
            claim_issuer_resolution: None,
        };
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let mut conn = pool.get().await.unwrap();
        assert!(
            require_allocation_basis(&mut conn, &admission)
                .await
                .is_err()
        );
        for (purpose, eligible_for_native_checks) in
            [("collaboration", false), ("principal_control", true)]
        {
            sql_query("INSERT INTO realm_bootstrap_current_states
                (realm_id,state_family,current_commit_id,current_stream_position,value,updated_at)
                VALUES ($1,'realm_genesis','test-genesis',0,jsonb_build_object('purpose',$2::text),now())
                ON CONFLICT (realm_id,state_family) DO UPDATE SET value=EXCLUDED.value")
                .bind::<Text,_>(admission.request.intended_scope.require_realm_id().unwrap().as_str())
                .bind::<Text,_>(purpose).execute(&mut *conn).await.unwrap();
            assert_eq!(
                require_allocation_basis(&mut conn, &admission)
                    .await
                    .is_ok(),
                eligible_for_native_checks,
                "{purpose}",
            );
        }
    }
}
