//! Scope-bound native KeyPackages use the real Account/PCR and business cut.
use arkret_models_kernel::governance::operation_wire::{
    AppletPolicyOperation, PolicyResourceKind, PolicyResourceSelector,
};
use arkret_wire::{PolicyEffect, ScopeRef};
use coland_storage::{
    AppletManagedDeviceScopeGuard, MlsKeyPackageRow, PersistenceError, PersistenceResult,
};
use diesel::sql_types::{BigInt, Jsonb, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::{Value, json};

fn denied(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("capability_denied: {detail}"))
}
#[derive(QueryableByName)]
struct Row {
    #[diesel(sql_type=Jsonb)]
    value: Value,
}

async fn require_current(
    conn: &mut AsyncPgConnection,
    record: &MlsKeyPackageRow,
    guard: &AppletManagedDeviceScopeGuard,
    expires_at: arkret_canonical::Timestamp,
    publication: Option<&arkret_models_crypto::KeyPackagesUploadRequestBody>,
) -> PersistenceResult<()> {
    if record.effective_scope.as_ref() != Some(&guard.effective_scope)
        || record.owner_actor_id != guard.authority.actor_id
        || record.actor_id
            != guard
                .authority
                .actor_id
                .require_signing_principal_id()?
                .as_str()
        || record.device_id.as_deref() != Some(guard.authority.device_id.as_str())
        || record.device_authorize_event_id.as_deref()
            != Some(guard.authority.authorization_ref.event_id.as_str())
        || record.agent_key_authorize_event_id.is_some()
        || record.endpoint_verification_method.is_some()
        || !matches!(guard.effective_scope, ScopeRef::Realm { .. })
    {
        return Err(denied(
            "KeyPackage differs from its original Account Device and exact scope",
        ));
    }
    let mut realms = vec![
        guard.authority.realm_id.clone(),
        guard
            .effective_scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .clone(),
    ];
    realms.sort();
    realms.dedup();
    for realm in realms {
        crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &realm).await?;
        let owner = sql_query(
            "SELECT to_jsonb(service_id) AS value FROM realm_authorities WHERE realm_id=$1",
        )
        .bind::<Text, _>(realm.as_str())
        .get_result::<Row>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if owner.value.as_str() != Some(guard.authority.governance_service_id.as_str()) {
            return Err(PersistenceError::Conflict(
                "temporarily_unavailable: native KeyPackage current cut is not local".into(),
            ));
        }
    }
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    if at >= expires_at {
        return Err(denied("KeyPackage request authority expired"));
    }
    let current = crate::realm_actor_device_authority::current_in_connection(
        conn,
        &record.owner_actor_id,
        &guard.authority.device_id,
        at,
    )
    .await
    .map_err(crate::PgTransactionError::into_persistence)?
    .ok_or_else(|| denied("KeyPackage Device is unavailable"))?;
    if current != guard.authority {
        return Err(denied("KeyPackage Device authorization instance changed"));
    }
    let (registration, installation) = crate::boxed_future(|| {
        crate::applet_device_admission::installation_for_keypackage_publication(
            conn,
            &current,
            &guard.effective_scope,
            &guard.service_did_document,
            at,
            true,
        )
    })
    .await?;
    crate::boxed_future(|| {
        crate::applet_e2ee::require_current_consent(
            conn,
            &registration,
            &installation,
            &guard.effective_scope,
            at,
        )
    })
    .await?;

    let scope = &guard.effective_scope;
    let actor = record.owner_actor_id.clone();
    let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(
        conn,
        scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &actor,
    )
    .await?;
    cut.require_open_business_mutation()?;
    if !cut.actor_is_joined() {
        return Err(denied("KeyPackage owner is not joined to its target Realm"));
    }
    let policies =
        crate::policy_current_states::read_scoped_applet_management_policies_in_connection(
            conn,
            scope
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
        )
        .await?;
    let mut resources = vec![PolicyResourceSelector {
        kind: PolicyResourceKind::Realm,
        realm_id: scope.realm_id().cloned(),
        resource_ref: scope.realm_id().map(ToString::to_string),
    }];
    if let Some(strand) = publication.and_then(|body| body.strand_id.as_ref()) {
        resources.push(PolicyResourceSelector {
            kind: PolicyResourceKind::Strand,
            realm_id: Some(
                scope
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
                    .clone(),
            ),
            resource_ref: Some(strand.to_string()),
        });
    }
    let decision = arkret_policy::applet_management::select_applet_management(
        Some(&policies),
        &arkret_policy::applet_management::AppletManagementContext {
            device_control: Some(
                arkret_wire::ServiceOperationId::SelfKeysKeypackagesCommandUploadV1,
            ),
            realm_id: scope
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
            requester_actor_id: &actor,
            applet_id: &registration.applet_id,
            service_id: &registration.service_id,
            effective_scope: scope,
            managed_actor_id: Some(&actor),
            operation: AppletPolicyOperation::Execute,
            content_action: None,
            resources: Some(&resources),
            at,
        },
    )
    .map_err(PersistenceError::database)?;
    if decision.effect != PolicyEffect::Allow {
        return Err(denied(
            "current Applet Policy rejects KeyPackage publication",
        ));
    }
    let leaf = arkret_mls::author_leaf_from_key_package_bytes(&record.key_package_bytes, 0)
        .map_err(denied)?;
    let expected = arkret_models_crypto::mls_basic_credential_identity(&actor).map_err(denied)?;
    if !matches!(leaf.credential,arkret_mls::AuthorLeafCredential::Basic {identity} if identity==expected)
        || leaf.signature_key.as_slice() != current.public_key.as_slice()
        || arkret_canonical::sha256_digest(&record.key_package_bytes) != record.keypackage_digest
        || record.keypackage_ref != record.keypackage_digest
        || arkret_canonical::canonical_sha256(&record.capabilities).map_err(denied)?
            != record.capabilities_digest
    {
        return Err(denied(
            "KeyPackage leaf or original digest differs from its real Account Device",
        ));
    }
    arkret_mls::validate_keypackage_capability_binding(
        &record.key_package_bytes,
        &record.capabilities,
    )
    .map_err(denied)?;
    if at.as_second() < record.lifetime_not_before
        || at.as_second() >= record.lifetime_not_after
        || arkret_canonical::Timestamp::now() >= expires_at
        || arkret_canonical::Timestamp::now() >= current.expires_at
    {
        return Err(denied("KeyPackage publication window expired"));
    }
    Ok(())
}

// A claim returns existing group material and retains its accepted group gate.
// Publication only creates a public, scope-bound package and may precede genesis.
pub(crate) async fn require_native(
    conn: &mut AsyncPgConnection,
    record: &MlsKeyPackageRow,
    guard: &AppletManagedDeviceScopeGuard,
    expires_at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    crate::mls_keypackage_claim_admission::require_target(conn, record, guard, expires_at).await
}

pub(crate) async fn require_native_publication(
    conn: &mut AsyncPgConnection,
    record: &MlsKeyPackageRow,
    guard: &AppletManagedDeviceScopeGuard,
    expires_at: arkret_canonical::Timestamp,
    body: &arkret_models_crypto::KeyPackagesUploadRequestBody,
) -> PersistenceResult<()> {
    body.validate_shape().map_err(denied)?;
    if body.actor_id != record.owner_actor_id.clone()
        || body.device_id.as_ref().map(|value| value.as_str()) != record.device_id.as_deref()
        || body.agent_verification_method.is_some()
        || body.agent_key_authorize_event_id.is_some()
        || body
            .expires_at
            .is_some_and(|end| arkret_canonical::Timestamp::now() >= end)
    {
        return Err(denied(
            "publication differs from its signed owner or request window",
        ));
    }
    let entry = body
        .keypackages
        .iter()
        .find(|entry| entry.keypackage_id == record.id)
        .ok_or_else(|| denied("publication is absent from the original signed batch"))?;
    if entry.keypackage_ref != record.keypackage_ref
        || arkret_canonical::base64url_decode(entry.keypackage.as_bytes()).map_err(denied)?
            != record.key_package_bytes
        || entry.capabilities != record.capabilities
        || entry.created_at.as_second() != record.created_at
        || entry.created_at.as_second() != record.lifetime_not_before
        || entry.expires_at.as_second() != record.lifetime_not_after
        || entry.last_resort.unwrap_or(false) != record.last_resort
    {
        return Err(denied("publication differs from the original signed entry"));
    }
    if !body.endpoint_auth_bundles.is_empty()
        || arkret_mls::endpoint_bundle_id_from_key_package_bytes(&record.key_package_bytes)
            .map_err(denied)?
            .is_some()
    {
        return Err(denied("managed publication cannot carry a user bundle"));
    }
    // require_current checks both original RFC 9420 signatures, the
    // credential and the active managed Device under the publication lock.
    require_current(conn, record, guard, expires_at, Some(body)).await?;
    if body.mls_group_id.is_none() && body.strand_id.is_none() {
        return Err(denied("publication has no original signed resource target"));
    }
    if let Some(group) = &body.mls_group_id
        && *group
            != guard
                .effective_scope
                .canonical_mls_group_id()
                .map_err(denied)?
    {
        return Err(denied(
            "signed group differs from the actual publication scope",
        ));
    }
    if let Some(strand) = &body.strand_id {
        let actual = crate::strand_current_states::locked_active_strand_scope(
            conn,
            guard
                .effective_scope
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
            strand,
        )
        .await
        .map_err(|error| match error {
            PersistenceError::Conflict(_) => denied("signed Strand is unavailable at this scope"),
            other => other,
        })?;
        if actual != guard.effective_scope {
            return Err(denied(
                "signed Strand differs from the actual publication scope",
            ));
        }
    }
    let at = arkret_canonical::Timestamp::now();
    if at >= expires_at
        || at >= guard.authority.expires_at
        || at.as_second() >= record.lifetime_not_after
        || body.expires_at.is_some_and(|end| at >= end)
    {
        return Err(denied("original publication request expired"));
    }
    Ok(())
}

pub(crate) async fn require_existing_group(
    conn: &mut AsyncPgConnection,
    scope: &ScopeRef,
) -> PersistenceResult<()> {
    let group = crate::mls_group_current_states::locked_group(
        conn,
        &crate::mls_group_current_states::scope_key(scope)?,
    )
    .await?
    .ok_or_else(|| denied("KeyPackage target has no accepted MLS group"))?;
    if group.value.effective_scope != *scope {
        return Err(denied(
            "KeyPackage target group differs from its real scope",
        ));
    }
    // Membership can advance the typed current revision without replacing
    // the accepted MLS head. Verify both writers at their actual positions.
    let original = sql_query("SELECT e.envelope AS value FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk JOIN stream_commits revision ON revision.realm_id=c.realm_id AND revision.stream_ref=c.stream_ref JOIN canonical_events writer ON writer.pk=revision.event_pk WHERE e.state='committed' AND e.kind IN ('ak.mls.genesis','ak.mls.commit') AND e.envelope->>'event_id'=$1 AND revision.commit_id=$2 AND revision.stream_position=$3 AND c.stream_position<=revision.stream_position AND c.realm_id=$4 AND e.envelope->'scope_ref'=$5 AND writer.state='committed' AND writer.kind IN ('ak.mls.genesis','ak.mls.commit','ak.member.state','ak.invite.accept','ak.realm_invite_link.accept') AND writer.envelope->'scope_ref'=$5")
        .bind::<Text,_>(group.value.current_mls_commit_event_ref.as_str()).bind::<Text,_>(group.current_commit_id.as_str())
        .bind::<BigInt,_>(i64::try_from(group.current_stream_position).map_err(PersistenceError::database)?)
        .bind::<Text,_>(scope.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Jsonb,_>(json!(scope))
        .get_result::<Row>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if original.is_none() {
        return Err(PersistenceError::Conflict(
            "temporarily_unavailable: native KeyPackage group original is unavailable".into(),
        ));
    }
    Ok(())
}
