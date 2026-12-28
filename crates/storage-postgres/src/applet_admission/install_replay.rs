//! The HTTP preflight and the committing transaction use the same precedence.
//! Only an exact, authorized replay can write here, and only its new key slot.
use arkret_models_applet::{
    AppletInstallRequestBody, AppletInstallResponseBody, AppletRegistrationPayload,
};

use super::*;

const OP: arkret_wire::ServiceOperationId =
    arkret_wire::ServiceOperationId::SelfAppletCommandInstallV1;

pub(crate) async fn preflight(
    conn: &mut AsyncPgConnection,
    request: &AppletInstallRequestBody,
    key: &str,
) -> PersistenceResult<Option<AppletAuthoringUnitOutcome>> {
    lock_slot(conn, request, key).await?;
    let realm = request
        .authoring_request_basis
        .effective_scope
        .require_realm_id()
        .map_err(rejected)?;
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &realm).await?;
    decide(conn, request, key).await
}

pub(super) async fn lock_slot(
    conn: &mut AsyncPgConnection,
    request: &AppletInstallRequestBody,
    key: &str,
) -> PersistenceResult<()> {
    let basis = &request.authoring_request_basis;
    // A reused key must conflict even if it selects another Applet or Realm.
    for lock in [
        arkret_canonical::canonical_json_string(&(&basis.install_actor_id, OP.endpoint_id(), key))
            .map_err(rejected)?,
        format!("applet:{}:{}", basis.applet_id, basis.target_station_id),
    ] {
        sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
            .bind::<Text, _>(lock)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
    }
    Ok(())
}

fn duplicate() -> PersistenceError {
    PersistenceError::Conflict(
        "duplicate_conflict: install key already bound to another request".into(),
    )
}
fn unavailable() -> PersistenceError {
    PersistenceError::Conflict("revision_unavailable: install authority unavailable".into())
}
fn mismatch() -> PersistenceError {
    PersistenceError::Conflict("commit_revision_mismatch: registration revision changed".into())
}

#[derive(QueryableByName)]
struct Original {
    #[diesel(sql_type=Jsonb)]
    request_body: Value,
    #[diesel(sql_type=Jsonb)]
    response_body: Value,
    #[diesel(sql_type=Jsonb)]
    committed_event_refs: Value,
    #[diesel(sql_type=Timestamptz)]
    expires_at: arkret_canonical::Timestamp,
}
#[derive(QueryableByName)]
struct Current {
    #[diesel(sql_type=Text)]
    current_commit_id: String,
    #[diesel(sql_type=diesel::sql_types::Bool)]
    same_instance: bool,
}

pub(super) fn require_admin(
    cut: &crate::realm_authorization_cut::RealmAuthorizationCut,
    realm: &arkret_wire::RealmId,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    // Match the HTTP authorization evaluator under the Realm lock. Owner
    // fallback cannot override a deny, quarantine or required review.
    use coland_storage::GrantEvaluation;
    let target = arkret_wire::WireResourceSelector::realm(realm.clone());
    let facts = coland_storage::OperationFacts::default();
    let evaluation = cut.evaluate(
        &[arkret_wire::CapabilityActionId::REALM_ADMIN],
        &target,
        &facts,
        at,
    );
    let allowed = match &evaluation {
        GrantEvaluation::Denied
        | GrantEvaluation::Quarantined
        | GrantEvaluation::RequiresReview => false,
        GrantEvaluation::Allowed(_) => {
            cut.actor_is_root_controller() || !evaluation.unreserved().is_empty()
        }
        GrantEvaluation::Unnamed | GrantEvaluation::Unsatisfied => cut.actor_is_root_controller(),
    };
    if allowed {
        Ok(())
    } else {
        Err(PersistenceError::Conflict(
            "capability_denied: applet_registration_unauthorized".into(),
        ))
    }
}

pub(super) async fn decide(
    conn: &mut AsyncPgConnection,
    request: &AppletInstallRequestBody,
    key: &str,
) -> PersistenceResult<Option<AppletAuthoringUnitOutcome>> {
    let basis = &request.authoring_request_basis;
    let actor = &basis.install_actor_id;
    let actor_key = actor.canonical_key().map_err(rejected)?;
    let realm = basis.effective_scope.require_realm_id().map_err(rejected)?;
    let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(conn, &realm, actor)
        .await
        .map_err(|_| unavailable())?;
    cut.require_open_lifecycle(&basis.registration_event)?;
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    require_admin(&cut, &realm, now)?;
    let digest = arkret_canonical::canonical_sha256(request).map_err(rejected)?;
    let same = sql_query(
        "SELECT to_jsonb(request_hash) AS value FROM idempotency_keys
        WHERE actor_key=$1 AND operation=$2 AND idempotency_key=$3 AND expires_at>$4 FOR UPDATE",
    )
    .bind::<Text, _>(&actor_key)
    .bind::<Text, _>(OP.endpoint_id())
    .bind::<Text, _>(key)
    .bind::<Timestamptz, _>(now)
    .get_result::<JsonRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    if same
        .as_ref()
        .is_some_and(|row| row.value.as_str() != Some(digest.as_str()))
    {
        return Err(duplicate());
    }
    // Match the retained slot to the one immutable authoring unit, never to the
    // latest installation JSON. An alias cannot extend the original deadline.
    let original=sql_query("SELECT u.request_body,u.response_body,u.committed_event_refs,k.expires_at
        FROM applet_authoring_units u JOIN idempotency_keys k
        ON k.actor_key=u.actor_key AND k.operation=u.operation AND k.request_hash=u.canonical_request_hash
        AND k.idempotency_key=COALESCE($4,u.idempotency_key)
        WHERE u.actor_key=$1 AND u.operation=$2 AND u.canonical_request_hash=$3
          AND k.expires_at>$5 AND k.response_status=200 AND k.response_body=u.response_body FOR SHARE OF u,k")
        .bind::<Text,_>(&actor_key).bind::<Text,_>(OP.endpoint_id()).bind::<Text,_>(&digest)
        .bind::<diesel::sql_types::Nullable<Text>,_>(same.as_ref().map(|_|key))
        .bind::<Timestamptz,_>(now)
        .get_result::<Original>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if same.is_some() && original.is_none() {
        return Err(unavailable());
    }
    // Same-key recovery never consults live installation state. Otherwise
    // acquire K before identity or installation locks, including alias replay.
    let current = if same.is_some() {
        None
    } else {
        sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
            .bind::<Text, _>(basis.applet_id.as_str())
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
        sql_query("SELECT r.current_commit_id,EXISTS(
        SELECT FROM applet_registration_instances a WHERE a.realm_id=r.realm_id AND a.applet_id=r.applet_id
        AND a.registration_event_ref=$4 AND a.instance_event_ref=r.instance_event_ref) AS same_instance
        FROM applet_registration_current_states r WHERE realm_id=$1 AND applet_id=$2 AND service_id=$3 FOR UPDATE")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(basis.applet_id.as_str()).bind::<Text,_>(basis.service_id.as_str())
        .bind::<Text,_>(basis.registration_event.event_id.as_str())
        .get_result::<Current>(&mut *conn).await.optional().map_err(PersistenceError::database)?
    };
    if let Some(original) = original {
        if original.request_body != serde_json::to_value(request).map_err(rejected)? {
            return Err(duplicate());
        }
        let receipt: AppletInstallResponseBody = decode(original.response_body.clone())?;
        receipt
            .validate_for_request(request)
            .map_err(|_| unavailable())?;
        let outcome = AppletAuthoringUnitOutcome {
            response_body: original.response_body,
            committed_event_refs: decode(original.committed_event_refs)?,
            replayed: true,
        };
        if same.is_some() {
            return Ok(Some(outcome));
        }
        if current.as_ref().is_some_and(|c| c.same_instance) {
            let (identity, installation) = crate::applet_current_states::lock_installation_records(
                conn,
                &basis.applet_id,
                &basis.service_id,
                &basis.effective_scope,
                &basis.target_station_id,
            )
            .await?;
            if instance_live(
                identity.as_ref(),
                installation.as_ref(),
                &receipt.install_handle,
            ) {
                bind_slot(
                    conn,
                    &coland_storage::IdempotencyRecord {
                        authenticated_actor: actor.clone(),
                        operation: OP.endpoint_id().into(),
                        idempotency_key: key.into(),
                        request_hash: digest,
                        response_status: 200,
                        response_body: outcome.response_body.clone(),
                        created_at: now,
                        expires_at: original.expires_at,
                    },
                )
                .await?;
                return Ok(Some(outcome));
            }
        }
    }
    let payload: AppletRegistrationPayload = serde_json::from_value(
        serde_json::to_value(&basis.registration_event.payload).map_err(rejected)?,
    )
    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    if payload.applet_id != basis.applet_id || payload.service_id != basis.service_id {
        return Err(PersistenceError::SchemaViolation(
            "wrong registration selector".into(),
        ));
    }
    if payload.expected_commit_id.as_ref().map(|id| id.as_str())
        != current.as_ref().map(|row| row.current_commit_id.as_str())
    {
        return Err(mismatch());
    }
    Ok(None)
}

fn instance_live(identity: Option<&Value>, installation: Option<&Value>, handle: &str) -> bool {
    identity.is_some_and(|row| row.get("globally_fenced_at").is_none_or(Value::is_null))
        && installation.is_some_and(|row| {
            row["status"] == "installed"
                && row.get("revoked_at").is_none_or(Value::is_null)
                && row["install_handle"].as_str() == Some(handle)
        })
}

pub(super) async fn bind_slot(
    conn: &mut AsyncPgConnection,
    slot: &coland_storage::IdempotencyRecord,
) -> PersistenceResult<()> {
    sql_query("DELETE FROM idempotency_keys WHERE actor_key=$1 AND operation=$2 AND idempotency_key=$3 AND expires_at<=$4")
        .bind::<Text,_>(crate::idempotency::actor_key(&slot.authenticated_actor)?)
        .bind::<Text,_>(OP.endpoint_id()).bind::<Text,_>(&slot.idempotency_key).bind::<Timestamptz,_>(slot.created_at)
        .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    crate::idempotency::record_idempotency_in_connection(conn, slot).await?;
    if !crate::idempotency::preparation_record(conn, slot)
        .await?
        .is_some_and(|row| {
            row.request_hash == slot.request_hash
                && row.response_body == slot.response_body
                && row.response_status == 200
                && row.authenticated_actor == slot.authenticated_actor
        })
    {
        return Err(duplicate());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cross_key_replays_require_the_same_live_installation() {
        let id = serde_json::json!({});
        let mut row = serde_json::json!({"install_handle":"original","status":"installed"});
        assert!(instance_live(Some(&id), Some(&row), "original"));
        assert!(!instance_live(None, Some(&row), "original"));
        assert!(!instance_live(Some(&id), None, "original"));
        assert!(!instance_live(Some(&id), Some(&row), "replacement"));
        assert!(!instance_live(
            Some(&serde_json::json!({"globally_fenced_at":1})),
            Some(&row),
            "original"
        ));
        row["revoked_at"] = serde_json::json!(1);
        assert!(!instance_live(Some(&id), Some(&row), "original"));
        row["revoked_at"] = Value::Null;
        row["status"] = serde_json::json!("revoked");
        assert!(!instance_live(Some(&id), Some(&row), "original"));
    }
}
