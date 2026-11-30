//! G's non-consuming observation for a single H allocation.
use arkret_models_crypto::{KeyPackagesClaimRequestBody, PeerKeyPackageRequesterAuthorization};
use arkret_wire::{EventKind, MlsGroupValue};
use chrono::{DateTime,Utc};
use coland_storage::{CurrentRealmAuthority, PersistenceError, PersistenceResult,VerifiedJoinProofs};
use diesel::{sql_query,sql_types::{Binary,Jsonb,Text}};
use diesel_async::AsyncPgConnection;
use horme::RunQueryDsl;

#[derive(diesel::QueryableByName)]
struct Group {
    #[diesel(sql_type=Jsonb)] value: serde_json::Value,
    #[diesel(sql_type=Binary)] public_state: Vec<u8>,
}

fn denied() -> PersistenceError { PersistenceError::Conflict("claim_failed".into()) }

pub(crate) async fn window(
    conn: &mut AsyncPgConnection, claim: &KeyPackagesClaimRequestBody, authority: &CurrentRealmAuthority,
    verified: Option<&VerifiedJoinProofs>,
) -> PersistenceResult<(DateTime<Utc>,DateTime<Utc>)> {
    let evidence = claim.first_join_evidence.as_ref().ok_or_else(denied)?;
    evidence.validate_binding(claim).map_err(|_|denied())?;
    let r = &evidence.reservation;
    let event = &evidence.event;
    if authority.realm_id != r.realm_id || authority.generation != r.governance_generation {return Err(denied());}
    crate::member_state_admission::require_ordinary_member(conn,&r.realm_id,&r.target.actor_id).await?;
    let started = arkret_canonical::normalize_timestamp_canonical(Utc::now());
    crate::unit_of_work::check_invitation_policy(conn,event,authority,started,verified).await?;
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn,&r.realm_id).await?;
    if crate::member_state_admission::locked_membership(conn,&r.realm_id,&r.committer.actor_id).await? != "join" {
        return Err(denied());
    }
    let scope = crate::mls_group_current_states::scope_key(&r.effective_scope)?;
    let departure = sql_query("SELECT EXISTS (SELECT 1 FROM mls_membership_departures WHERE scope_key=$1 AND member_id=$2) AS present")
        .bind::<Text, _>(&scope)
        .bind::<Text, _>(r.target.actor_id.to_string())
        .get_result::<crate::member_state_admission::PresentRow>(&mut *conn)
        .await.map_err(PersistenceError::database)?;
    if departure.present { return Err(denied()); }
    let group = sql_query("SELECT g.value, g.public_state FROM mls_group_current_states g JOIN realm_commits c ON c.commit_id=g.current_commit_id AND c.realm_id=g.realm_id AND c.stream_position=g.current_stream_position JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' WHERE g.scope_key=$1 AND c.stream_ref=$2 FOR SHARE OF g")
        .bind::<Text,_>(&scope)
        .bind::<Jsonb,_>(serde_json::to_value(&r.effective_scope).map_err(PersistenceError::database)?)
        .get_result::<Group>(&mut *conn).await.map_err(PersistenceError::database)?;
    let value: MlsGroupValue = serde_json::from_value(group.value).map_err(PersistenceError::database)?;
    if value.effective_scope != r.effective_scope || value.epoch != r.previous_epoch || value.current_mls_commit_event_ref != r.base_group_state_ref
        || value.cipher_suite != r.cipher_suite || value.current_key_access_revision != r.key_access_revision {return Err(denied());}
    let PeerKeyPackageRequesterAuthorization::Device{verification_method,signature,..}=&claim.requester_authorization else {return Err(denied())};
    let transcript = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(&claim.unsigned_request(),&claim.service_binding,&claim.requester_authorization).map_err(|_|denied())?;
    let leaves = arkret_mls::MlsPublicGroupTracker::restore(&group.public_state,r.mls_group_id.as_str(),r.previous_epoch).and_then(|group|group.leaves()).map_err(|_|denied())?;
    let has_committer = leaves.iter().filter(|leaf| leaf.actor_id==r.committer.actor_id).any(|leaf| {
        let Some(key) = arkret_canonical::base64url_decode(leaf.signature_key.as_str()).ok().and_then(|v| <[u8;32]>::try_from(v).ok()) else {return false};
        arkret_signatures::keypackages::verify_keypackage_signing_input(&key, verification_method.as_str(),&transcript,signature).is_ok()
    });
    if !has_committer {return Err(denied());}
    let limit = match event.kind {
        EventKind::RealmInviteLinkAccept => crate::realm_invite_links::check_accept(conn,event,started).await?.2,
        EventKind::InviteAccept => {
            let payload = serde_json::from_value(serde_json::to_value(&event.payload).map_err(PersistenceError::database)?).map_err(PersistenceError::database)?;
            crate::invite_current_states::check_accept(conn,event,&payload,started).await?
        }
        EventKind::MemberState if event.actor_id==r.target.actor_id => {
            let rule = crate::member_state_admission::realm_current_value(conn,&r.realm_id,"realm_join_rule").await?;
            if !matches!(rule.as_ref().and_then(serde_json::Value::as_str), Some("public"|"restricted"))
                || crate::member_state_admission::locked_membership(conn,&r.realm_id,&r.target.actor_id).await? != "leave" {return Err(denied());}
            r.expires_at
        }
        _ => return Err(denied()),
    };
    let checked = arkret_canonical::normalize_timestamp_canonical(Utc::now());
    let expires = (checked + chrono::Duration::seconds(30)).min(limit).min(claim.expires_at).min(r.expires_at);
    if checked < r.issued_at || checked >= expires { return Err(denied()); }
    Ok((checked, expires))
}
