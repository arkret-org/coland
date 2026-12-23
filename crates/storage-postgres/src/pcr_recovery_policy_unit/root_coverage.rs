//! A normal recipient rotation cannot strand Human roots from their first PUT.
//! Explicitly disabling recovery remains the separate policy-revocation path.

use arkret_models_crypto::{RecoveryMethod, RecoveryPolicy};
use coland_storage::PersistenceError;
use diesel::sql_query;
use diesel::sql_types::{Jsonb, Text};
use horme::RunQueryDsl as _;

use crate::{AsyncPgConnection, PgTransactionError};

#[derive(diesel::QueryableByName)]
struct Root {
    #[diesel(sql_type=Text)]
    root_ref: String,
    #[diesel(sql_type=Jsonb)]
    root_context: serde_json::Value,
}

#[derive(diesel::QueryableByName)]
struct Candidate {
    #[diesel(sql_type=diesel::sql_types::Uuid)]
    id: uuid::Uuid,
}

fn invalid(reason: &str) -> PersistenceError {
    PersistenceError::Conflict(format!("failed_precondition: {reason}"))
}

fn check_schedule(policy: &RecoveryPolicy) -> Result<(), PersistenceError> {
    let start = policy
        .not_before
        .unwrap_or(policy.issued_at)
        .max(policy.issued_at);
    for method in &policy.methods {
        let RecoveryMethod::RecoveryUnlock { keys } = method else {
            continue;
        };
        let mut periods = keys.iter().filter_map(|entry| {
            let target = &entry.backup_hpke;
            let begin = entry.not_before.max(target.not_before).max(start);
            let end = entry.expires_at.min(target.expires_at);
            (entry.revoked_at.is_none() && target.revoked_at.is_none()
                && target.hpke_suites.contains(&arkret_models_crypto::RecoveryBackupHpkeSuite::X25519AeadChacha20Poly1305V1)
                && begin < end && policy.expires_at.is_none_or(|expiry| begin < expiry))
                .then_some((begin, end))
        }).collect::<Vec<_>>();
        periods.sort_unstable();
        let mut covered = None;
        for (begin, end) in periods {
            if covered.map_or(begin > start, |until| begin >= until) {
                return Err(invalid("recovery recipient schedule must overlap"));
            }
            covered = Some(end.max(covered.unwrap_or(end)));
        }
        if covered.is_none_or(|until| policy.expires_at.is_some_and(|expiry| until < expiry)) {
            return Err(invalid("recovery policy has an uncovered recipient window"));
        }
    }
    Ok(())
}

async fn verify_key_history(
    conn: &mut AsyncPgConnection,
    policy: &RecoveryPolicy,
) -> Result<(), PgTransactionError> {
    for method in &policy.methods {
        let RecoveryMethod::RecoveryUnlock { keys } = method else {
            continue;
        };
        for key in keys {
            let target = &key.backup_hpke;
            let conflict = sql_query(
                "SELECT p.id FROM recovery_policies p
                CROSS JOIN LATERAL jsonb_array_elements(p.raw_payload->'methods') m
                CROSS JOIN LATERAL jsonb_array_elements(m->'keys') k
                WHERE p.principal_id=$1 AND p.station_id=$2 AND m->>'kind'='recovery_unlock'
                  AND k#>>'{backup_hpke,key_agreement_ref}'=$3
                  AND k#>>'{backup_hpke,public_key_multibase}' IS DISTINCT FROM $4 LIMIT 1",
            )
            .bind::<Text, _>(policy.account_id.principal_id.as_str())
            .bind::<Text, _>(policy.account_id.station_id.as_str())
            .bind::<Text, _>(target.key_agreement_ref.as_str())
            .bind::<Text, _>(target.public_key_multibase.as_str())
            .get_results::<Candidate>(&mut *conn)
            .await?;
            if !conflict.is_empty() {
                return Err(invalid("recovery key agreement cannot be rebound").into());
            }
        }
    }
    Ok(())
}

/// Called after the accepted PCR/current-policy lock and before any Event is
/// queued. Agent custody joins this boundary with its own native role adapter;
/// this function deliberately qualifies only the Human subject's own roots.
pub(super) async fn require_human_coverage(
    conn: &mut AsyncPgConnection,
    policy: &RecoveryPolicy,
    previous: Option<&serde_json::Value>,
) -> Result<(), PgTransactionError> {
    check_schedule(policy)?;
    verify_key_history(conn, policy).await?;
    let at = arkret_canonical::Timestamp::now()
        .max(policy.issued_at)
        .max(policy.not_before.unwrap_or(policy.issued_at));
    let mut required = crate::key_backup_history::required_for_policy(policy, at)?;
    if required.is_empty() {
        return Ok(());
    }
    if let Some(raw) = previous {
        let old: RecoveryPolicy =
            serde_json::from_value(raw.clone()).map_err(PersistenceError::database)?;
        // Expansion starts the overlap window. The new key becomes eligible
        // for rewrap PUT only after this policy is accepted.
        if let Ok(old_keys) = crate::key_backup_history::required_for_policy(&old, at)
            && old_keys.is_subset(&required)
        {
            required = old_keys;
        }
    }
    if required.is_empty() {
        return Ok(());
    }
    let actor = arkret_wire::ActorId::account(policy.account_id.clone());
    crate::key_backup::lock_backup_series_in_connection(conn, &actor).await?;
    let roots = sql_query("SELECT DISTINCT item->>'root_ref' AS root_ref,item->'root_context' AS root_context FROM key_backup_identities i CROSS JOIN LATERAL jsonb_array_elements(i.content_index) item WHERE i.actor_id=$1 AND item->>'item_kind'='content_epoch_root' ORDER BY root_ref")
        .bind::<Text,_>(actor.to_string()).get_results::<Root>(&mut *conn).await?;
    if roots.is_empty() {
        return Ok(());
    }
    for root in roots {
        let selector = serde_json::json!([{"item_kind":"content_epoch_root","root_ref":root.root_ref,"root_context":root.root_context}]);
        let mut after = uuid::Uuid::nil();
        let mut outstanding = required.clone();
        loop {
            let page = sql_query("SELECT b.id FROM key_backups b JOIN key_backup_identities i USING(id) WHERE b.actor_id=$1 AND i.actor_id=b.actor_id AND i.deleted_at IS NULL AND b.id>$2 AND i.content_index @> $3 ORDER BY b.id LIMIT 64 FOR SHARE OF b,i")
                .bind::<Text,_>(actor.to_string()).bind::<diesel::sql_types::Uuid,_>(after).bind::<Jsonb,_>(&selector)
                .get_results::<Candidate>(&mut *conn).await?;
            let last = page.len() < 64;
            for candidate in page {
                after = candidate.id;
                let id = arkret_wire::BackupId::new(format!("ak:backup:{}", candidate.id))
                    .map_err(PersistenceError::database)?;
                let backup =
                    crate::content_root_packages::read_retained_envelope(conn, &id).await?;
                let Some(key) = backup.encryption.recipient_key_ref.as_deref() else {
                    continue;
                };
                if !outstanding.contains(key)
                    || backup.expires_at.is_some_and(|expiry| expiry <= at)
                {
                    continue;
                }
                if backup.backup_kind == arkret_models_crypto::BackupKind::SecretStorage {
                    let pointer = crate::key_backup_current_states::confirmed_key_backup_pointer_in_connection(conn, &policy.account_id).await?;
                    if pointer
                        .is_none_or(|p| p.secret_storage.series_id() != Some(&backup.series_id))
                    {
                        continue;
                    }
                }
                match crate::key_backup_history::recipient_for_policy(conn, &backup, policy).await {
                    Ok(_) => {
                        outstanding.remove(key);
                    }
                    Err(PersistenceError::Conflict(_)) => continue,
                    Err(error) => return Err(error.into()),
                }
                if outstanding.is_empty() {
                    break;
                }
            }
            if outstanding.is_empty() || last {
                break;
            }
        }
        if !outstanding.is_empty() {
            return Err(PersistenceError::Conflict("failed_precondition: recovery policy would strand a retained PCR content root; complete recipient rewrap coverage first".into()).into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheduled_recipients_overlap_and_expire_at_the_exact_cut() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../../arkret/spec/v1/artifacts/fixtures/key-backup-fixture.json"
        ))
        .unwrap();
        let mut raw = fixture["schema_validation_cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| {
                item["case_id"]
                    == "recovery_policy_recovery_unlock_distinct_signing_and_hpke_keys_valid"
            })
            .unwrap()["instance"]
            .clone();
        let keys = raw["methods"][0]["keys"].as_array_mut().unwrap();
        let mut second = keys[0].clone();
        {
            let field = &mut second["verification_method"];
            *field = serde_json::json!(field.as_str().unwrap().replace("proof-1", "proof-2"));
        }
        let target = &mut second["backup_hpke"]["key_agreement_ref"];
        *target = serde_json::json!(target.as_str().unwrap().replace("hpke-1", "hpke-2"));
        second["backup_hpke"]["not_before"] = serde_json::json!("2028-01-01T00:00:00.000Z");
        keys[0]["expires_at"] = serde_json::json!("2029-01-01T00:00:00.000Z");
        keys.push(second);
        let policy: RecoveryPolicy = serde_json::from_value(raw).unwrap();
        check_schedule(&policy).unwrap();
        let at = |text: &str| {
            crate::key_backup_history::required_for_policy(&policy, text.parse().unwrap()).unwrap()
        };
        assert_eq!(at("2027-12-31T23:59:59Z").len(), 1);
        assert_eq!(at("2028-01-01T00:00:00Z").len(), 2);
        let final_keys = at("2029-01-01T00:00:00Z");
        assert_eq!(final_keys.len(), 1);
        assert!(final_keys.first().unwrap().ends_with("hpke-2"));
        let mut gap = policy.clone();
        let RecoveryMethod::RecoveryUnlock { keys } = &mut gap.methods[0] else {
            unreachable!()
        };
        keys[1].backup_hpke.not_before = keys[0].expires_at;
        assert!(check_schedule(&gap).is_err());
    }
}
