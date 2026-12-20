use super::*;

/// Replace one holder-private register under the revision read frozen by
/// admission. When `source_event_id` is present, the account-data adapter also
/// verifies that the committed source Event describes this exact value and
/// publishes that source into the holder sync projection. Any conflict aborts
/// the surrounding Event transaction.
async fn commit_account_data_cas(
    conn: &mut AsyncPgConnection,
    cas: coland_storage::AccountDataCasCommit,
    source_event_id: Option<&arkret_wire::EventId>,
) -> PersistenceResult<AccountDataCommitOutcome> {
    let record = cas.record;
    match crate::accounts::compare_account_data_in_transaction(
        conn,
        &record,
        cas.expected_revision,
        source_event_id,
    )
    .await?
    {
        coland_storage::AccountDataCasResult::Applied(_) => Ok(AccountDataCommitOutcome::Applied),
        coland_storage::AccountDataCasResult::Conflict(_) => {
            let exact_replay = if let Some(event_id) = source_event_id {
                sql_query(
                    "SELECT EXISTS ( \
                         SELECT 1 FROM account_datas d \
                         JOIN account_global_versions v \
                           ON v.actor_key=d.actor_id \
                          AND v.channel='account_data_events' \
                          AND v.item_key='event:'||d.account_data_key \
                          AND v.valid_until IS NULL \
                         WHERE d.actor_id=$1 AND d.account_data_key=$2 \
                           AND d.revision=$3 AND d.payload=$4 AND d.tombstone=$5 \
                           AND v.payload->>'source'='event' \
                           AND v.payload->'value'->>'event_id'=$6 \
                     ) AS accepted",
                )
                .bind::<Text, _>(&record.actor)
                .bind::<Text, _>(&record.account_data_key)
                .bind::<BigInt, _>(i64::try_from(record.revision).map_err(|_| {
                    PersistenceError::Internal(
                        "account data revision exceeds PostgreSQL BIGINT".to_owned(),
                    )
                })?)
                .bind::<Jsonb, _>(&record.payload)
                .bind::<Bool, _>(record.tombstone)
                .bind::<Text, _>(event_id.as_str())
                .get_result::<AcceptedFlagRow>(&mut *conn)
                .await
                .map_err(PersistenceError::database)?
                .accepted
            } else {
                false
            };
            if exact_replay {
                Ok(AccountDataCommitOutcome::ExactReplay)
            } else {
                Err(conflict(cas.conflict_code))
            }
        }
    }
}

/// Admit one actor-private account-data Event outside any StreamCommit: exact
/// retry first, then the producer guard, then the ledger row and the holder
/// CAS it sources, all in the caller's transaction.
pub(crate) async fn admit_actor_private_account_data_in_connection(
    conn: &mut AsyncPgConnection,
    admission: &coland_storage::ActorPrivateAccountDataAdmission,
) -> PersistenceResult<coland_storage::ActorPrivateAccountDataOutcome> {
    let event = &admission.event;
    if event.kind != arkret_wire::EventKind::AccountDataSet
        || admission.cas.record.actor != event.actor_id.to_string()
        || admission.canonical_event_digest.len() != 32
    {
        return Err(PersistenceError::SchemaViolation(
            "actor-private account data admission is not bound to its Event".to_owned(),
        ));
    }
    let token = event.event_id.token_bytes().to_vec();
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind::<Text, _>(format!("actor-private-event:{}", event.event_id))
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    if let Some(existing) =
        sql_query("SELECT canonical_event_digest FROM actor_private_events WHERE id=$1")
            .bind::<Binary, _>(&token)
            .get_result::<ActorPrivateLedgerRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
    {
        return if existing.canonical_event_digest == admission.canonical_event_digest {
            Ok(coland_storage::ActorPrivateAccountDataOutcome::Replayed)
        } else {
            Err(conflict(
                "duplicate_conflict: the actor-private Event identity carries other bytes",
            ))
        };
    }
    if let Some(guard) = &admission.producer_guard {
        crate::authority_commit::check_self_producer_guard_in_connection(
            conn,
            event,
            guard,
            admission.accepted_at,
        )
        .await?;
    }
    // The holder's account data lives on its own principal-control Realm.
    let owner = event.actor_id.as_account_id().ok_or_else(|| {
        PersistenceError::SchemaViolation("account data is owned by an Account".to_owned())
    })?;
    let pcr = sql_query(
        "SELECT pcr_realm_id FROM principal_resolutions WHERE principal_id=$1 AND station_id=$2",
    )
    .bind::<Text, _>(owner.principal_id.as_str())
    .bind::<Text, _>(owner.station_id.as_str())
    .get_result::<PrincipalControlRealmRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    if pcr.is_none_or(|row| {
        Some(row.pcr_realm_id.as_str()) != event.realm_id().as_ref().map(|id| id.as_str())
    }) {
        return Err(PersistenceError::SchemaViolation(
            "the account data Event realm is not the holder's principal-control Realm".to_owned(),
        ));
    }
    sql_query(
        "INSERT INTO actor_private_events \
         (id, event_id, actor_id, kind, canonical_event_digest, envelope, outcome, accepted_at) \
         VALUES ($1,$2,$3,$4,$5,$6,NULL,$7)",
    )
    .bind::<Binary, _>(&token)
    .bind::<Text, _>(event.event_id.as_str())
    .bind::<Text, _>(event.actor_id.to_string())
    .bind::<Text, _>(event.kind.as_str())
    .bind::<Binary, _>(&admission.canonical_event_digest)
    .bind::<Jsonb, _>(serde_json::to_value(event).map_err(PersistenceError::database)?)
    .bind::<Timestamptz, _>(admission.accepted_at)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    match commit_actor_private_account_data(conn, admission.cas.clone(), event).await? {
        AccountDataCommitOutcome::Applied => {
            Ok(coland_storage::ActorPrivateAccountDataOutcome::Applied)
        }
        // A fresh ledger row cannot already be the published source.
        AccountDataCommitOutcome::ExactReplay => Err(PersistenceError::Internal(
            "a new actor-private Event was already the published account data source".to_owned(),
        )),
    }
}

/// Install the holder's ordinary actor-private Account Data CAS effect.
async fn commit_actor_private_account_data(
    conn: &mut AsyncPgConnection,
    cas: coland_storage::AccountDataCasCommit,
    event: &arkret_wire::Event,
) -> PersistenceResult<AccountDataCommitOutcome> {
    if event.kind != arkret_wire::EventKind::AccountDataSet {
        return commit_account_data_cas(conn, cas, Some(&event.event_id)).await;
    }

    let payload: arkret_models_collaboration::events_payloads::account_data::AccountDataSetPayload =
        serde_json::from_value(serde_json::to_value(&event.payload).map_err(|error| {
            PersistenceError::Internal(format!(
                "account_data payload serialization failed: {error}"
            ))
        })?)
        .map_err(|error| {
            PersistenceError::SchemaViolation(format!(
                "account_data payload violates its typed SDK contract: {error}"
            ))
        })?;
    let expected_record_revision = cas.expected_revision.checked_add(1).ok_or_else(|| {
        PersistenceError::Conflict("cas_conflict: account data revision is exhausted".to_owned())
    })?;
    if payload.key.as_str() != cas.record.account_data_key
        || payload.expected_server_revision != cas.expected_revision
        || cas.record.revision != expected_record_revision
        || cas.record.actor != event.actor_id.to_string()
    {
        return Err(PersistenceError::SchemaViolation(
            "account_data commit does not match its signed Event payload".to_owned(),
        ));
    }

    commit_account_data_cas(conn, cas, Some(&event.event_id)).await
}
