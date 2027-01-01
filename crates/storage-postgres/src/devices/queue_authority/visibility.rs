//! The original position is the durable delivery identity. Only the ordering
//! projection changes, under the same writer lock used for allocating new rows.
use super::*;

#[derive(QueryableByName)]
struct Pending {
    #[diesel(sql_type=Text)]
    welcome_id: String,
    #[diesel(sql_type=Nullable<Text>)]
    realm_id: Option<String>,
    #[diesel(sql_type=Text)]
    state: String,
    #[diesel(sql_type=Jsonb)]
    delivery_json: Value,
}

pub(super) async fn refresh(
    conn: &mut AsyncPgConnection,
    selector: &RecipientQueueSelector,
    binding: Option<&Value>,
) -> Result<(), PgTransactionError> {
    let (recipient, endpoint, authorization) = match selector {
        RecipientQueueSelector::HumanDevice {
            recipient,
            device_id,
        } => (recipient, device_id, None),
        RecipientQueueSelector::AgentRuntime {
            agent_id,
            verification_method,
            authorization_event_ref,
        } => (
            agent_id,
            verification_method,
            Some(authorization_event_ref.as_str()),
        ),
    };
    let pending = sql_query(
        "SELECT EXISTS(SELECT 1 FROM mls_welcome_deliveries
           WHERE recipient=$1 AND state IN ('queued','deferred')) AS present",
    )
    .bind::<Text, _>(recipient)
    .get_result::<crate::query_rows::ExistsRow>(conn)
    .await?;
    if !pending.present {
        return Ok(());
    }
    lock_delivery_order_in_transaction(conn).await?;
    let rows = sql_query(
        "SELECT welcome_id,realm_id,state,delivery_json FROM mls_welcome_deliveries
         WHERE recipient=$1 AND state IN ('queued','deferred') AND
           ((recipient_endpoint_kind='device' AND recipient_device_id=$2 AND recipient_device_authorization=$3)
           OR (recipient_endpoint_kind='agent_runtime' AND recipient_verification_method=$2 AND recipient_authorization_event_ref=$4))
         ORDER BY position FOR UPDATE",
    )
    .bind::<Text,_>(recipient)
    .bind::<Text,_>(endpoint)
    .bind::<Nullable<Jsonb>,_>(binding)
    .bind::<Nullable<Text>,_>(authorization)
    .load::<Pending>(conn).await?;
    let mut blocked = BTreeSet::new();
    let mut moving = BTreeSet::new();
    let mut wake = None;
    for row in rows {
        let realm = row.realm_id;
        let original = QueueDeliveryRow {
            position: 0,
            delivery_kind: "mls_welcome".to_owned(),
            delivery_json: row.delivery_json,
        };
        let welcome = match decode_delivery(original, selector) {
            Ok(RecipientDeliveryRecord {
                delivery: RecipientDelivery::MlsWelcome { mls_welcome },
                ..
            }) if mls_welcome.welcome_id.as_str() == row.welcome_id
                && mls_welcome.effective_scope.realm_id().map(|id| id.as_str())
                    == realm.as_deref() =>
            {
                Some(mls_welcome)
            }
            _ => None,
        };
        let eligible = if let Some(welcome) = welcome.as_ref()
            && !blocked.contains(&realm)
        {
            match crate::account_content_delivery::welcome_eligible(conn, welcome).await {
                Ok(eligible) => eligible,
                Err(PersistenceError::Conflict(_) | PersistenceError::NotFound(_)) => false,
                Err(error) => return Err(error.into()),
            }
        } else {
            false
        };
        if !eligible {
            // A replicated or already deferred Welcome may arrive after the
            // authoritative transition. Do not let a proven terminal entry
            // hold the parent Realm's subsequent deliveries behind it.
            if let Some(welcome) = &welcome
                && crate::mls_group_current_states::call::invalidate_ended_welcomes(
                    conn,
                    &welcome.effective_scope,
                    Some(&row.welcome_id),
                )
                .await?
                    != 0
            {
                continue;
            }
            blocked.insert(realm);
            if row.state == "queued" {
                sql_query("UPDATE mls_welcome_deliveries SET state='deferred' WHERE welcome_id=$1")
                    .bind::<Text, _>(&row.welcome_id)
                    .execute(conn)
                    .await?;
            }
        } else if row.state == "deferred" || moving.contains(&realm) {
            moving.insert(realm);
            sql_query("UPDATE mls_welcome_deliveries SET state='queued',visible_position=nextval('public.recipient_delivery_position_seq') WHERE welcome_id=$1")
                .bind::<Text,_>(&row.welcome_id)
                .execute(conn).await?;
            wake = welcome.and_then(|w| w.recipient_actor_id.as_account_id().cloned());
        }
    }
    if let Some(account) = wake {
        // Publish a body-free Account notification on the transaction's connection.
        // PostgreSQL releases NOTIFY only on commit. The durable queue remains the
        // source of truth for disconnected subscribers and process restarts.
        let payload = serde_json::json!({"origin":"recipient-queue","notification":{"realm_id":"","kind":{"Account":{"account_id":account,"recipient_id":account.station_id}}}});
        sql_query("WITH relay AS (INSERT INTO event_notification_relay(id,payload) VALUES($1,$2) RETURNING id)
         SELECT pg_notify('coland_event_notifications',id::text) FROM relay")
            .bind::<sql_types::Uuid,_>(uuid::Uuid::now_v7())
            .bind::<Text,_>(payload.to_string())
            .execute(conn).await?;
    }
    Ok(())
}
