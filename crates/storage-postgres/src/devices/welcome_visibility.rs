//! Restore delayed objects in their original per-Realm order. Cursor positions
//! can change on restore, while receipt identities and signed bytes never do.
use arkret_wire::MlsWelcomeDelivery;

use super::*;

#[derive(QueryableByName)]
struct Pending {
    #[diesel(sql_type=BigInt)]
    position: i64,
    #[diesel(sql_type=BigInt)]
    commit_position: i64,
    #[diesel(sql_type=Text)]
    state: String,
    #[diesel(sql_type=Jsonb)]
    delivery_json: Value,
    #[diesel(sql_type=Nullable<Text>)]
    target_membership_commit_id: Option<String>,
}

pub(super) async fn refresh(
    conn: &mut AsyncPgConnection,
    selector: &RecipientQueueSelector,
    device_authority: Option<&Value>,
) -> Result<(), PgTransactionError> {
    let (recipient, kind, device, method, authorization) = match selector {
        RecipientQueueSelector::HumanDevice {
            recipient,
            device_id,
        } => (recipient, "device", Some(device_id.as_str()), None, None),
        RecipientQueueSelector::AgentRuntime {
            agent_id,
            verification_method,
            authorization_event_ref,
        } => (
            agent_id,
            "agent_runtime",
            None,
            Some(verification_method.as_str()),
            Some(authorization_event_ref.as_str()),
        ),
    };
    // Preflight avoids table locking when a queue only holds ordinary messages.
    let clause = "w.recipient=$1 AND w.recipient_endpoint_kind=$2 AND w.recipient_device_id IS NOT DISTINCT FROM $3
        AND w.recipient_verification_method IS NOT DISTINCT FROM $4 AND ($5::text IS NULL OR w.recipient_authorization_event_ref=$5)
        AND w.recipient_device_authorization IS NOT DISTINCT FROM $6::jsonb AND w.state IN ('queued','deferred')";
    let exists = sql_query(format!(
        "SELECT EXISTS(SELECT 1 FROM mls_welcome_deliveries w WHERE {clause}) AS present"
    ))
    .bind::<Text, _>(recipient)
    .bind::<Text, _>(kind)
    .bind::<Nullable<Text>, _>(device)
    .bind::<Nullable<Text>, _>(method)
    .bind::<Nullable<Text>, _>(authorization)
    .bind::<Nullable<Jsonb>, _>(device_authority)
    .get_result::<crate::query_rows::ExistsRow>(&mut *conn)
    .await?
    .present;
    if !exists {
        return Ok(());
    }
    super::queue_authority::lock_delivery_order_in_transaction(conn).await?;
    let rows = sql_query(format!("SELECT w.position,c.stream_position AS commit_position,w.state,w.delivery_json,w.target_membership_commit_id
        FROM mls_welcome_deliveries w JOIN realm_commits c ON c.event_pk=w.commit_event_pk WHERE {clause} ORDER BY w.position FOR UPDATE OF w"))
        .bind::<Text,_>(recipient).bind::<Text,_>(kind).bind::<Nullable<Text>,_>(device)
        .bind::<Nullable<Text>,_>(method).bind::<Nullable<Text>,_>(authorization).bind::<Nullable<Jsonb>,_>(device_authority)
        .load::<Pending>(&mut *conn).await?;
    let mut blocked = BTreeSet::new();
    let mut restored = BTreeSet::new();
    let mut wake = None;
    for row in rows {
        let w: MlsWelcomeDelivery =
            serde_json::from_value(row.delivery_json).map_err(PersistenceError::database)?;
        let group = crate::mls_group_current_states::scope_key(&w.effective_scope)?;
        let ready = if blocked.contains(&group) {
            false
        } else {
            match crate::account_content_delivery::welcome_ready(
                conn,
                &w,
                row.commit_position,
                row.target_membership_commit_id.as_deref(),
            )
            .await
            {
                Ok(ready) => ready,
                Err(PersistenceError::Conflict(_) | PersistenceError::NotFound(_)) => false,
                Err(error) => return Err(error.into()),
            }
        };
        if !ready {
            blocked.insert(group);
            if row.state != "deferred" {
                sql_query("UPDATE mls_welcome_deliveries SET state='deferred' WHERE welcome_id=$1")
                    .bind::<Text, _>(w.welcome_id.as_str())
                    .execute(&mut *conn)
                    .await?;
            }
        } else if row.state == "deferred" || restored.contains(&group) {
            // Reposition every still-pending successor in this MLS group, including
            // an already visible successor. Its immutable original_position remains valid for
            // outstanding ACKs.
            sql_query("UPDATE mls_welcome_deliveries SET state='queued',redelivery_position=nextval('public.recipient_delivery_position_seq')
                       WHERE welcome_id=$1 AND position=$2")
                .bind::<Text,_>(w.welcome_id.as_str()).bind::<BigInt,_>(row.position).execute(&mut *conn).await?;
            restored.insert(group);
            wake = w.recipient_actor_id.as_account_id().cloned();
        }
    }
    if let Some(account) = wake {
        let payload = serde_json::json!({"realm_id":"","kind":{"Account":{"account_id":account,"recipient_id":account.principal_id}}});
        crate::event_notifications::publish_in_transaction(conn, &payload.to_string()).await?;
    }
    Ok(())
}
