//! Purge just the local encrypted-search manifests. Blob shards have their
//! own boundary. The exact Account fence and accepted intent are held here.
use super::*;

pub(super) async fn purge(
    conn: &mut AsyncPgConnection,
    terminal: &AccountStatusRecord,
) -> Result<(), PgTransactionError> {
    let actor = arkret_wire::ActorId::account(terminal.account_id.clone()).canonical_key()?;
    let prefix = inventory::search_prefix();
    for statement in [
        "DELETE FROM account_datas WHERE actor_id=$1 AND starts_with(account_data_key,$2)",
        "DELETE FROM account_data_changes WHERE actor_id=$1 AND starts_with(account_data_key,$2)",
        "DELETE FROM account_global_versions WHERE actor_key=$1 AND
            ((channel='station_cas' AND starts_with(item_key,$2))
             OR (channel='account_data_events' AND starts_with(item_key,'event:' || $2)))",
    ] {
        sql_query(statement)
            .bind::<Text, _>(&actor)
            .bind::<Text, _>(&prefix)
            .execute(&mut *conn)
            .await?;
    }
    // The source guard independently requires the same Account's accepted
    // private intent. It cannot be bypassed by a search-only intent.
    sql_query(
        "DELETE FROM actor_private_events WHERE kind='ak.account_data.set'
        AND actor_private_event_owner(envelope)=$1
        AND starts_with(envelope#>>'{payload,account_data_key}',$2)",
    )
    .bind::<Jsonb, _>(encode_account_id(&terminal.account_id)?)
    .bind::<Text, _>(&prefix)
    .execute(&mut *conn)
    .await?;
    if inventory::under_fence(conn, terminal).await?.search_index {
        return Err(refused("search manifests survived Account erasure").into());
    }
    Ok(())
}
