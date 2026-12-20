use super::*;

#[async_trait]
impl HandoffPort for PgAuthorityCommitStore {
    async fn handoff_originals(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Vec<arkret_wire::CommittedEventFullView>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(&mut *conn)
                .await?;
            Ok(handoff_originals_in_connection(conn, realm_id).await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn organization_pcr_governance_change_original(
        &self,
        request: &arkret_models_kernel::authority_commit::PeerAuthorityForwardEventRequestBody,
        source: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<arkret_wire::AuthoritySubmitResponseBody>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            Ok(
                crate::organization_pcr_governance_change::exact_original_in_connection(
                    conn, request, source,
                )
                .await?,
            )
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn admit_organization_pcr_governance_change(
        &self,
        write: &coland_storage::OrganizationPcrGovernanceChangeAdmissionWrite,
    ) -> PersistenceResult<arkret_wire::AuthoritySubmitResponseBody> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::organization_pcr_governance_change::admit_in_connection(conn, write).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn admit_pcr_governance_change(
        &self,
        transaction: &AuthorityCommitTransaction,
    ) -> PersistenceResult<AuthorityCommitWriteOutcome> {
        transaction.validate().map_err(invalid)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::pcr_private_authority::admit_governance_change(conn, transaction).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn install_handoff(
        &self,
        handoff: &arkret_wire::RealmAuthorityHandoff,
        heads: &[arkret_wire::CommitStreamHead],
        snapshot: &arkret_wire::RealmStateSnapshot,
    ) -> PersistenceResult<()> {
        let _ = (handoff, heads, snapshot);
        Err(invalid(
            "handoff activation requires the complete management private manifest",
        ))
    }

    async fn install_handoff_with_private_state(
        &self,
        handoff: &arkret_wire::RealmAuthorityHandoff,
        heads: &[arkret_wire::CommitStreamHead],
        snapshot: &arkret_wire::RealmStateSnapshot,
        management: &arkret_models_kernel::authority_commit::ManagementPrivateHandoffManifest,
    ) -> PersistenceResult<()> {
        self.install_handoff_inner(handoff, heads, snapshot, management)
            .await
    }

    async fn authority_handoffs(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Vec<arkret_wire::RealmAuthorityHandoff>> {
        let mut conn = crate::pg_db(&self.pool);
        let rows = sql_query(
            "SELECT handoff_json FROM realm_authority_handoffs WHERE realm_id = $1 \
             ORDER BY to_generation ASC",
        )
        .bind::<Text, _>(realm_id.as_str())
        .load::<HandoffRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
        rows.into_iter()
            .map(|row| decode_json(row.handoff_json, "Realm authority handoff"))
            .collect()
    }
}
