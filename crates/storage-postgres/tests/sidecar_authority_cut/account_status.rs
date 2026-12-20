use super::*;

/// Native fixture import of original signed AA records and receiver receipts.
/// HTTP cases subsequently perform the actual authenticated resolve; this
/// helper alone does not claim a normal Coauth lifecycle or remote freshness.
pub(super) async fn management_current_for_accounts(
    pool: &coland_storage_postgres::PgPool,
    station: &historical_control_source::HistoricalControlStation,
    accounts: &[AccountId],
) -> coland_storage::ManagementReviewCurrent {
    use coland_storage::SyncStoreRegistry as _;
    use diesel_async::RunQueryDsl;
    #[derive(diesel::QueryableByName)]
    struct Pcr {
        #[diesel(sql_type=diesel::sql_types::Text)]
        realm: String,
    }
    let persistence = PgPersistenceStore::new(pool.clone());
    let mut observations = Vec::new();
    for account in accounts
        .iter()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>()
    {
        let mut conn = pool.get().await.unwrap();
        let pcr: Pcr = diesel::sql_query("SELECT pcr_realm_id AS realm FROM principal_resolutions WHERE principal_id=$1 AND station_id=$2")
            .bind::<diesel::sql_types::Text,_>(account.principal_id.as_str())
            .bind::<diesel::sql_types::Text,_>(account.station_id.as_str())
            .get_result(&mut conn).await.unwrap();
        drop(conn);
        let existing = persistence
            .account_status_replicas()
            .current(account.station_id.as_str(), &account)
            .await
            .unwrap();
        let record = if let Some(record) = existing {
            record
        } else {
            let record = management_signed_status(
                station,
                &account,
                &pcr.realm.parse().unwrap(),
                None,
                arkret_models_kernel::objects::account_status::AccountStatus::Active,
            );
            management_append_status(&persistence, station, &record).await;
            record
        };
        observations.push(
            coland_storage::AccountStatusCurrentObservation::after_authenticated_resolve(record),
        );
    }
    coland_storage::ManagementReviewCurrent {
        station_id: station.core.clone(),
        observations,
        applet_candidate: None,
        applet_event: None,
    }
}

pub(super) fn management_signed_status(
    station: &historical_control_source::HistoricalControlStation,
    account: &AccountId,
    pcr: &arkret_wire::RealmId,
    previous: Option<&arkret_models_kernel::account_status::AccountStatusRecord>,
    status: arkret_models_kernel::objects::account_status::AccountStatus,
) -> arkret_models_kernel::account_status::AccountStatusRecord {
    use arkret_models_kernel::account_status::UnsignedAccountStatusRecord;
    assert_eq!(account.station_id, station.core);
    let method = arkret_wire::DidUrl::new(format!("{}#authority", station.did)).unwrap();
    let record = arkret_signatures::account_status::sign_account_status_record(
        UnsignedAccountStatusRecord {
            schema: arkret_wire::SchemaId::ACCOUNT_STATUS_RECORD_V1.into(),
            account_authority_id: station.core.clone(),
            account_id: account.clone(),
            principal_control_realm_id: pcr.clone(),
            binding_revision: 1,
            status_sequence: previous.map_or(1, |record| record.status_sequence + 1),
            previous_account_status_record_id: previous
                .map(|record| record.account_status_record_id.clone()),
            status,
            reason_code: None,
            reason: None,
            issued_at: arkret_canonical::normalize_timestamp_canonical(
                arkret_canonical::Timestamp::now(),
            ),
            expires_at: None,
        },
        method,
        &ed25519_dalek::SigningKey::from_bytes(&[83; 32]),
    )
    .unwrap();
    let document = arkret_identity::authenticated_service_document_at(
        &station.history,
        &station.core,
        record.issued_at,
    )
    .unwrap();
    let key = arkret_identity::jws::resolve_ed25519_pubkey_from_document(
        &document,
        record.proof.verification_method.as_str(),
    )
    .unwrap();
    arkret_signatures::account_status::verify_account_status_record(
        &record,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: key.to_bytes().to_vec(),
        },
    )
    .unwrap();
    record
}

pub(super) async fn management_append_status(
    persistence: &PgPersistenceStore,
    station: &historical_control_source::HistoricalControlStation,
    record: &arkret_models_kernel::account_status::AccountStatusRecord,
) {
    use coland_storage::SyncStoreRegistry as _;
    let method = arkret_wire::DidUrl::new(format!("{}#authority", station.did)).unwrap();
    let receipt = arkret_signatures::account_status::sign_account_status_receipt(
        arkret_models_kernel::account_status::UnsignedAccountStatusReceipt {
            receipt_id: format!("ak:receipt:{}", uuid::Uuid::now_v7())
                .parse()
                .unwrap(),
            account_status_record_id: record.account_status_record_id.clone(),
            record_digest: record.signed_record_digest().unwrap(),
            account_authority_id: station.core.clone(),
            account_id: record.account_id.clone(),
            status_sequence: record.status_sequence,
            receiver_id: station.core.clone(),
            accepted_at: arkret_canonical::Timestamp::now(),
            verification_method: method,
        },
        &ed25519_dalek::SigningKey::from_bytes(&[83; 32]),
    )
    .unwrap();
    receipt.validate_for_record(record).unwrap();
    arkret_signatures::account_status::verify_account_status_receipt(
        &receipt,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: ed25519_dalek::SigningKey::from_bytes(&[83; 32])
                .verifying_key()
                .to_bytes()
                .to_vec(),
        },
    )
    .unwrap();
    assert!(matches!(
        persistence
            .account_status_replicas()
            .append(record, &receipt)
            .await
            .unwrap(),
        coland_storage::AccountStatusReplicaAppend::Accepted(_)
            | coland_storage::AccountStatusReplicaAppend::Duplicate(_)
    ));
}
