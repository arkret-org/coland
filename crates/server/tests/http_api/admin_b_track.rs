//! Integration tests for codmin-driven admin B-track endpoints.

use coland_storage::BlobRecord;

use super::common::*;

#[test]
fn admin_actor_detail_includes_account_lifecycle_linkage() {
    run_on_test_runtime(
        "admin_actor_detail_includes_account_lifecycle_linkage",
        admin_actor_detail_includes_account_lifecycle_linkage_body,
    );
}

async fn admin_actor_detail_includes_account_lifecycle_linkage_body() {
    let state = coland_test_support::app_state(test_config());
    let token = dev_token(state.clone()).await;

    let alice = fixture_actor_core_id("did:web:alice.example");
    let expected_account =
        arkret_wire::AccountId::new(alice.clone(), state.service_core_id().clone());
    let actor: Value = TestClient::get(format!(
        "http://server/_coland/admin/actors/{}",
        alice.as_str()
    ))
    .add_header("authorization", format!("Bearer {token}"), true)
    .send(&app_from_state(state))
    .await
    .take_json()
    .await
    .unwrap();

    // D14 — detail row is the typed production `AdminActor` projection.
    assert_eq!(actor["id"], alice.as_str());
    assert_eq!(actor["principal_id"], alice.as_str());
    assert_eq!(
        serde_json::from_str::<arkret_wire::AccountId>(
            actor["account_id"]
                .as_str()
                .expect("admin account identity string")
        )
        .expect("admin account identity contains the complete canonical AccountId"),
        expected_account,
        "actor row must preserve the exact local AccountId: {actor}"
    );
    assert!(
        actor["status"].as_str().is_some(),
        "lifecycle status must be answered authoritatively: {actor}"
    );
    assert!(
        actor["is_admin"].is_boolean(),
        "is_admin must be answered authoritatively: {actor}"
    );
}

#[test]
fn local_admin_account_lifecycle_write_routes_are_retired_and_locked_preserves_devices() {
    run_on_test_runtime(
        "local_admin_account_lifecycle_write_routes_are_retired_and_locked_preserves_devices",
        local_admin_account_lifecycle_write_routes_are_retired_and_locked_preserves_devices_body,
    );
}

async fn local_admin_account_lifecycle_write_routes_are_retired_and_locked_preserves_devices_body()
{
    let state =
        coland_test_support::app_state(coland_test_support::with_account_projection_channel(
            test_config(),
            ACCOUNT_REGISTER_BEARER,
        ));
    let admin = dev_token(state.clone()).await;
    let _bob = register_account(
        state.clone(),
        "did:web:bob.example",
        "@bob",
        "ak:device:01904100-0000-7000-8000-b0b0b0000002",
    )
    .await;
    let bob = fixture_actor_core_id("did:web:bob.example");

    for action in [
        "status",
        "lock",
        "unlock",
        "suspend",
        "unsuspend",
        "deactivate",
    ] {
        let response = TestClient::post(format!(
            "http://server/_coland/admin/accounts/{}/{action}",
            bob.as_str()
        ))
        .add_header("authorization", format!("Bearer {admin}"), true)
        .json(&serde_json::json!({"status": "locked"}))
        .send(&app_from_state(state.clone()))
        .await;
        assert_eq!(
            response.status_code.unwrap().as_u16(),
            404,
            "retired admin account lifecycle endpoint /{action} must return 404"
        );
    }

    let change = state
        .test_set_account_lifecycle_state(
            bob.as_str(),
            "locked",
            state.service_id(),
            Some("test_lock".to_owned()),
        )
        .await
        .unwrap();
    assert_eq!(change.state, "locked");
    assert_eq!(
        change.devices_revoked, 0,
        "account-lifecycle.md §5 requires locked accounts to preserve device trust"
    );
    assert_eq!(
        state.account_lifecycle_state(&arkret_wire::AccountId::new(
            bob.clone(),
            state.service_core_id(),
        )),
        "locked"
    );
    let devices = state.test_devices_for_actor(bob.as_str()).await.unwrap();
    assert!(
        devices.iter().any(|d| d.revoked_at.is_none()),
        "device must remain active after account lock"
    );
}

#[test]
fn admin_media_statistics_and_by_actor_are_derived_from_blobs() {
    run_on_test_runtime(
        "admin_media_statistics_and_by_actor_are_derived_from_blobs",
        admin_media_statistics_and_by_actor_are_derived_from_blobs_body,
    );
}

async fn admin_media_statistics_and_by_actor_are_derived_from_blobs_body() {
    let state = coland_test_support::app_state(test_config());
    let token = dev_token(state.clone()).await;
    let now = arkret_canonical::Timestamp::now();
    let ref1 = {
        let mut token = [0x01_u8; 33];
        token[0] = 1;
        arkret_identifiers::encode_digest_token("ak:blob:", token)
    };
    let ref2 = {
        let mut token = [0x02_u8; 33];
        token[0] = 1;
        arkret_identifiers::encode_digest_token("ak:blob:", token)
    };
    state
        .test_persistence()
        .blobs()
        .put(
            &ref1,
            &BlobRecord {
                sha256: "01".repeat(32),
                size_bytes: 128,
                storage_backend: "memory".to_owned(),
                storage_key: "test-1".to_owned(),
                media_type: "image/png".to_owned(),
                filename: Some("one.png".to_owned()),
                scope_ref: Some(arkret_wire::ScopeRef::Realm {
                    realm_id: demo_realm_id().parse().unwrap(),
                }),
                encryption: None,
                legal_hold: false,
                redacted: false,
                visibility: arkret_models_collaboration::objects::blob::BlobVisibility::RealmBound,
                uploaded_by: "ak:did_core:web:alice.example".to_owned(),
                created_at: now,
            },
        )
        .await
        .unwrap();
    state
        .test_persistence()
        .blobs()
        .put(
            &ref2,
            &BlobRecord {
                sha256: "02".repeat(32),
                size_bytes: 64,
                storage_backend: "memory".to_owned(),
                storage_key: "test-2".to_owned(),
                media_type: "application/octet-stream".to_owned(),
                filename: Some("two.txt".to_owned()),
                scope_ref: Some(arkret_wire::ScopeRef::Realm{realm_id:demo_realm_id().parse().unwrap()}),
                encryption: Some(arkret_models_collaboration::objects::blob::BlobStorageEncryption {
                    scheme: arkret_models_collaboration::objects::blob::BlobStorageEncryptionScheme::WholeFileV1,
                }),
                legal_hold: false,
                redacted: false,
                visibility: arkret_models_collaboration::objects::blob::BlobVisibility::RealmBound,
                uploaded_by: "ak:did_core:web:alice.example".to_owned(),
                created_at: now,
            },
        )
        .await
        .unwrap();

    let stats: Value = TestClient::get("http://server/_coland/admin/media/statistics")
        .add_header("authorization", format!("Bearer {token}"), true)
        .send(&app_from_state(state.clone()))
        .await
        .take_json()
        .await
        .unwrap();
    assert_eq!(stats["total_blobs"], 2);
    assert_eq!(stats["total_size"], 192);
    assert_eq!(stats["encrypted_count"], 1);
    assert_eq!(stats["by_media_type"]["image/png"]["count"], 1);
    assert_eq!(stats["by_realm"][demo_realm_id()]["total_size"], 192);

    let by_actor: Value = TestClient::get("http://server/_coland/admin/media/by-actor")
        .add_header("authorization", format!("Bearer {token}"), true)
        .send(&app_from_state(state))
        .await
        .take_json()
        .await
        .unwrap();
    let row = by_actor["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["actor_id"] == "ak:did_core:web:alice.example")
        .expect("alice media row");
    assert_eq!(row["blob_count"], 2);
    assert_eq!(row["total_size"], 192);
}
