//! Contract tests for the D14 production admin query endpoints
//! (`GET /_coland/admin/{actors,audit,capabilities,devices}`).
//!
//! Locks the typed wire shape (`coland_contracts::admin`), the
//! resume-by-id cursor semantics, server-side filtering with filter echo,
//! and the auth gates (401 unauthenticated; the 403 admin-principal
//! decision is unit-tested next to the handler where a production-mode
//! session can be constructed directly).

use serde_json::json;

use super::common::*;

fn assert_no_production_gap(body: &Value) {
    assert!(
        body.get("production_gap").is_none(),
        "production endpoint must not carry the dev-only marker: {body}"
    );
}

#[test]
fn admin_actors_query_returns_typed_rows_and_walks_cursor() {
    run_on_test_runtime(
        "admin_actors_query_returns_typed_rows_and_walks_cursor",
        admin_actors_query_returns_typed_rows_and_walks_cursor_body,
    );
}

async fn admin_actors_query_returns_typed_rows_and_walks_cursor_body() {
    let state =
        coland_test_support::app_state(coland_test_support::with_account_projection_channel(
            test_config(),
            ACCOUNT_REGISTER_BEARER,
        ));
    let token = dev_token(state.clone()).await;
    let _bob = register_account(
        state.clone(),
        "did:web:bob.example",
        "@bob",
        "ak:device:01904100-0000-7000-8000-b0b0b0000002",
    )
    .await;

    let bob_account = arkret_wire::AccountId::new(
        fixture_actor_core_id("did:web:bob.example"),
        state.service_core_id(),
    );
    let mut foreign_bob = state
        .test_persistence()
        .accounts()
        .get(&bob_account)
        .await
        .unwrap()
        .unwrap();
    foreign_bob.pk = coland_storage::AccountPk(0);
    foreign_bob.station_id = DidCoreId::new("ak:did_core:web:000-foreign-station.example").unwrap();
    foreign_bob.localpart.clear();
    foreign_bob.display_name = Some("Foreign Bob must not inherit local lifecycle".to_owned());
    state
        .test_persistence()
        .accounts()
        .put(&foreign_bob)
        .await
        .unwrap();

    // Walk the whole collection with limit=1; ids must be strictly
    // ascending (stable sort key) and unique.
    let mut ids = Vec::new();
    let mut cursor: Option<String> = None;
    let mut seen_cursors = std::collections::BTreeSet::new();
    let expected_count = state
        .test_persistence()
        .accounts()
        .list()
        .await
        .unwrap()
        .iter()
        .filter(|account| account.station_id == state.service_core_id())
        .count();
    loop {
        assert!(
            seen_cursors.len() <= expected_count,
            "cursor walk exceeded the number of accounts: {seen_cursors:?}"
        );
        let url = match &cursor {
            Some(cursor) => {
                format!("http://server/_coland/admin/actors?limit=1&cursor={cursor}")
            }
            None => "http://server/_coland/admin/actors?limit=1".to_owned(),
        };
        let page: Value = TestClient::get(&url)
            .add_header("authorization", format!("Bearer {token}"), true)
            .send(&app_from_state(state.clone()))
            .await
            .take_json()
            .await
            .unwrap();
        assert_no_production_gap(&page);
        assert_eq!(page["total"], expected_count);
        let actors = page["actors"].as_array().expect("typed actors array");
        assert!(actors.len() <= 1);
        for actor in actors {
            // Contract: security-relevant fields are answered
            // authoritatively by coland (never fabricated defaults).
            assert!(actor["id"].as_str().is_some(), "row without id: {actor}");
            assert!(actor["principal_id"].as_str().is_some());
            let account: arkret_wire::AccountId =
                serde_json::from_str(actor["account_id"].as_str().unwrap()).unwrap();
            assert_eq!(account.station_id, state.service_core_id());
            assert_eq!(
                account.principal_id.as_str(),
                actor["principal_id"].as_str().unwrap()
            );
            assert!(
                actor["status"].as_str().is_some(),
                "lifecycle status must be reported: {actor}"
            );
            assert!(
                actor["is_admin"].is_boolean(),
                "is_admin must be answered: {actor}"
            );
            ids.push(actor["id"].as_str().unwrap().to_owned());
        }
        if page["has_more"].as_bool() == Some(true) {
            cursor = Some(
                page["next_cursor"]
                    .as_str()
                    .expect("has_more implies next_cursor")
                    .to_owned(),
            );
            assert!(
                seen_cursors.insert(cursor.clone().unwrap()),
                "cursor repeated without progress: {page}"
            );
        } else {
            assert!(page["next_cursor"].is_null());
            break;
        }
    }
    let mut sorted = ids.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(ids, sorted, "cursor walk must be sorted and duplicate-free");
    assert_eq!(ids.len(), expected_count);
    assert!(
        ids.contains(&fixture_actor_core_id("did:web:bob.example").to_string()),
        "registered account missing from actors: {ids:?}"
    );

    let detail: Value = TestClient::get(format!(
        "http://server/_coland/admin/actors/{}",
        bob_account.principal_id
    ))
    .add_header("authorization", format!("Bearer {token}"), true)
    .send(&app_from_state(state.clone()))
    .await
    .take_json()
    .await
    .unwrap();
    assert_eq!(detail["account_id"], bob_account.to_string());
    assert_eq!(detail["display_name"], "bob");
}

#[test]
fn admin_actors_query_excludes_foreign_only_accounts() {
    run_on_test_runtime(
        "admin_actors_query_excludes_foreign_only_accounts",
        admin_actors_query_excludes_foreign_only_accounts_body,
    );
}

async fn admin_actors_query_excludes_foreign_only_accounts_body() {
    let state = coland_test_support::app_state(test_config());
    let token = dev_token(state.clone()).await;
    let alice_account = arkret_wire::AccountId::new(
        fixture_actor_core_id("did:web:alice.example"),
        state.service_core_id(),
    );
    let mut foreign = state
        .test_persistence()
        .accounts()
        .get(&alice_account)
        .await
        .unwrap()
        .unwrap();
    foreign.pk = coland_storage::AccountPk(0);
    foreign.principal_id = fixture_actor_core_id("did:web:foreign-only.example");
    foreign.station_id = DidCoreId::new("ak:did_core:web:foreign-station.example").unwrap();
    foreign.localpart.clear();
    state
        .test_persistence()
        .accounts()
        .put(&foreign)
        .await
        .unwrap();

    let page: Value = TestClient::get(
        "http://server/_coland/admin/actors?filter[search]=web:foreign-only.example&limit=1",
    )
    .add_header("authorization", format!("Bearer {token}"), true)
    .send(&app_from_state(state.clone()))
    .await
    .take_json()
    .await
    .unwrap();
    assert_eq!(page["actors"], serde_json::json!([]));
    assert_eq!(page["total"], 0);
    assert_eq!(page["has_more"], false);
    assert!(page["next_cursor"].is_null());

    let missing = TestClient::get(format!(
        "http://server/_coland/admin/actors/{}",
        foreign.principal_id
    ))
    .add_header("authorization", format!("Bearer {token}"), true)
    .send(&app_from_state(state))
    .await;
    assert_eq!(missing.status_code, Some(StatusCode::NOT_FOUND));
}

#[test]
fn admin_actors_query_applies_and_echoes_filters() {
    run_on_test_runtime(
        "admin_actors_query_applies_and_echoes_filters",
        admin_actors_query_applies_and_echoes_filters_body,
    );
}

async fn admin_actors_query_applies_and_echoes_filters_body() {
    let state =
        coland_test_support::app_state(coland_test_support::with_account_projection_channel(
            test_config(),
            ACCOUNT_REGISTER_BEARER,
        ));
    let token = dev_token(state.clone()).await;
    let _bob = register_account(
        state.clone(),
        "did:web:bob.example",
        "@bob",
        "ak:device:01904100-0000-7000-8000-b0b0b0000002",
    )
    .await;

    let page: Value =
        TestClient::get("http://server/_coland/admin/actors?filter[search]=web:bob.example")
            .add_header("authorization", format!("Bearer {token}"), true)
            .send(&app_from_state(state.clone()))
            .await
            .take_json()
            .await
            .unwrap();
    let actors = page["actors"].as_array().unwrap();
    assert!(!actors.is_empty(), "search must match bob: {page}");
    assert!(
        actors.iter().all(|actor| actor["id"]
            .as_str()
            .unwrap_or_default()
            .contains("web:bob.example")),
        "server-side search must filter rows: {page}"
    );
    assert_eq!(page["filters"]["search"], "web:bob.example", "filter echo");

    // Unknown status filter value is a hard 400, not an ignored parameter.
    let response = TestClient::get("http://server/_coland/admin/actors?filter[status]=bogus")
        .add_header("authorization", format!("Bearer {token}"), true)
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(response.status_code, Some(StatusCode::BAD_REQUEST));
}

#[test]
fn admin_actors_query_requires_resync_for_expired_cursor() {
    run_on_test_runtime(
        "admin_actors_query_requires_resync_for_expired_cursor",
        admin_actors_query_requires_resync_for_expired_cursor_body,
    );
}

async fn admin_actors_query_requires_resync_for_expired_cursor_body() {
    let state = coland_test_support::app_state(test_config());
    let token = dev_token(state.clone()).await;

    let mut response =
        TestClient::get("http://server/_coland/admin/actors?cursor=did:web:vanished.example")
            .add_header("authorization", format!("Bearer {token}"), true)
            .send(&app_from_state(state.clone()))
            .await;
    assert_eq!(response.status_code, Some(StatusCode::CONFLICT));
    let problem: Value = response.take_json().await.unwrap();
    assert_eq!(problem_code(&problem), "stream_resync_required");
    assert_eq!(problem["reason_code"], "cursor_expired");
}

#[test]
fn admin_queries_require_authentication() {
    run_on_test_runtime(
        "admin_queries_require_authentication",
        admin_queries_require_authentication_body,
    );
}

async fn admin_queries_require_authentication_body() {
    let state = coland_test_support::app_state(test_config());
    for resource in ["actors", "audit", "capabilities", "devices"] {
        let response = TestClient::get(format!("http://server/_coland/admin/{resource}"))
            .send(&app_from_state(state.clone()))
            .await;
        assert_eq!(
            response.status_code,
            Some(StatusCode::UNAUTHORIZED),
            "unauthenticated {resource} query must be rejected"
        );
    }
}

#[test]
fn admin_audit_query_is_typed_newest_first_and_filterable() {
    run_on_test_runtime(
        "admin_audit_query_is_typed_newest_first_and_filterable",
        admin_audit_query_is_typed_newest_first_and_filterable_body,
    );
}

async fn admin_audit_query_is_typed_newest_first_and_filterable_body() {
    let state = coland_test_support::app_state(test_config());
    let token = dev_token(state.clone()).await;

    // Generate two audited admin actions to query back.
    for _ in 0..2 {
        let _: Value = TestClient::get("http://server/_coland/admin/actors")
            .add_header("authorization", format!("Bearer {token}"), true)
            .send(&app_from_state(state.clone()))
            .await
            .take_json()
            .await
            .unwrap();
    }

    let page: Value =
        TestClient::get("http://server/_coland/admin/audit?filter[action]=admin.actors.query")
            .add_header("authorization", format!("Bearer {token}"), true)
            .send(&app_from_state(state.clone()))
            .await
            .take_json()
            .await
            .unwrap();
    assert_no_production_gap(&page);
    let entries = page["entries"].as_array().expect("typed entries array");
    assert!(entries.len() >= 2, "audited queries missing: {page}");
    assert!(
        entries
            .iter()
            .all(|entry| entry["action"] == "admin.actors.query"),
        "action filter must apply server-side: {page}"
    );
    assert_eq!(page["filters"]["action"], "admin.actors.query");
    // Newest first.
    let stamps: Vec<&str> = entries
        .iter()
        .filter_map(|entry| entry["created_at"].as_str())
        .collect();
    let mut sorted = stamps.clone();
    sorted.sort_by(|left, right| right.cmp(left));
    assert_eq!(stamps, sorted, "audit page must be newest-first: {page}");
    // Rows carry the durable identifiers.
    assert!(entries[0]["id"].as_str().is_some());
    assert!(entries[0]["request_id"].as_str().is_some());

    // Malformed time bound is a hard 400.
    let response = TestClient::get("http://server/_coland/admin/audit?since=yesterday")
        .add_header("authorization", format!("Bearer {token}"), true)
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(response.status_code, Some(StatusCode::BAD_REQUEST));
}

#[test]
fn admin_capabilities_query_reports_tombstones_and_validates_state_filter() {
    run_on_test_runtime(
        "admin_capabilities_query_reports_tombstones_and_validates_state_filter",
        admin_capabilities_query_reports_tombstones_and_validates_state_filter_body,
    );
}

async fn admin_capabilities_query_reports_tombstones_and_validates_state_filter_body() {
    let state = coland_test_support::app_state(test_config());
    let token = dev_token(state.clone()).await;

    let page: Value = TestClient::get("http://server/_coland/admin/capabilities")
        .add_header("authorization", format!("Bearer {token}"), true)
        .send(&app_from_state(state.clone()))
        .await
        .take_json()
        .await
        .unwrap();
    assert_no_production_gap(&page);
    assert!(page["capabilities"].is_array(), "typed envelope: {page}");
    assert!(page["has_more"].is_boolean());
    assert!(page["total"].is_u64());

    let response = TestClient::get("http://server/_coland/admin/capabilities?filter[state]=paused")
        .add_header("authorization", format!("Bearer {token}"), true)
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(
        response.status_code,
        Some(StatusCode::BAD_REQUEST),
        "capability state filter is a closed set"
    );
}

#[test]
fn admin_devices_query_filters_by_name_or_id() {
    run_on_test_runtime(
        "admin_devices_query_filters_by_name_or_id",
        admin_devices_query_filters_by_name_or_id_body,
    );
}

async fn admin_devices_query_filters_by_name_or_id_body() {
    let state =
        coland_test_support::app_state(coland_test_support::with_account_projection_channel(
            test_config(),
            ACCOUNT_REGISTER_BEARER,
        ));
    let token = dev_token(state.clone()).await;
    let _bob = register_account(
        state.clone(),
        "did:web:bob.example",
        "@bob",
        "ak:device:01904100-0000-7000-8000-b0b0b0000002",
    )
    .await;

    let page: Value =
        TestClient::get("http://server/_coland/admin/devices?filter[name_or_id]=b0b0b0000002")
            .add_header("authorization", format!("Bearer {token}"), true)
            .send(&app_from_state(state.clone()))
            .await
            .take_json()
            .await
            .unwrap();
    assert_no_production_gap(&page);
    let devices = page["devices"].as_array().expect("typed devices array");
    assert!(!devices.is_empty(), "bob's device missing: {page}");
    assert!(
        devices.iter().all(|device| {
            device["id"]
                .as_str()
                .unwrap_or_default()
                .contains("b0b0b0000002")
                || device["actor_id"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("b0b0b0000002")
        }),
        "name_or_id must filter server-side: {page}"
    );
    assert_eq!(page["filters"]["name_or_id"], "b0b0b0000002");
    assert!(devices[0]["created_at"].as_str().is_some());
}

#[test]
fn admin_collection_no_longer_serves_migrated_resources() {
    run_on_test_runtime(
        "admin_collection_no_longer_serves_migrated_resources",
        admin_collection_no_longer_serves_migrated_resources_body,
    );
}

async fn admin_collection_no_longer_serves_migrated_resources_body() {
    let state = coland_test_support::app_state(test_config());
    let token = dev_token(state.clone()).await;

    // The dev collection must not shadow the production endpoints: the
    // migrated resources are gone from its dispatch (audit/capabilities/
    // devices/actors resolve to the typed handlers instead, which do not
    // carry the dev marker).
    for resource in ["actors", "audit", "capabilities", "devices"] {
        let page: Value = TestClient::get(format!("http://server/_coland/admin/{resource}"))
            .add_header("authorization", format!("Bearer {token}"), true)
            .send(&app_from_state(state.clone()))
            .await
            .take_json()
            .await
            .unwrap();
        assert_no_production_gap(&page);
    }
    // A resource that stays dev-only still reports its production gap.
    let realms: Value = TestClient::get("http://server/_coland/admin/realms")
        .add_header("authorization", format!("Bearer {token}"), true)
        .send(&app_from_state(state.clone()))
        .await
        .take_json()
        .await
        .unwrap();
    assert_eq!(
        realms["production_gap"], "admin_authorization_and_durable_pagination",
        "dev collection keeps its explicit gap marker: {realms}"
    );
}

#[test]
fn admin_capabilities_accepted_rows_preserve_complete_subjects_and_revisions() {
    run_on_test_runtime(
        "admin_capabilities_accepted_rows_preserve_complete_subjects_and_revisions",
        admin_capabilities_accepted_rows_preserve_complete_subjects_and_revisions_body,
    );
}

async fn admin_capabilities_accepted_rows_preserve_complete_subjects_and_revisions_body() {
    use arkret_wire::{AccountId, ActorId, CurrentRevision, EventId, GrantId, StreamCommitId};
    use coland_contracts::admin::AdminCapabilityList;
    use diesel::sql_types::{BigInt, Jsonb, Text, Timestamptz};
    use diesel_async::RunQueryDsl;

    let (state, pool) = coland_test_support::app_state_with_pool(test_config());
    let token = dev_token(state.clone()).await;
    let realm_event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x79; 32]);
    let realm = RealmId::from_event_id(&realm_event);
    let principal = DidCoreId::new("ak:did_core:web:holder.example").unwrap();
    let local = ActorId::account(AccountId::new(principal.clone(), state.service_core_id()));
    let foreign = ActorId::account(AccountId::new(
        principal.clone(),
        DidCoreId::new("ak:did_core:web:foreign.example").unwrap(),
    ));
    let service = ActorId::service(principal);
    let subjects = [
        serde_json::to_value(&local).unwrap(),
        serde_json::to_value(&foreign).unwrap(),
        serde_json::to_value(&service).unwrap(),
        json!({"kind":"condition", "required_claims":[{"claim_kind":"membership"}]}),
        serde_json::to_value(&local).unwrap(),
    ];
    let commit_event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x7a; 32]);
    let commit = StreamCommitId::new(commit_event.as_str().replacen(
        "ak:event:",
        "ak:stream_commit:",
        1,
    ))
    .unwrap();
    let root = json!({"kind":"realm_root","realm_id":realm,"authority_event_id":realm_event,"authority_generation":"0"});
    let revision = CurrentRevision {
        commit_id: commit.clone(),
        stream_position: 41,
    };
    let stream = json!({"kind":"realm","realm_id":realm});
    let mut conn = pool.get().await.unwrap();
    for (index, subject) in subjects.iter().enumerate() {
        let event = EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x80 + index as u8; 32],
        );
        let grant = GrantId::from_event_id(&event);
        let status = match index {
            2 => "revoked",
            4 => "relinquished",
            _ => "active",
        };
        let mut value = json!({"id":grant,"schema":arkret_wire::SchemaId::CAPABILITY_V1,
            "realm_id":realm,"issuer_actor_id":local,"subject":subject,
            "actions":[arkret_wire::CapabilityActionId::MESSAGE_CREATE],
            "resources":[{"kind":"realm","realm_id":realm}],
            "issuer_authority_refs":[root],"authority_depth":1,"authority_root_ref":root,
            "issued_at":"2026-10-14T00:00:00.000Z","status":status});
        if status != "active" {
            value["revoked_at"] = json!("2026-10-14T00:01:00.000Z");
            value["revoked_by"] = json!(local);
        }
        let grant_value: arkret_models_kernel::governance::grant_constraint::CapabilityGrant =
            serde_json::from_value(value).unwrap();
        let value = serde_json::to_value(grant_value).unwrap();
        diesel::sql_query("INSERT INTO capability_grant_current_states
            (realm_id,grant_id,status,current_event_id,current_commit_id,current_stream_ref,current_stream_position,value,updated_at)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)")
            .bind::<Text,_>(realm.as_str()).bind::<Text,_>(grant.as_str())
            .bind::<Text,_>(status).bind::<Text,_>(event.as_str()).bind::<Text,_>(commit.as_str())
            .bind::<Jsonb,_>(&stream).bind::<BigInt,_>(41_i64).bind::<Jsonb,_>(&value)
            .bind::<Timestamptz,_>(arkret_canonical::Timestamp::now()).execute(&mut *conn).await.unwrap();
    }
    drop(conn);
    let base = format!("http://server/_coland/admin/capabilities?filter[realm_id]={realm}");
    let mut seen = Vec::new();
    let mut cursor = None::<String>;
    loop {
        let url = format!(
            "{base}&limit=1{}",
            cursor
                .as_ref()
                .map(|cursor| format!("&cursor={cursor}"))
                .unwrap_or_default()
        );
        let mut response = TestClient::get(url)
            .add_header("authorization", format!("Bearer {token}"), true)
            .send(&app_from_state(state.clone()))
            .await;
        assert_eq!(response.status_code, Some(StatusCode::OK));
        let page: AdminCapabilityList = response.take_json().await.unwrap();
        assert_eq!(page.total, Some(5));
        assert_eq!(page.capabilities.len(), 1);
        let row = &page.capabilities[0];
        assert_eq!(row.selector.grant_id, row.value.id);
        assert_eq!(row.revision, revision);
        assert_eq!(row.value.realm_id.as_ref(), Some(&realm));
        seen.push(serde_json::to_value(&row.value.subject).unwrap());
        if !page.has_more {
            assert!(page.next_cursor.is_none());
            break;
        }
        assert_ne!(cursor, page.next_cursor);
        cursor = page.next_cursor;
        assert!(seen.len() < 6);
    }
    assert_eq!(seen.len(), 5);
    for subject in &subjects {
        assert!(seen.contains(subject));
    }
    for actor in [&local, &foreign, &service] {
        let actor_json = arkret_canonical::canonical_json_string(actor).unwrap();
        let mut url = url::Url::parse(&base).unwrap();
        url.query_pairs_mut()
            .append_pair("filter[subject_actor_id]", &actor_json);
        let mut response = TestClient::get(url.as_str())
            .add_header("authorization", format!("Bearer {token}"), true)
            .send(&app_from_state(state.clone()))
            .await;
        assert_eq!(response.status_code, Some(StatusCode::OK));
        let page: AdminCapabilityList = response.take_json().await.unwrap();
        assert_eq!(page.total, Some(if actor == &local { 2 } else { 1 }));
        assert_eq!(
            serde_json::to_value(&page.capabilities[0].value.subject).unwrap(),
            serde_json::to_value(actor).unwrap()
        );
        assert_eq!(page.filters["subject_actor_id"], actor_json);
    }
    for query in [
        "filter[subject]=ak:did_core:web:holder.example",
        "filter[subject_actor_id]=ak:did_core:web:holder.example",
        "filter[realm_id]=invalid-realm",
    ] {
        let response = TestClient::get(format!("http://server/_coland/admin/capabilities?{query}"))
            .add_header("authorization", format!("Bearer {token}"), true)
            .send(&app_from_state(state.clone()))
            .await;
        assert_eq!(response.status_code, Some(StatusCode::BAD_REQUEST));
    }
    let mut response = TestClient::get(format!("{base}&filter[state]=revoked"))
        .add_header("authorization", format!("Bearer {token}"), true)
        .send(&app_from_state(state.clone()))
        .await;
    let page: AdminCapabilityList = response.take_json().await.unwrap();
    assert_eq!(page.total, Some(1));
    assert_eq!(
        page.capabilities[0].value.status,
        arkret_models_kernel::governance::grant_constraint::CapabilityGrantStatus::Revoked
    );
    let mut response = TestClient::get(format!("{base}&filter[state]=relinquished"))
        .add_header("authorization", format!("Bearer {token}"), true)
        .send(&app_from_state(state.clone()))
        .await;
    let page: AdminCapabilityList = response.take_json().await.unwrap();
    assert_eq!(page.total, Some(1));
    assert_eq!(
        page.capabilities[0].value.status,
        arkret_models_kernel::governance::grant_constraint::CapabilityGrantStatus::Relinquished
    );
    let mut response = TestClient::get(format!("{base}&filter[state]=active"))
        .add_header("authorization", format!("Bearer {token}"), true)
        .send(&app_from_state(state.clone()))
        .await;
    let page: AdminCapabilityList = response.take_json().await.unwrap();
    assert_eq!(page.total, Some(3));
    let mut response = TestClient::get(
        "http://server/_coland/admin/audit?filter[action]=admin.capabilities.query",
    )
    .add_header("authorization", format!("Bearer {token}"), true)
    .send(&app_from_state(state.clone()))
    .await;
    let audits: Value = response.take_json().await.unwrap();
    // Deployment-local audit rows retain the operator coordinate and erase business payloads.
    let operator = arkret_wire::project_did_to_core_id(
        &arkret_wire::Did::new("did:web:alice.example").unwrap(),
    )
    .unwrap();
    let entries = audits["entries"].as_array().unwrap();
    assert!(
        entries
            .iter()
            .any(|entry| entry["action"] == "admin.capabilities.query"
                && entry["actor_id"] == operator.as_str()
                && entry["outcome"] == "accepted")
    );
    assert!(entries.iter().all(|entry| entry.get("payload").is_none()));
}

#[test]
fn federation_admin_lookup_distinguishes_missing_corrupt_and_unauthorized() {
    run_on_test_runtime(
        "federation_admin_lookup_distinguishes_missing_corrupt_and_unauthorized",
        federation_admin_lookup_body,
    );
}

async fn federation_admin_lookup_body() {
    use arkret_wire::LocalOperationId;
    use diesel_async::RunQueryDsl;

    let (state, pool) = coland_test_support::app_state_with_pool(test_config());
    let token = dev_token(state.clone()).await;
    let base = "http://server/_coland/admin/federation";
    let id = "0199a3a6-8000-7000-8000-000000005001";
    let lookup = format!("{base}?operation_id={id}");
    let unauthorized = TestClient::get(&lookup)
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(unauthorized.status_code, Some(StatusCode::UNAUTHORIZED));

    let request = |url: &str| {
        TestClient::get(url.to_string()).add_header(
            "authorization",
            format!("Bearer {token}"),
            true,
        )
    };
    let missing: Value = request(&lookup)
        .send(&app_from_state(state.clone()))
        .await
        .take_json()
        .await
        .unwrap();
    assert_eq!(missing["total"], 0);
    assert_eq!(missing["data"], json!([]));
    let operation = arkret_event_draft::test_support::raw_projected_operation(
        LocalOperationId::new(id).unwrap(),
        RealmId::new("ak:realm:AW2XhEBfjbMHqDBzRGwBXCaBZtSGUQTBe5CkC4pjU8O2").unwrap(),
        "ak.message.create",
        json!({}),
    );
    state
        .test_persistence()
        .federation_operations()
        .append(operation)
        .await
        .unwrap();
    for url in [&lookup, &format!("{base}?search=000000005001&limit=1")] {
        let page: Value = request(url)
            .send(&app_from_state(state.clone()))
            .await
            .take_json()
            .await
            .unwrap();
        assert_eq!(page["total"], 1, "{page}");
        assert_eq!(page["data"][0]["operation_id"], id);
        assert!(page["next_cursor"].is_null());
    }
    for url in [
        format!("{lookup}&cursor=0"),
        format!("{lookup}&search=x"),
        format!("{base}?operation_id=bad"),
    ] {
        let response = request(&url).send(&app_from_state(state.clone())).await;
        assert_eq!(response.status_code, Some(StatusCode::BAD_REQUEST));
    }
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("UPDATE federation_operations SET payload='{}'::jsonb WHERE id=$1::uuid")
        .bind::<diesel::sql_types::Text, _>(id)
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    let corrupt = request(&lookup).send(&app_from_state(state)).await;
    assert_eq!(corrupt.status_code, Some(StatusCode::INTERNAL_SERVER_ERROR));
}
