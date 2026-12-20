use super::*;

pub(super) async fn case_sidecar_snapshot_lists_and_scans_keep_private_stream_coordinates() {
    use arkret_wire::{ActorId, StreamRef, StreamScanDirection, StreamScanRequestBody};
    use coland_storage::{AccountRealmStreamList, AccountStreamScan};
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let historical_station = historical_control_source::HistoricalControlStation::new(
        "sidecar-native-control",
        [83; 32],
    );
    let station = historical_station.core.clone();
    let did = historical_station.did.clone();
    let principal = accepted_controller(&pool, did.clone()).await;
    let controller = &principal.history.account;
    let unit =
        ordinary_realm::bootstrap_unit_for_account("sidecar-stream-disclosure", controller, &did);
    let unit = ordinary_realm::source_bootstrap(&pool, unit).await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    store
        .admit_ordinary_realm_bootstrap_unit(&unit, unit.transactions[0].commit.committed_at)
        .await
        .unwrap();
    let parent = unit.transactions.last().unwrap();
    let project = parent.event.require_realm_id().expect("Realm fixture");
    let actor = ActorId::account(controller.clone());
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let strand = ordinary_realm::next_request(
        parent,
        EventKind::StrandCreate,
        &controller.principal_id,
        serde_json::json!({"object":{"schema":"ak.schema.strand.v1","realm_id":project,
            "tracks":{"discussion":{"primary":true,"profile":"discussion"}},"metadata":{"title":"Sidecar source"},
            "state":"active","created_by":actor,"created_at":arkret_canonical::format_timestamp_canonical(parent.commit.committed_at)}}),
        parent.commit.committed_at,
    );
    let strand = ordinary_realm::source_request(&pool, strand).await;
    uow.commit_event(strand.clone()).await.unwrap();
    let source = arkret_wire::StrandId::from_event_id(&strand.authority_commit.event.event_id);
    let mut create = Box::pin(ordinary_realm::sourced_private_create(
        &pool,
        &strand.authority_commit,
        controller,
    ))
    .await;

    create.authority_commit.commit.signature.verification_method =
        arkret_wire::DidUrl::new(format!("{did}#authority")).unwrap();
    ordinary_realm::seal_final_commit(&mut create.authority_commit.commit);
    create.self_producer_guard = Some(coland_storage::SelfProducerCommitGuard::HumanDevice(
        principal
            .admit_founding_device(&PgPersistenceStore::new(pool.clone()))
            .await
            .unwrap(),
    ));
    let sidecar = RealmId::from_event_id(&create.authority_commit.event.event_id);
    assert_eq!(ordinary_realm::source_realm(&create), project);
    let private_realm =
        arkret_wire::RealmId::from_event_id(&create.authority_commit.event.event_id);
    let stream = StreamRef::Realm {
        realm_id: private_realm.clone(),
    };
    let attach = Box::pin(ordinary_realm::ensure_private(&pool, &create, &source)).await;
    let other = accepted_controller(&pool, did.clone()).await;
    let foreign = other.history.account.clone();
    let join = ordinary_realm::next_request_for_actor(
        &strand.authority_commit,
        EventKind::MemberState,
        ActorId::account(foreign.clone()),
        serde_json::json!({"realm_id":strand.authority_commit.event.require_realm_id().unwrap(),"member_actor_id":ActorId::account(foreign.clone()),"membership":"join"}),
        strand.authority_commit.commit.committed_at + jiff::SignedDuration::from_millis(1),
    );
    let join = Box::pin(ordinary_realm::source_request(&pool, join)).await;
    uow.commit_event(join).await.unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[83; 32]);
    let method = arkret_wire::DidUrl::new(format!("{did}#authority")).unwrap();
    let sign = |material: &coland_storage::RealmStateSnapshotMaterial| {
        coland_services::authority_commit::build_signed_realm_state_snapshot(
            material,
            method.clone(),
            &key,
            arkret_canonical::Timestamp::now(),
        )
        .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
    };
    let native_status = management_current_for_accounts(
        &pool,
        &historical_station,
        std::slice::from_ref(controller),
    )
    .await;
    use arkret_event_draft::EventPayloadExt as _;
    let auth = principal
        .history
        .events
        .iter()
        .find(|e| e.kind == EventKind::DeviceAuthorize)
        .unwrap();
    let realm = auth.require_realm_id().expect("controller PCR");
    let reader = coland_storage::OwnerSidecarHistoryReader {
        holder: coland_storage::SidecarHistoryHolder::Controller(
            coland_storage::HumanPcrHistoryReader {
                account_id: controller.clone(),
                device_id: principal.history.founding_device_id.clone(),
                credential_device_binding: Some(
                    arkret_models_identity::session_credential::SessionGrantDeviceBinding {
                        device_id: principal.history.founding_device_id.clone(),
                        authorization_event_id: auth.event_id.clone(),
                        device_generation: auth
                            .as_device_authorize()
                            .unwrap()
                            .authorized_device_generation,
                    },
                ),
                credential_expires_at: arkret_canonical::Timestamp::now()
                    + jiff::SignedDuration::from_mins(10),
                account_status_observation: native_status.observations.into_iter().next(),
            }
            .into(),
        ),
        station_history: historical_station.history.clone(),
    };
    assert!(store.is_private_snapshot_stream(&stream).await.unwrap());
    let public_stream = StreamRef::Realm {
        realm_id: project.clone(),
    };
    assert!(
        !store
            .is_private_snapshot_stream(&public_stream)
            .await
            .unwrap()
    );
    assert!(
        store
            .owner_sidecar_history_head(&reader, &realm, &public_stream, &station, &sign)
            .await
            .is_err()
    );
    let (head, mut guard) = store
        .owner_sidecar_history_head(&reader, &realm, &stream, &station, &sign)
        .await
        .unwrap()
        .expect("signed private head");
    assert!(guard.prepare_handoff().await);
    guard.finish().await.unwrap();
    assert_eq!(head.realm_id, private_realm);
    assert_eq!(head.history_basis.as_ref().unwrap().stream_ref, stream);
    head.validate_purpose().unwrap();
    let (exact, mut guard) = store
        .owner_sidecar_history_by_ref(&reader, &realm, &stream, &head.snapshot_id, &station)
        .await
        .unwrap()
        .expect("issued private head by reference");
    assert!(guard.prepare_handoff().await);
    guard.finish().await.unwrap();
    assert_eq!(exact, head);
    assert!(
        store
            .owner_sidecar_history_by_ref(
                &reader,
                &realm,
                &public_stream,
                &head.snapshot_id,
                &station
            )
            .await
            .unwrap()
            .is_none()
    );
    let attach_tx = &attach.authority_commit;
    let fact = attach_tx
        .producer_signer_fact
        .as_ref()
        .unwrap()
        .as_account_device()
        .unwrap();
    let selector = |position| arkret_models_identity::SignerKeyQuerySelector::HistoricalEvent {
        sender: arkret_models_identity::HistoricalSignerKeyQuerySender::AccountDevice {
            actor: fact.actor.clone(),
            device_id: fact.device_id.clone(),
            verification_method: fact.verification_method.clone(),
            committed_event_ref: arkret_models_identity::HistoricalTargetRef {
                event_id: attach_tx.event.event_id.clone(),
                commit_id: attach_tx.commit.commit_id.clone(),
                stream_position: position,
            },
        },
    };
    let (originals, guard) = store
        .private_sidecar_originals(&reader, &realm, &[], &[selector(0), selector(1)], &station)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(originals.len(), 1);
    assert_eq!(originals[0].0.commit, attach_tx.commit);
    assert_eq!(originals[0].1.selector(), &selector(1));
    guard.finish().await.unwrap();
    let snapshot = store
        .owner_sidecar_history_material(&reader, &stream, &station)
        .await
        .unwrap();
    assert_eq!(
        snapshot.purpose,
        arkret_wire::RealmSnapshotPurpose::StreamHistory
    );
    let foreign_snapshot = store
        .realm_state_snapshot_material_for_account(&project, &foreign)
        .await
        .unwrap()
        .unwrap();
    assert!(
        snapshot
            .visible_stream_heads
            .iter()
            .any(|head| head.stream_ref == stream
                && head.stream_position == 1
                && head.commit_id == attach.authority_commit.commit.commit_id)
    );
    assert!(
        snapshot
            .retention_and_history_floor
            .stream_floors
            .iter()
            .any(|floor| floor.stream_ref == stream && floor.oldest_position == 0)
    );
    assert!(snapshot.current_state_entries.iter().any(|row| matches!(row, arkret_wire::CurrentState::Value {selector:arkret_wire::CurrentSelector::Sidecar {realm_id,..},revision,..} if realm_id == &sidecar && revision.stream_position == 0)));
    assert!(
        !foreign_snapshot
            .visible_stream_heads
            .iter()
            .any(|head| head.stream_ref == stream)
    );
    assert!(
        !foreign_snapshot
            .current_state_entries
            .iter()
            .any(|row| matches!(
                row,
                arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::Sidecar { .. }
                        | arkret_wire::CurrentSelector::SidecarContext { .. },
                    ..
                }
            ))
    );
    let now_ms = arkret_canonical::Timestamp::now().as_millisecond();
    let window_request = coland_storage::AccountRealmWindowRequest {
        realm_id: realm.clone(),
        account: controller.clone(),
        issuer: station.clone(),
        max_window_event_count: 20,
        window_cursor: format!("ak:cursor:{}", uuid::Uuid::now_v7().as_simple()),
        expires_at_ms: now_ms + 300_000,
        now_ms,
        byte_budget: 7 * 1024 * 1024,
        delivered_heads: Vec::new(),
        selected_stream_refs: Some(vec![stream.clone()]),
    };
    let private = store
        .freeze_owner_sidecar_window(&reader, &window_request, &sign)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(private.window.stream_ref, stream);
    assert_eq!(
        private.window.head_commit_ref,
        attach.authority_commit.commit.commit_id
    );
    assert_eq!(private.window.next_position, 2);
    assert!(private.window.complete);
    assert!(private.window.preview_only.is_none());
    assert!(private.additional_windows.is_empty());
    assert_eq!(private.current_stream_heads, snapshot.visible_stream_heads);
    assert_eq!(
        private.current_state_entries,
        snapshot.current_state_entries
    );
    assert_eq!(
        private.governance_generation,
        snapshot.governance_generation
    );
    assert_eq!(private.committed_events.len(), 2);
    assert_eq!(
        private.committed_events[0].commit(),
        &create.authority_commit.commit
    );
    assert_eq!(
        private.committed_events[1].commit(),
        &attach.authority_commit.commit
    );
    let public = store
        .freeze_account_realm_window(
            &coland_storage::AccountRealmWindowRequest {
                account: foreign.clone(),
                realm_id: project.clone(),
                selected_stream_refs: None,
                window_cursor: format!("ak:cursor:{}", uuid::Uuid::now_v7().as_simple()),
                ..window_request
            },
            &sign,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        public.current_stream_heads,
        foreign_snapshot.visible_stream_heads
    );
    assert_eq!(
        public.current_state_entries,
        foreign_snapshot.current_state_entries
    );
    assert!(
        std::iter::once(&public.window)
            .chain(public.additional_windows.iter())
            .all(|window| window.stream_ref != stream)
    );
    let AccountRealmStreamList::Listed(streams) = store
        .list_realm_streams_for_account(&project, controller, &station)
        .await
        .unwrap()
    else {
        panic!("controller project streams must be proved")
    };
    assert_eq!(streams.len(), 1);
    assert_eq!(
        streams[0].stream_ref(&project),
        StreamRef::Realm {
            realm_id: project.clone()
        }
    );
    let private_heads = store
        .owner_sidecar_visible_heads(&reader, &realm, &station, &[])
        .await
        .unwrap();
    assert_eq!(private_heads, snapshot.visible_stream_heads);
    for (direction, expected) in [
        (
            StreamScanDirection::After(None),
            &create.authority_commit.commit,
        ),
        (
            StreamScanDirection::Before(None),
            &attach.authority_commit.commit,
        ),
    ] {
        let request = StreamScanRequestBody {
            stream_ref: stream.clone(),
            direction,
            limit: 1,
        };
        let AccountStreamScan::Page(page) = store
            .scan_stream_for_account(&request, controller, &station)
            .await
            .unwrap()
        else {
            panic!("controller scan must be served")
        };
        page.validate_for_request(&request).unwrap();
        assert_eq!(page.committed_events.len(), 1);
        assert_eq!(page.committed_events[0].commit(), expected);
        assert!(matches!(
            store
                .scan_stream_for_account(&request, &foreign, &station)
                .await
                .unwrap(),
            AccountStreamScan::NotAuthorized
        ));
        // A Station credential alone cannot read personal Sidecar history, even at H.
        assert!(matches!(
            store
                .scan_stream_for_peer(&request, &foreign.station_id, &station)
                .await
                .unwrap(),
            coland_storage::PeerStreamScan::NotAuthorized
        ));
    }
    fixture_future(|| async {
        // The bounded tail depends only on the private definition H accepted.
        let next = ordinary_realm::attach_request(
            &attach,
            &sidecar,
            serde_json::json!({"kind":"strand","strand_id":source}),
            1,
            None,
            &create.authority_commit.event.event_id,
        );
        let next = ordinary_realm::source_pcr_request(&pool, next).await;
        Box::pin(ordinary_realm::submit_private(&pool, &next)).await.unwrap();
        let bounded = coland_storage::AccountRealmWindowRequest {
            realm_id:realm.clone(), account:controller.clone(), issuer:station.clone(), max_window_event_count:1,
            window_cursor:format!("ak:cursor:{}", uuid::Uuid::now_v7().as_simple()),
            expires_at_ms:now_ms + 300_000, now_ms, byte_budget:7 * 1024 * 1024,
            delivered_heads:Vec::new(), selected_stream_refs:Some(vec![stream.clone()]),
        };
        let frozen = store.freeze_owner_sidecar_window(&reader, &bounded, &sign).await.unwrap().unwrap();
        assert_eq!(frozen.window.preview_only, None);
        assert_eq!(frozen.committed_events.len(), 1);
        assert_eq!(frozen.committed_events[0].commit(), &next.authority_commit.commit);
        let frame_for=|frozen:&coland_storage::AccountRealmWindow, cursor:&str| arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry {
            window_snapshot_cursor:Some(cursor.to_owned()),
            streams:Some(vec![frozen.window.clone()]),
            committed_events:Some(frozen.committed_events.clone()),
            ..Default::default()
        };
        let detail=frame_for(&frozen,&bounded.window_cursor);
        let publication=frozen.owner_publication.as_ref().unwrap();
        assert_eq!(publication.streams.as_slice(),&[(frozen.window.clone(),2)]);
        let replaced_cursor = frame_for(&frozen, &format!("ak:cursor:{}", uuid::Uuid::now_v7().as_simple()));
        assert!(store.guard_owner_sidecar_frame(
            publication, &reader, &realm, &station, &replaced_cursor,
        ).await.is_err(), "physical handoff must use the cursor frozen with this window");
        let mut lease=store.guard_owner_sidecar_frame(publication,&reader,&realm,&station,&detail).await.unwrap();
        assert!(lease.prepare_handoff().await);
        lease.finish().await.unwrap();
        let from_inception=coland_storage::AccountRealmWindowRequest {
            max_window_event_count:3, window_cursor:format!("ak:cursor:{}",uuid::Uuid::now_v7().as_simple()), ..bounded.clone()
        };
        let complete=store.freeze_owner_sidecar_window(&reader,&from_inception,&sign).await.unwrap().unwrap();
        let whole=complete.owner_publication.as_ref().unwrap();
        assert_eq!(whole.streams.as_slice(),&[(complete.window.clone(),0)]);
        assert_eq!(complete.committed_events.iter().map(|view|view.commit()).collect::<Vec<_>>(),
            vec![&create.authority_commit.commit,&attach.authority_commit.commit,&next.authority_commit.commit]);
        let whole_detail=frame_for(&complete,&from_inception.window_cursor);
        let mut lease=store.guard_owner_sidecar_frame(whole,&reader,&realm,&station,&whole_detail).await.unwrap();
        assert!(lease.prepare_handoff().await);
        lease.finish().await.unwrap();
        let resumed=arkret_wire::CommitStreamHead{stream_ref:stream.clone(),stream_position:1,commit_id:attach.authority_commit.commit.commit_id.clone()};
        let heads=store.owner_sidecar_visible_heads(&reader,&realm,&station,std::slice::from_ref(&resumed)).await.unwrap();
        assert!(heads.iter().any(|head|head.stream_ref==stream && head.commit_id==next.authority_commit.commit.commit_id));
        let continuation = coland_storage::AccountRealmWindowRequest {
            delivered_heads: vec![resumed],
            window_cursor: format!("ak:cursor:{}", uuid::Uuid::now_v7().as_simple()),
            ..bounded.clone()
        };
        let tail = store.freeze_owner_sidecar_window(&reader, &continuation, &sign).await.unwrap().unwrap();
        assert_eq!(tail.committed_events.len(), 1);
        assert_eq!(tail.committed_events[0].commit(), &next.authority_commit.commit);
        let basis = frozen.window.window_start_basis.unwrap();
        let Some((history,mut guard)) = store
            .owner_sidecar_history_by_ref(&reader, &realm, &stream, &basis.snapshot_ref, &station)
            .await.unwrap() else {panic!("the window must retain its independently signed private history");};
        assert!(guard.prepare_handoff().await);
        guard.finish().await.unwrap();
        assert!(coland_storage::signed_snapshot_matches_material(&history, &snapshot));
        assert_eq!(publication.streams[0].0.window_start_basis.as_ref(),Some(&basis));
        let (same_original, mut original_guard)=store.owner_sidecar_history_by_ref(
            &reader,&realm,&stream,&basis.snapshot_ref,&station,
        ).await.unwrap().expect("the owner's exact reserved original remains readable");
        assert!(original_guard.prepare_handoff().await);
        original_guard.finish().await.unwrap();
        assert_eq!(same_original, history);
        assert_eq!(history.snapshot_id, basis.snapshot_ref);
        assert_eq!(history.realm_id, private_realm);
        assert_eq!(history.governance_generation, frozen.governance_generation);
        assert_eq!(history.purpose, arkret_wire::RealmSnapshotPurpose::StreamHistory);
        history.validate_purpose().unwrap();
        assert!(history.require_full_recovery().is_err());
        assert!(store
            .issued_realm_state_snapshot(&realm, &foreign, &basis.snapshot_ref, &station)
            .await
            .unwrap()
            .is_none());
        let signed_basis = history.history_basis.as_ref().unwrap();
        assert_eq!(&signed_basis.account_id, controller);
        assert_eq!(signed_basis.stream_ref, stream);
        assert_eq!(signed_basis.anchor_position, attach.authority_commit.commit.stream_position);
        assert_eq!(signed_basis.anchor_commit_ref, attach.authority_commit.commit.commit_id);
        assert_eq!(basis.anchor_commit_ref, attach.authority_commit.commit.commit_id);
        let refs = basis.accepted_dependency_refs.as_ref().unwrap();
        assert_eq!(signed_basis.accepted_dependency_refs.as_slice(), refs.as_slice());
        assert!(refs.is_empty());
        let (definition, _) = history.sidecar_history_definition().unwrap();
        assert_eq!(definition.event_id, create.authority_commit.event.event_id);
        assert_eq!(definition.commit_id, create.authority_commit.commit.commit_id);
        assert_eq!(definition.stream_ref, create.authority_commit.commit.stream_ref);
        assert_eq!(definition.stream_position, create.authority_commit.commit.stream_position);
        let missing=arkret_wire::RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(b"unissued owner snapshot"));
        assert!(store.owner_sidecar_history_by_ref(&reader,&realm,&stream,&missing,&station).await.unwrap().is_none());
        // Model a membership ABA between two reads. There is no new private
        // commit and the final digest is identical, but the old frame is stale.
        let old = publication.audience_state.as_ref().unwrap();
        assert_eq!(old.realm_id, sidecar);
        assert_eq!(old.governance_station_id, station);
        {
            use diesel_async::RunQueryDsl;
            let mut conn = pool.get().await.unwrap();
            let changed = diesel::sql_query("UPDATE sidecar_current_states SET audience_revision=audience_revision+2 WHERE sidecar_id=$1")
                .bind::<diesel::sql_types::Text,_>(sidecar.as_str())
                .execute(&mut *conn).await.unwrap();
            assert_eq!(changed, 1);
        }
        let probe = store.owner_sidecar_audience(&reader, &stream, &station).await.unwrap().unwrap();
        assert_eq!(probe.audience_revision, old.audience_revision + 2);
        assert_eq!(probe.participant_authority_digest, old.participant_authority_digest);
        assert!(store.guard_owner_sidecar_frame(publication,&reader,&realm,&station,&detail).await.is_err());
        let refresh = coland_storage::AccountRealmWindowRequest {
            delivered_heads: heads,
            window_cursor: format!("ak:cursor:{}", uuid::Uuid::now_v7().as_simple()),
            ..bounded.clone()
        };
        let empty = store.freeze_owner_sidecar_window(&reader, &refresh, &sign).await.unwrap().unwrap();
        assert!(empty.committed_events.is_empty());
        let fresh = empty.owner_publication.as_ref().unwrap();
        assert_eq!(fresh.audience_state.as_ref().unwrap().audience_revision, probe.audience_revision);
        let empty_detail = frame_for(&empty, &refresh.window_cursor);
        let mut lease = store.guard_owner_sidecar_frame(fresh,&reader,&realm,&station,&empty_detail).await.unwrap();
        assert!(lease.prepare_handoff().await);
        lease.finish().await.unwrap();
        let coland_storage::SidecarHistoryHolder::Controller(device)=&reader.holder else {unreachable!()};
        let next_status=management_signed_status(
            &historical_station, controller, &realm, device.account_status_observation.as_ref().map(|o|o.record()),
            arkret_models_kernel::objects::account_status::AccountStatus::Deactivated);
        management_append_status(&PgPersistenceStore::new(pool.clone()),&historical_station,&next_status).await;
        assert!(store.guard_owner_sidecar_frame(publication,&reader,&realm,&station,&detail).await.is_err());
        assert!(store.owner_sidecar_audience(&reader, &stream, &station).await.is_err());
        assert!(store.guard_owner_sidecar_frame(fresh,&reader,&realm,&station,&empty_detail).await.is_err());
        assert!(store.owner_sidecar_history_by_ref(&reader,&realm,&stream,&basis.snapshot_ref,&station).await.is_err(),
            "the same issued original becomes unavailable when the owner's active Account status ends");
        assert!(store.owner_sidecar_history_by_ref(&reader,&realm,&stream,&missing,&station).await.is_err(),
            "qualification also precedes looking up a missing original");
        eprintln!("[owner-sidecar-history] window=delivered ordered=3 by_ref=verified unissued=unavailable continuation=covered deactivated=denied");

    }).await;
}
