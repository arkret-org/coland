use arkret_models_kernel::governance::grant_constraint::{GhostChannelBinding, GrantConstraint};
use arkret_wire::CapabilityActionId;

use super::*;

fn gateway(name: &str) -> ActorId {
    let creation = EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        arkret_canonical::sha256_bytes(name.as_bytes()),
    );
    ActorId::realm(arkret_wire::RealmActorId::from_creation(
        "ak:realm:AUGIFvQctz4TjQTmvvO4Wdy-xdc5XP2ZnJ5Qpbh4s8Ru"
            .parse()
            .unwrap(),
        &creation,
    ))
}

fn applet() -> AppletId {
    "ak:applet:019d10e0-0000-7000-8000-000000000001"
        .parse()
        .unwrap()
}

#[test]
fn disjoint_channels_do_not_partition_the_gateway_set() {
    let west = gateway("West");
    let east = gateway("East");
    assert!(require_selected_gateway(&west, &[&west, &east]).is_err());
    assert!(require_selected_gateway(&west, &[&east, &west]).is_err());
    assert!(require_selected_gateway(&west, &[&east]).is_err());
    assert!(require_selected_gateway(&west, &[]).is_err());
    require_selected_gateway(&west, &[&west, &west]).unwrap();

    let epoch: arkret_wire::Hash = format!("sha256:{}", "1".repeat(64)).parse().unwrap();
    let channel = GhostChannelBinding {
        protocol: "chat".into(),
        external_instance_id: "west".into(),
        external_location_id: "ops".into(),
        strand_id: "ak:strand:AZ6GqZWWvnQ2KFwbBD-MenomzWNz-31MUAuKzBXIP0zv"
            .parse()
            .unwrap(),
    };
    let mut rule = GrantConstraint::applet_authority(applet(), west.clone(), epoch.clone());
    rule.allowed_channel_bindings = Some(vec![channel.clone()]);
    use arkret_models_kernel::governance::grant_constraint::{
        AuthorityRootRef, CapabilityGrantStatus, IssuerAuthorityRef,
    };
    let realm = west.as_realm_actor_id().unwrap().realm_id.clone();
    let service = ActorId::service("ak:did_core:web:bridge.example".parse().unwrap());
    let event_id = |seed| EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [seed; 32]);
    let root = RealmAuthorityRootCurrent {
        realm_id: realm.clone(),
        controller_actor_id: gateway("Owner"),
        controller_epoch: 0,
        authority_generation: 0,
        authority_event_ref: event_id(1),
    };
    let at = Timestamp::now();
    let parent = CapabilityGrant {
        extensions: Default::default(),
        id: GrantId::from_event_id(&event_id(2)),
        schema: arkret_wire::SchemaId::CAPABILITY_V1.to_owned(),
        realm_id: Some(realm.clone()),
        issuer_id: root.controller_actor_id.clone(),
        subject: CapabilitySubject::Actor(service.clone()),
        actions: vec![CapabilityActionId::MessageCreate.as_str().to_owned()],
        resources: vec![arkret_wire::WireResourceSelector::realm(realm.clone())],
        constraints: Default::default(),
        issuer_authority_refs: vec![IssuerAuthorityRef::RealmRoot {
            realm_id: realm.clone(),
            authority_event_ref: event_id(1),
            authority_generation: 0,
        }],
        authority_depth: 1,
        authority_root_ref: AuthorityRootRef::RealmRoot {
            realm_id: realm.clone(),
            authority_event_ref: event_id(1),
            authority_generation: 0,
        },
        issued_at: at,
        status: CapabilityGrantStatus::Active,
        updated_by: None,
        updated_at: None,
        revoked_by: None,
        revoked_at: None,
    };
    let child = |seed, actor: &ActorId, location: &str| {
        let mut binding = rule.clone();
        binding.executed_by = Some(actor.clone());
        binding.allowed_channel_bindings.as_mut().unwrap()[0].external_location_id =
            location.to_owned();
        CapabilityGrant {
            id: GrantId::from_event_id(&event_id(seed)),
            subject: CapabilitySubject::Actor(actor.clone()),
            issuer_id: service.clone(),
            issuer_authority_refs: vec![IssuerAuthorityRef::Grant {
                grant_id: parent.id.clone(),
            }],
            authority_depth: 2,
            constraints: vec![binding].into(),
            ..parent.clone()
        }
    };
    let first = child(3, &west, "ops");
    let second = child(4, &east, "eng");
    let mut grants = BTreeMap::from([
        (parent.id.clone(), parent.clone()),
        (first.id.clone(), first.clone()),
        (second.id.clone(), second.clone()),
    ]);
    let permitted = |grants: &BTreeMap<GrantId, CapabilityGrant>| {
        let candidates: Vec<_> = grants
            .values()
            .filter(|grant| {
                accepted_grant_is_current(&grant.id, grants, &root, &realm, at).unwrap()
            })
            .filter_map(|grant| gateway_subject(grant, &service, &applet(), &epoch))
            .collect();
        require_selected_gateway(&west, &candidates).is_ok()
    };
    assert!(!permitted(&grants));
    grants.get_mut(&second.id).unwrap().status = CapabilityGrantStatus::Revoked;
    assert!(permitted(&grants));
    grants.get_mut(&parent.id).unwrap().status = CapabilityGrantStatus::Revoked;
    assert!(!permitted(&grants));
    let check = |actor: &ActorId, binding: &GhostChannelBinding, rules: &[GrantConstraint]| {
        super::super::gateway_rule(
            rules,
            actor,
            &applet(),
            &epoch,
            Some(CapabilityActionId::MessageCreate),
            Some(binding),
        )
        .is_ok()
    };
    let rules = std::slice::from_ref(&rule);
    assert!(check(&west, &channel, rules));
    assert!(!check(&east, &channel, rules));
    assert!(!check(&west, &channel, &[rule.clone(), rule.clone()]));
    for wrong in [
        GhostChannelBinding {
            protocol: "other".into(),
            ..channel.clone()
        },
        GhostChannelBinding {
            external_instance_id: "east".into(),
            ..channel.clone()
        },
        GhostChannelBinding {
            external_location_id: "eng".into(),
            ..channel.clone()
        },
        GhostChannelBinding {
            strand_id: "ak:strand:Aa-h0nYxlvhQk1U9H0yQTY4hZEVTz0be75pj6U70n7qy"
                .parse()
                .unwrap(),
            ..channel.clone()
        },
    ] {
        assert!(!check(&west, &wrong, rules));
    }
}

#[test]
fn current_leaf_must_be_unique_and_match_the_authorized_key() {
    let key = arkret_canonical::base64url_encode([7u8; 32]);
    let endpoint = arkret_models_crypto::ContentEndpoint {
        actor_id: gateway("West"),
        endpoint: arkret_wire::EndpointId::Device {
            device_id: "ak:device:01904100-0000-7000-8000-000000000003"
                .parse()
                .unwrap(),
        },
        authorization_event_ref: EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [73; 32],
        ),
        signature_key_base64url: key.clone(),
    };
    let leaf = |index, actor, key| arkret_mls::MlsPublicEndpointLeaf {
        endpoint_bundle_ref: None,
        leaf_index: index,
        actor_id: actor,
        signature_key: arkret_wire::Base64UrlString::new(key).unwrap(),
    };
    let active = || leaf(0, endpoint.actor_id.clone(), key.clone());
    let stale = || {
        leaf(
            1,
            endpoint.actor_id.clone(),
            arkret_canonical::base64url_encode([8u8; 32]),
        )
    };
    require_matching_leaf(
        &[
            active(),
            leaf(
                1,
                gateway("East"),
                arkret_canonical::base64url_encode([9u8; 32]),
            ),
        ],
        &endpoint,
    )
    .unwrap();
    assert!(require_matching_leaf(&[], &endpoint).is_err());
    assert!(require_matching_leaf(&[stale()], &endpoint).is_err());
    assert!(require_matching_leaf(&[active(), stale()], &endpoint).is_err());
}

#[tokio::test]
async fn closed_registration_cannot_reactivate_a_gateway_parent() {
    let database = crate::TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = Box::pin(crate::test_fixtures::ordinary_realm::open_discussion(
        &pool,
        "gateway-instance",
    ))
    .await;
    let realm = discussion.realm_id();
    let mut conn = crate::pg_conn(&pool).await.unwrap();
    let applet = applet();
    let service: DidCoreId = "ak:did_core:web:bridge.example".parse().unwrap();
    let parent: GrantId = "ak:grant:AcFfzgdHkT6eFkto1gjLaKniVuMXx9sD0GKQwk8BXykz"
        .parse()
        .unwrap();
    let first = &discussion.unit.transactions[0].event.event_id;
    let reassertion = &discussion.head.authority_commit.event.event_id;
    assert_ne!(first, reassertion);
    // Reuse two committed Event anchors. Only the projection relation is under test.
    sql_query(
        "WITH instance AS (
        INSERT INTO applet_registration_instances VALUES ($1,$2,$3,$4,$5)
        RETURNING realm_id,applet_id,registration_event_ref
    ), source AS (
        INSERT INTO applet_grant_registration_sources
        SELECT realm_id,$6,applet_id,$7,registration_event_ref,NULL FROM instance
    ) INSERT INTO applet_registration_current_states VALUES
       ($1,$2,$7,$4,$5,1,jsonb_build_object('applet_id',$2::text,'service_id',$7::text),now())",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(applet.as_str())
    .bind::<Text, _>(reassertion.as_str())
    .bind::<Text, _>(first.as_str())
    .bind::<Text, _>(discussion.head.authority_commit.commit.commit_id.as_str())
    .bind::<Text, _>(parent.as_str())
    .bind::<Text, _>(service.as_str())
    .execute(&mut *conn)
    .await
    .unwrap();
    assert_eq!(
        &current_instance(&mut conn, &realm, &applet, &service, &parent)
            .await
            .unwrap(),
        first
    );
    sql_query(
        "UPDATE applet_registration_current_states SET instance_event_ref=$1 WHERE realm_id=$2",
    )
    .bind::<Text, _>(reassertion.as_str())
    .bind::<Text, _>(realm.as_str())
    .execute(&mut *conn)
    .await
    .unwrap();
    assert!(
        current_instance(&mut conn, &realm, &applet, &service, &parent)
            .await
            .is_err()
    );
}
