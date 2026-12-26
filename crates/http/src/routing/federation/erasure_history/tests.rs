use std::collections::BTreeSet;

use arkret_wire::{AccountId, ActorId, DidCoreId};
use serde_json::{Value, json};

use super::coordinates::accounts;

fn home() -> DidCoreId {
    DidCoreId::new("ak:did_core:web:home.example").unwrap()
}

fn local(name: &str) -> AccountId {
    AccountId::new(
        DidCoreId::new(format!("ak:did_core:web:{name}.example")).unwrap(),
        home(),
    )
}

fn actor(account: &AccountId) -> ActorId {
    ActorId::account(account.clone())
}

fn selected(route: &str, body: Value) -> BTreeSet<AccountId> {
    accounts(&format!("/_arkret/peer/{route}"), &body, &home()).unwrap()
}

#[test]
fn history_never_combines_stations_or_trusts_payload_content() {
    let sender = local("sender");
    let foreign = AccountId::new(
        sender.principal_id.clone(),
        DidCoreId::new("ak:did_core:web:away.example").unwrap(),
    );
    let hidden = local("unrelated");
    let relay = json!({
        "signals":[
            {"sender_actor_id":actor(&sender),"metadata":{"account_id":hidden}},
            {"sender_actor_id":actor(&sender),"payload":{"account_id":hidden}},
            {"sender_actor_id":actor(&foreign),"envelope":{"sender_actor_id":actor(&hidden)}},
            {"sender_actor_id":ActorId::service(home())}
        ],
        "account_id":hidden,"event_submission":{"event":{"actor_id":actor(&hidden)}},"unrecognized":[hidden]
    });
    assert_eq!(
        selected("signals/relay", relay.clone()),
        BTreeSet::from([sender])
    );
    assert!(selected("keys/keypackage-claims/resolve", relay).is_empty());
    assert!(
        accounts(
            "/_arkret/peer/signals/relay",
            &json!({"signals":[{"sender_actor_id":hidden}]}),
            &home()
        )
        .is_err()
    );
}

#[test]
fn event_branch_and_kind_are_part_of_the_coordinate() {
    let sender = local("sender");
    let executor = local("executor");
    let hidden = local("other");
    let body = json!({
        "submission_kind":"authority_forward",
        "event_submission":{"event":{
            "kind":"ak.message.create","actor_id":actor(&sender),"executed_by":actor(&executor),
            "external_ref":{"account_id":hidden},
            "payload":{"member_actor_id":actor(&hidden),"controller_account_id":hidden,
                "content":{"actor_id":actor(&hidden)},"account_id":hidden,"metadata":{"sender":hidden}}
        }},
        "replications":[{"event_submission":{"event":{"actor_id":actor(&hidden)}}}]
    });
    assert_eq!(selected("events", body), BTreeSet::from([sender, executor]));
    assert!(
        accounts(
            "/_arkret/peer/events",
            &json!({"submission_kind":"custom","actor_id":actor(&hidden)}),
            &home()
        )
        .is_err()
    );
}

#[test]
fn registered_direct_and_replication_keep_real_participants_and_controller() {
    let sender = local("owner");
    let agent = local("agent");
    let controller = local("controller");
    let bundle = local("evidence");
    let committed = json!({"event_submission":{"event":{
        "actor_id":actor(&sender),"kind":"ak.member.state","payload":{
            "member_actor_id":actor(&agent),"agent_controller_binding":{"controller_account_id":controller},
            "reason":{"account_id":local("unrelated")}
        }
    }}});
    for mut request in [
        json!({"submission_kind":"registered_atomic_unit","unit":{"committed_events":[committed]}}),
        json!({"submission_kind":"committed_replication","replications":[committed]}),
        json!({"submission_kind":"authority_forward","direct_conversation_founding_forward":{
            "unit":{"events":[committed["event_submission"]]}
        }}),
    ] {
        request["endpoint_auth_bundles"] = json!([{"bundle":{"account_id":bundle}}]);
        assert_eq!(
            selected("events", request),
            BTreeSet::from([
                sender.clone(),
                agent.clone(),
                controller.clone(),
                bundle.clone()
            ])
        );
    }
}

#[test]
fn introductions_contacts_bootstrap_and_claims_keep_each_local_owner() {
    let operator = local("operator");
    let member = local("member");
    let unrelated = local("presentation");
    for (path, body) in [
        (
            "contacts",
            json!({"requester":{"actor_id":actor(&operator),"display_name":{"account_id":unrelated}},
            "introduction_evidence":{"principal_locator":{"account_id":member}}}),
        ),
        (
            "invites",
            json!({"invite_event":{"actor_id":actor(&operator),"kind":"ak.invite.create",
            "payload":{"invitee_account_id":member,"metadata":{"account_id":unrelated}}}}),
        ),
        (
            "realm-joins/bootstrap",
            json!({"member_account_id":member,"content_intent":{"controller_account_id":operator}}),
        ),
        (
            "keys/keypackages/claim",
            json!({"requester_actor_id":actor(&operator),"target_agent_account_id":member}),
        ),
        (
            "keys/lookup",
            json!({"requester_account_id":operator,"device_key_selectors":[{"account_id":member}]}),
        ),
        (
            "events",
            json!({"submission_kind":"authority_forward","mls_submission":{
            "commit_event":{"actor_id":actor(&operator)},"welcomes":[{"recipient_actor_id":actor(&member)}]}}),
        ),
        (
            "consents/proxy",
            json!({"holder_account_id":operator,"command":{"body":{
                "requester_actor_id":actor(&member),"opaque":{"account_id":unrelated}
            }}}),
        ),
    ] {
        assert_eq!(
            selected(path, body),
            BTreeSet::from([operator.clone(), member.clone()]),
            "{path}"
        );
    }
}
