const INITIAL_UP: &str = include_str!("../migrations/00000000000000_initial/up.sql");
const INITIAL_DOWN: &str = include_str!("../migrations/00000000000000_initial/down.sql");

#[test]
fn storage_schema_has_only_the_initial_migration() {
    let migrations = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    let directories: Vec<_> = std::fs::read_dir(migrations)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_dir())
        .collect();
    assert_eq!(directories.len(), 1, "{directories:?}");
    assert!(directories[0].ends_with("00000000000000_initial"));
}

#[test]
fn push_registration_outcomes_are_keyed_by_source_and_registration() {
    let table = INITIAL_UP
        .split_once("CREATE TABLE public.push_registration_outcomes (")
        .unwrap()
        .1
        .split_once(");")
        .unwrap()
        .0;
    assert!(table.contains("PRIMARY KEY (source_station_id, registration_id)"));
    assert!(table.contains("push_target_id text NOT NULL"));
    assert!(table.contains("client_input_digest text NOT NULL"));
    assert!(INITIAL_DOWN.contains("DROP TABLE IF EXISTS push_registration_outcomes;"));
}

#[test]
fn initial_migration_indexes_committed_agent_authorizations_without_pairing_receipts() {
    let principal = INITIAL_UP
        .split_once("CREATE TABLE public.agent_principals (")
        .unwrap()
        .1
        .split_once(");")
        .unwrap()
        .0;
    for column in [
        "authorized_event_ref text",
        "authorized_public_key_digest text",
        "authorized_key_event jsonb",
    ] {
        assert!(principal.contains(column), "missing {column}");
    }
    for retired in [
        "agent_pairing_receipts",
        "pending_pairing_commit_intent",
        "awaiting_source_commit",
    ] {
        assert!(
            !INITIAL_UP.contains(retired),
            "retired pairing state {retired}"
        );
    }
}

#[test]
fn capability_authority_root_is_durable_and_distinct_from_station_tenure() {
    assert!(INITIAL_UP.contains("CREATE TABLE realm_authority_root_current_states"));
    for column in [
        "controller_actor_id JSONB NOT NULL",
        "controller_epoch BIGINT NOT NULL",
        "authority_generation BIGINT NOT NULL",
        "authority_event_ref TEXT NOT NULL",
        "current_commit_id TEXT NOT NULL",
        "current_stream_position BIGINT NOT NULL",
    ] {
        assert!(
            INITIAL_UP.contains(column),
            "missing authority-root column {column}"
        );
    }
    assert!(INITIAL_UP.contains("CREATE TABLE public.realm_authorities"));
    assert!(INITIAL_DOWN.contains("DROP TABLE IF EXISTS realm_authority_root_current_states"));
}

#[test]
fn parent_membership_inputs_are_authoritative_current_states() {
    for table in [
        "realm_policy_bundle_current_states",
        "realm_link_current_states",
        "member_state_current_states",
    ] {
        assert!(INITIAL_UP.contains(&format!("CREATE TABLE {table}")));
        assert!(INITIAL_DOWN.contains(&format!("DROP TABLE IF EXISTS {table}")));
    }
    assert!(INITIAL_UP.contains("PRIMARY KEY(realm_id,target_realm_id,link_kind)"));
    assert!(INITIAL_UP.contains("PRIMARY KEY(realm_id,member_id)"));
}

#[test]
fn actor_private_effects_share_one_exact_retry_ledger_outside_realm_history() {
    assert!(INITIAL_UP.contains("CREATE TABLE public.read_cursor_winners"));
    assert!(INITIAL_UP.contains(
        "CONSTRAINT read_cursor_winners_pk PRIMARY KEY (account_key, realm_id, read_scope_key)"
    ));
    assert!(INITIAL_UP.contains("CREATE TABLE public.actor_private_events"));
    assert!(INITIAL_UP.contains("(kind <> 'ak.account_data.set') = (outcome IS NOT NULL)"));
    assert!(INITIAL_UP.contains("CREATE TABLE public.device_push_routes"));
    assert!(INITIAL_UP.contains("CREATE TABLE public.agent_action_requests"));
    assert!(INITIAL_UP.contains("CREATE TABLE public.agent_action_rejections"));
    assert!(INITIAL_UP.contains("CREATE TABLE public.agent_action_request_terminals"));
    assert!(INITIAL_UP.contains("PRIMARY KEY (realm_id, controller_actor_key, request_event_id)"));
    assert!(INITIAL_UP.contains("CREATE TABLE public.verified_agent_request_attestations"));
    assert!(INITIAL_UP.contains("'closed_expired'"));
    assert!(INITIAL_DOWN.contains("DROP TABLE IF EXISTS public.agent_action_request_terminals"));
    assert!(
        INITIAL_DOWN.contains("DROP TABLE IF EXISTS public.verified_agent_request_attestations")
    );
    assert!(INITIAL_DOWN.contains("DROP TABLE IF EXISTS device_push_routes CASCADE"));
    assert!(INITIAL_DOWN.contains("DROP TABLE IF EXISTS actor_private_events CASCADE"));
    assert!(INITIAL_DOWN.contains("DROP TABLE IF EXISTS read_cursor_winners CASCADE"));
    assert!(!INITIAL_UP.contains("canonical_account_data_source_id"));
    assert!(INITIAL_UP.contains("OR NOT EXISTS(SELECT 1 FROM actor_private_events e"));
}

#[test]
fn agent_principal_constraints_use_spec_identifier_kinds() {
    let did_core_check = "^ak:did_core:key:[^[:space:]/:#?]+$";
    assert!(INITIAL_UP.contains(did_core_check));
    assert!(!INITIAL_UP.contains("controller_authorization_ref"));
}

#[test]
fn applet_identity_winner_is_independent_from_exact_scope_installations() {
    assert!(INITIAL_UP.contains("CREATE TABLE public.applet_managed_identities"));
    assert!(INITIAL_UP.contains("PRIMARY KEY (applet_id, target_station_id)"));
    assert!(INITIAL_UP.contains("CREATE TABLE public.applet_installations"));
    assert!(INITIAL_UP.contains("PRIMARY KEY (applet_id, service_id, effective_scope_key)"));
    assert!(INITIAL_UP.contains("record#>>'{package,service_id}' = service_id"));
    assert!(INITIAL_UP.contains("NOT (record ?| ARRAY["));
    assert!(INITIAL_UP.contains("'bot_actor_id'")); // retired install-level identity is forbidden
    assert!(INITIAL_UP.contains("record->>'target_station_id' = target_station_id"));
    assert!(INITIAL_UP.contains("request_body jsonb NOT NULL"));
    assert!(INITIAL_UP.contains("'globally_fenced_at'"));
    assert!(INITIAL_DOWN.contains("DROP TABLE IF EXISTS applet_managed_identities CASCADE"));
}

/// A directed Invite's live slot is the typed current target register. The
/// link definition, lifecycle and per-account use facts have their own current
/// owner.
#[test]
fn invite_current_registers_store_lifecycle_and_per_account_state() {
    assert!(INITIAL_UP.contains("CREATE TABLE invite_lifecycle_current_states"));
    assert!(INITIAL_UP.contains("CREATE TABLE invite_live_target_current_states"));
    assert!(INITIAL_UP.contains("PRIMARY KEY(realm_id,invitee_account_id)"));
    assert!(INITIAL_UP.contains("CREATE TABLE invite_directed_invitee_current_states"));
    assert!(INITIAL_UP.contains("CREATE TABLE realm_invite_link_current_states"));
    assert!(
        INITIAL_UP
            .contains("PRIMARY KEY(realm_id,state_kind,realm_invite_link_id,subject_account_id)")
    );
    assert!(INITIAL_DOWN.contains("DROP TABLE IF EXISTS realm_invite_link_current_states"));
}

#[test]
fn canonical_event_surfaces_use_the_committed_terminal_state() {
    assert!(INITIAL_UP.contains("CHECK (state IN ('queued', 'committed', 'rejected'))"));
    assert!(INITIAL_UP.contains("WHERE event.state = 'committed'"));
    assert!(INITIAL_UP.contains("CREATE VIEW public.committed_events AS"));
    assert!(!INITIAL_UP.contains("CREATE VIEW public.accepted_events AS"));
    assert!(INITIAL_UP.contains(
        "SELECT event.* FROM public.canonical_events event WHERE event.state = 'committed';"
    ));
    assert!(
        INITIAL_UP.contains("WHERE (kind = 'ak.realm.create'::text AND state = 'committed'::text)")
    );
    assert!(INITIAL_UP.contains("CREATE TRIGGER canonical_events_immutable"));
    assert!(INITIAL_UP.contains("BEFORE UPDATE ON public.canonical_events"));
    for immutable_column in [
        "OLD.id",
        "OLD.digest_suite",
        "OLD.digest",
        "OLD.actor_id",
        "OLD.realm_id",
        "OLD.realm_pk",
        "OLD.scope_ref",
        "OLD.kind",
        "OLD.schema_id",
        "OLD.canonical_bytes",
        "OLD.envelope",
        "OLD.received_at",
        "OLD.committed_at",
        "OLD.rejection_reason",
    ] {
        assert!(
            INITIAL_UP.contains(immutable_column),
            "canonical Event immutability trigger omitted {immutable_column}"
        );
    }

    for stale in [
        "WHERE event.state = 'accepted'",
        "kind = 'ak.realm.create'::text AND state = 'accepted'::text",
        "OLD.kind='ak.account_data.set' AND OLD.state='accepted'",
        "visible := NEW.state='accepted'",
    ] {
        assert!(
            !INITIAL_UP.contains(stale),
            "canonical Event surface retained stale state predicate: {stale}"
        );
    }
}

#[test]
fn security_transaction_uses_the_protocol_terminal_outcome_name_at_creation() {
    assert!(INITIAL_UP.contains("terminal_outcome jsonb"));
    assert!(!INITIAL_UP.contains("terminal_result"));
}

#[test]
fn security_rotation_persists_its_authorizing_device_at_creation() {
    let security_transactions = INITIAL_UP
        .split("CREATE TABLE public.security_transactions (")
        .nth(1)
        .and_then(|tail| tail.split(");").next())
        .expect("security_transactions table");
    assert!(security_transactions.contains("authorizing_device_id text"));
    let recovery_branch = security_transactions
        .split("(kind = 'recovery' AND")
        .nth(1)
        .and_then(|tail| tail.split("OR (kind = 'security_rotation'").next())
        .expect("recovery constraint branch");
    assert!(recovery_branch.contains("authorizing_device_id IS NULL"));
    assert!(recovery_branch.contains("canonical_request IS NOT NULL"));
    assert!(
        security_transactions
            .contains("kind = 'security_rotation' AND authorizing_device_id IS NOT NULL")
    );

    let revocation_heads = INITIAL_UP
        .split("CREATE TABLE public.device_revocation_linearization_heads (")
        .nth(1)
        .and_then(|tail| tail.split(");").next())
        .expect("device_revocation_linearization_heads table");
    assert!(!revocation_heads.contains("authorizing_device_id"));
}

#[test]
fn recovery_policy_uses_the_protocol_acceptance_basis_name_at_creation() {
    assert!(INITIAL_UP.contains("acceptance_basis jsonb NOT NULL"));
    assert!(!INITIAL_UP.contains("acceptance_ref jsonb"));
}

#[test]
fn actor_private_ledger_admits_only_registered_actor_private_kinds() {
    assert!(INITIAL_UP.replace('\r', "").contains(
        "kind IN ('ak.account_data.set', 'ak.agent.action_reject', 'ak.agent.action_request',\n            'ak.agent.participation.set', 'ak.device.push_route', 'ak.read_cursor.advance')"
    ));
    assert!(!INITIAL_UP.contains("'ak.account.blocklist'"));
    assert!(INITIAL_UP.contains("WHERE e.kind='ak.account_data.set'"));
    // A ledger source is immutable, so no withdrawal can invalidate it.
    assert!(!INITIAL_UP.contains("invalidate_account_global_event"));
    assert!(INITIAL_UP.contains("CREATE TRIGGER immutable_actor_private_events"));
}
