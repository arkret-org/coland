//! One statement snapshot. $1/$2 are the exact Account/Actor objects, $3/$4
//! their SDK canonical keys, $5/$6 the full relational key, $7 the signed
//! Account PCR, and $8 the registered scoped search manifest key prefix.
pub(super) const INVENTORY: &str = r#"
WITH originals AS (
    SELECT pk, envelope FROM canonical_events
    WHERE actor_id=$4 OR envelope->'actor_id'=$2 OR envelope->'executed_by'=$2
       OR realm_id=$7
       OR envelope#>'{payload,member_id}'=$2
       OR envelope#>'{payload,account_id}'=$1
       OR envelope#>'{payload,controller_account_id}'=$1
       OR envelope#>'{payload,invitee_account_id}'=$1
       OR envelope#>'{payload,target_actor_id}'=$2
), uploads AS (
    -- A tus reservation has no object. Only its committed completion
    -- connects the Blob to the authenticated creator of the upload.
    SELECT outcome->>'blob_ref' AS ref FROM blob_creation_keys WHERE actor_id=$4
    UNION ALL SELECT c.outcome->>'blob_ref' FROM blob_creation_keys k
        JOIN resumable_blob_completions c ON c.upload_id=k.key_hash
        WHERE k.actor_id=$4
), blob_refs AS (
    SELECT ref FROM uploads
    UNION ALL SELECT d.blob_ref FROM originals o
        JOIN content_originals c ON c.event_pk=o.pk
        JOIN content_original_blobs d USING (event_id)
    UNION ALL SELECT d.blob_ref FROM content_recovery_episodes e
        JOIN content_recovery_inventory_blobs d USING (authorization_event_ref)
        WHERE e.actor_id=$2
    UNION ALL SELECT d.blob_ref FROM content_recovery_episodes e
        JOIN content_recovery_cleanup_blobs d USING (authorization_event_ref)
        WHERE e.actor_id=$2
    UNION ALL SELECT c.blob_ref FROM capture_blob_commits c
        JOIN originals o ON o.envelope->>'event_id'=c.start_event_id
), owned_blobs AS (
    SELECT b.id,b.legal_hold,b.storage_backend,
           EXISTS(SELECT 1 FROM capture_blob_commits c WHERE c.blob_ref=b.id
                AND c.artifact#>'{retention,audit_locked}'='true'::jsonb) AS permanent
    FROM blobs b
    WHERE b.uploaded_by IN ($3,$4) OR b.payload->'confirmed_uploaders'->$5::text=$2
       OR b.id IN (SELECT ref FROM blob_refs)
), backups AS (
    SELECT b.metadata, i.envelope_digest FROM key_backups b LEFT JOIN accounts owner ON owner.pk=b.account_pk
    JOIN key_backup_identities i ON i.id=b.id
    WHERE b.actor_id=$4 OR b.payload->'actor_id'=$2
       OR (owner.principal_id=$5 AND owner.station_id=$6)
), deliveries AS (
    SELECT recipient,recipient_device_authorization AS selector FROM device_messages
    UNION ALL SELECT recipient,recipient_device_authorization FROM device_message_ack_tokens
        WHERE effective_scope IS NULL
    UNION ALL SELECT recipient,recipient_device_authorization FROM mls_welcome_deliveries
        WHERE recipient_endpoint_kind='device'
    UNION ALL SELECT recipient,recipient_device_authorization FROM read_cursor_device_updates
), private_events AS (
    SELECT envelope FROM actor_private_events WHERE actor_private_event_owner(envelope)=$1
)
SELECT
    EXISTS(SELECT 1 FROM originals)
    OR EXISTS(SELECT 1 FROM own_membership_terminal_originals WHERE member_id=$4 OR event_json->'actor_id'=$2)
    OR EXISTS(SELECT 1 FROM principal_resolution_events WHERE principal_id=$5 AND station_id=$6)
    OR EXISTS(SELECT 1 FROM pcr_genesis_units WHERE principal_id=$5 AND station_id=$6)
    AS canonical_log_minimization,

    EXISTS(SELECT 1 FROM owned_blobs)
    OR EXISTS(SELECT 1 FROM blob_refs WHERE ref IS NOT NULL)
    AS blob_store,

    EXISTS(SELECT 1 FROM projection_events p JOIN originals o ON p.event_pk=o.pk)
    OR EXISTS(SELECT 1 FROM projection_events WHERE sender_id=$4)
    OR EXISTS(SELECT 1 FROM messages WHERE sender=$4)
    OR EXISTS(SELECT 1 FROM principal_resolutions WHERE principal_id=$5 AND station_id=$6)
    OR EXISTS(SELECT 1 FROM principal_resolution_current_states WHERE principal_id=$5 AND station_id=$6)
    OR EXISTS(SELECT 1 FROM actor_profile_current_states WHERE actor_id=$2)
    OR EXISTS(SELECT 1 FROM account_summary_current WHERE actor_key=$4)
    OR EXISTS(SELECT 1 FROM account_summary_versions WHERE actor_key=$4)
    OR EXISTS(SELECT 1 FROM account_global_versions WHERE actor_key=$4)
    OR EXISTS(SELECT 1 FROM member_state_current_states WHERE member_id=$4)
    OR EXISTS(SELECT 1 FROM member_identity_updates_current_states WHERE member_id=$4)
    OR EXISTS(SELECT 1 FROM member_join_origins WHERE member_id=$4)
    OR EXISTS(SELECT 1 FROM replica_stream_anchors WHERE member_account_id=$1)
    OR EXISTS(SELECT 1 FROM replica_authorization_rows WHERE selector->'actor_id'=$2 OR realm_id=$7)
    OR EXISTS(SELECT 1 FROM realm_state_snapshot_issuances WHERE account_id=$3)
    OR EXISTS(SELECT 1 FROM realm_state_snapshots WHERE realm_id=$7)
    OR EXISTS(SELECT 1 FROM sidecar_current_states WHERE controller_account_id=$1)
    OR EXISTS(SELECT 1 FROM invite_live_target_current_states WHERE invitee_account_id=$3)
    OR EXISTS(SELECT 1 FROM consent_current_states WHERE holder_account_id=$1 OR peer_id=$2)
    OR EXISTS(SELECT 1 FROM strand_watch_current_states WHERE watcher_actor_id=$4)
    OR EXISTS(SELECT 1 FROM rsvp_current_states WHERE responder_actor_id=$2)
    OR EXISTS(SELECT 1 FROM mls_membership_departures WHERE member_id=$4)
    OR EXISTS(SELECT 1 FROM mls_endpoint_current_bindings WHERE actor_id=$2)
    OR EXISTS(SELECT 1 FROM mls_roster_leaf_origins WHERE actor_id=$2)
    OR EXISTS(SELECT 1 FROM content_endpoint_admission_history WHERE binding->'actor_id'=$2)
    OR EXISTS(SELECT 1 FROM mls_consumed_proposal_provenance
        WHERE sender_actor_id=$2 OR target_before_actor_id=$2 OR target_after_actor_id=$2)
    OR EXISTS(SELECT 1 FROM mls_leaf_allocations WHERE target_actor_id=$2)
    OR EXISTS(SELECT 1 FROM mls_post_join_allocations WHERE target_actor_id=$2)
    OR EXISTS(SELECT 1 FROM mls_first_leaf_consents WHERE target_member_id=$4)
    OR EXISTS(SELECT 1 FROM endpoint_authority_history WHERE principal_id=$5 AND station_id=$6)
    OR EXISTS(SELECT 1 FROM endpoint_remote_bundles WHERE account_key=$3)
    OR EXISTS(SELECT 1 FROM endpoint_reconfirmations WHERE account_key=$3)
    OR EXISTS(SELECT 1 FROM endpoint_reconfirmation_replays WHERE account_key=$3)
    AS projection_store,

    a.display_name IS NOT NULL OR a.payload <> '{}'::jsonb OR l.changed_by IS NOT NULL
    OR EXISTS(SELECT 1 FROM account_localparts WHERE account_pk=a.pk)
    OR EXISTS(SELECT 1 FROM sessions WHERE account_pk=a.pk)
    OR EXISTS(SELECT 1 FROM sync_cursor_handles WHERE binding_subject=$3)
    OR EXISTS(SELECT 1 FROM sync_cursor_revocations WHERE account_id=$1)
    OR EXISTS(SELECT 1 FROM account_datas WHERE actor_id=$4)
    OR EXISTS(SELECT 1 FROM account_data_changes WHERE actor_id=$4)
    OR EXISTS(SELECT 1 FROM account_data_change_retention WHERE actor_id=$4)
    OR EXISTS(SELECT 1 FROM account_global_channel_clocks WHERE actor_key=$4)
    OR EXISTS(SELECT 1 FROM private_events)
    OR EXISTS(SELECT 1 FROM read_cursor_winners WHERE account_key=$3)
    OR EXISTS(SELECT 1 FROM agent_action_requests WHERE controller_account_key=$3)
    OR EXISTS(SELECT 1 FROM agent_action_rejections WHERE controller_account_key=$3)
    OR EXISTS(SELECT 1 FROM agent_principals WHERE controller_account_pk=a.pk)
    OR EXISTS(SELECT 1 FROM consent_private_effect_jobs WHERE holder_account_id=$1)
    OR EXISTS(SELECT 1 FROM consent_private_effect_fences WHERE holder_account_id=$1)
    OR EXISTS(SELECT 1 FROM consent_private_proxy_fences WHERE holder_account_id=$1)
    OR EXISTS(SELECT 1 FROM consent_private_effect_cuts WHERE holder_account_id=$1)
    OR EXISTS(SELECT 1 FROM consent_private_proxy_cuts WHERE holder_account_id=$1)
    OR EXISTS(SELECT 1 FROM mimi_consent_correlations WHERE holder_account_id::jsonb=$1 OR requester_actor_id::jsonb=$2)
    OR EXISTS(SELECT 1 FROM contacts WHERE requester_id=$4 OR target_id=$4)
    OR EXISTS(SELECT 1 FROM contact_round_closures WHERE holder=$1 OR peer=$2)
    OR EXISTS(SELECT 1 FROM contact_scope_intervals WHERE holder=$1 OR peer=$2)
    OR EXISTS(SELECT 1 FROM invite_locators WHERE subject_id=$5 AND recipient_id=$6)
    OR EXISTS(SELECT 1 FROM invite_locator_issuances WHERE principal_id=$5 AND station_id=$6)
    OR EXISTS(SELECT 1 FROM invite_receive_policies WHERE account_pk=a.pk)
    OR EXISTS(SELECT 1 FROM invite_new_source_ledgers WHERE account_pk=a.pk)
    OR EXISTS(SELECT 1 FROM invite_new_source_hmac_keys WHERE account_pk=a.pk)
    OR EXISTS(SELECT 1 FROM notifications WHERE recipient_actor_id=$4 OR source_actor_id=$4)
    OR EXISTS(SELECT 1 FROM signal_invitation WHERE holder=$3 OR request#>'{envelope,sender_actor_id}'=$2)
    OR EXISTS(SELECT 1 FROM signal_relay WHERE envelope->'sender_actor_id'=$2 OR sender_actor_id=$4)
    OR EXISTS(SELECT 1 FROM signal_relay_watermark WHERE actor_id=$4)
    OR EXISTS(SELECT 1 FROM deliveries WHERE selector @> $1)
    OR EXISTS(SELECT 1 FROM device_message_delivery_terminals WHERE recipient_device_authorization @> $1)
    OR EXISTS(SELECT 1 FROM device_messages WHERE content->'sender_account_id'=$1
        OR content->'sender_agent_account_id'=$1 OR content->'recipient_account_id'=$1)
    OR EXISTS(SELECT 1 FROM uploads)
    OR EXISTS(SELECT 1 FROM idempotency_keys WHERE authenticated_actor=$2)
    AS account_private_store,

    -- Server-side search manifests and their old revisions. Encrypted shards
    -- are ordinary Blob uploads, not a separate local plaintext search table.
    EXISTS(SELECT 1 FROM account_datas WHERE actor_id=$4 AND starts_with(account_data_key,$8))
    OR EXISTS(SELECT 1 FROM account_data_changes WHERE actor_id=$4 AND starts_with(account_data_key,$8))
    OR EXISTS(SELECT 1 FROM account_global_versions WHERE actor_key=$4 AND
        ((channel='station_cas' AND starts_with(item_key,$8))
        OR (channel='account_data_events' AND starts_with(item_key,'event:' || $8))))
    OR EXISTS(SELECT 1 FROM private_events WHERE starts_with(envelope#>>'{payload,account_data_key}',$8))
    AS search_index,

    EXISTS(SELECT 1 FROM device_push_routes WHERE account_key=$3)
    OR EXISTS(SELECT 1 FROM push_devices WHERE payload->'account_id'=$1 OR device_authorization @> $1)
    OR EXISTS(SELECT 1 FROM push_registration_handoff_intents WHERE local_account_id=$1 OR device_authorization @> $1)
    OR EXISTS(SELECT 1 FROM push_hard_logout_journal WHERE account_id=$1)
    AS push_routes,

    EXISTS(SELECT 1 FROM devices WHERE actor_id=$5 AND station_id=$6)
    OR EXISTS(SELECT 1 FROM backups)
    OR EXISTS(SELECT 1 FROM key_backup_identities WHERE actor_id=$4 OR (subject_principal_id=$5 AND subject_station_id=$6))
    OR EXISTS(SELECT 1 FROM key_backup_active_series_current_states WHERE actor_id=$2)
    OR EXISTS(SELECT 1 FROM key_backup_delete_challenges WHERE principal_id=$5 AND station_id=$6)
    OR EXISTS(SELECT 1 FROM key_backup_list_revisions WHERE actor_id=$4)
    OR EXISTS(SELECT 1 FROM key_backup_tail_revisions WHERE actor_id=$4)
    OR EXISTS(SELECT 1 FROM key_backup_unlock_authorities WHERE account_id=$3)
    OR EXISTS(SELECT 1 FROM key_backup_unlock_entries WHERE holder IN ($3,$4))
    OR EXISTS(SELECT 1 FROM recovery_sessions WHERE principal_id=$5 AND station_id=$6)
    OR EXISTS(SELECT 1 FROM recovery_policies WHERE principal_id=$5 AND station_id=$6)
    OR EXISTS(SELECT 1 FROM security_transactions WHERE principal_id=$5 AND station_id=$6)
    OR EXISTS(SELECT 1 FROM content_recovery_episodes WHERE actor_id=$2)
    OR EXISTS(SELECT 1 FROM content_recovery_cleanup_intents WHERE actor_id=$2)
    OR EXISTS(SELECT 1 FROM mls_key_packages WHERE owner_actor_id=$2)
    OR EXISTS(SELECT 1 FROM mls_keypackage_revocations WHERE holder IN ($3,$4))
    OR EXISTS(SELECT 1 FROM ordinary_keypackage_claim_sources WHERE actor_id=$2)
    AS device_secret_store,

    -- Coland stores media as references in authenticated originals and as
    -- capture artifacts. Preview bytes are also covered by the Blob probe.
    EXISTS(SELECT 1 FROM owned_blobs WHERE storage_backend='capture')
    OR EXISTS(SELECT 1 FROM capture_blob_attempts c JOIN originals o ON o.envelope->>'event_id'=c.start_event_id)
    OR EXISTS(SELECT 1 FROM originals WHERE jsonb_path_exists(envelope, '$.payload.**.thumbnails')
        OR jsonb_path_exists(envelope, '$.payload.**.preview_blob_ref'))
    AS media_derivatives,

    EXISTS(SELECT 1 FROM sidecars WHERE controller_account_id=$1)
    OR EXISTS(SELECT 1 FROM sidecar_ensure_receipts WHERE controller_account_id=$1)
    OR EXISTS(SELECT 1 FROM direct_conversation_founding_slots WHERE founder_id IN ($3,$4) OR peer_id IN ($3,$4))
    OR EXISTS(SELECT 1 FROM identity_anchor_account_slots WHERE principal_id=$5 AND station_id=$6)
    OR EXISTS(SELECT 1 FROM account_device_signer_evidence WHERE principal_id=$5 AND station_id=$6)
    OR EXISTS(SELECT 1 FROM forwarded_producer_device_evidence WHERE principal_id=$5 AND station_id=$6)
    OR EXISTS(SELECT 1 FROM forwarded_producer_agent_evidence WHERE principal_id=$5 AND station_id=$6)
    OR EXISTS(SELECT 1 FROM producer_signer_keys WHERE self_admission_account=$1)
    OR EXISTS(SELECT 1 FROM realm_actor_operation_outcomes WHERE requester_actor_id=$2)
    OR EXISTS(SELECT 1 FROM call_voluntary_join_nonces WHERE subject_actor_id=$2)
    OR EXISTS(SELECT 1 FROM call_mls_leg_revocations WHERE actor_id=$2)
    OR EXISTS(SELECT 1 FROM agent_action_approval_current_states WHERE controller_actor_key=$4)
    OR EXISTS(SELECT 1 FROM agent_action_request_terminals WHERE controller_actor_key=$4)
    OR EXISTS(SELECT 1 FROM policy_documents WHERE owner_id IN ($3,$4) OR subject_ref IN ($3,$4))
    OR EXISTS(SELECT 1 FROM audit_logs WHERE actor_id=$4)
    AS service_defined,

    ARRAY(SELECT id FROM owned_blobs WHERE legal_hold OR permanent ORDER BY id COLLATE "C") AS held_blobs,
    ARRAY(SELECT id FROM owned_blobs WHERE (legal_hold OR permanent) AND storage_backend='capture'
          ORDER BY id COLLATE "C") AS held_media,
    ARRAY(SELECT envelope_digest FROM backups WHERE metadata#>'{retention,legal_hold_active}'='true'::jsonb
          ORDER BY envelope_digest COLLATE "C") AS held_backups,

    -- Bare quota principals cannot distinguish the same DID at another
    -- Station. A retained upload ledger identifies the actual creator.
    EXISTS(SELECT 1 FROM blobs b WHERE b.uploaded_by=$5
        AND NOT EXISTS(SELECT 1 FROM owned_blobs o WHERE o.id=b.id)
        AND NOT EXISTS(SELECT 1 FROM blob_creation_keys k
            LEFT JOIN resumable_blob_completions c ON c.upload_id=k.key_hash
            WHERE (k.outcome->>'blob_ref'=b.id OR c.outcome->>'blob_ref'=b.id)
            AND k.actor_id::jsonb#>>'{account_id,principal_id}'=$5
            AND k.actor_id::jsonb#>>'{account_id,station_id}'<>$6))
    OR EXISTS(SELECT 1 FROM deliveries WHERE recipient=$5 AND
        (selector->>'principal_id' IS DISTINCT FROM $5 OR NULLIF(selector->>'station_id','') IS NULL))
    AS unresolved
FROM accounts a JOIN account_lifecycle l ON l.account_pk=a.pk
WHERE a.principal_id=$5 AND a.station_id=$6 AND a.disabled_at IS NOT NULL
    AND l.state='erasure_pending' AND l.reason='account_status_erasure'
"#;
