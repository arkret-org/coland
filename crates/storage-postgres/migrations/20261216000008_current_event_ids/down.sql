-- A StreamCommit is immutable. Rebuild the lookup index for new signed
-- originals without altering a historical commit or its digest.
DROP INDEX stream_commits_chain_node_event_ref_idx;
CREATE INDEX stream_commits_chain_node_event_ref_idx
    ON public.stream_commits ((commit_json->>'event_ref')) WHERE event_pk IS NULL;

-- Current state is a projection. Change only the local keys. A record
-- containing both forms is ambiguous and must abort the migration.
ALTER TABLE pcr_device_generation_current_states
    DROP CONSTRAINT pcr_device_generation_current_states_value_check1,
    DROP CONSTRAINT pcr_device_generation_current_states_value_check2;
UPDATE pcr_device_generation_current_states
SET value = (value - 'current_device_generation')
    || jsonb_build_object('current_device_generation_ref', value->'current_device_generation')
WHERE value ? 'current_device_generation' AND NOT value ? 'current_device_generation_ref';
ALTER TABLE pcr_device_generation_current_states
    ADD CONSTRAINT pcr_device_generation_current_states_value_check1
        CHECK (value ? 'current_device_generation_ref' AND value - 'current_device_generation_ref' = '{}'::jsonb),
    ADD CONSTRAINT pcr_device_generation_current_states_value_check2
        CHECK (jsonb_typeof(value->'current_device_generation_ref') = 'number'
            AND (value->>'current_device_generation_ref')::bigint >= 1);

ALTER TABLE pcr_device_authorization_current_states
    DROP CONSTRAINT pcr_device_authorization_current_states_value_check2;
UPDATE pcr_device_authorization_current_states
SET value = (value - 'authorized_device_generation')
    || jsonb_build_object('authorized_generation_ref', value->'authorized_device_generation')
WHERE value ? 'authorized_device_generation' AND NOT value ? 'authorized_generation_ref';
ALTER TABLE pcr_device_authorization_current_states
    ADD CONSTRAINT pcr_device_authorization_current_states_value_check2
        CHECK (value ? 'authorized_generation_ref' AND NOT value ? 'authorized_device_generation');


ALTER TABLE applet_widget_tokens DROP CONSTRAINT applet_widget_tokens_check1;
ALTER TABLE applet_widget_tokens ADD CONSTRAINT applet_widget_tokens_check1 CHECK (
    record->>'token_ref'=token_ref AND record->>'token_digest'=token_digest
    AND record->'install'->>'applet_id'=applet_id
    AND record->'install'->>'registration_event_ref'=registration_event_ref
    AND record->'install'->>'registration_epoch'=registration_epoch
);
