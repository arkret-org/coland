-- A StreamCommit is immutable. Rebuild the lookup index for new signed
-- originals without altering a historical commit or its digest.
DROP INDEX stream_commits_chain_node_event_ref_idx;
CREATE INDEX stream_commits_chain_node_event_ref_idx
    ON public.stream_commits ((commit_json->>'event_id')) WHERE event_pk IS NULL;

-- Current state is a projection. Change only the local keys. A record
-- containing both forms is ambiguous and must abort the migration.
ALTER TABLE pcr_device_generation_current_states
    DROP CONSTRAINT pcr_device_generation_current_states_value_check1,
    DROP CONSTRAINT pcr_device_generation_current_states_value_check2;
UPDATE pcr_device_generation_current_states
SET value = (value - 'current_device_generation_ref')
    || jsonb_build_object('current_device_generation', value->'current_device_generation_ref')
WHERE value ? 'current_device_generation_ref' AND NOT value ? 'current_device_generation';
ALTER TABLE pcr_device_generation_current_states
    ADD CONSTRAINT pcr_device_generation_current_states_value_check1
        CHECK (value ? 'current_device_generation' AND value - 'current_device_generation' = '{}'::jsonb),
    ADD CONSTRAINT pcr_device_generation_current_states_value_check2
        CHECK (jsonb_typeof(value->'current_device_generation') = 'number'
            AND (value->>'current_device_generation')::bigint >= 1);

ALTER TABLE pcr_device_authorization_current_states
    DROP CONSTRAINT pcr_device_authorization_current_states_value_check2;
UPDATE pcr_device_authorization_current_states
SET value = (value - 'authorized_generation_ref')
    || jsonb_build_object('authorized_device_generation', value->'authorized_generation_ref')
WHERE value ? 'authorized_generation_ref' AND NOT value ? 'authorized_device_generation';
ALTER TABLE pcr_device_authorization_current_states
    ADD CONSTRAINT pcr_device_authorization_current_states_value_check2
        CHECK (value ? 'authorized_device_generation' AND NOT value ? 'authorized_generation_ref');

-- Widget tokens are retained originals. Validate the event linkage of
-- both generations without rewriting any tokens or accepting two IDs.
ALTER TABLE applet_widget_tokens DROP CONSTRAINT applet_widget_tokens_check1;
ALTER TABLE applet_widget_tokens ADD CONSTRAINT applet_widget_tokens_check1 CHECK (
    record->>'token_ref' = token_ref AND record->>'token_digest' = token_digest
    AND record->'install'->>'applet_id' = applet_id
    AND ((record->'install' ? 'registration_event_id') <> (record->'install' ? 'registration_event_ref'))
    AND coalesce(record->'install'->>'registration_event_id', record->'install'->>'registration_event_ref')
        IS NOT DISTINCT FROM registration_event_ref
    AND record->'install'->>'registration_epoch'=registration_epoch
);
