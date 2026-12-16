CREATE OR REPLACE FUNCTION public.key_backup_list_metadata(payload jsonb) RETURNS jsonb
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT COALESCE(jsonb_object_agg(
        member.key,
        CASE WHEN member.key = 'encryption' AND jsonb_typeof(member.value) = 'object' THEN
            COALESCE((SELECT jsonb_object_agg(field.key, field.value)
                FROM jsonb_each(member.value) AS field
                WHERE field.key IN ('recipient_kind', 'recipient_key_ref')
                   OR (payload#>>'{actor_id,kind}' = 'realm' AND field.key = 'hpke_suite')), '{}'::jsonb)
        WHEN member.key='retention' AND jsonb_typeof(member.value)='object'
             AND member.value ? 'legal_hold' AND NOT (member.value ? 'legal_hold_active') THEN
            (member.value - 'legal_hold') || jsonb_build_object('legal_hold_active',member.value->'legal_hold')
        ELSE member.value END), '{}'::jsonb)
    FROM jsonb_each(payload) AS member
    WHERE NOT (member.key IN ('supersedes_id','expires_at') AND member.value = 'null'::jsonb)
      AND ((member.key IN (
        'backup_id', 'actor_id', 'device_id', 'backup_kind', 'backup_version',
        'series_id', 'series_sequence', 'supersedes_id', 'supersedes_digest',
        'expires_at', 'created_at',
        'updated_at', 'ciphertext_digest', 'encryption', 'retention'
    ) AND NOT (payload#>>'{actor_id,kind}' = 'realm' AND member.key IN ('expires_at', 'retention')))
       OR (payload#>>'{actor_id,kind}' = 'realm' AND member.key = 'authorization_binding'))
$$;

-- Recompute the stored projection without updating any signed envelope.
ALTER TABLE public.key_backups DROP COLUMN metadata;
ALTER TABLE public.key_backups ADD COLUMN metadata jsonb
    GENERATED ALWAYS AS (public.key_backup_list_metadata(public.key_backup_summary_source(payload))) STORED NOT NULL;
