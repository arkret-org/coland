CREATE OR REPLACE FUNCTION public.key_backup_list_metadata(payload jsonb) RETURNS jsonb
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT COALESCE(jsonb_object_agg(
        member.key,
        CASE WHEN member.key = 'encryption' AND jsonb_typeof(member.value) = 'object' THEN
            COALESCE((SELECT jsonb_object_agg(field.key, field.value)
                FROM jsonb_each(member.value) AS field
                WHERE field.key IN ('recipient_method', 'recipient_key_ref')
                   OR (payload#>>'{actor_id,kind}' = 'realm' AND field.key = 'hpke_suite')), '{}'::jsonb)
        ELSE member.value END), '{}'::jsonb)
    FROM jsonb_each(payload) AS member
    WHERE (member.key IN (
        'backup_id', 'actor_id', 'device_id', 'backup_kind', 'backup_version',
        'series_id', 'series_sequence', 'supersedes_id', 'supersedes_digest',
        'expires_at', 'created_at',
        'updated_at', 'ciphertext_digest', 'encryption', 'retention'
    ) AND NOT (payload#>>'{actor_id,kind}' = 'realm' AND member.key IN ('expires_at', 'retention')))
       OR (payload#>>'{actor_id,kind}' = 'realm' AND member.key = 'authorization_binding')
$$;

ALTER TABLE public.key_backups
    DROP COLUMN backup_kind,
    DROP COLUMN metadata;
ALTER TABLE public.key_backups
    ADD COLUMN backup_kind text GENERATED ALWAYS AS (payload ->> 'backup_kind') STORED,
    ADD COLUMN metadata jsonb GENERATED ALWAYS AS (public.key_backup_list_metadata(payload)) STORED NOT NULL,
    ADD CONSTRAINT key_backups_backup_kind_check CHECK (
        backup_kind IS NOT NULL AND backup_kind = 'secret_storage'
    );
CREATE INDEX key_backups_ordered_page_idx ON public.key_backups
    (actor_id, backup_kind COLLATE "C", series_id COLLATE "C", series_sequence, id);
CREATE INDEX key_backups_series_page_idx ON public.key_backups
    (actor_id, series_id COLLATE "C", backup_kind COLLATE "C", series_sequence, id);
DROP FUNCTION public.key_backup_summary_source(jsonb);
