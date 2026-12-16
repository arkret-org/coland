CREATE OR REPLACE FUNCTION public.key_backup_list_metadata(payload jsonb) RETURNS jsonb
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT COALESCE(jsonb_object_agg(
        member.key,
        CASE WHEN member.key = 'encryption' AND jsonb_typeof(member.value) = 'object' THEN
            COALESCE((SELECT jsonb_object_agg(field.key, field.value)
                FROM jsonb_each(member.value) AS field
                WHERE field.key IN ('recipient_kind', 'recipient_key_ref')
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

-- Keep admitted signed envelopes byte-for-byte intact. The closed v1 KeyBackup
-- has one class. A summary carries its derived class and decoded ciphertext digest.
CREATE FUNCTION public.key_backup_summary_source(p jsonb) RETURNS jsonb
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT CASE WHEN p ? 'backup_kind' THEN p
        WHEN NOT (p ?| ARRAY['domain_separation','ciphertext_digest'])
         AND p ?& ARRAY['backup_id','actor_id','contents','signature_proof','encryption']
         AND p->>'ciphertext' ~ '^[A-Za-z0-9_-]+$' THEN
          p || jsonb_build_object('backup_kind','secret_storage','ciphertext_digest',
             'sha256:' || encode(sha256(decode(translate(p->>'ciphertext','-_','+/') ||
             repeat('=', (4-length(p->>'ciphertext')%4)%4), 'base64')), 'hex'))
        ELSE p END
$$;
ALTER TABLE public.key_backups
    DROP COLUMN backup_kind,
    DROP COLUMN metadata;
ALTER TABLE public.key_backups
    ADD COLUMN backup_kind text GENERATED ALWAYS AS (public.key_backup_summary_source(payload) ->> 'backup_kind') STORED,
    ADD COLUMN metadata jsonb GENERATED ALWAYS AS (public.key_backup_list_metadata(public.key_backup_summary_source(payload))) STORED NOT NULL,
    ADD CONSTRAINT key_backups_backup_kind_check CHECK (
        backup_kind IS NOT NULL AND backup_kind = 'secret_storage'
    );
CREATE INDEX key_backups_ordered_page_idx ON public.key_backups
    (actor_id, backup_kind COLLATE "C", series_id COLLATE "C", series_sequence, id);
CREATE INDEX key_backups_series_page_idx ON public.key_backups
    (actor_id, series_id COLLATE "C", backup_kind COLLATE "C", series_sequence, id);
