-- Preserve the first response to each accepted registration across retries.
-- Some test deployments already materialized the table during initial setup.
-- A named key marks ownership for rollback without changing existing rows.
CREATE TABLE IF NOT EXISTS public.push_registration_outcomes (
    source_station_id text NOT NULL,
    registration_id text NOT NULL,
    client_input_digest text NOT NULL,
    push_target_id text NOT NULL,
    expires_at timestamp with time zone,
    CONSTRAINT push_registration_outcomes_20261216000012_pk PRIMARY KEY (source_station_id, registration_id)
);

DO $$
DECLARE
    columns_found text[];
BEGIN
    SELECT array_agg(attname || ':' || format_type(atttypid, atttypmod)
                     || CASE WHEN attnotnull THEN '!' ELSE '?' END ORDER BY attnum)
    INTO columns_found
    FROM pg_attribute
    WHERE attrelid = 'public.push_registration_outcomes'::regclass
          AND attnum > 0 AND NOT attisdropped;
    IF columns_found IS DISTINCT FROM ARRAY[
        'source_station_id:text!', 'registration_id:text!', 'client_input_digest:text!',
        'push_target_id:text!', 'expires_at:timestamp with time zone?'
    ] OR NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.push_registration_outcomes'::regclass
          AND contype = 'p' AND conkey = ARRAY[1, 2]::smallint[] AND NOT condeferrable
    ) THEN
        RAISE EXCEPTION 'incompatible pre-existing push_registration_outcomes table';
    END IF;
END
$$;
