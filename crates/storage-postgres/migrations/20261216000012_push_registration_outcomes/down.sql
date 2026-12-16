-- Leave a pre-existing registration ledger and its replay records intact.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'public.push_registration_outcomes'::regclass
          AND conname = 'push_registration_outcomes_20261216000012_pk'
    ) THEN
        DROP TABLE public.push_registration_outcomes;
    END IF;
END
$$;
