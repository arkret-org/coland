-- Exercise the real CHECK without foreign keys. Proof signatures and full
-- inventory bindings are verified at admission, outside this shape check.
DO $$
DECLARE
    sample RECORD;
BEGIN
    CREATE TEMP TABLE scope_results_check
        (LIKE content_recovery_scope_results INCLUDING CONSTRAINTS) ON COMMIT DROP;
    FOR sample IN SELECT * FROM (VALUES
        ('c','{"state":"rekeyed","winning_commit":{"commit_id":"c"}}',TRUE),
        (NULL,'{"retirement_proof":{"state":"removed"}}',TRUE),
        (NULL,'{"retirement_proof":{"state":"terminated"}}',TRUE),
        (NULL,'{"state":"removed","retirement_proof":{"state":"removed"}}',FALSE),
        ('c','{"state":"rekeyed","winning_commit":{"commit_id":"d"}}',FALSE),
        ('c','{"state":"rekeyed","winning_commit":{"commit_id":"c"},"retirement_proof":{"state":"removed"}}',FALSE),
        (NULL,'{"retirement_proof":{"state":"pending"}}',FALSE),
        ('c','{"retirement_proof":{"state":"terminated"}}',FALSE),
        (NULL,'{"state":"rekeyed","winning_commit":{"commit_id":"c"}}',FALSE),
        (NULL,'{"retirement_proof":null}',FALSE),
        (NULL,'{}',FALSE)) AS cases(commit_id, cleanup, accepted)
    LOOP
        BEGIN
            INSERT INTO scope_results_check
                (authorization_event_ref, scope_key, winning_commit_id, scope_cleanup)
                VALUES ('authorization', 'scope', sample.commit_id, sample.cleanup::jsonb);
            IF NOT sample.accepted THEN
                RAISE EXCEPTION 'accepted invalid scope result %', sample;
            END IF;
        EXCEPTION WHEN check_violation THEN
            IF sample.accepted THEN RAISE; END IF;
        END;
    END LOOP;
END;
$$;
