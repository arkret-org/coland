-- Staging must not consume a second lease or mutate accepted obligations.
DO $$
DECLARE
    before_count bigint := (SELECT count(*) FROM content_recovery_scope_obligations);
BEGIN
    INSERT INTO recovery_census_leases VALUES
        ('intent-a','scope','genesis',1,'{}',clock_timestamp()+interval '900 seconds');
    INSERT INTO recovery_census_pages VALUES
        ('intent-a',false,0,4096,229377,'a','state','page-a'),
        ('intent-a',false,4096,4097,229433,'b','state','page-b');
    BEGIN
        INSERT INTO recovery_census_leases VALUES
            ('intent-b','scope','genesis',1,'{}',clock_timestamp()+interval '900 seconds');
        RAISE EXCEPTION 'a second intent displaced the active scope lease';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    INSERT INTO recovery_census_leases VALUES
        ('intent-c','another-scope','genesis',1,'{}',clock_timestamp()+interval '900 seconds');
    DELETE FROM recovery_census_leases WHERE intent_key='intent-a';
    IF EXISTS(SELECT FROM recovery_census_pages WHERE intent_key='intent-a')
        OR NOT EXISTS(SELECT FROM recovery_census_leases WHERE intent_key='intent-c')
        OR (SELECT count(*) FROM content_recovery_scope_obligations)<>before_count THEN
        RAISE EXCEPTION 'census release crossed a scope or affected durable business state';
    END IF;
END $$;
