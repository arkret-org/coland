DO $$
DECLARE
    endpoint JSONB := '{"actor_id":{"account_id":{"station_id":"home","principal_id":"reader"}},"authorization_event_ref":"authorization"}';
    entry JSONB := '{"effective_scope":{"kind":"realm","realm_id":"scope"},"genesis_event_ref":"genesis","old_leaves":[]}';
    inventory TEXT := 'sha256:'||repeat('0',64);
    digest TEXT := 'sha256:'||repeat('1',64);
    source_digest TEXT := 'sha256:'||repeat('2',64);
    nonce TEXT := repeat('A',43);
    challenge TEXT := repeat('B',42)||'A';
    intent BIGINT;
    peer BIGINT;
    held content_recovery_cleanup_challenges%ROWTYPE;
BEGIN
    intent := reserve_content_recovery_cleanup_intent('origin',endpoint,inventory,entry,nonce,digest,'{}','[]');
    ASSERT intent=reserve_content_recovery_cleanup_intent('origin',endpoint,inventory,entry,nonce,digest,'{}','[]');
    peer := reserve_content_recovery_cleanup_intent('governor',endpoint,inventory,entry,nonce,digest,'{}','[]');
    ASSERT intent<>peer;
    BEGIN
        PERFORM reserve_content_recovery_cleanup_intent('origin',endpoint,inventory,entry,challenge,digest,'{}','[]');
        RAISE EXCEPTION 'accepted a second nonce for the same entry';
    EXCEPTION WHEN raise_exception THEN
        IF SQLERRM NOT LIKE 'duplicate_conflict:%' THEN RAISE; END IF;
    END;
    BEGIN
        PERFORM reserve_content_recovery_cleanup_intent('origin',endpoint,inventory,
            jsonb_set(entry,'{genesis_event_ref}','"another"'),nonce,digest,'{}','[]');
        RAISE EXCEPTION 'accepted another intent under an existing nonce';
    EXCEPTION WHEN raise_exception THEN
        IF SQLERRM NOT LIKE 'duplicate_conflict:%' THEN RAISE; END IF;
    END;
    BEGIN
        PERFORM reserve_content_recovery_cleanup_intent('origin',endpoint,inventory,entry,nonce,digest,ARRAY['another'],'[]');
        RAISE EXCEPTION 'changed an existing predecessor set';
    EXCEPTION WHEN raise_exception THEN
        IF SQLERRM NOT LIKE 'duplicate_conflict:%' THEN RAISE; END IF;
    END;

    BEGIN
        PERFORM reserve_content_recovery_cleanup_intent('origin',endpoint,inventory,entry,nonce,digest,'{}','[{"authorization_event_ref":"prior"}]');
        RAISE EXCEPTION 'changed an existing replacement set';
    EXCEPTION WHEN raise_exception THEN
        IF SQLERRM NOT LIKE 'duplicate_conflict:%' THEN RAISE; END IF;
    END;

    held := bind_content_recovery_cleanup_challenge(peer,challenge,source_digest,'original');
    ASSERT held.observed_state IS NULL AND held.source_bytes='original'::BYTEA;
    PERFORM record_content_recovery_cleanup_observation(peer,challenge,source_digest,'pending','pending bytes');
    held := bind_content_recovery_cleanup_challenge(peer,challenge,source_digest,'equivalent resolution');
    ASSERT held.source_bytes='original'::BYTEA AND held.response_bytes='pending bytes'::BYTEA;
    BEGIN
        PERFORM bind_content_recovery_cleanup_challenge(peer,challenge,digest,'different signature');
        RAISE EXCEPTION 'accepted another authorization under the same challenge';
    EXCEPTION WHEN raise_exception THEN
        IF SQLERRM NOT LIKE 'duplicate_conflict:%' THEN RAISE; END IF;
    END;
    BEGIN
        PERFORM record_content_recovery_cleanup_observation(peer,challenge,source_digest,'retired','new response');
        RAISE EXCEPTION 'replaced an earlier pending observation';
    EXCEPTION WHEN raise_exception THEN
        IF SQLERRM NOT LIKE 'duplicate_conflict:%' THEN RAISE; END IF;
    END;
    PERFORM bind_content_recovery_cleanup_challenge(peer,nonce,digest,'fresh');
    PERFORM record_content_recovery_cleanup_observation(peer,nonce,digest,'failed_precondition',NULL);
    held := bind_content_recovery_cleanup_challenge(peer,nonce,digest,'fresh');
    ASSERT held.observed_state='failed_precondition' AND held.response_bytes IS NULL;
END;
$$;
