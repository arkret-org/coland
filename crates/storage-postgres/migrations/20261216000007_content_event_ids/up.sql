-- These generated columns are local indexes over retained immutable
-- originals. Never rewrite a historical signed object. PostgreSQL 16
-- cannot replace a generation expression in place.
ALTER TABLE content_recovery_cleanup_intents
    DROP COLUMN authorization_event_ref,
    DROP COLUMN genesis_event_ref;
ALTER TABLE content_recovery_cleanup_intents
    ADD COLUMN authorization_event_ref TEXT GENERATED ALWAYS AS
        (coalesce(replacement->>'authorization_event_id', replacement->>'authorization_event_ref')) STORED NOT NULL,
    ADD COLUMN genesis_event_ref TEXT GENERATED ALWAYS AS
        (coalesce(inventory_entry->>'genesis_event_id', inventory_entry->>'genesis_event_ref')) STORED NOT NULL,
    ADD UNIQUE(custodian, actor_id, authorization_event_ref, nonce_base64url),
    ADD UNIQUE(custodian, actor_id, authorization_event_ref, effective_scope, genesis_event_ref);

CREATE OR REPLACE FUNCTION reserve_content_recovery_cleanup_intent(
    role_name TEXT, endpoint JSONB, inventory TEXT, entry JSONB, nonce TEXT,
    digest TEXT, predecessors TEXT[], superseded JSONB
) RETURNS BIGINT LANGUAGE plpgsql AS $$
DECLARE
    retained content_recovery_cleanup_intents%ROWTYPE;
BEGIN
    INSERT INTO content_recovery_cleanup_intents
        (custodian,replacement,inventory_digest,inventory_entry,nonce_base64url,request_digest,
         predecessor_authorization_event_refs,superseded_endpoints)
    VALUES(role_name,endpoint,inventory,entry,nonce,digest,predecessors,superseded)
    ON CONFLICT DO NOTHING;
    SELECT * INTO retained FROM content_recovery_cleanup_intents
    WHERE custodian=role_name AND actor_id=endpoint->'actor_id'
      AND authorization_event_ref=endpoint->>'authorization_event_id' AND nonce_base64url=nonce
    FOR UPDATE;
    IF NOT FOUND OR (retained.replacement,retained.inventory_digest,retained.inventory_entry,
                     retained.request_digest,retained.predecessor_authorization_event_refs,retained.superseded_endpoints)
        IS DISTINCT FROM (endpoint,inventory,entry,digest,predecessors,superseded) THEN
        RAISE EXCEPTION 'duplicate_conflict: recovery cleanup intent binding changed';
    END IF;
    RETURN retained.id;
END;
$$;
