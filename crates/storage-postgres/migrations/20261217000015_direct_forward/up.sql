-- H_other freezes the exact peer body before the first transport attempt.
-- G_0 records its digest in the same transaction as the four accepted events.
CREATE TABLE direct_forward_intents (
    destination text NOT NULL,
    idempotency_key uuid NOT NULL,
    self_digest text NOT NULL CHECK (self_digest ~ '^sha256:[0-9a-f]{64}$'),
    canonical_request bytea NOT NULL CHECK (octet_length(canonical_request) > 0),
    PRIMARY KEY (destination, idempotency_key)
);
CREATE TABLE direct_forward_admissions (
    source_station text NOT NULL,
    idempotency_key uuid NOT NULL,
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
    realm_id text NOT NULL UNIQUE REFERENCES direct_conversation_founding_slots(realm_id),
    PRIMARY KEY (source_station, idempotency_key)
);
