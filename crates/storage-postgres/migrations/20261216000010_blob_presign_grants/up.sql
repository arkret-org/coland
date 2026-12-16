-- Bearer bytes never leave the request path. Retain only a digest and the
-- Station's private authorization record through the clock tolerance window.
CREATE TABLE blob_presign_grants (
    token_digest bytea PRIMARY KEY CHECK (octet_length(token_digest) = 32),
    authorization_record jsonb NOT NULL CHECK (jsonb_typeof(authorization_record) = 'object'),
    purge_after timestamptz NOT NULL,
    CHECK (jsonb_typeof(authorization_record->'issuer_id') = 'string' AND authorization_record->>'issuer_id' <> ''),
    CHECK (jsonb_typeof(authorization_record->'nonce') = 'string' AND authorization_record->>'nonce' <> ''),
    CHECK (authorization_record ?& ARRAY['issuer_id', 'nonce', 'blob_ref', 'purpose', 'issued_at', 'expires_at', 'access_scope'])
);
CREATE INDEX blob_presign_grants_expiry ON blob_presign_grants (purge_after);
CREATE UNIQUE INDEX blob_presign_grants_nonce ON blob_presign_grants ((authorization_record->>'issuer_id'), (authorization_record->>'nonce'));
