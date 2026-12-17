-- The index stores H(D), never the bearer proof or D. Resolve and first use
-- are distinct linearization points, serialized on the original locator.
CREATE TABLE invite_locator_issuances (
    reference_hash text PRIMARY KEY CHECK (reference_hash ~ '^sha256:[0-9a-f]{64}$'),
    locator_id text NOT NULL REFERENCES invite_locators(locator_id) ON DELETE CASCADE,
    principal_id text NOT NULL,
    station_id text NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX invite_locator_issuances_owner ON invite_locator_issuances(locator_id);
CREATE INDEX invite_locator_issuances_expiry ON invite_locator_issuances(expires_at);
CREATE TABLE invite_locator_bindings (
    intent_digest text PRIMARY KEY CHECK (intent_digest ~ '^sha256:[0-9a-f]{64}$'),
    reference_hash text NOT NULL REFERENCES invite_locator_issuances(reference_hash) ON DELETE CASCADE,
    one_time_locator text UNIQUE REFERENCES invite_locators(locator_id) ON DELETE CASCADE,
    valid_until timestamptz NOT NULL
);
CREATE TABLE invite_locator_attempts (
    key_digest text PRIMARY KEY CHECK (key_digest ~ '^sha256:[0-9a-f]{64}$'),
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
    intent_digest text NOT NULL REFERENCES invite_locator_bindings(intent_digest) ON DELETE CASCADE
);
-- A new proxy nonce, transport key or governance retry cannot create another
-- quota debit or private write. No private delivery bytes are stored here.
CREATE TABLE invite_delivery_decisions (
    notified boolean NOT NULL DEFAULT false,
    intent_digest text PRIMARY KEY CHECK (intent_digest ~ '^sha256:[0-9a-f]{64}$'),
    expires_at timestamptz NOT NULL
);
CREATE INDEX invite_delivery_decisions_expiry ON invite_delivery_decisions(expires_at);

CREATE TABLE invite_locator_issues (
    key_digest text PRIMARY KEY,
    request_hash text NOT NULL,
    locator_id text NOT NULL UNIQUE REFERENCES invite_locators(locator_id) ON DELETE CASCADE,
    token_ciphertext text,
    forget_after timestamptz NOT NULL
);
CREATE INDEX invite_locator_issue_expiry ON invite_locator_issues(forget_after);
CREATE FUNCTION forget_invite_locator_token() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE invite_locator_issues SET token_ciphertext=NULL WHERE locator_id=NEW.locator_id;
    RETURN NEW;
END;
$$;
CREATE TRIGGER invite_locator_spent AFTER UPDATE OF consumed_at,revoked_at ON invite_locators
FOR EACH ROW WHEN (NEW.consumed_at IS NOT NULL OR NEW.revoked_at IS NOT NULL)
EXECUTE FUNCTION forget_invite_locator_token();
