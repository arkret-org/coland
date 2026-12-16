-- Append-only accepted endpoint originals. The high-water mark is locked per
-- full account when an authorization, policy or generation advances.
CREATE TABLE endpoint_authority_history (
  principal_id text NOT NULL,
  station_id text NOT NULL,
  revision bigint NOT NULL CHECK (revision > 0),
  accepted_at timestamptz NOT NULL,
  source_event_id text NOT NULL UNIQUE,
  state jsonb NOT NULL CHECK (jsonb_typeof(state) = 'object'),
  state_digest text NOT NULL,
  PRIMARY KEY (principal_id,station_id,revision)
);
CREATE INDEX endpoint_authority_history_cut ON endpoint_authority_history
  (principal_id,station_id,accepted_at DESC,revision DESC);
CREATE TABLE endpoint_authority_bundles (
  bundle_id text PRIMARY KEY,
  original jsonb NOT NULL CHECK (jsonb_typeof(original)='object'),
  source_event_id text NOT NULL REFERENCES endpoint_authority_history(source_event_id)
);
CREATE TABLE endpoint_remote_bundles (
  revision bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  bundle_id text UNIQUE NOT NULL,
  account_key text NOT NULL,
  authorization_ref text NOT NULL,
  original jsonb NOT NULL CHECK (jsonb_typeof(original)='object'),
  observed_at timestamptz NOT NULL
);
CREATE INDEX endpoint_remote_account_idx ON endpoint_remote_bundles(account_key,revision DESC);
