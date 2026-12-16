CREATE TABLE endpoint_reconfirmations (
  account_key text NOT NULL,
  generation bigint NOT NULL CHECK (generation > 1),
  subject_digest text NOT NULL,
  candidate jsonb NOT NULL CHECK (jsonb_typeof(candidate)='object'),
  candidate_digest text NOT NULL,
  candidate_pop_signature text,
  PRIMARY KEY (account_key,generation,subject_digest)
);
