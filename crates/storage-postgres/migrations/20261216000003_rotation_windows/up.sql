CREATE TABLE security_rotation_continuations (
 transaction_id text NOT NULL,
 previous_deadline timestamptz NOT NULL,
 deadline timestamptz NOT NULL CHECK (deadline > previous_deadline),
 canonical_request bytea NOT NULL,
 response jsonb NOT NULL,
 PRIMARY KEY(transaction_id, previous_deadline)
);
