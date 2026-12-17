ALTER TABLE public.federation_signature_nonces DROP COLUMN consumed_at;

CREATE TABLE public.applet_managed_device_nonces (
    actor_id jsonb NOT NULL CHECK(actor_id->>'kind'='realm'),
    device_id text NOT NULL,
    nonce text NOT NULL CHECK(nonce ~ '^[A-Za-z0-9_-]{22,128}$'),
    consumed_at timestamptz NOT NULL,
    retain_until timestamptz NOT NULL CHECK(retain_until > consumed_at),
    PRIMARY KEY (actor_id,device_id,nonce)
);
CREATE INDEX applet_managed_device_nonces_expiry_idx ON public.applet_managed_device_nonces (retain_until);

CREATE TABLE public.realm_actor_control_nonces (
    actor_id jsonb NOT NULL CHECK(actor_id->>'kind'='realm'),
    nonce text NOT NULL CHECK(nonce ~ '^[A-Za-z0-9_-]{22,128}$'),
    consumed_at timestamptz NOT NULL,
    retain_until timestamptz NOT NULL CHECK(retain_until > consumed_at),
    PRIMARY KEY (actor_id,nonce)
);
CREATE INDEX realm_actor_control_nonces_expiry_idx ON public.realm_actor_control_nonces(retain_until);
