-- Keep all live RFC 9421 claims through the upgrade. Pre-upgrade rows
-- did not record their insertion time, so they carry the migration cut.
ALTER TABLE public.federation_signature_nonces
    ADD COLUMN consumed_at timestamptz NOT NULL DEFAULT clock_timestamp();

-- The signed transport nonce is authoritative. Neither obsolete metadata
-- nonce has a defined conversion to a Signature-Input nonce.
DROP TABLE public.realm_actor_control_nonces;
DROP TABLE public.applet_managed_device_nonces;
