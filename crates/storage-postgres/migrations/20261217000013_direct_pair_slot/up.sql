-- Winning author and immutable governance station are independent.
-- Do not merge existing conflicting histories on upgrade.
CREATE UNIQUE INDEX direct_conversation_founding_pair
    ON direct_conversation_founding_slots (trust_domain_id, pair_key);
