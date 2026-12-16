CREATE OR REPLACE FUNCTION public.refresh_sidecar_keys(target_sidecar text, key_change boolean)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
 cut timestamptz := clock_timestamp();
 edge record;
 advances bigint := 0;
BEGIN
 FOR edge IN
   WITH live AS (
     SELECT st.actor_id->'account_id' AS agent,
       max(COALESCE((a#>>'{value,expires_at}')::timestamptz,'infinity')) AS deadline
     FROM sidecar_current_states s
     JOIN member_state_current_states m ON m.realm_id=s.source_realm_id AND m.membership='join'
     JOIN stream_commits c ON c.commit_id=m.current_commit_id AND c.realm_id=m.realm_id
     JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
     JOIN agent_status_current_states st ON st.actor_id=e.envelope#>'{payload,member_actor_id}' AND st.value='"active"'::jsonb
     JOIN agent_key_current_states k ON k.realm_id=st.realm_id AND k.agent_id=st.agent_id
     CROSS JOIN LATERAL jsonb_array_elements(k.value->'authorizations') a
     WHERE s.sidecar_id=target_sidecar AND member_join_eligible(m.realm_id,m.member_id,m.current_commit_id)
       AND e.envelope#>'{payload,agent_controller_binding,controller_account_id}'=s.controller_account_id
       AND a#>>'{value,verification_method}' IS NOT NULL
       AND COALESCE((a#>>'{value,expires_at}')::timestamptz,'infinity')>cut
     GROUP BY st.actor_id
   ), previous AS (
     SELECT agent_account_id AS agent,key_deadline FROM sidecar_admission_generations WHERE sidecar_id=target_sidecar
   )
   SELECT agent,key_deadline,deadline FROM previous FULL JOIN live USING(agent)
   WHERE key_deadline IS DISTINCT FROM deadline
 LOOP
   IF edge.key_deadline<=cut OR (key_change AND edge.key_deadline IS NOT NULL AND edge.deadline IS NULL) THEN
     advances := advances+1;
     UPDATE sidecar_admission_generations SET generation=generation+1
       WHERE sidecar_id=target_sidecar AND agent_account_id=edge.agent;
   END IF;
   IF key_change AND edge.deadline IS NOT NULL AND (edge.key_deadline IS NULL OR edge.key_deadline<=cut) THEN
     advances := advances+1;
   END IF;
   INSERT INTO sidecar_admission_generations(sidecar_id,agent_account_id,generation,key_deadline)
     VALUES(target_sidecar,edge.agent,1,edge.deadline)
     ON CONFLICT(sidecar_id,agent_account_id) DO UPDATE SET key_deadline=EXCLUDED.key_deadline;
 END LOOP;
 IF advances>0 THEN
   UPDATE sidecar_current_states SET audience_revision=audience_revision+advances WHERE sidecar_id=target_sidecar;
 END IF;
END
$$;

CREATE OR REPLACE FUNCTION public.end_sidecar_admission() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
 IF TG_TABLE_NAME = 'member_state_current_states' THEN
   IF OLD.membership='join' AND OLD.current_commit_id<>NEW.current_commit_id
       AND member_join_eligible(OLD.realm_id,OLD.member_id,OLD.current_commit_id) THEN
     INSERT INTO sidecar_admission_generations(sidecar_id,agent_account_id,generation)
     SELECT s.sidecar_id,e.envelope->'payload'->'member_actor_id'->'account_id',2
     FROM sidecar_current_states s
     JOIN member_state_current_states m ON m.realm_id=s.source_realm_id AND m.membership='join'
     JOIN stream_commits c ON c.commit_id=m.current_commit_id AND c.realm_id=m.realm_id
     JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' AND e.kind='ak.member.state'
     WHERE s.source_realm_id=NEW.realm_id
       AND e.envelope->'payload'->'agent_controller_binding'->'controller_account_id'=s.controller_account_id
       AND e.envelope->'payload'->'member_actor_id'->'account_id' IS NOT NULL
       AND (EXISTS(SELECT 1 FROM stream_commits oc JOIN canonical_events oe ON oe.pk=oc.event_pk
         WHERE oc.commit_id=OLD.current_commit_id AND oc.realm_id=OLD.realm_id AND oe.state='committed'
         AND CASE WHEN oe.kind='ak.member.state' THEN oe.envelope->'payload'->'member_actor_id'->'account_id'
             ELSE oe.envelope->'actor_id'->'account_id' END=s.controller_account_id) OR m.member_id=OLD.member_id)
     ON CONFLICT(sidecar_id,agent_account_id) DO UPDATE
       SET generation=sidecar_admission_generations.generation+1;
   END IF;
 ELSIF OLD.value = '"active"'::jsonb AND NEW.value <> OLD.value THEN
   INSERT INTO sidecar_admission_generations(sidecar_id,agent_account_id,generation)
   SELECT s.sidecar_id,OLD.actor_id->'account_id',2
   FROM sidecar_current_states s
   JOIN member_state_current_states m ON m.realm_id=s.source_realm_id AND m.membership='join'
     JOIN stream_commits c ON c.commit_id=m.current_commit_id AND c.realm_id=m.realm_id
     JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' AND e.kind='ak.member.state'
   WHERE e.envelope->'payload'->'member_actor_id'=OLD.actor_id AND m.membership='join'
     AND e.envelope->'payload'->'agent_controller_binding'->'controller_account_id'=s.controller_account_id
   ON CONFLICT(sidecar_id,agent_account_id) DO UPDATE
     SET generation=sidecar_admission_generations.generation+1;
 END IF;
 RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION public.advance_sidecar_audience() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
 scope jsonb;
 target text;
BEGIN
 IF TG_TABLE_NAME='member_state_current_states' THEN
   IF TG_OP='UPDATE' AND OLD.current_commit_id=NEW.current_commit_id THEN RETURN NEW; END IF;
   IF NEW.membership='join' OR (TG_OP='UPDATE' AND OLD.membership='join'
       AND member_join_eligible(OLD.realm_id,OLD.member_id,OLD.current_commit_id)) THEN
     FOR target IN UPDATE sidecar_current_states s SET audience_revision=audience_revision+1
      WHERE s.source_realm_id=NEW.realm_id AND EXISTS (
        SELECT 1 FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
        WHERE c.commit_id IN (NEW.current_commit_id,CASE WHEN TG_OP='UPDATE' THEN OLD.current_commit_id END)
          AND c.realm_id=NEW.realm_id AND (
            e.envelope#>'{payload,agent_controller_binding,controller_account_id}'=s.controller_account_id
            OR e.envelope#>'{payload,member_actor_id,account_id}'=s.controller_account_id
            OR (e.kind IN ('ak.invite.accept','ak.realm_invite_link.accept')
                AND e.envelope#>'{actor_id,account_id}'=s.controller_account_id))) RETURNING sidecar_id
     LOOP PERFORM public.refresh_sidecar_keys(target,FALSE); END LOOP;
   END IF;
 ELSIF TG_TABLE_NAME='agent_status_current_states' THEN
   IF (OLD.value='"active"'::jsonb) IS DISTINCT FROM (NEW.value='"active"'::jsonb) THEN
     FOR target IN UPDATE sidecar_current_states s SET audience_revision=audience_revision+1
       WHERE EXISTS (SELECT 1 FROM member_state_current_states m
        JOIN stream_commits c ON c.commit_id=m.current_commit_id JOIN canonical_events e ON e.pk=c.event_pk
        WHERE m.realm_id=s.source_realm_id AND m.membership='join'
        AND e.envelope#>'{payload,member_actor_id}'=NEW.actor_id
        AND e.envelope#>'{payload,agent_controller_binding,controller_account_id}'=s.controller_account_id) RETURNING sidecar_id
     LOOP PERFORM public.refresh_sidecar_keys(target,FALSE); END LOOP;
   END IF;
 ELSIF TG_TABLE_NAME='member_join_dispositions' THEN
   IF TG_OP='UPDATE' AND OLD.resumed_by IS NOT DISTINCT FROM NEW.resumed_by THEN RETURN NEW; END IF;
   -- Account suspension invalidates an otherwise unchanged project join.
   FOR target IN UPDATE sidecar_current_states s SET audience_revision=audience_revision+1
    WHERE s.source_realm_id=NEW.realm_id AND EXISTS (
      SELECT 1 FROM member_state_current_states m
      JOIN stream_commits c ON c.commit_id=m.current_commit_id AND c.realm_id=m.realm_id
      JOIN canonical_events e ON e.pk=c.event_pk
      WHERE m.realm_id=NEW.realm_id AND m.member_id=NEW.member_id
        AND m.current_commit_id=NEW.join_commit_id AND m.membership='join' AND (
          e.envelope#>'{payload,agent_controller_binding,controller_account_id}'=s.controller_account_id
          OR CASE WHEN e.kind='ak.member.state' THEN e.envelope#>'{payload,member_actor_id,account_id}'
             ELSE e.envelope#>'{actor_id,account_id}' END=s.controller_account_id)) RETURNING sidecar_id
   LOOP
     IF NEW.resumed_by IS NULL THEN
       UPDATE sidecar_admission_generations g SET generation=generation+1
       FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
       WHERE g.sidecar_id=target AND c.commit_id=NEW.join_commit_id AND
         (e.envelope#>'{payload,agent_controller_binding}' IS NULL
           OR e.envelope#>'{payload,member_actor_id,account_id}'=g.agent_account_id);
     END IF;
     PERFORM public.refresh_sidecar_keys(target,FALSE);
   END LOOP;
 ELSIF TG_TABLE_NAME IN ('mls_group_current_states','replica_authorization_rows') THEN
   IF TG_TABLE_NAME='mls_group_current_states' THEN
     scope := NEW.value->'effective_scope';
   ELSIF NEW.selector->>'kind'='mls_group' THEN
     scope := NEW.selector->'scope_ref';
   END IF;
   IF scope->>'kind'='realm' THEN
     UPDATE sidecar_current_states s SET audience_revision=audience_revision+1,
       audience_protection_upgraded=TRUE
      WHERE (s.source_realm_id=scope->>'realm_id' OR s.sidecar_id=scope->>'realm_id')
        AND s.value->>'encryption_mode'='plaintext_allowed' AND NOT s.audience_protection_upgraded;
   END IF;
 ELSIF TG_TABLE_NAME='agent_key_current_states' THEN
   FOR target IN
     SELECT s.sidecar_id FROM sidecar_current_states s
     JOIN member_state_current_states m ON m.realm_id=s.source_realm_id AND m.membership='join'
     JOIN stream_commits c ON c.commit_id=m.current_commit_id AND c.realm_id=m.realm_id
     JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
     JOIN agent_status_current_states st ON st.actor_id=e.envelope#>'{payload,member_actor_id}'
     WHERE st.realm_id=NEW.realm_id AND st.agent_id=NEW.agent_id
       AND e.envelope#>'{payload,agent_controller_binding,controller_account_id}'=s.controller_account_id
     ORDER BY s.sidecar_id FOR UPDATE OF s
   LOOP PERFORM public.refresh_sidecar_keys(target,TRUE); END LOOP;
 ELSIF TG_TABLE_NAME='sidecar_admission_generations' THEN
   -- Fold previously projected policy loss/re-entry pairs when anchoring a
   -- new confirmation. An unchanged generation never changes the revision.
   UPDATE sidecar_current_states SET audience_revision=audience_revision+2::numeric*(NEW.generation-OLD.generation)
    WHERE sidecar_id=NEW.sidecar_id;
 ELSIF TG_TABLE_NAME='sidecar_current_states' THEN
   PERFORM public.refresh_sidecar_keys(NEW.sidecar_id,FALSE);
 END IF;
 RETURN NEW;
END
$$;
