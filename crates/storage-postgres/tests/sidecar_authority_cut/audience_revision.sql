BEGIN;
DO $test$
DECLARE
 controller jsonb := '{"principal_id":"human","station_id":"H"}';
 agent jsonb := '{"account_id":{"principal_id":"agent","station_id":"H"}}';
 private jsonb := '{"kind":"realm","realm_id":"ak:realm:private"}';
 project jsonb := '{"kind":"realm","realm_id":"ak:realm:project"}';
 active_key jsonb := '{"authorizations":[{"value":{"verification_method":"active"}}]}';
 no_keys jsonb := '{"authorizations":[]}';
 pk_id bigint;
BEGIN
 INSERT INTO sidecar_current_states(deposit_series_id,source_realm_id,sidecar_id,controller_account_id,
   create_event_id,current_commit_id,current_stream_position,source_stream_ref,value,updated_at)
 VALUES ('deposit',project->>'realm_id',private->>'realm_id',controller,'create','create',0,private,
   jsonb_build_object('id',private->>'realm_id','source_realm_id',project->>'realm_id',
     'controller_account_id',controller,'encryption_mode','plaintext_allowed'),now());
 INSERT INTO canonical_events(id,digest_suite,digest,actor_id,scope_ref,kind,canonical_bytes,envelope,state,committed_at)
 VALUES (decode('01','hex')||sha256('join'),1,sha256('join'),'actor',project,'ak.member.state','join',
  jsonb_build_object('payload',jsonb_build_object('agent_controller_binding',
    jsonb_build_object('controller_account_id',controller),'member_actor_id',agent)),'committed',now()) RETURNING pk INTO pk_id;
 INSERT INTO stream_commits(commit_id,realm_id,stream_key,stream_ref,stream_position,governance_generation,event_pk,commit_json,committed_at)
 VALUES ('joined',project->>'realm_id','project',project,0,0,pk_id,'{}',now());
 INSERT INTO agent_status_current_states VALUES ('pcr','status','agent',agent,'joined',0,'"active"',now());
 INSERT INTO agent_key_current_states VALUES ('pcr','first','agent','key1','joined',0,active_key,now());
 INSERT INTO member_state_current_states VALUES (project->>'realm_id','agent','join','joined',0,'{"membership":"join"}',now());
 UPDATE member_state_current_states SET current_commit_id=current_commit_id;
 INSERT INTO agent_key_current_states VALUES ('pcr','second','agent','key2','joined',0,active_key,now());
 UPDATE agent_key_current_states SET value=no_keys WHERE current_key='first';
 IF (SELECT audience_revision FROM sidecar_current_states)<>1 THEN RAISE EXCEPTION 'join replay or partial rotation'; END IF;
 UPDATE agent_key_current_states SET value=no_keys WHERE current_key='second';
 UPDATE agent_key_current_states SET value=no_keys WHERE current_key='second';
 UPDATE agent_key_current_states SET value=active_key WHERE current_key='first';
 IF (SELECT audience_revision FROM sidecar_current_states)<>3 OR
    (SELECT generation FROM sidecar_admission_generations) IS DISTINCT FROM 2 THEN RAISE EXCEPTION 'last key ABA'; END IF;
 UPDATE agent_status_current_states SET value='"paused"';
 UPDATE agent_status_current_states SET value='"active"';
 UPDATE sidecar_admission_generations SET confirmed_project_position=1,confirmed_at=now();
 IF (SELECT audience_revision FROM sidecar_current_states)<>5 THEN RAISE EXCEPTION 'suspension ABA or ordinary confirmation'; END IF;
 INSERT INTO replica_authorization_rows VALUES (project->>'realm_id',jsonb_build_object('kind','mls_group','scope_ref',project),
    project,'joined',0,'{}',now());
 UPDATE replica_authorization_rows SET selector=selector;
 INSERT INTO mls_group_current_states VALUES (private->>'realm_id','group','group','joined',0,
    jsonb_build_object('effective_scope', private),'state', now());
 IF (SELECT audience_revision FROM sidecar_current_states)<>6 THEN RAISE EXCEPTION 'protection must advance exactly once'; END IF;
 -- A key deadline is visible at the exact boundary without committing a
 -- new event. A subsequent re-authorization folds the loss exactly once.
 UPDATE agent_key_current_states SET value=jsonb_set(active_key,'{authorizations,0,value,expires_at}',
   to_jsonb(clock_timestamp()+interval '1 hour')) WHERE current_key='first';
 IF public.sidecar_revision(private->>'realm_id',clock_timestamp())<>6 OR
    public.sidecar_revision(private->>'realm_id',(SELECT key_deadline FROM sidecar_admission_generations))<>7
 THEN RAISE EXCEPTION 'expiration boundary'; END IF;
 UPDATE sidecar_admission_generations SET key_deadline=clock_timestamp()-interval '1 second';
 UPDATE agent_key_current_states SET value=active_key WHERE current_key='first';
 IF public.sidecar_revision(private->>'realm_id',clock_timestamp())<>8 OR
    (SELECT generation FROM sidecar_admission_generations) IS DISTINCT FROM 4 THEN RAISE EXCEPTION 'expiration followed by grant'; END IF;
 UPDATE sidecar_admission_generations SET generation=generation+1,confirmed_at=clock_timestamp();
 UPDATE sidecar_admission_generations SET confirmed_at=clock_timestamp();
 IF public.sidecar_revision(private->>'realm_id',clock_timestamp())<>10 THEN RAISE EXCEPTION 'policy loss and re-entry'; END IF;
 INSERT INTO member_join_dispositions(realm_id,member_id,join_commit_id,status_record_id,status_sequence,permanent)
 VALUES(project->>'realm_id','agent','joined','suspended',1,FALSE);
 UPDATE member_join_dispositions SET resumed_by='active';
 UPDATE member_join_dispositions SET resumed_by='active';
 IF public.sidecar_revision(private->>'realm_id',clock_timestamp())<>12 OR
    (SELECT generation FROM sidecar_admission_generations) IS DISTINCT FROM 6 THEN RAISE EXCEPTION 'suspended membership ABA'; END IF;
END
$test$;
ROLLBACK;
