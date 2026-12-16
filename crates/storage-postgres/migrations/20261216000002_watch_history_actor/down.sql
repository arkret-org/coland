DROP INDEX public.canonical_events_watch_key_idx;
CREATE INDEX canonical_events_watch_key_idx ON public.canonical_events (realm_id,((envelope->'payload'->>'strand_id')),((envelope->'payload'->'watcher_actor_id'))) WHERE kind='ak.strand.watch.set' AND state='committed';
