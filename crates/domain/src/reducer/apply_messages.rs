use arkret_models_collaboration::events_payloads::{
    PollBlock, PollContentBlock, PollResponseBlock,
};
use arkret_models_collaboration::objects::profiles::StrandTrack;

use super::*;

impl ProjectionState {
    pub(crate) fn apply_message(
        &mut self,
        operation: &Operation,
        now: arkret_canonical::Timestamp,
    ) -> ProjectionEffect {
        let Ok(operation_realm) = operation.require_realm_id() else {
            return ProjectionEffect::Rejected {
                reason: "realm_scope_required".to_owned(),
            };
        };

        let event_id = operation.context.event_id.to_string();
        let message_id = message_id_from_payload_or_event_id(&operation.payload, &event_id);
        let sender = operation.context.sender.to_string();
        let thread_id = operation
            .payload
            .get("strand_id")
            .and_then(|v| v.as_str())
            .unwrap_or(operation_realm.as_str())
            .to_owned();
        let content = message_content_from_payload(&operation.payload);
        let encrypted = operation
            .payload
            .get("encrypted")
            .and_then(|v| v.as_bool())
            .unwrap_or_else(|| operation.payload.get("encrypted_content").is_some());

        let poll_content = operation
            .payload
            .get("content")
            .filter(|raw| {
                matches!(
                    content_kind(raw),
                    Some("ak.content.poll" | "ak.content.poll.response")
                )
            })
            .map(|raw| serde_json::from_value::<PollContentBlock>(raw.clone()));
        let definition = match poll_content {
            Some(Ok(block)) => {
                if operation
                    .context
                    .committed_ref
                    .as_ref()
                    .is_none_or(|reference| {
                        reference.event_id != operation.context.accepted_event_id
                    })
                {
                    return ProjectionEffect::Rejected {
                        reason: "poll_accepting_commit_unavailable".to_owned(),
                    };
                }
                let scope_realm = match &operation.context.accepted_scope_ref {
                    arkret_wire::ScopeRef::Realm { realm_id } => Some(realm_id),
                    _ => None,
                };
                if scope_realm != Some(&operation_realm) {
                    return ProjectionEffect::Rejected {
                        reason: "poll_ref_cross_scope".to_owned(),
                    };
                }
                if let Err(error) = block.validate() {
                    return ProjectionEffect::Rejected {
                        reason: error.to_string(),
                    };
                }
                match block {
                    PollContentBlock::Response(response) => {
                        return self.apply_poll_response(&response, operation, now);
                    }
                    PollContentBlock::Definition(definition) => Some(definition),
                }
            }
            Some(Err(error)) => {
                return ProjectionEffect::Rejected {
                    reason: format!("invalid Poll content: {error}"),
                };
            }
            None => None,
        };
        let state = MessageState {
            event_id: event_id.clone(),
            message_id,
            realm_id: operation_realm.to_string(),
            sender,
            thread_id,
            content,
            encrypted,
            operation_id: operation.operation_id.to_string(),
            created_at: operation.created_at,
            revision_of: None,
            redacted_at: None,
        };
        let effect = ProjectionEffect::MessageCreated(state.clone());
        if let Some(reply) = operation.payload.get("reply_to_id").and_then(Value::as_str)
            && let Ok(target) = arkret_wire::MessageId::new(reply)
        {
            use arkret_models_collaboration::objects::relation::RelationEndpoint;
            let relation_id =
                arkret_wire::RelationId::from_event_id(&operation.context.event_id).to_string();
            self.relations.insert(
                relation_id.clone(),
                ColandRelationState {
                    relation_id,
                    realm_id: operation_realm.to_string(),
                    relation_kind: "replies_to".to_owned(),

                    from_ref: Some(RelationEndpoint::Object(state.message_id.clone())),
                    to_ref: Some(RelationEndpoint::Object(target.to_string())),
                    rank: None,
                    fields: BTreeMap::new(),
                    state: "active".to_owned(),
                    source_event_id: Some(event_id.clone()),
                    source_event_digest: None,
                    created_at: Some(now),
                    updated_at: Some(now),
                },
            );
        }
        if let Some(definition) = definition {
            self.apply_poll_create(operation, operation_realm, definition, now);
        }
        self.messages.insert(event_id, state);
        effect
    }

    fn apply_poll_create(
        &mut self,
        operation: &Operation,
        realm_id: arkret_wire::RealmId,
        definition: PollBlock,
        now: arkret_canonical::Timestamp,
    ) {
        self.polls.insert(
            arkret_wire::MessageId::from_event_id(&operation.context.event_id),
            PollState {
                message_event_id: operation.context.event_id.clone(),
                realm_id,
                effective_scope: operation.context.accepted_scope_ref.clone(),
                definition,
                votes: BTreeMap::new(),
                responses: BTreeMap::new(),
                created_at: now,
                updated_at: now,
            },
        );
    }

    pub(crate) fn apply_poll_response(
        &mut self,
        content: &PollResponseBlock,
        operation: &Operation,
        now: arkret_canonical::Timestamp,
    ) -> ProjectionEffect {
        let Ok(operation_realm) = operation.require_realm_id() else {
            return ProjectionEffect::Rejected {
                reason: "realm_scope_required".to_owned(),
            };
        };

        let response = &content.poll_response;
        let Some(poll) = self.polls.get(&response.poll_ref) else {
            return ProjectionEffect::Rejected {
                reason: "poll_ref_unknown".to_owned(),
            };
        };
        if poll.realm_id != operation_realm
            || poll.effective_scope != operation.context.accepted_scope_ref
        {
            return ProjectionEffect::Rejected {
                reason: "poll_ref_cross_scope".to_owned(),
            };
        }
        let valid = poll
            .definition
            .poll
            .answers
            .iter()
            .map(|option| option.option_key.clone())
            .collect::<BTreeSet<_>>();
        let selected = match validate_poll_selections(
            &response.selections,
            &valid,
            usize::try_from(poll.definition.poll.max_selection_count).unwrap_or(usize::MAX),
        ) {
            Ok(selected) => selected,
            Err(reason) => {
                return ProjectionEffect::Rejected {
                    reason: reason.to_owned(),
                };
            }
        };
        let Some(accepted_ref) = operation.context.committed_ref.clone() else {
            return ProjectionEffect::Rejected {
                reason: "poll_accepting_commit_unavailable".to_owned(),
            };
        };
        let heads = match operation.payload.get("poll_response_heads") {
            Some(heads) => match serde_json::from_value::<
                Vec<arkret_models_collaboration::events_payloads::message::PollResponseHead>,
            >(heads.clone())
            {
                Ok(heads) => heads,
                Err(error) => {
                    return ProjectionEffect::Rejected {
                        reason: error.to_string(),
                    };
                }
            },
            None => Vec::new(),
        };
        let partition = arkret_models_collaboration::poll::PollPartition {
            realm_id: operation_realm.clone(),
            stream_ref: accepted_ref.stream_ref.clone(),
            poll_ref: response.poll_ref.clone(),
            poll_event_ref: poll.message_event_id.clone(),
            actor_id: operation.context.sender.clone(),
        };
        let verified = match arkret_models_collaboration::poll::VerifiedPollVote::new(
            partition,
            accepted_ref,
            &response.selections,
            &valid,
            usize::try_from(poll.definition.poll.max_selection_count).unwrap_or(usize::MAX),
            heads,
            |id| {
                poll.responses
                    .get(id)
                    .map(|prior| (prior.partition.clone(), prior.accepted_ref.clone()))
            },
        ) {
            Ok(response) => response,
            Err(error) => {
                return ProjectionEffect::Rejected {
                    reason: error.to_string(),
                };
            }
        };
        let mut inputs = arkret_models_collaboration::poll::PollResponseSet::default();
        for prior in poll
            .responses
            .values()
            .cloned()
            .chain(std::iter::once(verified.clone()))
        {
            if let Err(error) = inputs.insert(prior) {
                return ProjectionEffect::Rejected {
                    reason: error.to_string(),
                };
            }
        }
        // This projection is a cache of verified inputs. The accepting Commit
        // position wins even when an older response is delivered afterwards.
        let winner_is_incoming = inputs
            .project(false)
            .get(&verified.partition)
            .is_some_and(|projection| projection.winner.as_ref() == Some(&verified.accepted_ref));
        let poll_ref = response.poll_ref.clone();
        let actor_id = operation.context.sender.clone();
        let Some(poll) = self.polls.get_mut(&poll_ref) else {
            return ProjectionEffect::Rejected {
                reason: "poll_ref_unknown".to_owned(),
            };
        };
        poll.responses
            .insert(verified.accepted_ref.event_id.clone(), verified);
        if winner_is_incoming {
            poll.votes.insert(actor_id, selected);
        }
        poll.updated_at = poll.updated_at.max(now);
        ProjectionEffect::Ignored
    }

    fn apply_accepted_revision(
        &mut self,
        operation: &Operation,
        target: &str,
        source: &arkret_wire::CommittedEventRef,
    ) -> ProjectionEffect {
        use arkret_models_collaboration::events_payloads::message::MessageRevisePayload;
        let reject = || ProjectionEffect::Rejected {
            reason: arkret_wire::ErrorCode::SCHEMA_VIOLATION.to_owned(),
        };
        let Ok(payload) = serde_json::from_value::<MessageRevisePayload>(operation.payload.clone())
        else {
            return reject();
        };
        let Ok(realm) = operation.require_realm_id() else {
            return reject();
        };
        if source.event_id != operation.context.event_id
            || source.event_id != operation.context.accepted_event_id
            || source.stream_ref.scope_ref() != operation.context.accepted_scope_ref
            || payload.message_id.as_str() != target
        {
            return reject();
        }
        if let Some(prior) = self.message_revisions.get(target) {
            if prior.stream_ref != source.stream_ref
                || (prior.stream_position == source.stream_position && prior != source)
            {
                return reject();
            }
            if prior.stream_position >= source.stream_position {
                return ProjectionEffect::Ignored;
            }
        }
        let context = payload.creation_context;
        let original_id = payload.message_id.event_id().to_string();
        if let Some(previous) = self.message_by_target_ref(target)
            && (previous.thread_id != context.strand_id.as_str()
                || previous.sender != context.created_by.to_string()
                || previous.created_at != context.created_at
                || previous.realm_id != realm.as_str()
                || self.redaction_cell_for_message(previous).is_some())
        {
            return reject();
        }
        if self.redaction_cells.contains_key(target) {
            return reject();
        }
        let revision = MessageState {
            event_id: source.event_id.to_string(),
            message_id: target.to_owned(),
            realm_id: realm.to_string(),
            thread_id: context.strand_id.to_string(),
            sender: context.created_by.to_string(),
            content: message_content_from_payload(&operation.payload),
            encrypted: operation.payload.get("encrypted_content").is_some(),
            operation_id: operation.operation_id.to_string(),
            created_at: context.created_at,
            revision_of: Some(original_id.clone()),
            redacted_at: None,
        };
        self.message_revisions
            .insert(target.to_owned(), source.clone());
        self.messages
            .insert(revision.event_id.clone(), revision.clone());
        ProjectionEffect::MessageRevised {
            original_id,
            revision,
        }
    }

    pub(crate) fn apply_message_revise(
        &mut self,
        operation: &Operation,
        now: arkret_canonical::Timestamp,
    ) -> ProjectionEffect {
        let target_ref = operation
            .payload
            .get("message_id")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if let Some(source) = operation.context.committed_ref.as_ref() {
            return self.apply_accepted_revision(operation, target_ref, source);
        }
        let original_id = self
            .message_by_target_ref(target_ref)
            .map(|message| message.event_id.clone());
        let new_event_id = operation.context.event_id.to_string();

        if let Some(original_id) = original_id {
            let Some(original) = self.messages.get(&original_id) else {
                return self.queue_pending_replay(
                    original_id,
                    operation,
                    "message_revision_target_unknown",
                );
            };
            let mut revised = original.clone();
            revised.event_id = new_event_id.clone();
            revised.revision_of = Some(original_id.clone());

            revised.operation_id = operation.operation_id.to_string();
            if let Some(content) = operation.payload.get("content") {
                revised.content = content.clone();
                revised.encrypted = false;
            } else if let Some(encrypted_content) = operation.payload.get("encrypted_content") {
                revised.content = encrypted_content.clone();
                revised.encrypted = true;
            }
            let effect = ProjectionEffect::MessageRevised {
                original_id: original_id.clone(),
                revision: revised.clone(),
            };
            self.messages.insert(new_event_id, revised);
            effect
        } else if target_ref.trim().is_empty() {
            self.apply_message(operation, now)
        } else {
            self.queue_pending_replay(target_ref, operation, "message_revision_target_unknown")
        }
    }

    /// Writes the parallel redaction OR-Set using the registered target
    /// subject verbatim. For `ak.message.redact`, that subject is the
    /// Message typed ID shared by every revision in the chain. The ordered-log historical entry id
    /// (the original [`MessageState`]) is preserved unchanged; the
    /// projection layer at read time consults the redaction cell and
    /// replaces the payload with a tombstone.
    ///
    /// `redacted` is an irreversible terminal (spec common-fields.md section
    /// 5.1) and the cell family is an `or_set` add, so there is no
    /// un-redaction path: neither payload class registers a field that could
    /// request one.
    ///
    /// When the payload's `target_ref` names an `ak:strand:` typed ID, the redaction
    /// additionally flips the corresponding projection's state to
    /// `ObjectLifecycleState::Redacted` per spec common-fields.md section 5.1.
    /// Space containers are intentionally excluded: they have no Redacted
    /// terminal, and removal routes through `ak.space.tombstone` only.
    pub(crate) fn apply_redaction(&mut self, operation: &Operation) -> ProjectionEffect {
        // Attribution is the redaction Event's own actor; neither redaction
        // payload class carries an actor-supplied override.
        let by = operation.context.sender.to_string();
        let reason = redaction_human_reason(&operation.payload);
        let redaction_event_id = operation.context.event_id.to_string();

        // The Message path and the cross-object path are separate targets, not
        // a fallback chain: `ak.message.redact` carries `payload.message_id`,
        // `ak.redaction` carries `payload.target_ref`, and only the former can
        // resolve to a Message cell. Requiring a Message target before reaching
        // the object branch would silently ignore every Strand
        // redaction.
        let target_ref = message_redaction_target_ref(&operation.payload);
        let message_redaction = crate::kinds::canonical_kind_for_operation(operation)
            == Some(arkret_wire::EventKind::MessageRedact);
        let resolved_message = target_ref
            .as_deref()
            .filter(|_| message_redaction)
            .and_then(|id| self.message_by_target_ref(id))
            .cloned();
        if message_redaction && resolved_message.is_none() {
            return self.queue_pending_replay(
                target_ref.unwrap_or_default(),
                operation,
                "message_redaction_target_unknown",
            );
        }
        let target = if let Some(message) = &resolved_message {
            message.message_id.clone()
        } else {
            redaction_object_ref(operation).unwrap_or_default()
        };
        if target.is_empty() {
            return ProjectionEffect::Rejected {
                reason: "schema_violation".into(),
            };
        }
        if ["ak:strand:", "ak:space:", "ak:relation:"]
            .iter()
            .any(|prefix| target.starts_with(prefix))
            && !self.projected_ref_exists(&target)
        {
            return self.queue_pending_replay(target, operation, "redaction_object_unknown");
        }
        if let Err(reason) = self.check_redaction_target_transition(operation) {
            return ProjectionEffect::Rejected {
                reason: reason.into(),
            };
        }
        let preserve: Vec<String> = operation.payload["preserve"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        let at = operation
            .context
            .committed_at
            .unwrap_or(operation.created_at);
        let cell = self
            .redaction_cells
            .entry(target.clone())
            .or_insert_with(|| RedactionCellValue {
                preserve: Vec::new(),
                redacted_at: at,
                by,
                reason,
                redaction_event_id: Some(redaction_event_id),
            });
        cell.preserve = preserve;
        let keep = |path: &str| cell.preserve.iter().any(|p| p == path);
        if message_redaction {
            for message in self
                .messages
                .values_mut()
                .filter(|m| m.message_id == target)
            {
                message.redacted_at.get_or_insert(cell.redacted_at);
                self.redactions.insert(message.event_id.clone());
            }
        } else {
            self.redactions.insert(target.clone());
        }
        if let Some(strand) = self.strands.get_mut(&target) {
            if let Some(realm) = self.realm_states.get_mut(&strand.realm_id)
                && realm.default_strand_id.as_deref() == Some(target.as_str())
            {
                realm.default_strand_id = None;
                realm.updated_at = at;
            }
            strand.state = ObjectLifecycleState::Redacted;
            if !self.snapshot_preserves.contains_key(&target) {
                strand.state_changed_at = Some(cell.redacted_at);
            }
            if !keep("created_at") {
                strand.created_at = None;
            }
            strand.content = None;
            strand.encrypted_content = None;
            strand.title.clear();
            strand.summary = None;
            strand.schedule_revision_source = None;
            strand
                .tracks
                .retain(|k, _| matches!(k.as_str(), "discussion" | "synthesis"));
            for track in strand.tracks.values_mut() {
                *track = StrandTrack {
                    is_primary: track.is_primary,
                    ..Default::default()
                };
            }
            strand
                .fields
                .retain(|name, _| keep(&format!("metadata.fields.{name}")));
            if !keep("created_by") {
                strand.created_by.clear()
            }
            if !keep("updated_by") {
                strand.updated_by = None
            }
            if !keep("updated_at") {
                strand.updated_at = None
            }
            return ProjectionEffect::StrandLifecycle {
                strand_id: target,
                new_state: ObjectLifecycleState::Redacted,
            };
        }
        if let Some(space) = self.space_containers.get_mut(&target) {
            space.state = SpaceContainerLifecycleState::Tombstoned;
            if !self.snapshot_preserves.contains_key(&target) {
                space.state_changed_at = Some(cell.redacted_at);
            }
            if !keep("created_at") {
                space.created_at = None;
            }
            space.title.clear();
            space
                .fields
                .retain(|name, _| keep(&format!("fields.{name}")));
            if !keep("created_by") {
                space.created_by.clear()
            }
            if !keep("updated_by") {
                space.updated_by = None
            }
            if !keep("updated_at") {
                space.updated_at = None
            }
            return ProjectionEffect::SpaceContainerLifecycle {
                container_space_id: target,
                new_state: SpaceContainerLifecycleState::Tombstoned,
            };
        }
        if let Some(relation) = self.relations.get_mut(&target) {
            relation.state = "tombstoned".into();
            relation.fields.clear();
            if !keep("created_at") {
                relation.created_at = None
            }
            if !keep("updated_at") {
                relation.updated_at = None
            }
            return ProjectionEffect::RelationUpdated(relation.clone());
        }

        ProjectionEffect::MessageRedacted {
            event_id: resolved_message
                .map(|message| message.event_id)
                .unwrap_or(target),
        }
    }

    pub(crate) fn apply_reaction_add(
        &mut self,
        operation: &Operation,
        _now: arkret_canonical::Timestamp,
    ) -> ProjectionEffect {
        self.apply_reaction_current(operation, true)
    }

    pub(crate) fn apply_reaction_remove(&mut self, operation: &Operation) -> ProjectionEffect {
        self.apply_reaction_current(operation, false)
    }

    fn apply_reaction_current(&mut self, operation: &Operation, add: bool) -> ProjectionEffect {
        let Ok(operation_realm) = operation.require_realm_id() else {
            return ProjectionEffect::Rejected {
                reason: "realm_scope_required".to_owned(),
            };
        };

        use arkret_models_collaboration::events_payloads::{
            MessageReactionsCurrentValue, ReactionCurrentEntry, ReactionPayload,
        };
        let reject = |reason: &str| ProjectionEffect::Rejected {
            reason: reason.to_owned(),
        };
        let (payload, removal) = if add {
            let Ok(payload) = serde_json::from_value::<ReactionPayload>(operation.payload.clone())
            else {
                return reject(arkret_wire::ErrorCode::SCHEMA_VIOLATION);
            };
            (payload, None)
        } else {
            let Ok(payload) = serde_json::from_value::<
                arkret_models_collaboration::events_payloads::reaction::ReactionRemovePayload,
            >(operation.payload.clone()) else {
                return reject(arkret_wire::ErrorCode::SCHEMA_VIOLATION);
            };
            let removal = payload.expected_reaction_event_id.map(|expected| {
                (
                    payload
                        .reaction_actor_id
                        .unwrap_or_else(|| operation.context.sender.clone()),
                    expected,
                )
            });
            (
                ReactionPayload {
                    target_ref: payload.target_ref,
                    key: payload.key,
                    annotation: payload.annotation,
                    encrypted_payload: payload.encrypted_payload,
                },
                removal,
            )
        };
        let Some(source) = operation.context.committed_ref.as_ref() else {
            return reject("reaction_commit_source_missing");
        };
        let Ok(stream) = arkret_wire::StreamRef::from_scope(
            &operation.context.accepted_scope_ref,
            Some(operation_realm.clone()),
        ) else {
            return reject(arkret_wire::ErrorCode::SCHEMA_VIOLATION);
        };
        if source.event_id != operation.context.event_id
            || source.event_id != operation.context.accepted_event_id
            || source.stream_ref != stream
        {
            return reject("reaction_commit_source_mismatch");
        }
        let Some(event_id) = reaction_target_event_id(operation) else {
            return reject(arkret_wire::ErrorCode::SCHEMA_VIOLATION);
        };
        if let Some(previous) = self.reaction_revisions.get(&event_id) {
            if previous.stream_ref != source.stream_ref {
                return reject("reaction_commit_stream_mismatch");
            }
            if source.stream_position < previous.stream_position {
                return ProjectionEffect::Ignored;
            }
            if source.stream_position == previous.stream_position {
                return if source == previous {
                    ProjectionEffect::Ignored
                } else {
                    reject("reaction_commit_source_mismatch")
                };
            }
            if source.commit_id == previous.commit_id {
                return reject("reaction_commit_source_mismatch");
            }
        }
        let actor = removal
            .as_ref()
            .map_or(&operation.context.sender, |(actor, _)| actor)
            .clone();
        let key = payload.key;
        let mut entries = self
            .reactions
            .get(&event_id)
            .map(|value| value.entries().to_vec())
            .unwrap_or_default();
        if let Some((_, expected)) = &removal
            && !entries.iter().any(|entry| {
                entry.actor_id == actor && entry.key == key && &entry.source.event_id == expected
            })
        {
            return reject(arkret_wire::ReasonCode::REVISION_STALE);
        }
        entries.retain(|entry| entry.actor_id != actor || entry.key != key);
        if add {
            entries.push(ReactionCurrentEntry {
                actor_id: actor.clone(),
                key: key.clone(),
                source: source.clone(),
            });
        }
        // Full actor JCS bytes include its Station identity. Moderator
        // removals name only the exact active key verified at admission.
        entries.sort_by_cached_key(|entry| {
            (
                arkret_canonical::canonical_json_bytes(&entry.actor_id)
                    .expect("validated actor canonicalizes"),
                entry.key.as_bytes().to_vec(),
            )
        });
        let Ok(value) = MessageReactionsCurrentValue::new(entries) else {
            return reject(arkret_wire::ErrorCode::SCHEMA_VIOLATION);
        };
        self.reactions.insert(event_id.clone(), value);
        self.reaction_revisions
            .insert(event_id.clone(), source.clone());
        ProjectionEffect::ReactionChanged {
            event_id,
            actor: actor.to_string(),
            key,
            active: add,
        }
    }

    pub(crate) fn apply_rsvp_set(
        &mut self,
        operation: &Operation,
        now: arkret_canonical::Timestamp,
    ) -> ProjectionEffect {
        let Ok(operation_realm) = operation.require_realm_id() else {
            return ProjectionEffect::Rejected {
                reason: "realm_scope_required".to_owned(),
            };
        };

        let Some(event_ref) = operation
            .payload
            .get("event_strand_id")
            .and_then(Value::as_str)
        else {
            return ProjectionEffect::Rejected {
                reason: "rsvp_event_ref_missing".to_owned(),
            };
        };
        let Some(entry) = operation.payload.get("entry") else {
            return ProjectionEffect::Rejected {
                reason: "rsvp_entry_missing".to_owned(),
            };
        };
        // The whole entry is the state model value, so it has to be a complete,
        // schema-valid object before it can become a register write.
        let parsed_entry = match serde_json::from_value::<
            arkret_models_collaboration::objects::productivity::RsvpEntry,
        >(entry.clone())
        {
            Ok(parsed) => parsed,
            Err(_) => {
                return ProjectionEffect::Rejected {
                    reason: "rsvp_entry_invalid".to_owned(),
                };
            }
        };
        if parsed_entry.validate().is_err() {
            return ProjectionEffect::Rejected {
                reason: "rsvp_entry_invalid".to_owned(),
            };
        }
        let _ = &parsed_entry;
        let Some(strand) = self.strands.get(event_ref) else {
            return self.queue_pending_replay(
                event_ref.to_owned(),
                operation,
                "rsvp_event_unknown",
            );
        };
        if strand.state != ObjectLifecycleState::Active {
            return ProjectionEffect::Rejected {
                reason: "rsvp_event_not_active".to_owned(),
            };
        }
        if strand.realm_id != operation_realm.as_str() {
            return ProjectionEffect::Rejected {
                reason: "rsvp_event_cross_realm".to_owned(),
            };
        }
        if !strand
            .schema_refs
            .iter()
            .any(|schema| schema == arkret_wire::SchemaId::CALENDAR_EVENT_V1)
        {
            return ProjectionEffect::Rejected {
                reason: "rsvp_event_not_calendar".to_owned(),
            };
        }
        let occurrence = match operation.payload.get("occurrence") {
            Some(Value::Null) | None => None,
            Some(Value::String(value)) => Some(value.clone()),
            Some(_) => {
                return ProjectionEffect::Rejected {
                    reason: "rsvp_occurrence_invalid".to_owned(),
                };
            }
        };
        // The cell subject derives from the signed occurrence, so a
        // non-canonical key is rejected rather than repaired: rewriting it
        // here would address a different cell than the one the Event promised.
        if let Some(key) = &occurrence
            && arkret_models_collaboration::objects::productivity::validate_canonical_occurrence_key(
                key,
            )
            .is_err()
        {
            return ProjectionEffect::Rejected {
                reason: "rsvp_occurrence_not_canonical".to_owned(),
            };
        }
        let actor_id = operation_actor_id(operation);
        let key = (event_ref.to_owned(), occurrence.clone(), actor_id.clone());
        let source_identity_matches =
            arkret_wire::EventId::from_event_digest(&operation.context.canonical_event_digest)
                .is_ok_and(|derived| derived == operation.context.event_id);
        if !source_identity_matches {
            return ProjectionEffect::Rejected {
                reason: "rsvp_event_identity_mismatch".to_owned(),
            };
        }
        // Every RSVP for one `(event_ref, occurrence, actor_id)` rides the
        // same commit stream, so the newest accepted write is the current one.
        let source_event_id = operation.context.event_id.clone();
        self.rsvps.insert(
            key,
            RsvpProjection {
                event_ref: event_ref.to_owned(),
                occurrence: occurrence.clone(),
                actor_id: actor_id.clone(),
                entry: entry.clone(),
                source_event_id: source_event_id.clone(),
                source_event_digest: operation.context.canonical_event_digest.clone(),
                updated_at: now,
            },
        );

        ProjectionEffect::RsvpProjected {
            event_ref: event_ref.to_owned(),
            actor_id,
            occurrence,
            source_event_id: source_event_id.to_string(),
        }
    }

    pub(crate) fn apply_pin(
        &mut self,
        operation: &Operation,
        now: arkret_canonical::Timestamp,
    ) -> ProjectionEffect {
        let Some(pin_scope) = operation.payload.get("pin_scope") else {
            return ProjectionEffect::Rejected {
                reason: "pin_scope_missing".to_owned(),
            };
        };
        let Some(pin_scope_key) = pin_scope_key(pin_scope) else {
            return ProjectionEffect::Rejected {
                reason: "pin_scope_invalid".to_owned(),
            };
        };
        let Some(target_ref) = operation.payload.get("target_ref").and_then(Value::as_str) else {
            return ProjectionEffect::Rejected {
                reason: "pin_target_ref_missing".to_owned(),
            };
        };
        if let Err(reason) = self.check_pin_scope_safety(operation) {
            return ProjectionEffect::Rejected {
                reason: reason.to_owned(),
            };
        }
        if let Err(reason) = validate_encrypted_projection_field(
            operation,
            "encrypted_note",
            "pin_note_encrypted_payload_required",
        ) {
            return ProjectionEffect::Rejected {
                reason: reason.to_owned(),
            };
        }
        use arkret_models_collaboration::objects::productivity::{
            PinApplyError, PinCurrentValue, PinEntry, PinOperation,
        };
        let reject = |reason: &str| ProjectionEffect::Rejected {
            reason: reason.to_owned(),
        };
        let invalid = arkret_wire::ErrorCode::SCHEMA_VIOLATION;
        let Ok(payload) = (match &operation.event_kind {
            arkret_wire::EventKind::PinAdd => {
                serde_json::from_value(operation.payload.clone()).map(PinOperation::Add)
            }
            arkret_wire::EventKind::PinRemove => {
                serde_json::from_value(operation.payload.clone()).map(PinOperation::Remove)
            }
            arkret_wire::EventKind::PinReorder => {
                serde_json::from_value(operation.payload.clone()).map(PinOperation::Reorder)
            }
            _ => return reject(invalid),
        }) else {
            return reject(invalid);
        };
        let Some(source) = operation.context.committed_ref.as_ref() else {
            return reject("pin_commit_source_missing");
        };
        let Ok(realm) = operation.require_realm_id() else {
            return reject(invalid);
        };
        let Ok(stream) = arkret_wire::StreamRef::from_scope(
            &operation.context.accepted_scope_ref,
            Some(realm.clone()),
        ) else {
            return reject(invalid);
        };
        if source.event_id != operation.context.event_id
            || source.event_id != operation.context.accepted_event_id
            || source.stream_ref != stream
        {
            return reject("pin_commit_source_mismatch");
        }
        // Pin operations touch exactly one target. Use the authority reducer on that
        // slice, keeping only the reference to the accepted Add, never its content.
        let map_key = (pin_scope_key.clone(), target_ref.to_owned());
        let prior = self.pins.get(&map_key).map(|pin| PinEntry {
            target_ref: pin.target_ref.clone(),
            rank: pin.rank.clone(),
            note_source: pin.note_source.clone(),
        });
        let Ok(mut value) = PinCurrentValue::new(prior.into_iter().collect()) else {
            return reject(invalid);
        };
        if let Err(error) = value.apply(&payload, source) {
            return reject(match error {
                PinApplyError::TargetNotPinned => "pin_target_not_pinned",
                PinApplyError::ExpectedRankMismatch => "failed_precondition",
                PinApplyError::Invalid(_) => invalid,
            });
        }
        if let Some(entry) = value.entries().first() {
            self.pins.insert(
                map_key,
                PinProjection {
                    pin_scope: pin_scope.clone(),
                    target_ref: target_ref.to_owned(),
                    rank: entry.rank.clone(),
                    note_source: entry.note_source.clone(),
                    actor_id: operation_actor_id(operation),
                    updated_at: now,
                },
            );
        } else {
            self.pins.remove(&map_key);
        }
        ProjectionEffect::PinProjected {
            pin_scope_key,
            target_ref: target_ref.to_owned(),
            active: !value.entries().is_empty(),
        }
    }

    pub fn check_pin_scope_safety(&self, operation: &Operation) -> Result<(), &'static str> {
        if !crate::kinds::canonical_kind_for_operation(operation)
            .is_some_and(|kind| arkret_wire::events::kinds::is_pin_kind(&kind))
        {
            return Ok(());
        }
        let Some(pin_scope) = operation.payload.get("pin_scope") else {
            return Ok(());
        };
        let Some(target_ref) = operation.payload.get("target_ref").and_then(Value::as_str) else {
            return Ok(());
        };
        let Some(pin_home) = self.pin_scope_effective_scope(pin_scope) else {
            return Err("not_found");
        };
        let Some(target_scope) = self.pin_target_effective_scope(target_ref) else {
            return Err("not_found");
        };
        if pin_home.realm_id != target_scope.realm_id {
            return Err("not_found");
        }
        Ok(())
    }

    pub fn pin_target_is_visible_for_projection(&self, target_ref: &str) -> bool {
        self.pin_target_effective_scope(target_ref).is_some()
    }

    fn pin_scope_effective_scope(&self, pin_scope: &Value) -> Option<PinEffectiveScope> {
        let (kind, id) = pin_scope_parts(pin_scope)?;
        match kind {
            "realm" => {
                let live =
                    self.realm_states.contains_key(id) || self.realm_create_log(id).is_some();
                (live && !self.realm_is_in_terminal_state(id)).then(|| PinEffectiveScope {
                    realm_id: id.to_owned(),
                })
            }
            "strand" => {
                let strand = self.strands.get(id)?;
                (!strand.state.is_terminal()).then(|| PinEffectiveScope {
                    realm_id: strand.realm_id.clone(),
                })
            }
            "space" => {
                let space = self.space_containers.get(id)?;
                (space.state != SpaceContainerLifecycleState::Tombstoned).then(|| {
                    PinEffectiveScope {
                        realm_id: space.realm_id.clone(),
                    }
                })
            }
            _ => None,
        }
    }

    fn pin_target_effective_scope(&self, target_ref: &str) -> Option<PinEffectiveScope> {
        if let Some(message) = self.message_by_target_ref(target_ref) {
            if self.pin_target_is_blocked_by_moderation(target_ref) {
                return None;
            }
            if message.redacted_at.is_some() {
                return None;
            }
            self.strands.get(&message.thread_id)?;
            return Some(PinEffectiveScope {
                realm_id: message.realm_id.clone(),
            });
        }
        if let Some(strand) = self.strands.get(target_ref) {
            if self.pin_target_is_blocked_by_moderation(target_ref) {
                return None;
            }
            return (!strand.state.is_terminal()).then(|| PinEffectiveScope {
                realm_id: strand.realm_id.clone(),
            });
        }
        if let Some(space) = self.space_containers.get(target_ref) {
            if self.pin_target_is_blocked_by_moderation(target_ref) {
                return None;
            }
            return (space.state != SpaceContainerLifecycleState::Tombstoned).then(|| {
                PinEffectiveScope {
                    realm_id: space.realm_id.clone(),
                }
            });
        }
        if let Some(relation) = self.relations.get(target_ref) {
            if self.pin_target_is_blocked_by_moderation(target_ref) {
                return None;
            }
            return relation.is_active().then(|| PinEffectiveScope {
                realm_id: relation.realm_id.clone(),
            });
        }
        None
    }

    fn pin_target_is_blocked_by_moderation(&self, target_ref: &str) -> bool {
        self.effective_moderation_verdict(target_ref) != "none"
    }
}

fn validate_encrypted_projection_field(
    operation: &Operation,
    field: &str,
    reason: &'static str,
) -> Result<(), &'static str> {
    let Some(value) = operation.payload.get(field) else {
        return Ok(());
    };
    if encrypted_projection_field_matches_operation(value, operation) {
        Ok(())
    } else {
        Err(reason)
    }
}

fn encrypted_projection_field_matches_operation(value: &Value, operation: &Operation) -> bool {
    let Some(kind) = crate::kinds::canonical_kind_for_operation(operation) else {
        return false;
    };
    let Ok(envelope) = arkret_models_crypto::parse_and_validate_encrypted_envelope(value.clone())
    else {
        return false;
    };
    let reaction = matches!(
        kind.as_str(),
        arkret_wire::event_kind_str::REACTION_ADD | arkret_wire::event_kind_str::REACTION_REMOVE
    );
    envelope.encryption_context.routing_context().is_some() == reaction
}

struct PinEffectiveScope {
    realm_id: String,
}

/// Reduce one poll response against its poll definition.
///
/// JSON Schema cannot compare a response to the poll it references, so
/// `max_selection_count` and answer-id membership are checked here
/// (`content-block-poll.schema.json#/$defs/poll_body`).
fn validate_poll_selections(
    selections: &[String],
    valid: &BTreeSet<String>,
    max_selection_count: usize,
) -> std::result::Result<Vec<String>, &'static str> {
    if selections.is_empty() {
        return Err("poll_selection_empty");
    }
    if selections.len() > max_selection_count {
        return Err("poll_selection_over_max");
    }
    let mut selected = Vec::with_capacity(selections.len());
    let mut seen = BTreeSet::new();
    for selection in selections {
        if !valid.contains(selection) {
            return Err("poll_selection_unknown_answer");
        }
        if !seen.insert(selection.clone()) {
            return Err("poll_selection_duplicate");
        }
        selected.push(selection.clone());
    }
    Ok(selected)
}
