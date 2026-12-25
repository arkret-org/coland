//! Exact current projection reads at the real native Account and resource cut.
use arkret_models_applet::exact_current_state::{
    ExactCurrentState as Entry, ExactCurrentStateReadRequestBody as Request,
    ExactCurrentStateReadResponseBody as Outcome, NeverWrittenExactCurrentSelector,
};
use arkret_wire::{CurrentRevision, StreamRef};

use super::*;

fn scope_for_stream(stream: &StreamRef) -> PersistenceResult<ScopeRef> {
    match stream {
        StreamRef::Realm { realm_id } => Ok(ScopeRef::Realm {
            realm_id: realm_id.clone(),
        }),
        _ => Err(refused(
            "native exact current has no applicable resource scope",
        )),
    }
}

fn coordinates<'a>(
    entry: &'a Entry,
    request_stream: &'a StreamRef,
) -> PersistenceResult<(&'a StreamRef, &'a CurrentRevision)> {
    Ok(match entry {
        Entry::ObjectRedaction(row) => (request_stream, &row.revision),
        Entry::MessageRevision(row) => (request_stream, &row.revision),
        Entry::Relation(row) => (request_stream, &row.revision),
        Entry::ModerationState(row) => (request_stream, &row.revision),
        Entry::AgentInteraction(row) => (request_stream, &row.revision),
        Entry::Policy(row) => (request_stream, &row.revision),
        Entry::AppletRegistration(row) => (request_stream, &row.revision),
        Entry::CalendarScheduleSource(row) => (request_stream, &row.revision),
        // This selector's only registered exception belongs to the original
        // owned Agent issuer, not an Applet Device or the owning Service.
        Entry::MlsGroup(_)
        | Entry::AgentActionRequestDecision(_)
        | Entry::ActorProfileRealmOverride(_)
        | Entry::StrandWatch(_)
        | Entry::Sidecar(_)
        | Entry::MemberJoinOrigin(_) => {
            return Err(refused("private current requires the owner endpoint"));
        }
        Entry::CapabilityGrant(_) => {
            return Err(refused(
                "native exact read cannot borrow owned Agent issuer authority",
            ));
        }
    })
}

pub(super) async fn prepare(
    conn: &mut diesel_async::AsyncPgConnection,
    station: &DidCoreId,
    endpoint: &AppletManagedDeviceScopeGuard,
    expiry: arkret_canonical::Timestamp,
    request: &Request,
    outcome: &Outcome,
) -> PersistenceResult<ReadProof> {
    let request_realm_id = request
        .stream_ref
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        .clone();
    request.validate().map_err(PersistenceError::database)?;
    if &request_realm_id
        != endpoint
            .effective_scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
    {
        return Err(refused("native exact current has another Realm"));
    }
    let fresh = crate::boxed_future(|| {
        crate::self_current_reads::exact_current_state_for_actor_in_connection(
            conn,
            request,
            &endpoint.authority.actor_id,
            station,
        )
    })
    .await
    .map_err(crate::PgTransactionError::into_persistence)?;
    let coland_storage::SelfExactCurrentRead::Answer(fresh) = fresh else {
        return Err(refused("native exact current is not currently disclosed"));
    };
    let generation = match &fresh {
        Outcome::MemberCleanupBasis { .. } | Outcome::AppletPublicBotSurface { .. } => {
            return Err(refused(
                "member cleanup and public Bot surface require an Account reader",
            ));
        }
        Outcome::Present {
            governance_generation,
            ..
        }
        | Outcome::NeverWritten {
            governance_generation,
            ..
        } => *governance_generation,
    };
    outcome
        .validate_for_request(request, generation)
        .map_err(PersistenceError::database)?;
    if arkret_canonical::canonical_json_bytes(&fresh).map_err(PersistenceError::database)?
        != arkret_canonical::canonical_json_bytes(outcome).map_err(PersistenceError::database)?
    {
        return Err(refused("native exact current changed before handoff"));
    }
    let stream = match outcome {
        Outcome::MemberCleanupBasis { .. } | Outcome::AppletPublicBotSurface { .. } => {
            return Err(refused(
                "member cleanup and public Bot surface require an Account reader",
            ));
        }
        Outcome::Present {
            current_state: entry,
            ..
        } => coordinates(entry, &request.stream_ref)?.0,
        Outcome::NeverWritten {
            effective_stream_head,
            ..
        } => &effective_stream_head.stream_ref,
    };
    if scope_for_stream(stream)? != endpoint.effective_scope {
        return Err(refused(
            "native exact current differs from its actual data scope",
        ));
    }
    let mut proof =
        crate::boxed_future(|| super::mls_scope_read_proof(conn, endpoint, expiry, None)).await?;
    let mut resources = Vec::new();
    match outcome {
        Outcome::MemberCleanupBasis { .. } | Outcome::AppletPublicBotSurface { .. } => {
            return Err(refused(
                "member cleanup and public Bot surface require an Account reader",
            ));
        }
        Outcome::Present {
            current_state: entry,
            ..
        } => {
            let (stream, revision) = coordinates(entry, &request.stream_ref)?;
            let source = crate::boxed_future(|| {
                crate::account_content_delivery::current_source_in_connection(
                    conn,
                    &request_realm_id,
                    stream,
                    revision,
                )
            })
            .await?;
            if source.scope_ref != endpoint.effective_scope {
                return Err(refused(
                    "native exact current source differs from its stream",
                ));
            }
            if let Entry::Policy(row) = entry {
                resources.push(PolicyResourceSelector {
                    kind: PolicyResourceKind::Object,
                    realm_id: Some(request_realm_id.clone()),
                    resource_ref: Some(row.selector.policy_id.to_string()),
                });
            }
            // Current metadata can legitimately predate the reader's history
            // floor. Its accepted source supplies resource facts, never a Full
            // historical Event disclosure or authority for an embedded Event.
            super::source_read_proof(
                proof.context,
                &source,
                &[CapabilityActionId::EventRead],
                &resources,
            )
        }
        Outcome::NeverWritten { selector, .. } => {
            match selector {
                NeverWrittenExactCurrentSelector::MlsGroup(_) => {
                    return Err(refused("MLS group current requires the member endpoint"));
                }
                NeverWrittenExactCurrentSelector::Policy(selector) => {
                    resources.push(PolicyResourceSelector {
                        kind: PolicyResourceKind::Object,
                        realm_id: Some(request_realm_id.clone()),
                        resource_ref: Some(selector.policy_id.to_string()),
                    })
                }
                NeverWrittenExactCurrentSelector::AgentInteraction(_) => (),
                NeverWrittenExactCurrentSelector::AgentActionRequestDecision(_)
                | NeverWrittenExactCurrentSelector::ActorProfileRealmOverride(_)
                | NeverWrittenExactCurrentSelector::StrandWatch(_)
                | NeverWrittenExactCurrentSelector::Sidecar(_) => {
                    return Err(refused("private current requires the owner endpoint"));
                }
                NeverWrittenExactCurrentSelector::AppletRegistration(_) => {
                    return Err(refused(
                        "Applet registration requires an Account administrator",
                    ));
                }
                // The common reader currently supplies no authorized absent
                // Relation endpoint cut; a missing row cannot invent one.
                NeverWrittenExactCurrentSelector::Relation(_) => {
                    return Err(refused(
                        "native Relation absence has no actual endpoint visibility proof",
                    ));
                }
            }
            for resource in resources {
                if !proof.resources.contains(&resource) {
                    proof.resources.push(resource);
                }
            }
            let mut targets = crate::agent_management_admission::content_capability_targets(
                &request_realm_id,
                &proof.resources,
            );
            for operation in &mut proof.operations {
                for target in operation.targets.drain(..) {
                    if !targets.contains(&target) {
                        targets.push(target);
                    }
                }
                operation.targets = targets.clone();
            }
            Ok(proof)
        }
    }
}
