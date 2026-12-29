//! A verified Realm snapshot can introduce Accounts other than the opener
//! and Genesis signer, even where no local Account row has ever existed.
use std::collections::BTreeSet;

use arkret_models_collaboration::agent_interaction::AgentInteractionCurrentValue;
use arkret_models_collaboration::events_payloads::call::{
    CallModerationCurrentValue, CallModerationDelta, CallRosterCurrentValue, CallRosterDelta,
};
use arkret_models_collaboration::events_payloads::direct_conversation::DirectConversationBindingFacts;
use arkret_models_collaboration::events_payloads::reaction::MessageReactionsCurrentValue;
use arkret_models_kernel::governance::membership_invite::InviteDirectedInviteeValue;
use arkret_wire::{AccountId, ActorId, CurrentSelector as S, CurrentState};
use diesel::sql_types::Array;

use super::*;

fn add_actor(accounts: &mut BTreeSet<AccountId>, actor: &ActorId) {
    if let Some(account) = actor.as_account_id() {
        accounts.insert(account.clone());
    }
}

/// Use typed subjects and participants only. A bare principal, an opaque
/// profile id, or a user-controlled JSON field cannot identify an Account.
fn subjects(entries: &[CurrentState]) -> Result<BTreeSet<AccountId>, PersistenceError> {
    let mut accounts = BTreeSet::new();
    for CurrentState::Value {
        selector, value, ..
    } in entries
    {
        match selector {
            S::MemberState { actor_id }
            | S::Rsvp {
                responder_actor_id: actor_id,
                ..
            }
            | S::StrandWatch {
                watcher_actor_id: actor_id,
                ..
            } => add_actor(&mut accounts, actor_id),
            S::RealmInviteLinkUse {
                subject_account_id, ..
            }
            | S::InviteLiveTarget {
                invitee_account_id: subject_account_id,
            } => {
                accounts.insert(subject_account_id.clone());
            }
            S::InviteDirectedInvitee { .. } => {
                let invite: InviteDirectedInviteeValue =
                    serde_json::from_value(value.clone()).map_err(invalid)?;
                accounts.insert(invite.invitee_account_id);
            }
            S::AgentInteraction { agent_account_id } => {
                let current: AgentInteractionCurrentValue =
                    serde_json::from_value(value.clone()).map_err(invalid)?;
                accounts.insert(agent_account_id.clone());
                accounts.insert(current.controller_account_id);
            }
            S::DirectConversationBinding { .. } => {
                let binding: DirectConversationBindingFacts =
                    serde_json::from_value(value.clone()).map_err(invalid)?;
                for actor in &binding.unordered_participant_ids {
                    add_actor(&mut accounts, actor);
                }
            }
            S::MessageReactions { .. } => {
                let reactions: MessageReactionsCurrentValue =
                    serde_json::from_value(value.clone()).map_err(invalid)?;
                for entry in reactions.entries() {
                    add_actor(&mut accounts, &entry.actor_id);
                }
            }
            S::CallRoster { .. } => {
                let roster: CallRosterCurrentValue =
                    serde_json::from_value(value.clone()).map_err(invalid)?;
                for delta in roster
                    .entries
                    .iter()
                    .map(|entry| &entry.value)
                    .chain(std::iter::once(&roster.last_source.value))
                {
                    let actor = match delta {
                        CallRosterDelta::Join { participant } => &participant.actor_id,
                        CallRosterDelta::Leave { actor_id, .. } => actor_id,
                    };
                    add_actor(&mut accounts, actor);
                }
            }
            S::CallModeration { .. } => {
                let moderation: CallModerationCurrentValue =
                    serde_json::from_value(value.clone()).map_err(invalid)?;
                for delta in moderation
                    .entries
                    .iter()
                    .map(|entry| &entry.value)
                    .chain(std::iter::once(&moderation.last_source.value))
                {
                    let actor = match delta {
                        CallModerationDelta::RemoveParticipant { removal } => &removal.actor_id,
                        CallModerationDelta::RestoreParticipant { actor_id, .. }
                        | CallModerationDelta::StopTrack { actor_id, .. } => actor_id,
                    };
                    add_actor(&mut accounts, actor);
                }
            }
            _ => {}
        }
    }
    Ok(accounts)
}

/// The caller holds the Realm and anchor locks. As for remote endpoint
/// evidence, never wait for the eraser while holding those locks. The second
/// statement must see a fresh snapshot after acquiring every tuple lock.
pub(super) async fn require_open(
    conn: &mut AsyncPgConnection,
    entries: &[CurrentState],
) -> Result<(), PgTransactionError> {
    let accounts = subjects(entries)?;
    if accounts.is_empty() {
        return Ok(());
    }
    let (principals, stations): (Vec<_>, Vec<_>) = accounts
        .iter()
        .map(|account| (account.principal_id.as_str(), account.station_id.as_str()))
        .unzip();
    let locked = sql_query(
        "SELECT current_setting('transaction_isolation') IN ('read committed','read uncommitted')
            AND bool_and(pg_try_advisory_xact_lock_shared(account_private_tuple_key(t.principal_id,t.station_id))) AS present
         FROM unnest($1::text[], $2::text[]) AS t(principal_id,station_id)",
    )
    .bind::<Array<Text>, _>(&principals)
    .bind::<Array<Text>, _>(&stations)
    .get_result::<own_terminal::Flag>(&mut *conn)
    .await?;
    if !locked.present {
        return Err(conflict(
            ConflictCode::RevisionUnavailable,
            "snapshot erasure cut is unavailable",
        ));
    }
    let sealed = sql_query(
        "SELECT EXISTS(SELECT 1 FROM unnest($1::text[], $2::text[]) AS t(principal_id,station_id)
            JOIN accounts a USING(principal_id,station_id)
            JOIN account_lifecycle l ON l.account_pk=a.pk
            WHERE l.state='erasure_pending') AS present",
    )
    .bind::<Array<Text>, _>(&principals)
    .bind::<Array<Text>, _>(&stations)
    .get_result::<own_terminal::Flag>(conn)
    .await?;
    if sealed.present {
        return Err(conflict(
            ConflictCode::AccountErased,
            "snapshot projections are sealed for erasure",
        ));
    }
    Ok(())
}
