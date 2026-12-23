use arkret_canonical::Timestamp;
use coland_services::identity::SessionIdentityState;

/// Only the issuer's authenticated validation result carries a root session time.
pub(crate) fn anchor(session: &SessionIdentityState) -> Option<Timestamp> {
    session
        .session_grant
        .as_ref()
        .map(|grant| grant.session_anchor_at)
        .or_else(|| {
            session
                .agent_session()
                .map(|agent| agent.metadata.session_anchor_at)
        })
}

pub(crate) fn reader(session: &SessionIdentityState) -> coland_storage::session_budget::ReadBudget {
    session
        .session_grant
        .as_ref()
        .map(|g| &g.metadata)
        .or_else(|| session.agent_session().map(|a| &a.metadata))
        .map(|g| {
            coland_storage::session_budget::ReadBudget::verified(
                g.account_id.clone(),
                g.session_anchor_at,
            )
            .with_clock(session.issuer_clock.clone())
        })
        .unwrap_or_default()
}

pub(crate) fn delivery<S: futures_util::Stream + Unpin>(
    budget: coland_storage::session_budget::ReadBudget,
    mut stream: S,
) -> impl futures_util::Stream<Item = S::Item> {
    futures_util::stream::poll_fn(move |cx| {
        budget.poll(|| std::pin::Pin::new(&mut stream).poll_next(cx))
    })
}
