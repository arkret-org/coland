//! Recheck signed evidence after waits without converting an observation into a grant.
use arkret_canonical::Timestamp;
use arkret_models_crypto::{DeviceAuthorizationWindow, EndpointLivenessAttestation};
use arkret_wire::ProtocolTimeToleranceScenario as Clock;

#[derive(Clone)]
pub(crate) struct EndpointWindow {
    grant: Option<(Timestamp, Option<Timestamp>)>,
    observation: Option<(Clock, Timestamp, Timestamp)>,
}

impl EndpointWindow {
    pub(crate) fn grant(start: Timestamp, end: Option<Timestamp>) -> Self {
        Self {
            grant: Some((start, end)),
            observation: None,
        }
    }

    pub(crate) fn observed(
        grant: Option<&DeviceAuthorizationWindow>,
        proof: &EndpointLivenessAttestation,
        scenario: Clock,
    ) -> Self {
        Self {
            grant: grant.map(|window| (window.not_before, window.expires_at)),
            observation: Some((scenario, proof.attested_at, proof.expires_at)),
        }
    }

    pub(crate) fn permits_at(&self, cut: Timestamp) -> bool {
        self.grant
            .is_none_or(|(start, end)| cut >= start && end.is_none_or(|end| cut < end))
            && self.observation.is_none_or(|(scenario, issued, expires)| {
                Clock::EndpointAttestation.accepts_lifetime(issued, expires)
                    && scenario.accepts_window(issued, expires, cut)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_skew_never_moves_the_grant_or_expiration() {
        let at = |ms| Timestamp::from_millisecond(ms).unwrap();
        for scenario in [
            Clock::EndpointAttestation,
            Clock::OwnerTransfer,
            Clock::AgentLiveness,
        ] {
            let mut window = EndpointWindow {
                grant: Some((at(-100), Some(at(60000)))),
                observation: Some((scenario, at(30000), at(60000))),
            };
            for (ms, expected) in [
                (-1, false),
                (0, true),
                (29999, true),
                (59999, true),
                (60000, false),
            ] {
                assert_eq!(window.permits_at(at(ms)), expected, "{scenario:?} at {ms}");
            }
            window.grant = Some((at(1), Some(at(50000))));
            assert!(!window.permits_at(at(0)));
            assert!(window.permits_at(at(1)));
            assert!(!window.permits_at(at(50000)));
            window.observation = Some((scenario, at(0), at(30001)));
            assert!(!window.permits_at(at(1)));
        }
    }
}
