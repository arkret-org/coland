//! Deployment-scoped hybrid logical clock for Coland.

use std::sync::Arc;

use arkret_identifiers::Hlc;
use arkret_identifiers::hlc::{HLC_MAX_LOGICAL, HLC_MAX_PHYSICAL_MS, parse_hlc};
use arkret_keystore::{KeyBytes, KeyStore};
use arkret_wire::hlc_generator::{HlcClockGuard, HlcError, HlcGenerator, HlcScope, Result};
use parking_lot::Mutex;

const FLOOR_KEY: &str = "local-node-floor-v1";

/// One clock per Coland runtime. Durable clocks never expose a new tuple until
/// the deployment-private key store commits its exact successor.
#[derive(Clone)]
pub struct ServerHlc {
    inner: Arc<Clock>,
}

enum Clock {
    Fixture(Mutex<HlcGenerator>),
    Durable(DurableClock),
}

struct DurableClock {
    guard: HlcClockGuard,
    store: Box<dyn KeyStore>,
    node_id: String,
}

impl ServerHlc {
    /// Explicit fixture clock; a serving runtime always uses the durable constructor.
    pub fn new(service_id: &arkret_wire::DidCoreId, local_node_secret: &[u8]) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(Clock::Fixture(Mutex::new(HlcGenerator::new(
                HlcScope::Deployment(service_id),
                local_node_secret,
            )?))),
        })
    }

    /// Create the production clock with its independent durable secret and atomic floor.
    pub fn new_durable(
        service_id: &arkret_wire::DidCoreId,
        local_node_secret: &[u8],
        store: Box<dyn KeyStore>,
    ) -> Result<Self> {
        let initial = HlcGenerator::with_initial_time(
            HlcScope::Deployment(service_id),
            local_node_secret,
            0,
        )?
        .current();
        let now = utc_ms();
        let clock = DurableClock {
            guard: HlcClockGuard::new(now),
            store,
            node_id: parse_hlc(initial.as_str())?.node_id,
        };
        if let Some(previous) = clock.load()? {
            clock.check(now, clock.checked_previous(&previous)?.0)?;
        }
        Ok(Self {
            inner: Arc::new(Clock::Durable(clock)),
        })
    }

    /// Generate the next monotonic stamp, or fail without publishing a tuple.
    pub fn now(&self) -> Result<String> {
        match self.inner.as_ref() {
            Clock::Fixture(clock) => Ok(clock.lock().generate()?.to_string()),
            Clock::Durable(clock) => clock.advance(utc_ms()),
        }
    }

    /// Get the previously committed HLC without advancing.
    pub fn current(&self) -> Result<String> {
        match self.inner.as_ref() {
            Clock::Fixture(clock) => Ok(clock.lock().current().to_string()),
            Clock::Durable(clock) => {
                if let Some(previous) = clock.load()? {
                    let (physical, logical) = clock.checked_previous(&previous)?;
                    clock.check(utc_ms(), physical)?;
                    Ok(Hlc::from_components(physical, logical, &clock.node_id)?.to_string())
                } else {
                    Ok(Hlc::from_components(0, 0, &clock.node_id)?.to_string())
                }
            }
        }
    }
}

fn utc_ms() -> u64 {
    u64::try_from(arkret_canonical::Timestamp::now().as_millisecond()).unwrap_or(0)
}

impl DurableClock {
    fn check(&self, now: u64, physical: u64) -> Result<()> {
        let hlc_warning = arkret_identifiers::hlc::physical_drift_warning(physical, now);
        match self.guard.check(now, physical) {
            Ok(_) => {
                if hlc_warning {
                    tracing::warn!(physical, now, "HLC ahead of local UTC");
                }
            }
            Err(error) => {
                // A single event covers coincident warning and suspension thresholds.
                tracing::error!(%error, physical, now, hlc_warning, "HLC writes suspended");
                return Err(error);
            }
        }
        Ok(())
    }

    fn load(&self) -> Result<Option<KeyBytes>> {
        match self.store.load(FLOOR_KEY) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.is_not_found() => Ok(None),
            Err(error) => Err(HlcError::Protocol(format!(
                "could not read durable HLC floor: {error}"
            ))),
        }
    }

    fn checked_previous(&self, previous: &KeyBytes) -> Result<(u64, u32)> {
        let text = std::str::from_utf8(previous.as_slice())
            .map_err(|_| HlcError::Protocol("durable HLC floor is not UTF-8".to_owned()))?;
        let parsed = parse_hlc(text)?;
        if parsed.node_id != self.node_id {
            return Err(HlcError::Protocol(
                "durable HLC floor belongs to a different clock".to_owned(),
            ));
        }
        Ok((parsed.physical_ms, parsed.logical))
    }

    fn advance(&self, now: u64) -> Result<String> {
        if now > HLC_MAX_PHYSICAL_MS {
            return Err(HlcError::Protocol(
                "server wall clock exceeds HLC wire bounds".to_owned(),
            ));
        }
        for _ in 0..32 {
            let previous = self.load()?;
            let (physical, logical) = match previous.as_ref() {
                None => (now, 0),
                Some(previous) => {
                    let (floor, counter) = self.checked_previous(previous)?;
                    self.check(now, floor)?;
                    if now > floor {
                        (now, 0)
                    } else if counter < HLC_MAX_LOGICAL {
                        (floor, counter + 1)
                    } else {
                        return Err(HlcError::Protocol(
                            "hlc_logical_overflow: retry after clock advances".to_owned(),
                        ));
                    }
                }
            };
            self.check(now, physical)?;
            let stamp = Hlc::from_components(physical, logical, &self.node_id)?;
            let expected = previous.as_ref().map(KeyBytes::as_slice);
            if self
                .store
                .compare_exchange(FLOOR_KEY, expected, stamp.as_str().as_bytes())
                .map_err(|error| {
                    HlcError::Protocol(format!("could not commit HLC floor: {error}"))
                })?
            {
                return Ok(stamp.to_string());
            }
        }
        Err(HlcError::Protocol(
            "concurrent HLC floor update did not settle; retry".to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hlc_generates_valid_format() {
        let hlc =
            ServerHlc::new(&"ak:did_core:web:coland.example".parse().unwrap(), &[1; 32]).unwrap();
        let val = hlc.now().unwrap();
        assert_eq!(val.len(), 26);
        assert!(val.chars().all(|c| c.is_ascii_hexdigit() || c == '-'));
        // Check dash positions
        assert_eq!(val.as_bytes()[12], b'-');
        assert_eq!(val.as_bytes()[17], b'-');
    }

    #[test]
    fn hlc_is_monotonic() {
        let hlc =
            ServerHlc::new(&"ak:did_core:web:coland.example".parse().unwrap(), &[1; 32]).unwrap();
        let v1 = hlc.now().unwrap();
        let v2 = hlc.now().unwrap();
        let v3 = hlc.now().unwrap();
        assert!(v1 < v2);
        assert!(v2 < v3);
    }

    #[test]
    fn hlc_clone_shares_state() {
        let hlc1 =
            ServerHlc::new(&"ak:did_core:web:coland.example".parse().unwrap(), &[1; 32]).unwrap();
        let hlc2 = hlc1.clone();
        let v1 = hlc1.now().unwrap();
        let v2 = hlc2.now().unwrap();
        assert!(v1 < v2);
    }
}
