// ════════════════════════════════════════════════════════════════════════
// Federation S2S trust-domain headers.
// ════════════════════════════════════════════════════════════════════════

/// Signed domain coordinates for a cross-domain transaction.
#[derive(Debug, Clone)]
pub(crate) struct FederationTrustHeaders {
    // Retain the validated source; peer signature verification authenticates it separately.
    pub source_trust_domain: arkret_identifiers::TrustDomainId,
    pub destination_trust_domain: arkret_identifiers::TrustDomainId,
}

impl FederationTrustHeaders {
    /// This parses the transcript, never the caller's authority. Omission
    /// must be independently authenticated against the source service.
    pub(crate) fn from_salvo_request(
        req: &salvo::http::Request,
    ) -> Result<Option<Self>, HeaderViolation> {
        if !req.headers().contains_key("source-trust-domain")
            && !req.headers().contains_key("destination-trust-domain")
        {
            return Ok(None);
        }
        let header_value = |name: &str| -> Result<&str, HeaderViolation> {
            let mut values = req.headers().get_all(name).iter();
            let value = values
                .next()
                .ok_or_else(|| HeaderViolation::Missing(name.to_owned()))?;
            if values.next().is_some() {
                return Err(HeaderViolation::Malformed(name.to_owned()));
            }
            value
                .to_str()
                .map_err(|_| HeaderViolation::Malformed(name.to_owned()))
        };
        let source = header_value(arkret_wire::constants::HEADER_SOURCE_TRUST_DOMAIN)?.to_owned();
        let destination =
            header_value(arkret_wire::constants::HEADER_DESTINATION_TRUST_DOMAIN)?.to_owned();
        let source = arkret_identifiers::TrustDomainId::new(source).map_err(|_| {
            HeaderViolation::Malformed(
                arkret_wire::constants::HEADER_SOURCE_TRUST_DOMAIN.to_owned(),
            )
        })?;
        let destination = arkret_identifiers::TrustDomainId::new(destination).map_err(|_| {
            HeaderViolation::Malformed(
                arkret_wire::constants::HEADER_DESTINATION_TRUST_DOMAIN.to_owned(),
            )
        })?;
        Ok(Some(Self {
            source_trust_domain: source,
            destination_trust_domain: destination,
        }))
    }
}

/// Spec B1.7 — reasons a federation header check can fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HeaderViolation {
    Missing(String),
    Malformed(String),
}

impl HeaderViolation {
    pub(crate) fn message(&self) -> String {
        match self {
            Self::Missing(name) => format!("required federation header {name} missing"),
            Self::Malformed(name) => format!("federation header {name} malformed"),
        }
    }
}
