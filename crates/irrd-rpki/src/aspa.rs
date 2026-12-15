//! Autonomous System Provider Authorizations (draft-ietf-sidrops-aspa-profile): a port of rpki-client 9.7
//! `aspa.c` (`aspa_parse`, `aspa_parse_econtent`, `aspa_parse_providers`) with `validate.c` `valid_aspa`.
//!
//! `parse` takes the ASPA file. It does not check the object's location (`cms::check_sia_location`), the EE
//! certificate against its issuer, the CRL or the clock, nor the TAL constraints.

use crate::cert::Cert;
use crate::cms::{self, oids};
use crate::der::{self, Reader};
use crate::econtent;
use crate::reject::{rule, At, Reject};
use crate::resources::{AsRes, IpRes};

/// `extern.h` `MAX_ASPA_PROVIDERS`.
pub const MAX_ASPA_PROVIDERS: usize = 10_000;

const SEQUENCE: u8 = der::TAG_SEQUENCE;
const INTEGER: u8 = der::TAG_INTEGER;

/// An ASPA whose CMS wrapper and eContent passed `aspa_parse`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Aspa {
    pub customer: u32,
    /// Strictly ascending, never containing the customer, between 1 and `MAX_ASPA_PROVIDERS - 1` entries.
    pub providers: Vec<u32>,
    /// `validate.c` `valid_aspa`: the EE certificate's AS resources cover the customer. rpki-client keeps
    /// an ASPA that fails this and lets the caller check the flag; so does this.
    pub valid: bool,
    pub ee: Cert,
}

/// `aspa.c` `aspa_parse`.
pub fn parse(der: &[u8]) -> Result<Aspa, Reject> {
    let signed = cms::parse(der, oids::ASPA)?;
    let ee = signed.ee;

    // cert->num_ips > 0: an absent extension reads as an empty list.
    if ee.res.ip4 != IpRes::Ranges(vec![]) || ee.res.ip6 != IpRes::Ranges(vec![]) {
        // An inheriting family is a family too; the inherit check below would also catch it, but
        // rpki-client reports the superfluous extension first.
        return Err(rule("superfluous IP Resources extension present"));
    }
    // x509_any_inherits (the IP families cannot inherit past the check above).
    if ee.res.asn == AsRes::Inherit {
        return Err(rule("inherit elements not allowed in EE cert"));
    }

    let (customer, providers) = parse_econtent(&signed.econtent)?;
    let valid = ee.res.covers_as(customer);
    Ok(Aspa { customer, providers, valid, ee })
}

/// `aspa.c` `aspa_parse_econtent` and `aspa_parse_providers`.
fn parse_econtent(econtent: &[u8]) -> Result<(u32, Vec<u32>), Reject> {
    // d2i_ASProviderAttestation: SEQUENCE { [0] EXPLICIT INTEGER OPTIONAL, customerASID INTEGER,
    // providers SEQUENCE OF INTEGER }, then the trailing garbage check.
    let mut top = Reader::new(econtent);
    let body = top.tlv(SEQUENCE).at("ASProviderAttestation")?;
    if !top.is_empty() {
        return Err(rule("trailing garbage in eContent"));
    }
    let mut r = Reader::new(body);
    let version = econtent::read_version(&mut r)?;
    let customer = r.tlv(INTEGER).at("customerASID")?;
    let list = r.tlv(SEQUENCE).at("providers")?;
    r.end().at("ASProviderAttestation")?;
    let mut raw = vec![];
    let mut l = Reader::new(list);
    while !l.is_empty() {
        raw.push(l.tlv(INTEGER).at("providers")?);
    }

    // The version first: ASPA needs an explicit 1.
    econtent::version(version, 1)?;

    let customer = econtent::as_id(customer, "CustomerASID")?;

    if raw.is_empty() {
        return Err(rule("ProviderASSet needs at least one entry"));
    }
    if raw.len() >= MAX_ASPA_PROVIDERS {
        return Err(rule("too many providers"));
    }
    let mut providers: Vec<u32> = Vec::with_capacity(raw.len());
    for c in raw {
        let provider = econtent::as_id(c, "ProviderAS")?;
        if provider == customer {
            return Err(rule("CustomerASID can't also be Provider"));
        }
        if let Some(&prev) = providers.last() {
            if prev > provider {
                return Err(rule("invalid ProviderASSet order"));
            }
            if prev == provider {
                return Err(rule("duplicate ProviderAS"));
            }
        }
        providers.push(provider);
    }
    Ok((customer, providers))
}

#[cfg(test)]
mod tests;
