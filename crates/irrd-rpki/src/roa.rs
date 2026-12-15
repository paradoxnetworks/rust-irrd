//! Route Origin Authorizations (RFC 9582): a port of rpki-client 9.7 `roa.c` (`roa_parse`,
//! `roa_parse_econtent`), with `validate.c` `valid_roa` and `ip.c` `ip_addr_afi_parse` / `ip_addr_parse`.
//!
//! `parse` takes the ROA file. It does not check the object's location (`cms::check_sia_location`), the EE
//! certificate against its issuer, the CRL or the clock, nor the TAL constraints.

use crate::cert::Cert;
use crate::cms::{self, oids};
use crate::der::{self, Reader};
use crate::econtent;
use crate::reject::{rule, At, Reject};
use crate::resources::{self, AsRes, IpRes};
use irrd_core::Prefix;

/// `extern.h` `MAX_IP_SIZE`.
pub const MAX_IP_SIZE: usize = 200_000;

const SEQUENCE: u8 = der::TAG_SEQUENCE;
const INTEGER: u8 = der::TAG_INTEGER;
const OCTET_STRING: u8 = der::TAG_OCTET_STRING;
const BIT_STRING: u8 = der::TAG_BIT_STRING;

/// A ROA whose CMS wrapper and eContent passed `roa_parse`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roa {
    pub asid: u32,
    /// Prefix and maxLength (the prefix length if the ROA has none), in the order of the ROA: the
    /// families as listed, the addresses of each as listed.
    pub ips: Vec<(Prefix, u8)>,
    /// `validate.c` `valid_roa`: every prefix is within the EE certificate's IP resources. rpki-client
    /// keeps a ROA that fails this and lets the caller check the flag; so does this.
    pub valid: bool,
    pub ee: Cert,
}

/// `roa.c` `roa_parse`.
pub fn parse(der: &[u8]) -> Result<Roa, Reject> {
    let signed = cms::parse(der, oids::ROA)?;
    let ee = signed.ee;

    let (asid, ips) = parse_econtent(&signed.econtent)?;

    // x509_any_inherits.
    if ee.res.ip4 == IpRes::Inherit || ee.res.ip6 == IpRes::Inherit || ee.res.asn == AsRes::Inherit {
        return Err(rule("inherit elements not allowed in EE cert"));
    }
    // cert->num_ases > 0: an absent extension reads as an empty list.
    if ee.res.asn != AsRes::Ranges(vec![]) {
        return Err(rule("superfluous AS Resources extension present"));
    }
    if ee.res.ip4 == IpRes::Ranges(vec![]) && ee.res.ip6 == IpRes::Ranges(vec![]) {
        return Err(rule("no IP address present"));
    }

    let valid = ips.iter().all(|(p, _)| ee.res.covers_prefix(p));
    Ok(Roa { asid, ips, valid, ee })
}

/// `roa.c` `roa_parse_econtent`.
fn parse_econtent(econtent: &[u8]) -> Result<(u32, Vec<(Prefix, u8)>), Reject> {
    // d2i_RouteOriginAttestation: SEQUENCE { [0] EXPLICIT INTEGER OPTIONAL, asID INTEGER,
    // ipAddrBlocks SEQUENCE OF ROAIPAddressFamily }, then the trailing garbage check.
    let mut top = Reader::new(econtent);
    let body = top.tlv(SEQUENCE).at("RouteOriginAttestation")?;
    if !top.is_empty() {
        return Err(rule("trailing garbage in eContent"));
    }
    let mut r = Reader::new(body);
    let version = econtent::read_version(&mut r)?;
    let asid = r.tlv(INTEGER).at("asID")?;
    let blocks = r.tlv(SEQUENCE).at("ipAddrBlocks")?;
    r.end().at("RouteOriginAttestation")?;

    // The whole structure is decoded before any rule below is applied, as d2i does.
    let mut families = vec![];
    let mut b = Reader::new(blocks);
    while !b.is_empty() {
        let mut f = Reader::new(b.tlv(SEQUENCE).at("ROAIPAddressFamily")?);
        let afi = f.tlv(OCTET_STRING).at("addressFamily")?;
        let addrs = f.tlv(SEQUENCE).at("addresses")?;
        f.end().at("ROAIPAddressFamily")?;
        let mut list = vec![];
        let mut a = Reader::new(addrs);
        while !a.is_empty() {
            let mut e = Reader::new(a.tlv(SEQUENCE).at("ROAIPAddress")?);
            let address = e.tlv(BIT_STRING).at("address")?;
            let max_len = e.opt_tlv(INTEGER).at("maxLength")?;
            e.end().at("ROAIPAddress")?;
            list.push((address, max_len));
        }
        families.push((afi, list));
    }

    econtent::version(version, 0)?;

    let asid = econtent::as_id(asid, "asID")?;

    if families.len() != 1 && families.len() != 2 {
        return Err(rule("unexpected number of ipAddrBlocks (expected 1 or 2)"));
    }

    let (mut ipv4_seen, mut ipv6_seen) = (false, false);
    let mut ips: Vec<(Prefix, u8)> = vec![];
    for (afi, addrs) in &families {
        let width = resources::afi_parse(afi).at("addressFamily")?;
        let seen = if width == 32 { &mut ipv4_seen } else { &mut ipv6_seen };
        if std::mem::replace(seen, true) {
            return Err(rule(if width == 32 {
                "RFC 9582 section 4.3.1: IPv4 appears twice"
            } else {
                "RFC 9582 section 4.3.1: IPv6 appears twice"
            }));
        }
        if addrs.is_empty() {
            return Err(rule("RFC 9582, section 4.3.1: empty ROAIPAddressFamily"));
        }
        if ips.len() + addrs.len() >= MAX_IP_SIZE {
            return Err(rule("too many ROAIPAddress entries"));
        }
        for &(address, max_len) in addrs {
            let (net, plen) = resources::ip_addr_parse(address, width).at("address")?;
            let mut maxlen = plen as u64;
            if let Some(m) = max_len {
                maxlen = econtent::uint64(m).at("maxLength")?;
                if plen as u64 > maxlen {
                    return Err(rule("prefixlen larger than maxLength"));
                }
                if maxlen > width as u64 {
                    return Err(rule("maxLength too large"));
                }
            }
            // ip_addr_parse zeroed every bit past the prefix length, so the prefix is canonical.
            ips.push((Prefix { v6: width == 128, net, len: plen as u8 }, maxlen as u8));
        }
    }
    Ok((asid, ips))
}

#[cfg(test)]
mod tests;
