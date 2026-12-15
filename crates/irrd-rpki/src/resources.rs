//! RFC 3779 IP address and AS number resources (RFC 6487 sections 4.8.10 and 4.8.11).
//!
//! Port of rpki-client 9.7 `ip.c`, `as.c`, `cert.c` (`sbgp_parse_ipaddrblk`, `sbgp_parse_assysnum`)
//! and `validate.c` (`valid_cert`, `valid_ip`, `valid_as`).
//!
//! Canonical form: rpki-client delegates ordering, adjacency and "range that should be a prefix" checks
//! to LibreSSL's `X509v3_addr_is_canonical` / `X509v3_asid_is_canonical`, run from `X509_verify_cert`
//! (`validate.c` `valid_x509`); its own parse-time overlap check (`ip_addr_check_overlap`,
//! `as_check_overlap`) is weaker. The data is parsed here in one place, so the canonical checks live in
//! the parser: a resource set that is not canonical never leaves this module. A family absent from the
//! extension is `Ranges(vec![])`, which is distinct from `Inherit`.

use crate::der::{self, DerError, Reader};
use irrd_core::Prefix;

/// `extern.h` `MAX_IP_SIZE` and `MAX_AS_SIZE`.
const MAX_ENTRIES: usize = 200_000;

const SEQUENCE: u8 = 0x30;
const OCTET_STRING: u8 = 0x04;
const BIT_STRING: u8 = 0x03;
const INTEGER: u8 = 0x02;
const NULL: u8 = 0x05;

/// IP resources of one address family. IPv4 values live in the low 32 bits. Ranges are inclusive
/// `(min, max)`, sorted, non-overlapping and non-adjacent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpRes {
    Inherit,
    Ranges(Vec<(u128, u128)>),
}

/// AS resources: inclusive `(min, max)`, sorted, non-overlapping and non-adjacent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AsRes {
    Inherit,
    Ranges(Vec<(u32, u32)>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resources {
    pub ip4: IpRes,
    pub ip6: IpRes,
    pub asn: AsRes,
}

/// `ip.c` `ip_addr_parse` (RFC 3779 2.2.3.8): decode an address BIT STRING into a left-aligned value
/// of `width` bits plus the prefix length.
///
/// rpki-client does NOT mask padding bits: it rejects a BIT STRING whose unused bits are not zero
/// ("unused bits must be set to zero"). We match that.
pub(crate) fn ip_addr_parse(c: &[u8], width: u32) -> Result<(u128, u32), DerError> {
    let (unused, data) = der::bit_string(c)?;
    // ip.c: length == 0 && unused != 0 is also rejected by der::bit_string.
    if let Some(&last) = data.last() {
        if last & (((1u16 << unused) - 1) as u8) != 0 {
            return Err(DerError("IP address unused bits not zero"));
        }
    }
    // ip.c: "IP address too long".
    if data.len() > (width / 8) as usize {
        return Err(DerError("IP address too long"));
    }
    let mut a = [0u8; 16];
    a[..data.len()].copy_from_slice(data);
    let v = u128::from_be_bytes(a) >> (128 - width);
    Ok((v, data.len() as u32 * 8 - unused as u32))
}

/// Host bits of a `plen`-bit prefix in a `width`-bit address (`ip_cert_compose_ranges`).
fn host_mask(width: u32, plen: u32) -> u128 {
    match width - plen {
        0 => 0,
        n => u128::MAX >> (128 - n),
    }
}

/// `ip.c` `ip_addr_afi_parse`: only IPv4 (1) and IPv6 (2); a three-byte AFI carries a SAFI.
/// Returns the address width in bits.
pub(crate) fn afi_parse(c: &[u8]) -> Result<u32, DerError> {
    match c.len() {
        3 => Err(DerError("SAFI not allowed")),
        2 => match u16::from_be_bytes([c[0], c[1]]) {
            1 => Ok(32),
            2 => Ok(128),
            _ => Err(DerError("only AFI IPv4 and IPv6 allowed")),
        },
        _ => Err(DerError("invalid AFI length")),
    }
}

/// Canonical-order check of the next entry against the previous one (LibreSSL
/// `X509v3_addr_is_canonical` / `X509v3_asid_is_canonical`, plus `ip_addr_check_overlap` and
/// `as_check_overlap`): entries must be sorted, disjoint and not adjacent.
fn check_order<T: Ord + Copy + Into<u128>>(prev: Option<(T, T)>, min: T) -> Result<(), DerError> {
    if let Some((pmin, pmax)) = prev {
        if min < pmin {
            return Err(DerError("resources not ordered"));
        }
        if min <= pmax {
            return Err(DerError("overlapping resources"));
        }
        if min.into() == pmax.into() + 1 {
            return Err(DerError("adjacent resources not merged"));
        }
    }
    Ok(())
}

/// One more IP entry (an address, a range, or a family's inherit). `cert.c` `sbgp_parse_ipaddrblk` fails
/// when `num_ips + <this family's entries> >= MAX_IP_SIZE`, i.e. when the running total over both families
/// reaches `MAX_IP_SIZE`: at most `MAX_IP_SIZE - 1` entries. cert.c checks a family's count before parsing
/// its entries; counting each entry as it is parsed rejects exactly the same extensions.
fn count_ip_entry(budget: &mut usize) -> Result<(), DerError> {
    *budget += 1;
    if *budget >= MAX_ENTRIES {
        return Err(DerError("too many IP entries"));
    }
    Ok(())
}

/// `cert.c` `sbgp_addr` / `sbgp_addr_range` for one family's addressesOrRanges list.
fn parse_addresses_or_ranges(
    list: &[u8],
    width: u32,
    budget: &mut usize,
) -> Result<Vec<(u128, u128)>, DerError> {
    let mut r = Reader::new(list);
    let mut out: Vec<(u128, u128)> = Vec::new();
    while !r.is_empty() {
        count_ip_entry(budget)?;
        let (tag, c) = r.any()?;
        let (min, max, is_range) = match tag {
            BIT_STRING => {
                // sbgp_addr: addressPrefix; ip_cert_compose_ranges CERT_IP_ADDR.
                let (v, plen) = ip_addr_parse(c, width)?;
                (v, v | host_mask(width, plen), false)
            }
            SEQUENCE => {
                // sbgp_addr_range; ip_cert_compose_ranges CERT_IP_RANGE: min fills with 0, max with 1.
                let mut rr = Reader::new(c);
                let (lo, _) = ip_addr_parse(rr.tlv(BIT_STRING)?, width)?;
                let (hi, hplen) = ip_addr_parse(rr.tlv(BIT_STRING)?, width)?;
                rr.end()?;
                (lo, hi | host_mask(width, hplen), true)
            }
            // cert.c: "IPAddressOrRange: unknown type".
            _ => return Err(DerError("unknown IPAddressOrRange type")),
        };
        // ip_cert_compose_ranges returns 0 -> "IP address range reversed".
        if min > max {
            return Err(DerError("IP address range reversed"));
        }
        // RFC 3779 2.2.3.7 (LibreSSL X509v3_addr_is_canonical, range_should_be_prefix): a range that
        // spans an aligned power-of-two block must be encoded as a prefix.
        if is_range {
            let d = max - min;
            if d & d.wrapping_add(1) == 0 && min & d == 0 {
                return Err(DerError("range must be encoded as a prefix"));
            }
        }
        check_order(out.last().copied(), min)?;
        out.push((min, max));
    }
    if out.is_empty() {
        // cert.c: "empty ipAddressesOrRanges".
        return Err(DerError("empty ipAddressesOrRanges"));
    }
    Ok(out)
}

/// Parse the `sbgp-ipAddrBlock` extension value (RFC 3779 2.2.3; `cert.c` `sbgp_parse_ipaddrblk`).
/// Returns `(ipv4, ipv6)`; a family absent from the extension is `Ranges(vec![])`.
pub fn parse_ip(ext: &[u8]) -> Result<(IpRes, IpRes), DerError> {
    let mut top = Reader::new(ext);
    let blocks = top.tlv(SEQUENCE)?;
    top.end()?;
    let mut r = Reader::new(blocks);
    let mut v4: Option<IpRes> = None;
    let mut v6: Option<IpRes> = None;
    let mut count = 0;
    let mut budget = 0usize;
    while !r.is_empty() {
        // cert.c: "unexpected number of ipAddrBlocks (got N, expected 1 or 2)".
        count += 1;
        if count > 2 {
            return Err(DerError("unexpected number of ipAddrBlocks"));
        }
        let mut fam = Reader::new(r.tlv(SEQUENCE)?);
        let width = afi_parse(fam.tlv(OCTET_STRING)?)?;
        // cert.c: "IPv4 appears twice" / "IPv6 appears twice"; the canonical order is IPv4 first.
        match width {
            32 if v4.is_some() => return Err(DerError("IPv4 appears twice")),
            128 if v6.is_some() => return Err(DerError("IPv6 appears twice")),
            32 if v6.is_some() => return Err(DerError("address families not ordered")),
            _ => {}
        }
        let (tag, c) = fam.any()?;
        fam.end()?;
        let res = match tag {
            NULL => {
                if !c.is_empty() {
                    return Err(DerError("inherit NULL not empty"));
                }
                // cert.c counts an inherit as one entry towards MAX_IP_SIZE (`num = num_ips + 1`).
                count_ip_entry(&mut budget)?;
                IpRes::Inherit
            }
            SEQUENCE => IpRes::Ranges(parse_addresses_or_ranges(c, width, &mut budget)?),
            // cert.c: "IPAddressChoice: unknown type".
            _ => return Err(DerError("unknown IPAddressChoice type")),
        };
        if width == 32 {
            v4 = Some(res);
        } else {
            v6 = Some(res);
        }
    }
    if count == 0 {
        return Err(DerError("unexpected number of ipAddrBlocks"));
    }
    Ok((
        v4.unwrap_or(IpRes::Ranges(vec![])),
        v6.unwrap_or(IpRes::Ranges(vec![])),
    ))
}

/// Parse the `sbgp-autonomousSysNum` extension value (RFC 3779 3.2.3; `cert.c` `sbgp_parse_assysnum`).
pub fn parse_as(ext: &[u8]) -> Result<AsRes, DerError> {
    let mut top = Reader::new(ext);
    let body = top.tlv(SEQUENCE)?;
    top.end()?;
    let mut r = Reader::new(body);
    let asnum = r.opt_tlv(0xA0)?;
    let rdi = r.opt_tlv(0xA1)?;
    r.end()?;
    // cert.c: "should not have RDI values", "no AS number resource set".
    if rdi.is_some() {
        return Err(DerError("autonomousSysNum should not have RDI values"));
    }
    let asnum = asnum.ok_or(DerError("no AS number resource set"))?;
    let mut r = Reader::new(asnum);
    let (tag, c) = r.any()?;
    r.end()?;
    match tag {
        NULL => {
            if !c.is_empty() {
                return Err(DerError("inherit NULL not empty"));
            }
            Ok(AsRes::Inherit)
        }
        SEQUENCE => {
            let mut r = Reader::new(c);
            let mut out: Vec<(u32, u32)> = Vec::new();
            while !r.is_empty() {
                // cert.c: `num >= MAX_AS_SIZE` with `num` the number of entries: at most MAX_AS_SIZE - 1. An
                // inherit is `num = 1`, never over.
                if out.len() + 1 >= MAX_ENTRIES {
                    return Err(DerError("too many AS number entries"));
                }
                let (tag, c) = r.any()?;
                let (min, max) = match tag {
                    INTEGER => {
                        // sbgp_as_id; as.c as_id_parse (uint32 only).
                        let id = der::uint_u32(c)?;
                        if id == 0 {
                            return Err(DerError("AS identifier zero is reserved"));
                        }
                        (id, id)
                    }
                    SEQUENCE => {
                        // sbgp_as_range.
                        let mut rr = Reader::new(c);
                        let min = der::uint_u32(rr.tlv(INTEGER)?)?;
                        let max = der::uint_u32(rr.tlv(INTEGER)?)?;
                        rr.end()?;
                        if min == max {
                            return Err(DerError("ASRange is singular"));
                        }
                        if max < min {
                            return Err(DerError("ASRange is out of order"));
                        }
                        (min, max)
                    }
                    // cert.c: "ASIdOrRange: unknown type".
                    _ => return Err(DerError("unknown ASIdOrRange type")),
                };
                // as.c as_check_overlap, plus LibreSSL canonical order and adjacency.
                check_order(out.last().copied(), min)?;
                out.push((min, max));
            }
            if out.is_empty() {
                // cert.c: "empty asIdsOrRanges".
                return Err(DerError("empty asIdsOrRanges"));
            }
            Ok(AsRes::Ranges(out))
        }
        // cert.c: "ASIdentifierChoice: unknown type".
        _ => Err(DerError("unknown ASIdentifierChoice type")),
    }
}

/// Is the closed range `lo..=hi` inside one range of the sorted, non-adjacent `parent`?
/// (`ip.c` `ip_addr_check_covered`, `as.c` `as_check_covered`.) A range spanning two parent ranges
/// is not covered, which is correct because canonical parent ranges are never adjacent.
fn covered<T: Ord + Copy>(parent: &[(T, T)], lo: T, hi: T) -> bool {
    let i = parent.partition_point(|p| p.0 <= lo);
    i > 0 && parent[i - 1].1 >= hi
}

fn all_covered<T: Ord + Copy>(child: &[(T, T)], parent: &[(T, T)]) -> bool {
    child.iter().all(|&(lo, hi)| covered(parent, lo, hi))
}

fn resolve_ip(child: &IpRes, parent: &IpRes) -> Result<IpRes, &'static str> {
    match (child, parent) {
        (_, IpRes::Inherit) => Err("parent resources not resolved"),
        (IpRes::Inherit, p) => Ok(p.clone()),
        (IpRes::Ranges(c), IpRes::Ranges(p)) => {
            if all_covered(c, p) {
                Ok(child.clone())
            } else {
                Err("not contained")
            }
        }
    }
}

impl Resources {
    /// Replace inheritance by the parent's resources and require everything else to be contained in
    /// them (`validate.c` `valid_cert`, "RFC 6487: uncovered resource"; `valid_ip` / `valid_as` walk up
    /// through inheriting issuers, which a resolved `parent` makes unnecessary). `parent` must itself
    /// be resolved (no `Inherit`); the validation walk resolves top-down.
    pub fn resolve(&self, parent: &Resources) -> Result<Resources, &'static str> {
        let asn = match (&self.asn, &parent.asn) {
            (_, AsRes::Inherit) => return Err("parent resources not resolved"),
            (AsRes::Inherit, p) => p.clone(),
            (AsRes::Ranges(c), AsRes::Ranges(p)) => {
                if !all_covered(c, p) {
                    return Err("not contained");
                }
                self.asn.clone()
            }
        };
        Ok(Resources {
            ip4: resolve_ip(&self.ip4, &parent.ip4)?,
            ip6: resolve_ip(&self.ip6, &parent.ip6)?,
            asn,
        })
    }

    /// Does the (resolved) IP set contain the whole prefix? `Inherit` covers nothing.
    pub fn covers_prefix(&self, p: &Prefix) -> bool {
        match if p.v6 { &self.ip6 } else { &self.ip4 } {
            IpRes::Inherit => false,
            IpRes::Ranges(r) => {
                let range = p.range();
                covered(r, range.first, range.last)
            }
        }
    }

    /// Does the (resolved) AS set contain `a`? `Inherit` covers nothing.
    pub fn covers_as(&self, a: u32) -> bool {
        match &self.asn {
            AsRes::Inherit => false,
            AsRes::Ranges(r) => covered(r, a, a),
        }
    }
}

#[cfg(test)]
mod tests;
