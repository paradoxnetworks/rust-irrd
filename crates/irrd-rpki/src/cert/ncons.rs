//! Name constraints as `X509_verify_cert` enforces them (OpenSSL 3, the oracle's libcrypto):
//! `x509_vfy.c` `check_name_constraints` and `v3_ncons.c` `NAME_CONSTRAINTS_check`,
//! `NAME_CONSTRAINTS_check_CN`, `nc_match`, `nc_minmax_valid`, `nc_dn`, `nc_dns`, `cn2dnsid`.
//!
//! rpki-client's `cert_parse_extensions` ignores a non-critical nameConstraints extension (and refuses a
//! critical one as unknown), but libcrypto still applies it during `valid_x509`. Only the name forms an
//! RPKI certificate can carry are matched: the subject (directoryName) and, for the leaf, its commonName
//! as a DNS name. The subject has no emailAddress (`x509_valid_name` admits only commonName and
//! serialNumber). A leaf with a subjectAltName under a constraint is refused (see [`check`]).

use super::{name_canon, name_rdns, oids};
use crate::der::{self, DerError, Reader};

/// GeneralName CHOICE tags (RFC 5280 4.2.1.6).
const GN_OTHER_NAME: u8 = 0xa0;
const GN_RFC822: u8 = 0x81;
const GN_DNS: u8 = 0x82;
const GN_DIR_NAME: u8 = 0xa4;
const GN_URI: u8 = 0x86;
const GN_IP: u8 = 0x87;
const GN_RID: u8 = 0x88;

/// `v3_ncons.c` `NAME_CHECK_MAX`.
const NAME_CHECK_MAX: usize = 1 << 20;

/// A decoded NameConstraints extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameConstraints {
    permitted: Vec<Subtree>,
    excluded: Vec<Subtree>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Subtree {
    base: Base,
    /// `nc_minmax_valid`: `minimum` absent or zero and `maximum` absent.
    minmax_ok: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Base {
    /// directoryName, as its canonical encoding (`X509_NAME.canon_enc`).
    Dir(Vec<u8>),
    /// dNSName octets.
    Dns(Vec<u8>),
    /// A form never compared with an RPKI certificate's names (its GeneralName tag).
    Other(u8),
}

/// libcrypto `d2i_NAME_CONSTRAINTS` of the extension value. A value libcrypto cannot decode makes the
/// certificate invalid (`ossl_x509v3_cache_extensions`). x400Address and ediPartyName are refused here
/// (stricter: their structure is not decoded).
pub(super) fn parse(value: &[u8]) -> Result<NameConstraints, DerError> {
    let mut top = Reader::new(value);
    let mut r = Reader::new(top.tlv(der::TAG_SEQUENCE)?);
    top.end()?;
    let permitted = r.opt_tlv(0xa0)?.map(subtrees).transpose()?.unwrap_or_default();
    let excluded = r.opt_tlv(0xa1)?.map(subtrees).transpose()?.unwrap_or_default();
    r.end()?;
    Ok(NameConstraints { permitted, excluded })
}

fn subtrees(c: &[u8]) -> Result<Vec<Subtree>, DerError> {
    let mut r = Reader::new(c);
    let mut out = vec![];
    while !r.is_empty() {
        let mut s = Reader::new(r.tlv(der::TAG_SEQUENCE)?);
        let (tag, v) = s.any()?;
        let base = match tag {
            GN_DIR_NAME => {
                let mut n = Reader::new(v);
                let name = n.tlv(der::TAG_SEQUENCE)?;
                n.end()?;
                Base::Dir(name_canon(name)?)
            }
            GN_DNS => Base::Dns(v.to_vec()),
            GN_RFC822 | GN_URI | GN_IP | GN_RID => Base::Other(tag),
            GN_OTHER_NAME => {
                let mut o = Reader::new(v);
                der::oid(o.tlv(der::TAG_OID)?)?;
                o.tlv(0xa0)?;
                o.end()?;
                Base::Other(tag)
            }
            _ => return Err(DerError("unsupported GeneralName form")),
        };
        // minimum [0] IMPLICIT INTEGER DEFAULT 0, maximum [1] IMPLICIT INTEGER OPTIONAL.
        let min = s.opt_tlv(0x80)?;
        let max = s.opt_tlv(0x81)?;
        s.end()?;
        if min.is_some_and(|m| m.is_empty()) || max.is_some_and(|m| m.is_empty()) {
            return Err(DerError("empty INTEGER"));
        }
        out.push(Subtree { base, minmax_ok: max.is_none() && min.is_none_or(|m| m.iter().all(|&b| b == 0)) });
    }
    Ok(out)
}

/// One name of the leaf: (`effective_type`, value as compared).
enum Name<'a> {
    Dir(&'a [u8]),
    Dns(&'a [u8]),
}

/// `check_name_constraints` for the leaf (chain index 0) against one constraint of a certificate above
/// it: `NAME_CONSTRAINTS_check`, then, as the leaf has no subjectAltName (so no DNS-ID),
/// `NAME_CONSTRAINTS_check_CN`. Errors are `X509_verify_cert_error_string`s.
///
/// Certificates higher in the chain were the leaf of their own `valid_x509` with the same ancestors, so
/// the walk only checks the leaf. Fail closed: a leaf with a subjectAltName under a constraint is refused
/// (libcrypto would match each GeneralName; RPKI certificates do not use subjectAltName).
pub fn check(leaf: &super::Cert, nc: &NameConstraints) -> Result<(), &'static str> {
    if leaf.has_san {
        return Err("subjectAltName under name constraints not supported");
    }
    let subject = {
        let mut r = Reader::new(&leaf.subject);
        r.tlv(der::TAG_SEQUENCE).map_err(|_| "unsupported or invalid name syntax")?
    };
    let rdns = name_rdns(subject).map_err(|_| "unsupported or invalid name syntax")?;
    let name_count: usize = rdns.iter().map(Vec::len).sum();
    let constraint_count = nc.permitted.len() + nc.excluded.len();
    if name_count > 0 && constraint_count > NAME_CHECK_MAX / name_count {
        return Err("unspecified certificate verification error");
    }
    if name_count > 0 {
        let canon = name_canon(subject).map_err(|_| "unsupported or invalid name syntax")?;
        nc_match(&Name::Dir(&canon), nc)?;
    }
    // NAME_CONSTRAINTS_check_CN.
    for (t, _, v) in rdns.iter().flatten() {
        if !t.is(oids::COMMON_NAME) {
            continue;
        }
        // x509_valid_name admits only PrintableString octets in the commonName, so its UTF-8 form
        // (ASN1_STRING_to_UTF8) is the octets themselves.
        if let Some(id) = cn2dnsid(v)? {
            nc_match(&Name::Dns(id), nc)?;
        }
    }
    Ok(())
}

/// `v3_ncons.c` `nc_match`.
fn nc_match(name: &Name<'_>, nc: &NameConstraints) -> Result<(), &'static str> {
    let same_type = |b: &Base| matches!((name, b), (Name::Dir(_), Base::Dir(_)) | (Name::Dns(_), Base::Dns(_)));
    let mut matched = 0;
    for s in nc.permitted.iter().filter(|s| same_type(&s.base)) {
        if !s.minmax_ok {
            return Err("name constraints minimum and maximum not supported");
        }
        if matched == 2 {
            continue;
        }
        matched = if nc_match_single(name, &s.base) { 2 } else { 1 };
    }
    if matched == 1 {
        return Err("permitted subtree violation");
    }
    for s in nc.excluded.iter().filter(|s| same_type(&s.base)) {
        if !s.minmax_ok {
            return Err("name constraints minimum and maximum not supported");
        }
        if nc_match_single(name, &s.base) {
            return Err("excluded subtree violation");
        }
    }
    Ok(())
}

/// `nc_match_single`: `nc_dn` / `nc_dns`; true when the name is within the subtree.
fn nc_match_single(name: &Name<'_>, base: &Base) -> bool {
    match (name, base) {
        // nc_dn: the subtree's canonical encoding is a prefix of the name's.
        (Name::Dir(n), Base::Dir(b)) => n.starts_with(b),
        (Name::Dns(d), Base::Dns(b)) => nc_dns(d, b),
        _ => false,
    }
}

/// `v3_ncons.c` `nc_dns`.
fn nc_dns(dns: &[u8], base: &[u8]) -> bool {
    if base.is_empty() {
        return true;
    }
    if dns.len() < base.len() {
        return false;
    }
    let tail = &dns[dns.len() - base.len()..];
    if dns.len() > base.len() && base[0] != b'.' && dns[dns.len() - base.len() - 1] != b'.' {
        return false;
    }
    tail.eq_ignore_ascii_case(base)
}

/// `v3_ncons.c` `cn2dnsid`: the commonName as a DNS-ID if it looks like a hostname of two or more labels.
fn cn2dnsid(cn: &[u8]) -> Result<Option<&[u8]>, &'static str> {
    let mut v = cn;
    while let [rest @ .., 0] = v {
        v = rest;
    }
    if v.contains(&0) {
        return Err("unsupported or invalid name syntax");
    }
    let mut isdnsname = false;
    for (i, &c) in v.iter().enumerate() {
        if c.is_ascii_alphanumeric() || c == b'_' {
            continue;
        }
        if i > 0 && i + 1 < v.len() {
            if c == b'-' {
                continue;
            }
            if c == b'.' && v[i + 1] != b'.' && v[i - 1] != b'-' && v[i + 1] != b'-' {
                isdnsname = true;
                continue;
            }
        }
        isdnsname = false;
        break;
    }
    Ok(isdnsname.then_some(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_matching_as_openssl() {
        assert!(nc_dns(b"a.example.net", b"example.net"));
        assert!(nc_dns(b"EXAMPLE.net", b"example.NET"));
        assert!(!nc_dns(b"badexample.net", b"example.net"));
        assert!(nc_dns(b"a.example.net", b".example.net"));
        assert!(nc_dns(b"anything", b""));
        assert!(!nc_dns(b"net", b"example.net"));
    }

    #[test]
    fn cn_as_dns_id() {
        assert_eq!(cn2dnsid(b"rpki.example.net"), Ok(Some(&b"rpki.example.net"[..])));
        assert_eq!(cn2dnsid(b"host.example\0"), Ok(Some(&b"host.example"[..])));
        // One label, hex SKIs and odd punctuation are not DNS names.
        assert_eq!(cn2dnsid(b"A1B2C3"), Ok(None));
        assert_eq!(cn2dnsid(b"a..b"), Ok(None));
        assert_eq!(cn2dnsid(b"a.-b"), Ok(None));
        assert_eq!(cn2dnsid(b".a.b"), Ok(None));
        assert_eq!(cn2dnsid(b"a b.c"), Ok(None));
        assert_eq!(cn2dnsid(b"a\0b.c"), Err("unsupported or invalid name syntax"));
    }

    fn nc(permitted: Vec<Subtree>, excluded: Vec<Subtree>) -> NameConstraints {
        NameConstraints { permitted, excluded }
    }

    fn dns(b: &str) -> Subtree {
        Subtree { base: Base::Dns(b.as_bytes().to_vec()), minmax_ok: true }
    }

    #[test]
    fn permitted_then_excluded() {
        let n = Name::Dns(b"a.example.net");
        assert_eq!(nc_match(&n, &nc(vec![dns("example.net")], vec![])), Ok(()));
        assert_eq!(nc_match(&n, &nc(vec![dns("other.net")], vec![])), Err("permitted subtree violation"));
        assert_eq!(nc_match(&n, &nc(vec![dns("other.net"), dns("example.net")], vec![])), Ok(()));
        assert_eq!(nc_match(&n, &nc(vec![], vec![dns("example.net")])), Err("excluded subtree violation"));
        // Subtrees of another type do not apply.
        let dir = Subtree { base: Base::Dir(vec![1]), minmax_ok: false };
        assert_eq!(nc_match(&n, &nc(vec![dir.clone()], vec![dir])), Ok(()));
        let bad = Subtree { base: Base::Dns(vec![]), minmax_ok: false };
        assert_eq!(nc_match(&n, &nc(vec![bad], vec![])), Err("name constraints minimum and maximum not supported"));
    }

    #[test]
    fn parse_forms() {
        // excludedSubtrees { dNSName "x", directoryName CN=b with minimum 0 } .
        let name = [0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 4, 3, 0x13, 0x01, b'b'];
        let mut dir = vec![0xa4, name.len() as u8];
        dir.extend_from_slice(&name);
        let mut st2 = vec![0x30, (dir.len() + 3) as u8];
        st2.extend_from_slice(&dir);
        st2.extend_from_slice(&[0x80, 0x01, 0x00]);
        let st1 = [0x30, 0x03, 0x82, 0x01, b'x'];
        let mut ex = vec![0xa1, (st1.len() + st2.len()) as u8];
        ex.extend_from_slice(&st1);
        ex.extend_from_slice(&st2);
        let mut v = vec![0x30, ex.len() as u8];
        v.extend_from_slice(&ex);
        let p = parse(&v).unwrap();
        assert!(p.permitted.is_empty());
        assert_eq!(p.excluded[0], dns("x"));
        assert!(matches!(&p.excluded[1], Subtree { base: Base::Dir(_), minmax_ok: true }));
        // x400Address is not decoded: refused.
        assert!(parse(&[0x30, 0x06, 0xa1, 0x04, 0x30, 0x02, 0xa3, 0x00]).is_err());
        // maximum present: decodes, but nc_minmax_valid fails when compared.
        let p = parse(&[0x30, 0x0a, 0xa0, 0x08, 0x30, 0x06, 0x82, 0x01, b'x', 0x81, 0x01, 0x05]).unwrap();
        assert!(!p.permitted[0].minmax_ok);
    }
}
