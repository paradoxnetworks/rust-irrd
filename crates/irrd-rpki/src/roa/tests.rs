use super::*;
use crate::cms::oids;
use crate::cms::tests::{enc, rebuilt, seq};

const ROA: &[u8] = include_bytes!("../../tests/data/objects/lir-ca.roa");

const IP_EXT: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 7];
const AS_EXT: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 8];

fn int(v: u64) -> Vec<u8> {
    let b = v.to_be_bytes();
    let i = b.iter().position(|&x| x != 0).unwrap_or(7);
    let mut c = b[i..].to_vec();
    if c[0] & 0x80 != 0 {
        c.insert(0, 0);
    }
    enc(0x02, &c)
}

/// `[bytes]` with `unused` trailing bits as a BIT STRING.
fn bs(unused: u8, bytes: &[u8]) -> Vec<u8> {
    let mut v = vec![unused];
    v.extend_from_slice(bytes);
    enc(0x03, &v)
}

fn addr(bits: Vec<u8>, maxlen: Option<u64>) -> Vec<u8> {
    match maxlen {
        Some(m) => seq(&[&bits, &int(m)]),
        None => seq(&[&bits]),
    }
}

fn family(afi: u16, addrs: &[Vec<u8>]) -> Vec<u8> {
    let list = enc(0x30, &addrs.concat());
    seq(&[&enc(0x04, &afi.to_be_bytes()), &list])
}

fn econtent(version: Option<u64>, asid: &[u8], families: &[Vec<u8>]) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = vec![];
    if let Some(v) = version {
        parts.push(enc(0xa0, &int(v)));
    }
    parts.push(asid.to_vec());
    parts.push(enc(0x30, &families.concat()));
    enc(0x30, &parts.concat())
}

/// 10.0.0.0/8 maxlen 24 in a well-formed ROA body.
fn v4(len_bits: &[u8], unused: u8, maxlen: Option<u64>) -> Vec<u8> {
    family(1, &[addr(bs(unused, len_bits), maxlen)])
}

fn obj(ec: &[u8]) -> Vec<u8> {
    rebuilt(ROA, Some(ec), &[])
}

fn err(ec: &[u8]) -> String {
    parse(&obj(ec)).expect_err("expected an error").to_string()
}

#[test]
fn roa_fixture_prefixes() {
    // `rpki-client -f lir-ca.roa`: asID 206238, 45.138.228.0/22 maxlen 24
    let r = parse(ROA).unwrap();
    assert_eq!(r.asid, 206238);
    let p = irrd_core::Prefix::parse("45.138.228.0/22").unwrap();
    assert_eq!(r.ips, vec![(p, 24)]);
    assert!(r.valid);
    assert_eq!(r.ee.signed_object_uri.as_deref().unwrap().rsplit('/').next().unwrap(), "B8yRPntqYPZUIAOWbomL0gXakqg.roa");
}

#[test]
fn roa_maxlen_below_prefix_rejected() {
    // 45.138.228.0/22 with maxLength 20
    let e = err(&econtent(None, &int(1), &[v4(&[45, 138, 228], 2, Some(20))]));
    assert!(e.contains("larger than maxLength"), "{e}");
}

#[test]
fn roa_maxlen_above_family_maximum_rejected() {
    let e = err(&econtent(None, &int(1), &[v4(&[45, 138, 228], 2, Some(33))]));
    assert!(e.contains("maxLength") && e.contains("too large"), "{e}");
    // exactly the maximum is fine, for both families
    let ok = parse(&obj(&econtent(None, &int(1), &[v4(&[45, 138, 228], 2, Some(32))]))).unwrap();
    assert_eq!(ok.ips[0].1, 32);
    let v6 = family(2, &[addr(bs(0, &[0x20, 0x01, 0x0d, 0xb8]), Some(128))]);
    assert_eq!(parse(&obj(&econtent(None, &int(1), std::slice::from_ref(&v6)))).unwrap().ips[0].1, 128);
    let v6 = family(2, &[addr(bs(0, &[0x20, 0x01, 0x0d, 0xb8]), Some(129))]);
    assert!(err(&econtent(None, &int(1), &[v6])).contains("too large"));
    // IPv4 limit does not apply to IPv6 and vice versa
    let v6 = family(2, &[addr(bs(0, &[0x20, 0x01, 0x0d, 0xb8]), Some(33))]);
    assert_eq!(parse(&obj(&econtent(None, &int(1), &[v6]))).unwrap().ips[0].1, 33);
}

#[test]
fn roa_default_maxlen_is_prefix_length() {
    let r = parse(&obj(&econtent(None, &int(65000), &[v4(&[45, 138, 228], 2, None)]))).unwrap();
    assert_eq!(r.ips[0].1, 22);
    // a /0 prefix is an empty BIT STRING
    let r = parse(&obj(&econtent(None, &int(65000), &[family(1, &[addr(bs(0, &[]), None)])]))).unwrap();
    assert_eq!(r.ips[0].0, irrd_core::Prefix::parse("0.0.0.0/0").unwrap());
    assert_eq!(r.ips[0].1, 0);
    assert!(!r.valid); // the EE does not cover everything
}

#[test]
fn roa_both_families_in_order_given() {
    let ec = econtent(
        None,
        &int(1),
        &[v4(&[45, 138, 228], 2, Some(24)), family(2, &[addr(bs(0, &[0x20, 0x01, 0x0d, 0xb8]), Some(48))])],
    );
    let r = parse(&obj(&ec)).unwrap();
    assert_eq!(r.ips.len(), 2);
    assert_eq!(r.ips[1], (irrd_core::Prefix::parse("2001:db8::/32").unwrap(), 48));
    // 2001:db8::/32 is not within the EE's resources
    assert!(!r.valid);
}

#[test]
fn roa_address_rules() {
    // unused bits not zero: 45.138.228.0/22 written as /22 but with a stray bit set in the last octet
    let e = err(&econtent(None, &int(1), &[v4(&[45, 138, 229], 2, None)]));
    assert!(e.contains("unused bits"), "{e}");
    // more octets than the family allows
    let e = err(&econtent(None, &int(1), &[v4(&[45, 138, 228, 0, 0], 0, None)]));
    assert!(e.contains("too long"), "{e}");
    // empty BIT STRING with unused bits
    let e = err(&econtent(None, &int(1), &[family(1, &[addr(enc(0x03, &[3]), None)])]));
    assert!(e.contains("unused"), "{e}");
}

#[test]
fn roa_family_rules() {
    let a = v4(&[45, 138, 228], 2, None);
    // none, three
    assert!(err(&econtent(None, &int(1), &[])).contains("number of ipAddrBlocks"));
    let v6 = family(2, &[addr(bs(0, &[0x20, 0x01]), None)]);
    assert!(err(&econtent(None, &int(1), &[a.clone(), v6.clone(), a.clone()])).contains("number of ipAddrBlocks"));
    // a family twice
    assert!(err(&econtent(None, &int(1), &[a.clone(), a.clone()])).contains("IPv4 appears twice"));
    assert!(err(&econtent(None, &int(1), &[v6.clone(), v6.clone()])).contains("IPv6 appears twice"));
    // empty family
    assert!(err(&econtent(None, &int(1), &[family(1, &[])])).contains("empty ROAIPAddressFamily"));
    // SAFI, other AFIs, wrong length
    let safi = seq(&[&enc(0x04, &[0, 1, 1]), &enc(0x30, &addr(bs(0, &[10]), None))]);
    assert!(err(&econtent(None, &int(1), &[safi])).contains("SAFI"));
    assert!(err(&econtent(None, &int(1), &[family(3, &[addr(bs(0, &[10]), None)])])).contains("AFI"));
    let short = seq(&[&enc(0x04, &[1]), &enc(0x30, &addr(bs(0, &[10]), None))]);
    assert!(err(&econtent(None, &int(1), &[short])).contains("AFI"));
}

#[test]
fn roa_asid_rules() {
    let a = v4(&[45, 138, 228], 2, None);
    assert!(parse(&obj(&econtent(None, &int(u32::MAX as u64), std::slice::from_ref(&a)))).is_ok());
    assert!(err(&econtent(None, &int(u32::MAX as u64 + 1), std::slice::from_ref(&a))).contains("asID"));
    assert!(err(&econtent(None, &enc(0x02, &[0xff]), std::slice::from_ref(&a))).contains("asID"));
}

#[test]
fn roa_version_rules() {
    let a = v4(&[45, 138, 228], 2, None);
    // an explicit version 0 is a non-DER DEFAULT; any other version is unknown
    assert!(err(&econtent(Some(0), &int(1), std::slice::from_ref(&a))).contains("incorrect encoding for version 0"));
    assert!(err(&econtent(Some(1), &int(1), std::slice::from_ref(&a))).contains("unexpected version"));
}

#[test]
fn roa_econtent_structure() {
    let ec = econtent(None, &int(1), &[v4(&[45, 138, 228], 2, None)]);
    let mut t = ec.clone();
    t.push(0);
    assert!(err(&t).contains("trailing garbage"), "{}", err(&t));
    assert!(err(&[0x30, 0x00]).contains("asID"));
    // maxLength that is not an INTEGER
    let bad = family(1, &[seq(&[&bs(2, &[45, 138, 228]), &enc(0x04, &[24])])]);
    assert!(err(&econtent(None, &int(1), &[bad])).contains("ROAIPAddress"));
}

#[test]
fn roa_too_many_addresses() {
    // MAX_IP_SIZE 200000: `num_ips + addrsz >= MAX_IP_SIZE` is an error
    let one = addr(bs(0, &[10, 0, 0, 0]), None);
    let many = family(1, &vec![one; 200_000]);
    assert!(err(&econtent(None, &int(1), &[many])).contains("too many ROAIPAddress"));
}

#[test]
fn roa_ee_rules() {
    // EE with an AS resource extension
    let asn = seq(&[&enc(0xa0, &seq(&[&enc(0x02, &[5])]))]);
    let e = parse(&rebuilt(ROA, None, &[(AS_EXT, Some(asn))])).unwrap_err().to_string();
    assert!(e.contains("superfluous AS Resources"), "{e}");
    // EE IP resources inherited
    let inherit = seq(&[&seq(&[&enc(0x04, &[0, 1]), &[0x05, 0x00]])]);
    let e = parse(&rebuilt(ROA, None, &[(IP_EXT, Some(inherit))])).unwrap_err().to_string();
    assert!(e.contains("inherit elements not allowed"), "{e}");
    // An EE without any IP resources is `no IP address present` in roa.c; `cert::parse_ee` already rejects a
    // certificate with neither IP nor AS resources, so only the AS case above can reach it.
    let e = parse(&rebuilt(ROA, None, &[(IP_EXT, None)])).unwrap_err().to_string();
    assert!(e.contains("without IP or AS resources"), "{e}");
}

#[test]
fn roa_uncovered_prefix_is_flagged_not_rejected() {
    // rpki-client keeps such a ROA and records `valid = 0` (valid_roa)
    let ec = econtent(None, &int(1), &[v4(&[45, 138, 232], 0, Some(24))]);
    let r = parse(&obj(&ec)).unwrap();
    assert!(!r.valid);
    assert_eq!(r.ips[0].0, irrd_core::Prefix::parse("45.138.232.0/24").unwrap());
    // inside the EE's 45.138.228.0/22
    let ec = econtent(None, &int(1), &[v4(&[45, 138, 230], 0, Some(24))]);
    assert!(parse(&obj(&ec)).unwrap().valid);
}

#[test]
fn roa_wrong_content_type_rejected() {
    let mft = include_bytes!("../../tests/data/objects/lir-ca.mft");
    assert!(parse(mft).is_err());
    let _ = oids::ROA;
}
