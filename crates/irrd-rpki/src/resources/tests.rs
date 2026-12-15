use super::*;

fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
    assert!(c.len() < 128);
    let mut v = vec![tag, c.len() as u8];
    v.extend_from_slice(c);
    v
}
fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}
/// BIT STRING for a prefix: `bytes` with `unused` padding bits.
fn bs(unused: u8, bytes: &[u8]) -> Vec<u8> {
    let mut c = vec![unused];
    c.extend_from_slice(bytes);
    tlv(0x03, &c)
}
fn range(min: Vec<u8>, max: Vec<u8>) -> Vec<u8> {
    seq(&[min, max])
}
fn fam(afi: &[u8], aors: &[Vec<u8>]) -> Vec<u8> {
    seq(&[tlv(0x04, afi), seq(aors)])
}
fn fam_inherit(afi: &[u8]) -> Vec<u8> {
    seq(&[tlv(0x04, afi), tlv(0x05, &[])])
}
fn ipext(fams: &[Vec<u8>]) -> Vec<u8> {
    seq(fams)
}
fn v4(a: u8, b: u8, c: u8, d: u8) -> u128 {
    u32::from_be_bytes([a, b, c, d]) as u128
}
const V4: &[u8] = &[0, 1];
const V6: &[u8] = &[0, 2];

fn int(v: u32) -> Vec<u8> {
    let mut b: Vec<u8> = v
        .to_be_bytes()
        .into_iter()
        .skip_while(|&x| x == 0)
        .collect();
    if b.is_empty() || b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    tlv(0x02, &b)
}
fn asext(ids: &[Vec<u8>]) -> Vec<u8> {
    seq(&[tlv(0xA0, &seq(ids))])
}

fn res(ip4: Vec<(u128, u128)>, ip6: Vec<(u128, u128)>, asn: Vec<(u32, u32)>) -> Resources {
    Resources {
        ip4: IpRes::Ranges(ip4),
        ip6: IpRes::Ranges(ip6),
        asn: AsRes::Ranges(asn),
    }
}

#[test]
fn ip_prefix_and_range_parse() {
    // 10.0.0.0/8 and the range 192.0.2.1 - 192.0.2.254
    let e = ipext(&[fam(
        V4,
        &[
            bs(0, &[10]),
            range(bs(0, &[192, 0, 2, 1]), bs(0, &[192, 0, 2, 254])),
        ],
    )]);
    let (a, b) = parse_ip(&e).unwrap();
    assert_eq!(
        a,
        IpRes::Ranges(vec![
            (v4(10, 0, 0, 0), v4(10, 255, 255, 255)),
            (v4(192, 0, 2, 1), v4(192, 0, 2, 254))
        ])
    );
    assert_eq!(b, IpRes::Ranges(vec![]));
}

#[test]
fn ip_prefix_with_unused_bits() {
    // bytes 10,0 with 7 unused bits = 10.0.0.0/9
    let e = ipext(&[fam(V4, &[bs(7, &[10, 0])])]);
    let (a, _) = parse_ip(&e).unwrap();
    assert_eq!(
        a,
        IpRes::Ranges(vec![(v4(10, 0, 0, 0), v4(10, 127, 255, 255))])
    );
}

#[test]
fn ip_range_max_fills_ones() {
    // max 10.0.0.0/9 contributes 10.127.255.255
    let e = ipext(&[fam(
        V4,
        &[range(bs(0, &[9, 255, 255, 255]), bs(7, &[10, 0]))],
    )]);
    let (a, _) = parse_ip(&e).unwrap();
    assert_eq!(
        a,
        IpRes::Ranges(vec![(v4(9, 255, 255, 255), v4(10, 127, 255, 255))])
    );
}

#[test]
fn ip_both_families_and_inherit() {
    let e = ipext(&[
        fam_inherit(V4),
        fam(V6, &[bs(0, &[0x20, 0x01, 0x0d, 0xb8])]),
    ]);
    let (a, b) = parse_ip(&e).unwrap();
    assert_eq!(a, IpRes::Inherit);
    let base = 0x2001_0db8u128 << 96;
    assert_eq!(b, IpRes::Ranges(vec![(base, base | (u128::MAX >> 32))]));
}

#[test]
fn ip_zero_length_prefix_is_default_route() {
    let e = ipext(&[fam(V4, &[bs(0, &[])]), fam(V6, &[bs(0, &[])])]);
    let (a, b) = parse_ip(&e).unwrap();
    assert_eq!(a, IpRes::Ranges(vec![(0, u32::MAX as u128)]));
    assert_eq!(b, IpRes::Ranges(vec![(0, u128::MAX)]));
}

#[test]
fn ip_real_ta_extension() {
    // sbgp-ipAddrBlock value of rpki.ripe.net/repository/ec334d0f3a18be0021b7b8e842287641acb1731a.cer
    // (RIPE fixture tree, "all resources" certificate): 0.0.0.0/0 and ::/0.
    let e = [
        0x30, 0x16, 0x30, 0x09, 0x04, 0x02, 0x00, 0x01, 0x30, 0x03, 0x03, 0x01, 0x00, 0x30, 0x09,
        0x04, 0x02, 0x00, 0x02, 0x30, 0x03, 0x03, 0x01, 0x00,
    ];
    let (a, b) = parse_ip(&e).unwrap();
    assert_eq!(a, IpRes::Ranges(vec![(0, u32::MAX as u128)]));
    assert_eq!(b, IpRes::Ranges(vec![(0, u128::MAX)]));
}

#[test]
fn as_real_ta_extension() {
    // sbgp-autonomousSysNum value of the same certificate: 0 - 4294967295.
    let e = [
        0x30, 0x10, 0xA0, 0x0E, 0x30, 0x0C, 0x30, 0x0A, 0x02, 0x01, 0x00, 0x02, 0x05, 0x00, 0xFF,
        0xFF, 0xFF, 0xFF,
    ];
    assert_eq!(parse_as(&e).unwrap(), AsRes::Ranges(vec![(0, u32::MAX)]));
}

#[test]
fn ip_unordered_rejected() {
    let e = ipext(&[fam(V4, &[bs(0, &[192, 168]), bs(0, &[10])])]);
    assert_eq!(parse_ip(&e).unwrap_err().0, "resources not ordered");
    // families in the wrong order (IPv6 before IPv4)
    let e = ipext(&[fam(V6, &[bs(0, &[0x20, 1])]), fam(V4, &[bs(0, &[10])])]);
    assert_eq!(parse_ip(&e).unwrap_err().0, "address families not ordered");
}

#[test]
fn ip_overlap_rejected() {
    // 10.0.0.0/8 then 10.1.0.0/16
    let e = ipext(&[fam(V4, &[bs(0, &[10]), bs(0, &[10, 1])])]);
    assert_eq!(parse_ip(&e).unwrap_err().0, "overlapping resources");
}

#[test]
fn ip_adjacent_rejected() {
    let e = ipext(&[fam(V4, &[bs(0, &[10, 0]), bs(0, &[10, 1])])]);
    assert_eq!(parse_ip(&e).unwrap_err().0, "adjacent resources not merged");
}

#[test]
fn ip_range_that_is_a_prefix_rejected() {
    // 10.0.0.0 - 10.0.0.255 is 10.0.0.0/24
    let e = ipext(&[fam(
        V4,
        &[range(bs(0, &[10, 0, 0, 0]), bs(0, &[10, 0, 0, 255]))],
    )]);
    assert_eq!(
        parse_ip(&e).unwrap_err().0,
        "range must be encoded as a prefix"
    );
}

#[test]
fn ip_range_reversed_rejected() {
    let e = ipext(&[fam(
        V4,
        &[range(bs(0, &[10, 0, 0, 9]), bs(0, &[10, 0, 0, 1]))],
    )]);
    assert_eq!(parse_ip(&e).unwrap_err().0, "IP address range reversed");
}

#[test]
fn ip_safi_rejected() {
    let e = ipext(&[fam(&[0, 1, 1], &[bs(0, &[10])])]);
    assert_eq!(parse_ip(&e).unwrap_err().0, "SAFI not allowed");
}

#[test]
fn ip_bad_afi_rejected() {
    assert_eq!(
        parse_ip(&ipext(&[fam(&[0, 3], &[bs(0, &[10])])]))
            .unwrap_err()
            .0,
        "only AFI IPv4 and IPv6 allowed"
    );
    assert_eq!(
        parse_ip(&ipext(&[fam(&[1], &[bs(0, &[10])])]))
            .unwrap_err()
            .0,
        "invalid AFI length"
    );
}

#[test]
fn ip_duplicate_family_rejected() {
    let e = ipext(&[fam(V4, &[bs(0, &[10])]), fam(V4, &[bs(0, &[11])])]);
    assert_eq!(parse_ip(&e).unwrap_err().0, "IPv4 appears twice");
    let e = ipext(&[fam(V6, &[bs(0, &[0x20, 1])]), fam(V6, &[bs(0, &[0x30, 1])])]);
    assert_eq!(parse_ip(&e).unwrap_err().0, "IPv6 appears twice");
}

#[test]
fn ip_block_count_and_empty_rejected() {
    assert_eq!(
        parse_ip(&ipext(&[])).unwrap_err().0,
        "unexpected number of ipAddrBlocks"
    );
    let three = ipext(&[
        fam(V4, &[bs(0, &[10])]),
        fam(V6, &[bs(0, &[0x20, 1])]),
        fam(V6, &[bs(0, &[0x30, 1])]),
    ]);
    assert_eq!(
        parse_ip(&three).unwrap_err().0,
        "unexpected number of ipAddrBlocks"
    );
    assert_eq!(
        parse_ip(&ipext(&[fam(V4, &[])])).unwrap_err().0,
        "empty ipAddressesOrRanges"
    );
}

#[test]
fn ip_nonzero_padding_bits_rejected_not_masked() {
    // 10.0.0.0/9 encoded with a stray bit in the padding: ip.c rejects, it does not mask.
    let e = ipext(&[fam(V4, &[bs(7, &[10, 0x01])])]);
    assert_eq!(
        parse_ip(&e).unwrap_err().0,
        "IP address unused bits not zero"
    );
}

#[test]
fn ip_address_too_long_rejected() {
    let e = ipext(&[fam(V4, &[bs(0, &[10, 0, 0, 0, 0])])]);
    assert_eq!(parse_ip(&e).unwrap_err().0, "IP address too long");
}

#[test]
fn ip_trailing_garbage_rejected() {
    let mut e = ipext(&[fam(V4, &[bs(0, &[10])])]);
    e.push(0);
    assert!(parse_ip(&e).is_err());
}

#[test]
fn as_parse_ids_and_ranges() {
    let e = asext(&[int(64496), seq(&[int(64500), int(64510)]), int(70000)]);
    assert_eq!(
        parse_as(&e).unwrap(),
        AsRes::Ranges(vec![(64496, 64496), (64500, 64510), (70000, 70000)])
    );
}

#[test]
fn as_inherit() {
    let e = seq(&[tlv(0xA0, &tlv(0x05, &[]))]);
    assert_eq!(parse_as(&e).unwrap(), AsRes::Inherit);
}

#[test]
fn as_range_inverted_rejected() {
    let e = asext(&[seq(&[int(20), int(10)])]);
    assert_eq!(parse_as(&e).unwrap_err().0, "ASRange is out of order");
}

#[test]
fn as_range_singular_rejected() {
    let e = asext(&[seq(&[int(10), int(10)])]);
    assert_eq!(parse_as(&e).unwrap_err().0, "ASRange is singular");
}

#[test]
fn as_zero_id_rejected() {
    assert_eq!(
        parse_as(&asext(&[int(0)])).unwrap_err().0,
        "AS identifier zero is reserved"
    );
}

#[test]
fn as_overlap_unordered_adjacent_rejected() {
    assert_eq!(
        parse_as(&asext(&[seq(&[int(10), int(20)]), int(15)]))
            .unwrap_err()
            .0,
        "overlapping resources"
    );
    assert_eq!(
        parse_as(&asext(&[int(20), int(10)])).unwrap_err().0,
        "resources not ordered"
    );
    assert_eq!(
        parse_as(&asext(&[int(10), int(11)])).unwrap_err().0,
        "adjacent resources not merged"
    );
}

#[test]
fn as_rdi_missing_asnum_empty_rejected() {
    let rdi = seq(&[tlv(0xA0, &seq(&[int(5)])), tlv(0xA1, &seq(&[int(5)]))]);
    assert_eq!(
        parse_as(&rdi).unwrap_err().0,
        "autonomousSysNum should not have RDI values"
    );
    assert_eq!(
        parse_as(&seq(&[])).unwrap_err().0,
        "no AS number resource set"
    );
    assert_eq!(parse_as(&asext(&[])).unwrap_err().0, "empty asIdsOrRanges");
    assert!(parse_as(&asext(&[tlv(0x02, &[0xFF])])).is_err());
}

#[test]
fn inherit_resolves_to_parent() {
    let parent = res(
        vec![(v4(10, 0, 0, 0), v4(10, 255, 255, 255))],
        vec![(0, 9)],
        vec![(1, 100)],
    );
    let child = Resources {
        ip4: IpRes::Inherit,
        ip6: IpRes::Ranges(vec![(2, 3)]),
        asn: AsRes::Inherit,
    };
    let r = child.resolve(&parent).unwrap();
    assert_eq!(r.ip4, parent.ip4);
    assert_eq!(r.ip6, IpRes::Ranges(vec![(2, 3)]));
    assert_eq!(r.asn, parent.asn);
}

#[test]
fn child_exceeding_parent_rejected() {
    let parent = res(vec![(v4(10, 0, 0, 0), v4(10, 0, 255, 255))], vec![], vec![]);
    let child = res(
        vec![(v4(10, 0, 0, 0), v4(10, 255, 255, 255))],
        vec![],
        vec![],
    );
    assert_eq!(child.resolve(&parent), Err("not contained"));
    let child = res(vec![], vec![], vec![(5, 5)]);
    assert_eq!(child.resolve(&parent), Err("not contained"));
    // a family the parent lacks entirely
    let child = res(vec![], vec![(1, 2)], vec![]);
    assert_eq!(child.resolve(&parent), Err("not contained"));
}

#[test]
fn child_spanning_two_parent_ranges_rejected() {
    let parent = res(vec![(1, 5), (7, 9)], vec![], vec![(1, 5), (7, 9)]);
    assert!(res(vec![(2, 8)], vec![], vec![]).resolve(&parent).is_err());
    assert!(res(vec![], vec![], vec![(2, 8)]).resolve(&parent).is_err());
    assert!(res(vec![(1, 1), (7, 9)], vec![], vec![])
        .resolve(&parent)
        .is_ok());
}

#[test]
fn unresolved_parent_rejected() {
    let parent = Resources {
        ip4: IpRes::Inherit,
        ip6: IpRes::Ranges(vec![]),
        asn: AsRes::Ranges(vec![]),
    };
    assert!(res(vec![], vec![], vec![]).resolve(&parent).is_err());
}

#[test]
fn covers_prefix_range_edge() {
    let base = 0x2001_0db8u128 << 96;
    let r = res(
        vec![(v4(10, 0, 0, 0), v4(10, 0, 1, 255))],
        vec![(base, base | (u128::MAX >> 32))],
        vec![],
    );
    assert!(r.covers_prefix(&Prefix::parse("10.0.1.0/24").unwrap()));
    assert!(r.covers_prefix(&Prefix::parse("10.0.0.0/23").unwrap()));
    let short = res(vec![(v4(10, 0, 0, 0), v4(10, 0, 1, 254))], vec![], vec![]);
    assert!(!short.covers_prefix(&Prefix::parse("10.0.0.0/23").unwrap()));
    assert!(!r.covers_prefix(&Prefix::parse("10.0.0.0/22").unwrap()));
    assert!(r.covers_prefix(&Prefix::parse("2001:db8:1::/48").unwrap()));
    assert!(!r.covers_prefix(&Prefix::parse("2001:db9::/32").unwrap()));
    let inh = Resources {
        ip4: IpRes::Inherit,
        ip6: IpRes::Inherit,
        asn: AsRes::Inherit,
    };
    assert!(!inh.covers_prefix(&Prefix::parse("10.0.0.0/8").unwrap()));
    assert!(!inh.covers_as(1));
}

#[test]
fn covers_as_edges() {
    let r = res(vec![], vec![], vec![(10, 20), (30, 30)]);
    assert!(r.covers_as(10) && r.covers_as(20) && r.covers_as(30));
    assert!(!r.covers_as(9) && !r.covers_as(21) && !r.covers_as(31));
}

/// A TLV with a definite length in any form (the helpers above are short-form only).
fn tlv_any(tag: u8, c: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    if c.len() < 128 {
        v.push(c.len() as u8);
    } else {
        let len: Vec<u8> = (c.len() as u32).to_be_bytes().into_iter().skip_while(|&b| b == 0).collect();
        v.push(0x80 | len.len() as u8);
        v.extend_from_slice(&len);
    }
    v.extend_from_slice(c);
    v
}

/// An IPv4 family of `n` disjoint, non-adjacent /32s (0.0.0.0, 0.0.0.2, ...).
fn big_v4_family(n: u32) -> Vec<u8> {
    let mut aors = Vec::with_capacity(n as usize * 7);
    for i in 0..n {
        aors.extend_from_slice(&[0x03, 0x05, 0x00]);
        aors.extend_from_slice(&(2 * i).to_be_bytes());
    }
    tlv_any(0x30, &[tlv(0x04, V4), tlv_any(0x30, &aors)].concat())
}

/// `cert.c` `sbgp_parse_ipaddrblk`: `num = num_ips + <entries of this family>` (an inherit counts 1), and
/// `num >= MAX_IP_SIZE` fails. So at most MAX_IP_SIZE - 1 entries over both families.
#[test]
fn ip_entry_cap_matches_cert_c() {
    let max = MAX_ENTRIES as u32;
    let only = |n| parse_ip(&tlv_any(0x30, &big_v4_family(n)));
    assert!(only(max - 1).is_ok(), "MAX_IP_SIZE - 1 entries are accepted");
    assert_eq!(only(max).err().map(|e| e.0), Some("too many IP entries"));
    // The inherit of the second family counts as one entry.
    let with_inherit = |n| parse_ip(&tlv_any(0x30, &[big_v4_family(n), fam_inherit(V6)].concat()));
    assert!(with_inherit(max - 2).is_ok());
    assert_eq!(with_inherit(max - 1).err().map(|e| e.0), Some("too many IP entries"));
    // Entries of both families add up.
    let two = |n| parse_ip(&tlv_any(0x30, &[big_v4_family(n), fam(V6, &[bs(0, &[0x20, 0x01, 0x0d, 0xb8])])].concat()));
    assert!(two(max - 2).is_ok());
    assert_eq!(two(max - 1).err().map(|e| e.0), Some("too many IP entries"));
}

/// `cert.c` `sbgp_parse_assysnum`: `num >= MAX_AS_SIZE` fails, an inherit is 1.
#[test]
fn as_entry_cap_matches_cert_c() {
    let ext = |n: u32| {
        let ids: Vec<u8> = (0..n).flat_map(|i| int(2 * i + 1)).collect();
        tlv_any(0x30, &tlv_any(0xA0, &tlv_any(0x30, &ids)))
    };
    let max = MAX_ENTRIES as u32;
    assert!(parse_as(&ext(max - 1)).is_ok(), "MAX_AS_SIZE - 1 entries are accepted");
    assert_eq!(parse_as(&ext(max)).err().map(|e| e.0), Some("too many AS number entries"));
    assert_eq!(parse_as(&seq(&[tlv(0xA0, &tlv(0x05, &[]))])).unwrap(), AsRes::Inherit);
}
