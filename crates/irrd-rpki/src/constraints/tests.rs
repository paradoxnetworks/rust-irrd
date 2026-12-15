use super::*;
use std::path::PathBuf;

fn tals_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/tals")
}

fn v4(a: &str, b: &str) -> (u128, u128) {
    let p = |s: &str| u32::from(s.parse::<std::net::Ipv4Addr>().unwrap()) as u128;
    (p(a), p(b))
}

fn v6(a: &str, b: &str) -> (u128, u128) {
    let p = |s: &str| u128::from(s.parse::<std::net::Ipv6Addr>().unwrap());
    (p(a), p(b))
}

/// The EE certificate of `lir-ca.roa`: 45.138.228.0/22, no AS resources.
fn roa_ee() -> Resources {
    Resources {
        ip4: IpRes::Ranges(vec![v4("45.138.228.0", "45.138.231.255")]),
        ip6: IpRes::Ranges(vec![]),
        asn: AsRes::Ranges(vec![]),
    }
}

/// The EE certificate of `lir-ca.asa`: AS 15562, no IP resources.
fn asa_ee() -> Resources {
    Resources { ip4: IpRes::Ranges(vec![]), ip6: IpRes::Ranges(vec![]), asn: AsRes::Ranges(vec![(15562, 15562)]) }
}

fn inherit() -> Resources {
    Resources { ip4: IpRes::Inherit, ip6: IpRes::Inherit, asn: AsRes::Inherit }
}

/// Outcome of running the constraints through rpki-client 9.7: `-t ripe.tal` with this ripe.constraints
/// and `-f lir-ca.roa` / `lir-ca.asa`. `Parse` means it died parsing the file.
#[derive(Debug, PartialEq)]
enum Oracle {
    Passes,
    Violates,
    Parse,
}

use Oracle::{Parse, Passes, Violates};

#[test]
fn matches_rpki_client_9_7_on_the_fixtures() {
    // Each row was run through rpki-client 9.7 (see the Task 6 report); `roa` rows use the ROA's EE
    // resources, the others the ASPA's.
    let rows: &[(bool, &str, Oracle)] = &[
        (true, "allow 10.0.0.0/8", Violates),
        (true, "deny 45.138.228.0/22", Violates),
        (true, "deny 45.138.228.0 - 45.138.228.1", Violates),
        (true, "allow 45.138.228.0/22", Passes),
        (true, "allow 45.138.228.0/23", Violates),
        (true, "allow 45.138.228.0/23\nallow 45.138.230.0/23", Passes),
        (true, "allow 45.138.228.0/24\nallow 45.138.229.0/24\nallow 45.138.230.0/23", Passes),
        // one allow list for both families: allowing only IPv6 forbids this IPv4 resource
        (true, "allow 2001:db8::/32", Violates),
        (true, "deny 2001:db8::/32", Passes),
        (true, "allow 45.138.0.0/16\ndeny 45.138.230.0/24", Violates),
        (true, "allow 45.138.228.0/22\nallow 45.138.228.0/23", Parse),
        (true, "allow 45.138.228.0/22\nallow 45.138.228.0/22", Parse),
        // inet_net_pton shorthand and masking of host bits
        (true, "allow 45.138.228/22", Passes),
        (true, "allow 45.138/16", Passes),
        (true, "allow 45.138.228.7/22", Passes),
        (true, "allow 45.138.228.0", Violates),
        (true, "allow 0x2d8ae400/22", Parse),
        (true, "allow 45.138.231.255 - 45.138.228.0", Parse),
        (true, "allow 45.138.228.0 - 45.138.231.255", Passes),
        (true, "allow 45.138.228.0 - 45.138.229.255\nallow 45.138.230.0 - 45.138.231.255", Passes),
        (true, "allow 10.0.0.0/33", Parse),
        (true, "allow 10.0.0.0/8/8", Parse),
        (true, "allow 2001:db8::/129", Parse),
        (true, "allow 2001:db8::1/64\nallow 45.138.228.0/22", Passes),
        // AS numbers
        (false, "allow 1", Violates),
        (false, "deny 15562", Violates),
        (false, "allow 15562", Passes),
        (false, "allow 15000 - 16000", Passes),
        (false, "deny 15000 - 16000", Violates),
        (false, "deny 15562 - 15563", Violates),
        (false, "deny 1 - 15561", Passes),
        (false, "deny 15563 - 20000", Passes),
        (false, "allow 15562 - 15563\nallow 1 - 15561", Passes),
        (false, "allow 15561\nallow 15562", Passes),
        (false, "allow 0x3cca", Passes),
        (false, "deny 5\ndeny 15562", Violates),
        (false, "deny 20000\ndeny 15000 - 16000", Violates),
        (false, "allow 5 - 3", Parse),
        (false, "allow 5\nallow 5", Parse),
        (false, "allow 5 - 10\nallow 8", Parse),
        (false, "allow 5 - 10 - 20", Parse),
        (false, "allow -5", Parse),
        (false, "allow 99999999999", Parse),
        // an IPv4 allow list says nothing about an EE without IP resources
        (false, "allow 1.5", Passes),
        // AS 0 and singular ranges die in sbgp_parse_assysnum, after canonisation
        (false, "deny 0", Parse),
        (false, "deny 0x0", Parse),
        (false, "deny 5 - 5", Parse),
        (false, "allow 15562 - 15562", Parse),
        (false, "deny 0 - 0", Parse),
        (false, "deny 0\ndeny 1", Passes),
        (false, "deny 5 - 5\ndeny 6", Passes),
        (false, "allow 0 - 20000", Passes),
        // keywords and layout
        (false, "allowed 5", Parse),
        (false, "allow", Parse),
        (false, "permit 5", Parse),
        (false, "  allow\t15562  # c\n# more\n\n", Passes),
    ];
    for (roa, text, want) in rows {
        let got = match Constraints::parse(&format!("{text}\n")) {
            Err(_) => Parse,
            Ok(c) => match c.permits(&if *roa { roa_ee() } else { asa_ee() }) {
                Ok(()) => Passes,
                Err(_) => Violates,
            },
        };
        assert_eq!(&got, want, "{text:?}");
    }
}

#[test]
fn diverges_from_rpki_client_by_design_fail_closed() {
    // (is ROA, constraints, rpki-client 9.7 verdict, our verdict). rpki-client's ip_addr_check_overlap skips a
    // deny entry that only touches the range at an end; we deny it (user decision, see the module comment).
    let rows: &[(bool, &str, Oracle, Oracle)] = &[
        // deny.max == cert.min
        (true, "deny 45.138.200.0 - 45.138.228.0", Passes, Violates),
        // deny.min == cert.max
        (true, "deny 45.138.231.255 - 45.138.240.0", Passes, Violates),
        (true, "deny 45.138.231.255/32", Passes, Violates),
        (true, "deny 45.138.228.0/32", Passes, Violates),
        // one past the end on either side still passes in both
        (true, "deny 45.138.227.255/32", Passes, Passes),
        (true, "deny 45.138.232.0/32", Passes, Passes),
        // the single-number case: AS 15562 equals the denied number (already denied by rpki-client)
        (false, "deny 15562", Violates, Violates),
    ];
    for (roa, text, theirs, ours) in rows {
        let c = Constraints::parse(&format!("{text}\n")).unwrap();
        let got = match c.permits(&if *roa { roa_ee() } else { asa_ee() }) {
            Ok(()) => Passes,
            Err(_) => Violates,
        };
        assert_eq!(&got, ours, "{text:?}");
        let _ = theirs; // recorded from the oracle runs
    }
}

#[test]
fn as_range_over_denied_number_is_denied() {
    // rpki-client's as_check_overlap reads `range.max` of the first entry as 0 and lets a range that
    // contains a denied single AS number through; we deny it (fail closed, deliberate divergence).
    let c = Constraints::parse("deny 64600\n").unwrap();
    let ee = |r: (u32, u32)| Resources { asn: AsRes::Ranges(vec![r]), ..asa_ee() };
    assert!(c.permits(&ee((64000, 65000))).is_err());
    assert!(c.permits(&ee((64600, 64700))).is_err());
    assert!(c.permits(&ee((64500, 64600))).is_err());
    assert!(c.permits(&ee((64600, 64600))).is_err());
    assert_eq!(c.permits(&ee((64601, 65000))), Ok(()));
    assert_eq!(c.permits(&ee((64000, 64599))), Ok(()));
    // against a denied range, inclusive at both ends
    let c = Constraints::parse("deny 64000 - 65000\n").unwrap();
    assert!(c.permits(&ee((64600, 64600))).is_err());
    assert!(c.permits(&ee((64900, 66000))).is_err());
    assert!(c.permits(&ee((60000, 64000))).is_err());
    assert!(c.permits(&ee((65000, 66000))).is_err());
    assert_eq!(c.permits(&ee((65001, 66000))), Ok(()));
    // a later entry denies too, whatever the first one is
    let c = Constraints::parse("deny 5\ndeny 64600\n").unwrap();
    assert!(c.permits(&ee((64000, 65000))).is_err());
}

#[test]
fn as_zero_and_singular_ranges_fail_to_load() {
    let e = Constraints::parse("deny 0\n").unwrap_err();
    assert!(e.reason.contains("AS identifier zero is reserved"), "{e}");
    assert!(Constraints::parse("deny 0x0\n").unwrap_err().reason.contains("zero is reserved"));
    for t in ["deny 5 - 5\n", "allow 15562 - 15562\n", "deny 0 - 0\n"] {
        let e = Constraints::parse(t).unwrap_err();
        assert!(e.reason.contains("range is singular"), "{t:?}: {e}");
    }
    // merged entries are ranges
    let c = Constraints::parse("deny 0\ndeny 1\n").unwrap();
    assert_eq!(c.deny_ases, Some(vec![(0, 1)]));
    assert_eq!(Constraints::parse("deny 5 - 5\ndeny 6\n").unwrap().deny_ases, Some(vec![(5, 6)]));
    assert_eq!(Constraints::parse("allow 0 - 20000\n").unwrap().allow_ases, Some(vec![(0, 20000)]));
    // a single number that is not zero is fine
    assert_eq!(Constraints::parse("allow 5\n").unwrap().allow_ases, Some(vec![(5, 5)]));
}

#[test]
fn permits_reports_the_violating_resource() {
    let c = Constraints::parse("allow 10.0.0.0/8\ndeny 10.1.0.0/16\nallow 64512 - 65534\ndeny 64600\n").unwrap();
    let ee = |ip: Vec<(u128, u128)>, asn: Vec<(u32, u32)>| Resources {
        ip4: IpRes::Ranges(ip),
        ip6: IpRes::Ranges(vec![]),
        asn: AsRes::Ranges(asn),
    };
    assert_eq!(c.permits(&ee(vec![v4("10.2.0.0", "10.2.255.255")], vec![(64512, 64512)])), Ok(()));
    let v = c.permits(&ee(vec![v4("10.1.0.0", "10.1.255.255")], vec![])).unwrap_err();
    assert_eq!(v, Violation::Ip { v6: false, first: v4("10.1.0.0", "10.1.0.0").0, last: v4("10.1.255.255", "10.1.255.255").0 });
    assert_eq!(v.to_string(), "10.1.0.0--10.1.255.255");
    let v = c.permits(&ee(vec![v4("11.0.0.0", "11.0.0.255")], vec![])).unwrap_err();
    assert_eq!(v.to_string(), "11.0.0.0--11.0.0.255");
    let v = c.permits(&ee(vec![], vec![(64600, 64600)])).unwrap_err();
    assert_eq!(v, Violation::As { first: 64600, last: 64600 });
    assert_eq!(v.to_string(), "AS 64600");
    let v = c.permits(&ee(vec![], vec![(100, 200)])).unwrap_err();
    assert_eq!(v.to_string(), "AS range 100--200");
    // AS numbers are checked before addresses
    let v = c.permits(&ee(vec![v4("11.0.0.0", "11.0.0.255")], vec![(1, 1)])).unwrap_err();
    assert!(matches!(v, Violation::As { .. }));
}

#[test]
fn inheriting_resources_are_not_constrained() {
    let c = Constraints::parse("allow 10.0.0.0/8\nallow 1\ndeny 10.1.0.0/16\n").unwrap();
    assert_eq!(c.permits(&inherit()), Ok(()));
    // an empty file constrains nothing
    let none = Constraints::parse("# nothing\n\n").unwrap();
    assert_eq!(none.permits(&roa_ee()), Ok(()));
    assert_eq!(none.permits(&asa_ee()), Ok(()));
    assert_eq!(none, Constraints::default());
}

#[test]
fn ipv6_entries() {
    let c = Constraints::parse("allow 2001:db8::/32\nallow 2001:db9:: - 2001:db9:ffff:ffff:ffff:ffff:ffff:ffff\ndeny 2001:db8:1::/48\n").unwrap();
    let ee = |a: &str, b: &str| Resources {
        ip4: IpRes::Ranges(vec![]),
        ip6: IpRes::Ranges(vec![v6(a, b)]),
        asn: AsRes::Ranges(vec![]),
    };
    assert_eq!(c.permits(&ee("2001:db8:2::", "2001:db8:2:ffff:ffff:ffff:ffff:ffff")), Ok(()));
    assert_eq!(c.permits(&ee("2001:db9::", "2001:db9::ffff")), Ok(()));
    assert!(c.permits(&ee("2001:db8:1::", "2001:db8:1:ffff:ffff:ffff:ffff:ffff")).is_err());
    assert!(c.permits(&ee("2001:dba::", "2001:dba::1")).is_err());
    // IPv4 is outside an allow list that has only IPv6 entries
    assert!(c.permits(&roa_ee()).is_err());
    // a /0 and a /128
    let all = Constraints::parse("allow ::/0\nallow 0.0.0.0/0\n").unwrap();
    assert_eq!(all.permits(&roa_ee()), Ok(()));
    let host = Constraints::parse("allow 2001:db8::1/128\n").unwrap();
    assert_eq!(host.permits(&Resources { ip6: IpRes::Ranges(vec![v6("2001:db8::1", "2001:db8::1")]), ..asa_ee() }), Ok(()));
    assert!(host.permits(&Resources { ip6: IpRes::Ranges(vec![v6("2001:db8::2", "2001:db8::2")]), ..asa_ee() }).is_err());
}

#[test]
fn parse_errors_name_the_line() {
    let e = Constraints::parse("allow 1\n\nbogus 2\n").unwrap_err();
    assert_eq!(e.line, 3);
    assert!(e.to_string().starts_with("line 3: "), "{e}");
    let e = Constraints::parse("allow 10.0.0.0/8\nallow 10.1.0.0/16\n").unwrap_err();
    assert!(e.reason.contains("overlaps the entry on line 1"), "{e}");
    let e = Constraints::parse("allow 1\0\n").unwrap_err();
    assert_eq!(e.line, 1);
}

#[test]
fn crlf_and_comment_layout() {
    let c = Constraints::parse("# c\r\nallow 15562 # x\r\n\r\ndeny\t1 - 5\r\n").unwrap();
    assert_eq!(c.permits(&asa_ee()), Ok(()));
    assert!(c.permits(&Resources { asn: AsRes::Ranges(vec![(3, 3)]), ..asa_ee() }).is_err());
}

#[test]
fn all_five_shipped_constraints_parse() {
    for n in ["afrinic", "apnic", "arin", "lacnic", "ripe"] {
        let text = std::fs::read_to_string(tals_dir().join(format!("{n}.constraints"))).unwrap();
        let c = Constraints::parse(&text).unwrap_or_else(|e| panic!("{n}: {e}"));
        // every file has IP and AS rules of some kind
        assert!(c.allow_ips.is_some() || c.deny_ips.is_some(), "{n}");
        assert!(c.allow_ases.is_some() || c.deny_ases.is_some(), "{n}");
    }
}

#[test]
fn shipped_constraints_decide_like_their_comments_say() {
    let load = |n: &str| Constraints::load(&tals_dir().join(format!("{n}.tal"))).unwrap().unwrap();
    let ip = |a: &str, b: &str| Resources { ip4: IpRes::Ranges(vec![v4(a, b)]), asn: AsRes::Ranges(vec![]), ..asa_ee() };
    let afrinic = load("afrinic");
    let lacnic = load("lacnic");
    // 41.0.0.0/8 is AFRINIC space (allowed there, denied for LACNIC)
    assert_eq!(afrinic.permits(&ip("41.1.0.0", "41.1.255.255")), Ok(()));
    assert!(lacnic.permits(&ip("41.1.0.0", "41.1.255.255")).is_err());
    // 45.138.228.0/22 is RIPE space: AFRINIC does not allow it, RIPE does
    assert!(afrinic.permits(&roa_ee()).is_err());
    assert_eq!(load("ripe").permits(&roa_ee()), Ok(()));
    // private space is nowhere allowed
    for n in ["afrinic", "apnic", "arin", "lacnic", "ripe"] {
        assert!(load(n).permits(&ip("10.0.0.0", "10.255.255.255")).is_err(), "{n}");
    }
    // AFRINIC's AS 36864 - 37887 are its own; 15562 is RIPE's
    let asn = |n| Resources { asn: AsRes::Ranges(vec![(n, n)]), ..asa_ee() };
    assert_eq!(afrinic.permits(&asn(36864)), Ok(()));
    assert!(afrinic.permits(&asn(15562)).is_err());
}

#[test]
fn load_finds_the_file_beside_the_tal() {
    let dir = tempfile::tempdir().unwrap();
    let tal = dir.path().join("x.tal");
    std::fs::write(&tal, "irrelevant").unwrap();
    // none: not an error
    assert_eq!(Constraints::load(&tal).unwrap(), None);
    std::fs::write(dir.path().join("x.constraints"), "allow 15562\n").unwrap();
    let c = Constraints::load(&tal).unwrap().unwrap();
    assert_eq!(c.permits(&asa_ee()), Ok(()));
    // an upper case suffix is replaced too (rtype_from_file_extension is case-insensitive)
    let upper = dir.path().join("x.TAL");
    assert!(Constraints::load(&upper).unwrap().is_some());
    // not a TAL path: nothing to load
    assert_eq!(Constraints::load(&dir.path().join("x.txt")).unwrap(), None);
    // a broken file is an error naming the file
    std::fs::write(dir.path().join("x.constraints"), "allow 1\nnope\n").unwrap();
    let e = Constraints::load(&tal).unwrap_err();
    assert_eq!(e.line, 2);
    assert!(e.reason.contains("x.constraints"), "{e}");
    std::fs::write(dir.path().join("x.constraints"), [0xff, 0xfe]).unwrap();
    assert!(Constraints::load(&tal).unwrap_err().reason.contains("UTF-8"));
}
