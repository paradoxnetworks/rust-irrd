use super::*;

fn p(s: &str) -> Prefix {
    Prefix::parse(s).unwrap()
}

#[test]
fn matches_bgpq4_on_known_cases() {
    // `bgpq4 -4 -A -b -m 24 -R 24 10.0.0.0/24 10.0.1.0/24 10.0.2.0/23 192.0.2.0/24`
    let v4 = ["10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/23", "192.0.2.0/24"].map(p);
    assert_eq!(
        generate(v4, false, Format::Bird, 24, Some(24), true, "NN").unwrap(),
        "NN = [\n    10.0.0.0/23{24,24},\n    10.0.2.0/23{23,24},\n    192.0.2.0/24\n];\n"
    );
    // `bgpq4 -6 -A -j 2001:db8::/48 2001:db8:1::/48`
    let v6 = ["2001:db8::/48", "2001:db8:1::/48"].map(p);
    assert_eq!(
        generate(v6, true, Format::Json, 128, None, true, "NN").unwrap(),
        "{ \"NN\": [\n    { \"prefix\": \"2001:db8::\\/47\", \"exact\": false,\n      \"greater-equal\": 48, \"less-equal\": 48 }\n] }\n"
    );
    // Longer than -m: left out, as bgpq4 skips them during expansion.
    assert_eq!(generate([p("192.0.2.0/25")], false, Format::Cisco, 24, None, true, "NN").unwrap(), "no ip prefix-list NN\n! generated prefix-list NN is empty\nip prefix-list NN deny 0.0.0.0/0\n");
    assert!(generate([p("2001:db8::/32")], true, Format::CiscoExtAcl, 48, None, true, "NN").is_err());
}

#[test]
fn ipv6_text_as_glibc() {
    let t = |s: &str| P::from_prefix(&p(s)).addr_text();
    assert_eq!(t("::/0"), "::");
    assert_eq!(t("::ffff:1.2.3.0/120"), "::ffff:1.2.3.0");
    assert_eq!(t("::1.2.3.0/120"), "::1.2.3.0");
    assert_eq!(t("2001:db8::/32"), "2001:db8::");
}

/// A tiny deterministic generator: no dependency, reproducible failures.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 33
    }
}

fn random_set(rng: &mut Lcg, v6: bool, maxlen: u8) -> Vec<Prefix> {
    let n = 1 + rng.next() % 40;
    (0..n)
        .map(|_| {
            if v6 {
                // Clustered inside 2001:db8::/36 so neighbours aggregate.
                let len = 36 + (rng.next() % (maxlen as u64 - 35)) as u8;
                let net = (0x2001_0db8u128 << 96) | ((rng.next() as u128 & 0xfff) << 80);
                Prefix { v6: true, net: net & !(u128::MAX >> len), len }
            } else {
                let len = 16 + (rng.next() % (maxlen as u64 - 15)) as u8;
                let net = (10u128 << 24) | ((rng.next() as u128 & 0xff) << 16) | ((rng.next() as u128 & 0x0f) << 8);
                let mask = ((u32::MAX as u128) << (32 - len)) & u32::MAX as u128;
                Prefix { v6: false, net: net & mask, len }
            }
        })
        .collect()
}

/// bgpq4 connects to its whois server even when every prefix is on the command line, and asks it for
/// the source list. This stub answers that handshake (`!!`, `!n`, `!s-lc`, the `!a` probe) and nothing
/// else, so the comparisons don't depend on a whois server running on the test machine.
fn whois_stub() -> String {
    static ADDR: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ADDR.get_or_init(|| {
        use std::io::{BufRead, BufReader, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("127.0.0.1:{}", l.local_addr().unwrap().port());
        std::thread::spawn(move || {
            for conn in l.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut w = conn.try_clone().unwrap();
                    for line in BufReader::new(conn).lines().map_while(Result::ok) {
                        let reply: &[u8] = match line.trim() {
                            "!!" => continue,
                            "!q" => return,
                            "!s-lc" => b"A5\nTEST\nC\n",
                            "!a" => b"F Missing required set name for A query\n",
                            l if l.starts_with("!n") || l.starts_with("!s") => b"C\n",
                            _ => b"D\n",
                        };
                        if w.write_all(reply).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        addr
    })
    .clone()
}

fn bgpq4(args: &[String]) -> Option<String> {
    let out = std::process::Command::new("bgpq4").args(args).output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Against the real bgpq4, when installed: every format, both families, with and without -R and -A.
#[test]
fn byte_identical_to_bgpq4() {
    if bgpq4(&["-v".into()]).is_none() {
        eprintln!("bgpq4 not installed: skipping the comparison with it");
        return;
    }
    let formats: &[(Format, &[&str])] = &[
        (Format::Cisco, &[]),
        (Format::Arista, &["-e"]),
        (Format::JuniperRouteFilter, &["-J", "-E"]),
        (Format::Bird, &["-b"]),
        (Format::RouterOs6, &["-K"]),
        (Format::RouterOs7, &["-K7"]),
        (Format::IosXr, &["-X"]),
        (Format::CiscoExtAcl, &["-E"]),
        (Format::Json, &["-j"]),
        (Format::JuniperPrefixList, &["-J"]),
        (Format::JuniperRouteFilterList, &["-J", "-z"]),
        (Format::Nokia, &["-N"]),
        (Format::NokiaMd, &["-n"]),
        (Format::NokiaSrl, &["-n2"]),
        (Format::Huawei, &["-U"]),
        (Format::HuaweiXpl, &["-u"]),
        (Format::OpenBgpd, &["-B"]),
        (Format::OpenBgpdPrefixSet, &["-B", "-E"]),
    ];
    let mut rng = Lcg(52025);
    let mut compared = 0;
    for round in 0..60 {
        let v6 = round % 2 == 1;
        let maxlen: u8 = if v6 { 48 } else { 24 };
        let set = random_set(&mut rng, v6, maxlen);
        for &(format, flags) in formats {
            if format == Format::CiscoExtAcl && v6 {
                continue;
            }
            for (aggregate, refine) in [(true, true), (true, false), (false, false), (false, true)] {
                if format == Format::JuniperPrefixList && (aggregate || refine) {
                    // bgpq4 refuses both; checked in juniper_prefix_list_refusals.
                    continue;
                }
                if format == Format::JuniperRouteFilter && !aggregate && !refine {
                    // Covered by the other three; skipping keeps the run short.
                    continue;
                }
                let mut args: Vec<String> = vec!["-h".into(), whois_stub(), if v6 { "-6" } else { "-4" }.into()];
                if aggregate {
                    args.push("-A".into());
                }
                args.extend(flags.iter().map(|s| s.to_string()));
                args.extend(["-m".into(), maxlen.to_string()]);
                if refine {
                    args.extend(["-R".into(), maxlen.to_string()]);
                }
                args.extend(set.iter().map(|p| p.to_string()));
                let want = bgpq4(&args).unwrap();
                let got = generate(set.iter().copied(), v6, format, maxlen as u32, refine.then_some(maxlen as u32), aggregate, "NN").unwrap();
                assert_eq!(got, want, "round {round}, {format:?}, aggregate {aggregate}, refine {refine}\nbgpq4 {}", args.join(" "));
                compared += 1;
            }
        }
    }
    eprintln!("{compared} prefix-list comparisons with bgpq4");
    assert!(compared > 1000, "{compared} comparisons");
}

/// The empty list and a named list, which some printers treat specially (OpenBGPD quotes any name but NN).
#[test]
fn empty_and_named_lists_match_bgpq4() {
    if bgpq4(&["-v".into()]).is_none() {
        return;
    }
    let all: &[(Format, &[&str])] = &[
        (Format::Cisco, &[]),
        (Format::Arista, &["-e"]),
        (Format::JuniperRouteFilter, &["-J", "-E"]),
        (Format::Bird, &["-b"]),
        (Format::RouterOs6, &["-K"]),
        (Format::RouterOs7, &["-K7"]),
        (Format::IosXr, &["-X"]),
        (Format::Json, &["-j"]),
        (Format::JuniperPrefixList, &["-J"]),
        (Format::JuniperRouteFilterList, &["-J", "-z"]),
        (Format::Nokia, &["-N"]),
        (Format::NokiaMd, &["-n"]),
        (Format::NokiaSrl, &["-n2"]),
        (Format::Huawei, &["-U"]),
        (Format::HuaweiXpl, &["-u"]),
        (Format::OpenBgpd, &["-B"]),
        (Format::OpenBgpdPrefixSet, &["-B", "-E"]),
    ];
    for &(format, flags) in all {
        for v6 in [false, true] {
            for name in ["NN", "PL-TEST"] {
                // bgpq4 drops a private AS: the empty list.
                for (objects, label) in [(vec!["AS64512".to_string()], "empty"), (vec![if v6 { "2001:db8::/48" } else { "192.0.2.0/24" }.to_string()], "one")] {
                    let mut args: Vec<String> = vec!["-h".into(), whois_stub(), if v6 { "-6" } else { "-4" }.into(), "-l".into(), name.into()];
                    args.extend(flags.iter().map(|s| s.to_string()));
                    args.extend(objects.iter().cloned());
                    let set: Vec<Prefix> = objects.iter().filter_map(|s| Prefix::parse(s)).collect();
                    let want = bgpq4(&args).unwrap();
                    let got = generate(set, v6, format, if v6 { 128 } else { 32 }, None, false, name).unwrap();
                    assert_eq!(got, want, "{format:?} {label} v6 {v6} name {name}\nbgpq4 {}", args.join(" "));
                }
            }
        }
    }
}

#[test]
fn juniper_prefix_list_refusals() {
    let set = [p("192.0.2.0/24")];
    assert!(generate(set, false, Format::JuniperPrefixList, 24, None, true, "NN").unwrap_err().contains("-A"));
    assert!(generate(set, false, Format::JuniperPrefixList, 24, Some(24), false, "NN").unwrap_err().contains("-R 24"));
}

fn bgpq4_status(args: &[String]) -> (bool, String) {
    let out = std::process::Command::new("bgpq4").args(args).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `-f` and `-G` for every vendor, against bgpq4: random AS lists, with and without the AS itself and the
/// ASes bgpq4 drops, long enough to wrap at every vendor's line width.
#[test]
fn as_paths_byte_identical_to_bgpq4() {
    if bgpq4(&["-v".into()]).is_none() {
        eprintln!("bgpq4 not installed: skipping the comparison with it");
        return;
    }
    let vendors: &[(Format, &[&str])] = &[
        (Format::Cisco, &[]),
        (Format::Arista, &["-e"]),
        (Format::IosXr, &["-X"]),
        (Format::JuniperRouteFilter, &["-J"]),
        (Format::Bird, &["-b"]),
        (Format::Json, &["-j"]),
        (Format::OpenBgpd, &["-B"]),
        (Format::Nokia, &["-N"]),
        (Format::NokiaMd, &["-n"]),
        (Format::NokiaSrl, &["-n2"]),
        (Format::Huawei, &["-U"]),
        (Format::HuaweiXpl, &["-u"]),
        (Format::RouterOs6, &["-K"]),
        (Format::RouterOs7, &["-K7"]),
    ];
    let mut rng = Lcg(65000);
    let (mut compared, mut refused) = (0, 0);
    for round in 0..40 {
        let asn = [65000u32, 52025, 13335, 4_200_000_001][round % 4];
        let n = [0usize, 1, 3, 9, 25][round % 5];
        let mut asns: Vec<u32> = (0..n).map(|_| [1 + (rng.next() % 70000) as u32, 4_200_000_000 + (rng.next() % 1000) as u32, 3_000_000_000 + rng.next() as u32 % 1000][(rng.next() % 3) as usize]).collect();
        if round % 3 == 0 {
            asns.push(asn);
        }
        // bgpq4 needs at least one object; a private AS it drops stands in for an empty list.
        let objects: Vec<String> = if asns.is_empty() { vec!["AS64512".into()] } else { asns.iter().map(|a| format!("AS{a}")).collect() };
        for &(format, flags) in vendors {
            for (kind, flag) in [(AsPath::Input, "-f"), (AsPath::Output, "-G")] {
                let mut args: Vec<String> = vec!["-h".into(), whois_stub()];
                args.extend(flags.iter().map(|s| s.to_string()));
                args.extend([flag.into(), asn.to_string()]);
                args.extend(objects.iter().cloned());
                let (ok, want) = bgpq4_status(&args);
                match generate_as_path(asns.iter().copied(), kind, format, asn, "NN") {
                    Ok(got) => {
                        assert!(ok, "bgpq4 refused what we accepted: bgpq4 {}", args.join(" "));
                        assert_eq!(got, want, "round {round}, {format:?} {kind:?}\nbgpq4 {}", args.join(" "));
                        compared += 1;
                    }
                    Err(e) => {
                        assert!(!ok, "we refused ({e}) what bgpq4 accepted: bgpq4 {}", args.join(" "));
                        refused += 1;
                    }
                }
            }
        }
    }
    eprintln!("{compared} as-path comparisons with bgpq4, {refused} refusals matched");
    assert!(compared > 600 && refused > 100, "{compared} compared, {refused} refused");
}
