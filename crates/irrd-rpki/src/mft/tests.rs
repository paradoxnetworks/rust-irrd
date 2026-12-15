use super::*;
use crate::cms::oids;
use crate::cms::tests::{enc, rebuilt, seq};

const MFT: &[u8] = include_bytes!("../../tests/data/objects/lir-ca.mft");

/// ipAddrBlock / autonomousSysNum extension OIDs (1.3.6.1.5.5.7.1.7 and .8).
const IP_EXT: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 7];
const AS_EXT: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 8];

/// 2026-12-03 13:00:49 UTC, the fixture's thisUpdate and signing time.
const THIS_UPDATE: i64 = 1_796_302_849;

const CRL: &str = "ZElsSn06I8ONKqy0awbLYXVHsR8.crl";

fn gt(s: &str) -> Vec<u8> {
    enc(0x18, s.as_bytes())
}

fn bits(hash: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8];
    v.extend_from_slice(hash);
    enc(0x03, &v)
}

fn fh(name: &str, hash: &[u8]) -> Vec<u8> {
    seq(&[&enc(0x16, name.as_bytes()), &bits(hash)])
}

/// A manifest eContent. `files` are whole FileAndHash TLVs.
struct M {
    version: Option<Vec<u8>>,
    number: Vec<u8>,
    this: String,
    next: String,
    alg: Vec<u8>,
    files: Vec<Vec<u8>>,
}

impl M {
    fn new() -> M {
        M {
            version: None,
            number: enc(0x02, &[0x6b]),
            this: "20261203130049Z".into(),
            next: "20261204130049Z".into(),
            alg: enc(0x06, oids::SHA256),
            files: vec![fh("a.roa", &[1; 32]), fh(CRL, &[2; 32]), fh("b.cer", &[3; 32])],
        }
    }
    fn der(&self) -> Vec<u8> {
        let mut parts: Vec<Vec<u8>> = vec![];
        if let Some(v) = &self.version {
            parts.push(enc(0xa0, v));
        }
        parts.push(self.number.clone());
        parts.push(gt(&self.this));
        parts.push(gt(&self.next));
        parts.push(self.alg.clone());
        parts.push(enc(0x30, &self.files.concat()));
        enc(0x30, &parts.concat())
    }
    /// The fixture's EE with this eContent.
    fn object(&self) -> Vec<u8> {
        rebuilt(MFT, Some(&self.der()), &[])
    }
    fn err(&self) -> String {
        parse(&self.object()).expect_err("expected an error").to_string()
    }
}

fn err_der(der: &[u8]) -> String {
    parse(der).expect_err("expected an error").to_string()
}

#[test]
fn mft_fixture_lists_files() {
    // `rpki-client -f lir-ca.mft` (9.7) lists these seven files in this order.
    let m = parse(MFT).unwrap();
    assert_eq!(m.number, [0x6b]);
    assert_eq!(m.this_update, THIS_UPDATE);
    assert_eq!(m.next_update, THIS_UPDATE + 86400);
    assert_eq!(m.files.len(), 7);
    assert_eq!(m.files[0].0, "B8yRPntqYPZUIAOWbomL0gXakqg.roa");
    assert_eq!(
        m.files[0].1.to_vec(),
        crate::b64::decode(b"5iSndeVak6Do7L6klp1/ODp4jhes2MCsCsEdMUsbpBc=").unwrap()
    );
    assert_eq!(m.files[4].0, CRL);
    assert_eq!(m.files[5].0, "jLdlTOvaTnLzdI384tzQjMmvuCQ.asa");
    assert_eq!(m.crl, CRL);
    assert_eq!(m.crl_hash, m.files[4].1);
}

#[test]
fn mft_rejects_path_traversal_name() {
    for bad in ["../x.roa", "a/b.roa", "x.roa/", "a b.roa", "..", "", "a\u{e9}.roa", "a.b.roa", ".."] {
        let mut m = M::new();
        m.files.push(fh(bad, &[9; 32]));
        let e = m.err();
        assert!(e.contains("bad filename"), "{bad:?}: {e}");
    }
}

#[test]
fn mft_unknown_extension_is_listed_and_skipped() {
    let mut m = M::new();
    m.files.push(fh("x.gbr", &[7; 32]));
    m.files.push(fh("y.mft", &[8; 32]));
    m.files.push(fh("z.ROA", &[10; 32]));
    let p = parse(&m.object()).unwrap();
    let names: Vec<&str> = p.files.iter().map(|f| f.0.as_str()).collect();
    assert_eq!(names, ["a.roa", CRL, "b.cer", "x.gbr", "y.mft", "z.ROA"]);
    assert_eq!(file_type("a.roa"), Some(Rtype::Roa));
    assert_eq!(file_type("z.ROA"), Some(Rtype::Roa));
    assert_eq!(file_type("b.cer"), Some(Rtype::Cer));
    assert_eq!(file_type("c.asa"), Some(Rtype::Aspa));
    assert_eq!(file_type(CRL), Some(Rtype::Crl));
    // known to rpki-client, but not a manifest member it parses
    assert_eq!(file_type("x.gbr"), None);
    assert_eq!(file_type("y.mft"), None);
    assert_eq!(file_type("t.tal"), None);
    assert_eq!(file_type("g.csv"), None);
    assert_eq!(file_type("r.sig"), None);
}

#[test]
fn rtype_extensions_are_rpki_client_9_7() {
    for (n, t) in [
        ("a.tal", Rtype::Tal),
        ("a.cer", Rtype::Cer),
        ("a.crl", Rtype::Crl),
        ("a.mft", Rtype::Mft),
        ("a.roa", Rtype::Roa),
        ("a.sig", Rtype::Rsc),
        ("a.asa", Rtype::Aspa),
        ("a.tak", Rtype::Tak),
        ("a.csv", Rtype::Geofeed),
        ("a.spl", Rtype::Spl),
        ("a.ccr", Rtype::Ccr),
        ("A.CER", Rtype::Cer),
    ] {
        assert_eq!(rtype_from_file_extension(n), Some(t), "{n}");
    }
    // `sz < 5`: ".roa" alone is too short; no gbr in 9.7
    assert_eq!(rtype_from_file_extension(".roa"), None);
    assert_eq!(rtype_from_file_extension("a.gbr"), None);
    assert_eq!(rtype_from_file_extension("a.roax"), None);
}

#[test]
fn mft_baseline_builds() {
    let p = parse(&M::new().object()).unwrap();
    assert_eq!(p.files.len(), 3);
    assert_eq!(p.files[0], ("a.roa".to_string(), [1u8; 32]));
    assert_eq!(p.number, [0x6b]);
}

#[test]
fn mft_duplicate_name_rejected() {
    let mut m = M::new();
    m.files.push(fh("a.roa", &[9; 32]));
    assert!(m.err().contains("duplicate name"), "{}", m.err());
}

#[test]
fn mft_duplicate_hash_rejected() {
    // rpki-client (mft_has_unique_names_and_hashes) also rejects a repeated hash
    let mut m = M::new();
    m.files.push(fh("c.roa", &[1; 32]));
    assert!(m.err().contains("duplicate hash"), "{}", m.err());
}

#[test]
fn mft_crl_rules() {
    let mut m = M::new();
    m.files.remove(1);
    assert!(m.err().contains("CRL not part of MFT fileList"), "{}", m.err());

    let mut m = M::new();
    m.files.push(fh("other.crl", &[5; 32]));
    assert!(m.err().contains("too many CRLs"), "{}", m.err());

    let mut m = M::new();
    m.files[1] = fh("other.crl", &[2; 32]);
    assert!(m.err().contains("doesn't match CRLDP"), "{}", m.err());

    let mut m = M::new();
    m.files.push(fh(CRL, &[6; 32]));
    assert!(m.err().contains("too many CRLs"), "{}", m.err());
}

#[test]
fn mft_hash_rules() {
    let mut m = M::new();
    m.files.push(fh("c.roa", &[9; 31]));
    assert!(m.err().contains("invalid SHA256 length"), "{}", m.err());
    let mut m = M::new();
    m.files.push(fh("c.roa", &[9; 33]));
    assert!(m.err().contains("invalid SHA256 length"), "{}", m.err());
    // a hash BIT STRING with unused bits: libcrypto masks the last octet, so these two collide
    let mut m = M::new();
    let mut a = vec![1u8];
    a.extend_from_slice(&[9; 31]);
    a.push(0x03);
    let mut b = vec![1u8];
    b.extend_from_slice(&[9; 31]);
    b.push(0x02);
    m.files.push(seq(&[&enc(0x16, b"c.roa"), &enc(0x03, &a)]));
    m.files.push(seq(&[&enc(0x16, b"d.roa"), &enc(0x03, &b)]));
    assert!(m.err().contains("duplicate hash"), "{}", m.err());
}

#[test]
fn mft_version_rules() {
    let mut m = M::new();
    m.version = Some(enc(0x02, &[0]));
    assert!(m.err().contains("incorrect encoding for version 0"), "{}", m.err());
    m.version = Some(enc(0x02, &[1]));
    assert!(m.err().contains("unexpected version"), "{}", m.err());
}

#[test]
fn mft_number_rules() {
    let mut m = M::new();
    m.number = enc(0x02, &[0x80]);
    assert!(m.err().contains("negative"), "{}", m.err());
    // 20 octets with the top bit set (>= 2^159)
    let mut big = vec![0u8];
    big.extend_from_slice(&[0xff; 20]);
    m.number = enc(0x02, &big);
    assert!(m.err().contains("20 octets"), "{}", m.err());
    // 2^159 - 1 is the largest
    let mut ok = vec![0x7f];
    ok.extend_from_slice(&[0xff; 19]);
    m.number = enc(0x02, &ok);
    assert_eq!(parse(&m.object()).unwrap().number, ok);
    // zero is fine
    m.number = enc(0x02, &[0]);
    assert_eq!(parse(&m.object()).unwrap().number, [0]);
}

#[test]
fn mft_update_interval() {
    let mut m = M::new();
    m.this = "20261204130050Z".into();
    assert!(m.err().contains("bad update interval"), "{}", m.err());
    // thisUpdate == nextUpdate is allowed
    let mut m = M::new();
    m.this = "20261204130049Z".into();
    assert!(parse(&m.object()).is_ok());
    // malformed time
    let mut m = M::new();
    m.next = "2026120413004Z".into();
    assert!(m.err().contains("nextUpdate"), "{}", m.err());
}

#[test]
fn mft_signing_time_after_next_update() {
    let mut m = M::new();
    m.this = "20261203130048Z".into();
    m.next = "20261203130048Z".into();
    assert!(m.err().contains("dating issue"), "{}", m.err());
    // equal to nextUpdate is fine
    m.this = "20261203130049Z".into();
    m.next = "20261203130049Z".into();
    assert!(parse(&m.object()).is_ok());
}

#[test]
fn mft_hash_alg_must_be_sha256() {
    let mut m = M::new();
    m.alg = enc(0x06, &[0x2b, 0x0e, 0x03, 0x02, 0x1a]);
    assert!(m.err().contains("fileHashAlg"), "{}", m.err());
}

#[test]
fn mft_file_count_limits() {
    let mut m = M::new();
    m.files.clear();
    assert!(m.err().contains("no files"), "{}", m.err());

    // MAX_MANIFEST_ENTRIES = 100000: 100000 entries are too many, 99999 are fine
    let mut m = M::new();
    m.files = vec![fh(CRL, &[0; 32])];
    for i in 1..MAX_MANIFEST_ENTRIES as u32 {
        let mut h = [0u8; 32];
        h[..4].copy_from_slice(&i.to_be_bytes());
        m.files.push(fh(&format!("{i}.roa"), &h));
    }
    assert_eq!(m.files.len(), MAX_MANIFEST_ENTRIES);
    assert!(m.err().contains("exceeds manifest entry limit"), "{}", m.err());
    m.files.pop();
    assert_eq!(parse(&m.object()).unwrap().files.len(), MAX_MANIFEST_ENTRIES - 1);
}

#[test]
fn mft_econtent_structure() {
    let good = M::new().der();
    let mut trailing = good.clone();
    trailing.push(0);
    let e = err_der(&rebuilt(MFT, Some(&trailing), &[]));
    assert!(e.contains("trailing garbage"), "{e}");
    // a file entry that is not a SEQUENCE of IA5String, BIT STRING
    let mut m = M::new();
    m.files.push(seq(&[&enc(0x04, b"c.roa"), &bits(&[9; 32])]));
    assert!(m.err().contains("FileAndHash"), "{}", m.err());
    // not a manifest at all
    let e = err_der(&rebuilt(MFT, Some(&[0x30, 0x00]), &[]));
    assert!(e.contains("manifestNumber"), "{e}");
}

#[test]
fn mft_ee_must_inherit() {
    // IP resources spelled out instead of inherited
    let ip = seq(&[&seq(&[&enc(0x04, &[0, 1]), &seq(&[&enc(0x03, &[0, 10])])])]);
    let e = err_der(&rebuilt(MFT, None, &[(IP_EXT, Some(ip))]));
    assert!(e.contains("not set to inherit"), "{e}");
    // AS resources spelled out
    let asn = seq(&[&enc(0xa0, &seq(&[&enc(0x02, &[5])]))]);
    let e = err_der(&rebuilt(MFT, None, &[(AS_EXT, Some(asn))]));
    assert!(e.contains("not set to inherit"), "{e}");
    // no IP extension
    let e = err_der(&rebuilt(MFT, None, &[(IP_EXT, None)]));
    assert!(e.contains("not set to inherit"), "{e}");
    // the fixture itself inherits both
    assert!(parse(&rebuilt(MFT, None, &[])).is_ok());
}

#[test]
fn mft_wrong_content_type_rejected() {
    let roa = include_bytes!("../../tests/data/objects/lir-ca.roa");
    assert!(parse(roa).is_err());
}
