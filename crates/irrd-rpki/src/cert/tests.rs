use super::*;
use crate::der::Reader;
use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};

const TA: &[u8] = include_bytes!("../../tests/data/objects/ripe-ta.cer");
const CA: &[u8] = include_bytes!("../../tests/data/objects/ripe-ca.cer");
const LIR: &[u8] = include_bytes!("../../tests/data/objects/lir-ca.cer");
const ROUTER: &[u8] = include_bytes!("../../tests/data/objects/bgpsec-router.cer");
const EE: &[u8] = include_bytes!("../../tests/data/objects/ee.cer");
const TEST_KEY: &[u8] = include_bytes!("../../tests/data/objects/test-rsa2048.der");
const TAL: &str = include_str!("../../tests/data/tals/ripe.tal");
const NOW: &str = include_str!("../../tests/data/NOW");

// Extension OIDs (content bytes).
const SKI: &[u8] = &[0x55, 0x1d, 0x0e];
const AKI: &[u8] = &[0x55, 0x1d, 0x23];
const KU: &[u8] = &[0x55, 0x1d, 0x0f];
const BC: &[u8] = &[0x55, 0x1d, 0x13];
const EKU: &[u8] = &[0x55, 0x1d, 0x25];
const CRLDP: &[u8] = &[0x55, 0x1d, 0x1f];
const CP: &[u8] = &[0x55, 0x1d, 0x20];
const SAN: &[u8] = &[0x55, 0x1d, 0x11];
const NC: &[u8] = &[0x55, 0x1d, 0x1e];
const NS: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 1, 1];
const AIA: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 1];
const SIA: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 11];
const IPADDR: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 7];
const ASNUM: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 8];
const PCI: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 14];
const AD_CAREPO: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 5];
const AD_MFT: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 10];
const AD_NOTIFY: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 13];
const AD_CAISSUERS: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 2];
const SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11];
const SHA1_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 5];
const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];

fn now() -> i64 {
    NOW.trim().parse().unwrap()
}

fn tal_spki() -> Vec<u8> {
    let b64: String = TAL.lines().skip_while(|l| !l.is_empty()).collect();
    crate::b64::decode(b64.trim().as_bytes()).unwrap()
}

fn h(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// DER TLV with a minimal length.
fn enc(tag: u8, c: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = c.len();
    if n < 0x80 {
        v.push(n as u8);
    } else {
        let b = n.to_be_bytes();
        let i = b.iter().position(|&x| x != 0).unwrap();
        v.push(0x80 | (b.len() - i) as u8);
        v.extend_from_slice(&b[i..]);
    }
    v.extend_from_slice(c);
    v
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    enc(0x30, &parts.concat())
}

/// Whole TLVs of a constructed element's content.
fn elems(c: &[u8]) -> Vec<Vec<u8>> {
    let mut r = Reader::new(c);
    let mut out = vec![];
    while let Some(tag) = r.peek_tag() {
        out.push(r.tlv_full(tag).unwrap().0.to_vec());
    }
    out
}

fn content(tlv: &[u8]) -> Vec<u8> {
    Reader::new(tlv).any().unwrap().1.to_vec()
}

/// A certificate split for mutation: TBS elements, signatureAlgorithm, signatureValue (whole TLVs).
struct Parts {
    tbs: Vec<Vec<u8>>,
    alg: Vec<u8>,
    sig: Vec<u8>,
}

fn split(der: &[u8]) -> Parts {
    let outer = elems(&content(der));
    Parts { tbs: elems(&content(&outer[0])), alg: outer[1].clone(), sig: outer[2].clone() }
}

impl Parts {
    fn tbs_der(&self) -> Vec<u8> {
        enc(0x30, &self.tbs.concat())
    }
    fn join(&self) -> Vec<u8> {
        seq(&[&self.tbs_der(), &self.alg, &self.sig])
    }
    /// Index of the extensions element ([3]) in the TBS.
    fn ext_idx(&self) -> usize {
        self.tbs.iter().position(|e| e[0] == 0xa3).unwrap()
    }
    fn exts(&self) -> Vec<TExt> {
        let list = content(&content(&self.tbs[self.ext_idx()]));
        elems(&list)
            .iter()
            .map(|e| {
                let f = elems(&content(e));
                let crit = f.len() == 3 && content(&f[1]) != [0];
                TExt { oid: content(&f[0]), crit, val: content(f.last().unwrap()) }
            })
            .collect()
    }
    fn set_exts(&mut self, exts: &[TExt]) {
        let list: Vec<u8> = exts.iter().flat_map(|e| e.der()).collect();
        let i = self.ext_idx();
        self.tbs[i] = enc(0xa3, &enc(0x30, &list));
    }
    /// Re-sign with the test key.
    fn resign(&mut self) {
        let kp = RsaKeyPair::from_der(TEST_KEY).unwrap();
        let mut s = vec![0u8; kp.public().modulus_len()];
        kp.sign(&RSA_PKCS1_SHA256, &ring::rand::SystemRandom::new(), &self.tbs_der(), &mut s).unwrap();
        let mut bits = vec![0u8];
        bits.extend_from_slice(&s);
        self.sig = enc(0x03, &bits);
    }
}

#[derive(Clone)]
struct TExt {
    oid: Vec<u8>,
    crit: bool,
    val: Vec<u8>,
}

impl TExt {
    fn new(oid: &[u8], crit: bool, val: &[u8]) -> TExt {
        TExt { oid: oid.to_vec(), crit, val: val.to_vec() }
    }
    fn der(&self) -> Vec<u8> {
        let crit = if self.crit { vec![1, 1, 0xff] } else { vec![] };
        seq(&[&enc(0x06, &self.oid), &crit, &enc(0x04, &self.val)])
    }
}

fn with_tbs(der: &[u8], f: impl FnOnce(&mut Vec<Vec<u8>>)) -> Vec<u8> {
    let mut p = split(der);
    f(&mut p.tbs);
    p.join()
}

fn with_exts(der: &[u8], f: impl FnOnce(&mut Vec<TExt>)) -> Vec<u8> {
    let mut p = split(der);
    let mut e = p.exts();
    f(&mut e);
    p.set_exts(&e);
    p.join()
}

fn ext_pos(e: &[TExt], oid: &[u8]) -> usize {
    e.iter().position(|x| x.oid == oid).unwrap()
}

fn drop_ext(der: &[u8], oid: &[u8]) -> Vec<u8> {
    with_exts(der, |e| e.retain(|x| x.oid != oid))
}

fn set_ext(der: &[u8], oid: &[u8], f: impl FnOnce(&mut TExt)) -> Vec<u8> {
    with_exts(der, |e| {
        let i = ext_pos(e, oid);
        f(&mut e[i])
    })
}

fn uri(s: &str) -> Vec<u8> {
    enc(0x86, s.as_bytes())
}

/// An AccessDescription list (AIA / SIA extension value).
fn access(list: &[(&[u8], &str)]) -> Vec<u8> {
    let ads: Vec<u8> = list.iter().flat_map(|(m, u)| seq(&[&enc(0x06, m), &uri(u)])).collect();
    enc(0x30, &ads)
}

/// A CRLDistributionPoints value with one DistributionPoint holding `uris` as fullName.
fn crldp(uris: &[&str]) -> Vec<u8> {
    let names: Vec<u8> = uris.iter().flat_map(|u| uri(u)).collect();
    seq(&[&seq(&[&enc(0xa0, &enc(0xa0, &names))])])
}

fn name(cn: &[u8]) -> Vec<u8> {
    seq(&[&enc(0x31, &seq(&[&enc(0x06, &[0x55, 4, 3]), cn]))])
}

fn err(r: Result<Cert, Reject>) -> String {
    r.expect_err("expected an error").to_string()
}

fn test_rsa_pub() -> Vec<u8> {
    RsaKeyPair::from_der(TEST_KEY).unwrap().public().as_ref().to_vec()
}

fn rsa_spki(rsa_pub: &[u8], params: &[u8]) -> Vec<u8> {
    let mut bits = vec![0u8];
    bits.extend_from_slice(rsa_pub);
    seq(&[&seq(&[&enc(0x06, RSA), params]), &enc(0x03, &bits)])
}

fn sha1(d: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, d).as_ref().to_vec()
}

/// Replace the subject key (and the SKI to match) of `der` with `rsa_pub`, apply `f`, re-sign with
/// the test key.
fn rekey(der: &[u8], rsa_pub: &[u8], f: impl FnOnce(&mut Parts)) -> Vec<u8> {
    let mut p = split(der);
    p.tbs[6] = rsa_spki(rsa_pub, &[5, 0]);
    let mut e = p.exts();
    let i = ext_pos(&e, SKI);
    e[i].val = enc(0x04, &sha1(rsa_pub));
    p.set_exts(&e);
    f(&mut p);
    p.resign();
    p.join()
}

/// The RIPE TA re-keyed and self-signed with the test key, and its SPKI (the "TAL key").
fn own_ta(f: impl FnOnce(&mut Parts)) -> (Vec<u8>, Vec<u8>) {
    let pubk = test_rsa_pub();
    (rekey(TA, &pubk, f), rsa_spki(&pubk, &[5, 0]))
}

// ---- Brief tests ----

#[test]
fn parses_ta_and_checks_tal_key() {
    let ta = parse_ta(TA, &tal_spki(), now()).unwrap();
    assert_eq!(ta.purpose, Purpose::Ta);
    assert_eq!(ta.ski.to_vec(), h("E8552B1FD6D1A4F7E404C6D8E5680D1EBC163FC3"));
    assert_eq!(ta.aki, None);
    assert_eq!(ta.serial, vec![0x01, 0x2d]);
    assert_eq!(ta.subject, name(&enc(0x13, b"ripe-ncc-ta")));
    assert_eq!(ta.issuer, ta.subject);
    assert_eq!((ta.not_before, ta.not_after), (1795011943, 1802960743));
    assert_eq!(ta.repo_uri.as_deref(), Some("rsync://rpki.ripe.net/repository/"));
    assert_eq!(ta.mft_uri.as_deref(), Some("rsync://rpki.ripe.net/repository/ripe-ncc-ta.mft"));
    assert_eq!(ta.notify_uri.as_deref(), Some("https://rrdp.ripe.net/notification.xml"));
    assert_eq!((ta.crl_uri.as_ref(), ta.aia_uri.as_ref(), ta.signed_object_uri.as_ref()), (None, None, None));
    assert_eq!(ta.res.ip4, IpRes::Ranges(vec![(0, u32::MAX as u128)]));
    assert_eq!(ta.res.ip6, IpRes::Ranges(vec![(0, u128::MAX)]));
    assert_eq!(ta.res.asn, AsRes::Ranges(vec![(0, u32::MAX)]));
    assert_eq!(ta.spki, tal_spki());
    assert_eq!(ta.tbs(), &TA[4..TA.len() - 256 - 5 - 15]);

    // ta_parse: the key must match the TAL.
    let other = parse(CA).unwrap().spki;
    assert_eq!(err(parse_ta(TA, &other, now())), "pubkey does not match TAL pubkey");
    assert_eq!(err(parse_ta(TA, b"junk", now())), "TAL SubjectPublicKeyInfo: truncated content");
    // A well-formed SPKI whose RSAPublicKey is not.
    assert_eq!(err(parse_ta(TA, &rsa_spki(&[0x30, 0], &[5, 0]), now())), "TAL RSAPublicKey: unexpected end of data");
    let ec_tal = parse(ROUTER).unwrap().spki;
    assert_eq!(err(parse_ta(TA, &ec_tal, now())), "TAL pubkey is not RSA");
    assert_eq!(err(parse_ta(ROUTER, &tal_spki(), now())), "certificate pubkey is not RSA");
    // ta_parse: validity window at `now`.
    assert_eq!(err(parse_ta(TA, &tal_spki(), 1795011943 - 1)), "certificate not yet valid");
    assert!(parse_ta(TA, &tal_spki(), 1795011943).is_ok());
    assert!(parse_ta(TA, &tal_spki(), 1802960743).is_ok());
    assert_eq!(err(parse_ta(TA, &tal_spki(), 1802960743 + 1)), "certificate has expired");
    // ta_parse: purpose must be TA (a CA "TAL" built from its own key).
    let ca = parse(CA).unwrap();
    assert_eq!(err(parse_ta(CA, &ca.spki, now())), "expected trust anchor purpose");
    // ta_parse: X509_verify with the TAL key (tamper the serial; still a valid profile).
    let t = with_tbs(TA, |t| t[1] = enc(0x02, &[0x01, 0x2e]));
    assert!(parse(&t).is_ok());
    assert_eq!(err(parse_ta(&t, &tal_spki(), now())), "failed to verify signature");
}

#[test]
fn ca_has_repo_mft_notify() {
    let c = parse(CA).unwrap();
    assert_eq!(c.purpose, Purpose::Ca);
    assert_eq!(c.repo_uri.as_deref(), Some("rsync://rpki.ripe.net/repository/aca/"));
    assert_eq!(c.mft_uri.as_deref(), Some("rsync://rpki.ripe.net/repository/aca/7DNNDzoYvgAht7joQih2Qayxcxo.mft"));
    assert_eq!(c.notify_uri.as_deref(), Some("https://rrdp.ripe.net/notification.xml"));
    assert_eq!(c.crl_uri.as_deref(), Some("rsync://rpki.ripe.net/repository/ripe-ncc-ta.crl"));
    assert_eq!(c.aia_uri.as_deref(), Some("rsync://rpki.ripe.net/ta/ripe-ncc-ta.cer"));
    assert_eq!(c.signed_object_uri, None);
    assert_eq!(c.ski.to_vec(), h("EC334D0F3A18BE0021B7B8E842287641ACB1731A"));
    assert_eq!(c.aki.map(|a| a.to_vec()), Some(h("E8552B1FD6D1A4F7E404C6D8E5680D1EBC163FC3")));
    assert_eq!(c.serial, vec![0x01, 0x30]);
    assert_eq!((c.not_before, c.not_after), (1795009059, 1814400000));
    assert_eq!(c.issuer, name(&enc(0x13, b"ripe-ncc-ta")));
    assert_eq!(c.subject, name(&enc(0x13, b"ec334d0f3a18be0021b7b8e842287641acb1731a")));
    assert_eq!(c.tbs, 4..4 + 979);
    assert_eq!(c.sig.len(), 256);
    assert_eq!(c.der, CA);

    let l = parse(LIR).unwrap();
    assert_eq!(
        l.repo_uri.as_deref(),
        Some("rsync://rpki.ripe.net/repository/DEFAULT/1c/493283-e6cd-41bb-b5bc-78f60522d035/1/")
    );
    assert_eq!(l.res.asn, AsRes::Ranges(vec![(15562, 15562)]));
}

#[test]
fn child_signature_verifies() {
    let ta = parse_ta(TA, &tal_spki(), now()).unwrap();
    let ca = parse(CA).unwrap();
    let lir = parse(LIR).unwrap();
    assert!(ta.verify_signed_by(&ta.spki));
    assert!(ca.verify_signed_by(&ta.spki));
    assert!(!ca.verify_signed_by(&lir.spki));
    assert!(!lir.verify_signed_by(&ta.spki));
    assert!(parse(ROUTER).unwrap().verify_signed_by(&lir.spki));
    assert!(parse_ee(EE).unwrap().verify_signed_by(&lir.spki));
    // An EC (or junk) key never verifies.
    assert!(!ca.verify_signed_by(&parse(ROUTER).unwrap().spki));
    assert!(!ca.verify_signed_by(b"junk"));
}

#[test]
fn tampered_tbs_fails_verify() {
    let ta = parse_ta(TA, &tal_spki(), now()).unwrap();
    let mut der = CA.to_vec();
    let cn = b"ec334d0f3a18be0021b7b8e842287641acb1731a";
    let i = der.windows(cn.len()).position(|w| w == cn).unwrap();
    der[i] = b'f'; // flip one byte of the subject; still a valid profile
    let c = parse(&der).unwrap();
    assert!(c.tbs.contains(&i));
    assert!(!c.verify_signed_by(&ta.spki));
    // A flipped signature byte fails too.
    let mut der = CA.to_vec();
    let n = der.len();
    der[n - 10] ^= 1;
    assert!(!parse(&der).unwrap().verify_signed_by(&ta.spki));
}

#[test]
fn rejects_v1() {
    let v1 = with_tbs(CA, |t| {
        t.remove(0);
    });
    assert_eq!(err(parse(&v1)), "X.509 version must be v3");
    let v2 = with_tbs(CA, |t| t[0] = enc(0xa0, &[2, 1, 1]));
    assert_eq!(err(parse(&v2)), "X.509 version must be v3");
    let v4 = with_tbs(CA, |t| t[0] = enc(0xa0, &[2, 1, 3]));
    assert_eq!(err(parse(&v4)), "X.509 version must be v3");
}

#[test]
fn rejects_missing_ski() {
    assert_eq!(err(parse(&drop_ext(CA, SKI))), "cert without SKI");
    // cert_ski: must be the SHA-1 of the subject public key, 20 bytes, non-critical.
    let bad = set_ext(CA, SKI, |e| e.val = enc(0x04, &[0x11; 20]));
    assert_eq!(err(parse(&bad)), "SKI does not match SHA1 hash of SPK");
    let short = set_ext(CA, SKI, |e| e.val = enc(0x04, &[0x11; 19]));
    assert_eq!(err(parse(&short)), "SKI: want 20 bytes SHA1 hash");
    let crit = set_ext(CA, SKI, |e| e.crit = true);
    assert_eq!(err(parse(&crit)), "SKI: extension not non-critical");
}

#[test]
fn rejects_unknown_critical_ext() {
    let unknown = [0x2a, 0x03, 0x04]; // 1.2.3.4
    let crit = with_exts(CA, |e| e.push(TExt::new(&unknown, true, &[5, 0])));
    assert_eq!(err(parse(&crit)), "unknown critical extension");
    // Unknown non-critical extensions are ignored (cert_parse_extensions "ignoring").
    let noncrit = with_exts(CA, |e| e.push(TExt::new(&unknown, false, &[5, 0])));
    assert!(parse(&noncrit).is_ok());
    // A critical SAN is unknown to rpki-client, so it is rejected as well.
    let san = seq(&[&enc(0x82, b"example.net")]);
    assert_eq!(err(parse(&with_exts(CA, |e| e.push(TExt::new(SAN, true, &san))))), "unknown critical extension");
    assert!(parse(&with_exts(CA, |e| e.push(TExt::new(SAN, false, &san)))).is_ok());
}

#[test]
fn rejects_oversized() {
    // encoding.c load_file: st_size > MAX_FILE_SIZE (extern.h, 8000000).
    assert_eq!(MAX_FILE_SIZE, 8_000_000);
    let mut big = CA.to_vec();
    big.resize(MAX_FILE_SIZE + 1, 0);
    assert_eq!(err(parse(&big)), "file exceeds MAX_FILE_SIZE");
    assert_eq!(err(parse_ee(&big)), "file exceeds MAX_FILE_SIZE");
    big.truncate(MAX_FILE_SIZE);
    assert_eq!(err(parse(&big)), "trailing garbage");
}

// ---- Further profile checks ----

#[test]
fn bgpsec_router_matches_oracle() {
    let r = parse(ROUTER).unwrap();
    assert_eq!(r.purpose, Purpose::BgpsecRouter);
    assert_eq!(r.res.asn, AsRes::Ranges(vec![(15562, 15562)]));
    assert_eq!((r.res.ip4.clone(), r.res.ip6.clone()), (IpRes::Ranges(vec![]), IpRes::Ranges(vec![])));
    assert_eq!(r.ski.to_vec(), h("62A7A7BCBE260E24AC3067F2267E8E9E32CE779A"));
    assert_eq!(r.aki.map(|a| a.to_vec()), Some(h("64496C4A7D3A23C38D2AACB46B06CB617547B11F")));
    assert_eq!(r.serial, h("01A1886A4B64ED25A9BF4FBDCC84318A2488"));
    assert_eq!(r.aia_uri.as_deref(), Some("rsync://rpki.ripe.net/repository/DEFAULT/ZElsSn06I8ONKqy0awbLYXVHsR8.cer"));
    assert_eq!((r.repo_uri, r.mft_uri, r.notify_uri, r.signed_object_uri), (None, None, None, None));
    // `rpki-client -f` prints the router key as base64 of i2d_PUBKEY; the raw SPKI is identical.
    let oracle = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2s7wMJW2zZ5W5RIzYerxRVuwp/eNKGW+Hz+6dRiXh25WdL3ejcjPI4giaAHOXgEICCA8JrhovvEng6lo1i1N+Q==";
    assert_eq!(r.spki, crate::b64::decode(oracle.as_bytes()).unwrap());
}

#[test]
fn bgpsec_router_profile() {
    let one_as = |v: &[u8]| set_ext(ROUTER, ASNUM, |e| e.val = v.to_vec());
    // RFC 8209 3.1.3.3: no SIA.
    let sia = access(&[(&[0x2b, 6, 1, 5, 5, 7, 0x30, 11], "rsync://x.net/a/b.roa")]);
    assert_eq!(err(parse(&with_exts(ROUTER, |e| e.push(TExt::new(SIA, false, &sia))))), "SIA MUST be omitted from BGPsec router certs");
    // RFC 8209 3.1.3.4: no IP resources.
    let ip = seq(&[&seq(&[&enc(0x04, &[0, 1]), &enc(0x30, &enc(0x03, &[0, 10]))])]);
    assert_eq!(
        err(parse(&with_exts(ROUTER, |e| e.push(TExt::new(IPADDR, true, &ip))))),
        "BGPsec Router cert with IP resources"
    );
    assert_eq!(err(parse(&drop_ext(ROUTER, ASNUM))), "cert without IP or AS resources");
    // Inherit, a range, or two ASes.
    assert_eq!(err(parse(&one_as(&seq(&[&enc(0xa0, &[5, 0])])))), "BGPsec Router cert with inherit element");
    let range = seq(&[&enc(0xa0, &seq(&[&seq(&[&[2, 1, 5], &[2, 1, 9]])]))]);
    assert_eq!(err(parse(&one_as(&range))), "BGPsec Router certs with more than one AS number are not supported");
    let two = seq(&[&enc(0xa0, &seq(&[&[2, 1, 5], &[2, 1, 9]]))]);
    assert_eq!(err(parse(&one_as(&two))), "BGPsec Router certs with more than one AS number are not supported");
    // EKU: non-critical, must list id-kp-bgpsec-router.
    assert_eq!(err(parse(&set_ext(ROUTER, EKU, |e| e.crit = true))), "EKU: extension must not be marked critical");
    let other = seq(&[&enc(0x06, &[0x2b, 6, 1, 5, 5, 7, 3, 1])]);
    assert_eq!(err(parse(&set_ext(ROUTER, EKU, |e| e.val = other))), "unknown certificate purpose");
    let extra = seq(&[&enc(0x06, &[0x2b, 6, 1, 5, 5, 7, 3, 1]), &enc(0x06, &[0x2b, 6, 1, 5, 5, 7, 3, 30])]);
    assert_eq!(parse(&set_ext(ROUTER, EKU, |e| e.val = extra)).unwrap().purpose, Purpose::BgpsecRouter);
    // SPKI: EC P-256, uncompressed, on the curve.
    let mut p = split(ROUTER);
    let spki = elems(&content(&p.tbs[6]));
    let alg = elems(&content(&spki[0]));
    let key = content(&spki[1]);
    let mk = |alg_params: &[u8], key: &[u8]| seq(&[&seq(&[&alg[0], alg_params]), &enc(0x03, key)]);
    p.tbs[6] = mk(&enc(0x06, &[0x2b, 0x81, 0x04, 0x00, 0x22]), &key); // secp384r1
    assert_eq!(err(parse(&p.join())), "named curve not P-256");
    p.tbs[6] = mk(&[5, 0], &key);
    assert_eq!(err(parse(&p.join())), "ecPublicKey parameters not namedCurve");
    let mut off = key.clone();
    off[64] ^= 1; // a byte of y: the point is no longer on the curve
    p.tbs[6] = mk(&alg[1], &off);
    assert_eq!(err(parse(&p.join())), "EC_KEY_check_key failed");
    let mut comp = vec![0u8, 0x02 | (key[65] & 1)];
    comp.extend_from_slice(&key[2..34]);
    p.tbs[6] = mk(&alg[1], &comp);
    assert_eq!(err(parse(&p.join())), "public key not uncompressed");
    // An RSA key is not allowed for a router cert.
    p.tbs[6] = split(CA).tbs[6].clone();
    assert_eq!(err(parse(&p.join())), "SPKI not an ecPublicKey");
}

#[test]
fn ee_cert_only_via_parse_ee() {
    assert_eq!(err(parse(EE)), "unexpected EE cert");
    let e = parse_ee(EE).unwrap();
    assert_eq!(e.purpose, Purpose::Ee);
    assert_eq!(
        e.signed_object_uri.as_deref(),
        Some("rsync://rpki.ripe.net/repository/DEFAULT/1c/493283-e6cd-41bb-b5bc-78f60522d035/1/B8yRPntqYPZUIAOWbomL0gXakqg.roa")
    );
    assert_eq!(e.res.ip4, IpRes::Ranges(vec![(0x2d8ae400, 0x2d8ae7ff)]));
    assert_eq!(e.res.asn, AsRes::Ranges(vec![]));
    assert_eq!(err(parse_ee(CA)), "expected EE cert");
    // cert_ee_sia: rpkiNotify is skipped, other methods are rejected, signedObject is required.
    let sia = access(&[(AD_NOTIFY, "https://x.net/n.xml")]);
    assert_eq!(err(parse_ee(&set_ext(EE, SIA, |x| x.val = sia))), "SIA: no signedObject");
    let sia = access(&[(AD_MFT, "rsync://x.net/a.mft")]);
    assert_eq!(err(parse_ee(&set_ext(EE, SIA, |x| x.val = sia))), "EE SIA: unexpected accessMethod");
    assert_eq!(err(parse_ee(&drop_ext(EE, SIA))), "cert without SIA");
    // Key usage must be exactly digitalSignature; no BC; no EKU.
    let ku = set_ext(EE, KU, |x| x.val = enc(0x03, &[6, 0xc0]));
    assert_eq!(err(parse_ee(&ku)), "KU must be digitalSignature");
    let bc = with_exts(EE, |x| x.push(TExt::new(BC, true, &seq(&[]))));
    assert_eq!(err(parse_ee(&bc)), "Basic Constraints ext in non-CA cert");
}

#[test]
fn rejects_trailing_garbage_and_bad_framing() {
    let mut t = CA.to_vec();
    t.push(0);
    assert_eq!(err(parse(&t)), "trailing garbage");
    assert!(parse(&CA[..CA.len() - 1]).is_err());
    assert!(parse(&[]).is_err());
    // Extra element after the extensions in the TBS.
    assert!(parse(&with_tbs(CA, |t| t.push(vec![5, 0]))).is_err());
}

#[test]
fn signature_algorithm_checks() {
    let mut p = split(CA);
    // x509_check_tbs_sigalg: absent parameters are accepted (RFC 4055 2.1).
    let absent = seq(&[&enc(0x06, SHA256_RSA)]);
    p.alg = absent.clone();
    p.tbs[2] = absent;
    assert!(parse(&p.join()).is_ok());
    // cert_check_sigalg: outer and TBS AlgorithmIdentifier must be identical.
    p.tbs[2] = seq(&[&enc(0x06, SHA256_RSA), &[5, 0]]);
    assert_eq!(err(parse(&p.join())), "signatureAlgorithm and signature AlgorithmIdentifier mismatch");
    let sha1 = seq(&[&enc(0x06, SHA1_RSA), &[5, 0]]);
    p.alg = sha1.clone();
    p.tbs[2] = sha1;
    assert_eq!(err(parse(&p.join())), "wrong signature algorithm");
    let odd = seq(&[&enc(0x06, SHA256_RSA), &enc(0x04, &[])]);
    p.alg = odd.clone();
    p.tbs[2] = odd;
    assert_eq!(err(parse(&p.join())), "wrong ASN.1 parameters for sha256WithRSAEncryption");
    // a_verify.c ASN1_item_verify: a signature BIT STRING with unused bits is rejected.
    let mut p = split(CA);
    let mut s = content(&p.sig);
    s[0] = 1;
    p.sig = enc(0x03, &s);
    assert_eq!(err(parse(&p.join())), "signature BIT STRING has unused bits");
}

#[test]
fn serial_number_checks() {
    // x509_seqnum_to_bn: non-negative, below 2^159.
    let s = |c: &[u8]| parse(&with_tbs(CA, |t| t[1] = enc(0x02, c)));
    assert!(s(&[0]).is_ok());
    assert_eq!(s(&[0]).unwrap().serial, vec![0]);
    assert!(s(&[0x80]).is_err());
    let mut max = vec![0x7f];
    max.extend([0xff; 19]);
    assert!(s(&max).is_ok());
    let mut big = vec![0x00, 0x80];
    big.extend([0; 19]);
    assert_eq!(err(s(&big)), "serialNumber should fit in 20 octets");
}

#[test]
fn name_checks() {
    let set_issuer = |n: Vec<u8>| parse(&with_tbs(CA, |t| t[3] = n));
    // x509_valid_name_internal: only commonName and serialNumber, each once; commonName required.
    let o = seq(&[&enc(0x31, &seq(&[&enc(0x06, &[0x55, 4, 10]), &enc(0x13, b"org")]))]);
    assert_eq!(err(set_issuer(o)), "issuer: unexpected attribute");
    let sn_only = seq(&[&enc(0x31, &seq(&[&enc(0x06, &[0x55, 4, 5]), &enc(0x13, b"1")]))]);
    assert_eq!(err(set_issuer(sn_only)), "issuer: missing commonName");
    let cn = seq(&[&enc(0x06, &[0x55, 4, 3]), &enc(0x13, b"a")]);
    assert_eq!(err(set_issuer(seq(&[&enc(0x31, &cn), &enc(0x31, &cn)]))), "issuer: duplicate commonName");
    let cn_sn = seq(&[&enc(0x31, &cn), &enc(0x31, &seq(&[&enc(0x06, &[0x55, 4, 5]), &enc(0x13, b"12")]))]);
    assert!(set_issuer(cn_sn).is_ok());
    // valid_printable_string: bytes, whatever the string type.
    assert_eq!(err(set_issuer(name(&enc(0x13, b"a_b")))), "issuer: commonName contains a non-PrintableString octet");
    assert!(set_issuer(name(&enc(0x0c, b"a-b"))).is_ok());
    // libcrypto x509_name_canon: a UTF8String must be valid UTF-8; BMPString must have even length.
    assert_eq!(err(set_issuer(name(&enc(0x0c, &[0xc3])))), "issuer: invalid UTF8String");
    assert_eq!(err(set_issuer(name(&enc(0x1e, b"abc")))), "issuer: BMPString of odd length");
    let subj = |n: Vec<u8>| parse(&with_tbs(CA, |t| t[5] = n));
    assert_eq!(err(subj(seq(&[]))), "subject: missing commonName");
    assert!(set_issuer(name(&enc(0x1e, b"AA"))).is_ok()); // U+4141, printable octets
    assert!(set_issuer(seq(&[])).is_err());
}

#[test]
fn names_compare_like_libcrypto() {
    let a = name(&enc(0x13, b"Ripe-NCC  TA"));
    assert!(names_equal(&a, &name(&enc(0x0c, b" ripe-ncc ta "))));
    assert!(!names_equal(&a, &name(&enc(0x13, b"ripe-ncc-ta"))));
    // NumericString is not canonicalised: type matters.
    assert!(!names_equal(&name(&enc(0x12, b"1")), &name(&enc(0x13, b"1"))));
    assert!(names_equal(&name(&enc(0x12, b"1")), &name(&enc(0x12, b"1"))));
    // RDN order matters; empty RDN sets are skipped.
    let cn = seq(&[&enc(0x06, &[0x55, 4, 3]), &enc(0x13, b"a")]);
    let sn = seq(&[&enc(0x06, &[0x55, 4, 5]), &enc(0x13, b"1")]);
    let x = seq(&[&enc(0x31, &cn), &enc(0x31, &sn)]);
    let y = seq(&[&enc(0x31, &sn), &enc(0x31, &cn)]);
    let z = seq(&[&enc(0x31, &cn), &enc(0x31, &[]), &enc(0x31, &sn)]);
    assert!(!names_equal(&x, &y));
    assert!(names_equal(&x, &z));
    // A multi-valued RDN compares as a sorted SET.
    let m1 = seq(&[&enc(0x31, &[cn.clone(), sn.clone()].concat())]);
    let m2 = seq(&[&enc(0x31, &[sn, cn].concat())]);
    assert!(names_equal(&m1, &m2));
    assert!(!names_equal(&m1, &x));
    assert!(!names_equal(b"junk", b"junk"));
}

#[test]
fn self_issued_ca_with_aki_ski_mismatch_rejected() {
    // EXFLAG_SI uses X509_NAME_cmp: the issuer differs from the subject only in case.
    let c = with_tbs(CA, |t| t[3] = name(&enc(0x13, b"EC334D0F3A18BE0021B7B8E842287641ACB1731A")));
    assert_eq!(err(parse(&c)), "self-issued cert with AKI-SKI mismatch");
    // Self-issued without AKI is self-signed (TA purpose), and then must not have CRLDP / AIA.
    let ta = with_exts(&c, |e| e.retain(|x| x.oid != AKI));
    assert_eq!(err(parse(&ta)), "AIA must be absent from a self-signed certificate");
}

#[test]
fn validity_checks() {
    let v = |nb: &[u8], na: &[u8]| parse(&with_tbs(CA, |t| t[4] = seq(&[nb, na])));
    assert_eq!(err(v(&enc(0x17, b"270701000000Z"), &enc(0x17, b"261118133739Z"))), "notAfter precedes notBefore");
    // Not enforced by OpenSSL 3 X509_cmp_time (RFC 5280 UTCTime-before-2050 rule): GeneralizedTime
    // before 2050 is accepted.
    let c = v(&enc(0x18, b"20261118133739Z"), &enc(0x18, b"20270701000000Z")).unwrap();
    assert_eq!((c.not_before, c.not_after), (1795009059, 1814400000));
    // X509_cmp_time requires exactly YYMMDDHHMMSSZ / YYYYMMDDHHMMSSZ.
    assert!(v(&enc(0x17, b"2611181337Z"), &enc(0x17, b"270701000000Z")).is_err());
    assert!(v(&enc(0x17, b"261118133739+0000"), &enc(0x17, b"270701000000Z")).is_err());
    assert!(v(&enc(0x04, b"261118133739Z"), &enc(0x17, b"270701000000Z")).is_err());
}

#[test]
fn rsa_key_checks() {
    let ca = split(CA);
    let spki = elems(&content(&ca.tbs[6]));
    let key = content(&content(&spki[1])[1..]);
    let kparts = elems(&key);
    let n = content(&kparts[0]);
    let mk = |n: &[u8], e: &[u8], params: &[u8]| {
        let k = seq(&[&enc(0x02, n), &enc(0x02, e)]);
        rsa_spki(&k, params)
    };
    let with = |spki: Vec<u8>| parse(&with_tbs(CA, |t| t[6] = spki));
    // cert_compliant_rsa_key: exponent 65537 and a 2048-bit modulus (checked before the SKI).
    assert_eq!(err(with(mk(&n, &[3], &[5, 0]))), "public RSA exponent not 65537");
    let mut n4096 = vec![0u8];
    n4096.extend(vec![0xc5; 512]);
    assert_eq!(err(with(mk(&n4096, &[1, 0, 1], &[5, 0]))), "want 2048-bit RSA modulus");
    let mut n2047 = n[1..].to_vec();
    n2047[0] = 0x7f;
    assert_eq!(err(with(mk(&n2047, &[1, 0, 1], &[5, 0]))), "want 2048-bit RSA modulus");
    // RFC 4055 1.2: rsaEncryption parameters must be NULL.
    assert_eq!(err(with(mk(&n, &[1, 0, 1], &[]))), "rsaEncryption parameters not NULL");
    // RFC 7935 3.1: CA keys are RSA.
    assert_eq!(err(with(split(ROUTER).tbs[6].clone())), "SPKI not RSAPublicKey");
    // Same key, re-encoded identically: OK.
    assert!(with(mk(&n, &[1, 0, 1], &[5, 0])).is_ok());
}

#[test]
fn key_usage_and_basic_constraints() {
    // cert_check_purpose: KU present and critical; CA KU exactly keyCertSign|cRLSign.
    assert_eq!(err(parse(&drop_ext(CA, KU))), "missing KeyUsage");
    assert_eq!(err(parse(&set_ext(CA, KU, |e| e.crit = false))), "KeyUsage not critical");
    let ku = |c: &[u8]| parse(&set_ext(CA, KU, |e| e.val = enc(0x03, c)));
    assert_eq!(err(ku(&[1, 0x86])), "key usage violation");
    // libcrypto c2i_ASN1_BIT_STRING masks non-zero padding bits rather than rejecting them.
    assert!(ku(&[1, 0x07]).is_ok());
    assert!(ku(&[0, 0x06]).is_ok());
    assert_eq!(err(ku(&[2, 0x06])), "key usage violation"); // bit 6 is padding -> masked away
    assert_eq!(err(ku(&[0, 0x00])), "KeyUsage: empty"); // v3_purp.c X509V3_R_EMPTY_KEY_USAGE
    assert_eq!(err(ku(&[8])), "keyUsage: invalid BIT STRING unused bits");
    let neg = seq(&[&[1, 1, 0xff], &[2, 1, 0x80]]);
    assert_eq!(err(parse(&set_ext(CA, BC, |e| e.val = neg))), "basicConstraints: negative pathLen");
    assert_eq!(err(parse(&set_ext(CA, BC, |e| e.val = vec![0x31, 0]))), "basicConstraints: unexpected tag");
    // keyCertSign without basic constraints.
    assert_eq!(err(parse(&drop_ext(CA, BC))), "no basic constraints, but keyCertSign set");
    assert_eq!(err(parse(&set_ext(CA, BC, |e| e.crit = false))), "Basic Constraints must be marked critical");
    let pathlen = seq(&[&[1, 1, 0xff], &[2, 1, 0]]);
    assert_eq!(err(parse(&set_ext(CA, BC, |e| e.val = pathlen))), "Path Length Constraint must be absent");
    // cA FALSE with keyCertSign: not a CA, and BC is not allowed on non-CA certs.
    assert_eq!(err(parse(&set_ext(CA, BC, |e| e.val = seq(&[])))), "Basic Constraints ext in non-CA cert");
    // libcrypto: BOOLEAN content is one byte, any non-zero value is TRUE.
    let one = set_ext(CA, BC, |e| e.val = seq(&[&[1, 1, 0x01]]));
    assert_eq!(parse(&one).unwrap().purpose, Purpose::Ca);
    assert!(parse(&set_ext(CA, BC, |e| e.val = seq(&[&[1, 2, 0xff, 0xff]]))).is_err());
    // An explicitly encoded critical=FALSE is non-critical.
    let mut p = split(CA);
    let mut ex = p.exts();
    ex.retain(|x| x.oid != SKI);
    let i = p.ext_idx();
    let ski = TExt::new(SKI, false, &split(CA).exts()[0].val);
    let mut list = seq(&[&enc(0x06, SKI), &[1, 1, 0], &enc(0x04, &ski.val)]);
    list.extend(ex.iter().flat_map(|x| x.der()));
    p.tbs[i] = enc(0xa3, &enc(0x30, &list));
    assert!(parse(&p.join()).is_ok());
    // EKU is not allowed in CA certs.
    let eku = seq(&[&enc(0x06, &[0x2b, 6, 1, 5, 5, 7, 3, 30])]);
    assert_eq!(err(parse(&with_exts(CA, |e| e.push(TExt::new(EKU, false, &eku))))), "EKU not allowed");
}

#[test]
fn aki_checks() {
    assert_eq!(err(parse(&drop_ext(CA, AKI))), "non-TA cert without AKI");
    assert_eq!(err(parse(&set_ext(CA, AKI, |e| e.crit = true))), "AKI extension not non-critical");
    let ski = parse(CA).unwrap().ski;
    let same = set_ext(CA, AKI, |e| e.val = seq(&[&enc(0x80, &ski)]));
    assert_eq!(err(parse(&same)), "non-TA cert must not have matching AKI and SKI");
    let serial = set_ext(CA, AKI, |e| e.val = seq(&[&enc(0x80, &[1; 20]), &enc(0x82, &[1])]));
    assert_eq!(err(parse(&serial)), "AKI: authorityCertIssuer or authorityCertSerialNumber present");
    let short = set_ext(CA, AKI, |e| e.val = seq(&[&enc(0x80, &[1; 19])]));
    assert_eq!(err(parse(&short)), "AKI: want 20 bytes SHA1 hash");
    let none = set_ext(CA, AKI, |e| e.val = seq(&[]));
    assert_eq!(err(parse(&none)), "AKI: Key Identifier missing");
}

#[test]
fn crldp_and_aia_checks() {
    assert_eq!(err(parse(&drop_ext(CA, CRLDP))), "non-TA cert without CRL Distribution Point");
    assert_eq!(err(parse(&set_ext(CA, CRLDP, |e| e.crit = true))), "CRL distribution point extension not non-critical");
    let c = |v: Vec<u8>| parse(&set_ext(CA, CRLDP, |e| e.val = v));
    // The first rsync URI is used; others are ignored; at least one is required.
    let got = c(crldp(&["https://x.net/a.crl", "rsync://x.net/a.crl", "rsync://x.net/b.crl"])).unwrap();
    assert_eq!(got.crl_uri.as_deref(), Some("rsync://x.net/a.crl"));
    assert_eq!(err(c(crldp(&["https://x.net/a.crl"]))), "no rsync URI in CRL distribution point");
    assert_eq!(err(c(crldp(&["rsync://x.net/../a.crl"]))), "CRL distribution point bad location");
    let two = seq(&[&seq(&[&enc(0xa0, &enc(0xa0, &uri("rsync://x/a")))]), &seq(&[&enc(0xa0, &enc(0xa0, &uri("rsync://x/b")))])]);
    assert_eq!(err(c(two)), "CRL distribution point: want 1 element");
    let reasons = seq(&[&seq(&[&enc(0xa0, &enc(0xa0, &uri("rsync://x/a"))), &enc(0x81, &[7, 0x80])])]);
    assert_eq!(err(c(reasons)), "CRL Reasons field disallowed");
    let dns = seq(&[&seq(&[&enc(0xa0, &enc(0xa0, &enc(0x82, b"x.net")))])]);
    assert_eq!(err(c(dns)), "CRL distribution point not URI");

    assert_eq!(err(parse(&drop_ext(CA, AIA))), "non-TA cert without AIA");
    let a = |v: Vec<u8>| parse(&set_ext(CA, AIA, |e| e.val = v));
    assert_eq!(err(a(access(&[(AD_CAREPO, "rsync://x/a/")]))), "AIA: unexpected accessMethod");
    assert_eq!(err(a(access(&[(AD_CAISSUERS, "https://x/a.cer")]))), "AIA: expected caIssuers accessMethod with rsync protocol");
    assert_eq!(a(access(&[(AD_CAISSUERS, "RSYNC://x/a.cer")])).unwrap().aia_uri.as_deref(), Some("RSYNC://x/a.cer"));
}

#[test]
fn ca_sia_checks() {
    let s = |v: Vec<u8>| parse(&set_ext(CA, SIA, |e| e.val = v));
    let repo = "rsync://x.net/r";
    // A caRepository without the trailing slash gets one (cert_ca_sia).
    let ok = s(access(&[(AD_CAREPO, repo), (AD_MFT, "rsync://x.net/r/m.mft")])).unwrap();
    assert_eq!((ok.repo_uri.as_deref(), ok.notify_uri.as_deref()), (Some("rsync://x.net/r/"), None));
    assert_eq!(err(s(access(&[(AD_CAREPO, repo)]))), "SIA: missing caRepository or rpkiManifest");
    assert_eq!(err(s(access(&[(AD_CAREPO, repo), (AD_MFT, "rsync://x.net/q/m.mft")]))), "SIA: conflicting URIs for caRepository and rpkiManifest");
    assert_eq!(err(s(access(&[(AD_CAREPO, repo), (AD_MFT, "rsync://x.net/r/s/m.mft")]))), "SIA: conflicting URIs for caRepository and rpkiManifest");
    assert_eq!(err(s(access(&[(AD_CAREPO, repo), (AD_MFT, "rsync://x.net/r/m.roa")]))), "SIA: not an MFT file");
    assert_eq!(err(s(access(&[(AD_CAREPO, repo), (AD_MFT, "rsync://x.net/r/m~.mft")]))), "SIA: rpkiManifest filename contains invalid characters");
    let base = [(AD_CAREPO, repo), (AD_MFT, "rsync://x.net/r/m.mft")];
    let plus = |extra: (&'static [u8], &'static str)| {
        let mut v = base.to_vec();
        v.push(extra);
        s(access(&v))
    };
    assert_eq!(err(plus((AD_NOTIFY, "http://x.net/n.xml"))), "non-https uri in rpkiNotify");
    assert_eq!(err(plus((AD_CAISSUERS, "rsync://x.net/a.cer"))), "SIA: unexpected accessMethod");
    assert_eq!(err(plus((AD_MFT, "rsync://x.net/r/.m.mft"))), "SIA: rpkiManifest bad location");
    // Later rsync locations are ignored, non-rsync ones too.
    assert_eq!(plus((AD_MFT, "rsync://x.net/r/z.mft")).unwrap().mft_uri.as_deref(), Some("rsync://x.net/r/m.mft"));
    let mut two_notify = base.to_vec();
    two_notify.push((AD_NOTIFY, "https://x.net/n.xml"));
    two_notify.push((AD_NOTIFY, "https://x.net/n.xml"));
    assert_eq!(err(s(access(&two_notify))), "unexpected rpkiNotify accessMethod");
    assert_eq!(err(parse(&drop_ext(CA, SIA))), "cert without SIA");
    assert_eq!(err(parse(&set_ext(CA, SIA, |e| e.crit = true))), "SIA: extension not non-critical");
}

#[test]
fn policy_and_resource_checks() {
    assert_eq!(err(parse(&drop_ext(CA, CP))), "missing certificate policy");
    assert_eq!(err(parse(&set_ext(CA, CP, |e| e.crit = false))), "certificatePolicies: extension not critical");
    let pol = |oid: &[u8], q: &[u8]| seq(&[&seq(&[&enc(0x06, oid), q])]);
    let rpki = [0x2b, 6, 1, 5, 5, 7, 14, 2];
    let cps = seq(&[&seq(&[&enc(0x06, &[0x2b, 6, 1, 5, 5, 7, 2, 1]), &enc(0x16, b"https://x/cps")])]);
    assert!(parse(&set_ext(CA, CP, |e| e.val = pol(&rpki, &cps))).is_ok());
    let unotice = seq(&[&seq(&[&enc(0x06, &[0x2b, 6, 1, 5, 5, 7, 2, 2]), &seq(&[])])]);
    assert_eq!(err(parse(&set_ext(CA, CP, |e| e.val = pol(&rpki, &unotice)))), "certificatePolicies: want CPS");
    assert_eq!(err(parse(&set_ext(CA, CP, |e| e.val = pol(&[0x2b, 6, 1, 5, 5, 7, 14, 3], &[])))), "certificatePolicies: unexpected OID");
    let two = seq(&[&seq(&[&enc(0x06, &rpki)]), &seq(&[&enc(0x06, &rpki)])]);
    assert_eq!(err(parse(&set_ext(CA, CP, |e| e.val = two))), "certificatePolicies: want 1 policy");

    assert_eq!(err(parse(&set_ext(CA, IPADDR, |e| e.crit = false))), "sbgp-ipAddrBlock: extension not critical");
    assert_eq!(err(parse(&set_ext(CA, ASNUM, |e| e.crit = false))), "autonomousSysNum: extension not critical");
    assert!(parse(&drop_ext(CA, ASNUM)).is_ok());
    assert_eq!(err(parse(&drop_ext(&drop_ext(CA, ASNUM), IPADDR))), "cert without IP or AS resources");
    // A malformed resource extension is rejected (resources.rs carries the RFC 3779 rules).
    assert!(parse(&set_ext(CA, IPADDR, |e| e.val = seq(&[]))).is_err());
}

#[test]
fn duplicate_and_libcrypto_cached_extensions() {
    let dup = with_exts(CA, |e| {
        let x = e[ext_pos(e, CP)].clone();
        e.push(x)
    });
    assert_eq!(err(parse(&dup)), "duplicate extension");
    // Proxy certificates are never accepted (libcrypto: invalid with cA, else X509_verify_cert rejects).
    let pci = seq(&[&seq(&[&enc(0x06, &[0x2b, 6, 1, 5, 5, 7, 21, 1])])]);
    assert_eq!(err(parse(&with_exts(CA, |e| e.push(TExt::new(PCI, false, &pci))))), "proxy certificate");
    // A malformed non-critical subjectAltName makes libcrypto mark the cert invalid.
    let bad = with_exts(CA, |e| e.push(TExt::new(SAN, false, &[0x30, 0x03, 0x82, 0x05, 0x00])));
    assert_eq!(err(parse(&bad)), "subjectAltName: truncated content");
    let nc = with_exts(CA, |e| e.push(TExt::new(NC, false, &[0x30, 0x03, 0x82, 0x05, 0x00])));
    assert_eq!(err(parse(&nc)), "nameConstraints: truncated content");
    let ns = with_exts(CA, |e| e.push(TExt::new(NS, false, &[0x04, 0x00])));
    assert_eq!(err(parse(&ns)), "nsCertType: unexpected tag");
    let ns = with_exts(CA, |e| e.push(TExt::new(NS, false, &[0x03, 0x02, 0x07, 0x80])));
    assert!(parse(&ns).is_ok());
    // DER failures carry the field name.
    assert_eq!(err(parse(&set_ext(CA, SKI, |e| e.val = vec![0x05, 0]))), "subjectKeyIdentifier: unexpected tag");
    assert_eq!(err(parse(&set_ext(CA, CP, |e| e.val = vec![0x05, 0]))), "certificatePolicies: unexpected tag");
    let san = seq(&[&enc(0x82, b"x.net")]);
    let two = with_exts(CA, |e| {
        e.push(TExt::new(SAN, false, &san));
        e.push(TExt::new(SAN, false, &san))
    });
    assert_eq!(err(parse(&two)), "duplicate extension");
    // No extensions at all.
    let none = with_tbs(CA, |t| {
        t.pop();
    });
    assert_eq!(err(parse(&none)), "missing KeyUsage");
}

#[test]
fn unique_identifiers_rejected() {
    let c = with_tbs(CA, |t| t.insert(7, enc(0x81, &[0, 1])));
    assert_eq!(err(parse(&c)), "issuer or subject unique identifiers not allowed");
    let c = with_tbs(CA, |t| t.insert(7, enc(0x82, &[0, 1])));
    assert_eq!(err(parse(&c)), "issuer or subject unique identifiers not allowed");
}

#[test]
fn own_ta_and_inherit() {
    let (ta, tal) = own_ta(|_| {});
    let t = parse_ta(&ta, &tal, now()).unwrap();
    assert!(t.verify_signed_by(&tal));
    // The TAL key's AlgorithmIdentifier parameters are not compared (EVP_PKEY_cmp compares keys).
    assert!(parse_ta(&ta, &rsa_spki(&test_rsa_pub(), &[]), now()).is_ok());
    // ta_parse: x509_any_inherits.
    let inherit_as = seq(&[&enc(0xa0, &[5, 0])]);
    let (ta, tal) = own_ta(|p| {
        let mut e = p.exts();
        let i = ext_pos(&e, ASNUM);
        e[i].val = inherit_as;
        p.set_exts(&e)
    });
    assert!(parse(&ta).is_ok());
    assert_eq!(err(parse_ta(&ta, &tal, now())), "Trust anchor IP/AS resources may not inherit");
    let inherit_ip = seq(&[&seq(&[&enc(0x04, &[0, 2]), &[5, 0]])]);
    let (ta, tal) = own_ta(|p| {
        let mut e = p.exts();
        let i = ext_pos(&e, IPADDR);
        e[i].val = inherit_ip;
        p.set_exts(&e)
    });
    assert_eq!(err(parse_ta(&ta, &tal, now())), "Trust anchor IP/AS resources may not inherit");
    // TA with AKI equal to its SKI is fine; with a different AKI it is not self-signed.
    let (ta, tal) = own_ta(|p| {
        let mut e = p.exts();
        let ski = content(&e[ext_pos(&e, SKI)].val);
        e.push(TExt::new(AKI, false, &seq(&[&enc(0x80, &ski)])));
        p.set_exts(&e)
    });
    assert_eq!(parse_ta(&ta, &tal, now()).unwrap().aki, Some(parse(&ta).unwrap().ski));
    let (ta, _) = own_ta(|p| {
        let mut e = p.exts();
        e.push(TExt::new(AKI, false, &seq(&[&enc(0x80, &[9; 20])])));
        p.set_exts(&e)
    });
    assert_eq!(err(parse(&ta)), "self-issued cert with AKI-SKI mismatch");
}

#[test]
fn signature_length_must_equal_modulus_length() {
    // libcrypto rsa_sign.c ossl_rsa_verify: RSA_R_WRONG_SIGNATURE_LENGTH unless siglen == RSA_size.
    // Find a serial whose signature starts with a zero byte, then strip that byte: the integer value
    // is unchanged, the length is 255 and the signature is rejected.
    let pubk = test_rsa_pub();
    let (_, tal) = own_ta(|_| {});
    for s in 1u32..5000 {
        let der = rekey(TA, &pubk, |p| p.tbs[1] = enc(0x02, &(0x10_0000 + s).to_be_bytes()[1..]));
        let mut p = split(&der);
        let sig = content(&p.sig);
        if sig[1] != 0 {
            continue;
        }
        let mut short = vec![0u8];
        short.extend_from_slice(&sig[2..]);
        p.sig = enc(0x03, &short);
        assert!(parse(&der).unwrap().verify_signed_by(&tal));
        let c = parse(&p.join()).unwrap();
        assert_eq!(c.sig.len(), 255);
        assert_eq!(c.verify(&tal).unwrap_err().to_string(), "signature length differs from modulus length");
        assert!(!c.verify_signed_by(&tal));
        assert_eq!(err(parse_ta(&p.join(), &tal, now())), "signature length differs from modulus length");
        // One byte too long (a leading zero beyond the modulus length) is rejected likewise.
        let mut long = vec![0u8, 0, 0];
        long.extend_from_slice(&sig[2..]);
        p.sig = enc(0x03, &long);
        let c = parse(&p.join()).unwrap();
        assert_eq!(c.verify(&tal).unwrap_err().to_string(), "signature length differs from modulus length");
        // A wrong signature of the right length.
        let mut bad = sig.to_vec();
        bad[256] ^= 1;
        p.sig = enc(0x03, &bad);
        assert_eq!(parse(&p.join()).unwrap().verify(&tal).unwrap_err().to_string(), "failed to verify signature");
        return;
    }
    panic!("no signature with a leading zero byte found");
}

/// `n` nested SEQUENCEs (`n` constructed levels in total), built without quadratic copying.
fn nested(n: usize) -> Vec<u8> {
    // Lengths from the innermost (empty) SEQUENCE outwards.
    let mut lens = vec![0usize];
    for _ in 1..n {
        let l = *lens.last().unwrap();
        lens.push(2 + l + enc_len_extra(l));
    }
    let mut v = vec![];
    for &l in lens.iter().rev() {
        v.push(0x30);
        if l < 0x80 {
            v.push(l as u8);
        } else {
            let b = l.to_be_bytes();
            let i = b.iter().position(|&x| x != 0).unwrap();
            v.push(0x80 | (b.len() - i) as u8);
            v.extend_from_slice(&b[i..]);
        }
    }
    v
}

/// Extra length octets beyond the short form for a content length `l`.
fn enc_len_extra(l: usize) -> usize {
    if l < 0x80 {
        0
    } else {
        let b = l.to_be_bytes();
        b.len() - b.iter().position(|&x| x != 0).unwrap()
    }
}

#[test]
fn well_formed_nesting_is_bounded() {
    assert_eq!(nested(3), vec![0x30, 4, 0x30, 2, 0x30, 0]);
    // libcrypto ASN1_MAX_CONSTRUCTED_NEST = 30 constructed levels.
    assert_eq!(well_formed(&nested(30), 0), Ok(()));
    assert_eq!(well_formed(&nested(31), 0), Err(DerError("nesting too deep")));
    // Hostile depth fails cleanly instead of exhausting the stack.
    let deep = nested(1_000_000);
    assert_eq!(well_formed(&deep, 0), Err(DerError("nesting too deep")));
    // Through a real extension: the subjectAltName value is the first level.
    let san = |v: &[u8]| parse(&with_exts(CA, |e| e.push(TExt::new(SAN, false, v))));
    assert!(san(&nested(30)).is_ok());
    assert_eq!(err(san(&nested(31))), "subjectAltName: nesting too deep");
    assert_eq!(err(san(&deep)), "subjectAltName: nesting too deep");
    // AKI authorityCertIssuer: AKI SEQUENCE and [1] are two levels, so 28 more are allowed.
    let aki = |n: usize| {
        let mut inner = nested(n);
        inner = enc(0xa1, &inner);
        set_ext(CA, AKI, |e| e.val = seq(&[&enc(0x80, &[1; 20]), &inner]))
    };
    assert_eq!(err(parse(&aki(28))), "AKI: authorityCertIssuer or authorityCertSerialNumber present");
    assert_eq!(err(parse(&aki(29))), "authorityKeyIdentifier: nesting too deep");
}
