//! A synthetic RPKI repository for the validation-walk tests: a trust anchor, CAs, CRLs, manifests and ROAs
//! built from scratch in rpki-client's cache layout and signed with the test-only keys in
//! `tests/data/objects/synth-keys` (`k00`..`k14`; `k14` signs every EE certificate). Everything lives below
//! `rsync://synth.test/repo/<ca name>/`; the TAL is `synth.tal`.
#![allow(dead_code)]

use super::common::data_dir;
use irrd_core::Prefix;
use irrd_rpki::tal;
use irrd_rpki::validate::TrustAnchor;
use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use std::path::Path;

pub const HOST: &str = "synth.test";
const EE_KEY: usize = 14;
const DAY: i64 = 86_400;

// OIDs (contents).
const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
const SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11];
const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const CN: &[u8] = &[0x55, 4, 3];
const SKI: &[u8] = &[0x55, 0x1d, 0x0e];
const AKI: &[u8] = &[0x55, 0x1d, 0x23];
const KU: &[u8] = &[0x55, 0x1d, 0x0f];
const BC: &[u8] = &[0x55, 0x1d, 0x13];
const CRLDP: &[u8] = &[0x55, 0x1d, 0x1f];
const CP: &[u8] = &[0x55, 0x1d, 0x20];
const CRL_NUMBER: &[u8] = &[0x55, 0x1d, 0x14];
const AIA: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 1];
const SIA: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 11];
const IPADDR: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 7];
const ASNUM: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 8];
const RPKI_POLICY: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 14, 2];
const AD_CAISSUERS: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 2];
const AD_CAREPO: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 5];
const AD_MFT: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 10];
const AD_SIGNED_OBJECT: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 11];
const AD_NOTIFY: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 13];
const EKU: &[u8] = &[0x55, 0x1d, 0x25];
const NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];
const KP_BGPSEC_ROUTER: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 30];
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];
const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2];
const CT_ROA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 16, 1, 24];
const CT_MFT: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 16, 1, 26];
const ATTR_CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 3];
const ATTR_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 4];
const ATTR_SIGNING_TIME: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 5];

// ---- DER ----

pub fn enc(tag: u8, c: &[u8]) -> Vec<u8> {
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

fn oid(o: &[u8]) -> Vec<u8> {
    enc(0x06, o)
}

/// A non-negative INTEGER, minimally encoded.
fn int(n: u64) -> Vec<u8> {
    let b = n.to_be_bytes();
    let i = b.iter().position(|&x| x != 0).unwrap_or(7);
    let mut c = b[i..].to_vec();
    if c[0] & 0x80 != 0 {
        c.insert(0, 0);
    }
    enc(0x02, &c)
}

fn bits(unused: u8, d: &[u8]) -> Vec<u8> {
    let mut c = vec![unused];
    c.extend_from_slice(d);
    enc(0x03, &c)
}

fn civil(t: i64) -> (i64, i64, i64, i64, i64, i64) {
    let (days, secs) = (t.div_euclid(DAY), t.rem_euclid(DAY));
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d, secs / 3600, secs % 3600 / 60, secs % 60)
}

fn utc(t: i64) -> Vec<u8> {
    let (y, m, d, hh, mm, ss) = civil(t);
    enc(0x17, format!("{:02}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z", y % 100).as_bytes())
}

fn gen_time(t: i64) -> Vec<u8> {
    let (y, m, d, hh, mm, ss) = civil(t);
    enc(0x18, format!("{y:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z").as_bytes())
}

fn name(cn: &str) -> Vec<u8> {
    seq(&[&enc(0x31, &seq(&[&oid(CN), &enc(0x13, cn.as_bytes())]))])
}

fn ext(o: &[u8], critical: bool, v: &[u8]) -> Vec<u8> {
    if critical {
        seq(&[&oid(o), &[0x01, 0x01, 0xff], &enc(0x04, v)])
    } else {
        seq(&[&oid(o), &enc(0x04, v)])
    }
}

fn uri_ad(method: &[u8], uri: &str) -> Vec<u8> {
    seq(&[&oid(method), &enc(0x86, uri.as_bytes())])
}

fn sha256(d: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, d).as_ref().to_vec()
}

// ---- keys ----

pub struct Key {
    kp: RsaKeyPair,
    rsa_pub: Vec<u8>,
}

impl Key {
    fn load(i: usize) -> Key {
        let der = std::fs::read(data_dir().join(format!("objects/synth-keys/k{i:02}.der"))).unwrap();
        let kp = RsaKeyPair::from_der(&der).unwrap();
        let rsa_pub = kp.public().as_ref().to_vec();
        Key { kp, rsa_pub }
    }

    pub fn spki(&self) -> Vec<u8> {
        seq(&[&seq(&[&oid(RSA), &[0x05, 0x00]]), &bits(0, &self.rsa_pub)])
    }

    pub fn ski(&self) -> Vec<u8> {
        ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &self.rsa_pub).as_ref().to_vec()
    }

    fn sign(&self, d: &[u8]) -> Vec<u8> {
        let mut s = vec![0u8; self.kp.public().modulus_len()];
        self.kp.sign(&RSA_PKCS1_SHA256, &ring::rand::SystemRandom::new(), d, &mut s).unwrap();
        s
    }
}

// ---- resources ----

/// RFC 3779 resources of a certificate.
#[derive(Clone)]
pub enum Res {
    /// IPv4, IPv6 and AS numbers all inherit.
    Inherit,
    /// Prefixes (IPv4 then IPv6, each list sorted) and AS ranges; an empty list leaves that part out.
    Set { prefixes: Vec<&'static str>, asns: Vec<(u32, u32)> },
}

impl Res {
    pub fn all() -> Res {
        Res::Set { prefixes: vec!["0.0.0.0/0", "::/0"], asns: vec![(0, u32::MAX)] }
    }
}

fn prefix_bits(p: &str) -> Vec<u8> {
    let p = Prefix::parse(p).unwrap();
    let width = if p.v6 { 16 } else { 4 };
    let n = usize::from(p.len).div_ceil(8);
    let full = p.net.to_be_bytes();
    let bytes = &full[16 - width..16 - width + n];
    bits((8 - p.len % 8) % 8, bytes)
}

fn ip_ext(res: &Res) -> Option<Vec<u8>> {
    match res {
        Res::Inherit => Some(seq(&[
            &seq(&[&enc(0x04, &[0, 1]), &[0x05, 0x00]]),
            &seq(&[&enc(0x04, &[0, 2]), &[0x05, 0x00]]),
        ])),
        Res::Set { prefixes, .. } => {
            let v4: Vec<u8> = prefixes.iter().filter(|p| !p.contains(':')).flat_map(|p| prefix_bits(p)).collect();
            let v6: Vec<u8> = prefixes.iter().filter(|p| p.contains(':')).flat_map(|p| prefix_bits(p)).collect();
            let mut fams = vec![];
            if !v4.is_empty() {
                fams.push(seq(&[&enc(0x04, &[0, 1]), &enc(0x30, &v4)]));
            }
            if !v6.is_empty() {
                fams.push(seq(&[&enc(0x04, &[0, 2]), &enc(0x30, &v6)]));
            }
            (!fams.is_empty()).then(|| enc(0x30, &fams.concat()))
        }
    }
}

fn as_ext(res: &Res) -> Option<Vec<u8>> {
    match res {
        Res::Inherit => Some(seq(&[&enc(0xa0, &[0x05, 0x00])])),
        Res::Set { asns, .. } if asns.is_empty() => None,
        Res::Set { asns, .. } => {
            let ids: Vec<u8> = asns
                .iter()
                .flat_map(|&(lo, hi)| {
                    if lo == hi {
                        int(lo.into())
                    } else {
                        seq(&[&int(lo.into()), &int(hi.into())])
                    }
                })
                .collect();
            Some(seq(&[&enc(0xa0, &enc(0x30, &ids))]))
        }
    }
}

// ---- certificates, CRLs, signed objects ----

pub enum Kind {
    Ta,
    Ca,
    Ee,
    /// BGPsec router certificate (RFC 8209): EKU id-kp-bgpsec-router, no SIA.
    Router,
}

pub struct CertSpec<'a> {
    pub kind: Kind,
    pub serial: u64,
    pub issuer: &'a str,
    pub subject: &'a str,
    pub not_before: i64,
    pub not_after: i64,
    pub key: &'a Key,
    pub issuer_key: &'a Key,
    /// CRL distribution point and caIssuers URIs (not on a TA).
    pub crl: Option<String>,
    pub aia: Option<String>,
    /// SIA access descriptions.
    pub sia: Vec<(&'static [u8], String)>,
    pub res: Res,
    /// Further extensions, appended as given.
    pub extra: Vec<Vec<u8>>,
    /// SubjectPublicKeyInfo and the key bits it holds, instead of `key`'s (a router's EC key).
    pub spki: Option<(Vec<u8>, Vec<u8>)>,
}

pub fn cert(s: &CertSpec) -> Vec<u8> {
    let (spki, ski) = match &s.spki {
        Some((spki, bits)) => {
            (spki.clone(), ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, bits).as_ref().to_vec())
        }
        None => (s.key.spki(), s.key.ski()),
    };
    let mut exts = vec![ext(SKI, false, &enc(0x04, &ski))];
    if !matches!(s.kind, Kind::Ta) {
        exts.push(ext(AKI, false, &seq(&[&enc(0x80, &s.issuer_key.ski())])));
    }
    match s.kind {
        Kind::Ta | Kind::Ca => {
            exts.push(ext(BC, true, &seq(&[&[0x01, 0x01, 0xff]])));
            exts.push(ext(KU, true, &bits(1, &[0x06])));
        }
        Kind::Ee => exts.push(ext(KU, true, &bits(7, &[0x80]))),
        Kind::Router => {
            exts.push(ext(KU, true, &bits(7, &[0x80])));
            exts.push(ext(EKU, false, &seq(&[&oid(KP_BGPSEC_ROUTER)])));
        }
    }
    if let Some(a) = &s.aia {
        exts.push(ext(AIA, false, &seq(&[&uri_ad(AD_CAISSUERS, a)])));
    }
    let sia: Vec<u8> = s.sia.iter().flat_map(|(m, u)| uri_ad(m, u)).collect();
    if !matches!(s.kind, Kind::Router) {
        exts.push(ext(SIA, false, &enc(0x30, &sia)));
    }
    if let Some(c) = &s.crl {
        exts.push(ext(CRLDP, false, &seq(&[&seq(&[&enc(0xa0, &enc(0xa0, &enc(0x86, c.as_bytes())))])])));
    }
    exts.push(ext(CP, true, &seq(&[&seq(&[&oid(RPKI_POLICY)])])));
    if let Some(ip) = ip_ext(&s.res) {
        exts.push(ext(IPADDR, true, &ip));
    }
    if let Some(a) = as_ext(&s.res) {
        exts.push(ext(ASNUM, true, &a));
    }
    exts.extend(s.extra.iter().cloned());
    let alg = seq(&[&oid(SHA256_RSA), &[0x05, 0x00]]);
    let tbs = seq(&[
        &enc(0xa0, &int(2)),
        &int(s.serial),
        &alg,
        &name(s.issuer),
        &seq(&[&utc(s.not_before), &utc(s.not_after)]),
        &name(s.subject),
        &spki,
        &enc(0xa3, &enc(0x30, &exts.concat())),
    ]);
    let sig = s.issuer_key.sign(&tbs);
    seq(&[&tbs, &alg, &bits(0, &sig)])
}

pub fn crl(issuer: &str, key: &Key, number: u64, this: i64, next: i64, revoked: &[u64]) -> Vec<u8> {
    let alg = seq(&[&oid(SHA256_RSA), &[0x05, 0x00]]);
    let mut parts = vec![int(1), alg.clone(), name(issuer), utc(this), utc(next)];
    if !revoked.is_empty() {
        let list: Vec<u8> = revoked.iter().flat_map(|&s| seq(&[&int(s), &utc(this)])).collect();
        parts.push(enc(0x30, &list));
    }
    let exts = [ext(AKI, false, &seq(&[&enc(0x80, &key.ski())])), ext(CRL_NUMBER, false, &int(number))].concat();
    parts.push(enc(0xa0, &enc(0x30, &exts)));
    let tbs = enc(0x30, &parts.concat());
    let sig = key.sign(&tbs);
    seq(&[&tbs, &alg, &bits(0, &sig)])
}

/// A non-critical nameConstraints extension whose excludedSubtrees is the directoryName CN=`cn`.
pub fn name_constraints_excluding(cn: &str) -> Vec<u8> {
    let subtree = seq(&[&enc(0xa4, &name(cn))]);
    ext(NAME_CONSTRAINTS, false, &seq(&[&enc(0xa1, &subtree)]))
}

/// A fresh EC P-256 key: (SubjectPublicKeyInfo, the uncompressed point).
fn ec_key() -> (Vec<u8>, Vec<u8>) {
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let point = kp.public_key().as_ref().to_vec();
    (seq(&[&seq(&[&oid(EC_PUBLIC_KEY), &oid(PRIME256V1)]), &bits(0, &point)]), point)
}

/// A CMS signed object (RFC 6488) of type `ct` around `econtent`, signed by the EE key.
pub fn cms(ct: &[u8], econtent: &[u8], ee_cert: &[u8], ee_key: &Key, signing_time: i64) -> Vec<u8> {
    let attr = |o: &[u8], v: &[u8]| seq(&[&oid(o), &enc(0x31, v)]);
    let mut attrs = [
        attr(ATTR_CONTENT_TYPE, &oid(ct)),
        attr(ATTR_SIGNING_TIME, &utc(signing_time)),
        attr(ATTR_MESSAGE_DIGEST, &enc(0x04, &sha256(econtent))),
    ];
    attrs.sort();
    let set = enc(0x31, &attrs.concat());
    let sig = ee_key.sign(&set);
    let mut signed_attrs = set;
    signed_attrs[0] = 0xa0;
    let sha256_alg = seq(&[&oid(SHA256)]);
    let si = seq(&[
        &int(3),
        &enc(0x80, &ee_key.ski()),
        &sha256_alg,
        &signed_attrs,
        &seq(&[&oid(SHA256_RSA), &[0x05, 0x00]]),
        &enc(0x04, &sig),
    ]);
    let sd = seq(&[
        &int(3),
        &enc(0x31, &sha256_alg),
        &seq(&[&oid(ct), &enc(0xa0, &enc(0x04, econtent))]),
        &enc(0xa0, ee_cert),
        &enc(0x31, &si),
    ]);
    seq(&[&oid(SIGNED_DATA), &enc(0xa0, &sd)])
}

// ---- the repository ----

/// One CA (or the trust anchor) and the files of its publication point.
pub struct Ca {
    pub name: String,
    /// rsync host of its publication point.
    pub host: String,
    /// Serial of its own certificate.
    pub serial: u64,
    pub key: usize,
    /// Where the CA's own certificate is published.
    pub cert_uri: String,
    /// Its own certificate.
    pub cert: Vec<u8>,
    /// Objects it issued that go into its publication point: (file name, contents).
    pub files: Vec<(String, Vec<u8>)>,
    /// Serials to put on its CRL.
    pub revoked: Vec<u64>,
}

impl Ca {
    pub fn dir_uri(&self) -> String {
        format!("rsync://{}/repo/{}/", self.host, self.name)
    }
    pub fn mft_uri(&self) -> String {
        format!("{}ca.mft", self.dir_uri())
    }
    pub fn crl_uri(&self) -> String {
        format!("{}ca.crl", self.dir_uri())
    }
}

/// Where [`Synth::publish`] writes.
#[derive(Clone, Copy)]
pub enum Tree {
    Valid,
    /// The rsync fresh tree, `.rsync/`.
    Fresh,
}

pub struct Synth {
    pub keys: Vec<Key>,
    pub now: i64,
    serial: u64,
}

impl Synth {
    pub fn new(now: i64) -> Synth {
        Synth { keys: (0..=EE_KEY).map(Key::load).collect(), now, serial: 1 }
    }

    fn next_serial(&mut self) -> u64 {
        self.serial += 1;
        self.serial
    }

    /// The trust anchor (key `key`), written to `<cache>/ta/synth/ta.cer`, and its TAL.
    pub fn ta(&mut self, cache: &Path, key: usize) -> (Ca, TrustAnchor) {
        let mut ta = Ca {
            name: "ta".into(),
            host: HOST.into(),
            serial: 1,
            key,
            cert_uri: format!("rsync://{HOST}/ta/ta.cer"),
            cert: vec![],
            files: vec![],
            revoked: vec![],
        };
        let k = &self.keys[key];
        ta.cert = cert(&CertSpec {
            kind: Kind::Ta,
            serial: 1,
            issuer: "ta",
            subject: "ta",
            not_before: self.now - 30 * DAY,
            not_after: self.now + 365 * DAY,
            key: k,
            issuer_key: k,
            crl: None,
            aia: None,
            sia: vec![(AD_CAREPO, ta.dir_uri()), (AD_MFT, ta.mft_uri())],
            res: Res::all(),
            extra: vec![],
            spki: None,
        });
        let dir = cache.join("ta/synth");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ta.cer"), &ta.cert).unwrap();
        let tal_text = format!("{}\n\n{}\n", ta.cert_uri, irrd_rpki::b64::encode(&k.spki()));
        let tal = tal::parse("synth.tal", tal_text.as_bytes()).unwrap();
        (ta, TrustAnchor { file: "synth.tal".into(), tal, constraints: None })
    }

    /// A CA named `name` with key `key` and resources `res`, issued by `parent` (its certificate goes into
    /// the parent's publication point).
    pub fn ca(&mut self, parent: &mut Ca, key: usize, name: &str, res: Res) -> Ca {
        self.ca_with(parent, key, name, res, HOST, vec![])
    }

    /// [`Synth::ca`] publishing at `rsync://<host>/repo/<name>/`, with `extra` extensions.
    pub fn ca_with(
        &mut self,
        parent: &mut Ca,
        key: usize,
        name: &str,
        res: Res,
        host: &str,
        extra: Vec<Vec<u8>>,
    ) -> Ca {
        self.ca_at(parent, key, name, res, host, None, extra)
    }

    /// A trust anchor (key `key`) publishing at `rsync://<host>/repo/ta/`, with an RRDP notification URI
    /// if given; its certificate is meant to be served at `rsync://<host>/repo/ta.cer`. Nothing is written.
    pub fn ta_at(&mut self, key: usize, host: &str, notify: Option<&str>) -> Ca {
        let mut ta = Ca {
            name: "ta".into(),
            host: host.into(),
            serial: 1,
            key,
            cert_uri: format!("rsync://{host}/repo/ta.cer"),
            cert: vec![],
            files: vec![],
            revoked: vec![],
        };
        let k = &self.keys[key];
        let mut sia = vec![(AD_CAREPO, ta.dir_uri()), (AD_MFT, ta.mft_uri())];
        sia.extend(notify.map(|n| (AD_NOTIFY, n.to_string())));
        ta.cert = cert(&CertSpec {
            kind: Kind::Ta,
            serial: 1,
            issuer: "ta",
            subject: "ta",
            not_before: self.now - 30 * DAY,
            not_after: self.now + 365 * DAY,
            key: k,
            issuer_key: k,
            crl: None,
            aia: None,
            sia,
            res: Res::all(),
            extra: vec![],
            spki: None,
        });
        ta
    }

    /// [`Synth::ca_with`] with an RRDP notification URI in the SIA if given.
    #[allow(clippy::too_many_arguments)]
    pub fn ca_at(
        &mut self,
        parent: &mut Ca,
        key: usize,
        name: &str,
        res: Res,
        host: &str,
        notify: Option<&str>,
        extra: Vec<Vec<u8>>,
    ) -> Ca {
        let serial = self.next_serial();
        let mut ca = Ca {
            name: name.into(),
            host: host.into(),
            serial,
            key,
            cert_uri: format!("{}{name}.cer", parent.dir_uri()),
            cert: vec![],
            files: vec![],
            revoked: vec![],
        };
        ca.cert = cert(&CertSpec {
            kind: Kind::Ca,
            serial,
            issuer: &parent.name,
            subject: name,
            not_before: self.now - 30 * DAY,
            not_after: self.now + 365 * DAY,
            key: &self.keys[key],
            issuer_key: &self.keys[parent.key],
            crl: Some(parent.crl_uri()),
            aia: Some(parent.cert_uri.clone()),
            sia: [vec![(AD_CAREPO, ca.dir_uri()), (AD_MFT, ca.mft_uri())], notify.map(|n| (AD_NOTIFY, n.to_string())).into_iter().collect()].concat(),
            res,
            extra,
            spki: None,
        });
        parent.files.push((format!("{name}.cer"), ca.cert.clone()));
        ca
    }

    fn ee(&mut self, ca: &Ca, object_uri: String, res: Res) -> (u64, Vec<u8>) {
        let serial = self.next_serial();
        let der = cert(&CertSpec {
            kind: Kind::Ee,
            serial,
            issuer: &ca.name,
            subject: &format!("ee{serial}"),
            not_before: self.now - DAY,
            not_after: self.now + 30 * DAY,
            key: &self.keys[EE_KEY],
            issuer_key: &self.keys[ca.key],
            crl: Some(ca.crl_uri()),
            aia: Some(ca.cert_uri.clone()),
            sia: vec![(AD_SIGNED_OBJECT, object_uri)],
            res,
            extra: vec![],
            spki: None,
        });
        (serial, der)
    }

    /// A self-signed certificate (a trust anchor's form) with key `key`, as it would be published at
    /// `ca`'s publication point under `file`.
    pub fn self_signed(&mut self, ca: &Ca, key: usize, file: &str) -> Vec<u8> {
        let serial = self.next_serial();
        let dir = format!("{}{}/", ca.dir_uri(), file.trim_end_matches(".cer"));
        cert(&CertSpec {
            kind: Kind::Ta,
            serial,
            issuer: file,
            subject: file,
            not_before: self.now - DAY,
            not_after: self.now + 30 * DAY,
            key: &self.keys[key],
            issuer_key: &self.keys[key],
            crl: None,
            aia: None,
            sia: vec![(AD_CAREPO, dir.clone()), (AD_MFT, format!("{dir}x.mft"))],
            res: Res::all(),
            extra: vec![],
            spki: None,
        })
    }

    /// A BGPsec router certificate for `asid` with a fresh EC key, issued by `ca` as `file`.
    pub fn router(&mut self, ca: &mut Ca, file: &str, asid: u32) {
        let serial = self.next_serial();
        let der = cert(&CertSpec {
            kind: Kind::Router,
            serial,
            issuer: &ca.name,
            subject: &format!("router{serial}"),
            not_before: self.now - DAY,
            not_after: self.now + 30 * DAY,
            key: &self.keys[EE_KEY],
            issuer_key: &self.keys[ca.key],
            crl: Some(ca.crl_uri()),
            aia: Some(ca.cert_uri.clone()),
            sia: vec![],
            res: Res::Set { prefixes: vec![], asns: vec![(asid, asid)] },
            extra: vec![],
            spki: Some(ec_key()),
        });
        ca.files.push((file.into(), der));
    }

    /// A ROA `file` in `ca`'s publication point for `asid` and `prefixes` (maxLength = prefix length).
    /// Returns the EE certificate's serial.
    pub fn roa(&mut self, ca: &mut Ca, file: &str, asid: u32, prefixes: &[&'static str]) -> u64 {
        let (serial, der) = self.roa_der(ca, &ca.dir_uri(), file, asid, prefixes, prefixes);
        ca.files.push((file.into(), der));
        serial
    }

    /// A ROA signed by `signer` whose EE certificate holds `ee_prefixes` and names `<dir_uri><file>` as its
    /// location: (EE serial, DER). Nothing is added to a publication point.
    pub fn roa_der(
        &mut self,
        signer: &Ca,
        dir_uri: &str,
        file: &str,
        asid: u32,
        prefixes: &[&'static str],
        ee_prefixes: &[&'static str],
    ) -> (u64, Vec<u8>) {
        let (serial, ee) =
            self.ee(signer, format!("{dir_uri}{file}"), Res::Set { prefixes: ee_prefixes.to_vec(), asns: vec![] });
        let v4: Vec<u8> = prefixes
            .iter()
            .filter(|p| !p.contains(':'))
            .flat_map(|p| seq(&[&prefix_bits(p)]))
            .collect();
        let v6: Vec<u8> = prefixes
            .iter()
            .filter(|p| p.contains(':'))
            .flat_map(|p| seq(&[&prefix_bits(p)]))
            .collect();
        let mut fams = vec![];
        if !v4.is_empty() {
            fams.push(seq(&[&enc(0x04, &[0, 1]), &enc(0x30, &v4)]));
        }
        if !v6.is_empty() {
            fams.push(seq(&[&enc(0x04, &[0, 2]), &enc(0x30, &v6)]));
        }
        let econtent = seq(&[&int(asid.into()), &enc(0x30, &fams.concat())]);
        (serial, cms(CT_ROA, &econtent, &ee, &self.keys[EE_KEY], self.now - DAY))
    }

    /// Write `ca`'s publication point (its listed files, CRL and manifest number `number`) into `tree`.
    pub fn publish(&mut self, cache: &Path, ca: &Ca, tree: Tree, number: u64, this: i64, next: i64) {
        let base = match tree {
            Tree::Valid => cache.join(format!("{}/repo/{}", ca.host, ca.name)),
            Tree::Fresh => cache.join(format!(".rsync/{}/repo/{}", ca.host, ca.name)),
        };
        std::fs::create_dir_all(&base).unwrap();
        let key = &self.keys[ca.key];
        let crl_der = crl(&ca.name, key, number, this, next, &ca.revoked);
        let mut list: Vec<(String, Vec<u8>)> = ca.files.clone();
        list.push(("ca.crl".into(), crl_der));
        for (f, d) in &list {
            std::fs::write(base.join(f), d).unwrap();
        }
        let (_, ee) = self.ee(ca, ca.mft_uri(), Res::Inherit);
        let entries: Vec<u8> = list
            .iter()
            .flat_map(|(f, d)| seq(&[&enc(0x16, f.as_bytes()), &bits(0, &sha256(d))]))
            .collect();
        let econtent = seq(&[&int(number), &gen_time(this), &gen_time(next), &oid(SHA256), &enc(0x30, &entries)]);
        let mft = cms(CT_MFT, &econtent, &ee, &self.keys[EE_KEY], this);
        std::fs::write(base.join("ca.mft"), mft).unwrap();
    }

    /// Publish into the valid tree with the default times (issued a day ago, next update in a week).
    pub fn publish_valid(&mut self, cache: &Path, ca: &Ca) {
        let now = self.now;
        self.publish(cache, ca, Tree::Valid, 1, now - DAY, now + 7 * DAY);
    }
}
