use super::*;
use crate::der::Reader;
use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};

const ROA: &[u8] = include_bytes!("../../tests/data/objects/lir-ca.roa");
const MFT: &[u8] = include_bytes!("../../tests/data/objects/lir-ca.mft");
const ASA: &[u8] = include_bytes!("../../tests/data/objects/lir-ca.asa");
const LIR: &[u8] = include_bytes!("../../tests/data/objects/lir-ca.cer");
const TEST_KEY: &[u8] = include_bytes!("../../tests/data/objects/test-rsa2048.der");

const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
const SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11];
const SHA1_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 5];
const SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const SKI: &[u8] = &[0x55, 0x1d, 0x0e];
/// id-aa-binarySigningTime (1.2.840.113549.1.9.16.2.46), RFC 6019.
const BINARY_SIGNING_TIME: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 16, 2, 46];

const ROA_ECONTENT: &str = "301A020303259E3013301104020001300B30090304022D8AE4020118";
/// 261025144126Z, the ROA's signing-time.
const ROA_SIGNING_TIME: i64 = 1_792_939_286;
const ROA_PATH: &str =
    "rpki.ripe.net/repository/DEFAULT/1c/493283-e6cd-41bb-b5bc-78f60522d035/1/B8yRPntqYPZUIAOWbomL0gXakqg.roa";

pub(crate) fn h(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// DER TLV with a minimal length.
pub(crate) fn enc(tag: u8, c: &[u8]) -> Vec<u8> {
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

pub(crate) fn seq(parts: &[&[u8]]) -> Vec<u8> {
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

fn sha1(d: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, d).as_ref().to_vec()
}

fn sha256(d: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, d).as_ref().to_vec()
}

fn alg(oid: &[u8], params: &[u8]) -> Vec<u8> {
    seq(&[&enc(0x06, oid), params])
}

/// An Attribute with the given values (whole TLVs).
fn attr(oid: &[u8], vals: &[&[u8]]) -> Vec<u8> {
    seq(&[&enc(0x06, oid), &enc(0x31, &vals.concat())])
}

fn err(r: Result<Signed, Reject>) -> String {
    r.expect_err("expected an error").to_string()
}

/// A signed object split for mutation: the ContentInfo contentType, the SignedData elements and the
/// SignerInfo elements (all whole TLVs). The last SignedData element (signerInfos) is rebuilt from `si`
/// by `join` unless `sis` is set.
#[derive(Clone)]
struct Cms {
    ct: Vec<u8>,
    sd: Vec<Vec<u8>>,
    si: Vec<Vec<u8>>,
    sis: Option<Vec<u8>>,
}

fn split(der: &[u8]) -> Cms {
    let ci = elems(&content(der));
    let sd = elems(&content(&content(&ci[1])));
    let sis = elems(&content(sd.last().unwrap()));
    assert_eq!(sis.len(), 1);
    Cms { ct: ci[0].clone(), sd, si: elems(&content(&sis[0])), sis: None }
}

impl Cms {
    fn join(&self) -> Vec<u8> {
        let mut sd = self.sd.clone();
        let n = sd.len();
        sd[n - 1] = self.sis.clone().unwrap_or_else(|| enc(0x31, &enc(0x30, &self.si.concat())));
        seq(&[&self.ct, &enc(0xa0, &enc(0x30, &sd.concat()))])
    }
    fn pos(&self, tag: u8) -> Option<usize> {
        self.sd.iter().position(|e| e[0] == tag)
    }
    fn certs(&self) -> Vec<Vec<u8>> {
        elems(&content(&self.sd[self.pos(0xa0).unwrap()]))
    }
    fn set_certs(&mut self, certs: &[Vec<u8>]) {
        let i = self.pos(0xa0).unwrap();
        self.sd[i] = enc(0xa0, &certs.concat());
    }
    /// Insert an element (e.g. the crls `[1]`) before signerInfos.
    fn insert_before_signers(&mut self, e: Vec<u8>) {
        let n = self.sd.len();
        self.sd.insert(n - 1, e);
    }
    fn attrs(&self) -> Vec<Vec<u8>> {
        assert_eq!(self.si[3][0], 0xa0);
        elems(&content(&self.si[3]))
    }
    fn set_attrs(&mut self, attrs: &[Vec<u8>]) {
        self.si[3] = enc(0xa0, &attrs.concat());
    }
    fn attr_pos(&self, oid: &[u8]) -> usize {
        self.attrs().iter().position(|a| content(&elems(&content(a))[0]) == oid).unwrap()
    }
    fn map_attrs(&mut self, f: impl FnOnce(&mut Vec<Vec<u8>>)) {
        let mut a = self.attrs();
        f(&mut a);
        self.set_attrs(&a);
    }
    fn encap(&self) -> Vec<Vec<u8>> {
        elems(&content(&self.sd[2]))
    }
    fn econtent(&self) -> Vec<u8> {
        content(&content(&self.encap()[1]))
    }
    fn set_encap(&mut self, parts: &[Vec<u8>]) {
        self.sd[2] = enc(0x30, &parts.concat());
    }
    /// Replace the eContent and update the message-digest attribute to match.
    fn set_econtent_and_digest(&mut self, ec: &[u8]) {
        let e = self.encap();
        self.set_encap(&[e[0].clone(), enc(0xa0, &enc(0x04, ec))]);
        let i = self.attr_pos(oids::MESSAGE_DIGEST);
        self.map_attrs(|a| a[i] = attr(oids::MESSAGE_DIGEST, &[&enc(0x04, &sha256(ec))]));
    }
    /// Re-key the EE certificate with the test key (SPKI and SKI; its own signature is left alone, as
    /// `parse` does not check it) and point the SID at it.
    fn own_key(&mut self) {
        let pubk = RsaKeyPair::from_der(TEST_KEY).unwrap().public().as_ref().to_vec();
        let cert = self.certs()[0].clone();
        let outer = elems(&content(&cert));
        let mut tbs = elems(&content(&outer[0]));
        let mut bits = vec![0u8];
        bits.extend_from_slice(&pubk);
        tbs[6] = seq(&[&alg(RSA, &[5, 0]), &enc(0x03, &bits)]);
        let xi = tbs.iter().position(|e| e[0] == 0xa3).unwrap();
        let mut exts = elems(&content(&content(&tbs[xi])));
        for e in exts.iter_mut() {
            let f = elems(&content(e));
            if content(&f[0]) == SKI {
                *e = seq(&[&f[0], &enc(0x04, &enc(0x04, &sha1(&pubk)))]);
            }
        }
        tbs[xi] = enc(0xa3, &enc(0x30, &exts.concat()));
        let cert = seq(&[&enc(0x30, &tbs.concat()), &outer[1], &outer[2]]);
        self.set_certs(&[cert]);
        self.si[1] = enc(0x80, &sha1(&pubk));
    }
    /// Sign the signed attributes as they are (re-tagged SET) with the test key.
    fn resign(&mut self) {
        let mut set = self.si[3].clone();
        set[0] = 0x31;
        let kp = RsaKeyPair::from_der(TEST_KEY).unwrap();
        let mut s = vec![0u8; kp.public().modulus_len()];
        kp.sign(&RSA_PKCS1_SHA256, &ring::rand::SystemRandom::new(), &set, &mut s).unwrap();
        self.si[5] = enc(0x04, &s);
    }
}

/// `f` applied to the ROA, which is then re-keyed and re-signed with the test key.
fn resigned(f: impl FnOnce(&mut Cms)) -> Vec<u8> {
    let mut m = split(ROA);
    m.own_key();
    f(&mut m);
    m.resign();
    m.join()
}

fn parse_roa(der: &[u8]) -> Result<Signed, Reject> {
    parse(der, oids::ROA)
}

/// Test support for the eContent parsers (`mft`, `roa`, `aspa`): `base` re-keyed and re-signed with the test
/// key, with its eContent replaced (if given) and extensions of the EE certificate replaced (`Some(v)`: the
/// new extnValue content, keeping the critical flag; appended if absent) or removed (`None`). The EE
/// certificate's own signature is left alone (nothing here checks it).
pub(crate) fn rebuilt(base: &[u8], econtent: Option<&[u8]>, exts: &[(&[u8], Option<Vec<u8>>)]) -> Vec<u8> {
    let mut m = split(base);
    m.own_key();
    if let Some(ec) = econtent {
        m.set_econtent_and_digest(ec);
    }
    if !exts.is_empty() {
        let cert = m.certs()[0].clone();
        let outer = elems(&content(&cert));
        let mut tbs = elems(&content(&outer[0]));
        let xi = tbs.iter().position(|e| e[0] == 0xa3).unwrap();
        let mut list = elems(&content(&content(&tbs[xi])));
        for (oid, new) in exts {
            let at = list.iter().position(|e| content(&elems(&content(e))[0]) == *oid);
            match (at, new) {
                (Some(i), None) => {
                    list.remove(i);
                }
                (Some(i), Some(v)) => {
                    let f = elems(&content(&list[i]));
                    let last = f.last().unwrap();
                    assert_eq!(last[0], 0x04);
                    let mut parts: Vec<&[u8]> = f[..f.len() - 1].iter().map(|x| x.as_slice()).collect();
                    let val = enc(0x04, v);
                    parts.push(&val);
                    list[i] = seq(&parts);
                }
                (None, Some(v)) => list.push(seq(&[&enc(0x06, oid), &enc(0x01, &[0xff]), &enc(0x04, v)])),
                (None, None) => {}
            }
        }
        tbs[xi] = enc(0xa3, &enc(0x30, &list.concat()));
        m.set_certs(&[seq(&[&enc(0x30, &tbs.concat()), &outer[1], &outer[2]])]);
    }
    m.resign();
    m.join()
}

// ---- Brief tests ----

#[test]
fn parses_roa_cms() {
    let s = parse(ROA, oids::ROA).unwrap();
    assert_eq!(s.econtent_type, oids::ROA);
    assert_eq!(s.econtent, h(ROA_ECONTENT));
    assert_eq!(s.signing_time, ROA_SIGNING_TIME);
    assert_eq!(s.ee.ski.to_vec(), h("07CC913E7B6A60F6542003966E898BD205DA92A8"));
    assert_eq!(s.ee.purpose, cert::Purpose::Ee);
    // The EE certificate was issued by the LIR CA.
    let lir = cert::parse(LIR).unwrap();
    assert_eq!(s.ee.aki, Some(lir.ski));
    s.ee.verify(&lir.spki).unwrap();
}

#[test]
fn wrong_econtent_type_rejected() {
    assert_eq!(err(parse(ROA, oids::MFT)), "eContentType does not match the expected type");
    assert_eq!(err(parse(MFT, oids::ROA)), "eContentType does not match the expected type");
}

#[test]
fn bad_message_digest_rejected() {
    let mut m = split(ROA);
    let mut ec = m.econtent();
    ec[5] ^= 1;
    let e = m.encap();
    m.set_encap(&[e[0].clone(), enc(0xa0, &enc(0x04, &ec))]);
    assert_eq!(err(parse_roa(&m.join())), "message-digest does not match eContent");
}

#[test]
fn extra_signed_attr_rejected() {
    // RFC 6488 2.1.6.4 allows binary-signing-time, but rpki-client 9.7 cms.c rejects every attribute
    // other than content-type, message-digest and signing-time.
    let der = resigned(|m| m.map_attrs(|a| a.push(attr(BINARY_SIGNING_TIME, &[&[2, 1, 1]]))));
    assert_eq!(err(parse_roa(&der)), "CMS has unexpected signed attribute");
}

#[test]
fn two_certs_accepted_like_rpki_client() {
    // Not rejected: libcrypto CMS_verify only looks for the
    // certificate matching the SID, and rpki-client 9.7 accepts such objects (checked with
    // `rpki-client -f`). The signer is the certificate matching the SID, wherever it is.
    let mut m = split(ROA);
    let ee = m.certs()[0].clone();
    m.set_certs(&[LIR.to_vec(), ee.clone()]);
    let s = parse_roa(&m.join()).unwrap();
    assert_eq!(s.ee.der, ee);
    m.set_certs(&[ee.clone(), ee]);
    parse_roa(&m.join()).unwrap();
}

// ---- Fixtures ----

#[test]
fn parses_mft_and_aspa_cms() {
    let s = parse(MFT, oids::MFT).unwrap();
    assert_eq!(s.econtent_type, oids::MFT);
    assert_eq!(s.econtent[0], 0x30);
    let s = parse(ASA, oids::ASPA).unwrap();
    assert_eq!(s.econtent_type, oids::ASPA);
    let lir = cert::parse(LIR).unwrap();
    s.ee.verify(&lir.spki).unwrap();
}

#[test]
fn resigned_baseline_accepted() {
    // The test harness itself: re-keying and re-signing an unchanged object keeps it valid.
    let s = parse_roa(&resigned(|_| {})).unwrap();
    assert_eq!(s.econtent, h(ROA_ECONTENT));
}

// ---- Structure ----

#[test]
fn trailing_garbage_rejected() {
    let mut d = ROA.to_vec();
    d.push(0);
    assert_eq!(err(parse_roa(&d)), "trailing garbage");
}

#[test]
fn truncated_rejected() {
    assert_eq!(err(parse_roa(&ROA[..ROA.len() - 1])), "ContentInfo: truncated content");
    assert!(parse_roa(&[]).is_err());
}

#[test]
fn oversize_rejected() {
    let d = vec![0u8; cert::MAX_FILE_SIZE + 1];
    assert_eq!(err(parse_roa(&d)), "file too large");
}

#[test]
fn not_signed_data_rejected() {
    let mut m = split(ROA);
    m.ct = enc(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1]);
    assert_eq!(err(parse_roa(&m.join())), "content type is not SignedData");
}

#[test]
fn missing_signed_data_content_rejected() {
    let m = split(ROA);
    assert_eq!(err(parse_roa(&seq(&[&m.ct]))), "SignedData content missing");
}

#[test]
fn signed_data_version_rejected() {
    let mut m = split(ROA);
    m.sd[0] = enc(0x02, &[1]);
    assert_eq!(err(parse_roa(&m.join())), "SignedData version != 3");
}

#[test]
fn signer_info_version_rejected() {
    let mut m = split(ROA);
    m.si[0] = enc(0x02, &[1]);
    assert_eq!(err(parse_roa(&m.join())), "SignerInfo version != 3");
}

#[test]
fn signer_info_count() {
    let mut m = split(ROA);
    let si = enc(0x30, &m.si.concat());
    m.sis = Some(enc(0x31, &[si.clone(), si].concat()));
    assert_eq!(err(parse_roa(&m.join())), "CMS has multiple signerInfos");
    m.sis = Some(enc(0x31, &[]));
    assert_eq!(err(parse_roa(&m.join())), "no signerInfo");
}

#[test]
fn econtent_missing_or_empty_rejected() {
    let mut m = split(ROA);
    let e = m.encap();
    m.set_encap(&[e[0].clone()]);
    assert_eq!(err(parse_roa(&m.join())), "eContent missing");
    // Empty eContent, with the digest made to match so only the length rule fails.
    let der = resigned(|m| m.set_econtent_and_digest(&[]));
    assert_eq!(err(parse_roa(&der)), "eContent: zero-length content");
}

#[test]
fn crls_rejected() {
    let mut m = split(ROA);
    let crl = include_bytes!("../../tests/data/objects/lir-ca.crl");
    m.insert_before_signers(enc(0xa1, crl));
    assert_eq!(err(parse_roa(&m.join())), "CMS has CRLs");
    // An empty crls SET is no CRL (CMS_get1_crls returns none).
    let mut m = split(ROA);
    m.insert_before_signers(enc(0xa1, &[]));
    parse_roa(&m.join()).unwrap();
}

#[test]
fn certificates_rules() {
    let mut m = split(ROA);
    let ee = m.certs()[0].clone();
    m.set_certs(&[]);
    assert_eq!(err(parse_roa(&m.join())), "signer certificate not found");
    // Only the LIR CA certificate: its SKI does not match the SID.
    m.set_certs(&[LIR.to_vec()]);
    assert_eq!(err(parse_roa(&m.join())), "signer certificate not found");
    // Absent certificates field.
    let mut m2 = split(ROA);
    let i = m2.pos(0xa0).unwrap();
    m2.sd.remove(i);
    assert_eq!(err(parse_roa(&m2.join())), "signer certificate not found");
    // Other CertificateChoices are not supported.
    m.set_certs(&[enc(0xa1, &[]), ee.clone()]);
    assert_eq!(err(parse_roa(&m.join())), "unsupported CertificateChoices");
    // A structurally broken extra certificate fails d2i.
    m.set_certs(&[seq(&[&[2, 1, 1]]), ee]);
    assert_eq!(err(parse_roa(&m.join())), "certificates: unexpected tag");
}

#[test]
fn signer_cert_must_be_ee() {
    // The SID names the LIR CA certificate: cert_parse_ee_cert rejects it.
    let mut m = split(ROA);
    let lir = cert::parse(LIR).unwrap();
    m.set_certs(&[LIR.to_vec()]);
    m.si[1] = enc(0x80, &lir.ski);
    assert_eq!(err(parse_roa(&m.join())), "expected EE cert");
}

#[test]
fn sid_rules() {
    let mut m = split(ROA);
    // issuerAndSerialNumber.
    m.si[1] = seq(&[&seq(&[]), &enc(0x02, &[1])]);
    assert_eq!(err(parse_roa(&m.join())), "could not extract SKI from SID");
    let mut m = split(ROA);
    let mut kid = content(&m.si[1]);
    kid[0] ^= 1;
    m.si[1] = enc(0x80, &kid);
    assert_eq!(err(parse_roa(&m.join())), "signer certificate not found");
}

// ---- Algorithms and signature ----

#[test]
fn digest_algorithm_rules() {
    let mut m = split(ROA);
    m.si[2] = alg(SHA1, &[5, 0]);
    assert_eq!(err(parse_roa(&m.join())), "wrong digest algorithm, want SHA-256");
    // Parameters are not checked (X509_ALGOR_get0 ignores them): absent works as well as NULL.
    let der = resigned(|m| m.si[2] = alg(oids::SHA256, &[]));
    parse_roa(&der).unwrap();
}

#[test]
fn digest_algorithms_set_rules() {
    let mut m = split(ROA);
    m.sd[1] = enc(0x31, &[]);
    assert_eq!(err(parse_roa(&m.join())), "digestAlgorithms has no SHA-256");
    m.sd[1] = enc(0x31, &alg(SHA1, &[5, 0]));
    assert_eq!(err(parse_roa(&m.join())), "digestAlgorithms has no SHA-256");
    m.sd[1] = enc(0x31, &[alg(oids::SHA256, &[5, 0]), alg(SHA1, &[5, 0])].concat());
    assert_eq!(err(parse_roa(&m.join())), "digestAlgorithms: unsupported digest algorithm");
}

#[test]
fn signature_algorithm_rules() {
    let mut m = split(ROA);
    m.si[4] = alg(SHA1_RSA, &[5, 0]);
    assert_eq!(err(parse_roa(&m.join())), "wrong signature algorithm");
    // RFC 7935 section 2: rsaEncryption is allowed too.
    let mut m = split(ROA);
    m.si[4] = alg(RSA, &[5, 0]);
    parse_roa(&m.join()).unwrap();
    m.si[4] = alg(SHA256_RSA, &[]);
    parse_roa(&m.join()).unwrap();
}

#[test]
fn bad_signature_rejected() {
    let mut m = split(ROA);
    let mut s = content(&m.si[5]);
    s[10] ^= 1;
    m.si[5] = enc(0x04, &s);
    assert_eq!(err(parse_roa(&m.join())), "failed to verify signature");
    s.pop();
    m.si[5] = enc(0x04, &s);
    assert_eq!(err(parse_roa(&m.join())), "signature length differs from modulus length");
}

#[test]
fn signature_over_received_attribute_order() {
    // libcrypto CMS_Attributes_Verify hashes the attributes in the received order, not DER-sorted.
    let der = resigned(|m| m.map_attrs(|a| a.reverse()));
    parse_roa(&der).unwrap();
    // The original signature does not cover a reordered set.
    let mut m = split(ROA);
    m.map_attrs(|a| a.reverse());
    assert_eq!(err(parse_roa(&m.join())), "failed to verify signature");
}

#[test]
fn signed_attr_tampered_rejected() {
    let mut m = split(ROA);
    let i = m.attr_pos(oids::SIGNING_TIME);
    m.map_attrs(|a| a[i] = attr(oids::SIGNING_TIME, &[&enc(0x17, b"261025144127Z")]));
    assert_eq!(err(parse_roa(&m.join())), "failed to verify signature");
}

// ---- Signed attributes ----

#[test]
fn signed_attrs_absent_or_empty_rejected() {
    let mut m = split(ROA);
    m.set_attrs(&[]);
    assert_eq!(err(parse_roa(&m.join())), "error extracting signedAttrs");
    m.si.remove(3);
    assert_eq!(err(parse_roa(&m.join())), "error extracting signedAttrs");
}

#[test]
fn duplicate_signed_attr_rejected() {
    for oid in [oids::CONTENT_TYPE, oids::MESSAGE_DIGEST, oids::SIGNING_TIME] {
        let der = resigned(|m| {
            let i = m.attr_pos(oid);
            m.map_attrs(|a| a.push(a[i].clone()))
        });
        assert_eq!(err(parse_roa(&der)), "duplicate signed attribute");
    }
}

#[test]
fn missing_signed_attr_rejected() {
    for oid in [oids::CONTENT_TYPE, oids::MESSAGE_DIGEST] {
        let der = resigned(|m| {
            let i = m.attr_pos(oid);
            m.map_attrs(|a| {
                a.remove(i);
            })
        });
        assert_eq!(err(parse_roa(&der)), "CMS missing required signed attribute");
    }
    let der = resigned(|m| {
        let i = m.attr_pos(oids::SIGNING_TIME);
        m.map_attrs(|a| {
            a.remove(i);
        })
    });
    assert_eq!(err(parse_roa(&der)), "missing CMS signing-time attribute");
}

#[test]
fn attr_value_count_rejected() {
    let der = resigned(|m| {
        let i = m.attr_pos(oids::SIGNING_TIME);
        let t = enc(0x17, b"261025144126Z");
        m.map_attrs(|a| a[i] = attr(oids::SIGNING_TIME, &[&t, &t]))
    });
    assert_eq!(err(parse_roa(&der)), "bad signed attribute encoding");
    let der = resigned(|m| {
        let i = m.attr_pos(oids::SIGNING_TIME);
        m.map_attrs(|a| a[i] = attr(oids::SIGNING_TIME, &[]))
    });
    assert_eq!(err(parse_roa(&der)), "bad signed attribute encoding");
}

#[test]
fn unsigned_attrs_rejected() {
    let mut m = split(ROA);
    m.si.push(enc(0xa1, &[]));
    assert_eq!(err(parse_roa(&m.join())), "CMS has unsignedAttrs");
}

#[test]
fn content_type_attr_rules() {
    let der = resigned(|m| {
        let i = m.attr_pos(oids::CONTENT_TYPE);
        m.map_attrs(|a| a[i] = attr(oids::CONTENT_TYPE, &[&enc(0x06, oids::MFT)]))
    });
    assert_eq!(err(parse_roa(&der)), "eContentType does not match content-type attribute");
    let der = resigned(|m| {
        let i = m.attr_pos(oids::CONTENT_TYPE);
        m.map_attrs(|a| a[i] = attr(oids::CONTENT_TYPE, &[&enc(0x04, oids::ROA)]))
    });
    assert_eq!(err(parse_roa(&der)), "malformed value for content-type attribute");
}

#[test]
fn message_digest_attr_rules() {
    let ec = h(ROA_ECONTENT);
    let der = resigned(|m| {
        let i = m.attr_pos(oids::MESSAGE_DIGEST);
        m.map_attrs(|a| a[i] = attr(oids::MESSAGE_DIGEST, &[&enc(0x04, &sha256(&ec)[..31])]))
    });
    assert_eq!(err(parse_roa(&der)), "message-digest has wrong length");
    let der = resigned(|m| {
        let i = m.attr_pos(oids::MESSAGE_DIGEST);
        m.map_attrs(|a| a[i] = attr(oids::MESSAGE_DIGEST, &[&enc(0x03, &sha256(&ec))]))
    });
    assert_eq!(err(parse_roa(&der)), "malformed value for message-digest attribute");
    // A different eContent with a matching digest and signature is fine.
    let der = resigned(|m| m.set_econtent_and_digest(&[0x30, 0]));
    assert_eq!(parse_roa(&der).unwrap().econtent, [0x30, 0]);
}

#[test]
fn signing_time_forms() {
    let with_time = |v: Vec<u8>| {
        resigned(|m| {
            let i = m.attr_pos(oids::SIGNING_TIME);
            m.map_attrs(|a| a[i] = attr(oids::SIGNING_TIME, &[&v]))
        })
    };
    // GeneralizedTime is accepted (cms_get_signtime only warns).
    let s = parse_roa(&with_time(enc(0x18, b"20261025144126Z"))).unwrap();
    assert_eq!(s.signing_time, ROA_SIGNING_TIME);
    // Non-strict libcrypto time forms: offsets, fractional seconds, no seconds before an offset.
    let s = parse_roa(&with_time(enc(0x17, b"261025164126+0200"))).unwrap();
    assert_eq!(s.signing_time, ROA_SIGNING_TIME);
    let s = parse_roa(&with_time(enc(0x18, b"20261025144126.5Z"))).unwrap();
    assert_eq!(s.signing_time, ROA_SIGNING_TIME);
    let s = parse_roa(&with_time(enc(0x17, b"2610251441-0100"))).unwrap();
    assert_eq!(s.signing_time, ROA_SIGNING_TIME - 26 + 3600);
    // Wrong type, unparsable value.
    assert_eq!(err(parse_roa(&with_time(enc(0x04, b"261025144126Z")))), "CMS signing-time issue");
    assert_eq!(err(parse_roa(&with_time(enc(0x17, b"2610251441Z")))), "failed to convert signing-time");
    assert_eq!(err(parse_roa(&with_time(enc(0x17, b"261325144126Z")))), "failed to convert signing-time");
}

#[test]
fn asn1_time_port() {
    let t = |tag, s: &str| asn1_time(tag, s.as_bytes());
    assert_eq!(t(0x17, "700101000000Z"), Some(0));
    assert_eq!(t(0x17, "491231235959Z"), Some(2_524_607_999));
    assert_eq!(t(0x18, "19700101000000Z"), Some(0));
    assert_eq!(t(0x18, "19700101000000+0100"), Some(-3600));
    assert_eq!(t(0x18, "200002290000Z"), None); // too short for GeneralizedTime
    assert_eq!(t(0x18, "20000229000000Z"), Some(951_782_400));
    assert_eq!(t(0x18, "19000229000000Z"), None); // not a leap year
    assert_eq!(t(0x17, "700101000000+1300"), None); // offset hours > 12
    assert_eq!(t(0x17, "700101000000+010"), None);
    assert_eq!(t(0x17, "700101000000z"), None);
    assert_eq!(t(0x17, "700101000000Zx"), None);
    assert_eq!(t(0x18, "19700101000000.Z"), None);
    assert_eq!(t(0x17, "700101000000.5Z"), None); // no fraction in UTCTime
    assert_eq!(t(0x17, "7001010000Z00"), None);
}

// ---- SIA location (cert.c cert_ee_sia) ----

#[test]
fn sia_location_check() {
    let s = parse_roa(ROA).unwrap();
    check_sia_location(&s, ROA_PATH).unwrap();
    check_sia_location(&s, &format!("/var/cache/rpki-client/{ROA_PATH}")).unwrap();
    let other = ROA_PATH.replace("B8yR", "B8yr");
    assert_eq!(check_sia_location(&s, &other).unwrap_err().to_string(), "mismatch between pathname and SIA");
    assert_eq!(check_sia_location(&s, "x.roa").unwrap_err().to_string(), "mismatch between pathname and SIA");
}
