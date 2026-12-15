use super::*;
use crate::cert;

const TA_CRL: &[u8] = include_bytes!("../../tests/data/objects/ripe-ta.crl");
const LIR_CRL: &[u8] = include_bytes!("../../tests/data/objects/lir-ca.crl");
const TA: &[u8] = include_bytes!("../../tests/data/objects/ripe-ta.cer");
const LIR: &[u8] = include_bytes!("../../tests/data/objects/lir-ca.cer");

const SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11];
const SHA1_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 5];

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

/// A CRL split for mutation. `tbs` is: version, signature, issuer, thisUpdate, nextUpdate, revoked
/// list, [0] extensions (whole TLVs, in this order for the fixtures).
struct Parts {
    tbs: Vec<Vec<u8>>,
    alg: Vec<u8>,
    sig: Vec<u8>,
}

const VERSION: usize = 0;
const SIGNATURE: usize = 1;
const ISSUER: usize = 2;
const THIS: usize = 3;
const NEXT: usize = 4;
const REVOKED: usize = 5;
const EXTS: usize = 6;

fn split(der: &[u8]) -> Parts {
    let outer = elems(&content(der));
    Parts { tbs: elems(&content(&outer[0])), alg: outer[1].clone(), sig: outer[2].clone() }
}

impl Parts {
    fn join(&self) -> Vec<u8> {
        enc(0x30, &[enc(0x30, &self.tbs.concat()), self.alg.clone(), self.sig.clone()].concat())
    }
    fn exts(&self) -> Vec<Vec<u8>> {
        elems(&content(&content(&self.tbs[EXTS])))
    }
    fn set_exts(&mut self, e: &[Vec<u8>]) {
        self.tbs[EXTS] = enc(0xa0, &enc(0x30, &e.concat()));
    }
    fn revoked(&self) -> Vec<Vec<u8>> {
        elems(&content(&self.tbs[REVOKED]))
    }
    fn set_revoked(&mut self, e: &[Vec<u8>]) {
        self.tbs[REVOKED] = enc(0x30, &e.concat());
    }
}

fn ext(oid: &[u8], crit: bool, val: &[u8]) -> Vec<u8> {
    let crit = if crit { enc(1, &[0xff]) } else { vec![] };
    enc(0x30, &[enc(6, oid), crit, enc(4, val)].concat())
}

const AKI_OID: &[u8] = &[0x55, 0x1d, 0x23];
const NUM_OID: &[u8] = &[0x55, 0x1d, 0x14];

fn ext_oid(e: &[u8]) -> Vec<u8> {
    content(&elems(&content(e))[0])
}

fn mutate(der: &[u8], f: impl FnOnce(&mut Parts)) -> Vec<u8> {
    let mut p = split(der);
    f(&mut p);
    p.join()
}

fn mutate_exts(der: &[u8], f: impl FnOnce(&mut Vec<Vec<u8>>)) -> Vec<u8> {
    mutate(der, |p| {
        let mut e = p.exts();
        f(&mut e);
        p.set_exts(&e);
    })
}

/// A one-element TBS replacement.
fn replace(i: usize, v: Vec<u8>) -> impl FnOnce(&mut Parts) {
    move |p| p.tbs[i] = v
}

fn rejected(der: &[u8]) -> Reject {
    parse(der).expect_err("must be rejected")
}

fn assert_reason(der: &[u8], field: &str, reason: &str) {
    let r = rejected(der);
    assert_eq!((r.field, r.reason), (field, reason), "{r}");
}

fn spki(cer: &[u8]) -> Vec<u8> {
    cert::parse(cer).unwrap().spki
}

fn lir_aki() -> Vec<u8> {
    cert::parse(LIR).unwrap().ski.to_vec()
}

// ---- good CRLs ----

#[test]
fn parses_fixture_crl() {
    let crl = parse(TA_CRL).unwrap();
    assert_eq!(crl.revoked.len(), 8);
    assert_eq!(crl.negative_serials, 0);
    assert_eq!(crl.number, vec![92]);
    assert_eq!(crl.this_update, 1795009059); // 2026-11-18 13:37:39 UTC
    assert_eq!(crl.next_update, 1802957859); // 2027-02-18 13:37:39 UTC
    assert_eq!(crl.aki, cert::parse(TA).unwrap().ski);
    assert_eq!(crl.aki.to_vec(), h("e8552b1fd6d1a4f7e404c6d8e5680d1ebc163fc3"));
}

fn h(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn parses_lir_crl_with_long_serials() {
    let crl = parse(LIR_CRL).unwrap();
    assert_eq!(crl.revoked.len(), 2);
    assert_eq!(crl.number, vec![107]);
    assert_eq!(crl.this_update, 1796302849);
    assert_eq!(crl.next_update, 1796389249);
    assert_eq!(crl.aki.to_vec(), lir_aki());
    assert!(crl.revoked.iter().all(|s| s.len() == 18));
}

#[test]
fn revoked_serial_found() {
    let crl = parse(TA_CRL).unwrap();
    for s in [&[0x01u8, 0x1f][..], &[0x01, 0x22], &[0x01, 0x2f]] {
        assert!(crl.is_revoked(s), "{s:?}");
    }
    assert!(!crl.is_revoked(&[0x01, 0x20]));
    assert!(!crl.is_revoked(&[0x1f]));
    assert!(!crl.is_revoked(&[]));
    let lir = parse(LIR_CRL).unwrap();
    assert!(lir.is_revoked(&h("01a23821329907380330912f4a8628975891")));
    assert!(lir.is_revoked(&h("01a23a100b1cdfbf52ea5cf28372da5e65ff")));
    assert!(!lir.is_revoked(&h("01a23a100b1cdfbf52ea5cf28372da5e65fe")));
    // The serial of a real certificate is in the same form as the entries.
    assert!(!lir.is_revoked(&cert::parse(LIR).unwrap().serial));
}

#[test]
fn accepts_empty_and_absent_revoked_list() {
    // crl.c crl_check_revoked: no entries is accepted (Krill / rpki-rs bug).
    let empty = mutate(TA_CRL, |p| p.set_revoked(&[]));
    assert!(parse(&empty).unwrap().revoked.is_empty());
    let absent = mutate(TA_CRL, |p| {
        p.tbs.remove(REVOKED);
    });
    let crl = parse(&absent).unwrap();
    assert!(crl.revoked.is_empty());
    assert_eq!(crl.number, vec![92]);
}

#[test]
fn negative_serial_entry_is_counted_not_matched() {
    // libcrypto accepts it, rpki-client does not look at it; it can match no certificate.
    let crl = parse(&mutate(TA_CRL, |p| {
        let mut r = p.revoked();
        r.push(enc(0x30, &[enc(2, &[0xff]), r[0].clone()[r[0].len() - 15..].to_vec()].concat()));
        p.set_revoked(&r);
    }))
    .unwrap();
    assert_eq!(crl.revoked.len(), 8);
    assert_eq!(crl.negative_serials, 1);
}

#[test]
fn rejects_non_minimal_negative_serial() {
    let der = mutate(TA_CRL, |p| {
        let mut r = p.revoked();
        r.push(enc(0x30, &[enc(2, &[0xff, 0x80]), r[0].clone()[r[0].len() - 15..].to_vec()].concat()));
        p.set_revoked(&r);
    });
    assert_reason(&der, "", "revoked serialNumber: non-minimal INTEGER");
}

// ---- signatures ----

#[test]
fn verifies_with_the_real_issuer() {
    let ta = parse(TA_CRL).unwrap();
    assert!(ta.verify_signed_by(&spki(TA)));
    assert!(ta.verify(&spki(TA)).is_ok());
    assert!(parse(LIR_CRL).unwrap().verify_signed_by(&spki(LIR)));
}

#[test]
fn does_not_verify_with_another_issuer() {
    assert!(!parse(TA_CRL).unwrap().verify_signed_by(&spki(LIR)));
    assert!(!parse(LIR_CRL).unwrap().verify_signed_by(&spki(TA)));
    let e = parse(LIR_CRL).unwrap().verify(&spki(TA)).unwrap_err();
    assert_eq!(e.reason, "failed to verify signature");
}

#[test]
fn does_not_verify_after_a_tbs_change() {
    // Add a revoked entry: parses, but the signature no longer matches.
    let der = mutate(TA_CRL, |p| {
        let mut r = p.revoked();
        r.push(enc(0x30, &[enc(2, &[0x7f]), r[0].clone()[r[0].len() - 15..].to_vec()].concat()));
        p.set_revoked(&r);
    });
    let crl = parse(&der).unwrap();
    assert!(crl.is_revoked(&[0x7f]));
    assert!(!crl.verify_signed_by(&spki(TA)));
}

#[test]
fn verify_rejects_wrong_signature_length() {
    let mut p = split(TA_CRL);
    let mut bits = content(&p.sig);
    bits.pop();
    p.sig = enc(3, &bits);
    let e = parse(&p.join()).unwrap().verify(&spki(TA)).unwrap_err();
    assert_eq!(e.reason, "signature length differs from modulus length");
}

#[test]
fn verify_rejects_non_rsa_issuer_key() {
    let e = parse(TA_CRL).unwrap().verify(&[0x30, 0x00]).unwrap_err();
    assert_eq!(e.field, "issuer SubjectPublicKeyInfo");
}

// ---- structure ----

#[test]
fn rejects_missing_crl_number() {
    let der = mutate_exts(TA_CRL, |e| e.retain(|x| ext_oid(x) != NUM_OID));
    // One extension left: caught by the count, as rpki-client does first.
    assert_reason(&der, "", "unexpected number of CRL extensions, want 2");
    // Two extensions, no CRL number.
    let der = mutate_exts(TA_CRL, |e| {
        let aki = e.iter().find(|x| ext_oid(x) == AKI_OID).unwrap().clone();
        *e = vec![aki.clone(), aki];
    });
    assert_reason(&der, "", "missing CRL number");
}

#[test]
fn rejects_duplicate_crl_number() {
    let der = mutate_exts(TA_CRL, |e| {
        let n = e.iter().find(|x| ext_oid(x) == NUM_OID).unwrap().clone();
        *e = vec![n.clone(), n];
    });
    assert_reason(&der, "", "failed to parse CRL number: duplicate extension");
}

#[test]
fn rejects_missing_aki() {
    // Two extensions, the AKI replaced by an SKI.
    let der = mutate_exts(TA_CRL, |e| {
        let i = e.iter().position(|x| ext_oid(x) == AKI_OID).unwrap();
        e[i] = ext(&[0x55, 0x1d, 0x0e], false, &enc(4, &[0u8; 20]));
    });
    assert_reason(&der, "", "AKI: CRL extension missing");
}

#[test]
fn rejects_duplicate_aki() {
    let der = mutate_exts(TA_CRL, |e| {
        let a = e.iter().find(|x| ext_oid(x) == AKI_OID).unwrap().clone();
        *e = vec![a.clone(), a];
    });
    // The CRL number check runs first.
    assert_reason(&der, "", "missing CRL number");
}

#[test]
fn rejects_critical_extensions() {
    let der = mutate_exts(TA_CRL, |e| {
        let i = e.iter().position(|x| ext_oid(x) == NUM_OID).unwrap();
        let v = content(&elems(&content(&e[i]))[1]);
        e[i] = ext(NUM_OID, true, &v);
    });
    assert_reason(&der, "", "CRL number not non-critical");
    let der = mutate_exts(TA_CRL, |e| {
        let i = e.iter().position(|x| ext_oid(x) == AKI_OID).unwrap();
        let v = content(&elems(&content(&e[i]))[1]);
        e[i] = ext(AKI_OID, true, &v);
    });
    assert_reason(&der, "", "AKI: extension not non-critical");
}

#[test]
fn rejects_bad_crl_number_values() {
    let num = |v: &[u8]| mutate_exts(TA_CRL, |e| {
        let i = e.iter().position(|x| ext_oid(x) == NUM_OID).unwrap();
        e[i] = ext(NUM_OID, false, &enc(2, v));
    });
    assert_reason(&num(&[0xfe]), "", "CRL number should be non-negative");
    // 2^159: 20 octets with the top bit set (padded with 0x00 it is 21 octets in DER).
    let mut big = vec![0x00, 0x80];
    big.extend([0u8; 19]);
    assert_reason(&num(&big), "", "CRL number should fit in 20 octets");
    let mut ok = vec![0x7f];
    ok.extend([0xffu8; 19]);
    assert_eq!(parse(&num(&ok)).unwrap().number.len(), 20);
    assert_reason(&num(&[0x00, 0x01]), "CRL number", "non-minimal INTEGER");
    assert_reason(&num(&[]), "CRL number", "empty INTEGER");
    assert_eq!(parse(&num(&[0])).unwrap().number, vec![0]); // 0 is in [0, 2^159-1]
}

#[test]
fn rejects_bad_aki() {
    let aki = |v: &[u8]| mutate_exts(TA_CRL, |e| {
        let i = e.iter().position(|x| ext_oid(x) == AKI_OID).unwrap();
        e[i] = ext(AKI_OID, false, v);
    });
    let seq = |c: &[u8]| enc(0x30, c);
    assert_reason(&aki(&seq(&enc(0x80, &[1; 19]))), "", "AKI: want 20 bytes SHA1 hash");
    assert_reason(&aki(&seq(&enc(0x80, &[1; 21]))), "", "AKI: want 20 bytes SHA1 hash");
    assert_reason(&aki(&seq(&[])), "", "AKI: Key Identifier missing");
    let with_serial = seq(&[enc(0x80, &[1; 20]), enc(0x82, &[5])].concat());
    assert_reason(&aki(&with_serial), "", "AKI: authorityCertIssuer or authorityCertSerialNumber present");
    assert_eq!(rejected(&aki(&[0x30])).field, "AKI");
    assert!(parse(&aki(&seq(&enc(0x80, &[1; 20])))).is_ok());
}

#[test]
fn rejects_wrong_extension_count() {
    let der = mutate_exts(TA_CRL, |e| e.push(ext(&[0x55, 0x1d, 0x1c], false, &enc(0x30, &[]))));
    assert_reason(&der, "", "unexpected number of CRL extensions, want 2");
    let none = mutate(TA_CRL, |p| {
        p.tbs.remove(EXTS);
    });
    assert_reason(&none, "", "unexpected number of CRL extensions, want 2");
}

#[test]
fn rejects_version() {
    assert_reason(&mutate(TA_CRL, replace(VERSION, enc(2, &[0]))), "", "version 2 expected");
    assert_reason(&mutate(TA_CRL, replace(VERSION, enc(2, &[2]))), "", "version 2 expected");
    assert_reason(&mutate(TA_CRL, replace(VERSION, enc(2, &[1, 0, 0, 0, 0]))), "version", "INTEGER too large");
    // v1: no version field at all. The TBS shifts by one.
    let der = mutate(TA_CRL, |p| {
        p.tbs.remove(VERSION);
    });
    assert_reason(&der, "", "version 2 expected");
}

#[test]
fn rejects_entry_extensions() {
    let entry_ext = |c: &[u8]| mutate(TA_CRL, |p| {
        let mut r = p.revoked();
        let (serial, date) = (elems(&content(&r[0]))[0].clone(), elems(&content(&r[0]))[1].clone());
        r[0] = enc(0x30, &[serial, date, c.to_vec()].concat());
        p.set_revoked(&r);
    });
    let reason = |ee: &[u8]| ext(&[0x55, 0x1d, 0x15], false, ee);
    assert_reason(&entry_ext(&enc(0x30, &reason(&enc(10, &[1])))), "", "CRL entry extensions disallowed");
    // An empty extensions SEQUENCE is still X509_REVOKED_get0_extensions != NULL.
    assert_reason(&entry_ext(&enc(0x30, &[])), "", "CRL entry extensions disallowed");
    // Something that is not an Extensions SEQUENCE fails decoding.
    assert_eq!(rejected(&entry_ext(&enc(5, &[]))).field, "revokedCertificates");
}

#[test]
fn rejects_bad_entry_fields() {
    let with_date = |d: Vec<u8>| mutate(TA_CRL, |p| {
        let mut r = p.revoked();
        r[0] = enc(0x30, &[elems(&content(&r[0]))[0].clone(), d].concat());
        p.set_revoked(&r);
    });
    assert_reason(&with_date(enc(0x17, b"261318091745Z")), "revocationDate", "invalid month");
    assert_reason(&with_date(enc(4, b"x")), "revocationDate", "not a time tag");
    let der = mutate(TA_CRL, |p| {
        let mut r = p.revoked();
        r[0] = enc(0x30, &enc(4, b"x"));
        p.set_revoked(&r);
    });
    assert_eq!(rejected(&der).field, "revoked serialNumber");
}

#[test]
fn rejects_missing_next_update() {
    let der = mutate(TA_CRL, |p| {
        p.tbs.remove(NEXT);
    });
    assert_reason(&der, "", "nextUpdate missing");
}

#[test]
fn rejects_bad_times() {
    assert_reason(&mutate(TA_CRL, replace(THIS, enc(0x17, b"261118133739"))), "thisUpdate", "malformed time");
    assert_reason(&mutate(TA_CRL, replace(NEXT, enc(0x17, b"271318133739Z"))), "nextUpdate", "invalid month");
    assert_reason(&mutate(TA_CRL, replace(THIS, enc(4, b"x"))), "thisUpdate", "not a time tag");
    // GeneralizedTime is fine.
    let g = mutate(TA_CRL, replace(NEXT, enc(0x18, b"20270218133739Z")));
    assert_eq!(parse(&g).unwrap().next_update, 1802957859);
}

#[test]
fn rejects_bad_issuer() {
    // x509_valid_issuer_name: only commonName and serialNumber, commonName required.
    let name = |rdns: &[Vec<u8>]| enc(0x30, &rdns.concat());
    let atv = |oid: &[u8], tag: u8, v: &[u8]| enc(0x31, &enc(0x30, &[enc(6, oid), enc(tag, v)].concat()));
    let cn = atv(&[0x55, 4, 3], 0x13, b"ca");
    let o = atv(&[0x55, 4, 10], 0x13, b"org");
    assert_eq!(rejected(&mutate(TA_CRL, replace(ISSUER, name(&[cn.clone(), o])))).reason, "unexpected attribute");
    assert_eq!(rejected(&mutate(TA_CRL, replace(ISSUER, name(&[])))).reason, "missing commonName");
    assert_eq!(rejected(&mutate(TA_CRL, replace(ISSUER, name(&[cn.clone(), cn])))).reason, "duplicate commonName");
    assert_eq!(rejected(&mutate(TA_CRL, replace(ISSUER, name(&[])))).field, "issuer");
    let sn = atv(&[0x55, 4, 5], 0x13, b"1");
    let ok = name(&[atv(&[0x55, 4, 3], 0x13, b"ca"), sn]);
    assert!(parse(&mutate(TA_CRL, replace(ISSUER, ok))).is_ok());
}

fn alg(oid: &[u8], params: &[u8]) -> Vec<u8> {
    enc(0x30, &[enc(6, oid), params.to_vec()].concat())
}

#[test]
fn rejects_signature_algorithm_mismatch() {
    let der = mutate(TA_CRL, |p| p.alg = alg(SHA256_RSA, &[]));
    assert_reason(&der, "", "signatureAlgorithm and signature AlgorithmIdentifier mismatch");
    let der = mutate(TA_CRL, |p| p.tbs[SIGNATURE] = alg(SHA256_RSA, &[]));
    assert_reason(&der, "", "signatureAlgorithm and signature AlgorithmIdentifier mismatch");
}

#[test]
fn signature_algorithm_rules() {
    let both = |a: Vec<u8>| mutate(TA_CRL, |p| {
        p.alg = a.clone();
        p.tbs[SIGNATURE] = a;
    });
    assert_reason(&both(alg(SHA1_RSA, &[5, 0])), "", "wrong signature algorithm");
    assert_reason(&both(alg(SHA256_RSA, &[4, 0])), "", "wrong ASN.1 parameters for sha256WithRSAEncryption");
    // Absent parameters are accepted (x509_check_tbs_sigalg, RFC 4055 2.1).
    assert!(parse(&both(alg(SHA256_RSA, &[]))).is_ok());
}

#[test]
fn rejects_signature_with_unused_bits() {
    let der = mutate(TA_CRL, |p| {
        let mut b = content(&p.sig);
        b[0] = 1;
        p.sig = enc(3, &b);
    });
    assert_reason(&der, "", "signature BIT STRING has unused bits");
}

#[test]
fn rejects_malformed_encodings() {
    let mut trailing = TA_CRL.to_vec();
    trailing.push(0);
    assert_reason(&trailing, "", "trailing garbage");
    assert_eq!(rejected(&[]).field, "CertificateList");
    assert_eq!(rejected(&TA_CRL[..TA_CRL.len() - 1]).field, "CertificateList");
    // An extra element after the signature.
    let extra = mutate(TA_CRL, |p| p.sig.extend(enc(5, &[])));
    assert_eq!(rejected(&extra).field, "CertificateList");
    // Extra element at the end of the TBS.
    let extra = mutate(TA_CRL, |p| p.tbs.push(enc(5, &[])));
    assert_eq!(rejected(&extra).field, "TBSCertList");
    // Every proper prefix of the fixture is rejected, none panics.
    for n in (0..TA_CRL.len()).step_by(7) {
        assert!(parse(&TA_CRL[..n]).is_err(), "prefix {n}");
    }
}

#[test]
fn rejects_oversized_file() {
    let big = vec![0u8; MAX_FILE_SIZE + 1];
    assert_reason(&big, "", "file exceeds MAX_FILE_SIZE");
}

#[test]
fn display_names_field_and_reason() {
    assert_eq!(rejected(&[]).to_string(), "CertificateList: unexpected end of data");
}
