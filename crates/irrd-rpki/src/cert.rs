//! Resource certificates (RFC 6487, BGPsec router certificates RFC 8209).
//!
//! Port of rpki-client 9.7 `cert.c` (`cert_parse_internal`, `cert_check_purpose`, the extension
//! handlers, `cert_parse_extensions`, `cert_parse`, `cert_parse_ee_cert`, `ta_parse`) and `x509.c`
//! (`x509_valid_name_internal`, `x509_valid_seqnum`, `x509_check_tbs_sigalg`, `x509_location`,
//! `x509_any_inherits`).
//!
//! rpki-client decodes certificates with libcrypto (OpenSSL 3 on Linux, the oracle build) and leans on
//! it for parts of the profile: `d2i_X509`, extension caching (`ossl_x509v3_cache_extensions`, which
//! marks a certificate invalid if a known extension is malformed or duplicated), `X509_check_ca`,
//! `X509_NAME_cmp` and `X509_verify`. Where a rule below comes from libcrypto rather than rpki-client,
//! the comment says "libcrypto" and names the OpenSSL function.
//!
//! Decoding is strict DER (`der.rs`). libcrypto is more lenient in places (non-minimal lengths, BER
//! constructed strings, trailing bytes inside an extension value, RSA moduli without the sign octet);
//! such encodings are rejected here.

pub use crate::reject::Reject;
use crate::der::{self, DerError, Reader};
use crate::reject::{rule, At};
use crate::uri::{valid_filename_bytes as valid_filename, valid_uri_bytes};
use crate::resources::{self, AsRes, IpRes, Resources};
use ring::signature::{UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};
use std::ops::Range;

/// `extern.h` `MAX_FILE_SIZE`; `encoding.c` `load_file` refuses larger files.
pub const MAX_FILE_SIZE: usize = 8_000_000;

const SEQUENCE: u8 = der::TAG_SEQUENCE;
const SET: u8 = der::TAG_SET;
const INTEGER: u8 = der::TAG_INTEGER;
const BIT_STRING: u8 = der::TAG_BIT_STRING;
const OCTET_STRING: u8 = der::TAG_OCTET_STRING;
const BOOLEAN: u8 = der::TAG_BOOLEAN;
const NULL: u8 = der::TAG_NULL;
const OID: u8 = der::TAG_OID;
const UTF8_STRING: u8 = 0x0c;
const NUMERIC_STRING: u8 = 0x12;
const PRINTABLE_STRING: u8 = 0x13;
const T61_STRING: u8 = 0x14;
const IA5_STRING: u8 = 0x16;
const UNIVERSAL_STRING: u8 = 0x1c;
const BMP_STRING: u8 = 0x1e;
/// GeneralName uniformResourceIdentifier `[6] IMPLICIT IA5String`.
const GN_URI: u8 = 0x86;

/// Encoded OBJECT IDENTIFIER contents.
mod oids {
    pub const SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11];
    pub const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
    pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];
    pub const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7];
    pub const COMMON_NAME: &[u8] = &[0x55, 4, 3];
    pub const SERIAL_NUMBER: &[u8] = &[0x55, 4, 5];
    pub const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
    pub const SKI: &[u8] = &[0x55, 0x1d, 0x0e];
    pub const AKI: &[u8] = &[0x55, 0x1d, 0x23];
    pub const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
    pub const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
    pub const CRL_DP: &[u8] = &[0x55, 0x1d, 0x1f];
    pub const CERT_POLICIES: &[u8] = &[0x55, 0x1d, 0x20];
    pub const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
    pub const NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];
    pub const AIA: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 1];
    pub const SIA: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 11];
    pub const IP_ADDR_BLOCK: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 7];
    pub const AS_SYS_NUM: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 8];
    pub const PROXY_CERT_INFO: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 14];
    pub const NS_CERT_TYPE: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 1, 1];
    /// `x509.c` `certpol_oid`, id-cp-ipAddr-asNumber 1.3.6.1.5.5.7.14.2.
    pub const RPKI_POLICY: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 14, 2];
    /// id-qt-cps 1.3.6.1.5.5.7.2.1.
    pub const QT_CPS: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 2, 1];
    pub const AD_CA_ISSUERS: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 2];
    pub const AD_CA_REPOSITORY: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 5];
    pub const AD_RPKI_MANIFEST: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 10];
    pub const AD_SIGNED_OBJECT: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 11];
    pub const AD_RPKI_NOTIFY: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 0x30, 13];
    /// `x509.c` `bgpsec_oid`, id-kp-bgpsec-router 1.3.6.1.5.5.7.3.30.
    pub const KP_BGPSEC_ROUTER: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 30];
}

/// OpenSSL `KU_*` bit values as `ex_kusage` holds them.
const KU_DIGITAL_SIGNATURE: u32 = 0x0080;
const KU_KEY_CERT_SIGN: u32 = 0x0004;
const KU_CRL_SIGN: u32 = 0x0002;

/// `extern.h` `enum cert_purpose` (without `CERT_PURPOSE_INVALID`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// Self-signed CA certificate (trust anchor).
    Ta,
    Ca,
    Ee,
    BgpsecRouter,
}

/// A resource certificate that passed the rpki-client profile checks. Its signature is not checked
/// by parsing (except in [`parse_ta`]); use [`Cert::verify_signed_by`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cert {
    /// The whole certificate.
    pub der: Vec<u8>,
    /// The TBSCertificate (header included) within `der`; the signed bytes.
    pub tbs: Range<usize>,
    /// signatureValue (without the BIT STRING unused-bits octet).
    pub sig: Vec<u8>,
    /// serialNumber magnitude, big-endian, no sign octet.
    pub serial: Vec<u8>,
    /// Issuer Name, whole DER encoding.
    pub issuer: Vec<u8>,
    /// Subject Name, whole DER encoding.
    pub subject: Vec<u8>,
    pub not_before: i64,
    pub not_after: i64,
    pub ski: [u8; 20],
    pub aki: Option<[u8; 20]>,
    pub purpose: Purpose,
    /// SubjectPublicKeyInfo, whole DER encoding.
    pub spki: Vec<u8>,
    /// RFC 3779 resources; a family or extension that is absent is `Ranges(vec![])`.
    pub res: Resources,
    pub crl_uri: Option<String>,
    pub aia_uri: Option<String>,
    pub repo_uri: Option<String>,
    pub mft_uri: Option<String>,
    pub notify_uri: Option<String>,
    pub signed_object_uri: Option<String>,
    /// A subjectAltName extension is present (rpki-client ignores it; libcrypto name constraints do not).
    pub has_san: bool,
    /// The nameConstraints extension, decoded as libcrypto does (rpki-client ignores it when not critical;
    /// `X509_verify_cert` applies it to the certificates below).
    pub name_constraints: Option<NameConstraints>,
}

impl Cert {
    pub fn tbs(&self) -> &[u8] {
        &self.der[self.tbs.clone()]
    }

    /// Check this certificate's signature (sha256WithRSAEncryption) with the RSA key in
    /// `issuer_spki`: libcrypto `X509_verify` / `ASN1_item_verify` / `ossl_rsa_verify`.
    pub fn verify(&self, issuer_spki: &[u8]) -> Result<(), Reject> {
        verify_rsa_sha256(issuer_spki, self.tbs(), &self.sig)
    }

    /// Is the signature valid under the RSA key in `issuer_spki`? See [`Cert::verify`].
    pub fn verify_signed_by(&self, issuer_spki: &[u8]) -> bool {
        self.verify(issuer_spki).is_ok()
    }
}

/// RSA PKCS#1 v1.5 / SHA-256 verification of `sig` over `tbs` with the key in `issuer_spki`; shared by
/// certificates and CRLs (libcrypto `X509_verify` / `X509_CRL_verify`, both `ASN1_item_verify` /
/// `ossl_rsa_verify`).
pub(crate) fn verify_rsa_sha256(issuer_spki: &[u8], tbs: &[u8], sig: &[u8]) -> Result<(), Reject> {
    let (rsa_pub, n, _) = rsa_from_spki(issuer_spki).at("issuer SubjectPublicKeyInfo")?;
    // libcrypto rsa_sign.c ossl_rsa_verify: RSA_R_WRONG_SIGNATURE_LENGTH unless the signature is
    // exactly RSA_size (the modulus length in octets), shorter or longer alike.
    if sig.len() != n.len() {
        return Err(rule("signature length differs from modulus length"));
    }
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, rsa_pub)
        .verify(tbs, sig)
        .map_err(|_| rule("failed to verify signature"))
}

/// `x509.c` `x509_check_tbs_sigalg` after the `X509_ALGOR_cmp` of `cert_check_sigalg` /
/// `crl_check_sigalg`: the outer and inner AlgorithmIdentifier encodings must be equal, and be
/// sha256WithRSAEncryption with NULL or absent parameters. `tbs_alg` is the full TLV.
pub(crate) fn check_sig_alg(sig_alg: &[u8], tbs_alg: &[u8]) -> Result<(), Reject> {
    if sig_alg != tbs_alg {
        return Err(rule("signatureAlgorithm and signature AlgorithmIdentifier mismatch"));
    }
    let mut top = Reader::new(tbs_alg);
    let mut a = Reader::new(top.tlv(SEQUENCE).at(F_SIGNATURE)?);
    let o = a.tlv(OID).and_then(der::oid).at(F_SIGNATURE)?;
    let params = if a.is_empty() { None } else { Some(a.any().at(F_SIGNATURE)?) };
    a.end().at(F_SIGNATURE)?;
    if !o.is(oids::SHA256_WITH_RSA) {
        return Err(rule("wrong signature algorithm"));
    }
    if !matches!(params, None | Some((NULL, []))) {
        return Err(rule("wrong ASN.1 parameters for sha256WithRSAEncryption"));
    }
    Ok(())
}

/// `cert.c` `cert_parse`: a CA, TA or BGPsec router certificate file (not an EE certificate).
pub fn parse(der: &[u8]) -> Result<Cert, Reject> {
    let c = parse_internal(der)?;
    if c.purpose == Purpose::Ee {
        return Err(rule("unexpected EE cert"));
    }
    Ok(c)
}

/// `cert.c` `cert_parse_ee_cert`: the EE certificate of a signed object. (`constraints_validate`, the
/// optional per-TAL constraints files, is not part of this module.)
pub fn parse_ee(der: &[u8]) -> Result<Cert, Reject> {
    let c = parse_internal(der)?;
    if c.purpose != Purpose::Ee {
        return Err(rule("expected EE cert"));
    }
    Ok(c)
}

/// `cert.c` `ta_parse` after `cert_parse`: the key must be the TAL's, the certificate valid at `now`,
/// self-signed with that key, and without inherited resources.
pub fn parse_ta(der: &[u8], tal_spki: &[u8], now: i64) -> Result<Cert, Reject> {
    let c = parse(der)?;
    // libcrypto d2i_PUBKEY + EVP_PKEY_cmp: compares the keys, not the encodings. rsa_pub_decode
    // ignores the AlgorithmIdentifier parameters of rsaEncryption. A non-RSA key on either side
    // cannot match (the TA itself must have an RSA key).
    let tal = spki_parts(tal_spki).at("TAL SubjectPublicKeyInfo")?;
    if !tal.alg.is(oids::RSA_ENCRYPTION) {
        return Err(rule("TAL pubkey is not RSA"));
    }
    let tal_key = rsa_key(tal.key).at("TAL RSAPublicKey")?;
    let Ok((_, n, e)) = rsa_from_spki(&c.spki) else {
        return Err(rule("certificate pubkey is not RSA"));
    };
    if (n, e) != tal_key {
        return Err(rule("pubkey does not match TAL pubkey"));
    }
    if c.not_before > now {
        return Err(rule("certificate not yet valid"));
    }
    if c.not_after < now {
        return Err(rule("certificate has expired"));
    }
    if c.purpose != Purpose::Ta {
        return Err(rule("expected trust anchor purpose"));
    }
    c.verify(tal_spki)?;
    // x509.c x509_any_inherits.
    if c.res.ip4 == IpRes::Inherit || c.res.ip6 == IpRes::Inherit || c.res.asn == AsRes::Inherit {
        return Err(rule("Trust anchor IP/AS resources may not inherit"));
    }
    Ok(c)
}

/// libcrypto `X509_NAME_cmp`: do two Name encodings compare equal after canonicalisation
/// (`x509_name_canon`)? False if either is not a decodable Name.
pub fn names_equal(a: &[u8], b: &[u8]) -> bool {
    let canon = |n: &[u8]| -> Result<Vec<u8>, DerError> {
        let mut r = Reader::new(n);
        let c = r.tlv(SEQUENCE)?;
        r.end()?;
        name_canon(c)
    };
    matches!((canon(a), canon(b)), (Ok(x), Ok(y)) if x == y)
}

/// One Extension of the TBSCertificate.
pub(crate) struct Ext<'a> {
    pub(crate) oid: &'a [u8],
    pub(crate) critical: bool,
    pub(crate) value: &'a [u8],
}

/// libcrypto tasn_dec.c `asn1_ex_c2i` V_ASN1_BOOLEAN: one content octet, any non-zero value is TRUE
/// (`X509_EXTENSION_get_critical` is `critical > 0`).
pub(crate) fn boolean(c: &[u8]) -> Result<bool, DerError> {
    match c {
        [b] => Ok(*b != 0),
        _ => Err(DerError("BOOLEAN is wrong length")),
    }
}

/// libcrypto `c2i_ASN1_BIT_STRING`: padding bits are masked to zero, not rejected. Returns the data.
fn bit_string_masked(c: &[u8]) -> Result<Vec<u8>, DerError> {
    let (unused, data) = der::bit_string(c)?;
    let mut v = data.to_vec();
    if let Some(last) = v.last_mut() {
        *last &= 0xffu8 << unused;
    }
    Ok(v)
}

/// The fields of a SubjectPublicKeyInfo.
struct SpkiParts<'a> {
    alg: der::Oid<'a>,
    /// AlgorithmIdentifier parameters: (tag, content).
    params: Option<(u8, &'a [u8])>,
    /// subjectPublicKey bits.
    key: &'a [u8],
}

fn spki_parts(spki: &[u8]) -> Result<SpkiParts<'_>, DerError> {
    let mut top = Reader::new(spki);
    let mut r = Reader::new(top.tlv(SEQUENCE)?);
    top.end()?;
    let mut a = Reader::new(r.tlv(SEQUENCE)?);
    let alg = der::oid(a.tlv(OID)?)?;
    let params = if a.is_empty() { None } else { Some(a.any()?) };
    a.end()?;
    let (unused, key) = der::bit_string(r.tlv(BIT_STRING)?)?;
    r.end()?;
    // libcrypto masks padding bits of the subjectPublicKey. For an RSA key with exponent 65537 any
    // non-zero unused count changes the final exponent octet and fails cert_compliant_rsa_key, so
    // rejecting is equivalent; for an EC key it is stricter (see the task report).
    if unused != 0 {
        return Err(DerError("subjectPublicKey has unused bits"));
    }
    Ok(SpkiParts { alg, params, key })
}

/// RSAPublicKey: (modulus, exponent) magnitudes.
fn rsa_key(key: &[u8]) -> Result<(&[u8], &[u8]), DerError> {
    let mut top = Reader::new(key);
    let mut r = Reader::new(top.tlv(SEQUENCE)?);
    top.end()?;
    let n = der::uint_magnitude(r.tlv(INTEGER)?)?;
    let e = der::uint_magnitude(r.tlv(INTEGER)?)?;
    r.end()?;
    Ok((n, e))
}

/// libcrypto `d2i_PUBKEY`, which `tal.c` uses to check that a TAL carries a key: a well-formed
/// SubjectPublicKeyInfo of a key type libcrypto decodes. Only RSA (whose RSAPublicKey must decode) and
/// EC keys are accepted; any other algorithm is rejected, as a trust anchor key must be RSA anyway
/// (`parse_ta`). Unlike `d2i_PUBKEY`, bytes after the SubjectPublicKeyInfo are an error.
pub(crate) fn check_pubkey(spki: &[u8]) -> Result<(), Reject> {
    let p = spki_parts(spki).at("SubjectPublicKeyInfo")?;
    if p.alg.is(oids::RSA_ENCRYPTION) {
        rsa_key(p.key).at("RSAPublicKey")?;
        Ok(())
    } else if p.alg.is(oids::EC_PUBLIC_KEY) {
        Ok(())
    } else {
        Err(rule("unsupported public key algorithm"))
    }
}

/// RSAPublicKey DER, modulus, exponent.
type RsaParts<'a> = (&'a [u8], &'a [u8], &'a [u8]);

/// An rsaEncryption SPKI (any parameters, as libcrypto `rsa_pub_decode`): the RSAPublicKey DER, the
/// modulus and the exponent.
fn rsa_from_spki(spki: &[u8]) -> Result<RsaParts<'_>, DerError> {
    let p = spki_parts(spki)?;
    if !p.alg.is(oids::RSA_ENCRYPTION) {
        return Err(DerError("not an RSA key"));
    }
    let (n, e) = rsa_key(p.key)?;
    Ok((p.key, n, e))
}

fn has_prefix_ci(s: &str, p: &str) -> bool {
    s.len() >= p.len() && s.as_bytes()[..p.len()].eq_ignore_ascii_case(p.as_bytes())
}

/// `x509.c` `x509_location`: the GeneralName must be a URI passing `valid_uri`.
fn location(gn_tag: u8, gn: &[u8], not_uri: &'static str, bad: &'static str) -> Result<String, Reject> {
    if gn_tag != GN_URI {
        return Err(rule(not_uri));
    }
    if !valid_uri_bytes(gn, "") {
        return Err(rule(bad));
    }
    // valid_uri admits ASCII only.
    Ok(String::from_utf8(gn.to_vec()).expect("ASCII"))
}

/// An AccessDescription: (accessMethod, GeneralName tag, GeneralName content).
type Access<'a> = (&'a [u8], u8, &'a [u8]);

/// Each AccessDescription of an AIA / SIA value.
fn access_descriptions(v: &[u8]) -> Result<Vec<Access<'_>>, DerError> {
    let mut top = Reader::new(v);
    let mut r = Reader::new(top.tlv(SEQUENCE)?);
    top.end()?;
    let mut out = vec![];
    while !r.is_empty() {
        let mut ad = Reader::new(r.tlv(SEQUENCE)?);
        let m = der::oid(ad.tlv(OID)?)?;
        let (tag, c) = ad.any()?;
        ad.end()?;
        out.push((m.0, tag, c));
    }
    Ok(out)
}

/// libcrypto tasn_dec.c `ASN1_MAX_CONSTRUCTED_NEST`: `asn1_item_embed_d2i` fails with
/// `ASN1_R_NESTED_TOO_DEEP` once more than 30 constructed levels are open.
const MAX_CONSTRUCTED_NEST: usize = 30;

/// libcrypto: a well-formed DER element tree (used for extensions libcrypto decodes but rpki-client
/// ignores). `depth` is the number of constructed levels already open around `c`; at most
/// `MAX_CONSTRUCTED_NEST` may be open. This also bounds the recursion, so hostile input cannot
/// exhaust the stack.
fn well_formed(c: &[u8], depth: usize) -> Result<(), DerError> {
    let mut r = Reader::new(c);
    while !r.is_empty() {
        let (tag, inner) = r.any()?;
        if tag & 0x20 != 0 {
            if depth >= MAX_CONSTRUCTED_NEST {
                return Err(DerError("nesting too deep"));
            }
            well_formed(inner, depth + 1)?;
        }
    }
    Ok(())
}

// ---- Names ----

/// `x509.c` `valid_printable_octet` (X.680 41.4 Table 10).
fn printable_octet(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(&b)
}

/// libcrypto `ossl_isspace`.
fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// libcrypto x_name.c `asn1_string_canon` for one AttributeValue: (tag, canonical content).
/// The value types libcrypto accepts in a Name are `B_ASN1_PRINTABLE`; of those, BIT STRING,
/// SEQUENCE and the "unknown" tags are refused here (stricter, see the task report).
fn value_canon(tag: u8, c: &[u8]) -> Result<(u8, Vec<u8>), DerError> {
    let utf8: Vec<u8> = match tag {
        // Not in ASN1_MASK_CANON: copied with its type.
        NUMERIC_STRING => return Ok((tag, c.to_vec())),
        UTF8_STRING => std::str::from_utf8(c).map_err(|_| DerError("invalid UTF8String"))?.as_bytes().to_vec(),
        // One octet per character (ASN1_STRING_to_UTF8 MBSTRING_ASC): Latin-1.
        PRINTABLE_STRING | T61_STRING | IA5_STRING => c.iter().map(|&b| b as char).collect::<String>().into_bytes(),
        BMP_STRING | UNIVERSAL_STRING => {
            let w = if tag == BMP_STRING { 2 } else { 4 };
            if !c.len().is_multiple_of(w) {
                return Err(DerError(if tag == BMP_STRING {
                    "BMPString of odd length"
                } else {
                    "UniversalString length not a multiple of 4"
                }));
            }
            let mut s = String::new();
            for ch in c.chunks(w) {
                let v = ch.iter().fold(0u32, |a, &b| a << 8 | b as u32);
                s.push(char::from_u32(v).ok_or(DerError("invalid character in BMPString/UniversalString"))?);
            }
            s.into_bytes()
        }
        _ => return Err(DerError("unsupported name string type")),
    };
    // Strip leading/trailing white space, collapse runs to one space, lowercase ASCII.
    let start = utf8.iter().position(|&b| !is_space(b)).unwrap_or(utf8.len());
    let end = utf8.iter().rposition(|&b| !is_space(b)).map_or(start, |i| i + 1);
    let mut out = Vec::with_capacity(end - start);
    let mut i = start;
    while i < end {
        let b = utf8[i];
        if is_space(b) {
            out.push(b' ');
            while i < end && is_space(utf8[i]) {
                i += 1;
            }
        } else {
            out.push(b.to_ascii_lowercase());
            i += 1;
        }
    }
    Ok((UTF8_STRING, out))
}

fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = c.len();
    if n < 0x80 {
        v.push(n as u8);
    } else {
        let b = n.to_be_bytes();
        let i = b.iter().position(|&x| x != 0).unwrap_or(b.len() - 1);
        v.push(0x80 | (b.len() - i) as u8);
        v.extend_from_slice(&b[i..]);
    }
    v.extend_from_slice(c);
    v
}

/// The RDNs of a Name: each RDN's AttributeTypeAndValues as (type, value tag, value content).
#[allow(clippy::type_complexity)]
fn name_rdns(name: &[u8]) -> Result<Vec<Vec<(der::Oid<'_>, u8, &[u8])>>, DerError> {
    let mut r = Reader::new(name);
    let mut rdns = vec![];
    while !r.is_empty() {
        let mut set = Reader::new(r.tlv(SET)?);
        let mut rdn = vec![];
        while !set.is_empty() {
            let mut atv = Reader::new(set.tlv(SEQUENCE)?);
            let t = der::oid(atv.tlv(OID)?)?;
            let (tag, v) = atv.any()?;
            atv.end()?;
            rdn.push((t, tag, v));
        }
        rdns.push(rdn);
    }
    Ok(rdns)
}

/// libcrypto x_name.c `x509_name_canon` / `i2d_name_canon`: per non-empty RDN, a SET of the
/// canonicalised AttributeTypeAndValues sorted by encoding; concatenated. A value that cannot be
/// canonicalised makes `d2i_X509_NAME` fail.
fn name_canon(name: &[u8]) -> Result<Vec<u8>, DerError> {
    let mut out = vec![];
    for rdn in name_rdns(name)? {
        if rdn.is_empty() {
            continue;
        }
        let mut atvs = vec![];
        for (t, tag, v) in rdn {
            let (ct, cv) = value_canon(tag, v)?;
            atvs.push(tlv(SEQUENCE, &[tlv(OID, t.0), tlv(ct, &cv)].concat()));
        }
        atvs.sort();
        out.extend(tlv(SET, &atvs.concat()));
    }
    Ok(out)
}

/// `x509.c` `x509_valid_name_internal` (plus the libcrypto decoding of the values). The caller names
/// the field (issuer or subject).
pub(crate) fn valid_name(name: &[u8]) -> Result<(), DerError> {
    let (mut cn, mut sn) = (0, 0);
    for (t, tag, v) in name_rdns(name)?.into_iter().flatten() {
        value_canon(tag, v)?;
        if t.is(oids::COMMON_NAME) {
            cn += 1;
            if cn > 1 {
                return Err(DerError("duplicate commonName"));
            }
            // valid_printable_string: the octets, whatever the string type.
            if !v.iter().all(|&b| printable_octet(b)) {
                return Err(DerError("commonName contains a non-PrintableString octet"));
            }
        } else if t.is(oids::SERIAL_NUMBER) {
            sn += 1;
            if sn > 1 {
                return Err(DerError("duplicate serialNumber"));
            }
        } else {
            return Err(DerError("unexpected attribute"));
        }
    }
    if cn == 0 {
        return Err(DerError("missing commonName"));
    }
    Ok(())
}

// ---- Certificate ----

/// The extensions libcrypto `ossl_x509v3_cache_extensions` decodes or rpki-client's
/// `cert_parse_extensions` switch handles: a second occurrence is an error.
const UNIQUE_EXTS: &[&[u8]] = &[
    oids::BASIC_CONSTRAINTS,
    oids::SKI,
    oids::AKI,
    oids::KEY_USAGE,
    oids::EXT_KEY_USAGE,
    oids::CRL_DP,
    oids::AIA,
    oids::SIA,
    oids::CERT_POLICIES,
    oids::IP_ADDR_BLOCK,
    oids::AS_SYS_NUM,
    oids::SUBJECT_ALT_NAME,
    oids::NAME_CONSTRAINTS,
    oids::PROXY_CERT_INFO,
    oids::NS_CERT_TYPE,
];

/// Partially built certificate while the extensions are processed.
#[derive(Default)]
struct ExtOut {
    ski: Option<[u8; 20]>,
    aki: Option<[u8; 20]>,
    crl: Option<String>,
    aia: Option<String>,
    repo: Option<String>,
    mft: Option<String>,
    notify: Option<String>,
    signed_object: Option<String>,
    ip: Option<(IpRes, IpRes)>,
    asn: Option<AsRes>,
}

// Field names used in rejection reasons.
const F_CERT: &str = "Certificate";
const F_TBS: &str = "TBSCertificate";
const F_SIG_ALG: &str = "signatureAlgorithm";
const F_SIG: &str = "signatureValue";
const F_VERSION: &str = "version";
const F_SERIAL: &str = "serialNumber";
const F_SIGNATURE: &str = "signature";
const F_ISSUER: &str = "issuer";
const F_VALIDITY: &str = "validity";
const F_SUBJECT: &str = "subject";
const F_SPKI: &str = "subjectPublicKeyInfo";
const F_EXTS: &str = "extensions";
const F_KU: &str = "keyUsage";
const F_BC: &str = "basicConstraints";
const F_EKU: &str = "extKeyUsage";
const F_SKI: &str = "subjectKeyIdentifier";
const F_AKI: &str = "authorityKeyIdentifier";
const F_CRLDP: &str = "cRLDistributionPoints";
const F_AIA: &str = "authorityInfoAccess";
const F_SIA: &str = "subjectInfoAccess";
const F_CP: &str = "certificatePolicies";
const F_IP: &str = "sbgp-ipAddrBlock";
const F_AS: &str = "sbgp-autonomousSysNum";
const F_SAN: &str = "subjectAltName";
const F_NC: &str = "nameConstraints";
const F_NS: &str = "nsCertType";

fn parse_internal(der: &[u8]) -> Result<Cert, Reject> {
    if der.len() > MAX_FILE_SIZE {
        return Err(rule("file exceeds MAX_FILE_SIZE"));
    }
    // cert_parse: d2i_X509, then "trailing garbage".
    let mut top = Reader::new(der);
    let cert_c = top.tlv(SEQUENCE).at(F_CERT)?;
    if !top.is_empty() {
        return Err(rule("trailing garbage"));
    }
    let tbs_off = der.len() - cert_c.len();
    let mut cr = Reader::new(cert_c);
    let (tbs_full, tbs_c) = cr.tlv_full(SEQUENCE).at(F_TBS)?;
    let (sig_alg, _) = cr.tlv_full(SEQUENCE).at(F_SIG_ALG)?;
    let sig_bits = cr.tlv(BIT_STRING).at(F_SIG)?;
    cr.end().at(F_CERT)?;
    let (unused, sig) = der::bit_string(sig_bits).at(F_SIG)?;

    let mut t = Reader::new(tbs_c);
    let version = match t.opt_tlv(0xa0).at(F_VERSION)? {
        None => 0, // DEFAULT v1
        Some(v) => {
            let mut r = Reader::new(v);
            let n = r.tlv(INTEGER).and_then(der::uint_u32).at(F_VERSION)?;
            r.end().at(F_VERSION)?;
            n
        }
    };
    let serial_c = t.tlv(INTEGER).at(F_SERIAL)?;
    let (tbs_alg, _) = t.tlv_full(SEQUENCE).at(F_SIGNATURE)?;
    let (issuer_full, issuer) = t.tlv_full(SEQUENCE).at(F_ISSUER)?;
    let validity = t.tlv(SEQUENCE).at(F_VALIDITY)?;
    let (subject_full, subject) = t.tlv_full(SEQUENCE).at(F_SUBJECT)?;
    let (spki_full, _) = t.tlv_full(SEQUENCE).at(F_SPKI)?;
    let issuer_uid = t.opt_tlv(0x81).at("issuerUniqueID")?;
    let subject_uid = t.opt_tlv(0x82).at("subjectUniqueID")?;
    let exts_c = t.opt_tlv(0xa3).at(F_EXTS)?;
    t.end().at(F_TBS)?;

    let spki = spki_parts(spki_full).at(F_SPKI)?;
    let mut exts: Vec<Ext<'_>> = vec![];
    if let Some(c) = exts_c {
        let mut r = Reader::new(c);
        let mut list = Reader::new(r.tlv(SEQUENCE).at(F_EXTS)?);
        r.end().at(F_EXTS)?;
        while !list.is_empty() {
            let mut e = Reader::new(list.tlv(SEQUENCE).at(F_EXTS)?);
            let oid = e.tlv(OID).and_then(der::oid).at(F_EXTS)?.0;
            let critical = match e.opt_tlv(BOOLEAN).at(F_EXTS)? {
                Some(b) => boolean(b).at(F_EXTS)?,
                None => false,
            };
            let value = e.tlv(OCTET_STRING).at(F_EXTS)?;
            e.end().at(F_EXTS)?;
            exts.push(Ext { oid, critical, value });
        }
    }
    for (i, e) in exts.iter().enumerate() {
        if UNIQUE_EXTS.contains(&e.oid) && exts[..i].iter().any(|p| p.oid == e.oid) {
            return Err(rule("duplicate extension"));
        }
    }
    let find = |o: &[u8]| exts.iter().find(|e| e.oid == o);

    // libcrypto ossl_x509v3_cache_extensions: extensions rpki-client does not handle but libcrypto
    // decodes; a decoding failure makes the certificate invalid (X509_check_purpose fails).
    let mut name_constraints = None;
    for e in &exts {
        if e.oid == oids::PROXY_CERT_INFO {
            // EXFLAG_PROXY: invalid together with cA, otherwise X509_verify_cert fails with
            // X509_V_ERR_PROXY_CERTIFICATES_NOT_ALLOWED (rpki-client does not allow proxy certs).
            return Err(rule("proxy certificate"));
        }
        if e.oid == oids::SUBJECT_ALT_NAME || e.oid == oids::NAME_CONSTRAINTS {
            let f = if e.oid == oids::SUBJECT_ALT_NAME { F_SAN } else { F_NC };
            let mut r = Reader::new(e.value);
            let c = r.tlv(SEQUENCE).at(f)?;
            r.end().at(f)?;
            // The extension value's SEQUENCE is the first open level.
            well_formed(c, 1).at(f)?;
            if e.oid == oids::NAME_CONSTRAINTS {
                name_constraints = Some(ncons::parse(e.value).at(f)?);
            }
        }
        if e.oid == oids::NS_CERT_TYPE {
            let mut r = Reader::new(e.value);
            r.tlv(BIT_STRING).and_then(bit_string_masked).at(F_NS)?;
            r.end().at(F_NS)?;
        }
    }

    // ---- cert_check_purpose ----
    let ku_ext = find(oids::KEY_USAGE).ok_or(rule("missing KeyUsage"))?;
    if !ku_ext.critical {
        return Err(rule("KeyUsage not critical"));
    }
    // libcrypto ex_kusage: data[0] | data[1] << 8 of the (masked) BIT STRING; zero is invalid
    // (v3_purp.c X509V3_R_EMPTY_KEY_USAGE).
    let ku = {
        let mut r = Reader::new(ku_ext.value);
        let d = r.tlv(BIT_STRING).and_then(bit_string_masked).at(F_KU)?;
        r.end().at(F_KU)?;
        let v = d.first().map_or(0, |&b| b as u32) | d.get(1).map_or(0, |&b| (b as u32) << 8);
        if v == 0 {
            return Err(rule("KeyUsage: empty"));
        }
        v
    };
    // BASIC_CONSTRAINTS ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }
    let bc = match find(oids::BASIC_CONSTRAINTS) {
        None => None,
        Some(e) => {
            let mut top = Reader::new(e.value);
            let mut r = Reader::new(top.tlv(SEQUENCE).at(F_BC)?);
            top.end().at(F_BC)?;
            let ca = match r.opt_tlv(BOOLEAN).at(F_BC)? {
                Some(b) => boolean(b).at(F_BC)?,
                None => false,
            };
            let pathlen = r.opt_tlv(INTEGER).at(F_BC)?;
            r.end().at(F_BC)?;
            if let Some(p) = pathlen {
                // libcrypto v3_purp.c: a negative pathLenConstraint is invalid.
                if p.first().is_some_and(|&b| b & 0x80 != 0) {
                    return Err(rule("basicConstraints: negative pathLen"));
                }
                der::uint_magnitude(p).at(F_BC)?;
            }
            Some((ca, pathlen.is_some(), e.critical))
        }
    };
    // EXTENDED_KEY_USAGE ::= SEQUENCE OF OBJECT IDENTIFIER
    let eku = match find(oids::EXT_KEY_USAGE) {
        None => None,
        Some(e) => {
            let mut top = Reader::new(e.value);
            let mut r = Reader::new(top.tlv(SEQUENCE).at(F_EKU)?);
            top.end().at(F_EKU)?;
            let mut v = vec![];
            while !r.is_empty() {
                v.push(r.tlv(OID).and_then(der::oid).at(F_EKU)?);
            }
            Some((v, e.critical))
        }
    };
    let ski_raw = match find(oids::SKI) {
        None => None,
        Some(e) => {
            let mut r = Reader::new(e.value);
            let s = r.tlv(OCTET_STRING).at(F_SKI)?;
            r.end().at(F_SKI)?;
            Some(s)
        }
    };
    let aki_raw = match find(oids::AKI) {
        None => None,
        Some(e) => Some(parse_aki(e.value).at(F_AKI)?),
    };
    // libcrypto EXFLAG_SI: X509_NAME_cmp(subject, issuer) == 0. EXFLAG_SS: additionally
    // X509_check_akid (the AKI keyIdentifier, if both are present, equals the SKI) and
    // check_sig_alg_match (an RSA key for sha256WithRSAEncryption). AKI issuer/serial fields would
    // also enter X509_check_akid, but cert_aki rejects them for every purpose.
    valid_name(subject).at(F_SUBJECT)?;
    valid_name(issuer).at(F_ISSUER)?;
    let self_issued = name_canon(subject).at(F_SUBJECT)? == name_canon(issuer).at(F_ISSUER)?;
    let akid_ok = match (aki_raw.and_then(|a| a.keyid), ski_raw) {
        (Some(k), Some(s)) => k == s,
        _ => true,
    };
    let self_signed = self_issued && akid_ok && spki.alg.is(oids::RSA_ENCRYPTION);

    // libcrypto X509_check_ca / check_ca: 0 if KU lacks keyCertSign; with BC, cA; without BC 4.
    let is_ca = if ku & KU_KEY_CERT_SIGN == 0 {
        false
    } else {
        match bc {
            Some((ca, _, _)) => ca,
            None => return Err(rule("no basic constraints, but keyCertSign set")),
        }
    };
    let purpose = if is_ca {
        let (_, pathlen, critical) = bc.expect("is_ca implies BC");
        if !critical {
            return Err(rule("Basic Constraints must be marked critical"));
        }
        if pathlen {
            return Err(rule("Path Length Constraint must be absent"));
        }
        if ku != KU_KEY_CERT_SIGN | KU_CRL_SIGN {
            return Err(rule("key usage violation"));
        }
        if eku.is_some() {
            return Err(rule("EKU not allowed"));
        }
        if self_signed {
            Purpose::Ta
        } else if !self_issued {
            Purpose::Ca
        } else {
            return Err(rule("self-issued cert with AKI-SKI mismatch"));
        }
    } else {
        if bc.is_some() {
            return Err(rule("Basic Constraints ext in non-CA cert"));
        }
        if self_issued {
            return Err(rule("EE cert must not be self-issued or self-signed"));
        }
        if ku != KU_DIGITAL_SIGNATURE {
            return Err(rule("KU must be digitalSignature"));
        }
        match &eku {
            None => Purpose::Ee,
            Some((_, true)) => return Err(rule("EKU: extension must not be marked critical")),
            // RFC 8209 3.1.3.2: id-kp-bgpsec-router must be present, others are allowed.
            Some((list, false)) if list.iter().any(|o| o.is(oids::KP_BGPSEC_ROUTER)) => Purpose::BgpsecRouter,
            Some(_) => return Err(rule("unknown certificate purpose")),
        }
    };

    // ---- cert_parse_internal ----
    if version != 2 {
        return Err(rule("X.509 version must be v3"));
    }
    // x509_valid_seqnum: non-negative, fits in 20 octets, below 2^159.
    let serial = der::uint_magnitude(serial_c).at(F_SERIAL)?;
    if serial.len() > 20 || (serial.len() == 20 && serial[0] & 0x80 != 0) {
        return Err(rule("serialNumber should fit in 20 octets"));
    }
    // cert_check_sigalg: X509_ALGOR_cmp of the two AlgorithmIdentifiers, then
    // x509_check_tbs_sigalg: sha256WithRSAEncryption with NULL or absent parameters.
    check_sig_alg(sig_alg, tbs_alg)?;
    // libcrypto ASN1_item_verify: a signature with unused bits never verifies.
    if unused != 0 {
        return Err(rule("signature BIT STRING has unused bits"));
    }
    // cert_check_validity_period. libcrypto X509_cmp_time (run by X509_verify_cert for every
    // certificate) requires exactly YYMMDDHHMMSSZ or YYYYMMDDHHMMSSZ, which der::time enforces; it does
    // not enforce UTCTime for dates before 2050.
    let (not_before, not_after) = {
        let mut r = Reader::new(validity);
        let nb = r.any().and_then(|(t, c)| der::time(t, c)).at("notBefore")?;
        let na = r.any().and_then(|(t, c)| der::time(t, c)).at("notAfter")?;
        r.end().at(F_VALIDITY)?;
        (nb, na)
    };
    if not_before > not_after {
        return Err(rule("notAfter precedes notBefore"));
    }
    check_spki(&spki, purpose)?;
    if issuer_uid.is_some() || subject_uid.is_some() {
        return Err(rule("issuer or subject unique identifiers not allowed"));
    }

    // ---- cert_parse_extensions ----
    if exts.is_empty() {
        return Err(rule("certificate without X.509v3 extensions"));
    }
    let mut out = ExtOut::default();
    for e in &exts {
        match e.oid {
            // Handled in cert_check_purpose.
            o if o == oids::BASIC_CONSTRAINTS || o == oids::KEY_USAGE || o == oids::EXT_KEY_USAGE => {}
            o if o == oids::SKI => out.ski = Some(cert_ski(e, spki.key)?),
            o if o == oids::AKI => out.aki = Some(cert_aki(e)?),
            o if o == oids::CRL_DP => out.crl = Some(cert_crldp(e, purpose)?),
            o if o == oids::AIA => out.aia = Some(cert_aia(e, purpose)?),
            o if o == oids::SIA => cert_sia(e, purpose, &mut out)?,
            o if o == oids::CERT_POLICIES => certificate_policies(e)?,
            o if o == oids::IP_ADDR_BLOCK => {
                if !e.critical {
                    return Err(rule("sbgp-ipAddrBlock: extension not critical"));
                }
                out.ip = Some(resources::parse_ip(e.value).at(F_IP)?);
            }
            o if o == oids::AS_SYS_NUM => {
                if !e.critical {
                    return Err(rule("autonomousSysNum: extension not critical"));
                }
                out.asn = Some(resources::parse_as(e.value).at(F_AS)?);
            }
            _ => {
                if e.critical {
                    return Err(rule("unknown critical extension"));
                }
                // rpki-client: "ignoring <oid>".
            }
        }
    }
    let is_ca_purpose = matches!(purpose, Purpose::Ta | Purpose::Ca);
    if bc.is_none() && is_ca_purpose {
        return Err(rule("CA cert without basic constraints"));
    }
    if bc.is_some() && !is_ca_purpose {
        return Err(rule("non-CA cert with basic constraints"));
    }
    let ski = out.ski.ok_or(rule("cert without SKI"))?;
    match out.aki {
        None if purpose != Purpose::Ta => return Err(rule("non-TA cert without AKI")),
        Some(a) if purpose == Purpose::Ta && a != ski => return Err(rule("TA cert with mismatch between AKI and SKI")),
        Some(a) if purpose != Purpose::Ta && a == ski => {
            return Err(rule("non-TA cert must not have matching AKI and SKI"))
        }
        _ => {}
    }
    match (&eku, purpose) {
        (None, Purpose::BgpsecRouter) => return Err(rule("BGPsec Router cert without extended key usage")),
        (Some(_), p) if p != Purpose::BgpsecRouter => return Err(rule("non-BGPsec cert with extended key usage")),
        _ => {}
    }
    match (&out.crl, purpose) {
        (None, p) if p != Purpose::Ta => return Err(rule("non-TA cert without CRL Distribution Point")),
        (Some(_), Purpose::Ta) => return Err(rule("TA cert with CRL Distribution Point")),
        _ => {}
    }
    match (&out.aia, purpose) {
        (None, p) if p != Purpose::Ta => return Err(rule("non-TA cert without AIA")),
        (Some(_), Purpose::Ta) => return Err(rule("TA cert with AIA")),
        _ => {}
    }
    let has_sia = exts.iter().any(|e| e.oid == oids::SIA);
    // Without filemode the RSC / Geofeed exception for EE certs does not apply.
    if !has_sia && purpose != Purpose::BgpsecRouter {
        return Err(rule("cert without SIA"));
    }
    if has_sia && purpose == Purpose::BgpsecRouter {
        return Err(rule("BGPsec Router cert with SIA"));
    }
    if find(oids::CERT_POLICIES).is_none() {
        return Err(rule("missing certificate policy"));
    }
    if out.ip.is_none() && out.asn.is_none() {
        return Err(rule("cert without IP or AS resources"));
    }
    if purpose == Purpose::BgpsecRouter {
        if out.ip.is_some() {
            return Err(rule("BGPsec Router cert with IP resources"));
        }
        match &out.asn {
            None => return Err(rule("BGPsec Router cert without AS resources")),
            Some(AsRes::Inherit) => return Err(rule("BGPsec Router cert with inherit element")),
            // cert_has_one_as: a single ASId (resources.rs never yields a singular range).
            Some(AsRes::Ranges(r)) if r.len() == 1 && r[0].0 == r[0].1 => {}
            Some(_) => return Err(rule("BGPsec Router certs with more than one AS number are not supported")),
        }
    }

    let (ip4, ip6) = out.ip.unwrap_or((IpRes::Ranges(vec![]), IpRes::Ranges(vec![])));
    Ok(Cert {
        der: der.to_vec(),
        tbs: tbs_off..tbs_off + tbs_full.len(),
        sig: sig.to_vec(),
        serial: serial.to_vec(),
        issuer: issuer_full.to_vec(),
        subject: subject_full.to_vec(),
        not_before,
        not_after,
        ski,
        aki: out.aki,
        purpose,
        spki: spki_full.to_vec(),
        res: Resources { ip4, ip6, asn: out.asn.unwrap_or(AsRes::Ranges(vec![])) },
        crl_uri: out.crl,
        aia_uri: out.aia,
        repo_uri: out.repo,
        mft_uri: out.mft,
        notify_uri: out.notify,
        signed_object_uri: out.signed_object,
        has_san: exts.iter().any(|e| e.oid == oids::SUBJECT_ALT_NAME),
        name_constraints,
    })
}

/// `cert.c` `cert_check_spki` (with `experimental` off).
fn check_spki(spki: &SpkiParts<'_>, purpose: Purpose) -> Result<(), Reject> {
    if purpose != Purpose::BgpsecRouter {
        if !spki.alg.is(oids::RSA_ENCRYPTION) {
            return Err(rule("SPKI not RSAPublicKey"));
        }
        // RFC 4055 1.2: parameters are NULL (ptype V_ASN1_NULL).
        if !matches!(spki.params, Some((NULL, []))) {
            return Err(rule("rsaEncryption parameters not NULL"));
        }
        // cert_compliant_rsa_key, RFC 7935 3: a 2048-bit modulus, exponent 65537.
        let (n, e) = rsa_key(spki.key).at("RSAPublicKey")?;
        if n.len() != 256 || n[0] & 0x80 == 0 {
            return Err(rule("want 2048-bit RSA modulus"));
        }
        if e != [1, 0, 1] {
            return Err(rule("public RSA exponent not 65537"));
        }
        return Ok(());
    }
    if !spki.alg.is(oids::EC_PUBLIC_KEY) {
        return Err(rule("SPKI not an ecPublicKey"));
    }
    // RFC 5480 2.1.1: namedCurve; RFC 8608 3.1: P-256.
    let Some((OID, curve)) = spki.params else {
        return Err(rule("ecPublicKey parameters not namedCurve"));
    };
    if !der::oid(curve).at("namedCurve")?.is(oids::PRIME256V1) {
        return Err(rule("named curve not P-256"));
    }
    // cert_compliant_ec_key: libcrypto o2i_ECPublicKey sets the conversion form from the first octet;
    // only the uncompressed form (0x04 || X || Y) is allowed.
    if spki.key.first() != Some(&0x04) {
        return Err(rule("public key not uncompressed"));
    }
    // EC_KEY_check_key: on the curve (and, P-256 having cofactor 1, of the group order). ring's ECDH
    // public-key parsing performs exactly this validation (coordinates below p, point on the curve).
    if !ec_p256_point_valid(spki.key) {
        return Err(rule("EC_KEY_check_key failed"));
    }
    Ok(())
}

/// Validate an uncompressed P-256 point with ring (an ECDH agreement against an ephemeral key fails
/// exactly when the peer public key does not parse as a point on the curve).
fn ec_p256_point_valid(point: &[u8]) -> bool {
    use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256};
    if point.len() != 65 {
        return false;
    }
    let Ok(k) = EphemeralPrivateKey::generate(&ECDH_P256, &ring::rand::SystemRandom::new()) else {
        return false;
    };
    agree_ephemeral(k, &UnparsedPublicKey::new(&ECDH_P256, point), |_| ()).is_ok()
}

/// AuthorityKeyIdentifier fields.
#[derive(Clone, Copy)]
pub(crate) struct Aki<'a> {
    pub(crate) keyid: Option<&'a [u8]>,
    pub(crate) issuer_or_serial: bool,
}

/// AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT OCTET STRING OPTIONAL,
/// authorityCertIssuer [1] IMPLICIT GeneralNames OPTIONAL, authorityCertSerialNumber [2] IMPLICIT
/// INTEGER OPTIONAL }
pub(crate) fn parse_aki(v: &[u8]) -> Result<Aki<'_>, DerError> {
    let mut top = Reader::new(v);
    let mut r = Reader::new(top.tlv(SEQUENCE)?);
    top.end()?;
    let keyid = r.opt_tlv(0x80)?;
    let issuer = r.opt_tlv(0xa1)?;
    if let Some(i) = issuer {
        // Inside the AKI SEQUENCE and the [1] element.
        well_formed(i, 2)?;
    }
    let serial = r.opt_tlv(0x82)?;
    if let Some(s) = serial {
        der::uint_magnitude(s)?;
    }
    r.end()?;
    Ok(Aki { keyid, issuer_or_serial: issuer.is_some() || serial.is_some() })
}

/// `cert.c` `cert_ski`.
fn cert_ski(e: &Ext<'_>, spk: &[u8]) -> Result<[u8; 20], Reject> {
    if e.critical {
        return Err(rule("SKI: extension not non-critical"));
    }
    let mut r = Reader::new(e.value);
    let os = r.tlv(OCTET_STRING).at(F_SKI)?;
    r.end().at(F_SKI)?;
    // X509_pubkey_digest: SHA-1 of the subjectPublicKey bits.
    let md = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, spk);
    if os.len() != 20 {
        return Err(rule("SKI: want 20 bytes SHA1 hash"));
    }
    if os != md.as_ref() {
        return Err(rule("SKI does not match SHA1 hash of SPK"));
    }
    Ok(os.try_into().expect("20 bytes"))
}

/// `cert.c` `cert_aki`.
fn cert_aki(e: &Ext<'_>) -> Result<[u8; 20], Reject> {
    if e.critical {
        return Err(rule("AKI extension not non-critical"));
    }
    let a = parse_aki(e.value).at(F_AKI)?;
    if a.issuer_or_serial {
        return Err(rule("AKI: authorityCertIssuer or authorityCertSerialNumber present"));
    }
    let k = a.keyid.ok_or(rule("AKI: Key Identifier missing"))?;
    k.try_into().map_err(|_| rule("AKI: want 20 bytes SHA1 hash"))
}

/// `cert.c` `cert_crldp` (RFC 6487 4.8.6).
fn cert_crldp(e: &Ext<'_>, purpose: Purpose) -> Result<String, Reject> {
    if purpose == Purpose::Ta {
        return Err(rule("CRL distribution point must be omitted from TA certificates"));
    }
    if e.critical {
        return Err(rule("CRL distribution point extension not non-critical"));
    }
    let mut top = Reader::new(e.value);
    let mut list = Reader::new(top.tlv(SEQUENCE).at(F_CRLDP)?);
    top.end().at(F_CRLDP)?;
    let mut dps = vec![];
    while !list.is_empty() {
        dps.push(list.tlv(SEQUENCE).at(F_CRLDP)?);
    }
    if dps.len() != 1 {
        return Err(rule("CRL distribution point: want 1 element"));
    }
    // DistributionPoint ::= SEQUENCE { distributionPoint [0] DistributionPointName OPTIONAL,
    // reasons [1] ReasonFlags OPTIONAL, cRLIssuer [2] GeneralNames OPTIONAL }
    let mut dp = Reader::new(dps[0]);
    let name = dp.opt_tlv(0xa0).at(F_CRLDP)?;
    let reasons = dp.opt_tlv(0x81).at(F_CRLDP)?;
    let crl_issuer = dp.opt_tlv(0xa2).at(F_CRLDP)?;
    dp.end().at(F_CRLDP)?;
    if crl_issuer.is_some() {
        return Err(rule("CRL CRLIssuer field disallowed"));
    }
    if reasons.is_some() {
        return Err(rule("CRL Reasons field disallowed"));
    }
    let name = name.ok_or(rule("CRL: no distribution point name"))?;
    // DistributionPointName ::= CHOICE { fullName [0] GeneralNames, nameRelativeToCRLIssuer [1] RDN }
    let mut n = Reader::new(name);
    let (tag, names) = n.any().at(F_CRLDP)?;
    n.end().at(F_CRLDP)?;
    match tag {
        0xa0 => {}
        0xa1 => return Err(rule("nameRelativeToCRLIssuer disallowed")),
        _ => return Err(rule("CRL DistributionPointName: expected fullName")),
    }
    let mut r = Reader::new(names);
    let mut crl = None;
    while !r.is_empty() {
        let (t, c) = r.any().at(F_CRLDP)?;
        let u = location(t, c, "CRL distribution point not URI", "CRL distribution point bad location")?;
        if crl.is_none() && has_prefix_ci(&u, "rsync://") {
            crl = Some(u);
        }
    }
    crl.ok_or(rule("no rsync URI in CRL distribution point"))
}

/// `cert.c` `cert_aia` (RFC 6487 4.8.7).
fn cert_aia(e: &Ext<'_>, purpose: Purpose) -> Result<String, Reject> {
    if purpose == Purpose::Ta {
        return Err(rule("AIA must be absent from a self-signed certificate"));
    }
    if e.critical {
        return Err(rule("AIA: extension not non-critical"));
    }
    let mut aia = None;
    for (m, t, c) in access_descriptions(e.value).at(F_AIA)? {
        if m != oids::AD_CA_ISSUERS {
            return Err(rule("AIA: unexpected accessMethod"));
        }
        let u = location(t, c, "AIA: caIssuers not URI", "AIA: caIssuers bad location")?;
        if aia.is_none() && has_prefix_ci(&u, "rsync://") {
            aia = Some(u);
        }
    }
    aia.ok_or(rule("AIA: expected caIssuers accessMethod with rsync protocol"))
}

/// `cert.c` `cert_sia`, `cert_ca_sia`, `cert_ee_sia` (RFC 6487 4.8.8, RFC 8182 3.2).
fn cert_sia(e: &Ext<'_>, purpose: Purpose, out: &mut ExtOut) -> Result<(), Reject> {
    if purpose == Purpose::BgpsecRouter {
        // cert_sia: "RFC 8209, 3.1.3.3, SIA MUST be omitted from BGPsec router certs".
        return Err(rule("SIA MUST be omitted from BGPsec router certs"));
    }
    if e.critical {
        return Err(rule("SIA: extension not non-critical"));
    }
    let ads = access_descriptions(e.value).at(F_SIA)?;
    if purpose == Purpose::Ee {
        for (m, t, c) in ads {
            if m == oids::AD_RPKI_NOTIFY {
                // Seen in the wild (RFC 6487 errata 7239); skipped.
                continue;
            } else if m == oids::AD_SIGNED_OBJECT {
                let u = location(t, c, "SIA: signedObject not URI", "SIA: signedObject bad location")?;
                if out.signed_object.is_none() && has_prefix_ci(&u, "rsync://") {
                    out.signed_object = Some(u);
                }
            } else {
                return Err(rule("EE SIA: unexpected accessMethod"));
            }
        }
        // The "mismatch between pathname and SIA" check needs the file name: the caller's.
        if out.signed_object.is_none() {
            return Err(rule("SIA: no signedObject"));
        }
        return Ok(());
    }
    for (m, t, c) in ads {
        if m == oids::AD_CA_REPOSITORY {
            let mut u = location(t, c, "SIA: caRepository not URI", "SIA: caRepository bad location")?;
            if out.repo.is_none() && has_prefix_ci(&u, "rsync://") {
                if !u.ends_with('/') {
                    u.push('/');
                }
                out.repo = Some(u);
            }
        } else if m == oids::AD_RPKI_MANIFEST {
            let u = location(t, c, "SIA: rpkiManifest not URI", "SIA: rpkiManifest bad location")?;
            if out.mft.is_none() && has_prefix_ci(&u, "rsync://") {
                out.mft = Some(u);
            }
        } else if m == oids::AD_RPKI_NOTIFY {
            let u = location(t, c, "SIA: rpkiNotify not URI", "SIA: rpkiNotify bad location")?;
            if !has_prefix_ci(&u, "https://") {
                return Err(rule("non-https uri in rpkiNotify"));
            }
            if out.notify.is_some() {
                return Err(rule("unexpected rpkiNotify accessMethod"));
            }
            out.notify = Some(u);
        } else {
            return Err(rule("SIA: unexpected accessMethod"));
        }
    }
    let (Some(mft), Some(repo)) = (&out.mft, &out.repo) else {
        return Err(rule("SIA: missing caRepository or rpkiManifest"));
    };
    let slash = mft.rfind('/').ok_or(rule("SIA: invalid rpkiManifest entry"))?;
    let file = &mft[slash + 1..];
    if !valid_filename(file.as_bytes()) {
        return Err(rule("SIA: rpkiManifest filename contains invalid characters"));
    }
    if !mft.starts_with(repo.as_str()) || repo.len() != slash + 1 {
        return Err(rule("SIA: conflicting URIs for caRepository and rpkiManifest"));
    }
    // mft.c rtype_from_file_extension.
    if mft.len() < 5 || !mft[mft.len() - 4..].eq_ignore_ascii_case(".mft") {
        return Err(rule("SIA: not an MFT file"));
    }
    Ok(())
}

/// `cert.c` `certificate_policies` (RFC 6487 4.8.9, RFC 7318 2).
fn certificate_policies(e: &Ext<'_>) -> Result<(), Reject> {
    if !e.critical {
        return Err(rule("certificatePolicies: extension not critical"));
    }
    let mut top = Reader::new(e.value);
    let mut list = Reader::new(top.tlv(SEQUENCE).at(F_CP)?);
    top.end().at(F_CP)?;
    let mut policies = vec![];
    while !list.is_empty() {
        // PolicyInformation ::= SEQUENCE { policyIdentifier OID, policyQualifiers SEQUENCE OF
        // PolicyQualifierInfo OPTIONAL }
        let mut p = Reader::new(list.tlv(SEQUENCE).at(F_CP)?);
        let id = p.tlv(OID).and_then(der::oid).at(F_CP)?;
        let quals = p.opt_tlv(SEQUENCE).at(F_CP)?;
        p.end().at(F_CP)?;
        let mut qs = vec![];
        if let Some(q) = quals {
            let mut r = Reader::new(q);
            while !r.is_empty() {
                // PolicyQualifierInfo ::= SEQUENCE { policyQualifierId OID, qualifier ANY }
                let mut qi = Reader::new(r.tlv(SEQUENCE).at(F_CP)?);
                let qid = qi.tlv(OID).and_then(der::oid).at(F_CP)?;
                let (qt, _) = qi.any().at(F_CP)?;
                qi.end().at(F_CP)?;
                qs.push((qid, qt));
            }
        }
        policies.push((id, quals.map(|_| qs)));
    }
    if policies.len() != 1 {
        return Err(rule("certificatePolicies: want 1 policy"));
    }
    let (id, quals) = &policies[0];
    if !id.is(oids::RPKI_POLICY) {
        return Err(rule("certificatePolicies: unexpected OID"));
    }
    let Some(quals) = quals else { return Ok(()) };
    if quals.len() != 1 {
        return Err(rule("certificatePolicies: want 1 policy qualifier"));
    }
    if !quals[0].0.is(oids::QT_CPS) {
        return Err(rule("certificatePolicies: want CPS"));
    }
    // libcrypto POLICYQUALINFO: the CPS qualifier is an IA5String.
    if quals[0].1 != IA5_STRING {
        return Err(rule("certificatePolicies: CPS qualifier not IA5String"));
    }
    Ok(())
}

mod ncons;
pub use ncons::{check as check_name_constraints, NameConstraints};

#[cfg(test)]
mod tests;
