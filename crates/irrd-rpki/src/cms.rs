//! CMS signed objects (RFC 6488): a port of rpki-client 9.7 `cms.c` `cms_parse_validate`, together with the
//! parts of libcrypto (`d2i_CMS_ContentInfo`, `CMS_verify` with `CMS_NO_SIGNER_CERT_VERIFY`) it relies on
//! for structure, the signer certificate lookup, the signature and the message digest.
//!
//! Every rule names its source: `cms.c` for rpki-client's own checks, `libcrypto` (OpenSSL 3.5, which the
//! oracle rpki-client links) for the rest. The input must be DER: libcrypto would also take BER, but
//! RFC 6488 2.1 requires DER and every published object seen is DER (see the Task 5 report).
//!
//! Detached signatures (`cms_parse_validate_detached`, geofeed only) are not supported.

use crate::cert::{self, Cert, MAX_FILE_SIZE};
use crate::der::{self, DerError, Reader};
use crate::reject::{rule, At, Reject};

const SEQUENCE: u8 = der::TAG_SEQUENCE;
const SET: u8 = der::TAG_SET;
const INTEGER: u8 = der::TAG_INTEGER;
const OCTET_STRING: u8 = der::TAG_OCTET_STRING;
const BIT_STRING: u8 = der::TAG_BIT_STRING;
const BOOLEAN: u8 = der::TAG_BOOLEAN;
const OID: u8 = der::TAG_OID;
const UTC_TIME: u8 = der::TAG_UTC_TIME;
const GENERALIZED_TIME: u8 = der::TAG_GENERALIZED_TIME;
/// `[0]` constructed (EXPLICIT content, certificates, signedAttrs, eContent).
const CTX0: u8 = 0xa0;
/// `[1]` constructed (crls, unsignedAttrs).
const CTX1: u8 = 0xa1;
/// SignerIdentifier subjectKeyIdentifier `[0] IMPLICIT OCTET STRING`.
const SID_KID: u8 = 0x80;

/// Encoded OBJECT IDENTIFIER contents.
pub mod oids {
    /// id-signedData, 1.2.840.113549.1.7.2.
    pub const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2];
    /// id-ct-routeOriginAuthz, 1.2.840.113549.1.9.16.1.24.
    pub const ROA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 16, 1, 24];
    /// id-ct-rpkiManifest, 1.2.840.113549.1.9.16.1.26.
    pub const MFT: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 16, 1, 26];
    /// id-ct-ASPA, 1.2.840.113549.1.9.16.1.49.
    pub const ASPA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 16, 1, 49];
    /// id-contentType, 1.2.840.113549.1.9.3 (`x509.c` `cnt_type_oid`).
    pub const CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 3];
    /// id-messageDigest, 1.2.840.113549.1.9.4 (`msg_dgst_oid`).
    pub const MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 4];
    /// id-signingTime, 1.2.840.113549.1.9.5 (`sign_time_oid`).
    pub const SIGNING_TIME: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 5];
    /// id-sha256, 2.16.840.1.101.3.4.2.1.
    pub const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    pub(crate) const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
    pub(crate) const SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11];
    pub(crate) const SKI: &[u8] = &[0x55, 0x1d, 0x0e];
}

/// A signed object whose CMS wrapper passed `cms_parse_validate`: the signature over the signed
/// attributes verifies with the EE key and the message digest matches the eContent. The EE certificate
/// is profile-checked (`cert::parse_ee`) but not yet validated against its issuer, CRL or time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// eContentType as encoded OBJECT IDENTIFIER contents (owned; equal to the `expected_type` given to
    /// [`parse`]).
    pub econtent_type: Vec<u8>,
    /// The eContent OCTET STRING contents (the ROA, manifest, ASPA ... payload).
    pub econtent: Vec<u8>,
    pub ee: Cert,
    /// The signing-time attribute (POSIX seconds). rpki-client requires it (RFC 9589 section 4), so
    /// it is never absent.
    pub signing_time: i64,
}

/// One SignerInfo, borrowed from the input.
struct SignerInfo<'a> {
    version: &'a [u8],
    /// subjectKeyIdentifier, or `None` for issuerAndSerialNumber.
    kid: Option<&'a [u8]>,
    digest_alg: &'a [u8],
    /// signedAttrs, the whole `[0]` TLV.
    signed_attrs: Option<&'a [u8]>,
    sig_alg: &'a [u8],
    signature: &'a [u8],
    has_unsigned_attrs: bool,
}

/// What `cms_SignerInfo_check_attributes` and libcrypto read from the signed attributes.
struct Attrs<'a> {
    /// The whole signedAttrs `[0]` TLV.
    signed: &'a [u8],
    content_type: &'a [u8],
    message_digest: &'a [u8],
    signing_time: i64,
}

/// `cms.c` `cms_parse_validate`: parse and validate a self-signed CMS object (RFC 6488) of eContentType
/// `expected_type` (encoded OID contents, e.g. [`oids::ROA`]).
///
/// The object's file location is not known here: the caller must also run [`check_sia_location`]
/// (rpki-client does that inside `cert_parse_ee_cert`).
pub fn parse(der: &[u8], expected_type: &[u8]) -> Result<Signed, Reject> {
    // encoding.c load_file refuses larger files.
    if der.len() > MAX_FILE_SIZE {
        return Err(rule("file too large"));
    }

    // libcrypto d2i_CMS_ContentInfo: ContentInfo ::= SEQUENCE { contentType, [0] EXPLICIT content OPTIONAL }.
    let mut top = Reader::new(der);
    let ci = top.tlv(SEQUENCE).at("ContentInfo")?;
    // cms.c: "%td bytes trailing garbage".
    if !top.is_empty() {
        return Err(rule("trailing garbage"));
    }
    let mut ci = Reader::new(ci);
    let ctype = ci.tlv(OID).and_then(der::oid).at("ContentInfo contentType")?;
    let content = ci.opt_tlv(CTX0).at("ContentInfo")?;
    ci.end().at("ContentInfo")?;
    // libcrypto CMS_verify: CMS_R_TYPE_NOT_SIGNED_DATA (cms.c: "no signerInfo in CMS object of type").
    if !ctype.is(oids::SIGNED_DATA) {
        return Err(rule("content type is not SignedData"));
    }
    // libcrypto: the signedData content is OPTIONAL in the template; CMS_verify then has nothing to verify.
    let content = content.ok_or(rule("SignedData content missing"))?;
    let mut c = Reader::new(content);
    let sd = c.tlv(SEQUENCE).at("SignedData")?;
    c.end().at("SignedData")?;

    // libcrypto CMS_SignedData template.
    let mut sd = Reader::new(sd);
    let sd_version = sd.tlv(INTEGER).at("SignedData version")?;
    let digest_algs = sd.tlv(SET).at("digestAlgorithms")?;
    let encap = sd.tlv(SEQUENCE).at("encapContentInfo")?;
    let certs = sd.opt_tlv(CTX0).at("certificates")?;
    let crls = sd.opt_tlv(CTX1).at("crls")?;
    let sis = sd.tlv(SET).at("signerInfos")?;
    sd.end().at("SignedData")?;

    // libcrypto CMS_EncapsulatedContentInfo: eContentType, eContent [0] EXPLICIT OCTET STRING OPTIONAL.
    let mut e = Reader::new(encap);
    let econtent_type = e.tlv(OID).and_then(der::oid).at("eContentType")?;
    let econtent = match e.opt_tlv(CTX0).at("eContent")? {
        Some(x) => {
            let mut r = Reader::new(x);
            let os = r.tlv(OCTET_STRING).at("eContent")?;
            r.end().at("eContent")?;
            Some(os)
        }
        None => None,
    };
    e.end().at("encapContentInfo")?;

    // libcrypto: SET OF X509_ALGOR.
    let digest_alg_oids = (|| {
        let mut out = vec![];
        let mut r = Reader::new(digest_algs);
        while !r.is_empty() {
            out.push(algorithm(r.tlv(SEQUENCE)?)?);
        }
        Ok(out)
    })()
    .at("digestAlgorithms")?;

    // libcrypto CMS_CertificateChoices: only plain certificates are supported (see the report);
    // each one is checked for X.509 structure as d2i_X509 would.
    let mut cert_list = vec![];
    if let Some(certs) = certs {
        let mut r = Reader::new(certs);
        while let Some(tag) = r.peek_tag() {
            if tag != SEQUENCE {
                return Err(rule("unsupported CertificateChoices"));
            }
            let (whole, _) = r.tlv_full(SEQUENCE).at("certificates")?;
            let ski = x509_ski(whole).at("certificates")?;
            cert_list.push((whole, ski));
        }
    }

    // libcrypto CMS_SignerInfo template (each element of the SET is decoded).
    let mut signer_infos = vec![];
    let mut r = Reader::new(sis);
    while !r.is_empty() {
        signer_infos.push(signer_info(r.tlv(SEQUENCE).at("SignerInfo")?)?);
    }

    // libcrypto CMS_verify: check_content (CMS_R_NO_CONTENT).
    let econtent = econtent.ok_or(rule("eContent missing"))?;
    // libcrypto CMS_verify: CMS_R_NO_SIGNERS. cms.c: "CMS has multiple signerInfos".
    let si = match signer_infos.as_slice() {
        [] => return Err(rule("no signerInfo")),
        [si] => si,
        _ => return Err(rule("CMS has multiple signerInfos")),
    };

    // cms.c: SignedData and SignerInfo version 3 (RFC 6488 2.1.1, 2.1.6.1). Note: the portable
    // rpki-client's compat CMS_get_version for OpenSSL always reports 3; the check is the one cms.c
    // does with LibreSSL.
    if !is_int(sd_version, 3) {
        return Err(rule("SignedData version != 3"));
    }
    if !is_int(si.version, 3) {
        return Err(rule("SignerInfo version != 3"));
    }

    let attrs = check_attributes(si)?;

    // cms.c: "Check digest and signature algorithms (RFC 7935)". Parameters are not looked at
    // (X509_ALGOR_get0 with NULL ppval; libcrypto rsa_cms_verify ignores them for these OIDs).
    if !algorithm(si.digest_alg).at("SignerInfo digestAlgorithm")?.is(oids::SHA256) {
        return Err(rule("wrong digest algorithm, want SHA-256"));
    }
    let sig_alg = algorithm(si.sig_alg).at("SignerInfo signatureAlgorithm")?;
    // (rpki-client's experimental ECDSA P-256 is only enabled with -x; not ported.)
    if !sig_alg.is(oids::RSA_ENCRYPTION) && !sig_alg.is(oids::SHA256_WITH_RSA) {
        return Err(rule("wrong signature algorithm"));
    }

    // cms.c: RFC 6488 section 2.1.3.1, the object's eContentType (OBJ_cmp: same encoding).
    if econtent_type.0 != expected_type {
        return Err(rule("eContentType does not match the expected type"));
    }
    // cms.c: compare the content-type attribute with eContentType.
    if attrs.content_type != econtent_type.0 {
        return Err(rule("eContentType does not match content-type attribute"));
    }

    // cms.c: "CMS has CRLs" (CMS_get1_crls: an empty crls SET yields none).
    if crls.is_some_and(|c| !c.is_empty()) {
        return Err(rule("CMS has CRLs"));
    }

    // cms.c: CMS_SignerInfo_get0_signer_id must give a key identifier.
    let kid = si.kid.ok_or(rule("could not extract SKI from SID"))?;
    // libcrypto CMS_set1_signers_certs: the first certificate whose subjectKeyIdentifier
    // (X509_get0_subject_key_id, ASN1_OCTET_STRING_cmp) equals the SID; none is
    // CMS_R_SIGNER_CERTIFICATE_NOT_FOUND. Other certificates are ignored.
    let signer = cert_list
        .iter()
        .find(|(_, ski)| *ski == Some(kid))
        .map(|(der, _)| *der)
        .ok_or(rule("signer certificate not found"))?;
    // cms.c: cert_parse_ee_cert on the signer (CMS_get0_signers). Its SKI equals the SID, which is
    // also cms.c's CMS_SignerInfo_cert_cmp check.
    let ee = cert::parse_ee(signer)?;

    // libcrypto CMS_SignerInfo_verify: the signature over the signedAttrs, DER re-encoded with the
    // CMS_Attributes_Verify template: an explicit SET tag and the attributes in the received order
    // (not re-sorted). The input is DER, so that re-encoding is the input with the [0] tag replaced.
    // The digest is the SignerInfo digestAlgorithm (SHA-256, checked above).
    let mut signed_set = attrs.signed.to_vec();
    signed_set[0] = SET;
    cert::verify_rsa_sha256(&ee.spki, &signed_set, si.signature)?;

    // libcrypto CMS_SignerInfo_verify_content / ossl_cms_DigestAlgorithm_find_ctx: the eContent is
    // hashed once per SignedData digestAlgorithms entry and the SignerInfo's algorithm must be among
    // them (CMS_R_NO_MATCHING_DIGEST).
    if !digest_alg_oids.iter().any(|o| o.is(oids::SHA256)) {
        return Err(rule("digestAlgorithms has no SHA-256"));
    }
    // libcrypto ossl_cms_DigestAlgorithm_init_bio fails on a digest it does not know. Stricter here:
    // only SHA-256 is accepted (RFC 6488 2.1.2), not every digest OpenSSL knows.
    if !digest_alg_oids.iter().all(|o| o.is(oids::SHA256)) {
        return Err(rule("digestAlgorithms: unsupported digest algorithm"));
    }
    // libcrypto CMS_R_MESSAGEDIGEST_ATTRIBUTE_WRONG_LENGTH, then the memcmp.
    let md = ring::digest::digest(&ring::digest::SHA256, econtent);
    if attrs.message_digest.len() != md.as_ref().len() {
        return Err(rule("message-digest has wrong length"));
    }
    if attrs.message_digest != md.as_ref() {
        return Err(rule("message-digest does not match eContent"));
    }

    // cms.c cms_extract_econtent.
    if econtent.is_empty() {
        return Err(rule("eContent: zero-length content"));
    }
    if econtent.len() > MAX_FILE_SIZE {
        return Err(rule("overlong eContent"));
    }

    Ok(Signed {
        econtent_type: econtent_type.0.to_vec(),
        econtent: econtent.to_vec(),
        ee,
        signing_time: attrs.signing_time,
    })
}

/// `cert.c` `cert_ee_sia` (not in filemode): the EE certificate's signedObject SIA URI, without its
/// `rsync://` prefix, must be a suffix of the object's file path `path` (`strcmp` on the tail, so
/// case-sensitive). rpki-client passes the path of the file in its cache, e.g.
/// `rpki.ripe.net/repository/DEFAULT/.../x.roa`.
pub fn check_sia_location(signed: &Signed, path: &str) -> Result<(), Reject> {
    check_ee_sia_location(&signed.ee, path)
}

/// [`check_sia_location`] for the EE certificate of an object already parsed into its own type (`roa::Roa`,
/// `aspa::Aspa`, `mft::Mft` keep the EE certificate, not the `Signed` wrapper).
pub fn check_ee_sia_location(ee: &Cert, path: &str) -> Result<(), Reject> {
    // cert::parse_ee guarantees an rsync:// signedObject URI for an EE certificate.
    let uri = ee.signed_object_uri.as_deref().ok_or(rule("SIA: no signedObject"))?;
    let p = uri.get("rsync://".len()..).ok_or(rule("SIA: no signedObject"))?;
    if !path.as_bytes().ends_with(p.as_bytes()) {
        return Err(rule("mismatch between pathname and SIA"));
    }
    Ok(())
}

/// libcrypto X509_ALGOR: `SEQUENCE { algorithm OID, parameters ANY OPTIONAL }` (the content); the OID.
fn algorithm(c: &[u8]) -> Result<der::Oid<'_>, DerError> {
    let mut r = Reader::new(c);
    let o = r.tlv(OID).and_then(der::oid)?;
    if !r.is_empty() {
        r.any()?;
    }
    r.end()?;
    Ok(o)
}

/// Is INTEGER content `c` (libcrypto INT32, any sign) equal to `v`? Non-minimal encodings are rejected by
/// DER and so never equal.
fn is_int(c: &[u8], v: u8) -> bool {
    v < 0x80 && c == [v]
}

/// libcrypto CMS_SignerInfo template: `SEQUENCE { version, sid, digestAlgorithm, [0] signedAttrs
/// OPTIONAL, signatureAlgorithm, signature OCTET STRING, [1] unsignedAttrs OPTIONAL }` (the content).
fn signer_info(c: &[u8]) -> Result<SignerInfo<'_>, Reject> {
    let mut r = Reader::new(c);
    let version = r.tlv(INTEGER).at("SignerInfo version")?;
    // SignerIdentifier CHOICE { issuerAndSerialNumber SEQUENCE, subjectKeyIdentifier [0] }.
    let kid = match r.peek_tag() {
        Some(SID_KID) => Some(r.tlv(SID_KID).at("SignerInfo sid")?),
        _ => {
            let ias = r.tlv(SEQUENCE).at("SignerInfo sid")?;
            // CMS_IssuerAndSerialNumber: SEQUENCE { issuer Name, serialNumber INTEGER }.
            let mut i = Reader::new(ias);
            i.tlv(SEQUENCE).at("SignerInfo sid")?;
            i.tlv(INTEGER).at("SignerInfo sid")?;
            i.end().at("SignerInfo sid")?;
            None
        }
    };
    let digest_alg = r.tlv(SEQUENCE).at("SignerInfo digestAlgorithm")?;
    let signed_attrs = match r.peek_tag() {
        Some(CTX0) => Some(r.tlv_full(CTX0).at("signedAttrs")?.0),
        _ => None,
    };
    let sig_alg = r.tlv(SEQUENCE).at("SignerInfo signatureAlgorithm")?;
    let signature = r.tlv(OCTET_STRING).at("SignerInfo signature")?;
    let unsigned = r.opt_tlv(CTX1).at("unsignedAttrs")?;
    if let Some(u) = unsigned {
        attributes(u).at("unsignedAttrs")?;
    }
    r.end().at("SignerInfo")?;
    Ok(SignerInfo { version, kid, digest_alg, signed_attrs, sig_alg, signature, has_unsigned_attrs: unsigned.is_some() })
}

/// An attribute: its type and its values as (tag, content).
type Attribute<'a> = (der::Oid<'a>, Vec<(u8, &'a [u8])>);

/// libcrypto X509_ATTRIBUTE list: `SEQUENCE { type OID, values SET OF ANY }` each.
fn attributes(c: &[u8]) -> Result<Vec<Attribute<'_>>, DerError> {
    let mut out = vec![];
    let mut r = Reader::new(c);
    while !r.is_empty() {
        let mut a = Reader::new(r.tlv(SEQUENCE)?);
        let oid = a.tlv(OID).and_then(der::oid)?;
        let mut vals = Reader::new(a.tlv(SET)?);
        a.end()?;
        let mut v = vec![];
        while !vals.is_empty() {
            v.push(vals.any()?);
        }
        out.push((oid, v));
    }
    Ok(out)
}

/// `cms.c` `cms_SignerInfo_check_attributes`, plus the libcrypto reads of the content-type and
/// message-digest values (`CMS_signed_get0_data_by_OBJ` with a required type).
fn check_attributes<'a>(si: &SignerInfo<'a>) -> Result<Attrs<'a>, Reject> {
    // CMS_signed_get_attr_count <= 0: absent or empty.
    let signed = si.signed_attrs.ok_or(rule("error extracting signedAttrs"))?;
    let list = attributes(Reader::new(signed).any().at("signedAttrs")?.1).at("signedAttrs")?;
    if list.is_empty() {
        return Err(rule("error extracting signedAttrs"));
    }
    let (mut ct, mut md, mut st) = (None, None, None);
    for (oid, vals) in list {
        // X509_ATTRIBUTE_count(attr) != 1.
        let [(tag, val)] = vals[..] else {
            return Err(rule("bad signed attribute encoding"));
        };
        let slot = if oid.is(oids::CONTENT_TYPE) {
            &mut ct
        } else if oid.is(oids::MESSAGE_DIGEST) {
            &mut md
        } else if oid.is(oids::SIGNING_TIME) {
            &mut st
        } else {
            return Err(rule("CMS has unexpected signed attribute"));
        };
        if slot.is_some() {
            return Err(rule("duplicate signed attribute"));
        }
        *slot = Some((tag, val));
    }
    // cms.c, RFC 9589 section 4.
    let (Some(ct), Some(md)) = (ct, md) else {
        return Err(rule("CMS missing required signed attribute"));
    };
    let Some(st) = st else {
        return Err(rule("missing CMS signing-time attribute"));
    };
    // cms.c cms_get_signtime: UTCTime, else GeneralizedTime (warned about but accepted), then
    // x509_get_time (ASN1_TIME_to_tm).
    let signing_time = match st.0 {
        UTC_TIME | GENERALIZED_TIME => {
            asn1_time(st.0, st.1).ok_or(rule("failed to convert signing-time"))?
        }
        _ => return Err(rule("CMS signing-time issue")),
    };
    // cms.c: CMS_unsigned_get_attr_count != -1 (present at all, even empty).
    if si.has_unsigned_attrs {
        return Err(rule("CMS has unsignedAttrs"));
    }
    // cms.c: CMS_signed_get0_data_by_OBJ(si, cnt_type_oid, -3, V_ASN1_OBJECT) == NULL.
    if ct.0 != OID {
        return Err(rule("malformed value for content-type attribute"));
    }
    let content_type = der::oid(ct.1).at("content-type attribute")?.0;
    // libcrypto CMS_SignerInfo_verify_content: CMS_R_ERROR_READING_MESSAGEDIGEST_ATTRIBUTE.
    if md.0 != OCTET_STRING {
        return Err(rule("malformed value for message-digest attribute"));
    }
    Ok(Attrs { signed, content_type, message_digest: md.1, signing_time })
}

/// The subjectKeyIdentifier of a certificate in the CMS `certificates`, as libcrypto
/// `X509_get0_subject_key_id` gives it, after checking the X.509 structure that `d2i_X509` checks
/// (extension values are decoded lazily by libcrypto, so a malformed or duplicated SKI extension means
/// no SKI rather than an error). `cert` is the whole Certificate TLV.
fn x509_ski(cert: &[u8]) -> Result<Option<&[u8]>, DerError> {
    let mut r = Reader::new(cert);
    let mut c = Reader::new(r.tlv(SEQUENCE)?);
    let tbs = c.tlv(SEQUENCE)?;
    c.tlv(SEQUENCE)?; // signatureAlgorithm
    c.tlv(BIT_STRING)?;
    c.end()?;
    let mut t = Reader::new(tbs);
    t.opt_tlv(CTX0)?; // version
    t.tlv(INTEGER)?; // serialNumber
    t.tlv(SEQUENCE)?; // signature
    t.tlv(SEQUENCE)?; // issuer
    t.tlv(SEQUENCE)?; // validity
    t.tlv(SEQUENCE)?; // subject
    t.tlv(SEQUENCE)?; // subjectPublicKeyInfo
    t.opt_tlv(0x81)?; // issuerUniqueID
    t.opt_tlv(0x82)?; // subjectUniqueID
    let exts = t.opt_tlv(0xa3)?;
    t.end()?;
    let Some(exts) = exts else { return Ok(None) };
    let mut e = Reader::new(exts);
    let mut list = Reader::new(e.tlv(SEQUENCE)?);
    e.end()?;
    let mut found = vec![];
    while !list.is_empty() {
        let mut x = Reader::new(list.tlv(SEQUENCE)?);
        let oid = x.tlv(OID)?;
        x.opt_tlv(BOOLEAN)?;
        let val = x.tlv(OCTET_STRING)?;
        x.end()?;
        if oid == oids::SKI {
            found.push(val);
        }
    }
    // X509_get_ext_d2i: NULL for a duplicated extension or an undecodable value.
    let [val] = found[..] else { return Ok(None) };
    let mut v = Reader::new(val);
    Ok(match (v.tlv(OCTET_STRING), v.end()) {
        (Ok(k), Ok(())) => Some(k),
        _ => None,
    })
}

/// libcrypto `ossl_asn1_time_to_tm` in non-strict mode (an attribute value is not an X.509 Time, so
/// `ASN1_STRING_FLAG_X509_TIME` is unset) followed by `timegm`, as `x509_get_time` does: seconds may be
/// left out before a `+hhmm`/`-hhmm` offset, GeneralizedTime may have fractional seconds (ignored), and
/// an offset is applied. `tag` is UTCTime or GeneralizedTime; `a` is the string content.
pub(crate) fn asn1_time(tag: u8, a: &[u8]) -> Option<i64> {
    const MIN: [i64; 9] = [0, 0, 1, 1, 0, 0, 0, 0, 0];
    const MAX: [i64; 9] = [99, 99, 12, 31, 23, 59, 59, 12, 59];
    let utc = tag == UTC_TIME;
    let (end, btz, min_l) = match tag {
        UTC_TIME => (6, 5, 13),
        GENERALIZED_TIME => (7, 6, 15),
        _ => return None,
    };
    let l = a.len();
    if l < min_l {
        return None;
    }
    let field = |i: usize| if utc { i + 1 } else { i };
    let two = |o: usize| -> Option<i64> {
        let (x, y) = (*a.get(o)?, *a.get(o + 1)?);
        (x.is_ascii_digit() && y.is_ascii_digit()).then(|| ((x - b'0') * 10 + (y - b'0')) as i64)
    };
    let (mut year, mut mon, mut day, mut hour, mut min, mut sec) = (0i64, 1i64, 1i64, 0i64, 0i64, 0i64);
    let mut o = 0;
    for i in 0..end {
        if i == btz && matches!(a[o], b'Z' | b'+' | b'-') {
            break;
        }
        let n = two(o)?;
        // "incomplete 2-digital number" / "no more bytes to read, but we haven't seen time-zone yet".
        o += 2;
        if o >= l {
            return None;
        }
        let i2 = field(i);
        if n < MIN[i2] || n > MAX[i2] {
            return None;
        }
        match i2 {
            0 => year = n * 100,
            1 if utc => year = if n < 50 { 2000 + n } else { 1900 + n },
            1 => year += n,
            2 => mon = n,
            3 => {
                let md = match mon {
                    2 if der::is_leap(year) => 29,
                    2 => 28,
                    4 | 6 | 9 | 11 => 30,
                    _ => 31,
                };
                if n > md {
                    return None;
                }
                day = n;
            }
            4 => hour = n,
            5 => min = n,
            _ => sec = n,
        }
    }
    // Optional fractional seconds: a decimal point and one or more digits (GeneralizedTime only).
    if !utc && a[o] == b'.' {
        o += 1;
        let s = o;
        while o < l && a[o].is_ascii_digit() {
            o += 1;
        }
        if o == s || o == l {
            return None;
        }
    }
    let mut offset = 0i64;
    match a[o] {
        b'Z' => o += 1,
        b'+' | b'-' => {
            let sign = if a[o] == b'-' { 1 } else { -1 };
            o += 1;
            if o + 4 != l {
                return None;
            }
            for i in end..end + 2 {
                let n = two(o)?;
                let i2 = field(i);
                if n < MIN[i2] || n > MAX[i2] {
                    return None;
                }
                offset += if i == end { n * 3600 } else { n * 60 };
                o += 2;
            }
            offset *= sign;
        }
        _ => return None,
    }
    if o != l {
        return None;
    }
    Some(der::days_from_civil(year, mon, day) * 86400 + hour * 3600 + min * 60 + sec + offset)
}

#[cfg(test)]
pub(crate) mod tests;
