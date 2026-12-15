//! Certificate revocation lists (RFC 6487 section 5).
//!
//! Port of rpki-client 9.7 `crl.c` (`crl_parse`, `crl_check_crl_number`, `crl_get_aki`,
//! `crl_check_revoked`, `crl_check_sigalg`) with `x509.c` (`x509_valid_issuer_name`,
//! `x509_valid_seqnum`, `x509_check_tbs_sigalg`, `x509_get_time`). The expiry check
//! (`nextupdate < now`) is not part of `crl_parse`; the validation walk does it, as rpki-client does.
//!
//! rpki-client decodes with libcrypto `d2i_X509_CRL` (OpenSSL 3), which this module replaces with the
//! strict DER reader (`der.rs`). Where a rule comes from libcrypto rather than rpki-client the comment
//! says "libcrypto". libcrypto is more lenient than this module in the same ways as for certificates
//! (see `cert.rs`): non-minimal lengths and INTEGERs and trailing bytes inside an extension value are
//! rejected here.

use crate::cert::{boolean, check_sig_alg, parse_aki, valid_name, verify_rsa_sha256, Ext};
use crate::der::{self, Reader};
use crate::reject::{rule, At, Reject};
use std::collections::HashSet;
use std::ops::Range;

pub use crate::cert::MAX_FILE_SIZE;

const SEQUENCE: u8 = der::TAG_SEQUENCE;
const INTEGER: u8 = der::TAG_INTEGER;
const BIT_STRING: u8 = der::TAG_BIT_STRING;
const OCTET_STRING: u8 = der::TAG_OCTET_STRING;
const BOOLEAN: u8 = der::TAG_BOOLEAN;
const OID: u8 = der::TAG_OID;

/// id-ce-authorityKeyIdentifier and id-ce-cRLNumber (OID contents).
const AKI_OID: &[u8] = &[0x55, 0x1d, 0x23];
const CRL_NUMBER_OID: &[u8] = &[0x55, 0x1d, 0x14];

const F_CRL: &str = "CertificateList";
const F_TBS: &str = "TBSCertList";
const F_SIG_ALG: &str = "signatureAlgorithm";
const F_SIG: &str = "signatureValue";
const F_VERSION: &str = "version";
const F_SIGNATURE: &str = "signature";
const F_ISSUER: &str = "issuer";
const F_THIS: &str = "thisUpdate";
const F_NEXT: &str = "nextUpdate";
const F_REVOKED: &str = "revokedCertificates";
const F_SERIAL: &str = "revoked serialNumber";
const F_REV_DATE: &str = "revocationDate";
const F_EXTS: &str = "crlExtensions";
const F_NUMBER: &str = "CRL number";
const F_AKI: &str = "AKI";

/// A parsed CRL.
#[derive(Debug, Clone)]
pub struct Crl {
    der: Vec<u8>,
    tbs: Range<usize>,
    sig: Vec<u8>,
    /// Issuer Name, whole DER encoding (as `Cert.issuer`). libcrypto only uses a CRL for a certificate whose
    /// issuer name it equals (`X509_NAME_cmp` in `get_crl_score`); the validation walk checks that.
    pub issuer: Vec<u8>,
    /// authorityKeyIdentifier keyIdentifier: the SKI of the issuing CA.
    pub aki: [u8; 20],
    /// cRLNumber, big-endian without leading zeros (same form as `Cert.serial`).
    pub number: Vec<u8>,
    /// thisUpdate, POSIX seconds.
    pub this_update: i64,
    /// nextUpdate, POSIX seconds. The caller rejects a CRL with `next_update < now`.
    pub next_update: i64,
    /// Serial numbers of the revoked entries, canonical minimal big-endian bytes (`der::uint_bytes`
    /// form; entries wider than 20 octets are kept as they are, they can never match a certificate).
    pub revoked: HashSet<Vec<u8>>,
    /// Revoked entries with a negative serial number. libcrypto accepts them and rpki-client does not
    /// look at them; no certificate can have a negative serial (`x509_valid_seqnum`), so they match
    /// nothing. Counted here rather than dropped silently.
    pub negative_serials: usize,
}

impl Crl {
    pub fn tbs(&self) -> &[u8] {
        &self.der[self.tbs.clone()]
    }

    /// Is `serial` (canonical big-endian bytes, e.g. `Cert.serial`) on the revocation list?
    /// rpki-client: `X509_CRL_get0_by_serial` in `valid.c`.
    pub fn is_revoked(&self, serial: &[u8]) -> bool {
        self.revoked.contains(serial)
    }

    /// Check this CRL's signature (sha256WithRSAEncryption) with the RSA key in `issuer_spki`:
    /// libcrypto `X509_CRL_verify` / `ASN1_item_verify` / `ossl_rsa_verify`. Unlike `X509_verify`,
    /// `X509_CRL_verify` does not compare the two AlgorithmIdentifiers; `parse` does that
    /// (`crl_check_sigalg`).
    pub fn verify(&self, issuer_spki: &[u8]) -> Result<(), Reject> {
        verify_rsa_sha256(issuer_spki, self.tbs(), &self.sig)
    }

    /// Is the signature valid under the RSA key in `issuer_spki`? See [`Crl::verify`].
    pub fn verify_signed_by(&self, issuer_spki: &[u8]) -> bool {
        self.verify(issuer_spki).is_ok()
    }
}

/// `crl.c` `crl_parse`.
pub fn parse(der: &[u8]) -> Result<Crl, Reject> {
    if der.len() > MAX_FILE_SIZE {
        return Err(rule("file exceeds MAX_FILE_SIZE"));
    }
    // d2i_X509_CRL, then the "trailing garbage" check.
    let mut top = Reader::new(der);
    let crl_c = top.tlv(SEQUENCE).at(F_CRL)?;
    if !top.is_empty() {
        return Err(rule("trailing garbage"));
    }
    let tbs_off = der.len() - crl_c.len();
    let mut cr = Reader::new(crl_c);
    let (tbs_full, tbs_c) = cr.tlv_full(SEQUENCE).at(F_TBS)?;
    let (sig_alg, _) = cr.tlv_full(SEQUENCE).at(F_SIG_ALG)?;
    let sig_bits = cr.tlv(BIT_STRING).at(F_SIG)?;
    cr.end().at(F_CRL)?;
    let (unused, sig) = der::bit_string(sig_bits).at(F_SIG)?;

    // TBSCertList (RFC 5280 5.1.2), as libcrypto's X509_CRL_INFO template: version is an optional
    // INTEGER (absent is v1), nextUpdate and revokedCertificates are optional.
    let mut t = Reader::new(tbs_c);
    let version = match t.opt_tlv(INTEGER).at(F_VERSION)? {
        None => 0,
        Some(v) => der::uint_u32(v).at(F_VERSION)?,
    };
    let (tbs_alg, _) = t.tlv_full(SEQUENCE).at(F_SIGNATURE)?;
    let (issuer_full, issuer) = t.tlv_full(SEQUENCE).at(F_ISSUER)?;
    let this_time = t.any().at(F_THIS)?;
    let next_time = match t.peek_tag() {
        Some(der::TAG_UTC_TIME | der::TAG_GENERALIZED_TIME) => Some(t.any().at(F_NEXT)?),
        _ => None,
    };
    let revoked_c = t.opt_tlv(SEQUENCE).at(F_REVOKED)?;
    let exts_c = t.opt_tlv(0xa0).at(F_EXTS)?;
    t.end().at(F_TBS)?;

    // Entries: SEQUENCE { userCertificate INTEGER, revocationDate Time, crlEntryExtensions OPTIONAL }.
    let mut entries = vec![];
    if let Some(c) = revoked_c {
        let mut list = Reader::new(c);
        while !list.is_empty() {
            let mut e = Reader::new(list.tlv(SEQUENCE).at(F_REVOKED)?);
            let serial = e.tlv(INTEGER).at(F_SERIAL)?;
            let date = e.any().at(F_REV_DATE)?;
            // crl_check_revoked: X509_REVOKED_get0_extensions != NULL (even an empty SEQUENCE).
            if !e.is_empty() {
                if e.peek_tag() == Some(SEQUENCE) {
                    return Err(rule("CRL entry extensions disallowed"));
                }
                e.end().at(F_REVOKED)?;
            }
            entries.push((serial, date));
        }
    }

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

    // ---- crl_parse checks, in its order ----
    // X509_CRL_get_version() != 1 (a missing version is 0).
    if version != 1 {
        return Err(rule("version 2 expected"));
    }
    // x509_valid_issuer_name.
    valid_name(issuer).at(F_ISSUER)?;
    // crl_check_sigalg: X509_ALGOR_cmp of the two AlgorithmIdentifiers, then x509_check_tbs_sigalg.
    check_sig_alg(sig_alg, tbs_alg)?;
    // libcrypto ASN1_item_verify: a signature with unused bits never verifies.
    if unused != 0 {
        return Err(rule("signature BIT STRING has unused bits"));
    }
    // RFC 6487 section 5: AKI and crlNumber MUST be present, no other CRL extensions are allowed.
    if exts.len() != 2 {
        return Err(rule("unexpected number of CRL extensions, want 2"));
    }
    let number = crl_number(&exts)?;
    let aki = crl_aki(&exts)?;

    // x509_get_time (ASN1_TIME_to_tm); a missing nextUpdate is NULL from X509_CRL_get0_nextUpdate.
    let this_update = der::time(this_time.0, this_time.1).at(F_THIS)?;
    let (nt, nc) = next_time.ok_or(rule("nextUpdate missing"))?;
    let next_update = der::time(nt, nc).at(F_NEXT)?;

    // crl_check_revoked. libcrypto does not validate the serial or the date; they are decoded strictly
    // here. An empty revokedCertificates list is accepted (rpki-rs/Krill emit it, see crl.c).
    let mut revoked = HashSet::new();
    let mut negative_serials = 0;
    for (serial, (dt, dc)) in entries {
        der::time(dt, dc).at(F_REV_DATE)?;
        if serial.first().is_some_and(|b| b & 0x80 != 0) {
            // Negative: still reject a non-minimal encoding.
            if serial.len() > 1 && serial[0] == 0xff && serial[1] & 0x80 != 0 {
                return Err(rule("revoked serialNumber: non-minimal INTEGER"));
            }
            negative_serials += 1;
        } else {
            revoked.insert(der::uint_magnitude(serial).at(F_SERIAL)?.to_vec());
        }
    }

    Ok(Crl {
        der: der.to_vec(),
        tbs: tbs_off..tbs_off + tbs_full.len(),
        sig: sig.to_vec(),
        issuer: issuer_full.to_vec(),
        aki,
        number,
        this_update,
        next_update,
        revoked,
        negative_serials,
    })
}

/// `crl.c` `crl_check_crl_number`: present once, non-critical, and a valid sequence number
/// (`x509_valid_seqnum`: non-negative, at most 20 octets, below 2^159). Returns it as minimal
/// big-endian bytes.
fn crl_number(exts: &[Ext<'_>]) -> Result<Vec<u8>, Reject> {
    let mut it = exts.iter().filter(|e| e.oid == CRL_NUMBER_OID);
    let e = it.next().ok_or(rule("missing CRL number"))?;
    // X509_CRL_get_ext_d2i returns NULL with crit -2 for a duplicate.
    if it.next().is_some() {
        return Err(rule("failed to parse CRL number: duplicate extension"));
    }
    if e.critical {
        return Err(rule("CRL number not non-critical"));
    }
    let mut r = Reader::new(e.value);
    let c = r.tlv(INTEGER).at(F_NUMBER)?;
    r.end().at(F_NUMBER)?;
    if c.first().is_some_and(|b| b & 0x80 != 0) {
        return Err(rule("CRL number should be non-negative"));
    }
    let n = der::uint_magnitude(c).at(F_NUMBER)?;
    if n.len() > 20 || (n.len() == 20 && n[0] & 0x80 != 0) {
        return Err(rule("CRL number should fit in 20 octets"));
    }
    Ok(n.to_vec())
}

/// `crl.c` `crl_get_aki`.
fn crl_aki(exts: &[Ext<'_>]) -> Result<[u8; 20], Reject> {
    let mut it = exts.iter().filter(|e| e.oid == AKI_OID);
    let e = it.next().ok_or(rule("AKI: CRL extension missing"))?;
    if it.next().is_some() {
        return Err(rule("AKI: failed to parse CRL extension: duplicate extension"));
    }
    let a = parse_aki(e.value).at(F_AKI)?;
    if e.critical {
        return Err(rule("AKI: extension not non-critical"));
    }
    if a.issuer_or_serial {
        return Err(rule("AKI: authorityCertIssuer or authorityCertSerialNumber present"));
    }
    let k = a.keyid.ok_or(rule("AKI: Key Identifier missing"))?;
    k.try_into().map_err(|_| rule("AKI: want 20 bytes SHA1 hash"))
}

#[cfg(test)]
mod tests;
