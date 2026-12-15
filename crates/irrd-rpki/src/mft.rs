//! Manifests (RFC 9286): a port of rpki-client 9.7 `mft.c` (`mft_parse`, `mft_parse_econtent`,
//! `mft_parse_filehash`, `mft_has_unique_names_and_hashes`, `valid_mft_filename`, `rtype_from_file_extension`,
//! `rtype_from_mftfile`).
//!
//! `parse` takes the manifest file. It does not check the object's location (`cms::check_sia_location`), its
//! EE certificate against the issuer, the CRL or the clock, nor does it compare file hashes: that is the
//! validation walk's job. rpki-client's `mft_parse` shuffles the file list unless in file mode; the list here
//! stays in the manifest's order.

use crate::cert::Cert;
use crate::cms::{self, oids};
use crate::der::{self, Reader};
use crate::econtent;
use crate::reject::{rule, At, Reject};
use crate::resources::{AsRes, IpRes};

/// `extern.h` `MAX_MANIFEST_ENTRIES`.
pub const MAX_MANIFEST_ENTRIES: usize = 100_000;

const SEQUENCE: u8 = der::TAG_SEQUENCE;
const INTEGER: u8 = der::TAG_INTEGER;
const BIT_STRING: u8 = der::TAG_BIT_STRING;
const OID: u8 = der::TAG_OID;
const GENERALIZED_TIME: u8 = der::TAG_GENERALIZED_TIME;
const IA5_STRING: u8 = 0x16;

/// The file types `mft.c` `rtype_from_file_extension` knows (`extern.h` `enum rtype`, less the non-file
/// entries). There is no `.gbr` in 9.7.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rtype {
    Tal,
    Cer,
    Crl,
    Mft,
    Roa,
    Rsc,
    Aspa,
    Tak,
    Geofeed,
    Spl,
    Ccr,
}

/// `mft.c` `rtype_from_file_extension`: the type for a file name's last four characters, compared
/// case-insensitively; `None` for an unknown extension or a name shorter than five bytes.
pub fn rtype_from_file_extension(name: &str) -> Option<Rtype> {
    let b = name.as_bytes();
    if b.len() < 5 {
        return None;
    }
    let ext = &b[b.len() - 4..];
    let table: [(&[u8; 4], Rtype); 11] = [
        (b".tal", Rtype::Tal),
        (b".cer", Rtype::Cer),
        (b".crl", Rtype::Crl),
        (b".mft", Rtype::Mft),
        (b".roa", Rtype::Roa),
        (b".sig", Rtype::Rsc),
        (b".asa", Rtype::Aspa),
        (b".tak", Rtype::Tak),
        (b".csv", Rtype::Geofeed),
        (b".spl", Rtype::Spl),
        (b".ccr", Rtype::Ccr),
    ];
    table.iter().find(|(e, _)| ext.eq_ignore_ascii_case(*e)).map(|&(_, t)| t)
}

/// `mft.c` `rtype_from_mftfile`: the type of a file that may be listed on a manifest and that rpki-client
/// can process (certificates, CRLs, ROAs, ASPAs, signed prefix lists and TAKs). `None` marks the file as
/// unknown: it stays on the list, but nothing is done with it.
pub fn file_type(name: &str) -> Option<Rtype> {
    match rtype_from_file_extension(name)? {
        t @ (Rtype::Cer | Rtype::Crl | Rtype::Roa | Rtype::Aspa | Rtype::Spl | Rtype::Tak) => Some(t),
        _ => None,
    }
}

/// A manifest whose CMS wrapper and eContent passed `mft_parse`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mft {
    /// manifestNumber as a big-endian magnitude (at most 20 octets, top bit clear), `[0]` for zero.
    pub number: Vec<u8>,
    pub this_update: i64,
    pub next_update: i64,
    /// The `fileList`, in manifest order: file name and SHA-256. Every name passed `valid_mft_filename`;
    /// names and hashes are unique; exactly one name is [`Mft::crl`].
    pub files: Vec<(String, [u8; 32])>,
    /// The CRL's file name: the last component of the EE certificate's CRL distribution point, which the
    /// manifest must list.
    pub crl: String,
    /// The listed hash of [`Mft::crl`].
    pub crl_hash: [u8; 32],
    pub ee: Cert,
}

/// `mft.c` `valid_mft_filename`: `valid_filename` and exactly one `.`.
fn valid_mft_filename(name: &[u8]) -> bool {
    crate::uri::valid_filename_bytes(name) && name.iter().filter(|&&b| b == b'.').count() == 1
}

/// `x509.c` `x509_inherits`: every RFC 3779 family inherits. rpki-client requires the ipAddrBlock extension
/// (any number of families, each inheriting) and an autonomousSysNum extension with `asnum` inheriting.
/// A family missing from the extension reads as empty here; one that is present and not inherited makes
/// this false.
fn inherits(ee: &Cert) -> bool {
    let ip = |r: &IpRes| match r {
        IpRes::Inherit => Some(true),
        IpRes::Ranges(v) if v.is_empty() => Some(false),
        IpRes::Ranges(_) => None,
    };
    // `cert::parse` rejects an ipAddrBlock extension without families, so at least one inherits when the
    // extension is there.
    let (v4, v6) = (ip(&ee.res.ip4), ip(&ee.res.ip6));
    matches!((v4, v6), (Some(a), Some(b)) if a || b) && ee.res.asn == AsRes::Inherit
}

/// One `FileAndHash` as decoded by `d2i_FileAndHash`.
struct RawEntry<'a> {
    file: &'a [u8],
    /// libcrypto masks the unused bits of a BIT STRING's last octet.
    hash: Vec<u8>,
}

/// `mft.c` `mft_parse`.
pub fn parse(der: &[u8]) -> Result<Mft, Reject> {
    let signed = cms::parse(der, oids::MFT)?;
    let ee = signed.ee.clone();

    if !inherits(&ee) {
        return Err(rule("RFC 3779 extension not set to inherit"));
    }

    // RFC 6487 section 4.8.6: the manifest must list the CRL named by the EE certificate's CRLDP.
    let crl_uri = ee.crl_uri.as_deref().ok_or(rule("RFC 6487 section 4.8.6: invalid CRL distribution point"))?;
    let crl = match crl_uri.rsplit_once('/') {
        Some((_, name)) => name,
        None => return Err(rule("RFC 6487 section 4.8.6: invalid CRL distribution point")),
    };
    if !valid_mft_filename(crl.as_bytes()) || rtype_from_file_extension(crl) != Some(Rtype::Crl) {
        return Err(rule("RFC 6487 section 4.8.6: CRL: bad CRL distribution point extension"));
    }

    let (number, this_update, next_update, files, crl_hash) = parse_econtent(&signed.econtent, crl)?;

    if signed.signing_time > next_update {
        return Err(rule("dating issue: CMS signing-time after MFT nextUpdate"));
    }

    Ok(Mft { number, this_update, next_update, files, crl: crl.to_string(), crl_hash, ee })
}

type Econtent = (Vec<u8>, i64, i64, Vec<(String, [u8; 32])>, [u8; 32]);

/// `mft.c` `mft_parse_econtent`: `d2i_Manifest` then the checks, in rpki-client's order.
fn parse_econtent(econtent: &[u8], crl: &str) -> Result<Econtent, Reject> {
    // d2i_Manifest and the trailing garbage check.
    let mut top = Reader::new(econtent);
    let body = top.tlv(SEQUENCE).at("Manifest")?;
    if !top.is_empty() {
        return Err(rule("trailing garbage in eContent"));
    }
    let mut r = Reader::new(body);
    let version = econtent::read_version(&mut r)?;
    let number = r.tlv(INTEGER).at("manifestNumber")?;
    let this = r.tlv(GENERALIZED_TIME).at("manifest thisUpdate")?;
    let next = r.tlv(GENERALIZED_TIME).at("manifest nextUpdate")?;
    let alg = r.tlv(OID).and_then(der::oid).at("fileHashAlg")?;
    let list = r.tlv(SEQUENCE).at("fileList")?;
    r.end().at("Manifest")?;
    let mut entries: Vec<RawEntry> = vec![];
    let mut l = Reader::new(list);
    while !l.is_empty() {
        let mut e = Reader::new(l.tlv(SEQUENCE).at("FileAndHash")?);
        let file = e.tlv(IA5_STRING).at("FileAndHash file")?;
        let (unused, data) = der::bit_string(e.tlv(BIT_STRING).at("FileAndHash hash")?).at("FileAndHash hash")?;
        e.end().at("FileAndHash")?;
        let mut hash = data.to_vec();
        if let Some(last) = hash.last_mut() {
            *last &= 0xffu8 << unused;
        }
        entries.push(RawEntry { file, hash });
    }

    econtent::version(version, 0)?;

    // x509_convert_seqnum: non-negative, at most 20 octets, below 2^159.
    if number.first().is_some_and(|b| b & 0x80 != 0) {
        return Err(rule("manifest number should be non-negative"));
    }
    let number = der::uint_magnitude(number).at("manifestNumber")?.to_vec();
    if number.len() > 20 || (number.len() == 20 && number[0] & 0x80 != 0) {
        return Err(rule("manifest number should fit in 20 octets"));
    }

    // x509_get_generalized_time.
    let this_update = der::time(GENERALIZED_TIME, this).at("manifest thisUpdate")?;
    let next_update = der::time(GENERALIZED_TIME, next).at("manifest nextUpdate")?;
    if this_update > next_update {
        return Err(rule("bad update interval"));
    }

    if !alg.is(oids::SHA256) {
        return Err(rule("RFC 9286 section 4.2.1: fileHashAlg: want SHA256 object"));
    }

    if entries.is_empty() {
        return Err(rule("no files in manifest fileList"));
    }
    if entries.len() >= MAX_MANIFEST_ENTRIES {
        return Err(rule("exceeds manifest entry limit"));
    }

    let mut files: Vec<(String, [u8; 32])> = Vec::with_capacity(entries.len());
    let mut crl_hash = None;
    for e in &entries {
        // mft_parse_filehash.
        if !valid_mft_filename(e.file) {
            return Err(rule("RFC 9286 section 4.2.2: bad filename"));
        }
        // valid_mft_filename admits only ASCII.
        let name = String::from_utf8(e.file.to_vec()).expect("ASCII");
        let hash: [u8; 32] = e
            .hash
            .as_slice()
            .try_into()
            .map_err(|_| rule("RFC 9286 section 4.2.1: hash: invalid SHA256 length"))?;
        if file_type(&name) == Some(Rtype::Crl) {
            if crl_hash.is_some() {
                return Err(rule("RFC 6487: too many CRLs listed on MFT"));
            }
            if name != crl {
                return Err(rule("RFC 6487: name doesn't match CRLDP"));
            }
            crl_hash = Some(hash);
        }
        files.push((name, hash));
    }
    let crl_hash = crl_hash.ok_or(rule("CRL not part of MFT fileList"))?;

    // mft_has_unique_names_and_hashes: names first, then hashes.
    let mut seen = std::collections::HashSet::new();
    if !files.iter().all(|(n, _)| seen.insert(n.as_str())) {
        return Err(rule("duplicate name"));
    }
    let mut seen = std::collections::HashSet::new();
    if !files.iter().all(|(_, h)| seen.insert(*h)) {
        return Err(rule("duplicate hash"));
    }

    Ok((number, this_update, next_update, files, crl_hash))
}

#[cfg(test)]
mod tests;
