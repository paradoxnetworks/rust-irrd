//! Helpers shared by the eContent parsers (`mft`, `roa`, `aspa`).

use crate::der::{self, DerError, Reader};
use crate::reject::{rule, At, Reject};

/// The magnitude of a non-negative INTEGER that fits 64 bits (libcrypto `ASN1_INTEGER_get_uint64`: a negative
/// value or one above 2^64-1 fails).
pub(crate) fn uint64(c: &[u8]) -> Result<u64, DerError> {
    if c.first().is_some_and(|b| b & 0x80 != 0) {
        return Err(DerError("negative INTEGER"));
    }
    let m = der::uint_magnitude(c)?;
    if m.len() > 8 {
        return Err(DerError("INTEGER too large"));
    }
    Ok(m.iter().fold(0u64, |a, &b| a << 8 | b as u64))
}

/// `as.c` `as_id_parse`: an AS number is a non-negative INTEGER that fits 32 bits.
pub(crate) fn as_id(c: &[u8], field: &'static str) -> Result<u32, Reject> {
    let v = uint64(c).at(field)?;
    u32::try_from(v).map_err(|_| Reject { field, reason: "AS number above 4294967295" })
}

/// Read the optional `[0] EXPLICIT INTEGER` version of an eContent SEQUENCE; the INTEGER content.
pub(crate) fn read_version<'a>(r: &mut Reader<'a>) -> Result<Option<&'a [u8]>, Reject> {
    let Some(x) = r.opt_tlv(0xa0).at("eContent version")? else {
        return Ok(None);
    };
    let mut i = Reader::new(x);
    let c = i.tlv(der::TAG_INTEGER).at("eContent version")?;
    i.end().at("eContent version")?;
    Ok(Some(c))
}

/// `validate.c` `valid_econtent_version`: `version` is the eContent's optional `[0] EXPLICIT INTEGER` content
/// (the INTEGER content), and `expected` the only version the profile allows. An explicit 0 is a DEFAULT
/// value encoded, which DER forbids.
pub(crate) fn version(version: Option<&[u8]>, expected: u64) -> Result<(), Reject> {
    let Some(c) = version else {
        return if expected == 0 { Ok(()) } else { Err(rule("unexpected version 0")) };
    };
    let v = uint64(c).at("eContent version")?;
    if v == 0 {
        return Err(rule("incorrect encoding for version 0"));
    }
    if v != expected {
        return Err(rule("unexpected version"));
    }
    Ok(())
}
