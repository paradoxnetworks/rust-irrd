//! Strict DER reader.
//!
//! Definite, minimal lengths only; single-byte tags only; strict INTEGER,
//! BIT STRING, OID and time handling as required for RPKI objects.

use std::fmt;

/// Reason a DER structure was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerError(pub &'static str);

impl fmt::Display for DerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for DerError {}

pub const TAG_BOOLEAN: u8 = 0x01;
pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_BIT_STRING: u8 = 0x03;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_UTC_TIME: u8 = 0x17;
pub const TAG_GENERALIZED_TIME: u8 = 0x18;
pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_SET: u8 = 0x31;

/// Cursor over a DER byte string.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data }
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// The tag of the next element, without consuming it.
    pub fn peek_tag(&self) -> Option<u8> {
        self.data.first().copied()
    }

    /// Read the next element of any tag, returning (tag, content).
    pub fn any(&mut self) -> Result<(u8, &'a [u8]), DerError> {
        let d = self.data;
        let tag = *d.first().ok_or(DerError("unexpected end of data"))?;
        if tag & 0x1f == 0x1f {
            return Err(DerError("high tag number form not supported"));
        }
        let l0 = *d.get(1).ok_or(DerError("truncated length"))?;
        let (len, hdr) = if l0 < 0x80 {
            (l0 as usize, 2)
        } else {
            let n = (l0 & 0x7f) as usize;
            if n == 0 {
                return Err(DerError("indefinite length"));
            }
            if n > 4 {
                return Err(DerError("length exceeds 32 bits"));
            }
            let bytes = d.get(2..2 + n).ok_or(DerError("truncated length"))?;
            if bytes[0] == 0 {
                return Err(DerError("non-minimal length"));
            }
            let len = bytes.iter().fold(0usize, |a, &b| a << 8 | b as usize);
            if len < 0x80 {
                return Err(DerError("non-minimal length"));
            }
            (len, 2 + n)
        };
        let end = hdr.checked_add(len).ok_or(DerError("length overflow"))?;
        let content = d.get(hdr..end).ok_or(DerError("truncated content"))?;
        self.data = &d[end..];
        Ok((tag, content))
    }

    /// Read the next element, which must have the given tag.
    pub fn tlv(&mut self, tag: u8) -> Result<&'a [u8], DerError> {
        let mut probe = self.clone();
        let (t, c) = probe.any()?;
        if t != tag {
            return Err(DerError("unexpected tag"));
        }
        *self = probe;
        Ok(c)
    }

    /// Read the next element, which must have the given tag; return the whole encoding (header
    /// included) and the content.
    pub fn tlv_full(&mut self, tag: u8) -> Result<(&'a [u8], &'a [u8]), DerError> {
        let start = self.data;
        let c = self.tlv(tag)?;
        Ok((&start[..start.len() - self.data.len()], c))
    }

    /// Read the next element if it has the given tag. A malformed element
    /// with that tag is an error, not `None`.
    pub fn opt_tlv(&mut self, tag: u8) -> Result<Option<&'a [u8]>, DerError> {
        if self.data.first() == Some(&tag) {
            self.tlv(tag).map(Some)
        } else {
            Ok(None)
        }
    }

    /// Succeeds only if all data has been consumed.
    pub fn end(&self) -> Result<(), DerError> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(DerError("trailing data"))
        }
    }
}

/// An OBJECT IDENTIFIER, as its raw content bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Oid<'a>(pub &'a [u8]);

impl Oid<'_> {
    /// Compare with a known encoded OID constant.
    pub const fn is(&self, other: &[u8]) -> bool {
        let a = self.0;
        if a.len() != other.len() {
            return false;
        }
        let mut i = 0;
        while i < a.len() {
            if a[i] != other[i] {
                return false;
            }
            i += 1;
        }
        true
    }
}

impl PartialEq<&[u8]> for Oid<'_> {
    fn eq(&self, other: &&[u8]) -> bool {
        self.0 == *other
    }
}

impl fmt::Display for Oid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        let mut v: u64 = 0;
        for &b in self.0 {
            v = v << 7 | (b & 0x7f) as u64;
            if b & 0x80 != 0 {
                continue;
            }
            if first {
                let (a, rest) = if v < 40 {
                    (0, v)
                } else if v < 80 {
                    (1, v - 40)
                } else {
                    (2, v - 80)
                };
                write!(f, "{a}.{rest}")?;
                first = false;
            } else {
                write!(f, ".{v}")?;
            }
            v = 0;
        }
        Ok(())
    }
}

/// Validate the content of an OBJECT IDENTIFIER (non-empty, minimal
/// subidentifiers, no truncated final subidentifier, each below 2^63).
pub fn oid(content: &[u8]) -> Result<Oid<'_>, DerError> {
    if content.is_empty() {
        return Err(DerError("empty OID"));
    }
    let mut start = true;
    let mut bits = 0u32;
    for &b in content {
        if start && b == 0x80 {
            return Err(DerError("non-minimal OID subidentifier"));
        }
        bits = if start { 7 } else { bits + 7 };
        if bits > 63 {
            return Err(DerError("OID subidentifier too large"));
        }
        start = b & 0x80 == 0;
    }
    if !start {
        return Err(DerError("truncated OID subidentifier"));
    }
    Ok(Oid(content))
}

/// Check INTEGER content is non-empty, minimal and non-negative; return the
/// magnitude bytes without the sign-padding zero.
pub fn uint_magnitude(c: &[u8]) -> Result<&[u8], DerError> {
    let (&b0, rest) = c.split_first().ok_or(DerError("empty INTEGER"))?;
    if let Some(&b1) = rest.first() {
        if (b0 == 0 && b1 & 0x80 == 0) || (b0 == 0xff && b1 & 0x80 != 0) {
            return Err(DerError("non-minimal INTEGER"));
        }
    }
    if b0 & 0x80 != 0 {
        return Err(DerError("negative INTEGER"));
    }
    Ok(if b0 == 0 && !rest.is_empty() { rest } else { c })
}

/// Non-negative INTEGER content that fits a u32.
pub fn uint_u32(c: &[u8]) -> Result<u32, DerError> {
    let m = uint_magnitude(c)?;
    if m.len() > 4 {
        return Err(DerError("INTEGER too large"));
    }
    Ok(m.iter().fold(0u32, |a, &b| a << 8 | b as u32))
}

/// Non-negative INTEGER content as big-endian magnitude, at most 20 bytes
/// (certificate serial numbers).
pub fn uint_bytes(c: &[u8]) -> Result<&[u8], DerError> {
    let m = uint_magnitude(c)?;
    if m.len() > 20 {
        return Err(DerError("INTEGER longer than 20 bytes"));
    }
    Ok(m)
}

/// BIT STRING content: (unused bits, data).
pub fn bit_string(c: &[u8]) -> Result<(u8, &[u8]), DerError> {
    let (&unused, data) = c.split_first().ok_or(DerError("empty BIT STRING"))?;
    if unused > 7 {
        return Err(DerError("invalid BIT STRING unused bits"));
    }
    if data.is_empty() && unused != 0 {
        return Err(DerError("empty BIT STRING with unused bits"));
    }
    Ok((unused, data))
}

pub(crate) fn is_leap(y: i64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
pub(crate) fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`) content
/// per RFC 5280, as seconds since the Unix epoch.
pub fn time(tag: u8, c: &[u8]) -> Result<i64, DerError> {
    let (ylen, utc) = match tag {
        TAG_UTC_TIME => (2, true),
        TAG_GENERALIZED_TIME => (4, false),
        _ => return Err(DerError("not a time tag")),
    };
    if c.len() != ylen + 11 || c[c.len() - 1] != b'Z' {
        return Err(DerError("malformed time"));
    }
    let digits = &c[..c.len() - 1];
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err(DerError("malformed time"));
    }
    let n = |i: usize| ((digits[i] - b'0') * 10 + (digits[i + 1] - b'0')) as i64;
    let mut year = if utc { n(0) } else { n(0) * 100 + n(2) };
    if utc {
        year += if year >= 50 { 1900 } else { 2000 };
    }
    let o = ylen;
    let (mon, day, hour, min, sec) = (n(o), n(o + 2), n(o + 4), n(o + 6), n(o + 8));
    let dim = match mon {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => return Err(DerError("invalid month")),
    };
    if day < 1 || day > dim {
        return Err(DerError("invalid day"));
    }
    if hour > 23 || min > 59 || sec > 59 {
        return Err(DerError("invalid time of day"));
    }
    Ok(days_from_civil(year, mon, day) * 86400 + hour * 3600 + min * 60 + sec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_rejects_indefinite_length() {
        assert!(Reader::new(&[0x30, 0x80, 0, 0]).tlv(0x30).is_err());
    }

    #[test]
    fn der_rejects_non_minimal_length() {
        assert!(Reader::new(&[0x04, 0x81, 0x01, 0x00]).tlv(0x04).is_err());
        assert!(Reader::new(&[0x04, 0x82, 0x00, 0x80]).tlv(0x04).is_err());
    }

    #[test]
    fn der_long_form_and_bounds() {
        let mut v = vec![0x04, 0x81, 0x80];
        v.extend(vec![7u8; 128]);
        assert_eq!(Reader::new(&v).tlv(0x04).unwrap().len(), 128);
        v.pop();
        assert!(Reader::new(&v).tlv(0x04).is_err()); // truncated
        assert!(Reader::new(&[0x04]).tlv(0x04).is_err());
        assert!(Reader::new(&[0x04, 0x85, 1, 0, 0, 0, 0]).tlv(0x04).is_err());
        assert!(Reader::new(&[0x1f, 0x01, 0x00]).any().is_err()); // high tag
    }

    #[test]
    fn der_rejects_trailing() {
        let mut r = Reader::new(&[0x04, 0x01, 0xaa, 0x05, 0x00]);
        assert_eq!(r.tlv(0x04).unwrap(), &[0xaa]);
        assert!(r.end().is_err());
        assert_eq!(r.any().unwrap(), (0x05, &[][..]));
        assert!(r.end().is_ok());
    }

    #[test]
    fn der_tlv_full() {
        let mut r = Reader::new(&[0x04, 0x01, 0xaa, 0x05, 0x00]);
        assert!(r.clone().tlv_full(0x05).is_err());
        let (full, c) = r.tlv_full(0x04).unwrap();
        assert_eq!((full, c), (&[0x04, 0x01, 0xaa][..], &[0xaa][..]));
        assert_eq!(r.tlv_full(0x05).unwrap(), (&[0x05, 0x00][..], &[][..]));
        assert!(r.end().is_ok());
    }

    #[test]
    fn der_tag_mismatch_and_opt() {
        let mut r = Reader::new(&[0x04, 0x01, 0xaa]);
        assert!(r.tlv(0x05).is_err());
        assert_eq!(r.opt_tlv(0x05).unwrap(), None);
        assert_eq!(r.opt_tlv(0x04).unwrap(), Some(&[0xaa][..]));
        assert_eq!(r.opt_tlv(0x04).unwrap(), None);
        // opt_tlv with a malformed element is an error, not None
        assert!(Reader::new(&[0x04, 0x05, 1]).opt_tlv(0x04).is_err());
    }

    #[test]
    fn der_oid() {
        let raw = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
        let o = oid(&raw).unwrap();
        assert_eq!(o.to_string(), "1.2.840.113549.1.1.11");
        assert_eq!(o, &raw[..]);
        assert_eq!(oid(&[0x55, 0x1d, 0x13]).unwrap().to_string(), "2.5.29.19");
        assert_eq!(oid(&[0x2b, 0x06]).unwrap().to_string(), "1.3.6");
        assert!(oid(&[]).is_err());
        assert!(oid(&[0x2a, 0x80, 0x01]).is_err()); // non-minimal
        assert!(oid(&[0x80, 0x01]).is_err()); // non-minimal first subid
        assert!(oid(&[0x2a, 0x86]).is_err()); // truncated
    }

    #[test]
    fn der_oid_big_first_arc() {
        // 2.999 = 1079 = 0x437 -> 0x88 0x37
        assert_eq!(oid(&[0x88, 0x37]).unwrap().to_string(), "2.999");
    }

    #[test]
    fn der_uint() {
        assert_eq!(uint_u32(&[0x00]).unwrap(), 0);
        assert_eq!(uint_u32(&[0x7f]).unwrap(), 127);
        assert_eq!(uint_u32(&[0x00, 0x80]).unwrap(), 128);
        assert_eq!(uint_u32(&[0x00, 0xff, 0xff, 0xff, 0xff]).unwrap(), u32::MAX);
        assert!(uint_u32(&[]).is_err());
        assert!(uint_u32(&[0x80]).is_err()); // negative
        assert!(uint_u32(&[0xff]).is_err());
        assert!(uint_u32(&[0x00, 0x7f]).is_err()); // redundant zero
        assert!(uint_u32(&[0xff, 0x80]).is_err());
        assert!(uint_u32(&[0x01, 0, 0, 0, 0]).is_err()); // too big
        assert_eq!(uint_bytes(&[0x00, 0x80]).unwrap(), &[0x80]);
        assert_eq!(uint_bytes(&[0x05]).unwrap(), &[0x05]);
        assert_eq!(uint_bytes(&[0x00]).unwrap(), &[0x00]);
        assert!(uint_bytes(&[0x80]).is_err());
        let mut ok = vec![0x00, 0x80];
        ok.extend(vec![1u8; 19]);
        assert_eq!(uint_bytes(&ok).unwrap().len(), 20);
        let mut big = vec![0x01];
        big.extend(vec![1u8; 20]);
        assert!(uint_bytes(&big).is_err());
        assert_eq!(uint_magnitude(&big).unwrap(), &big[..]); // no length limit
        assert_eq!(uint_magnitude(&[0x00, 0x80, 0x01]).unwrap(), &[0x80, 0x01]);
        assert!(uint_magnitude(&[0x00, 0x01]).is_err());
    }

    #[test]
    fn der_bit_string() {
        assert_eq!(bit_string(&[0x00, 0xaa]).unwrap(), (0, &[0xaa][..]));
        assert_eq!(bit_string(&[0x03, 0xa8]).unwrap(), (3, &[0xa8][..]));
        assert_eq!(bit_string(&[0x00]).unwrap(), (0, &[][..]));
        assert!(bit_string(&[]).is_err());
        assert!(bit_string(&[0x08, 0xaa]).is_err());
        assert!(bit_string(&[0x01]).is_err());
    }

    #[test]
    fn der_time_utc() {
        assert_eq!(time(0x17, b"491231235959Z").unwrap(), 2524607999);
        assert_eq!(time(0x17, b"500101000000Z").unwrap(), -631152000);
        assert_eq!(time(0x17, b"700101000000Z").unwrap(), 0);
    }

    #[test]
    fn der_time_generalized() {
        assert_eq!(time(0x18, b"19700101000000Z").unwrap(), 0);
        assert_eq!(time(0x18, b"20000229120000Z").unwrap(), 951825600);
        assert_eq!(time(0x18, b"20500101000000Z").unwrap(), 2524608000);
    }

    #[test]
    fn der_time_rejects_fraction() {
        assert!(time(0x18, b"20500101000000.5Z").is_err());
        assert!(time(0x17, b"491231235959.5Z").is_err());
    }

    #[test]
    fn der_time_rejects_malformed() {
        assert!(time(0x17, b"4912312359Z").is_err()); // no seconds
        assert!(time(0x17, b"491231235959+0100").is_err());
        assert!(time(0x17, b"491231235959").is_err());
        assert!(time(0x17, b"491331235959Z").is_err());
        assert!(time(0x17, b"490001235959Z").is_err());
        assert!(time(0x17, b"490230000000Z").is_err());
        assert!(time(0x17, b"490229000000Z").is_err()); // 2049 not leap
        assert!(time(0x17, b"480229000000Z").is_ok());
        assert!(time(0x18, b"19000229000000Z").is_err()); // not leap
        assert!(time(0x18, b"20000229000000Z").is_ok());
        assert!(time(0x17, b"491231245959Z").is_err());
        assert!(time(0x17, b"491231236059Z").is_err());
        assert!(time(0x17, b"491231235960Z").is_err());
        assert!(time(0x17, b"49123123595aZ").is_err());
        assert!(time(0x05, b"491231235959Z").is_err());
    }
}
