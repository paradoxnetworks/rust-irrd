//! Base64 (RFC 4648 standard alphabet) decoding.

/// Decode standard base64 with `=` padding. ASCII whitespace is ignored.
/// Rejects bad characters, wrong length, data after padding and non-zero
/// trailing bits.
#[allow(clippy::result_unit_err)] // signature fixed by the design: callers only need pass/fail
pub fn decode(input: &[u8]) -> Result<Vec<u8>, ()> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a') as u32 + 26),
            b'0'..=b'9' => Some((c - b'0') as u32 + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let chars: Vec<u8> = input
        .iter()
        .copied()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if !chars.len().is_multiple_of(4) {
        return Err(());
    }
    let mut out = Vec::with_capacity(chars.len() / 4 * 3);
    let groups = chars.len() / 4;
    for (gi, g) in chars.chunks(4).enumerate() {
        let pad = g.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && gi + 1 != groups) {
            return Err(());
        }
        let mut n = 0u32;
        for &c in &g[..4 - pad] {
            n = n << 6 | val(c).ok_or(())?;
        }
        n <<= 6 * pad as u32;
        match pad {
            0 => out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]),
            1 => {
                if n & 0xff != 0 {
                    return Err(());
                }
                out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8]);
            }
            _ => {
                if n & 0xffff != 0 {
                    return Err(());
                }
                out.push((n >> 16) as u8);
            }
        }
    }
    Ok(out)
}

/// Encode as standard base64 with `=` padding and no line breaks: libcrypto `EVP_EncodeBlock`, which
/// rpki-client's `base64_encode` (`encoding.c`) uses for the BGPsec router key in its output.
pub fn encode(d: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(d.len().div_ceil(3) * 4);
    for c in d.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64_rfc4648_vectors() {
        assert_eq!(decode(b"").unwrap(), b"");
        assert_eq!(decode(b"Zg==").unwrap(), b"f");
        assert_eq!(decode(b"Zm8=").unwrap(), b"fo");
        assert_eq!(decode(b"Zm9v").unwrap(), b"foo");
        assert_eq!(decode(b"Zm9vYg==").unwrap(), b"foob");
        assert_eq!(decode(b"Zm9vYmE=").unwrap(), b"fooba");
        assert_eq!(decode(b"Zm9vYmFy").unwrap(), b"foobar");
        assert_eq!(decode(b"Zm9v\r\n Ym Fy\t").unwrap(), b"foobar");
    }

    #[test]
    fn b64_rejects_malformed() {
        assert!(decode(b"Zm9").is_err()); // bad length
        assert!(decode(b"Zm9v!").is_err());
        assert!(decode(b"Z===").is_err());
        assert!(decode(b"Zg==Zg==").is_err()); // data after padding
        assert!(decode(b"Zg=a").is_err());
        assert!(decode(b"Zh==").is_err()); // non-zero trailing bits
        assert!(decode(b"Zm9=").is_err());
    }

    #[test]
    fn b64_roundtrip_tal_key() {
        let tal = include_str!("../tests/data/tals/ripe.tal");
        let key: String = tal.lines().skip(3).collect();
        let der = decode(key.as_bytes()).unwrap();
        // SubjectPublicKeyInfo: SEQUENCE, long-form length 0x0122
        assert_eq!(&der[..4], &[0x30, 0x82, 0x01, 0x22]);
        assert_eq!(der.len(), 4 + 0x122);
        assert_eq!(encode(&der), key);
    }

    #[test]
    fn b64_encode_rfc4648_vectors() {
        for (plain, enc) in
            [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")]
        {
            assert_eq!(encode(plain.as_bytes()), enc);
        }
    }
}
