//! Trust Anchor Locators (RFC 8630, RFC 7730): a port of rpki-client 9.7 `tal.c` (`tal_parse`,
//! `tal_parse_buffer`).
//!
//! A TAL is an optional block of `#` comment lines, one or more `rsync://` or `https://` URIs of the trust
//! anchor certificate (one per line, all ending in the same `.cer` file name), a blank line, and the
//! base64 of the certificate's SubjectPublicKeyInfo.

use crate::b64;
use crate::cert;
use crate::reject::{rule, Reject};
use crate::uri::valid_uri_bytes;

const HTTPS_PROTO: &str = "https://";
const RSYNC_PROTO: &str = "rsync://";

/// A parsed TAL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tal {
    /// The file name without its `.tal` suffix (`tal_parse`; the suffix is only dropped from a longer name).
    pub name: String,
    /// The trust anchor certificate URIs, sorted bytewise (`tal_parse_buffer`: "so https:// is preferred").
    pub uris: Vec<String>,
    /// The DER SubjectPublicKeyInfo of the trust anchor.
    pub spki: Vec<u8>,
}

/// `tal.c` `tal_parse`: `file_name` is the TAL's path or name (only its last component, which gives
/// [`Tal::name`]), `data` the file contents.
pub fn parse(file_name: &str, data: &[u8]) -> Result<Tal, Reject> {
    let (uris, key) = parse_buffer(data)?;

    // basename without a ".tal" suffix (strcasecmp), kept if the name is no longer than the suffix.
    let base = file_name.rsplit('/').next().unwrap_or(file_name);
    let name = match base.len() > 4 && base.as_bytes()[base.len() - 4..].eq_ignore_ascii_case(b".tal") {
        true => &base[..base.len() - 4],
        false => base,
    };
    Ok(Tal { name: name.to_string(), uris, spki: key })
}

/// `tal.c` `tal_parse_buffer`.
fn parse_buffer(data: &[u8]) -> Result<(Vec<String>, Vec<u8>), Reject> {
    let mut buf = data;
    let mut uris: Vec<String> = vec![];
    let mut file: Option<&[u8]> = None;
    let mut optcomment = true;

    // The URI section: only complete lines count, as in the C loop (`memchr` for the newline).
    while let Some(nl) = buf.iter().position(|&b| b == b'\n') {
        let mut line = &buf[..nl];
        buf = &buf[nl + 1..];
        // LF, or CR LF.
        if let Some(rest) = line.strip_suffix(b"\r") {
            line = rest;
        }
        if optcomment {
            if line.first() == Some(&b'#') {
                continue;
            }
            optcomment = false;
        }
        // A zero-length line ends the section.
        if line.is_empty() {
            break;
        }
        if !valid_uri_bytes(line, "") {
            return Err(rule("invalid URI"));
        }
        let has = |p: &str| line.len() >= p.len() && line[..p.len()].eq_ignore_ascii_case(p.as_bytes());
        if !(has(HTTPS_PROTO) || has(RSYNC_PROTO)) {
            return Err(rule("unsupported URL schema"));
        }
        if !line[line.len() - 4..].eq_ignore_ascii_case(b".cer") {
            return Err(rule("not a certificate URL"));
        }
        // valid_uri admits ASCII only.
        uris.push(String::from_utf8(line.to_vec()).expect("ASCII"));
        // The scheme contains a '/', so there is one.
        let f = &line[line.iter().rposition(|&b| b == b'/').expect("scheme has a slash") + 1..];
        match file {
            Some(first) if first != f => return Err(rule("URL with different file name")),
            _ => file = Some(f),
        }
    }

    if uris.is_empty() {
        return Err(rule("no URIs in TAL file"));
    }
    uris.sort();

    // The rest of the buffer is the base64 key.
    let key = b64::decode(buf).map_err(|()| rule("RFC 7730 section 2.1: subjectPublicKeyInfo: bad public key"))?;
    cert::check_pubkey(&key)
        .map_err(|_| rule("RFC 7730 section 2.1: subjectPublicKeyInfo: failed public key parse"))?;
    Ok((uris, key))
}

#[cfg(test)]
mod tests;
