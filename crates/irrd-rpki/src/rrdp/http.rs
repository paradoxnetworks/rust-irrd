//! The HTTPS client for RRDP, with rpki-client 9.7's `http.c` limits.
//!
//! - Only `https://` (rpki-client's `valid_uri(.., HTTPS_PROTO)` on the notification URI). Plain `http://`
//!   is refused unless the client was made with [`Http::plain_for_tests`], which exists for in-process test servers
//!   only.
//! - Connect timeout 15 s and idle timeout 30 s per read (`extern.h` `MAX_CONN_TIMEOUT`,
//!   `MAX_IO_TIMEOUT`); there is deliberately no total time limit, like rpki-client's (a large snapshot
//!   may take long while it makes progress).
//! - At most 11 redirects (`http.c` `http_isredirect`: the counter is checked `> 10` before it is
//!   increased, so the 12th is refused), each to the same origin as the request it answers (`validate.c` `valid_origin`: the
//!   same `scheme://host/` prefix, case-insensitively).
//! - The body is capped while it is streamed (`http.c` `MAX_CONTENTLEN`, 2 GiB, by default); a
//!   `Content-Length` over the cap is refused before any body is read, and so is a body that exceeds it
//!   without one.
//! - The caller's `cancel` flag is checked between reads.
//!
//! Not ported: `Accept-Encoding: gzip, deflate` (the client asks for the identity encoding), HTTP proxies
//! and keep-alive reuse across requests.

use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::Error;

/// `extern.h` `MAX_CONN_TIMEOUT`.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// `extern.h` `MAX_IO_TIMEOUT`.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// `http.c` `MAX_CONTENTLEN`.
pub const MAX_CONTENT_LENGTH: u64 = 2 * 1024 * 1024 * 1024;
/// Redirects followed: `http.c` allows the counter to reach 11 before it refuses.
pub const MAX_REDIRECTS: usize = 11;

/// A reason the body could not be delivered, carried inside an `io::Error` through the XML reader.
#[derive(Debug)]
pub(super) enum BodyError {
    TooLarge(u64),
    Cancelled,
}

impl std::fmt::Display for BodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BodyError::TooLarge(n) => write!(f, "body exceeds the limit of {n} bytes"),
            BodyError::Cancelled => f.write_str("cancelled"),
        }
    }
}

impl std::error::Error for BodyError {}

pub struct Http {
    client: reqwest::blocking::Client,
    allow_plain: bool,
    /// Test-only: `https://` URIs are fetched as `http://` ([`Http::https_as_plain_for_tests`]).
    https_as_plain: bool,
}

/// What a request returned.
pub enum Fetched<'a> {
    /// 200 with the body to read and the `Last-Modified` header.
    Body(Body<'a>, Option<String>),
    /// 304, only possible when `If-Modified-Since` was sent.
    NotModified,
}

/// `http.c` `valid_origin`: `uri` starts with the scheme, host (and port) of `base` up to and including
/// the `/` that begins the path, compared case-insensitively.
pub fn valid_origin(uri: &str, base: &str) -> bool {
    let Some(i) = base.find("://") else { return false };
    let host = i + 3;
    let Some(slash) = base[host..].find('/') else { return false };
    let n = host + slash + 1;
    uri.len() >= n && uri.as_bytes()[..n].eq_ignore_ascii_case(&base.as_bytes()[..n])
}

impl Http {
    /// A client with the production limits.
    pub fn new() -> Result<Http, Error> {
        Http::with_timeouts(CONNECT_TIMEOUT, IO_TIMEOUT)
    }

    /// A client with other timeouts (tests).
    pub fn with_timeouts(connect: Duration, io: Duration) -> Result<Http, Error> {
        Http::build(connect, io, false)
    }

    fn build(connect: Duration, io: Duration, allow_plain: bool) -> Result<Http, Error> {
        let policy = reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() > MAX_REDIRECTS {
                return attempt.error("too many redirections");
            }
            let target = attempt.url().as_str().to_string();
            let from = attempt.previous().last().map(|u| u.as_str().to_string()).unwrap_or_default();
            if !valid_origin(&target, &from) {
                return attempt.error("cross origin redirect");
            }
            if !scheme_ok(&target, allow_plain) {
                return attempt.error("redirect to a scheme that is not allowed");
            }
            attempt.follow()
        });
        // reqwest's blocking `timeout` applies to each read of the body as well as to the headers: an idle
        // timeout, not a total one.
        let client = reqwest::blocking::Client::builder()
            .connect_timeout(connect)
            .timeout(io)
            .redirect(policy)
            .https_only(!allow_plain)
            .user_agent(concat!("irrd-rpki/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| Error::Http(format!("cannot build the HTTP client: {e}")))?;
        Ok(Http { client, allow_plain, https_as_plain: false })
    }

    /// A client that also accepts `http://` URIs. For tests with an in-process server on localhost only:
    /// RRDP over plain HTTP has no transport security. Production code never calls this.
    #[cfg(any(test, feature = "test-util"))]
    pub fn plain_for_tests() -> Result<Http, Error> {
        Http::build(CONNECT_TIMEOUT, IO_TIMEOUT, true)
    }

    /// As [`Http::plain_for_tests`] with other timeouts.
    #[cfg(any(test, feature = "test-util"))]
    pub fn plain_with_timeouts(connect: Duration, io: Duration) -> Result<Http, Error> {
        Http::build(connect, io, true)
    }

    /// As [`Http::plain_with_timeouts`], and `https://` URIs are fetched as `http://`: end-to-end tests with
    /// certificates (whose `rpkiNotify` must be `https://`) and an in-process plain HTTP server on localhost.
    /// Production code never calls this.
    #[cfg(any(test, feature = "test-util"))]
    pub fn https_as_plain_for_tests(connect: Duration, io: Duration) -> Result<Http, Error> {
        Ok(Http { https_as_plain: true, ..Http::build(connect, io, true)? })
    }

    /// Is `uri` one this client fetches: `https://`, or `http://` when plain HTTP was allowed.
    pub fn accepts(&self, uri: &str) -> bool {
        scheme_ok(uri, self.allow_plain)
    }

    /// GET `uri`. `if_modified_since` is sent verbatim. Anything but 200 (or 304 when it was sent) is an
    /// error, like a failed fetch in rpki-client.
    pub fn get<'a>(
        &self,
        uri: &str,
        if_modified_since: Option<&str>,
        max_body: u64,
        cancel: &'a AtomicBool,
    ) -> Result<Fetched<'a>, Error> {
        if !self.accepts(uri) {
            return Err(Error::Http(format!("{uri}: only https:// URIs are fetched")));
        }
        if cancel.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        let plain;
        let wire = match uri.get(..8) {
            Some(s) if self.https_as_plain && s.eq_ignore_ascii_case("https://") => {
                plain = format!("http://{}", &uri[8..]);
                plain.as_str()
            }
            _ => uri,
        };
        let mut req = self.client.get(wire);
        if let Some(m) = if_modified_since {
            req = req.header(reqwest::header::IF_MODIFIED_SINCE, m);
        }
        let resp = req.send().map_err(|e| Error::Http(format!("{uri}: {}", describe(&e))))?;
        let status = resp.status();
        if status.as_u16() == 304 && if_modified_since.is_some() {
            return Ok(Fetched::NotModified);
        }
        if status.as_u16() != 200 {
            return Err(Error::Http(format!("{uri}: HTTP status {status}")));
        }
        if let Some(n) = resp.content_length() {
            if n > max_body {
                return Err(Error::Http(format!("{uri}: Content-Length {n} exceeds the limit of {max_body} bytes")));
            }
        }
        let last_modified = resp
            .headers()
            .get(reqwest::header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .filter(|v| v.bytes().all(|b| b.is_ascii_graphic() || b == b' '))
            .map(str::to_string);
        Ok(Fetched::Body(Body::new(Box::new(resp), max_body, cancel), last_modified))
    }
}

fn scheme_ok(uri: &str, allow_plain: bool) -> bool {
    let has = |p: &str| uri.len() > p.len() && uri.as_bytes()[..p.len()].eq_ignore_ascii_case(p.as_bytes());
    has("https://") || (allow_plain && has("http://"))
}

/// The error chain of a reqwest error as one line (the cause is where redirects and TLS say why).
fn describe(e: &reqwest::Error) -> String {
    use std::error::Error as _;
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(": ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}

/// A response body: capped, cancellable, readable once.
pub struct Body<'a> {
    inner: Box<dyn Read + 'a>,
    max: u64,
    seen: u64,
    cancel: &'a AtomicBool,
}

impl<'a> Body<'a> {
    pub(super) fn new(inner: Box<dyn Read + 'a>, max: u64, cancel: &'a AtomicBool) -> Body<'a> {
        Body { inner, max, seen: 0, cancel }
    }
}

impl Read for Body<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(std::io::Error::other(BodyError::Cancelled));
        }
        // Never read past the cap by more than one byte: that byte proves the body is too long.
        let room = self.max.saturating_sub(self.seen).saturating_add(1);
        let take = buf.len().min(usize::try_from(room).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..take])?;
        self.seen += n as u64;
        if self.seen > self.max {
            return Err(std::io::Error::other(BodyError::TooLarge(self.max)));
        }
        Ok(n)
    }
}

impl<'a> Body<'a> {
    /// A body over an in-memory reader (unit tests).
    #[cfg(test)]
    pub(super) fn from_reader(r: impl Read + 'a, max: u64, cancel: &'a AtomicBool) -> Body<'a> {
        Body::new(Box::new(r), max, cancel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_rule() {
        assert!(valid_origin("https://a.example/x/y", "https://a.example/n.xml"));
        assert!(valid_origin("HTTPS://A.EXAMPLE/x", "https://a.example/n.xml"));
        assert!(!valid_origin("https://a.example:8443/x", "https://a.example/n.xml"));
        assert!(!valid_origin("http://a.example/x", "https://a.example/n.xml"));
        assert!(!valid_origin("https://b.example/x", "https://a.example/n.xml"));
        assert!(!valid_origin("https://a.example.evil/x", "https://a.example/n.xml"));
        assert!(!valid_origin("https://a.example", "https://a.example/n.xml"));
        assert!(!valid_origin("https://a.example/x", "https://a.example"));
        assert!(!valid_origin("x", "no-scheme/"));
    }

    #[test]
    fn body_cap_and_cancel() {
        let no = AtomicBool::new(false);
        let mut out = Vec::new();
        assert!(Body::from_reader(&[1u8; 10][..], 10, &no).read_to_end(&mut out).is_ok());
        let e = Body::from_reader(&[1u8; 11][..], 10, &no).read_to_end(&mut Vec::new()).unwrap_err();
        assert!(matches!(e.get_ref().unwrap().downcast_ref::<BodyError>(), Some(BodyError::TooLarge(10))));
        let yes = AtomicBool::new(true);
        let e = Body::from_reader(&[1u8; 3][..], 10, &yes).read(&mut [0; 4]).unwrap_err();
        assert!(matches!(e.get_ref().unwrap().downcast_ref::<BodyError>(), Some(BodyError::Cancelled)));
    }

    #[test]
    fn plain_http_is_refused_by_default() {
        let h = Http::new().unwrap();
        assert!(!h.accepts("http://localhost/n.xml"));
        assert!(h.accepts("https://localhost/n.xml"));
        let no = AtomicBool::new(false);
        let e = h.get("http://127.0.0.1:1/n.xml", None, 10, &no).err().unwrap();
        assert!(e.to_string().contains("only https://"), "{e}");
    }
}
