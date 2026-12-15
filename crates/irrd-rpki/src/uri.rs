//! URI and file name checks for names that come from hostile repository data, and the mapping of an
//! rsync URI to a path in the local cache.
//!
//! `valid_uri` and `valid_filename` are ports of rpki-client 9.7 `validate.c`; `cache_path` is ours and
//! is stricter than rpki-client needs to be, because everything derived from it touches the file system.

use std::path::{Path, PathBuf};

/// `extern.h` `MAX_URI_LENGTH`.
pub const MAX_URI_LENGTH: usize = 2048;

/// `validate.c` `valid_uri`: at most `MAX_URI_LENGTH` bytes, every byte `isalnum` or `ispunct` (printable
/// ASCII without space; the C locale is in force), starting with `scheme` (compared case-insensitively,
/// and with at least one byte after it) unless `scheme` is empty, and no `/.` anywhere (no file or
/// directory name starts with a dot, which excludes `.` and `..` components).
///
/// `scheme` is the prefix `rpki-client` passes as `proto`, such as `"rsync://"`; empty means NULL.
pub fn valid_uri(uri: &str, scheme: &str) -> bool {
    valid_uri_bytes(uri.as_bytes(), scheme)
}

/// [`valid_uri`] on bytes, for data that has not been decoded yet.
pub(crate) fn valid_uri_bytes(uri: &[u8], scheme: &str) -> bool {
    if uri.len() > MAX_URI_LENGTH {
        return false;
    }
    if !uri.iter().all(u8::is_ascii_graphic) {
        return false;
    }
    if !scheme.is_empty()
        && (scheme.len() >= uri.len() || !uri[..scheme.len()].eq_ignore_ascii_case(scheme.as_bytes()))
    {
        return false;
    }
    !uri.windows(2).any(|w| w == b"/.")
}

/// `validate.c` `valid_filename`: only `[A-Za-z0-9._-]`. The empty name, `.` and `..` pass, exactly as in
/// rpki-client (its callers rule them out); never build a path from a name without [`cache_path`]'s
/// checks.
pub fn valid_filename(name: &str) -> bool {
    valid_filename_bytes(name.as_bytes())
}

pub(crate) fn valid_filename_bytes(name: &[u8]) -> bool {
    name.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// The path of `rsync_uri` below `cache`: `<cache>/<host>/<path>`, rpki-client's layout.
///
/// `None` unless the URI passes `valid_uri(.., "rsync://")` and, below the scheme, is a host followed by
/// at least one path component, every component non-empty and not starting with `.`. Together with the
/// character check (no NUL, no control characters) the result cannot leave `cache`: no `..`, no
/// absolute component, no empty component that would alias another file. A backslash is rejected
/// too, so the path stays one path on any platform.
pub fn cache_path(cache: &Path, rsync_uri: &str) -> Option<PathBuf> {
    const SCHEME: &str = "rsync://";
    if !valid_uri(rsync_uri, SCHEME) || rsync_uri.contains('\\') {
        return None;
    }
    let rest = &rsync_uri[SCHEME.len()..];
    let mut path = cache.to_path_buf();
    let mut n = 0;
    for part in rest.split('/') {
        if part.is_empty() || part.starts_with('.') {
            return None;
        }
        path.push(part);
        n += 1;
    }
    // A host alone names a directory, never an object.
    (n >= 2).then_some(path)
}

#[cfg(test)]
mod tests;
