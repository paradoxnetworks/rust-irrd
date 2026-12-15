//! NRTM clients. v3 is a WHOIS-carried text stream (RFC 2622 era, as served by IRRd and RIPE);
//! v4 is draft-ietf-grow-nrtm-v4-11: signed notification file, hashed snapshot and delta files.
pub mod ops;
pub mod v3;
pub mod v4;

#[derive(Debug, thiserror::Error)]
pub enum NrtmError {
    /// History we need is gone or inconsistent: only a snapshot reload can recover.
    #[error("{0}")]
    NeedsReload(String),
    /// Temporary: retry with backoff.
    #[error("{0}")]
    Transient(String),
    /// The data was wrong: retrying might help, repeated failures should reload (v3) or alert (v4).
    #[error("{0}")]
    Rejected(String),
    /// The upstream refused or throttled us ("Access denied", HTTP 429): wait long, never reload.
    #[error("{message}")]
    Refused { message: String, retry_after: Option<std::time::Duration> },
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl NrtmError {
    /// A failed download: `Refused` when the upstream refused us, else `Transient`.
    pub fn from_fetch(what: &str, e: anyhow::Error) -> Self {
        match irrd_import::refusal(&e) {
            Some(r) => NrtmError::Refused { message: format!("{what}: {e:#}"), retry_after: r.retry_after },
            None => NrtmError::Transient(format!("{what}: {e:#}")),
        }
    }
}

/// Whether an upstream's error reply refuses us rather than reporting a problem. IRRd answers a client outside
/// its NRTM access list with "%% ERROR: Access denied"; other servers word refusals and limits differently.
/// Matched loosely on purpose: a false match only means waiting longer before the next attempt.
pub fn is_refusal(message: &str) -> bool {
    let m = message.to_lowercase();
    ["access denied", "not authori", "permission denied", "too many", "rate limit", "limit exceeded", "blocked", "banned"]
        .iter()
        .any(|p| m.contains(p))
}
