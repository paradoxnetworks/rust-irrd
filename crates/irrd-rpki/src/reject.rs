//! The rejection type shared by the object parsers (`cert`, `crl`).

use crate::der::DerError;

/// Why a certificate, CRL or other object was rejected. `field` names the TBS field or extension a decoding failure was
/// found in; it is empty for a profile rule whose `reason` already says what failed. Every rule has
/// its own `reason`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reject {
    pub field: &'static str,
    pub reason: &'static str,
}

impl std::fmt::Display for Reject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.field.is_empty() {
            f.write_str(self.reason)
        } else {
            write!(f, "{}: {}", self.field, self.reason)
        }
    }
}

impl std::error::Error for Reject {}

/// A profile rule failed.
pub(crate) fn rule(reason: &'static str) -> Reject {
    Reject { field: "", reason }
}

/// Attach the field name to a DER decoding failure. There is deliberately no `From<DerError>`, so
/// every DER failure in a field must be named.
pub(crate) trait At<T> {
    fn at(self, field: &'static str) -> Result<T, Reject>;
}

impl<T> At<T> for Result<T, DerError> {
    fn at(self, field: &'static str) -> Result<T, Reject> {
        self.map_err(|e| Reject { field, reason: e.0 })
    }
}
