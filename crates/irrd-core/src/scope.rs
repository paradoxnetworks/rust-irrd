//! IRRd's scope filter (`irrd/scopefilter/validators.py`): route, route6 and aut-num objects whose prefix
//! overlaps a filtered prefix, or whose AS (origin, or the aut-num itself) is filtered, are out of scope.
//! Out-of-scope objects are hidden the way RPKI-invalid routes are.
use crate::{parse_asn, ObjectClass, Prefix};
use std::collections::HashSet;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ScopeStatus {
    InScope,
    OutScopeAs,
    OutScopePrefix,
}

impl ScopeStatus {
    /// GraphQL enum names, as IRRd's `ScopeFilterStatus`.
    pub fn name(self) -> &'static str {
        match self {
            ScopeStatus::InScope => "in_scope",
            ScopeStatus::OutScopeAs => "out_scope_as",
            ScopeStatus::OutScopePrefix => "out_scope_prefix",
        }
    }

    pub fn from_name(n: &str) -> Option<Self> {
        [ScopeStatus::InScope, ScopeStatus::OutScopeAs, ScopeStatus::OutScopePrefix].into_iter().find(|s| s.name() == n)
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct ScopeFilter {
    prefixes: Vec<Prefix>,
    asns: HashSet<u32>,
    ranges: Vec<(u32, u32)>,
}

impl ScopeFilter {
    /// `scopefilter.prefixes` and `scopefilter.asns` (single ASNs or `start-end` ranges), as in IRRd.
    pub fn new(prefixes: &[String], asns: &[String]) -> Result<Self, String> {
        let mut f = ScopeFilter::default();
        for p in prefixes {
            f.prefixes.push(Prefix::parse(p).ok_or_else(|| format!("scope filter: invalid prefix {p}"))?);
        }
        for a in asns {
            let num = |s: &str| s.trim().parse::<u32>().map_err(|_| format!("scope filter: invalid AS number {a}"));
            match a.split_once('-') {
                Some((x, y)) => f.ranges.push((num(x)?, num(y)?)),
                None => {
                    f.asns.insert(num(a)?);
                }
            }
        }
        Ok(f)
    }

    pub fn is_empty(&self) -> bool {
        self.prefixes.is_empty() && self.asns.is_empty() && self.ranges.is_empty()
    }

    /// IPy's `overlaps`: either contains the other.
    pub fn prefix_out(&self, p: &Prefix) -> bool {
        self.prefixes.iter().any(|f| {
            f.v6 == p.v6 && {
                let len = f.len.min(p.len);
                f.truncate(len) == p.truncate(len)
            }
        })
    }

    pub fn asn_out(&self, asn: u32) -> bool {
        self.asns.contains(&asn) || self.ranges.iter().any(|(a, b)| (*a..=*b).contains(&asn))
    }

    /// The prefix is checked before the AS, as in IRRd.
    pub fn route_status(&self, prefix: &Prefix, asn: u32) -> ScopeStatus {
        if self.prefix_out(prefix) {
            ScopeStatus::OutScopePrefix
        } else if self.asn_out(asn) {
            ScopeStatus::OutScopeAs
        } else {
            ScopeStatus::InScope
        }
    }

    /// Status of a stored object from its class and key; `None` for classes the filter ignores.
    /// Route keys are `<prefix>AS<origin>`, with `/ML<n>` after them for RPKI pseudo-objects.
    pub fn object_status(&self, class: ObjectClass, pk: &str) -> Option<ScopeStatus> {
        match class {
            ObjectClass::Route | ObjectClass::Route6 => {
                let key = pk.rsplit_once("/ML").filter(|(_, ml)| ml.bytes().all(|b| b.is_ascii_digit())).map_or(pk, |(k, _)| k);
                let (p, asn) = key.rsplit_once("AS")?;
                Some(self.route_status(&Prefix::parse(p)?, asn.parse().ok()?))
            }
            ObjectClass::AutNum => {
                let asn = parse_asn(pk, false).ok()?;
                Some(if self.asn_out(asn) { ScopeStatus::OutScopeAs } else { ScopeStatus::InScope })
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_irrd() {
        // A typical filter: private prefixes, AS_TRANS and documentation ASNs.
        let f = ScopeFilter::new(&["10.0.0.0/8".into(), "172.16.0.0/12".into(), "192.168.0.0/16".into()], &["23456".into(), "64496-64511".into()]).unwrap();
        let p = |s: &str| Prefix::parse(s).unwrap();
        assert_eq!(f.route_status(&p("10.1.0.0/16"), 1), ScopeStatus::OutScopePrefix, "inside");
        assert_eq!(f.route_status(&p("0.0.0.0/0"), 1), ScopeStatus::OutScopePrefix, "covering one overlaps too");
        assert_eq!(f.route_status(&p("11.0.0.0/8"), 23456), ScopeStatus::OutScopeAs);
        assert_eq!(f.route_status(&p("10.0.0.0/8"), 23456), ScopeStatus::OutScopePrefix, "prefix first");
        assert_eq!(f.route_status(&p("11.0.0.0/8"), 64511), ScopeStatus::OutScopeAs, "range inclusive");
        assert_eq!(f.route_status(&p("11.0.0.0/8"), 64512), ScopeStatus::InScope);
        assert_eq!(f.route_status(&p("::/0"), 1), ScopeStatus::InScope, "families don't mix");
        assert_eq!(f.object_status(ObjectClass::Route, "192.168.1.0/24AS65000"), Some(ScopeStatus::OutScopePrefix));
        assert_eq!(f.object_status(ObjectClass::Route, "10.0.0.0/8AS1/ML24"), Some(ScopeStatus::OutScopePrefix), "RPKI pseudo-object");
        assert_eq!(f.object_status(ObjectClass::AutNum, "AS64500"), Some(ScopeStatus::OutScopeAs));
        assert_eq!(f.object_status(ObjectClass::AutNum, "AS64512"), Some(ScopeStatus::InScope));
        assert_eq!(f.object_status(ObjectClass::AsSet, "AS-X"), None);
        assert!(ScopeFilter::new(&["nope".into()], &[]).is_err());
        assert!(ScopeFilter::new(&[], &["1-x".into()]).is_err());
        assert!(ScopeFilter::default().is_empty());
    }
}
