//! RPKI route origin validation: ROA loading (with SLURM) and validation, as IRRd's `irrd.rpki` package.
use crate::{parse_asn, Prefix};
use serde::Deserialize;
use crate::hash::KeyHash;
use std::collections::HashMap;

/// The pseudo-source holding one route object per ROA.
pub const PSEUDO_SOURCE: &str = "RPKI";
/// Trust anchor recorded for SLURM `locallyAddedAssertions`. These are never filtered by SLURM filters.
pub const SLURM_TRUST_ANCHOR: &str = "SLURM file";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RpkiStatus {
    Valid,
    Invalid,
    NotFound,
}

impl RpkiStatus {
    /// IRRd's enum member names, as used in `rpki-ov-state` and GraphQL.
    pub fn name(self) -> &'static str {
        match self {
            RpkiStatus::Valid => "valid",
            RpkiStatus::Invalid => "invalid",
            RpkiStatus::NotFound => "not_found",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "valid" => Some(RpkiStatus::Valid),
            "invalid" => Some(RpkiStatus::Invalid),
            "not_found" => Some(RpkiStatus::NotFound),
            _ => None,
        }
    }

    /// IRRd's `is_visible`: invalid routes are hidden from queries by default.
    pub fn is_visible(self) -> bool {
        self != RpkiStatus::Invalid
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roa {
    pub prefix: Prefix,
    pub asn: u32,
    pub max_length: u8,
    pub trust_anchor: String,
    /// When the signing chain expires (rpki-client `expires`); `None` if the export has none or for SLURM assertions.
    pub expires: Option<i64>,
}

impl Roa {
    /// IRRd's `str(IP(prefix))`: IPy leaves out the length of a single address.
    pub fn prefix_str(&self) -> String {
        let host = if self.prefix.v6 { 128 } else { 32 };
        if self.prefix.len == host { self.prefix.addr().to_string() } else { self.prefix.to_string() }
    }

    /// Primary key of the pseudo-IRR object: `RPSLObjectFromROA.pk()`.
    pub fn pseudo_pk(&self) -> String {
        format!("{}AS{}/ML{}", self.prefix_str(), self.asn, self.max_length)
    }

    /// Text of the pseudo-IRR object: `RPSLObjectFromROA.render_rpsl_text()`.
    /// `remarks` is `rpki.pseudo_irr_remarks`, with `{asn}` and `{prefix}` placeholders.
    pub fn pseudo_text(&self, remarks: &str) -> String {
        let class = if self.prefix.v6 { "route6" } else { "route" };
        let fill = " ".repeat(16);
        let remarks = remarks.replace('\n', &format!("\n{fill}"));
        let remarks = remarks.trim().replace("{asn}", &self.asn.to_string()).replace("{prefix}", &self.prefix_str());
        let p = self.prefix_str();
        format!(
            "{:<16}{p}\ndescr:          RPKI ROA for {p} / AS{asn}\nremarks:        {remarks}\nmax-length:     {ml}\norigin:         AS{asn}\nsource:         {PSEUDO_SOURCE}  # Trust Anchor: {ta}\n",
            format!("{class}:"),
            asn = self.asn,
            ml = self.max_length,
            ta = self.trust_anchor,
        )
    }

    /// Parse a pseudo-object primary key back into prefix, origin and max length.
    pub fn from_pseudo_pk(pk: &str) -> Option<(Prefix, u32, u8)> {
        let (rest, ml) = pk.rsplit_once("/ML")?;
        let i = rest.rfind("AS")?;
        Some((Prefix::parse(&rest[..i])?, rest[i + 2..].parse().ok()?, ml.parse().ok()?))
    }
}

pub const DEFAULT_PSEUDO_IRR_REMARKS: &str = "This AS{asn} route object represents routing data retrieved\nfrom the RPKI. This route object is the result of an automated\nRPKI-to-IRR conversion process performed by IRRd.\n";

#[derive(Deserialize)]
#[serde(untagged)]
enum NumOrStr {
    Num(u64),
    Str(String),
}

impl NumOrStr {
    fn text(&self) -> String {
        match self {
            NumOrStr::Num(n) => n.to_string(),
            NumOrStr::Str(s) => s.clone(),
        }
    }
}

#[derive(Deserialize)]
struct RawRoa {
    asn: NumOrStr,
    prefix: String,
    #[serde(rename = "maxLength")]
    max_length: NumOrStr,
    ta: String,
    /// rpki-client: when the signing chain expires. StayRTR drops VRPs past it.
    #[serde(default)]
    expires: Option<i64>,
}

#[derive(Deserialize)]
struct RawExport {
    roas: Vec<RawRoa>,
    #[serde(default)]
    metadata: Option<RawMetadata>,
    /// rpki-client's validated ASPA payloads; absent from older or other exports.
    #[serde(default)]
    aspas: Vec<RawAspa>,
    /// rpki-client's BGPsec router keys; absent from other exports.
    #[serde(default)]
    bgpsec_keys: Vec<RawRouterKey>,
}

#[derive(Deserialize)]
struct RawRouterKey {
    asn: u32,
    ski: String,
    pubkey: String,
    #[serde(default)]
    ta: String,
    #[serde(default)]
    expires: Option<i64>,
}

/// A BGPsec router key (RFC 8209) from the export.
/// SLURM does not apply to these: rpki-client's SLURM BGPsec filters are out of scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouterKey {
    pub asn: u32,
    /// Subject key identifier, upper-case hex.
    pub ski: String,
    /// SubjectPublicKeyInfo, base64.
    pub pubkey: String,
    pub ta: String,
    pub expires: Option<i64>,
}

#[derive(Deserialize)]
struct RawAspa {
    customer_asid: u32,
    #[serde(default)]
    providers: Vec<u32>,
    #[serde(default)]
    expires: Option<i64>,
}

#[derive(Deserialize)]
struct RawMetadata {
    #[serde(default)]
    buildtime: Option<String>,
    #[serde(default)]
    generated: Option<i64>,
}

/// A loaded ROA export.
pub struct RoaExport {
    /// Unique by prefix, origin and max length; the first trust anchor seen is kept.
    pub roas: Vec<Roa>,
    /// When the validator built the export (`metadata.generated`, else `metadata.buildtime`), Unix seconds.
    pub built_unix: Option<i64>,
    /// VRPs left out because their `expires` had passed.
    pub expired: usize,
    /// Customer AS to providers: the union of its ASPAs, ascending, without duplicates (8210bis 5.12).
    pub aspas: std::collections::BTreeMap<u32, Vec<u32>>,
    /// ASPAs left out: expired, or without providers.
    pub aspas_skipped: usize,
    /// BGPsec router keys that had not expired, in export order.
    pub router_keys: Vec<RouterKey>,
    /// Router keys left out because their `expires` had passed.
    pub router_keys_expired: usize,
    /// Customer AS to the earliest `expires` of its ASPAs that carry one.
    pub aspa_expires: std::collections::BTreeMap<u32, i64>,
}

/// `YYYY-MM-DDTHH:MM:SSZ` (rpki-client and Routinator `buildtime`) to Unix seconds.
fn rfc3339_utc(s: &str) -> Option<i64> {
    let b = s.trim().as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| -> Option<i64> { std::str::from_utf8(&b[r]).ok()?.parse().ok() };
    let (y, m, d, hh, mm, ss) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    // Fractional seconds are allowed; the zone must be UTC.
    let rest = &s.trim()[19..];
    let zone = rest.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    if !(zone == "Z" || zone == "z" || zone == "+00:00") || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Days from civil (Howard Hinnant).
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let days = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
    Some(days * 86400 + hh * 3600 + mm * 60 + ss)
}

#[derive(Deserialize)]
struct Slurm {
    #[serde(rename = "slurmVersion")]
    version: Option<serde_json::Value>,
    #[serde(rename = "validationOutputFilters", default)]
    filters: SlurmFilters,
    #[serde(rename = "locallyAddedAssertions", default)]
    assertions: SlurmAssertions,
}

#[derive(Deserialize, Default)]
struct SlurmFilters {
    #[serde(rename = "prefixFilters", default)]
    prefix: Vec<SlurmFilter>,
}

#[derive(Deserialize)]
struct SlurmFilter {
    asn: Option<u32>,
    prefix: Option<String>,
}

#[derive(Deserialize, Default)]
struct SlurmAssertions {
    #[serde(rename = "prefixAssertions", default)]
    prefix: Vec<SlurmAssertion>,
}

#[derive(Deserialize)]
struct SlurmAssertion {
    asn: u32,
    prefix: String,
    #[serde(rename = "maxPrefixLength")]
    max_length: Option<u8>,
}

fn prefix(s: &str) -> Result<Prefix, String> {
    Prefix::parse(s).ok_or_else(|| format!("Invalid value in ROA or SLURM: invalid prefix {s}"))
}

fn within(p: &Prefix, outer: &Prefix) -> bool {
    p.v6 == outer.v6 && p.len >= outer.len && p.truncate(outer.len) == *outer
}

/// `ROADataImporter`: all ROAs from a JSON export (`{"roas": [...]}`), with an optional SLURM file applied.
/// Any bad record fails the whole load, as in IRRd: a partial ROA set would mark valid routes invalid.
pub fn load_roas(json: &[u8], slurm: Option<&[u8]>) -> Result<Vec<Roa>, String> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    load_export(json, slurm, now).map(|e| e.roas)
}

/// [`load_roas`] with the export's build time, as StayRTR reads it: VRPs whose `expires` is before
/// `now_unix` are left out, and duplicates are dropped.
pub fn load_export(json: &[u8], slurm: Option<&[u8]>, now_unix: i64) -> Result<RoaExport, String> {
    let export: RawExport = serde_json::from_slice(json).map_err(|e| format!("Unable to parse ROA input: {e}"))?;
    let built_unix = export.metadata.as_ref().and_then(|m| m.generated.or_else(|| m.buildtime.as_deref().and_then(rfc3339_utc)));
    let total = export.roas.len();
    let mut raw: Vec<(String, String, String, String, Option<i64>)> = export
        .roas
        .into_iter()
        .filter(|r| r.expires.is_none_or(|e| e >= now_unix))
        .map(|r| (r.asn.text(), r.prefix, r.max_length.text(), r.ta, r.expires))
        .collect();
    let expired = total - raw.len();
    let mut aspas: std::collections::BTreeMap<u32, Vec<u32>> = std::collections::BTreeMap::new();
    let mut aspas_skipped = 0;
    let mut aspa_expires: std::collections::BTreeMap<u32, i64> = std::collections::BTreeMap::new();
    for a in export.aspas {
        if a.providers.is_empty() || a.expires.is_some_and(|e| e < now_unix) {
            aspas_skipped += 1;
            continue;
        }
        aspas.entry(a.customer_asid).or_default().extend(a.providers);
        if let Some(e) = a.expires {
            aspa_expires.entry(a.customer_asid).and_modify(|x| *x = (*x).min(e)).or_insert(e);
        }
    }
    for p in aspas.values_mut() {
        p.sort_unstable();
        p.dedup();
        // AS0 means "no providers"; 8210bis forbids it alongside real ones.
        if p.len() > 1 && p[0] == 0 {
            p.remove(0);
        }
    }
    let (mut f_asns, mut f_prefixes, mut f_combined) = (Vec::new(), Vec::new(), Vec::new());
    if let Some(s) = slurm {
        let slurm: Slurm = serde_json::from_slice(s).map_err(|e| format!("Unable to parse SLURM input: {e}"))?;
        if slurm.version.as_ref().and_then(|v| v.as_u64()) != Some(1) {
            return Err(format!("SLURM data has invalid version: {}", slurm.version.map_or("None".into(), |v| v.to_string())));
        }
        for f in &slurm.filters.prefix {
            match (f.asn, &f.prefix) {
                (Some(a), None) => f_asns.push(a),
                (None, Some(p)) => f_prefixes.push(prefix(p)?),
                (Some(a), Some(p)) => f_combined.push((a, prefix(p)?)),
                (None, None) => {}
            }
        }
        for a in slurm.assertions.prefix {
            let p = prefix(&a.prefix)?;
            let ml = a.max_length.unwrap_or(p.len);
            raw.push((format!("AS{}", a.asn), a.prefix, ml.to_string(), SLURM_TRUST_ANCHOR.into(), None));
        }
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = std::collections::HashSet::with_capacity(raw.len());
    for (asn, p, ml, ta, expires) in raw {
        let asn = parse_asn(&asn, true).map_err(|e| format!("Invalid value in ROA or SLURM: {e}"))?;
        let p = prefix(&p)?;
        if ta != SLURM_TRUST_ANCHOR
            && (f_asns.contains(&asn)
                || f_prefixes.iter().any(|f| within(&p, f))
                || f_combined.iter().any(|(a, f)| *a == asn && within(&p, f)))
        {
            continue;
        }
        let max_length: u8 = ml.trim().parse().map_err(|_| format!("Invalid value in ROA: invalid max length {ml}"))?;
        if max_length < p.len {
            return Err(format!(
                "Invalid ROA: prefix size {} is smaller than max length {max_length} in ROA for {p} / AS{asn}",
                p.len
            ));
        }
        // Not checked by IRRd, but such a ROA can't be sent over RTR (StayRTR drops it too).
        if max_length > if p.v6 { 128 } else { 32 } {
            return Err(format!("Invalid ROA: max length {max_length} is longer than the address in ROA for {p} / AS{asn}"));
        }
        if seen.insert((p, asn, max_length)) {
            out.push(Roa { prefix: p, asn, max_length, trust_anchor: ta, expires });
        }
    }
    let keys_total = export.bgpsec_keys.len();
    let router_keys: Vec<RouterKey> = export
        .bgpsec_keys
        .into_iter()
        .filter(|k| k.expires.is_none_or(|e| e >= now_unix))
        .map(|k| RouterKey { asn: k.asn, ski: k.ski.to_uppercase(), pubkey: k.pubkey, ta: k.ta, expires: k.expires })
        .collect();
    let router_keys_expired = keys_total - router_keys.len();
    Ok(RoaExport { roas: out, built_unix, expired, aspas, aspas_skipped, router_keys, router_keys_expired, aspa_expires })
}

/// (v6, length, network) to the (origin, max-length) of each ROA there.
type RoaIndex = HashMap<(bool, u8, u128), Vec<(u32, u8)>, KeyHash>;

/// ROAs indexed for validation: per address family, the ROAs at each (length, network).
#[derive(Default)]
pub struct RoaSet {
    by_prefix: RoaIndex,
    /// Lengths that have any ROA, per family, so validation probes only those.
    lengths: [Vec<u8>; 2],
    pub count: usize,
}

impl RoaSet {
    pub fn new(roas: &[Roa]) -> Self {
        let mut s = RoaSet { count: roas.len(), ..Default::default() };
        for r in roas {
            s.by_prefix.entry((r.prefix.v6, r.prefix.len, r.prefix.net)).or_default().push((r.asn, r.max_length));
            let l = &mut s.lengths[r.prefix.v6 as usize];
            if !l.contains(&r.prefix.len) {
                l.push(r.prefix.len);
            }
        }
        for l in &mut s.lengths {
            l.sort_unstable();
        }
        s
    }

    /// `validate_route`: valid if a covering ROA has this origin (not AS0) and allows this length; invalid if
    /// covering ROAs exist but none matches; not_found without covering ROAs.
    pub fn validate(&self, p: &Prefix, asn: u32) -> RpkiStatus {
        let mut covered = false;
        for &len in &self.lengths[p.v6 as usize] {
            if len > p.len {
                break;
            }
            let Some(roas) = self.by_prefix.get(&(p.v6, len, p.truncate(len).net)) else { continue };
            covered = true;
            if roas.iter().any(|&(a, ml)| a != 0 && a == asn && p.len <= ml) {
                return RpkiStatus::Valid;
            }
        }
        if covered { RpkiStatus::Invalid } else { RpkiStatus::NotFound }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        Prefix::parse(s).unwrap()
    }

    #[test]
    fn validation_follows_irrd() {
        let roas = load_roas(
            br#"{"roas": [
                {"asn": "AS65000", "prefix": "192.0.2.0/24", "maxLength": 25, "ta": "x"},
                {"asn": 0, "prefix": "198.51.100.0/24", "maxLength": 32, "ta": "x"},
                {"asn": 65001, "prefix": "2001:db8::/32", "maxLength": "48", "ta": "x"}
            ]}"#,
            None,
        )
        .unwrap();
        let s = RoaSet::new(&roas);
        assert_eq!(s.validate(&p("192.0.2.0/24"), 65000), RpkiStatus::Valid);
        assert_eq!(s.validate(&p("192.0.2.128/25"), 65000), RpkiStatus::Valid);
        assert_eq!(s.validate(&p("192.0.2.0/26"), 65000), RpkiStatus::Invalid, "longer than max length");
        assert_eq!(s.validate(&p("192.0.2.0/24"), 65009), RpkiStatus::Invalid, "wrong origin");
        assert_eq!(s.validate(&p("192.0.0.0/16"), 65000), RpkiStatus::NotFound, "less specific is not covered");
        assert_eq!(s.validate(&p("198.51.100.0/24"), 0), RpkiStatus::Invalid, "AS0 never validates");
        assert_eq!(s.validate(&p("2001:db8:1::/48"), 65001), RpkiStatus::Valid);
        assert_eq!(s.validate(&p("2001:db8:1::/49"), 65001), RpkiStatus::Invalid);
        assert_eq!(s.validate(&p("10.0.0.0/8"), 65000), RpkiStatus::NotFound);
    }

    #[test]
    fn bad_records_fail_the_whole_load() {
        for bad in [
            r#"{"roas": [{"asn": 1, "prefix": "192.0.2.1/24", "maxLength": 24, "ta": "x"}]}"#,
            r#"{"roas": [{"asn": 1, "prefix": "192.0.2.0/24", "maxLength": 23, "ta": "x"}]}"#,
            r#"{"roas": [{"asn": 1, "prefix": "192.0.2.0/24", "maxLength": 24}]}"#,
            r#"{"roas": [{"asn": "ASX", "prefix": "192.0.2.0/24", "maxLength": 24, "ta": "x"}]}"#,
            r#"{"other": []}"#,
        ] {
            assert!(load_roas(bad.as_bytes(), None).is_err(), "{bad}");
        }
    }

    #[test]
    fn slurm_filters_and_assertions() {
        let roas = br#"{"roas": [
            {"asn": 1, "prefix": "192.0.2.0/24", "maxLength": 24, "ta": "x"},
            {"asn": 2, "prefix": "198.51.100.0/25", "maxLength": 25, "ta": "x"},
            {"asn": 3, "prefix": "203.0.113.0/24", "maxLength": 24, "ta": "x"},
            {"asn": 4, "prefix": "203.0.113.0/24", "maxLength": 24, "ta": "x"}
        ]}"#;
        let slurm = br#"{"slurmVersion": 1,
            "validationOutputFilters": {"prefixFilters": [{"asn": 1}, {"prefix": "198.51.100.0/24"}, {"asn": 3, "prefix": "203.0.113.0/24"}]},
            "locallyAddedAssertions": {"prefixAssertions": [{"asn": 1, "prefix": "192.0.2.0/24"}, {"asn": 5, "prefix": "2001:db8::/32", "maxPrefixLength": 48}]}}"#;
        let r = load_roas(roas, Some(slurm)).unwrap();
        let got: Vec<(u32, String, u8, &str)> = r.iter().map(|r| (r.asn, r.prefix.to_string(), r.max_length, r.trust_anchor.as_str())).collect();
        assert_eq!(
            got,
            vec![
                (4, "203.0.113.0/24".into(), 24, "x"),
                (1, "192.0.2.0/24".into(), 24, SLURM_TRUST_ANCHOR),
                (5, "2001:db8::/32".into(), 48, SLURM_TRUST_ANCHOR),
            ]
        );
        assert!(load_roas(roas, Some(br#"{"slurmVersion": 2}"#)).is_err());
    }

    #[test]
    fn pseudo_objects_match_irrd() {
        let r = Roa { prefix: p("1.1.1.0/24"), asn: 13335, max_length: 24, trust_anchor: "apnic".into(), expires: None };
        // As served by whois.radb.net (IRRd) on 2026-11-03.
        assert_eq!(
            r.pseudo_text(DEFAULT_PSEUDO_IRR_REMARKS),
            "route:          1.1.1.0/24\n\
             descr:          RPKI ROA for 1.1.1.0/24 / AS13335\n\
             remarks:        This AS13335 route object represents routing data retrieved\n                from the RPKI. This route object is the result of an automated\n                RPKI-to-IRR conversion process performed by IRRd.\n\
             max-length:     24\n\
             origin:         AS13335\n\
             source:         RPKI  # Trust Anchor: apnic\n"
        );
        assert_eq!(r.pseudo_pk(), "1.1.1.0/24AS13335/ML24");
        assert_eq!(Roa::from_pseudo_pk("1.1.1.0/24AS13335/ML24"), Some((p("1.1.1.0/24"), 13335, 24)));
        let host = Roa { prefix: p("192.0.2.1/32"), asn: 1, max_length: 32, trust_anchor: "x".into(), expires: None };
        assert_eq!(host.pseudo_pk(), "192.0.2.1AS1/ML32", "IPy omits /32");
        assert_eq!(Roa::from_pseudo_pk(&host.pseudo_pk()), Some((p("192.0.2.1/32"), 1, 32)));
        let v6 = Roa { prefix: p("2001:db8::/32"), asn: 1, max_length: 48, trust_anchor: "x".into(), expires: None };
        assert!(v6.pseudo_text(DEFAULT_PSEUDO_IRR_REMARKS).starts_with("route6:         2001:db8::/32\n"));
    }

    #[test]
    fn export_metadata_expiry_and_duplicates() {
        let json = br#"{"metadata": {"buildtime": "2026-11-03T11:04:08Z"}, "roas": [
            {"asn": 1, "prefix": "10.0.0.0/8", "maxLength": 8, "ta": "a", "expires": 2000},
            {"asn": 1, "prefix": "10.0.0.0/8", "maxLength": 8, "ta": "b", "expires": 2000},
            {"asn": 2, "prefix": "11.0.0.0/8", "maxLength": 8, "ta": "a", "expires": 999},
            {"asn": 3, "prefix": "12.0.0.0/8", "maxLength": 8, "ta": "a"}]}"#;
        let e = load_export(json, None, 1000).unwrap();
        assert_eq!(e.built_unix, Some(1793703848));
        assert_eq!(e.expired, 1);
        assert_eq!(e.roas.iter().map(|r| (r.asn, r.trust_anchor.as_str())).collect::<Vec<_>>(), [(1, "a"), (3, "a")], "duplicate dropped, expired left out");
        let e = load_export(br#"{"metadata": {"generated": 42, "buildtime": "2026-11-03T11:04:08Z"}, "roas": []}"#, None, 0).unwrap();
        assert_eq!(e.built_unix, Some(42), "generated wins, as in StayRTR");
        assert_eq!(load_export(br#"{"roas": []}"#, None, 0).unwrap().built_unix, None);
        assert!(load_export(br#"{"roas": [{"asn": 1, "prefix": "10.0.0.0/8", "maxLength": 33, "ta": "a"}]}"#, None, 0).is_err());
        assert_eq!(rfc3339_utc("1970-01-01T00:00:00Z"), Some(0));
        let e = load_export(br#"{"roas": [], "aspas": [
            {"customer_asid": 10, "providers": [3, 1], "expires": 5000},
            {"customer_asid": 10, "providers": [2, 3, 0]},
            {"customer_asid": 20, "providers": [0]},
            {"customer_asid": 30, "providers": [1], "expires": 10},
            {"customer_asid": 40, "providers": []}]}"#, None, 1000).unwrap();
        assert_eq!(e.aspas.into_iter().collect::<Vec<_>>(), [(10, vec![1, 2, 3]), (20, vec![0])], "union, sorted; AS0 only on its own");
        assert_eq!(e.aspas_skipped, 2);
        assert_eq!(rfc3339_utc("2000-03-01T00:00:00.5Z"), Some(951868800));
        assert_eq!(rfc3339_utc("2026-11-03T11:04:08+02:00"), None);
    }

    #[test]
    fn export_keeps_expiry_and_router_keys() {
        let json = br#"{"roas":[{"asn":65000,"prefix":"192.0.2.0/24","maxLength":24,"ta":"ripe","expires":1700000000}],
            "aspas":[{"customer_asid":65000,"expires":1700000100,"providers":[65001]},
                     {"customer_asid":65000,"expires":1700000050,"providers":[65002]},
                     {"customer_asid":65000,"providers":[65003]}],
            "bgpsec_keys":[{"asn":65000,"ski":"ab12","pubkey":"MFkw","ta":"ripe","expires":1700000200},
                           {"asn":65001,"ski":"CD","pubkey":"MFkx","ta":"ripe","expires":5},
                           {"asn":65002,"ski":"EF","pubkey":"MFky","ta":"ripe"}]}"#;
        let e = load_export(json, None, 1600000000).unwrap();
        assert_eq!(e.roas[0].expires, Some(1700000000));
        assert_eq!(e.aspa_expires[&65000], 1700000050, "earliest expiry of the customer's ASPAs");
        assert_eq!(
            e.router_keys,
            [
                RouterKey { asn: 65000, ski: "AB12".into(), pubkey: "MFkw".into(), ta: "ripe".into(), expires: Some(1700000200) },
                RouterKey { asn: 65002, ski: "EF".into(), pubkey: "MFky".into(), ta: "ripe".into(), expires: None },
            ],
            "upper-case SKI; the expired key is left out"
        );
        assert_eq!(e.router_keys_expired, 1);
        // The NTT shape: no expiry, no bgpsec_keys, no aspas.
        let e = load_export(br#"{"roas":[{"asn":1,"prefix":"10.0.0.0/8","maxLength":8,"ta":"ntt"}]}"#, None, 0).unwrap();
        assert_eq!(e.roas[0].expires, None);
        assert!(e.router_keys.is_empty() && e.aspa_expires.is_empty());
    }
}
