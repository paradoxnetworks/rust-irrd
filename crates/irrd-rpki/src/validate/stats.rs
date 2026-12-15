//! Run statistics: the counters rpki-client 9.7 prints in its JSON `metadata` (`extern.h` `struct stats`,
//! `struct repotalstats`; `output-json.c` `outputheader_json`), summed over repositories and TALs as `main.c`
//! `sum_stats` does, plus the rejection counts this crate adds.

use std::collections::BTreeMap;

/// Counters of one validation run. Plain data: tests read it directly. [`Stats::reject`] also logs and
/// updates the process-wide `irrd_rpki_rejected_total` metric.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// TALs given to the run (`stats.tals`, JSON `tals`).
    pub tals: u64,
    /// The TAL files as named by the caller (JSON `talfiles`).
    pub talfiles: Vec<String>,
    /// Repositories looked up, trust anchor "repositories" included (`repo.c` `repo_alloc`, JSON `repositories`).
    pub repositories: u64,
    /// Certificate files processed, BGPsec router certificates excluded (JSON `certificates`).
    pub certificates: u64,
    /// Certificates that failed (JSON `invalidcertificates`).
    pub invalid_certificates: u64,
    /// CAs without a usable manifest at the end of the run (JSON `nonfunctionalcas`).
    pub nonfunctional_cas: u64,
    /// Manifest entities processed (JSON `manifests`).
    pub manifests: u64,
    /// Manifest entities without a usable manifest (JSON `failedmanifests`).
    pub failed_manifests: u64,
    /// Manifests whose number is not the cached one plus one (`mfts_gap`).
    pub manifest_seqnum_gaps: u64,
    /// CRLs loaded together with a manifest (JSON `crls`).
    pub crls: u64,
    /// ROA files processed (JSON `roas`).
    pub roas: u64,
    /// ROAs that failed (JSON `failedroas`).
    pub failed_roas: u64,
    /// ROAs that validated but list a prefix outside the EE certificate (JSON `invalidroas`); dropped.
    pub invalid_roas: u64,
    /// ASPA files processed (JSON `aspas`).
    pub aspas: u64,
    /// ASPAs that failed (JSON `failedaspas`).
    pub failed_aspas: u64,
    /// ASPAs whose customer AS is outside the EE certificate (JSON `invalidaspas`); dropped.
    pub invalid_aspas: u64,
    /// BGPsec router certificates that validated (JSON `bgpsec_pubkeys`).
    pub bgpsec_pubkeys: u64,
    /// Trust anchor key files seen (JSON `taks`). Their contents are not validated (see `skipped`).
    pub taks: u64,
    /// VRPs before de-duplication (JSON `vrps`).
    pub vrps: u64,
    /// Unique VRPs (JSON `uniquevrps`).
    pub unique_vrps: u64,
    /// Validated ASPA payloads before merging (JSON `vaps`).
    pub vaps: u64,
    /// Unique customer ASes (JSON `uniquevaps`).
    pub unique_vaps: u64,
    /// Provider entries added while merging (`vaps_pas`).
    pub vap_providers: u64,
    /// Customer ASes dropped for having too many providers (`vaps_overflowed`).
    pub vaps_overflowed: u64,
    /// Manifest entries of a type rpki-client does not process (`file_type` is `None`): they are hash-checked
    /// when present, never parsed.
    pub mft_unknown_files: u64,
    /// Listed objects that rpki-client 9.7 does not validate in a normal run, by type: `spl` (only with
    /// `-x`) and `tak` (no TAK parser in this crate; rpki-client's TAK result is not used for output either).
    pub skipped: BTreeMap<&'static str, u64>,
    /// TALs whose trust anchor certificate failed: unavailable, or present but invalid. A TAL listed here
    /// contributes nothing to the output, as in rpki-client.
    pub failed_tas: Vec<String>,
    /// The TALs of `failed_tas` whose trust anchor certificate was unavailable both live and cached (no file
    /// in either tree). A fetching run fails on any of these (`fetch::Error::TrustAnchors`).
    pub unavailable_tas: Vec<String>,
    /// Rejections by object type (`cer`, `mft`, `crl`, `roa`, `aspa`, `ta`, `repo`) and reason.
    pub rejected: BTreeMap<&'static str, BTreeMap<String, u64>>,
}

impl Stats {
    /// Record a rejected object, CA or repository: log at warn and count it, here and in
    /// `irrd_rpki_rejected_total{type,reason}`. `reason` must come from a fixed set of strings (it becomes a
    /// metric label), never from repository data; `uri` is the object's path or URI.
    pub fn reject(&mut self, kind: &'static str, uri: &str, reason: &str) {
        tracing::warn!(kind, uri, reason, "RPKI object rejected");
        irrd_metrics::RPKI_REJECTED.with_label_values(&[kind, reason]).inc();
        *self.rejected.entry(kind).or_default().entry(reason.to_string()).or_default() += 1;
    }

    /// How often `reason` was recorded for `kind`.
    pub fn rejected(&self, kind: &str, reason: &str) -> u64 {
        self.rejected.get(kind).and_then(|m| m.get(reason)).copied().unwrap_or(0)
    }

    pub(crate) fn skip(&mut self, kind: &'static str, uri: &str, why: &str) {
        tracing::warn!(kind, uri, why, "RPKI object not validated");
        *self.skipped.entry(kind).or_default() += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_counts_and_updates_metric() {
        let before = irrd_metrics::RPKI_REJECTED.with_label_values(&["roa", "stats unit test"]).get();
        let mut s = Stats::default();
        s.reject("roa", "h/x.roa", "stats unit test");
        s.reject("roa", "h/y.roa", "stats unit test");
        assert_eq!(s.rejected("roa", "stats unit test"), 2);
        assert_eq!(s.rejected["roa"]["stats unit test"], 2);
        assert_eq!(s.rejected("mft", "stats unit test"), 0);
        let after = irrd_metrics::RPKI_REJECTED.with_label_values(&["roa", "stats unit test"]).get();
        assert_eq!(after - before, 2);
    }
}
