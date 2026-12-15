//! The validation walk (`validate::validate_cache`) and `validate::commit_valid`: against rpki-client 9.7 on the
//! RIPE fixture, and on hand-built repositories (`common/synth.rs`) for the cases the fixture cannot show.

mod common;
#[path = "common/synth.rs"]
mod synth;

use common::*;
use irrd_rpki::constraints::Constraints;
use irrd_rpki::validate::{commit_valid, validate_cache, validate_cache_with_fresh_trees, Error, Output, TrustAnchor};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::Instant;
use synth::{Res, Synth, Tree};

const DAY: i64 = 86_400;

/// `rpki-client -n`: the valid tree only.
fn run(cache: &Path, ta: &TrustAnchor, now: i64) -> Output {
    validate_cache(cache, std::slice::from_ref(ta), now, &AtomicBool::new(false)).expect("validation run")
}

/// The walk with the fresh trees read as a run reads them after its syncs.
fn run_fresh(cache: &Path, ta: &TrustAnchor, now: i64) -> Output {
    validate_cache_with_fresh_trees(cache, std::slice::from_ref(ta), now, &AtomicBool::new(false))
        .expect("validation run")
}

/// (prefix, maxLength, AS) of every VRP.
fn vrps(out: &Output) -> BTreeSet<(String, u8, u32)> {
    out.vrps.iter().map(|v| (format!("{}/{}", v.prefix.addr(), v.prefix.len), v.max_len, v.asn)).collect()
}

fn vrp(p: &str, asn: u32) -> (String, u8, u32) {
    let len = p.rsplit_once('/').unwrap().1.parse().unwrap();
    (p.to_string(), len, asn)
}

fn ripe() -> TrustAnchor {
    TrustAnchor::load(&data_dir().join("tals/ripe.tal")).expect("tests/data/tals/ripe.tal")
}

#[test]
fn fixture_vrp_count_matches_oracle() {
    let now = fixture_now();
    let start = Instant::now();
    let out = run(fixture_cache(), &ripe(), now);
    let took = start.elapsed();
    let s = &out.stats;
    eprintln!(
        "walk {:.2?}: {} VRPs, {} ASPAs, {} BGPsec keys; {} certificates, {} non-functional CAs, {} manifests ({} failed), \
         {} CRLs, {} ROAs, {} repositories",
        took,
        out.vrps.len(),
        out.aspas.len(),
        out.brks.len(),
        s.certificates,
        s.nonfunctional_cas,
        s.manifests,
        s.failed_manifests,
        s.crls,
        s.roas,
        s.repositories
    );
    // The oracle reads the same TAL file (tests/data/tals/ripe.tal, no .constraints beside it) as `ripe()`.
    let oracle = rpki_client_json(fixture_cache(), &data_dir().join("tals/ripe.tal"), now);
    let (roas, aspas, brks, meta) = match oracle {
        Some(json) => {
            let v: serde_json::Value = serde_json::from_slice(&json).expect("oracle JSON");
            let n = |k: &str| v[k].as_array().expect(k).len();
            (n("roas"), n("aspas"), n("bgpsec_keys"), Some(v["metadata"].clone()))
        }
        // Recorded in tests/data/README.md for when rpki-client is not installed.
        None => (399, 21, 2, None),
    };
    assert_eq!(out.vrps.len(), roas, "VRPs");
    assert_eq!(out.aspas.len(), aspas, "ASPAs");
    assert_eq!(out.brks.len(), brks, "BGPsec keys");
    if let Some(m) = meta {
        let m = |k: &str| m[k].as_u64().unwrap_or_else(|| panic!("metadata {k}"));
        assert_eq!(s.roas, m("roas"), "roas");
        assert_eq!(s.failed_roas, m("failedroas"));
        assert_eq!(s.invalid_roas, m("invalidroas"));
        assert_eq!(s.aspas, m("aspas"), "aspas");
        assert_eq!(s.bgpsec_pubkeys, m("bgpsec_pubkeys"));
        assert_eq!(s.certificates, m("certificates"), "certificates");
        assert_eq!(s.invalid_certificates, m("invalidcertificates"));
        assert_eq!(s.nonfunctional_cas, m("nonfunctionalcas"));
        assert_eq!(s.manifests, m("manifests"), "manifests");
        assert_eq!(s.failed_manifests, m("failedmanifests"));
        assert_eq!(s.crls, m("crls"), "crls");
        assert_eq!(s.repositories, m("repositories"), "repositories");
        assert_eq!(s.vrps, m("vrps"));
        assert_eq!(s.unique_vrps, m("uniquevrps"));
        assert_eq!(s.vaps, m("vaps"));
        assert_eq!(s.unique_vaps, m("uniquevaps"));
        assert_eq!(out.nonfunc_cas.len() as u64, m("nonfunctionalcas"));
    }
}

#[test]
fn hash_mismatch_rejects_manifest_and_counts() {
    // rpki-client (proc_parser_mft_check) rejects the whole manifest when one listed file's hash does not
    // match: every object of that CA is gone, not just the corrupted one.
    let now = fixture_now();
    let base = run(fixture_cache(), &ripe(), now);
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("cache");
    let cp = std::process::Command::new("cp").arg("-r").arg(fixture_cache()).arg(&cache).status().unwrap();
    assert!(cp.success());
    let ca_dir = "rpki.ripe.net/repository/DEFAULT/00/c6179a-160d-40e2-ae86-7d134980c5be/1";
    let mut roas: Vec<_> = std::fs::read_dir(cache.join(ca_dir))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "roa"))
        .collect();
    roas.sort();
    let gone: BTreeSet<_> = roas
        .iter()
        .flat_map(|p| {
            let r = irrd_rpki::roa::parse(&std::fs::read(p).unwrap()).unwrap();
            r.ips.into_iter().map(move |(pfx, ml)| (format!("{}/{}", pfx.addr(), pfx.len), ml, r.asid))
        })
        .collect();
    let mut der = std::fs::read(&roas[0]).unwrap();
    let last = der.len() - 1;
    der[last] ^= 1;
    std::fs::write(&roas[0], der).unwrap();

    let out = run(&cache, &ripe(), now);
    assert_eq!(out.stats.rejected("mft", "bad message digest"), 1);
    assert_eq!(out.stats.failed_manifests, base.stats.failed_manifests + 1);
    assert_eq!(out.stats.roas, base.stats.roas - roas.len() as u64);
    assert_eq!(out.stats.rejected.get("roa"), None, "the ROAs are never parsed");
    let left = vrps(&out);
    assert!(!gone.is_empty());
    assert!(left.is_disjoint(&gone), "VRPs of the rejected manifest's CA remain");
    assert_eq!(left.len() + gone.len(), base.vrps.len());
    assert!(out.nonfunc_cas.iter().any(|n| n.rpki_manifest.contains("00/c6179a-160d-40e2-ae86-7d134980c5be/1/")));
}

/// TA (k00) with CA `a` (k01) holding everything; `a` issues one ROA. Nothing is published yet.
fn synth_base(cache: &Path) -> (Synth, synth::Ca, synth::Ca, TrustAnchor) {
    let mut s = Synth::new(fixture_now());
    let (mut ta, tal) = s.ta(cache, 0);
    let mut a = s.ca(&mut ta, 1, "a", Res::all());
    s.roa(&mut a, "r1.roa", 65001, &["10.0.0.0/8"]);
    (s, ta, a, tal)
}

#[test]
fn synthetic_repository_validates() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut s, ta, a, tal) = synth_base(tmp.path());
    s.publish_valid(tmp.path(), &ta);
    s.publish_valid(tmp.path(), &a);
    let out = run(tmp.path(), &tal, s.now);
    assert_eq!(out.stats.rejected, Default::default());
    assert_eq!(vrps(&out), BTreeSet::from([vrp("10.0.0.0/8", 65001)]));
    let v = &out.vrps[0];
    assert_eq!(v.ta, "synth");
    // x509_find_expires: the earliest of the EE (now + 30 d), the CRLs (now + 7 d) and the CA certs.
    assert_eq!(v.expires, s.now + 7 * DAY);
    let st = &out.stats;
    assert_eq!((st.certificates, st.manifests, st.crls, st.roas, st.nonfunctional_cas), (2, 2, 2, 1, 0));
    assert_eq!(st.repositories, 2);
}

#[test]
fn expired_manifest_falls_back_to_previous() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut s, ta, mut a, tal) = synth_base(tmp.path());
    let now = s.now;
    s.publish_valid(tmp.path(), &ta);
    s.publish_valid(tmp.path(), &a);
    // The fresh tree has a newer manifest that adds r2.roa.
    s.roa(&mut a, "r2.roa", 65002, &["11.0.0.0/8"]);
    let both = BTreeSet::from([vrp("10.0.0.0/8", 65001), vrp("11.0.0.0/8", 65002)]);

    // In date: the fresh manifest is used.
    s.publish(tmp.path(), &a, Tree::Fresh, 2, now - DAY / 2, now + 7 * DAY);
    assert_eq!(vrps(&run_fresh(tmp.path(), &tal, now)), both);

    // Expired (nextUpdate in the past): rpki-client falls back to the valid tree's manifest.
    s.publish(tmp.path(), &a, Tree::Fresh, 2, now - 3 * DAY, now - DAY);
    let out = run_fresh(tmp.path(), &tal, now);
    assert_eq!(vrps(&out), BTreeSet::from([vrp("10.0.0.0/8", 65001)]));
    assert_eq!(out.stats.failed_manifests, 0);
    assert_eq!(out.stats.nonfunctional_cas, 0);
}

/// rpki-client `-n` reads only the valid tree (`repo_basedir(rp, 0)` is NULL without a sync), so a listed
/// file of a type 9.7 does not process (`.gbr`) that the valid tree lacks fails the manifest: one ENOENT, not
/// the two that let `proc_parser_mft_check` skip it. Seen on the full-size cache: rsync://ca.rg.net/rpki/RGnet-OU/
/// lists a `.gbr`, which a run keeps only in `.rrdp` (it is never visited, so never moved to the valid tree);
/// `rpki-client -n` made that CA non-functional and dropped its 12 VRPs while `validate_cache` kept them.
#[test]
fn unknown_listed_file_missing_from_valid_tree() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path();
    let (mut s, ta, mut a, tal) = synth_base(cache);
    a.files.push(("x.gbr".into(), b"not processed by rpki-client 9.7".to_vec()));
    s.publish_valid(cache, &ta);
    s.publish_valid(cache, &a);
    let r1 = BTreeSet::from([vrp("10.0.0.0/8", 65001)]);
    assert_eq!(vrps(&run(cache, &tal, s.now)), r1, "listed and present in the valid tree");

    // Only in the fresh tree.
    let (valid, fresh) = (cache.join("synth.test/repo/a"), cache.join(".rsync/synth.test/repo/a"));
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::rename(valid.join("x.gbr"), fresh.join("x.gbr")).unwrap();
    let out = run(cache, &tal, s.now);
    assert!(out.vrps.is_empty(), "rpki-client -n: the manifest fails");
    assert_eq!(out.nonfunc_cas.len(), 1);
    assert_eq!(out.nonfunc_cas[0].ca_repository, a.dir_uri());
    assert_eq!(vrps(&run_fresh(cache, &tal, s.now)), r1, "after a sync the fresh tree has it");

    // In neither tree: skipped silently only when both trees were looked at.
    std::fs::remove_file(fresh.join("x.gbr")).unwrap();
    assert!(run(cache, &tal, s.now).vrps.is_empty());
    assert_eq!(vrps(&run_fresh(cache, &tal, s.now)), r1);
}

#[test]
fn revoked_ee_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut s, ta, mut a, tal) = synth_base(tmp.path());
    let serial = s.roa(&mut a, "r2.roa", 65002, &["11.0.0.0/8"]);
    a.revoked.push(serial);
    s.publish_valid(tmp.path(), &ta);
    s.publish_valid(tmp.path(), &a);
    let out = run(tmp.path(), &tal, s.now);
    assert_eq!(vrps(&out), BTreeSet::from([vrp("10.0.0.0/8", 65001)]));
    assert_eq!(out.stats.rejected("roa", "certificate revoked"), 1);
    assert_eq!((out.stats.roas, out.stats.failed_roas), (2, 1));
}

#[test]
fn reused_key_and_looping_publication_point_as_rpki_client() {
    // rpki-client does not compare a CA's SKI with its ancestors' (R16): TA (k00) -> a (k01) -> b (k02) -> c
    // (k01) is an ordinary hierarchy. d (k01 again) publishes at a's own directory, so its manifest is a's:
    // "file already visited" ends that branch, and d stays a non-functional CA. MAX_CERT_DEPTH bounds the
    // rest.
    let tmp = tempfile::tempdir().unwrap();
    let (mut s, ta, mut a, tal) = synth_base(tmp.path());
    let mut b = s.ca(&mut a, 2, "b", Res::Inherit);
    s.roa(&mut b, "rb.roa", 65002, &["10.1.0.0/16"]);
    let mut c = s.ca(&mut b, 1, "c", Res::Inherit);
    s.roa(&mut c, "rc.roa", 65003, &["10.2.0.0/16"]);
    let d = s.ca(&mut b, 1, "a", Res::Inherit);
    assert_eq!(d.mft_uri(), a.mft_uri());
    for ca in [&ta, &a, &b, &c] {
        s.publish_valid(tmp.path(), ca);
    }
    let out = run(tmp.path(), &tal, s.now);
    assert_eq!(out.stats.rejected, Default::default());
    assert_eq!(
        vrps(&out),
        BTreeSet::from([vrp("10.0.0.0/8", 65001), vrp("10.1.0.0/16", 65002), vrp("10.2.0.0/16", 65003)])
    );
    assert_eq!((out.stats.certificates, out.stats.manifests), (5, 4));
    assert_eq!(out.nonfunc_cas.len(), 1);
    assert_eq!(out.nonfunc_cas[0].location, "synth.test/repo/b/a.cer");
}

#[test]
fn wrong_purpose_cert_rejected() {
    // proc_parser_cert: only CA and BGPsec router certificates may be listed; a self-signed (TA) one is not.
    let tmp = tempfile::tempdir().unwrap();
    let (mut s, ta, mut a, tal) = synth_base(tmp.path());
    let rogue = s.self_signed(&a, 5, "rogue.cer");
    a.files.push(("rogue.cer".into(), rogue));
    s.publish_valid(tmp.path(), &ta);
    s.publish_valid(tmp.path(), &a);
    let out = run(tmp.path(), &tal, s.now);
    assert_eq!(out.stats.rejected("cer", "certificate purpose not allowed in a manifest"), 1);
    assert_eq!(out.stats.invalid_certificates, 1);
    assert_eq!(vrps(&out), BTreeSet::from([vrp("10.0.0.0/8", 65001)]));
}

#[test]
fn roa_prefix_outside_ee_is_invalid() {
    // The EE certificate holds 10.0.0.0/8, the ROA claims 11.0.0.0/8: valid object, invalid ROA (RFC 9582).
    let tmp = tempfile::tempdir().unwrap();
    let (mut s, ta, mut a, tal) = synth_base(tmp.path());
    let (_, der) = s.roa_der(&a, &a.dir_uri(), "bad.roa", 65009, &["11.0.0.0/8"], &["10.0.0.0/8"]);
    a.files.push(("bad.roa".into(), der));
    s.publish_valid(tmp.path(), &ta);
    s.publish_valid(tmp.path(), &a);
    let out = run(tmp.path(), &tal, s.now);
    assert_eq!((out.stats.roas, out.stats.failed_roas, out.stats.invalid_roas), (2, 0, 1));
    assert_eq!(out.stats.rejected("roa", "RFC 9582: uncovered IP"), 1);
    assert_eq!(vrps(&out), BTreeSet::from([vrp("10.0.0.0/8", 65001)]));
}

#[test]
fn constraints_reject_ee_and_router_cert() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut s, ta, mut a, mut tal) = synth_base(tmp.path());
    s.roa(&mut a, "r2.roa", 65002, &["192.0.2.0/24"]);
    s.router(&mut a, "router1.cer", 65010);
    s.router(&mut a, "router2.cer", 65020);
    s.publish_valid(tmp.path(), &ta);
    s.publish_valid(tmp.path(), &a);

    let out = run(tmp.path(), &tal, s.now);
    assert_eq!(out.stats.rejected, Default::default());
    assert_eq!(out.vrps.len(), 2);
    assert_eq!(out.brks.iter().map(|b| b.asid).collect::<Vec<_>>(), [65010, 65020]);

    tal.constraints = Some(Constraints::parse("deny 192.0.2.0/24\ndeny 65010\n").unwrap());
    let out = run(tmp.path(), &tal, s.now);
    assert_eq!(out.stats.rejected("roa", "violates trust anchor constraints"), 1);
    assert_eq!(out.stats.rejected("cer", "violates trust anchor constraints"), 1);
    assert_eq!(vrps(&out), BTreeSet::from([vrp("10.0.0.0/8", 65001)]));
    assert_eq!(out.brks.iter().map(|b| b.asid).collect::<Vec<_>>(), [65020]);
}

#[test]
fn revoked_ca_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut s, ta, mut a, tal) = synth_base(tmp.path());
    let mut b = s.ca(&mut a, 2, "b", Res::Inherit);
    s.roa(&mut b, "rb.roa", 65002, &["10.1.0.0/16"]);
    a.revoked.push(b.serial);
    for ca in [&ta, &a, &b] {
        s.publish_valid(tmp.path(), ca);
    }
    let out = run(tmp.path(), &tal, s.now);
    assert_eq!(out.stats.rejected("cer", "certificate revoked"), 1);
    assert_eq!(vrps(&out), BTreeSet::from([vrp("10.0.0.0/8", 65001)]));
    assert_eq!(out.stats.manifests, 2, "b's manifest is never looked at");
}

#[test]
fn ee_of_another_ca_on_manifest_rejected() {
    // A ROA signed under b (its EE's AKI is b's SKI) but listed on a's manifest, at a's location.
    let tmp = tempfile::tempdir().unwrap();
    let (mut s, ta, mut a, tal) = synth_base(tmp.path());
    let b = s.ca(&mut a, 2, "b", Res::Inherit);
    let (_, der) = s.roa_der(&b, &a.dir_uri(), "stray.roa", 65002, &["10.1.0.0/16"], &["10.1.0.0/16"]);
    a.files.push(("stray.roa".into(), der));
    for ca in [&ta, &a, &b] {
        s.publish_valid(tmp.path(), ca);
    }
    let out = run(tmp.path(), &tal, s.now);
    assert_eq!(out.stats.rejected("roa", "AKI doesn't match Manifest AKI"), 1);
    assert_eq!(vrps(&out), BTreeSet::from([vrp("10.0.0.0/8", 65001)]));
}

#[test]
fn too_many_tals() {
    let tmp = tempfile::tempdir().unwrap();
    let (_, _, _, tal) = synth_base(tmp.path());
    let tals = vec![tal; 9];
    let r = validate_cache(tmp.path(), &tals, fixture_now(), &AtomicBool::new(false));
    assert!(matches!(r, Err(Error::TooManyTals(9))), "{r:?}");
    assert!(validate_cache(tmp.path(), &tals[..8], fixture_now(), &AtomicBool::new(false)).is_ok());
}

#[test]
fn name_constraints_exclude_child() {
    // a's nameConstraints exclude the directoryName CN=b: libcrypto (check_name_constraints) refuses b,
    // while a's own EE certificates (CN=ee<n>) and c (CN=c) pass.
    let tmp = tempfile::tempdir().unwrap();
    let mut s = Synth::new(fixture_now());
    let (mut ta, tal) = s.ta(tmp.path(), 0);
    let mut a = s.ca_with(&mut ta, 1, "a", Res::all(), synth::HOST, vec![synth::name_constraints_excluding("b")]);
    s.roa(&mut a, "r1.roa", 65001, &["10.0.0.0/8"]);
    let mut b = s.ca(&mut a, 2, "b", Res::Inherit);
    s.roa(&mut b, "rb.roa", 65002, &["10.1.0.0/16"]);
    let mut c = s.ca(&mut a, 3, "c", Res::Inherit);
    s.roa(&mut c, "rc.roa", 65003, &["10.2.0.0/16"]);
    for ca in [&ta, &a, &b, &c] {
        s.publish_valid(tmp.path(), ca);
    }
    let out = run(tmp.path(), &tal, s.now);
    assert_eq!(out.stats.rejected("cer", "excluded subtree violation"), 1);
    assert_eq!(out.stats.rejected.values().flat_map(|m| m.values()).sum::<u64>(), 1);
    assert_eq!(vrps(&out), BTreeSet::from([vrp("10.0.0.0/8", 65001), vrp("10.2.0.0/16", 65003)]));
}

#[test]
fn repository_host_ta_refused() {
    // rsync://ta/... would map onto <cache>/ta/..., the trust anchors' directory.
    let tmp = tempfile::tempdir().unwrap();
    let mut s = Synth::new(fixture_now());
    let (mut ta, tal) = s.ta(tmp.path(), 0);
    let mut a = s.ca_with(&mut ta, 1, "synth", Res::all(), "ta", vec![]);
    s.roa(&mut a, "r1.roa", 65001, &["10.0.0.0/8"]);
    s.publish_valid(tmp.path(), &ta);
    s.publish(tmp.path(), &a, Tree::Fresh, 1, s.now - DAY, s.now + 7 * DAY);
    let out = run(tmp.path(), &tal, s.now);
    assert_eq!(out.stats.rejected("repo", "repository host \"ta\" is reserved for trust anchors"), 1);
    assert!(out.vrps.is_empty());
    let ta_cer = std::fs::read(tmp.path().join("ta/synth/ta.cer")).unwrap();
    commit_valid(tmp.path(), &out).unwrap();
    assert_eq!(std::fs::read(tmp.path().join("ta/synth/ta.cer")).unwrap(), ta_cer);
    assert!(!tmp.path().join("ta/repo").exists());
}

#[cfg(unix)]
#[test]
fn symlinked_directory_in_cache_refused() {
    // A symlink anywhere below the cache root (here the host directory), not only as the last component.
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("cache");
    let (mut s, ta, a, tal) = synth_base(&cache);
    s.publish_valid(&cache, &ta);
    s.publish_valid(&cache, &a);
    assert_eq!(vrps(&run(&cache, &tal, s.now)).len(), 1);
    std::fs::rename(cache.join("synth.test"), tmp.path().join("elsewhere")).unwrap();
    std::os::unix::fs::symlink(tmp.path().join("elsewhere"), cache.join("synth.test")).unwrap();
    let out = run(&cache, &tal, s.now);
    assert!(out.vrps.is_empty());
    assert_eq!(out.stats.rejected("mft", "symlink in cache path"), 1);
}

#[test]
fn depth_limit() {
    // MAX_CERT_DEPTH (12): the TA is depth 0, ca1..ca11 are in the tree, ca12 is not.
    let tmp = tempfile::tempdir().unwrap();
    let mut s = Synth::new(fixture_now());
    let (ta, tal) = s.ta(tmp.path(), 0);
    let mut chain = vec![ta];
    for i in 1..=12 {
        let parent = chain.last_mut().unwrap();
        let res = if i == 1 { Res::all() } else { Res::Inherit };
        let mut ca = s.ca(parent, i, &format!("ca{i}"), res);
        s.roa(&mut ca, "r.roa", 65000 + i as u32, &[["10.11.0.0/16", "10.12.0.0/16"][i % 2]]);
        chain.push(ca);
    }
    for ca in &chain {
        s.publish_valid(tmp.path(), ca);
    }
    let out = run(tmp.path(), &tal, s.now);
    assert_eq!(out.stats.rejected("cer", "maximum certificate chain depth exhausted"), 1);
    let got = vrps(&out);
    assert!(got.contains(&vrp("10.12.0.0/16", 65011)), "ca11's ROA is valid");
    assert!(!got.contains(&vrp("10.11.0.0/16", 65012)), "ca12's ROA is not");
    assert_eq!(got.len(), 11);
    // As in rpki-client, ca12 itself counts as a valid certificate, but its manifest cannot be validated.
    assert_eq!(out.stats.rejected("mft", "RFC 6487: unknown cert"), 1);
    assert_eq!(out.nonfunc_cas.len(), 1);
}

#[test]
fn cancel_stops() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut s, ta, a, tal) = synth_base(tmp.path());
    s.publish_valid(tmp.path(), &ta);
    s.publish_valid(tmp.path(), &a);
    let r = validate_cache(tmp.path(), &[tal], s.now, &AtomicBool::new(true));
    assert!(matches!(r, Err(Error::Cancelled)), "{r:?}");
}

#[test]
fn commit_moves_fresh_files_and_removes_unlisted() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path();
    let (mut s, ta, mut a, tal) = synth_base(cache);
    let now = s.now;
    s.publish_valid(cache, &ta);
    s.publish_valid(cache, &a);
    std::fs::write(cache.join("synth.test/repo/a/stray.roa"), b"not listed").unwrap();
    s.roa(&mut a, "r2.roa", 65002, &["11.0.0.0/8"]);
    s.publish(cache, &a, Tree::Fresh, 2, now - DAY / 2, now + 7 * DAY);
    std::fs::write(cache.join(".rsync/synth.test/repo/a/junk.roa"), b"not listed either").unwrap();
    let fresh_mft = std::fs::read(cache.join(".rsync/synth.test/repo/a/ca.mft")).unwrap();

    // Like rpki-client -n, validate_cache does not look at the fresh tree.
    assert_eq!(vrps(&run(cache, &tal, now)), BTreeSet::from([vrp("10.0.0.0/8", 65001)]));
    let out = run_fresh(cache, &tal, now);
    let want = BTreeSet::from([vrp("10.0.0.0/8", 65001), vrp("11.0.0.0/8", 65002)]);
    assert_eq!(vrps(&out), want);
    // The walk itself wrote nothing.
    assert!(cache.join(".rsync/synth.test/repo/a/r2.roa").exists());
    assert!(!cache.join("synth.test/repo/a/r2.roa").exists());

    let st = commit_valid(cache, &out).unwrap();
    let valid = cache.join("synth.test/repo/a");
    assert_eq!(std::fs::read(valid.join("ca.mft")).unwrap(), fresh_mft);
    assert!(valid.join("r2.roa").exists());
    assert!(!valid.join("stray.roa").exists(), "unlisted file removed from the valid tree");
    assert!(!cache.join(".rsync/synth.test").exists(), "fresh tree emptied and pruned");
    assert!(cache.join(".rsync").is_dir(), ".rsync itself stays");
    assert!(cache.join("ta/synth/ta.cer").exists());
    // ca.mft, ca.crl, r1.roa (found in the fresh tree first) and r2.roa moved; stray and junk removed.
    assert_eq!(st.new_files, 4, "{st:?}");
    assert_eq!((st.del_files, st.del_extra_files), (1, 1), "{st:?}");

    // The committed valid tree alone gives the same result.
    assert_eq!(vrps(&run(cache, &tal, now)), want);
}
