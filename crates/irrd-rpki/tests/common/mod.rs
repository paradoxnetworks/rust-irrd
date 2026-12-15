//! Shared helpers for the oracle tests. rpki-client 9.7 is the test oracle: it is only ever run from tests.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// The fixture cache (rpki-client's on-disk layout, see tests/data/README.md).
pub fn data_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data")
}

/// The fixture cache, unpacked from `tests/data/ripe-cache.tar.zst` (test-only use of the `tar` binary with
/// zstd, and `sha256sum`). It lives in one per-user directory under the cargo target tmp dir (`CARGO_TARGET_TMPDIR`), named by the tarball's
/// SHA-256, so it is unpacked once and reused by every test process and run; a changed tarball gets a new
/// directory. It is unpacked into a sibling and renamed into place, so a concurrent or interrupted run never
/// leaves a half-unpacked cache.
pub fn fixture_cache() -> &'static Path {
    static CACHE: OnceLock<PathBuf> = OnceLock::new();
    CACHE.get_or_init(|| {
        let tarball = data_dir().join("ripe-cache.tar.zst");
        let sum = Command::new("sha256sum").arg(&tarball).output().expect("running sha256sum");
        assert!(sum.status.success(), "sha256sum failed");
        let sum = String::from_utf8(sum.stdout).expect("utf8");
        let hash = sum.split_whitespace().next().expect("sha256sum output");
        let user = std::env::var("USER").unwrap_or_else(|_| "nouser".into());
        let base = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let dir = base.join(format!("irrd-rpki-fixture-{user}-{}", &hash[..16]));
        // Complete when the trust anchor is there. Its directory alone is not enough: a build cache can restore
        // the directories of target/tmp without their files (CI's did), and every oracle comparison then ran
        // on an empty cache.
        let complete = |dir: &Path| dir.join("ta/ripe/ripe-ncc-ta.cer").is_file();
        if complete(&dir) {
            return dir;
        }
        let part = dir.with_extension(format!("part{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&part);
        std::fs::create_dir_all(&part).expect("mkdir unpack dir");
        let st = Command::new("tar")
            .arg("--zstd")
            .arg("-xf")
            .arg(&tarball)
            .arg("-C")
            .arg(&part)
            .status()
            .expect("running tar (needs tar and zstd)");
        assert!(st.success(), "unpacking the fixture cache");
        if !complete(&dir) {
            // What is left of an earlier unpack, see above: the rename needs it gone.
            let _ = std::fs::remove_dir_all(&dir);
        }
        if std::fs::rename(&part, &dir).is_err() {
            // Another process won the race; its directory is complete.
            std::fs::remove_dir_all(&part).expect("remove unpack dir");
            assert!(complete(&dir), "fixture cache missing after rename race");
        }
        dir
    })
}

/// The fixture's capture time (POSIX seconds); the validation time every oracle comparison uses.
pub fn fixture_now() -> i64 {
    std::fs::read_to_string(data_dir().join("NOW"))
        .expect("tests/data/NOW")
        .trim()
        .parse()
        .expect("NOW is POSIX seconds")
}

/// Runs `rpki-client -n -j -P <now> -d <cache> -t <tal>... <outdir>` and returns `<outdir>/json`, or `None`
/// (with a skip notice on stderr) when the binary is not installed. `tals` is one `.tal` file or a directory
/// of them.
///
/// rpki-client drops privileges to `_rpki-client` when started as root and wants to write to its cache, so
/// the cache is copied to a scratch directory that any user may use, and the fixture itself is never touched.
pub fn rpki_client_json(cache: &Path, tals: &Path, now: i64) -> Option<Vec<u8>> {
    let tal_files: Vec<PathBuf> = if tals.is_dir() {
        let mut v: Vec<PathBuf> = std::fs::read_dir(tals)
            .expect("read tals dir")
            .map(|e| e.expect("tal entry").path())
            .filter(|p| p.extension().is_some_and(|x| x == "tal"))
            .collect();
        v.sort();
        v
    } else {
        vec![tals.to_path_buf()]
    };
    let scratch = tempfile::tempdir().expect("tempdir");
    let out = scratch.path().join("out");
    let cache_copy = scratch.path().join("cache");
    std::fs::create_dir(&out).expect("mkdir out");
    let cp = Command::new("cp").arg("-r").arg(cache).arg(&cache_copy).status().expect("cp");
    assert!(cp.success(), "copying the cache");
    for p in [scratch.path(), out.as_path(), cache_copy.as_path()] {
        let chmod = Command::new("chmod").arg("-R").arg("a+rwX").arg(p).status().expect("chmod");
        assert!(chmod.success(), "chmod");
    }
    // The TALs (and any .constraints next to them) must be readable by the unprivileged user too.
    let tal_dir = scratch.path().join("tals");
    std::fs::create_dir(&tal_dir).expect("mkdir tals");
    let tal_files: Vec<PathBuf> = tal_files
        .iter()
        .map(|t| {
            let dst = tal_dir.join(t.file_name().expect("tal file name"));
            std::fs::copy(t, &dst).expect("copy tal");
            let constraints = t.with_extension("constraints");
            if constraints.exists() {
                std::fs::copy(&constraints, dst.with_extension("constraints")).expect("copy constraints");
            }
            dst
        })
        .collect();
    let chmod = Command::new("chmod").arg("-R").arg("a+rwX").arg(&tal_dir).status().expect("chmod");
    assert!(chmod.success(), "chmod tals");
    let mut cmd = Command::new("rpki-client");
    cmd.arg("-n").arg("-j").arg("-P").arg(now.to_string()).arg("-d").arg(&cache_copy);
    for t in &tal_files {
        cmd.arg("-t").arg(t);
    }
    cmd.arg(&out);
    let result = match cmd.output() {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("SKIP: rpki-client not found in PATH; oracle test skipped");
            return None;
        }
        Err(e) => panic!("running rpki-client: {e}"),
    };
    if !result.status.success() {
        panic!("rpki-client failed ({}): {}", result.status, String::from_utf8_lossy(&result.stderr));
    }
    Some(std::fs::read(out.join("json")).expect("rpki-client wrote no json"))
}
