//! Applying a run to the cache: rpki-client 9.7 `repo.c` `repo_move_valid` (every visited file of a fresh
//! tree is renamed into the valid tree) and `repo_cleanup` / `repo_cleanup_entry` (files no run visited are
//! removed, empty directories pruned).
//!
//! Deliberate divergences from rpki-client, both fail closed: nothing is moved into, or removed from, the
//! trust anchors' directory `ta/` except a trust anchor from `.ta/` (a repository host named `ta` would
//! otherwise map onto it; the walk refuses such repositories too), and a path with a symlink in any
//! component is not moved (the walk never reads through one; the cleanup removes them).
//!
//! `repo_cleanup_rrdp` (files an RRDP delta withdrew) runs between the two, from the withdrawals the run's
//! RRDP syncs reported ([`Output`]'s `withdrawn`). Not ported: the RRDP mtime adjustment of
//! `repo_move_valid` (the walk keeps no per-file times).

use super::{lstat, Lstat, Output, RepoDirs, Withdrawn};
use crate::uri::cache_path;
use std::collections::BTreeMap;
use std::io;
use std::path::Path;

/// What [`commit_valid`] did (`struct repostats`; JSON `cachedir_*`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommitStats {
    /// Files renamed from a fresh tree into the valid tree (`new_files`).
    pub new_files: u64,
    /// Unused files removed from the valid tree or a stale RRDP directory (`del_files`).
    pub del_files: u64,
    /// Empty directories removed (`del_dirs`).
    pub del_dirs: u64,
    /// Unused files kept in, or moved back into, an RRDP directory (`extra_files`).
    pub extra_files: u64,
    /// Unused files removed from `.rsync` / `.ta`, and symlinks (`del_extra_files`).
    pub del_extra_files: u64,
    /// Withdrawn URIs inside their repository's scope that are not valid cache paths, left alone.
    pub invalid_withdrawn: u64,
}

/// Move what `out`'s walk used from the fresh trees into the valid tree and remove what it did not use, as
/// rpki-client does at the end of a run. Each move is one `rename`, so the valid tree never holds a partial
/// file. Errors on single files are logged and skipped, as there; only an unreadable cache root fails, and
/// it is checked before anything is moved.
///
/// Hazards: the cleanup deletes every file `out`'s walk did not visit as valid, so
/// - passing [`super::validate_cache`]'s output (a walk of the valid tree only: every `RepoDirs` has
///   `rrdp: None`) makes the cleanup delete every `.rrdp/<hash>` mirror and its RRDP state, so the next
///   run takes full snapshots (rpki-client `-n` does the same; the oracle runs on a copy);
/// - the repositories of a TAL whose trust anchor failed (`Stats::failed_tas`) were never visited, so their
///   valid trees are deleted. For a trust anchor that is present but invalid this is rpki-client's behaviour
///   (that TAL contributes nothing, and its cached objects go). For one unavailable both live and cached
///   (`Stats::unavailable_tas`) it would empty that TAL's whole cache after an outage: never call this after
///   such a run (`fetch::run` fails it instead);
/// - stray files at the cache root and below it (anything not part of rpki-client's layout) are deleted,
///   except the cache marker [`crate::fetch::CACHE_MARKER`] at the root (`fetch::run` refuses a non-empty
///   directory without it);
/// - `out` must be the result of a successful fetching run (or of [`super::validate_cache`]) on this same
///   `cache`, with no fetch running into it: another run's `Output`, or one from another cache, deletes
///   files this cache still needs.
pub fn commit_valid(cache: &Path, out: &Output) -> io::Result<CommitStats> {
    let mut st = CommitStats::default();
    match std::fs::symlink_metadata(cache) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(st),
        Err(e) => return Err(e),
        Ok(_) => {}
    }
    let mut tree = out.visited.clone();
    move_valid(cache, &mut tree, &mut st);
    cleanup_rrdp(cache, &tree, &out.withdrawn, &mut st);
    let mut c = Cleanup { cache, tree: &tree, repos: &out.repos, st: &mut st };
    c.dir("", 0, Kind::Base, None)?;
    Ok(st)
}

/// The trust anchors' directory in the valid tree.
const TA_DIR: &str = "ta";

/// The valid-tree path of a fresh-tree path: `.rsync/X` is `X`, `.ta/X` is `ta/X`, `.rrdp/<hash>/X` is `X`.
/// `None` for a repository file that would land in `ta/`.
fn valid_path(file: &str) -> Option<String> {
    if let Some(r) = file.strip_prefix(".ta/") {
        return Some(format!("{TA_DIR}/{r}"));
    }
    let r = match file.strip_prefix(".rsync/") {
        Some(r) => r,
        None => file.strip_prefix(".rrdp/")?.split_once('/')?.1,
    };
    (r.split('/').next() != Some(TA_DIR)).then(|| r.to_string())
}

fn mkparent(cache: &Path, rel: &str) -> io::Result<()> {
    match rel.rsplit_once('/') {
        Some((dir, _)) => std::fs::create_dir_all(cache.join(dir)),
        None => Ok(()),
    }
}

/// `repo.c` `repo_move_valid`.
fn move_valid(cache: &Path, tree: &mut BTreeMap<String, u8>, st: &mut CommitStats) {
    let temp: Vec<String> = tree
        .keys()
        .filter(|f| f.starts_with(".rsync/") || f.starts_with(".rrdp/") || f.starts_with(".ta/"))
        .cloned()
        .collect();
    for file in temp {
        let Some(dest) = valid_path(&file) else {
            tracing::warn!(file = %file, "RPKI: repository file not moved into the trust anchor directory");
            continue;
        };
        let src_ok = matches!(lstat(cache, &file), Ok(Lstat::Found(m)) if m.is_file());
        let dest_ok = matches!(lstat(cache, &dest), Ok(Lstat::NoEnt | Lstat::Found(_)));
        if !(src_ok && dest_ok) {
            tracing::warn!(from = %file, to = %dest, "RPKI: not moved: symlink or unexpected file type in path");
            continue;
        }
        if let Err(e) = mkparent(cache, &dest) {
            tracing::warn!(file = %dest, error = %e, "RPKI: cannot create directory in the valid tree");
            continue;
        }
        let mask = tree.remove(&file).expect("listed above");
        match tree.get(&dest) {
            // A conflicting path that was not valid is dropped.
            Some(0) | None => {
                tree.insert(dest.clone(), mask);
            }
            Some(_) => {
                if mask != 0 {
                    tracing::warn!(file = %dest, "RPKI: file already present in validated cache");
                }
                continue;
            }
        }
        match std::fs::rename(cache.join(&file), cache.join(&dest)) {
            Ok(()) => st.new_files += 1,
            Err(e) => tracing::warn!(from = %file, to = %dest, error = %e, "RPKI: rename into the valid tree failed"),
        }
    }
}

/// Whether `uri` lies within the repository `repouri` (a CA's `caRepository`, with or without a trailing
/// slash): equal to it, or below it at a path-component boundary.
///
/// rpki-client's `rrdp_uri_valid` uses a plain `strncmp` prefix, so `rsync://h/m` also admits
/// `rsync://h/m2/x`. This is a deliberate, stricter divergence: the check gates deletion from the valid
/// tree, and a hostile RRDP server sharing a host with another module could otherwise withdraw that
/// module's validated files. Honest repositories withdraw only files below their own directory, so they
/// are unaffected.
fn in_repository(uri: &str, repouri: &str) -> bool {
    match uri.strip_prefix(repouri) {
        Some(rest) => rest.is_empty() || repouri.ends_with('/') || rest.starts_with('/'),
        None => false,
    }
}

/// `repo.c` `repo_cleanup_rrdp`: the files the run's RRDP syncs withdrew go from the RRDP tree and, unless
/// the run used them, from the valid tree. A withdrawn URI outside the repositories its RRDP repository
/// serves is ignored ("external URI"). A symlink is never followed: such a path is left alone.
fn cleanup_rrdp(cache: &Path, tree: &BTreeMap<String, u8>, withdrawn: &[Withdrawn], st: &mut CommitStats) {
    let unlink = |rel: &str, st: &mut CommitStats| match lstat(cache, rel) {
        Ok(Lstat::Found(m)) if m.is_file() => match std::fs::remove_file(cache.join(rel)) {
            Ok(()) => st.del_files += 1,
            Err(e) => tracing::warn!(file = %rel, error = %e, "RPKI: unlink failed"),
        },
        Ok(Lstat::NoEnt) => {}
        Err(e) if e.kind() == io::ErrorKind::NotADirectory => {}
        _ => tracing::warn!(file = %rel, "RPKI: not removed: symlink or unexpected file type in path"),
    };
    for w in withdrawn {
        for uri in &w.uris {
            if !w.repouris.iter().any(|r| in_repository(uri, r)) {
                tracing::warn!(uri = %uri, rrdp = %w.rrdp, "RPKI: RRDP withdrew an external URI");
                continue;
            }
            if cache_path(cache, uri).is_none() {
                tracing::warn!(uri = %uri, rrdp = %w.rrdp, "RPKI: RRDP withdrew a URI that is not a valid cache path");
                st.invalid_withdrawn += 1;
                continue;
            }
            // `rrdp_filename`: the URI without its scheme (`valid_uri` checked it is rsync://). The RRDP
            // sync refuses the host `ta`; never touch the trust anchors' directory anyway.
            let Some(rel) = uri.get("rsync://".len()..) else { continue };
            if rel.split('/').next().is_some_and(|h| h.eq_ignore_ascii_case(TA_DIR)) {
                continue;
            }
            unlink(&format!("{}/{rel}", w.rrdp), st);
            if tree.contains_key(rel) {
                tracing::warn!(file = %rel, "RPKI: referenced file supposed to be deleted");
            } else {
                unlink(rel, st);
            }
        }
    }
}

/// `repo.c` `fts_state.type`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Base,
    Rsync,
    Ta,
    Rrdp,
}

struct Cleanup<'a> {
    cache: &'a Path,
    tree: &'a BTreeMap<String, u8>,
    repos: &'a [RepoDirs],
    st: &'a mut CommitStats,
}

impl Cleanup<'_> {
    /// `repo_bypath`.
    fn by_valid(&self, path: &str) -> Option<usize> {
        self.repos.iter().position(|r| r.valid == path)
    }

    /// `repo_cleanup_entry` over one directory; returns how many entries below it are kept (`fts_number`).
    fn dir(&mut self, rel: &str, level: usize, kind: Kind, rp: Option<usize>) -> io::Result<u64> {
        let entries = match std::fs::read_dir(self.cache.join(rel)) {
            Ok(e) => e,
            Err(e) if level == 0 => return Err(e),
            Err(e) => {
                tracing::warn!(dir = rel, error = %e, "RPKI: cannot read cache directory");
                return Ok(1);
            }
        };
        let mut kept = 0;
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    tracing::warn!(dir = rel, error = %e, "RPKI: cannot read cache directory");
                    kept += 1;
                    continue;
                }
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
            let lvl = level + 1;
            let Ok(ft) = entry.file_type() else {
                kept += 1;
                continue;
            };
            if ft.is_symlink() {
                tracing::warn!(file = %path, "RPKI: symlink in cache removed");
                if std::fs::remove_file(self.cache.join(&path)).is_ok() {
                    self.st.del_extra_files += 1;
                }
                continue;
            }
            if ft.is_dir() && lvl == 1 && name == TA_DIR {
                // Never cleaned (see the module comment).
                kept += 1;
                continue;
            }
            if ft.is_dir() {
                let (k, r) = match lvl {
                    1 => (
                        match name.as_str() {
                            ".rsync" => Kind::Rsync,
                            ".ta" => Kind::Ta,
                            ".rrdp" => Kind::Rrdp,
                            _ => Kind::Base,
                        },
                        None,
                    ),
                    2 => (
                        kind,
                        match kind {
                            Kind::Base => self.by_valid(&path),
                            Kind::Ta => self.by_valid(&path[1..]),
                            Kind::Rrdp => self.repos.iter().position(|r| r.rrdp.as_deref() == Some(path.as_str())),
                            Kind::Rsync => rp,
                        },
                    ),
                    3 if kind == Kind::Rsync => (kind, self.by_valid(&path[".rsync/".len()..])),
                    _ => (kind, rp),
                };
                let n = self.dir(&path, lvl, k, r)?;
                // .rsync, .rrdp and .ta themselves stay.
                if lvl == 1 && k != Kind::Base {
                    continue;
                }
                kept += n;
                if n == 0 {
                    match std::fs::remove_dir(self.cache.join(&path)) {
                        Ok(()) => self.st.del_dirs += 1,
                        Err(e) => tracing::warn!(dir = %path, error = %e, "RPKI: rmdir failed"),
                    }
                }
                continue;
            }
            kept += self.file(&path, &name, lvl, kind, rp);
        }
        Ok(kept)
    }

    /// The FTS_NSOK case of `repo_cleanup_entry`; returns 1 if the file stays where it is.
    fn file(&mut self, path: &str, name: &str, level: usize, kind: Kind, rp: Option<usize>) -> u64 {
        if self.tree.contains_key(path) {
            return 1;
        }
        // Ours, not rpki-client's: the file that marks the directory as the cache.
        if level == 1 && name == crate::fetch::CACHE_MARKER {
            return 1;
        }
        if kind == Kind::Rrdp && rp.is_some() {
            // The RRDP mirror keeps every file (and its .state); they are only "superfluous".
            if !(level == 3 && name == ".state") {
                self.st.extra_files += 1;
            }
            return 1;
        }
        // An unused valid-tree file of a repository synced over RRDP goes back into the RRDP directory,
        // unless that holds a newer copy.
        if let Some(rr) = rp.filter(|&r| self.repos[r].rrdp_done).and_then(|r| self.repos[r].rrdp.as_deref()) {
            let dest = format!("{rr}/{path}");
            // Every component of both paths, as in move_valid: a symlink is never followed.
            let src_ok = matches!(lstat(self.cache, path), Ok(Lstat::Found(m)) if m.is_file());
            let newer = match lstat(self.cache, &dest) {
                Ok(Lstat::Found(m)) => m.is_file(),
                Ok(Lstat::NoEnt) => false,
                Ok(Lstat::Symlink) | Err(_) => {
                    // Not moved; the unused file is removed below instead.
                    tracing::warn!(file = %path, to = %dest, "RPKI: not moved: symlink or unexpected type in path");
                    true
                }
            };
            if src_ok && !newer {
                if mkparent(self.cache, &dest).is_ok() {
                    match std::fs::rename(self.cache.join(path), self.cache.join(&dest)) {
                        Ok(()) => self.st.extra_files += 1,
                        Err(e) => tracing::warn!(file = %path, error = %e, "RPKI: rename into RRDP directory failed"),
                    }
                }
                return 0;
            }
        }
        match std::fs::remove_file(self.cache.join(path)) {
            Err(e) => tracing::warn!(file = %path, error = %e, "RPKI: unlink failed"),
            Ok(()) if matches!(kind, Kind::Rsync | Kind::Ta) => self.st.del_extra_files += 1,
            Ok(()) => self.st.del_files += 1,
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_paths() {
        assert_eq!(valid_path(".rsync/h/m/x.roa").as_deref(), Some("h/m/x.roa"));
        assert_eq!(valid_path(".ta/ripe/ta.cer").as_deref(), Some("ta/ripe/ta.cer"));
        assert_eq!(valid_path(".rrdp/ABCD/h/m/x.roa").as_deref(), Some("h/m/x.roa"));
        assert_eq!(valid_path(".rrdp/ABCD").as_deref(), None);
        assert_eq!(valid_path(".rsync/ta/m/x.cer"), None);
        assert_eq!(valid_path(".rrdp/ABCD/ta/m/x.cer"), None);
        assert_eq!(valid_path(".rsync/tab/m/x.cer").as_deref(), Some("tab/m/x.cer"));
    }

    #[test]
    fn in_repository_table() {
        for (uri, repouri, want) in [
            // empty repository URI: admits nothing but the empty URI
            ("rsync://h/m/x.roa", "", false),
            ("", "", true),
            // a host-only repository, with and without the slash
            ("rsync://h/x.roa", "rsync://h/", true),
            ("rsync://h/x.roa", "rsync://h", true),
            ("rsync://hx/y.roa", "rsync://h", false),
            ("rsync://h", "rsync://h", true),
            // a module, with and without the slash
            ("rsync://h/m/x.roa", "rsync://h/m", true),
            ("rsync://h/m/x.roa", "rsync://h/m/", true),
            ("rsync://h/m/d/x.roa", "rsync://h/m", true),
            // sibling sharing the prefix
            ("rsync://h/m2/x.roa", "rsync://h/m", false),
            ("rsync://h/m2/x.roa", "rsync://h/m/", false),
            // exact equality
            ("rsync://h/m", "rsync://h/m", true),
            ("rsync://h/m/", "rsync://h/m/", true),
            ("rsync://h/m/", "rsync://h/m", true),
            // a URI shorter than the repository's
            ("rsync://h/m", "rsync://h/m/", false),
            ("rsync://h/", "rsync://h/m", false),
            ("rsync://h", "rsync://h/m", false),
            // another host
            ("rsync://g/m/x.roa", "rsync://h/m", false),
        ] {
            assert_eq!(in_repository(uri, repouri), want, "{uri:?} in {repouri:?}");
        }
    }

    fn output(visited: &[&str]) -> Output {
        Output { visited: visited.iter().map(|f| (f.to_string(), 1)).collect(), ..Default::default() }
    }

    fn put(cache: &Path, rel: &str) {
        mkparent(cache, rel).unwrap();
        std::fs::write(cache.join(rel), rel).unwrap();
    }

    #[test]
    fn ta_directory_untouched_but_for_trust_anchors() {
        let tmp = tempfile::tempdir().unwrap();
        let c = tmp.path();
        for f in [".ta/synth/ta.cer", ".rsync/ta/synth/evil.cer", "ta/synth/old.cer", "ta/other/x.cer"] {
            put(c, f);
        }
        commit_valid(c, &output(&[".ta/synth/ta.cer", ".rsync/ta/synth/evil.cer"])).unwrap();
        assert_eq!(std::fs::read(c.join("ta/synth/ta.cer")).unwrap(), b".ta/synth/ta.cer");
        assert!(!c.join("ta/synth/evil.cer").exists(), "repository file moved into ta/");
        assert!(c.join("ta/synth/old.cer").exists() && c.join("ta/other/x.cer").exists(), "ta/ cleaned");
    }

    #[test]
    fn rrdp_staging_and_old_are_not_repositories() {
        // The RRDP sync's `<hash>.staging` / `<hash>.old` sit beside `<hash>`: they never match the
        // repository's `.rrdp/<hash>`, so they are removed as stale, and the repository's files are kept.
        let tmp = tempfile::tempdir().unwrap();
        let c = tmp.path();
        for f in [".rrdp/H/h/m/x.roa", ".rrdp/H/.state", ".rrdp/H.staging/h/m/x.roa", ".rrdp/H.old/h/m/y.roa"] {
            put(c, f);
        }
        let mut out = output(&[]);
        out.repos = vec![RepoDirs {
            valid: "h/m".into(),
            temp: Some(".rrdp/H/h/m".into()),
            rrdp: Some(".rrdp/H".into()),
            rrdp_done: true,
        }];
        let st = commit_valid(c, &out).unwrap();
        assert!(c.join(".rrdp/H/h/m/x.roa").exists() && c.join(".rrdp/H/.state").exists());
        assert!(!c.join(".rrdp/H.staging").exists() && !c.join(".rrdp/H.old").exists());
        assert_eq!((st.extra_files, st.del_files), (1, 2), "{st:?}");
    }

    /// `repo_cleanup_rrdp`: a withdrawn file goes from the RRDP tree, and from the valid tree unless the run
    /// used it; a URI outside the repositories of its RRDP repository is left alone. Without it, the unused
    /// withdrawn valid-tree file would go back into the RRDP tree like any unused file of the repository.
    #[test]
    fn rrdp_withdrawals_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let c = tmp.path();
        for f in [
            ".rrdp/H/h/m/gone.roa",
            "h/m/only-valid.roa",
            ".rrdp/H/h/m/both.roa",
            "h/m/both.roa",
            ".rrdp/H/h/m/used.roa",
            "h/m/used-valid.roa",
            ".rrdp/H/x/n/external.roa",
            ".rrdp/H/h/m/kept.roa",
        ] {
            put(c, f);
        }
        let mut out = output(&[".rrdp/H/h/m/used.roa", "h/m/used-valid.roa"]);
        let rd = RepoDirs { valid: "h/m".into(), temp: Some(".rrdp/H/h/m".into()), rrdp: Some(".rrdp/H".into()), rrdp_done: true };
        out.repos = vec![rd];
        out.withdrawn = vec![Withdrawn {
            rrdp: ".rrdp/H".into(),
            repouris: vec!["rsync://h/m".into()],
            uris: ["gone", "only-valid", "both", "used", "used-valid", "never-there"]
                .iter()
                .map(|f| format!("rsync://h/m/{f}.roa"))
                .chain(["rsync://x/n/external.roa".to_string(), "rsync://ta/m/x.cer".to_string()])
                .collect(),
        }];
        let st = commit_valid(c, &out).unwrap();
        for f in [".rrdp/H/h/m/gone.roa", "h/m/only-valid.roa", ".rrdp/H/h/m/both.roa", "h/m/both.roa"] {
            assert!(!c.join(f).exists(), "{f} withdrawn but kept");
        }
        // used this run: moved into the valid tree and kept there
        assert!(c.join("h/m/used.roa").exists() && c.join("h/m/used-valid.roa").exists());
        assert!(!c.join(".rrdp/H/h/m/used.roa").exists());
        // not withdrawn: an unused file of the RRDP mirror stays
        assert!(c.join(".rrdp/H/h/m/kept.roa").exists());
        // outside `h/m`: not this RRDP repository's to withdraw
        assert!(c.join(".rrdp/H/x/n/external.roa").exists());
        assert_eq!(st.new_files, 1, "{st:?}");
        // gone (RRDP), only-valid, both (twice)
        assert_eq!(st.del_files, 4, "{st:?}");
    }

    /// The scope of a withdrawal is a path-component prefix of the repository URI, with or without its
    /// trailing slash: a sibling module sharing the prefix is not the repository's to withdraw.
    #[test]
    fn rrdp_withdrawal_scope_is_path_component() {
        for repouri in ["rsync://h/m", "rsync://h/m/"] {
            let tmp = tempfile::tempdir().unwrap();
            let c = tmp.path();
            for f in [".rrdp/H/h/m2/x.roa", "h/m2/x.roa", ".rrdp/H/h/m/x.roa", "h/m/x.roa", "h/m/y.roa"] {
                put(c, f);
            }
            // the sibling's file was used by this run, so only a withdrawal could remove it
            let mut out = output(&["h/m2/x.roa", ".rrdp/H/h/m2/x.roa"]);
            out.repos = vec![RepoDirs {
                valid: "h/m".into(),
                temp: Some(".rrdp/H/h/m".into()),
                rrdp: Some(".rrdp/H".into()),
                rrdp_done: true,
            }];
            out.withdrawn = vec![Withdrawn {
                rrdp: ".rrdp/H".into(),
                repouris: vec![repouri.into()],
                // the last two are not valid URIs (`/.`): counted, nothing touched
                uris: ["rsync://h/m2/x.roa", "rsync://h/m/x.roa", "rsync://h/m/../m2/y.roa", "rsync://h/m/.y.roa"]
                    .map(String::from)
                    .into_iter()
                    .collect(),
            }];
            let st = commit_valid(c, &out).unwrap();
            assert!(c.join("h/m2/x.roa").exists() && c.join(".rrdp/H/h/m2/x.roa").exists(), "{repouri}: sibling module");
            assert!(!c.join("h/m/x.roa").exists() && !c.join(".rrdp/H/h/m/x.roa").exists(), "{repouri}: own file");
            assert_eq!(st.invalid_withdrawn, 2, "{repouri}: {st:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn no_return_move_through_rrdp_symlink() {
        // An unused valid-tree file of an RRDP repository would go back to .rrdp/<hash>/<path>; a symlinked
        // directory there must not carry it out of the cache.
        let tmp = tempfile::tempdir().unwrap();
        let (c, outside) = (tmp.path().join("cache"), tmp.path().join("outside"));
        std::fs::create_dir_all(outside.join("m")).unwrap();
        put(&c, "h/m/x.roa");
        std::fs::create_dir_all(c.join(".rrdp/H")).unwrap();
        std::os::unix::fs::symlink(&outside, c.join(".rrdp/H/h")).unwrap();
        let mut out = output(&[]);
        out.repos = vec![RepoDirs {
            valid: "h/m".into(),
            temp: Some(".rrdp/H/h/m".into()),
            rrdp: Some(".rrdp/H".into()),
            rrdp_done: true,
        }];
        // Clean the valid tree alone: walking .rrdp first would remove the symlink before it matters.
        let mut st = CommitStats::default();
        let tree = BTreeMap::new();
        let mut cl = Cleanup { cache: &c, tree: &tree, repos: &out.repos, st: &mut st };
        cl.dir("h", 1, Kind::Base, None).unwrap();
        assert!(!outside.join("m/x.roa").exists(), "moved out of the cache through the symlink");
        assert!(!c.join("h/m/x.roa").exists(), "unused file stays in the valid tree");
        assert_eq!((st.extra_files, st.del_files), (0, 1), "{st:?}");
    }

    #[cfg(unix)]
    #[test]
    fn no_move_through_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let (c, outside) = (tmp.path().join("cache"), tmp.path().join("outside"));
        std::fs::create_dir_all(&outside).unwrap();
        put(&c, ".rsync/h/m/x.roa");
        put(&c, ".rsync/g/m/y.roa");
        std::os::unix::fs::symlink(&outside, c.join("h")).unwrap();
        std::fs::create_dir_all(outside.join("m")).unwrap();
        std::fs::write(outside.join("m/z.roa"), b"outside").unwrap();
        std::os::unix::fs::symlink(outside.join("m"), c.join(".rsync/g/m2")).unwrap();
        let st = commit_valid(&c, &output(&[".rsync/h/m/x.roa", ".rsync/g/m2/z.roa"])).unwrap();
        assert!(!outside.join("m/x.roa").exists(), "moved through the symlinked valid-tree directory");
        assert_eq!(st.new_files, 0);
        assert!(!c.join("h").exists() && !c.join(".rsync/g/m2").exists(), "symlinks removed by the cleanup");
        assert!(!c.join("g/m2/z.roa").exists(), "moved in from outside through a symlinked fresh-tree directory");
        assert_eq!(std::fs::read_dir(outside.join("m")).unwrap().count(), 1);
    }
}
