//! The UI is embedded at compile time. Without a frontend build, embed a page saying how to make one,
//! so that a backend-only `cargo build` works.
fn main() {
    commit();
    let dist = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/dist");
    println!("cargo:rerun-if-changed={}", dist.display());
    if !dist.join("index.html").exists() {
        std::fs::create_dir_all(&dist).expect("creating web/dist");
        std::fs::write(
            dist.join("index.html"),
            "<!doctype html><title>rust-irrd</title><p>This binary was built without the dashboard. \
             Run <code>npm ci &amp;&amp; npm run build</code> in <code>web/</code> and rebuild.</p>",
        )
        .expect("writing placeholder UI");
    }
}

/// The commit being built, for the dashboard: `IRRD_COMMIT`, seven characters, or empty when it can't be
/// known (a build from a source archive, or in the Docker image, which has no `.git`). CI says which commit
/// it checked out in GITHUB_SHA; elsewhere git is asked.
fn commit() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    // Appended to by every commit, checkout and reset.
    println!("cargo:rerun-if-changed={}", root.join(".git/logs/HEAD").display());
    let from_git = || {
        let out = std::process::Command::new("git").args(["rev-parse", "HEAD"]).current_dir(&root).output().ok()?;
        out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let sha = std::env::var("GITHUB_SHA").ok().or_else(from_git).filter(|s| s.len() >= 7 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    println!("cargo:rustc-env=IRRD_COMMIT={}", sha.map(|s| s[..7].to_string()).unwrap_or_default());
}
