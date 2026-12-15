use super::*;

#[test]
fn uri_rejects_dotdot() {
    assert!(!valid_uri("rsync://h/a/../b.roa", "rsync://"));
    assert!(!valid_uri("rsync://h/a/./b.roa", "rsync://"));
    assert!(!valid_uri("rsync://h/.hidden", "rsync://"));
    assert!(!valid_uri("rsync://h/a/..", ""));
    // dots inside a name are fine
    assert!(valid_uri("rsync://h/a.b/c..d.roa", "rsync://"));
}

#[test]
fn uri_rejects_nul() {
    assert!(!valid_uri("rsync://h/a\0b.roa", "rsync://"));
    assert!(!valid_uri_bytes(b"rsync://h/a\0", ""));
    assert!(cache_path(Path::new("/c"), "rsync://h/a\0b.roa").is_none());
}

#[test]
fn uri_rejects_http_for_rsync() {
    assert!(!valid_uri("https://h/a.roa", "rsync://"));
    assert!(!valid_uri("http://h/a.roa", "rsync://"));
    assert!(valid_uri("https://h/a.roa", "https://"));
    // validate.c strncasecmp: the scheme is case-insensitive
    assert!(valid_uri("RSYNC://h/a.roa", "rsync://"));
    // the scheme alone is not enough (`s >= usz`)
    assert!(!valid_uri("rsync://", "rsync://"));
    assert!(cache_path(Path::new("/c"), "https://h/a.roa").is_none());
}

#[test]
fn uri_charset_and_length() {
    assert!(!valid_uri("rsync://h/a b", "rsync://"));
    assert!(!valid_uri("rsync://h/\u{e9}", "rsync://"));
    assert!(!valid_uri("rsync://h/a\n", "rsync://"));
    let at_limit = format!("rsync://h/{}", "a".repeat(MAX_URI_LENGTH - "rsync://h/".len()));
    assert_eq!(at_limit.len(), MAX_URI_LENGTH);
    assert!(valid_uri(&at_limit, "rsync://"));
    assert!(!valid_uri(&format!("{at_limit}a"), "rsync://"));
}

#[test]
fn filename_charset() {
    assert!(valid_filename("abc-DEF_09.roa"));
    assert!(!valid_filename("../x.roa"));
    assert!(!valid_filename("a/b.roa"));
    assert!(!valid_filename("a b.roa"));
    assert!(!valid_filename("a\0.roa"));
    assert!(!valid_filename("\u{e9}.roa"));
    // validate.c quirk, kept: these pass the charset check
    assert!(valid_filename(""));
    assert!(valid_filename(".."));
}

#[test]
fn cache_path_maps_to_host_and_path() {
    let c = Path::new("/var/cache/rpki");
    assert_eq!(
        cache_path(c, "rsync://rpki.ripe.net/repository/x/y.roa").unwrap(),
        Path::new("/var/cache/rpki/rpki.ripe.net/repository/x/y.roa")
    );
    assert_eq!(cache_path(c, "rsync://h:873/a.cer").unwrap(), Path::new("/var/cache/rpki/h:873/a.cer"));
}

#[test]
fn cache_path_stays_inside() {
    let c = Path::new("/var/cache/rpki");
    for bad in [
        "rsync://h/a/../../etc",
        "rsync://h/../etc",
        "rsync://../etc/x",
        "rsync://h/..",
        "rsync://h/./a",
        "rsync:///etc/passwd",
        "rsync://h//etc/passwd",
        "rsync://h/a//b",
        "rsync://h/a/",
        "rsync://h",
        "rsync://h/",
        "rsync://h/a\\..\\b",
        "/etc/passwd",
        "",
    ] {
        assert!(cache_path(c, bad).is_none(), "{bad}");
    }
}
