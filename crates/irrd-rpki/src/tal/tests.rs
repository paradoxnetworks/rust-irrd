use super::*;
use std::path::Path;

const KEY: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0URYSGqUz2myBsOzeW1j
Q6NsxNvlLMyhWknvnl8NiBCs/T/S2XuNKQNZ+wBZxIgPPV2pFBFeQAvoH/WK83Hw
A26V2siwm/MY2nKZ+Olw+wlpzlZ1p3Ipj2eNcKrmit8BwBC8xImzuCGaV0jkRB0G
Z0hoH6Ml03umLprRsn6v0xOP0+l6Qc1ZHMFVFb385IQ7FQQTcVIxrdeMsoyJq9eM
kE6DoclHhF/NlSllXubASQ9KUWqJ0+Ot3QCXr4LXECMfkpkVR2TZT+v5v658bHVs
6ZxRD1b6Uk1uQKAyHUbn/tXvP8lrjAibGzVsXDT2L0x4Edx+QdixPgOji3gBMyL2
VwIDAQAB
";

fn tal(uris: &str) -> String {
    format!("{}\n\n{KEY}", uris.trim_end_matches('\n'))
}

fn err(file: &str, text: &str) -> String {
    parse(file, text.as_bytes()).expect_err("expected an error").to_string()
}

const TWO: &str = "rsync://rpki.ripe.net/ta/ripe-ncc-ta.cer\nhttps://rpki.ripe.net/ta/ripe-ncc-ta.cer\n";

#[test]
fn tal_parses_all_five_shipped() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/tals");
    let mut names = vec![];
    for n in ["afrinic", "apnic", "arin", "lacnic", "ripe"] {
        let data = std::fs::read(dir.join(format!("{n}.tal"))).unwrap();
        let t = parse(&format!("{n}.tal"), &data).unwrap();
        assert_eq!(t.name, n);
        assert!(!t.uris.is_empty(), "{n}");
        assert!(t.uris.iter().all(|u| u.ends_with(".cer")), "{n}");
        // sorted, so https:// comes before rsync://
        let mut sorted = t.uris.clone();
        sorted.sort();
        assert_eq!(t.uris, sorted, "{n}");
        assert_eq!(t.spki[0], 0x30, "{n}");
        names.push(t.name);
    }
    assert_eq!(names.len(), 5);
}

#[test]
fn tal_ripe_fixture() {
    let t = parse("/etc/tals/ripe.tal", include_bytes!("../../tests/data/tals/ripe.tal")).unwrap();
    assert_eq!(t.name, "ripe");
    assert_eq!(
        t.uris,
        ["https://rpki.ripe.net/ta/ripe-ncc-ta.cer", "rsync://rpki.ripe.net/ta/ripe-ncc-ta.cer"]
    );
    assert_eq!(t.spki, crate::b64::decode(KEY.as_bytes()).unwrap());
}

#[test]
fn tal_uris_sorted_like_rpki_client() {
    // tal.c: qsort with strcmp, "so https:// is preferred"
    let t = parse("x.tal", tal(TWO).as_bytes()).unwrap();
    assert_eq!(t.uris[0], "https://rpki.ripe.net/ta/ripe-ncc-ta.cer");
}

#[test]
fn tal_name_is_file_stem() {
    assert_eq!(parse("/a/b/ripe.tal", tal(TWO).as_bytes()).unwrap().name, "ripe");
    assert_eq!(parse("ripe.TAL", tal(TWO).as_bytes()).unwrap().name, "ripe");
    // ".tal" alone is not stripped (dlen > 4)
    assert_eq!(parse(".tal", tal(TWO).as_bytes()).unwrap().name, ".tal");
    assert_eq!(parse("ripe", tal(TWO).as_bytes()).unwrap().name, "ripe");
}

#[test]
fn tal_comments_and_crlf() {
    let text = format!("# a comment\n# another\n{}", tal(TWO)).replace('\n', "\r\n");
    let t = parse("x.tal", text.as_bytes()).unwrap();
    assert_eq!(t.uris.len(), 2);
    // a comment is only allowed before the first URI
    let text = format!("https://h/ta.cer\n# late\n\n{KEY}");
    assert!(err("x.tal", &text).contains("invalid URI") || err("x.tal", &text).contains("unsupported"), "{}", err("x.tal", &text));
}

#[test]
fn tal_uri_rules() {
    assert!(err("x.tal", &tal("http://h/ta.cer")).contains("unsupported URL schema"));
    assert!(err("x.tal", &tal("ftp://h/ta.cer")).contains("unsupported URL schema"));
    assert!(err("x.tal", &tal("rsync://h/ta.crl")).contains("not a certificate URL"));
    assert!(parse("x.tal", tal("rsync://h/ta.CER").as_bytes()).is_ok());
    assert!(err("x.tal", &tal("rsync://h/a b.cer")).contains("invalid URI"));
    assert!(err("x.tal", &tal("rsync://h/../ta.cer")).contains("invalid URI"));
    assert!(err("x.tal", &tal("rsync://h/\u{e9}.cer")).contains("invalid URI"));
    assert!(err("x.tal", &tal("rsync://h/a.cer\nrsync://h/b.cer")).contains("different file name"));
    assert!(parse("x.tal", tal("rsync://h/a.cer\nhttps://g/x/a.cer").as_bytes()).is_ok());
    // no URIs
    assert!(err("x.tal", &format!("\n{KEY}")).contains("no URIs"));
    assert!(err("x.tal", "").contains("no URIs"));
    // a URI longer than MAX_URI_LENGTH
    let long = format!("rsync://h/{}.cer", "a".repeat(3000));
    assert!(err("x.tal", &tal(&long)).contains("invalid URI"));
}

#[test]
fn tal_key_rules() {
    // missing blank line: the key lines are read as URIs
    assert!(parse("x.tal", format!("{TWO}{KEY}").as_bytes()).is_err());
    // bad base64
    assert!(err("x.tal", &format!("{TWO}\n!!!!\n")).contains("bad public key"));
    // not a key
    assert!(err("x.tal", &format!("{TWO}\nAAAA\n")).contains("failed public key parse"));
    // empty key
    assert!(err("x.tal", &format!("{TWO}\n")).contains("bad public key") || err("x.tal", &format!("{TWO}\n")).contains("failed public key parse"));
    // truncated key
    let cut = &KEY[..KEY.len() - 20];
    assert!(parse("x.tal", format!("{TWO}\n{cut}").as_bytes()).is_err());
}
