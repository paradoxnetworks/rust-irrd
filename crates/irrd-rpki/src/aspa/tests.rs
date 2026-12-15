use super::*;
use crate::cms::tests::{enc, rebuilt};

const ASA: &[u8] = include_bytes!("../../tests/data/objects/lir-ca.asa");

const IP_EXT: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 7];
const AS_EXT: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 1, 8];

fn int(v: u64) -> Vec<u8> {
    let b = v.to_be_bytes();
    let i = b.iter().position(|&x| x != 0).unwrap_or(7);
    let mut c = b[i..].to_vec();
    if c[0] & 0x80 != 0 {
        c.insert(0, 0);
    }
    enc(0x02, &c)
}

fn econtent(version: Option<u64>, customer: u64, providers: &[u64]) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = vec![];
    if let Some(v) = version {
        parts.push(enc(0xa0, &int(v)));
    }
    parts.push(int(customer));
    parts.push(enc(0x30, &providers.iter().flat_map(|&p| int(p)).collect::<Vec<u8>>()));
    enc(0x30, &parts.concat())
}

fn obj(ec: &[u8]) -> Vec<u8> {
    rebuilt(ASA, Some(ec), &[])
}

fn err(ec: &[u8]) -> String {
    parse(&obj(ec)).expect_err("expected an error").to_string()
}

#[test]
fn aspa_fixture() {
    // `rpki-client -f lir-ca.asa`: customer 15562, providers 2914 3257 51088 206238
    let a = parse(ASA).unwrap();
    assert_eq!(a.customer, 15562);
    assert_eq!(a.providers, vec![2914, 3257, 51088, 206238]);
    assert!(a.valid);
}

#[test]
fn aspa_baseline_builds() {
    let a = parse(&obj(&econtent(Some(1), 15562, &[2914, 3257]))).unwrap();
    assert_eq!(a.providers, vec![2914, 3257]);
}

#[test]
fn aspa_customer_in_providers_rejected() {
    let e = err(&econtent(Some(1), 15562, &[2914, 15562, 51088]));
    assert!(e.contains("CustomerASID can't also be Provider"), "{e}");
}

#[test]
fn aspa_provider_order_rules() {
    assert!(err(&econtent(Some(1), 1, &[300, 200])).contains("invalid ProviderASSet order"));
    assert!(err(&econtent(Some(1), 1, &[200, 200])).contains("duplicate ProviderAS"));
    // sorted and unique is fine, including the largest AS number
    let a = parse(&obj(&econtent(Some(1), 1, &[2, 4294967295]))).unwrap();
    assert_eq!(a.providers, vec![2, 4294967295]);
}

#[test]
fn aspa_provider_count_rules() {
    assert!(err(&econtent(Some(1), 1, &[])).contains("at least one entry"));
    // MAX_ASPA_PROVIDERS = 10000: `providersz >= 10000` is an error
    let many: Vec<u64> = (2..2 + MAX_ASPA_PROVIDERS as u64).collect();
    assert!(err(&econtent(Some(1), 1, &many)).contains("too many providers"));
    let ok: Vec<u64> = (2..2 + MAX_ASPA_PROVIDERS as u64 - 1).collect();
    assert_eq!(parse(&obj(&econtent(Some(1), 1, &ok))).unwrap().providers.len(), MAX_ASPA_PROVIDERS - 1);
}

#[test]
fn aspa_as_number_rules() {
    assert!(err(&econtent(Some(1), 4294967296, &[2])).contains("CustomerASID"));
    assert!(err(&econtent(Some(1), 1, &[4294967296])).contains("ProviderAS"));
}

#[test]
fn aspa_version_rules() {
    // ASPA requires an explicit version 1
    assert!(err(&econtent(None, 1, &[2])).contains("unexpected version 0"));
    assert!(err(&econtent(Some(0), 1, &[2])).contains("incorrect encoding for version 0"));
    assert!(err(&econtent(Some(2), 1, &[2])).contains("unexpected version"));
}

#[test]
fn aspa_econtent_structure() {
    let mut t = econtent(Some(1), 1, &[2]);
    t.push(0);
    assert!(err(&t).contains("trailing garbage"));
    assert!(err(&[0x30, 0x00]).contains("customerASID"));
}

#[test]
fn aspa_ee_rules() {
    // superfluous IP resources
    let ip = enc(0x30, &enc(0x30, &[enc(0x04, &[0, 1]), enc(0x30, &enc(0x03, &[0, 10]))].concat()));
    let e = parse(&rebuilt(ASA, None, &[(IP_EXT, Some(ip))])).unwrap_err().to_string();
    assert!(e.contains("superfluous IP Resources"), "{e}");
    // inherited AS resources
    let inherit = enc(0x30, &enc(0xa0, &[0x05, 0x00]));
    let e = parse(&rebuilt(ASA, None, &[(AS_EXT, Some(inherit))])).unwrap_err().to_string();
    assert!(e.contains("inherit elements not allowed"), "{e}");
}

#[test]
fn aspa_uncovered_customer_is_flagged_not_rejected() {
    // rpki-client keeps the object with `valid = 0` (valid_aspa): the EE does not hold AS 7
    let a = parse(&obj(&econtent(Some(1), 7, &[2914]))).unwrap();
    assert!(!a.valid);
    assert_eq!(a.customer, 7);
}

#[test]
fn aspa_wrong_content_type_rejected() {
    let roa = include_bytes!("../../tests/data/objects/lir-ca.roa");
    assert!(parse(roa).is_err());
}
