mod common;

use common::*;

/// The reduced fixture, validated by rpki-client at the capture time, yields ROAs.
#[test]
fn oracle_finds_roas_in_fixture() {
    let data = data_dir();
    let Some(json) = rpki_client_json(fixture_cache(), &data.join("tals/ripe.tal"), fixture_now()) else {
        return;
    };
    let v: serde_json::Value = serde_json::from_slice(&json).expect("oracle output is JSON");
    let roas = v["roas"].as_array().expect("roas array");
    assert!(!roas.is_empty(), "rpki-client found no ROAs in the fixture");
}
