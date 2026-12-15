use super::*;
use irrd_query::{Limits, SourceInfo};
use irrd_storage::{rocks::RocksConfig, Store};
use serde_json::json;

const OBJS: &[&str] = &[
    "route: 192.0.2.0/24\ndescr: first\ndescr: second\norigin: AS65000\nmnt-by: MNT-A\nmember-of: RS-X\nsource: T\n",
    "route: 192.0.2.0/25\norigin: AS4200000000\nmnt-by: MNT-A\nsource: T\n",
    "route6: 2001:db8::/32\norigin: AS65000\nmnt-by: MNT-A\nsource: T\n",
    "aut-num: AS65000\nas-name: EX\nadmin-c: P1\ntech-c: R1\nmnt-by: MNT-A\nsource: T\n",
    "as-set: AS-TEST\nmembers: AS65000, AS-SUB\nmnt-by: MNT-A\nsource: T\n",
    "as-set: AS-SUB\nmembers: AS4200000000\nsource: T\n",
    "mntner: MNT-A\nauth: BCRYPT-PW $2a$secrethash\nadmin-c: P1\nmnt-by: MNT-A\nsource: T\n",
    "person: Pat Example\nnic-hdl: P1\nmnt-by: MNT-A\nsource: T\n",
    "role: Ops\nnic-hdl: R1\nmnt-by: MNT-A\nsource: T\n",
    "inetnum: 192.0.2.0 - 192.0.2.255\nnetname: X\nsource: T\n",
];

fn schema() -> (tempfile::TempDir, Schema) {
    let d = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open_rocks(d.path(), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap());
    let mut w = store.begin_import("T", 4096).unwrap();
    for t in OBJS {
        w.add(t, &parse_object(t, None).unwrap()).unwrap();
    }
    w.finish(|st| st.serial = Some(77)).unwrap();
    let e = Arc::new(Engine::new(store, vec![SourceInfo { name: "T".into(), nrtm_configured: true, ..Default::default() }], Limits::default(), 8));
    let s = build_schema(e, &GraphqlLimits::default()).unwrap();
    (d, s)
}

async fn q(s: &Schema, query: &str) -> serde_json::Value {
    let r = s.execute(query).await;
    assert!(r.errors.is_empty(), "{query}: {:?}", r.errors);
    r.data.into_json().unwrap()
}

async fn err(s: &Schema, query: &str) -> String {
    let r = s.execute(query).await;
    assert!(!r.errors.is_empty(), "{query} should fail");
    r.errors[0].message.clone()
}

#[tokio::test]
async fn rpsl_objects_by_pk_with_fields() {
    let (_d, s) = schema();
    let v = q(&s, r#"{ rpslObjects(rpslPk: ["192.0.2.0/24AS65000"]) { rpslPk objectClass source mntBy objectText
        ... on RPSLRoute { prefix prefixLength asn ipFirst ipLast descr origin memberOf rpkiStatus routePreferenceStatus } } }"#).await;
    let o = &v["rpslObjects"][0];
    assert_eq!(o["rpslPk"], "192.0.2.0/24AS65000");
    assert_eq!(o["objectClass"], "route");
    assert_eq!(o["prefix"], "192.0.2.0/24");
    assert_eq!(o["prefixLength"], 24);
    assert_eq!(o["asn"], 65000);
    assert_eq!(o["ipLast"], "192.0.2.255");
    assert_eq!(o["descr"], json!(["first", "second"]));
    assert_eq!(o["origin"], "AS65000");
    assert_eq!(o["memberOf"], json!(["RS-X"]));
    assert_eq!(o["rpkiStatus"], "not_found");
    assert_eq!(o["routePreferenceStatus"], "visible");
}

#[tokio::test]
async fn full_unsigned_asn_range() {
    let (_d, s) = schema();
    let v = q(&s, r#"{ asnPrefixes(asns: [4200000000, 65000], ipVersion: 4) { asn prefixes } }"#).await;
    assert_eq!(v["asnPrefixes"][0], json!({"asn": 4200000000u64, "prefixes": ["192.0.2.0/25"]}));
    assert_eq!(v["asnPrefixes"][1]["prefixes"], json!(["192.0.2.0/24"]));
    let v = q(&s, r#"{ rpslObjects(asn: [4200000000]) { rpslPk ... on RPSLRoute { asn } } }"#).await;
    assert_eq!(v["rpslObjects"][0]["asn"], 4200000000u64);
    let v = q(&s, r#"{ rpslObjects(asn: ["AS65000"], objectClass: ["aut-num"]) { rpslPk } }"#).await;
    assert_eq!(v["rpslObjects"], json!([{"rpslPk": "AS65000"}]));
    assert!(err(&s, r#"{ asnPrefixes(asns: [5000000000]) { asn } }"#).await.contains("Invalid AS"));
    assert!(err(&s, r#"{ asnPrefixes(asns: [1], ipVersion: 5) { asn } }"#).await.contains("IP version"));
}

#[tokio::test]
async fn filters_combine_with_and() {
    let (_d, s) = schema();
    let pks = |v: &serde_json::Value| {
        let mut p: Vec<String> = v["rpslObjects"].as_array().unwrap().iter().map(|o| o["rpslPk"].as_str().unwrap().to_string()).collect();
        p.sort();
        p
    };
    let v = q(&s, r#"{ rpslObjects(mntBy: ["mnt-a"], objectClass: ["route", "route6"]) { rpslPk } }"#).await;
    assert_eq!(pks(&v), ["192.0.2.0/24AS65000", "192.0.2.0/25AS4200000000", "2001:DB8::/32AS65000"]);
    let v = q(&s, r#"{ rpslObjects(mntBy: ["MNT-A"], origin: ["AS65000"], memberOf: ["RS-X"]) { rpslPk } }"#).await;
    assert_eq!(pks(&v), ["192.0.2.0/24AS65000"]);
    let v = q(&s, r#"{ rpslObjects(ipExact: "192.0.2.0/24") { rpslPk } }"#).await;
    assert_eq!(pks(&v), ["192.0.2.0 - 192.0.2.255", "192.0.2.0/24AS65000"]);
    let v = q(&s, r#"{ rpslObjects(ipMoreSpecific: "192.0.2.0/24", objectClass: ["route"]) { rpslPk } }"#).await;
    assert_eq!(pks(&v), ["192.0.2.0/25AS4200000000"]);
    let v = q(&s, r#"{ rpslObjects(ipLessSpecific: "192.0.2.0/25", objectClass: ["route"]) { rpslPk } }"#).await;
    assert_eq!(pks(&v).len(), 2);
    let v = q(&s, r#"{ rpslObjects(ipLessSpecificOneLevel: "192.0.2.0/25", objectClass: ["route"]) { rpslPk } }"#).await;
    assert_eq!(pks(&v), ["192.0.2.0/24AS65000"]);
    let v = q(&s, r#"{ rpslObjects(ipAny: "192.0.2.0/25", objectClass: ["route"]) { rpslPk } }"#).await;
    assert_eq!(pks(&v).len(), 2);
    let v = q(&s, r#"{ rpslObjects(textSearch: "pat") { rpslPk } }"#).await;
    assert_eq!(pks(&v), ["P1"]);
    let v = q(&s, r#"{ rpslObjects(mntBy: ["MNT-A"], recordLimit: 2) { rpslPk } }"#).await;
    assert_eq!(pks(&v).len(), 2);
    // Status: constant not_found etc.
    let v = q(&s, r#"{ rpslObjects(rpslPk: ["AS65000"], rpkiStatus: [not_found]) { rpslPk } }"#).await;
    assert_eq!(pks(&v).len(), 1);
    let v = q(&s, r#"{ rpslObjects(rpkiStatus: [valid]) { rpslPk } }"#).await;
    assert!(pks(&v).is_empty());
    assert_eq!(err(&s, r#"{ rpslObjects(objectClass: ["route"]) { rpslPk } }"#).await, "Your query must be more specific.");
    assert_eq!(err(&s, "{ rpslObjects { rpslPk } }").await, "Your query must be more specific.");
    assert!(err(&s, r#"{ rpslObjects(rpslPk: ["X"], sources: ["NOPE"]) { rpslPk } }"#).await.contains("unavailable"));
    assert!(err(&s, r#"{ rpslObjects(ipExact: "nonsense") { rpslPk } }"#).await.contains("Invalid IP"));
}

#[tokio::test]
async fn nested_references_and_union() {
    let (_d, s) = schema();
    let v = q(&s, r#"{ rpslObjects(rpslPk: ["AS65000"]) { rpslPk ... on RPSLAutNum { asn asName
        adminCObjs { __typename ... on RPSLPerson { person nicHdl } ... on RPSLRole { role } }
        techCObjs { ... on RPSLRole { role } }
        mntByObjs { rpslPk auth adminCObjs { ... on RPSLPerson { rpslPk mntByObjs { rpslPk } } } } } } }"#).await;
    let o = &v["rpslObjects"][0];
    assert_eq!(o["asn"], 65000);
    assert_eq!(o["adminCObjs"], json!([{"__typename": "RPSLPerson", "person": "Pat Example", "nicHdl": "P1"}]));
    assert_eq!(o["techCObjs"], json!([{"role": "Ops"}]));
    assert_eq!(o["mntByObjs"][0]["rpslPk"], "MNT-A");
    assert_eq!(o["mntByObjs"][0]["adminCObjs"][0]["mntByObjs"][0]["rpslPk"], "MNT-A");
    let v = q(&s, r#"{ rpslObjects(rpslPk: ["AS-TEST"]) { ... on RPSLAsSet { members membersObjs { rpslPk } } } }"#).await;
    assert_eq!(v["rpslObjects"][0]["members"], json!(["AS65000", "AS-SUB"]));
    assert_eq!(v["rpslObjects"][0]["membersObjs"], json!([{"rpslPk": "AS-SUB"}]), "aut-num references aren't resolved, per IRRd");
}

#[tokio::test]
async fn hashes_filtered_everywhere() {
    let (_d, s) = schema();
    let v = q(&s, r#"{ rpslObjects(rpslPk: ["MNT-A"]) { objectText ... on RPSLMntner { auth } } }"#).await;
    let t = v.to_string();
    assert!(!t.contains("secrethash"), "{t}");
    assert!(t.contains("DummyValue"));
}

#[tokio::test]
async fn set_queries() {
    let (_d, s) = schema();
    let v = q(&s, r#"{ recursiveSetMembers(setNames: ["as-test", "AS-TEST", "AS-NONE"]) { rpslPk rootSource members } }"#).await;
    assert_eq!(v["recursiveSetMembers"], json!([{"rpslPk": "AS-TEST", "rootSource": "T", "members": ["AS4200000000", "AS65000"]}]));
    let v = q(&s, r#"{ recursiveSetMembers(setNames: ["AS-TEST"], depth: 1) { members } }"#).await;
    assert_eq!(v["recursiveSetMembers"][0]["members"], json!(["AS-SUB", "AS65000"]));
    let v = q(&s, r#"{ recursiveSetMembers(setNames: ["AS-TEST"], excludeSets: ["AS-SUB"]) { members } }"#).await;
    assert_eq!(v["recursiveSetMembers"][0]["members"], json!(["AS65000"]));
    let v = q(&s, r#"{ asSetPrefixes(setNames: ["AS-TEST"], ipVersion: 4) { rpslPk prefixes } }"#).await;
    assert_eq!(v["asSetPrefixes"][0]["prefixes"], json!(["192.0.2.0/24", "192.0.2.0/25"]));
}

#[tokio::test]
async fn database_status_matches_irrd_names() {
    let (_d, s) = schema();
    let v = q(&s, r#"{ databaseStatus { source source_type authoritative serialNewestMirror synchronisedSerials rpkiRovFilter lastUpdate localJournalKept } }"#).await;
    let o = &v["databaseStatus"][0];
    assert_eq!(o["source"], "T");
    assert_eq!(o["source_type"], "regular");
    assert_eq!(o["serialNewestMirror"], 77);
    assert_eq!(o["synchronisedSerials"], true);
    assert!(o["lastUpdate"].as_str().unwrap().ends_with("+00:00"));
    let v = q(&s, r#"{ databaseStatus(sources: ["NOPE"]) { source } }"#).await;
    assert_eq!(v["databaseStatus"], json!([]));
}

#[tokio::test]
async fn depth_and_complexity_limits() {
    let (_d, s) = schema();
    let mut deep = "rpslPk".to_string();
    for _ in 0..12 {
        deep = format!("mntByObjs {{ {deep} }}");
    }
    let m = err(&s, &format!(r#"{{ rpslObjects(rpslPk: ["AS65000"]) {{ ... on RPSLAutNum {{ {deep} }} }} }}"#)).await;
    assert!(m.to_lowercase().contains("too deep"), "{m}");
    let d = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open_rocks(d.path(), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap());
    let small = build_schema(Arc::new(Engine::new(store, vec![], Limits::default(), 8)), &GraphqlLimits { max_depth: 5, max_complexity: 2, ..Default::default() }).unwrap();
    let m = err(&small, r#"{ rpslObjects(rpslPk: ["A"]) { rpslPk objectClass source mntBy } }"#).await;
    assert!(m.to_lowercase().contains("complex"), "{m}");
}

#[tokio::test]
async fn introspection_exposes_compat_types() {
    let (_d, s) = schema();
    let v = q(&s, r#"{ __schema { queryType { fields { name } } types { name } } }"#).await;
    let types = v["__schema"]["types"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect::<HashSet<_>>();
    for t in ["ASN", "IP", "RPSLObject", "RPSLContactUnion", "RPSLRoute", "RPSLRtrSet", "RPKIStatus", "DatabaseStatus", "SetMembers"] {
        assert!(types.contains(t), "{t}");
    }
    let fields: Vec<_> = v["__schema"]["queryType"]["fields"].as_array().unwrap().iter().map(|f| f["name"].as_str().unwrap().to_string()).collect();
    assert_eq!(fields, ["rpslObjects", "databaseStatus", "asnPrefixes", "asSetPrefixes", "recursiveSetMembers"]);
}

#[tokio::test]
async fn journal_is_an_explicit_error() {
    let (_d, s) = schema();
    assert!(err(&s, r#"{ rpslObjects(rpslPk: ["AS65000"]) { journal { rpslPk } } }"#).await.contains("no local journal"));
}

#[tokio::test]
async fn rpki_status_fields_and_filters() {
    use irrd_core::rpki::{load_roas, RoaSet, DEFAULT_PSEUDO_IRR_REMARKS, PSEUDO_SOURCE};
    let d = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open_rocks(d.path(), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap());
    let mut w = store.begin_import("T", 4096).unwrap();
    for t in OBJS {
        w.add(t, &parse_object(t, None).unwrap()).unwrap();
    }
    w.finish(|_| {}).unwrap();
    let roas = load_roas(br#"{"roas": [{"asn": 65000, "prefix": "192.0.2.0/24", "maxLength": 24, "ta": "t"}]}"#, None).unwrap();
    let mut w = store.begin_import(PSEUDO_SOURCE, 4096).unwrap();
    for r in &roas {
        let text = r.pseudo_text(DEFAULT_PSEUDO_IRR_REMARKS);
        let mut p = parse_object(&text, Some(PSEUDO_SOURCE)).unwrap();
        p.pk = r.pseudo_pk();
        w.add(&text, &p).unwrap();
    }
    w.finish(|_| {}).unwrap();
    let infos = vec![SourceInfo { name: "T".into(), ..Default::default() }, SourceInfo { name: PSEUDO_SOURCE.into(), ..Default::default() }];
    let e = Arc::new(Engine::new(store, infos, Limits::default(), 8));
    e.set_roas(Arc::new(RoaSet::new(&roas)));
    let s = build_schema(e, &GraphqlLimits::default()).unwrap();

    let v = q(&s, r#"{ rpslObjects(asn: [65000, 4200000000], objectClass: ["route"]) { rpslPk source ... on RPSLRoute { rpkiStatus rpkiMaxLength } } }"#).await;
    let got: Vec<(String, String)> = v["rpslObjects"].as_array().unwrap().iter().map(|o| (o["rpslPk"].as_str().unwrap().into(), o["rpkiStatus"].as_str().unwrap().into())).collect();
    assert!(got.contains(&("192.0.2.0/24AS65000".into(), "valid".into())), "{got:?}");
    assert!(!got.iter().any(|(pk, _)| pk == "192.0.2.0/25AS4200000000"), "invalid hidden by default: {got:?}");
    let pseudo = v["rpslObjects"].as_array().unwrap().iter().find(|o| o["source"] == PSEUDO_SOURCE).expect("pseudo-object listed");
    assert_eq!(pseudo["rpslPk"], "192.0.2.0/24AS65000/ML24");
    assert_eq!(pseudo["rpkiMaxLength"], 24);
    assert_eq!(pseudo["rpkiStatus"], "valid");

    // [invalid] alone is specific enough, as in IRRd.
    let v = q(&s, r#"{ rpslObjects(rpkiStatus: [invalid]) { rpslPk ... on RPSLRoute { rpkiStatus } } }"#).await;
    assert_eq!(v["rpslObjects"], json!([{"rpslPk": "192.0.2.0/25AS4200000000", "rpkiStatus": "invalid"}]));
    assert_eq!(err(&s, r#"{ rpslObjects(rpkiStatus: [invalid, valid]) { rpslPk } }"#).await, "Your query must be more specific.");
    assert_eq!(err(&s, r#"{ rpslObjects(scopeFilterStatus: [in_scope]) { rpslPk } }"#).await, "Your query must be more specific.");
    // not_found covers routes without ROAs and every other class.
    let v = q(&s, r#"{ rpslObjects(mntBy: ["MNT-A"], rpkiStatus: [not_found]) { rpslPk } }"#).await;
    let pks: Vec<&str> = v["rpslObjects"].as_array().unwrap().iter().map(|o| o["rpslPk"].as_str().unwrap()).collect();
    assert!(pks.contains(&"2001:DB8::/32AS65000") && pks.contains(&"AS65000") && !pks.contains(&"192.0.2.0/24AS65000"), "{pks:?}");
    // asnPrefixes leaves invalid routes out.
    let v = q(&s, r#"{ asnPrefixes(asns: [4200000000]) { prefixes } }"#).await;
    assert_eq!(v["asnPrefixes"][0]["prefixes"], json!([]));
    let v = q(&s, r#"{ databaseStatus(sources: ["T"]) { rpkiRovFilter } }"#).await;
    assert_eq!(v["databaseStatus"][0]["rpkiRovFilter"], true);
}

fn limited(limits: Limits, graphql: GraphqlLimits) -> (tempfile::TempDir, Arc<Engine>, Schema) {
    let d = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open_rocks(d.path(), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap());
    let mut w = store.begin_import("T", 4096).unwrap();
    for t in OBJS {
        w.add(t, &parse_object(t, None).unwrap()).unwrap();
    }
    w.finish(|_| {}).unwrap();
    let e = Arc::new(Engine::new(store, vec![SourceInfo { name: "T".into(), ..Default::default() }], limits, 8));
    let s = build_schema(e.clone(), &graphql).unwrap();
    (d, e, s)
}

const PREFIXES: &str = "{ a: asnPrefixes(asns: [65000]) { prefixes } b: asnPrefixes(asns: [65000]) { prefixes } }";

#[tokio::test]
async fn a_request_has_one_deadline_for_all_its_fields() {
    let (_d, e, s) = limited(Limits { max_query_time: std::time::Duration::from_millis(30), ..Default::default() }, GraphqlLimits::default());
    let ctx = request_context(&e);
    std::thread::sleep(std::time::Duration::from_millis(60));
    let r = s.execute(async_graphql::Request::new(PREFIXES).data(ctx)).await;
    assert_eq!(r.errors[0].message, "Query exceeded the configured time limit.", "{:?}", r.errors);
    // A new request starts its own.
    let r = s.execute(async_graphql::Request::new(PREFIXES).data(request_context(&e))).await;
    assert!(r.errors.is_empty(), "{:?}", r.errors);
}

#[tokio::test]
async fn blocking_fields_wait_for_request_and_schema_slots() {
    let wait = std::time::Duration::from_millis(150);
    let (_d, e, s) = limited(Limits::default(), GraphqlLimits::default());
    let ctx = request_context(&e);
    // Every slot of the request taken: its fields wait, and run once one is free.
    let held = ctx.slots.clone().acquire_many_owned(REQUEST_CONCURRENCY as u32).await.unwrap();
    let run = || s.execute(async_graphql::Request::new(PREFIXES).data(ctx.clone()));
    assert!(tokio::time::timeout(wait, run()).await.is_err(), "no slot, no query");
    drop(held);
    assert!(run().await.errors.is_empty());
    // Another request is not held up by this one's slots.
    let _held = ctx.slots.clone().acquire_many_owned(REQUEST_CONCURRENCY as u32).await.unwrap();
    assert!(s.execute(async_graphql::Request::new(PREFIXES).data(request_context(&e))).await.errors.is_empty());
    // The schema-wide limit holds every request.
    let (_d, e, s) = limited(Limits::default(), GraphqlLimits { max_concurrent: 0, ..Default::default() });
    let r = tokio::time::timeout(wait, s.execute(async_graphql::Request::new(PREFIXES).data(request_context(&e)))).await;
    assert!(r.is_err(), "no schema slot, no query");
}

#[tokio::test]
async fn references_wait_for_request_and_schema_slots() {
    // The object itself is a point read on the worker; its references are a batch on the blocking pool.
    let refs = r#"{ rpslObjects(rpslPk: ["AS-TEST"]) { ... on RPSLAsSet { membersObjs { rpslPk } } } }"#;
    let wait = std::time::Duration::from_millis(150);
    let (_d, e, s) = limited(Limits::default(), GraphqlLimits::default());
    let ctx = request_context(&e);
    let held = ctx.slots.clone().acquire_many_owned(REQUEST_CONCURRENCY as u32).await.unwrap();
    let run = || s.execute(async_graphql::Request::new(refs).data(ctx.clone()));
    assert!(tokio::time::timeout(wait, run()).await.is_err(), "no slot, no references");
    drop(held);
    let r = run().await;
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.data.into_json().unwrap()["rpslObjects"][0]["membersObjs"], json!([{"rpslPk": "AS-SUB"}]));
    let (_d, e, s) = limited(Limits::default(), GraphqlLimits { max_concurrent: 0, ..Default::default() });
    let r = tokio::time::timeout(wait, s.execute(async_graphql::Request::new(refs).data(request_context(&e)))).await;
    assert!(r.is_err(), "no schema slot, no references");
}

const TOO_LARGE: &str = "Query response exceeds the configured maximum size.";
const TOO_LATE: &str = "Query exceeded the configured time limit.";

/// The first error of a request run under its own `RequestContext`, and the data.
async fn in_request(e: &Arc<Engine>, s: &Schema, query: &str) -> (Option<String>, serde_json::Value) {
    let r = s.execute(async_graphql::Request::new(query).data(request_context(e))).await;
    (r.errors.first().map(|e| e.message.clone()), r.data.into_json().unwrap())
}

#[tokio::test]
async fn repeated_keys_and_asns_are_looked_up_once() {
    let (_d, s) = schema();
    let v = q(&s, r#"{ rpslObjects(rpslPk: ["AS-TEST", "as-test", " AS-TEST", "AS-SUB", "AS-TEST"]) { rpslPk } }"#).await;
    assert_eq!(v["rpslObjects"], json!([{"rpslPk": "AS-TEST"}, {"rpslPk": "AS-SUB"}]));
    let once = q(&s, r#"{ rpslObjects(asn: [4200000000, 65000]) { rpslPk } }"#).await;
    assert_eq!(once["rpslObjects"].as_array().unwrap().len(), 4);
    assert_eq!(once["rpslObjects"][0]["rpslPk"], "192.0.2.0/25AS4200000000");
    let v = q(&s, r#"{ rpslObjects(asn: [4200000000, 65000, "AS65000", 4200000000, 65000]) { rpslPk } }"#).await;
    assert_eq!(v, once);
}

#[tokio::test]
async fn as_blocks_are_found_by_first_asn() {
    let d = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open_rocks(d.path(), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap());
    let mut w = store.begin_import("T", 4096).unwrap();
    for t in ["as-block: AS65000 - AS65010\nsource: T\n", "as-block: AS65005 - AS65010\nsource: T\n", "as-block: AS64000 - AS64010\nsource: T\n", "aut-num: AS64000\nas-name: X\nsource: T\n"] {
        w.add(t, &parse_object(t, None).unwrap()).unwrap();
    }
    w.finish(|_| {}).unwrap();
    let e = Arc::new(Engine::new(store, vec![SourceInfo { name: "T".into(), ..Default::default() }], Limits::default(), 8));
    let s = build_schema(e, &GraphqlLimits::default()).unwrap();
    let v = q(&s, r#"{ rpslObjects(asn: [65010, 65000, 64000, 65000]) { rpslPk } }"#).await;
    assert_eq!(v["rpslObjects"], json!([{"rpslPk": "AS65000 - AS65010"}, {"rpslPk": "AS64000"}, {"rpslPk": "AS64000 - AS64010"}]));
}

#[tokio::test]
async fn primary_key_and_asn_lookups_count_against_the_budget_and_the_deadline() {
    let by_pk = r#"{ rpslObjects(rpslPk: ["AS-TEST", "MNT-A"]) { __typename } }"#;
    let by_class = r#"{ rpslObjects(rpslPk: ["AS-TEST", "MNT-A"], objectClass: ["as-set", "mntner"]) { __typename } }"#;
    // No ASN here has an object: nothing is ever fetched.
    let by_asn = r#"{ rpslObjects(asn: [1, 2, 3]) { __typename } }"#;
    let text = OBJS[4].len() + OBJS[6].len();
    let (_d, e, s) = limited(Limits::default(), GraphqlLimits::default());
    for query in [by_pk, by_class] {
        let ctx = request_context(&e);
        let r = s.execute(async_graphql::Request::new(query).data(ctx.clone())).await;
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!(e.budget_stats().0, text + 2 * FIELD_BYTES, "{query}: the text read and a field of each object, held until the request is done");
        drop((r, ctx));
        assert_eq!(e.budget_stats().0, 0);
    }
    let (_d, e, s) = limited(Limits { max_response_bytes: text - 1, ..Default::default() }, GraphqlLimits::default());
    for query in [by_pk, by_class] {
        assert_eq!(in_request(&e, &s, query).await.0.as_deref(), Some(TOO_LARGE), "{query}");
    }
    assert_eq!(in_request(&e, &s, r#"{ rpslObjects(rpslPk: ["AS-TEST"]) { __typename } }"#).await.0, None);
    // The asn filter reads the same routes for every alias: together they are too much.
    let (_d, e, s) = limited(Limits { max_response_bytes: 700, ..Default::default() }, GraphqlLimits::default());
    assert_eq!(in_request(&e, &s, r#"{ rpslObjects(asn: [65000]) { __typename } }"#).await.0, None);
    let (error, _) = in_request(&e, &s, r#"{ a: rpslObjects(asn: [65000]) { __typename } b: rpslObjects(asn: [65000]) { __typename } c: rpslObjects(asn: [65000]) { __typename } }"#).await;
    assert_eq!(error.as_deref(), Some(TOO_LARGE));
    // Past the deadline nothing is looked up, whether or not anything would match.
    let (_d, e, s) = limited(Limits { max_query_time: std::time::Duration::ZERO, ..Default::default() }, GraphqlLimits::default());
    for query in [by_pk, by_class, by_asn] {
        let ctx = request_context(&e);
        std::thread::sleep(std::time::Duration::from_millis(2));
        let r = s.execute(async_graphql::Request::new(query).data(ctx)).await;
        assert_eq!(r.errors.first().map(|e| e.message.as_str()), Some(TOO_LATE), "{query}");
    }
}

/// A request run under `ctx`: its errors and its data.
async fn run_in(ctx: &RequestContext, s: &Schema, query: &str) -> (Vec<String>, serde_json::Value) {
    let r = s.execute(async_graphql::Request::new(query).data(ctx.clone())).await;
    (r.errors.into_iter().map(|e| e.message).collect(), r.data.into_json().unwrap())
}

fn aliases(n: usize, field: &str) -> String {
    (0..n).map(|i| format!("a{i}: {field} ")).collect()
}

#[tokio::test]
async fn aliased_fields_count_every_copy_against_the_budget() {
    // Room for 200 fields on the object, not for 200 copies of what they hold.
    let limit = 20_000;
    let (_d, e, s) = limited(Limits { max_response_bytes: limit, ..Default::default() }, GraphqlLimits::default());
    let query = |n: usize, field: &str| format!(r#"{{ rpslObjects(rpslPk: ["AS-TEST"]) {{ ... on RPSLAsSet {{ {} }} }} }}"#, aliases(n, field));
    let members = "AS65000".len() + "AS-SUB".len() + 2 * std::mem::size_of::<Value>();
    for (field, bytes) in [("objectText", OBJS[4].len()), ("members", members)] {
        let ctx = request_context(&e);
        let (errors, data) = run_in(&ctx, &s, &query(3, field)).await;
        assert!(errors.is_empty(), "{errors:?}");
        assert!(!data["rpslObjects"][0]["a0"].is_null());
        assert_eq!(data["rpslObjects"][0]["a2"], data["rpslObjects"][0]["a0"]);
        assert_eq!(e.budget_stats().0, OBJS[4].len() + 3 * (FIELD_BYTES + bytes), "{field}");
        assert_eq!(ctx.stopped(), None);
        drop(ctx);
        // The copy that passes the limit stops the request: one error, and nothing made or counted after it.
        let ctx = request_context(&e);
        let (errors, data) = run_in(&ctx, &s, &query(200, field)).await;
        assert_eq!(errors, [TOO_LARGE], "{field}");
        assert_eq!(ctx.stopped(), Some(TOO_LARGE));
        let held = e.budget_stats().0;
        assert!(held > limit && held <= limit + bytes, "{field}: {held} bytes counted");
        assert!(!data["rpslObjects"][0]["a0"].is_null() && data["rpslObjects"][0]["a199"].is_null());
    }
    // A field that always fails is an error for every alias, each larger than a value.
    let ctx = request_context(&e);
    let (errors, _) = run_in(&ctx, &s, &query(200, "journal { rpslPk }")).await;
    assert_eq!(errors.iter().filter(|m| *m == TOO_LARGE).count(), 1);
    assert!(errors.len() <= limit / ERROR_BYTES + 1, "{} errors", errors.len());
    // Without a request context there is no budget, as before.
    assert!(s.execute(query(200, "objectText")).await.errors.is_empty());
}

#[tokio::test]
async fn aliased_fields_without_text_count_before_any_is_resolved() {
    let (_d, e, s) = limited(Limits { max_response_bytes: 2000, ..Default::default() }, GraphqlLimits::default());
    let route = |selection: &str| format!(r#"{{ rpslObjects(rpslPk: ["192.0.2.0/24AS65000"]) {{ {selection} }} }}"#);
    // Numbers, enums, nulls and the type name are never copied by a field of ours.
    for field in ["prefixLength", "asn", "rpkiStatus", "rpkiMaxLength", "routePreferenceStatus", "__typename"] {
        let ctx = request_context(&e);
        let (errors, data) = run_in(&ctx, &s, &route(&format!("... on RPSLRoute {{ {} }}", aliases(3, field)))).await;
        assert!(errors.is_empty(), "{field}: {errors:?}");
        assert_eq!(data["rpslObjects"][0]["a2"], data["rpslObjects"][0]["a0"]);
        assert_eq!(e.budget_stats().0, OBJS[0].len() + 3 * FIELD_BYTES, "{field}");
        drop(ctx);
        let ctx = request_context(&e);
        let (errors, data) = run_in(&ctx, &s, &route(&format!("... on RPSLRoute {{ {} }}", aliases(200, field)))).await;
        assert_eq!(errors, [TOO_LARGE], "{field}");
        assert!(data["rpslObjects"].is_null(), "{field}: no object is resolved");
        assert_eq!(ctx.stopped(), Some(TOO_LARGE));
    }
    // Named fragments are followed.
    let ctx = request_context(&e);
    let (errors, _) = run_in(&ctx, &s, &format!("{} fragment F on RPSLObject {{ {} }}", route("...F"), aliases(200, "__typename"))).await;
    assert_eq!(errors, [TOO_LARGE]);
    drop(ctx);
    // Fields selected for another class are not resolved, and not counted.
    for other in [route(&format!("... on RPSLAsSet {{ {} }}", aliases(200, "__typename"))), format!("{} fragment F on RPSLAsSet {{ {} }}", route("...F"), aliases(200, "__typename"))] {
        let ctx = request_context(&e);
        let (errors, _) = run_in(&ctx, &s, &other).await;
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(e.budget_stats().0, OBJS[0].len());
    }
    // The objects a reference returns are counted with their fields as well.
    let ctx = request_context(&e);
    let (errors, data) = run_in(&ctx, &s, &format!(r#"{{ rpslObjects(rpslPk: ["AS-TEST"]) {{ ... on RPSLAsSet {{ membersObjs {{ {} }} }} }} }}"#, aliases(200, "__typename"))).await;
    assert_eq!(errors, [TOO_LARGE]);
    assert!(data["rpslObjects"][0]["membersObjs"].is_null());
}

#[tokio::test]
async fn prefix_and_member_lists_count_every_copy_against_the_budget() {
    let limit = 20_000;
    let (_d, e, s) = limited(Limits { max_response_bytes: limit, ..Default::default() }, GraphqlLimits::default());
    for (field, list) in [("asnPrefixes(asns: [65000])", "prefixes"), (r#"asSetPrefixes(setNames: ["AS-TEST"])"#, "prefixes"), (r#"recursiveSetMembers(setNames: ["AS-TEST"])"#, "members")] {
        let query = |n: usize| format!("{{ r: {field} {{ {} }} }}", aliases(n, list));
        let mut held = vec![];
        let mut copy = 0;
        for n in [1, 3] {
            let ctx = request_context(&e);
            let (errors, data) = run_in(&ctx, &s, &query(n)).await;
            assert!(errors.is_empty(), "{field}: {errors:?}");
            let items = data["r"][0]["a0"].as_array().unwrap();
            assert!(!items.is_empty(), "{field}");
            copy = items.iter().map(|i| i.as_str().unwrap().len() + std::mem::size_of::<Value>()).sum::<usize>();
            held.push(e.budget_stats().0);
        }
        // The row itself, then each selection of its list.
        assert!(held[0] >= 2 * copy + FIELD_BYTES, "{field}: {held:?}");
        assert_eq!(held[1] - held[0], 2 * (FIELD_BYTES + copy), "{field}");
        let ctx = request_context(&e);
        let (errors, data) = run_in(&ctx, &s, &query(200)).await;
        assert_eq!(errors, [TOO_LARGE], "{field}");
        let held = e.budget_stats().0;
        assert!(held > limit && held <= limit + copy, "{field}: {held} bytes counted");
        assert!(!data["r"][0]["a0"].is_null() && data["r"][0]["a199"].is_null());
    }
    // More fields than the rows may have: refused before any is resolved.
    let (_d, e, s) = limited(Limits { max_response_bytes: 2000, ..Default::default() }, GraphqlLimits::default());
    let ctx = request_context(&e);
    let (errors, data) = run_in(&ctx, &s, &format!("{{ r: asnPrefixes(asns: [65000]) {{ {} }} }}", aliases(200, "asn"))).await;
    assert_eq!(errors, [TOO_LARGE]);
    assert!(data["r"].is_null());
}

#[tokio::test]
async fn a_failed_batch_of_references_is_one_error() {
    // Three routes of one maintainer, each asking for it: one read, shared by all of them.
    let routes = |field: &str| format!(r#"{{ rpslObjects(mntBy: ["MNT-A"], objectClass: ["route", "route6"]) {{ ... on RPSLRoute {{ {field} }} ... on RPSLRoute6 {{ {field} }} }} }}"#);
    let (objects, refs) = (&routes("__typename"), &routes("mntByObjs { rpslPk }"));
    let (_d, e, s) = limited(Limits::default(), GraphqlLimits::default());
    let ctx = request_context(&e);
    let (errors, data) = run_in(&ctx, &s, objects).await;
    assert_eq!((errors.len(), data["rpslObjects"].as_array().unwrap().len()), (0, 3));
    // Room for the objects and their one field, not for the maintainer read for them.
    let (_d, e, s) = limited(Limits { max_response_bytes: e.budget_stats().0 + OBJS[6].len() / 2, ..Default::default() }, GraphqlLimits::default());
    let ctx = request_context(&e);
    assert!(run_in(&ctx, &s, objects).await.0.is_empty());
    drop(ctx);
    let ctx = request_context(&e);
    let (errors, data) = run_in(&ctx, &s, refs).await;
    assert_eq!(errors, [TOO_LARGE]);
    assert_eq!(ctx.stopped(), Some(TOO_LARGE));
    assert!(data["rpslObjects"].as_array().unwrap().iter().all(|o| o["mntByObjs"].is_null()));
}

#[tokio::test]
async fn the_as_block_scan_stops_at_the_deadline() {
    let (_d, e, _s) = limited(Limits { max_query_time: std::time::Duration::ZERO, ..Default::default() }, GraphqlLimits::default());
    let b = e.budget();
    std::thread::sleep(std::time::Duration::from_millis(2));
    let r = e.store.reader().unwrap();
    let found = b.enter(|| as_blocks_starting_at(&e, &r, &e.source_names(), &HashSet::from([65000])));
    assert!(matches!(&found, Err(QueryError::Limit(m)) if m == TOO_LATE), "{:?}", found.map(|f| f.len()));
}

#[tokio::test]
async fn references_count_against_the_budget_and_the_deadline() {
    let nested = r#"{ rpslObjects(rpslPk: ["AS-TEST"]) { ... on RPSLAsSet { membersObjs { membersObjs { __typename } } } } }"#;
    let (_d, e, s) = limited(Limits::default(), GraphqlLimits::default());
    let ctx = request_context(&e);
    let r = s.execute(async_graphql::Request::new(nested).data(ctx.clone())).await;
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert_eq!(r.data.into_json().unwrap()["rpslObjects"][0]["membersObjs"], json!([{"membersObjs": []}]));
    // AS-TEST by key, AS-SUB by reference, AS-SUB's place in the response, and one field selected on each.
    assert_eq!(e.budget_stats().0, OBJS[4].len() + OBJS[5].len() + REF_NODE_BYTES + 2 * FIELD_BYTES);
    drop(ctx);
    assert_eq!(e.budget_stats().0, 0);
    // A set that is its own member: every level of nesting is another copy of it.
    let d = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open_rocks(d.path(), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap());
    let mut w = store.begin_import("T", 4096).unwrap();
    let t = "as-set: AS-LOOP\nmembers: AS-LOOP\nsource: T\n";
    w.add(t, &parse_object(t, None).unwrap()).unwrap();
    w.finish(|_| {}).unwrap();
    let e = Arc::new(Engine::new(store, vec![SourceInfo { name: "T".into(), ..Default::default() }], Limits { max_response_bytes: 4 * (t.len() + REF_NODE_BYTES), ..Default::default() }, 8));
    let s = build_schema(e.clone(), &GraphqlLimits::default()).unwrap();
    let levels = |n: usize| {
        let mut inner = "rpslPk".to_string();
        for _ in 0..n {
            inner = format!("membersObjs {{ {inner} }}");
        }
        format!(r#"{{ rpslObjects(rpslPk: ["AS-LOOP"]) {{ ... on RPSLAsSet {{ {inner} }} }} }}"#)
    };
    assert_eq!(in_request(&e, &s, &levels(2)).await.0, None);
    assert_eq!(in_request(&e, &s, &levels(8)).await.0.as_deref(), Some(TOO_LARGE));
    // The loader stops at the request's deadline.
    let (_d, e, s) = limited(Limits { max_query_time: std::time::Duration::from_millis(40), ..Default::default() }, GraphqlLimits::default());
    let ctx = request_context(&e);
    let node = s.execute(async_graphql::Request::new(r#"{ rpslObjects(rpslPk: ["AS-TEST"]) { rpslPk } }"#).data(ctx.clone())).await;
    assert!(node.errors.is_empty(), "{:?}", node.errors);
    std::thread::sleep(std::time::Duration::from_millis(80));
    let keys = [RefKey { source: None, class: ObjectClass::AsSet, pk: "AS-SUB".into() }];
    assert_eq!(ctx.loader(&Arc::new(Semaphore::new(1))).load_many(keys).await.err().map(|e| e.to_string()).as_deref(), Some(TOO_LATE));
}
