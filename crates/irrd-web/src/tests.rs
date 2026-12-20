use super::*;
use axum::http::Request;
use irrd_core::ObjectClass;
use http_body_util::BodyExt;
use irrd_mirror::{MirrorDefaults, SourceConfig};
use irrd_query::{Limits, SourceInfo};
use irrd_storage::{rocks::RocksConfig, Op, Store, TimedOp};
use tower::ServiceExt;

const T1: &str = "route: 192.0.2.0/24\ndescr: old\norigin: AS65000\nmnt-by: MNT-A\nsource: T\n";
const T2: &str = "route: 192.0.2.0/24\ndescr: new\norigin: AS65000\nmnt-by: MNT-A\nsource: T\n";

fn cfg_json() -> SourceConfig {
    SourceConfig {
        name: "T".into(), enabled: true, priority: 0, snapshot_url: vec!["/nonexistent".into()], snapshot_serial_url: None,
        nrtm_protocol: Some(irrd_mirror::NrtmProtocol::None), nrtm_host: None, nrtm_port: 43, nrtm4_notification_url: None, nrtm4_public_key: None,
        poll_interval_seconds: None, retry_interval_seconds: None, max_backoff_seconds: None, snapshot_refresh_interval_hours: None,
        object_class_filter: None, snapshot_min_objects: 0, snapshot_max_shrink_percent: None, reload_on_serial_gap: false, required: true, rpki_excluded: false, scopefilter_excluded: false, keep_journal: false, nrtm_access_list: vec![], nrtm_fallback: None, nrtm_host_name: None,
    }
}

fn app(cfg: WebConfig, seed: bool) -> (tempfile::TempDir, Router, Shared) {
    app_with(cfg, seed, Limits::default())
}

fn app_with(cfg: WebConfig, seed: bool, limits: Limits) -> (tempfile::TempDir, Router, Shared) {
    let d = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open_rocks(d.path(), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap());
    if seed {
        let mut w = store.begin_import("T", 4096).unwrap();
        for t in [T1, "as-set: AS-A\nmembers: AS65000, AS-B\nsource: T\n", "as-set: AS-B\nmembers: AS2\nsource: T\n", "aut-num: AS65000\nsource: T\n", "mntner: MNT-A\nauth: MD5-PW $1$secrethash\nsource: T\n"] {
            w.add(t, &irrd_rpsl::parse_object(t, None).unwrap()).unwrap();
        }
        w.finish(|st| st.serial = Some(9)).unwrap();
    }
    let engine = Arc::new(Engine::new(store.clone(), vec![SourceInfo { name: "T".into(), ..Default::default() }], limits, 8));
    let mirror = Mirror::new(store, vec![cfg_json()], MirrorDefaults::default(), true);
    let build = |l: &irrd_graphql::GraphqlLimits| irrd_graphql::build_schema(engine.clone(), l).unwrap();
    let introspection = irrd_graphql::GraphqlLimits { max_depth: irrd_graphql::INTROSPECTION_MAX_DEPTH, ..Default::default() };
    let schema = GraphqlSchemas { data: build(&Default::default()), introspection: build(&introspection) };
    let state = Arc::new(AppState { engine, mirror, schema: Some(schema), cfg, started: Instant::now(), samples: Default::default(), prefix_lists: Some(prefix_lists::PrefixLists::new(prefix_lists::PrefixListConfig { sources: vec!["T".into()], match_parent: true, allow_source_override: true, cache: std::time::Duration::from_secs(60) })), shutdown: Default::default() });
    (d, router(state.clone()), state)
}

async fn call(r: &Router, method: &str, uri: &str, token: Option<&str>, body: &str) -> (StatusCode, serde_json::Value, String) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    let resp = r.clone().oneshot(b.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes).to_string();
    (status, serde_json::from_str(&text).unwrap_or(json!(null)), text)
}

#[tokio::test]
async fn health_ready_metrics() {
    let (_d, r, _) = app(WebConfig::default(), false);
    assert_eq!(call(&r, "GET", "/healthz", None, "").await.0, StatusCode::OK);
    let (st, v, _) = call(&r, "GET", "/readyz", None, "").await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(v["waiting_for"], json!(["T"]));
    let (_d, r, _) = app(WebConfig::default(), true);
    assert_eq!(call(&r, "GET", "/readyz", None, "").await.0, StatusCode::OK);
    let (st, _, t) = call(&r, "GET", "/metrics", None, "").await;
    assert_eq!(st, StatusCode::OK);
    assert!(t.contains("irrd_uptime_seconds"), "{t}");
    assert!(t.contains("irrd_process_resident_memory_bytes"));
    assert!(t.contains("irrd_response_bytes_in_flight 0") && t.contains("irrd_response_budget_refusals 0"), "{t}");
}

#[tokio::test]
async fn graphql_endpoint_auth_batching_and_limits() {
    let (_d, r, _) = app(WebConfig { graphql_token: Some("secret".into()), ..Default::default() }, true);
    let q = r#"{"query":"{ asnPrefixes(asns:[65000]) { prefixes } }"}"#;
    assert_eq!(call(&r, "POST", "/graphql", None, q).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&r, "POST", "/graphql", Some("wrong"), q).await.0, StatusCode::UNAUTHORIZED);
    let (st, v, _) = call(&r, "POST", "/graphql", Some("secret"), q).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["data"]["asnPrefixes"][0]["prefixes"], json!(["192.0.2.0/24"]));
    let (_, v, _) = call(&r, "POST", "/graphql", Some("secret"), &format!("[{q},{q}]")).await;
    assert_eq!(v.as_array().unwrap().len(), 2, "batched request");
    let many = vec![q; 33].join(",");
    let (st, v, _) = call(&r, "POST", "/graphql", Some("secret"), &format!("[{many}]")).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(v["errors"][0]["message"], "A batch may hold at most 32 operations.");
    assert!(m::GRAPHQL_REQUESTS.with_label_values(&["batch_too_large"]).get() > 0);
    assert_eq!(call(&r, "POST", "/graphql", Some("secret"), "not json").await.0, StatusCode::BAD_REQUEST);
    // Repeats are served from the parse cache: same answer, and parse errors stay errors on every attempt.
    let (_, again, _) = call(&r, "POST", "/graphql", Some("secret"), q).await;
    assert_eq!(again["data"]["asnPrefixes"][0]["prefixes"], json!(["192.0.2.0/24"]));
    let vars = r#"{"query":"query($a: [ASN!]!) { asnPrefixes(asns: $a) { prefixes } }","variables":{"a":[65000]}}"#;
    for _ in 0..2 {
        let (_, v, _) = call(&r, "POST", "/graphql", Some("secret"), vars).await;
        assert_eq!(v["data"]["asnPrefixes"][0]["prefixes"], json!(["192.0.2.0/24"]));
    }
    let bad = r#"{"query":"{ asnPrefixes(asns:[65000]) { prefixes "}"#;
    for _ in 0..2 {
        let (_, v, _) = call(&r, "POST", "/graphql", Some("secret"), bad).await;
        assert!(v["errors"][0]["message"].as_str().is_some_and(|m| m.contains("expected")), "{v}");
    }

    let (_d, r, _) = app(WebConfig { graphql_max_request_bytes: 10, ..Default::default() }, true);
    assert_eq!(call(&r, "POST", "/graphql", None, q).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    let (_d, r, _) = app(WebConfig { graphql_max_response_bytes: 5, ..Default::default() }, true);
    assert_eq!(call(&r, "POST", "/graphql", None, q).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    let (_d, r, _) = app(WebConfig { graphql_playground: false, ..Default::default() }, true);
    assert_eq!(call(&r, "GET", "/graphql", None, "").await.0, StatusCode::METHOD_NOT_ALLOWED);
    let (_d, r, _) = app(WebConfig::default(), true);
    assert!(call(&r, "GET", "/graphql", None, "").await.2.contains("graphiql"));
}

#[tokio::test]
async fn admin_actions_need_authorisation() {
    let (_d, r, s) = app(WebConfig::default(), true);
    assert_eq!(call(&r, "POST", "/api/sources/T/pause", None, "").await.0, StatusCode::FORBIDDEN, "no token configured: off");
    assert!(!s.mirror.store.source_state("T").unwrap().paused);
    let (_d, r, s) = app(WebConfig { admin_token: Some("tok".into()), ..Default::default() }, true);
    assert_eq!(call(&r, "POST", "/api/sources/T/pause", None, "").await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&r, "POST", "/api/sources/T/pause", Some("nope"), "").await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&r, "POST", "/api/sources/T/pause", Some("tok"), "").await.0, StatusCode::OK);
    assert!(s.mirror.store.source_state("T").unwrap().paused);
    assert_eq!(call(&r, "POST", "/api/sources/T/resume", Some("tok"), "").await.0, StatusCode::OK);
    assert_eq!(call(&r, "POST", "/api/sources/T/bogus", Some("tok"), "").await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&r, "POST", "/api/sources/NOPE/sync", Some("tok"), "").await.0, StatusCode::NOT_FOUND);
    // Reads stay open.
    assert_eq!(call(&r, "GET", "/api/sources/T", None, "").await.0, StatusCode::OK);
}

#[tokio::test]
async fn overview_and_sources() {
    let (_d, r, _) = app(WebConfig::default(), true);
    let (_, v, _) = call(&r, "GET", "/api/overview", None, "").await;
    assert_eq!(v["total_objects"], 5);
    // The commit the binary was built from, as CI names it or git does here.
    let head = std::env::var("GITHUB_SHA").ok().or_else(|| {
        let out = std::process::Command::new("git").args(["rev-parse", "HEAD"]).current_dir(env!("CARGO_MANIFEST_DIR")).output().ok()?;
        out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    });
    // A build of a release tag shows the package version alone.
    let release = std::env::var("GITHUB_REF_TYPE").is_ok_and(|t| t == "tag");
    match head.filter(|_| !release) {
        Some(sha) => assert_eq!(v["version"], format!("{} ({})", env!("CARGO_PKG_VERSION"), &sha[..7])),
        None => assert_eq!(v["version"], env!("CARGO_PKG_VERSION")),
    }
    assert_eq!(v["routes"], 1);
    assert_eq!(v["as_sets"], 2);
    assert_eq!(v["sources_total"], 1);
    assert!(v["rpki"].is_null(), "RPKI not configured");
    let (_, v, _) = call(&r, "GET", "/api/sources", None, "").await;
    assert_eq!(v[0]["name"], "T");
    assert_eq!(v[0]["objects"], 5);
    assert_eq!(v[0]["local_serial"], 9);
    assert_eq!(call(&r, "GET", "/api/sources/NOPE", None, "").await.0, StatusCode::NOT_FOUND);
    let (_, v, _) = call(&r, "GET", "/api/timeseries", None, "").await;
    assert!(v["samples"].is_array());
}

fn apply(s: &Shared, text: &str, serial: u64) {
    let parsed = irrd_rpsl::parse_object(text, None).unwrap();
    s.mirror.store.apply("T", vec![TimedOp { op: Op::Upsert { text: text.into(), parsed }, serial, received_at: Instant::now() }], |_| {}).unwrap();
}

#[tokio::test]
async fn event_history_scan_is_bounded_by_time() {
    let (_d, r, s) = app(WebConfig { history_scan_time: std::time::Duration::ZERO, ..Default::default() }, true);
    for (i, serial) in (10..14).enumerate() {
        apply(&s, &format!("as-set: AS-Z{i}\nsource: T\n"), serial);
    }
    // No time at all: one row read, and the answer says where to go on from.
    let (st, v, _) = call(&r, "GET", "/api/events?q=nothing-matches", None, "").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!((v["events"].as_array().unwrap().len(), &v["scan_limit_reached"]), (0, &json!(true)));
    let (_, v2, _) = call(&r, "GET", &format!("/api/events?before_seq={}", v["next_before_seq"]), None, "").await;
    assert_eq!(v2["events"][0]["serial"], 12, "the next page continues below the row the first stopped at");
}

#[tokio::test]
async fn event_history_filters_and_diff() {
    let (_d, r, s) = app(WebConfig::default(), true);
    apply(&s, T2, 10);
    apply(&s, "as-set: AS-Z\nsource: T\n", 11);
    s.mirror.store.apply("T", vec![TimedOp { op: Op::Delete { class: ObjectClass::AsSet, pk: "AS-Z".into() }, serial: 12, received_at: Instant::now() }], |_| {}).unwrap();
    apply(&s, "as-set: AS-Z\nmembers: AS1\nsource: T\n", 13);

    let n = |v: &serde_json::Value| v["events"].as_array().unwrap().len();
    let (_, v, _) = call(&r, "GET", "/api/events", None, "").await;
    assert_eq!(n(&v), 4);
    assert_eq!(v["events"][0]["serial"], 13, "newest first");
    assert!(v["events"][0].get("text").is_none(), "lists carry no object text");
    for (q, want) in [
        ("op=DEL", 1), ("class=route", 1), ("class=as-set", 3), ("source=T", 4), ("source=X", 0), ("asn=AS65000", 1), ("asn=65000", 1), ("asn=1", 0),
        ("prefix=192.0.2.0/25", 1), ("prefix=192.0.0.0/16", 1), ("prefix=198.51.100.0/24", 0), ("set=AS-Z", 3), ("pk=as-z", 3), ("q=as-z", 3), ("q=12", 1), ("status=Applied", 4),
        ("since_ms=9999999999999", 0), ("until_ms=1", 0), ("limit=2", 2),
    ] {
        let (_, v, _) = call(&r, "GET", &format!("/api/events?{q}"), None, "").await;
        assert_eq!(n(&v), want, "{q}");
    }
    let (_, v, _) = call(&r, "GET", "/api/events?limit=2", None, "").await;
    let (_, v2, _) = call(&r, "GET", &format!("/api/events?before_seq={}", v["next_before_seq"]), None, "").await;
    assert_eq!(n(&v2), 2, "pagination continues");

    // In-place modification.
    let (_, v, _) = call(&r, "GET", "/api/events?class=route", None, "").await;
    let (_, d, _) = call(&r, "GET", &format!("/api/events/{}", v["events"][0]["seq"]), None, "").await;
    assert_eq!(d["kind"], "modify");
    assert_eq!(d["before"], T1);
    assert_eq!(d["after"], T2);
    assert_eq!(d["changed_attributes"], json!([{"attribute": "descr", "removed": ["old"], "added": ["new"]}]));
    // DEL then ADD with separate serials: correlated, from either side.
    let (_, v, _) = call(&r, "GET", "/api/events?op=DEL", None, "").await;
    let del_seq = v["events"][0]["seq"].as_u64().unwrap();
    let (_, d, _) = call(&r, "GET", &format!("/api/events/{del_seq}"), None, "").await;
    assert_eq!(d["kind"], "modify");
    assert_eq!(d["correlated"]["serial"], 13);
    let (_, d, _) = call(&r, "GET", &format!("/api/events/{}", del_seq + 1), None, "").await;
    assert_eq!(d["kind"], "modify");
    assert_eq!(d["correlated"]["serial"], 12);
    assert_eq!(d["changed_attributes"][0]["attribute"], "members");
    assert_eq!(call(&r, "GET", "/api/events/999999", None, "").await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn explorer_search() {
    let (_d, r, _) = app(WebConfig::default(), true);
    let (_, v, _) = call(&r, "GET", "/api/search?q=AS65000", None, "").await;
    assert_eq!(v["kind"], "asn");
    assert_eq!(v["prefixes_v4"], json!(["192.0.2.0/24"]));
    assert_eq!(v["objects"][0]["class"], "aut-num");
    let (_, v, _) = call(&r, "GET", "/api/search?q=65000", None, "").await;
    assert_eq!(v["kind"], "asn");
    let (_, v, _) = call(&r, "GET", "/api/search?q=192.0.2.0/24", None, "").await;
    assert_eq!(v["kind"], "prefix");
    assert_eq!(v["exact"][0]["pk"], "192.0.2.0/24AS65000");
    let (_, v, _) = call(&r, "GET", "/api/search?q=192.0.2.1", None, "").await;
    assert_eq!(v["less_specific"][0]["pk"], "192.0.2.0/24AS65000");
    let (_, v, _) = call(&r, "GET", "/api/search?q=as-a", None, "").await;
    assert_eq!(v["kind"], "set");
    assert_eq!(v["direct_members"], json!(["AS-B", "AS65000"]));
    let (_, v, _) = call(&r, "GET", "/api/search?q=mnt-a", None, "").await;
    assert_eq!(v["kind"], "objects");
    assert!(v["objects_total"].as_u64().unwrap() >= 2);
    assert!(!v.to_string().contains("secrethash"), "hash leaked through search");
    assert!(v.to_string().contains("DummyValue"));
    assert_eq!(call(&r, "GET", "/api/search?q=%20", None, "").await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call(&r, "GET", "/api/search?q=x&sources=NOPE", None, "").await.0, StatusCode::BAD_REQUEST);
    let (_, v, _) = call(&r, "GET", "/api/set/AS-A/members?recursive=true", None, "").await;
    assert_eq!(v["members"], json!(["AS2", "AS65000"]));
    let (_, v, _) = call(&r, "GET", "/api/set/AS-A/members?prefixes=true", None, "").await;
    assert_eq!(v["prefixes"], json!(["192.0.2.0/24"]));
    let (_, v, _) = call(&r, "GET", "/api/object/T/route/192.0.2.0%2F24AS65000", None, "").await;
    assert_eq!(v["object"]["class"], "route");
    assert_eq!(v["attributes"][0]["name"], "route");
    let (_, v, _) = call(&r, "GET", "/api/object/T/mntner/MNT-A", None, "").await;
    assert!(!v.to_string().contains("secrethash"));
    assert_eq!(call(&r, "GET", "/api/object/T/route/none", None, "").await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&r, "GET", "/api/object/T/bogus/none", None, "").await.0, StatusCode::BAD_REQUEST);
    let (_, v, _) = call(&r, "GET", "/api/reverse?attr=mnt-by&value=MNT-A", None, "").await;
    assert_eq!(v["objects_total"], 1);
    assert_eq!(call(&r, "GET", "/api/reverse?attr=descr&value=x", None, "").await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn live_stream_batches_and_reports_loss() {
    let (_d, r, s) = app(WebConfig::default(), true);
    let resp = r.clone().oneshot(Request::builder().uri("/api/events/stream").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers()["content-type"].to_str().unwrap().starts_with("text/event-stream"));
    let mut body = resp.into_body();
    let e = s.mirror.store.apply("T", vec![TimedOp { op: Op::Upsert { text: T2.into(), parsed: irrd_rpsl::parse_object(T2, None).unwrap() }, serial: 50, received_at: Instant::now() }], |_| {}).unwrap();
    s.mirror.events.send(Arc::new(e[0].clone())).unwrap();
    let frame = tokio::time::timeout(Duration::from_secs(5), body.frame()).await.unwrap().unwrap().unwrap();
    let text = String::from_utf8_lossy(frame.data_ref().unwrap()).to_string();
    assert!(text.starts_with("event: updates\n"), "{text}");
    assert!(text.contains("\"serial\":50") && text.contains("\"dropped\":0"), "{text}");
    assert!(!text.contains("\"text\":"), "stream carries no object text");
}

#[tokio::test]
async fn ui_fallback_serves_app() {
    let (_d, r, _) = app(WebConfig::default(), true);
    let (st, _, t) = call(&r, "GET", "/", None, "").await;
    assert_eq!(st, StatusCode::OK);
    assert!(t.contains("<"), "{t}");
    assert_eq!(call(&r, "GET", "/sources/RIPE", None, "").await.0, StatusCode::OK, "client-side route");
    assert_eq!(call(&r, "GET", "/assets/nope.js", None, "").await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&r, "GET", "/api/nope", None, "").await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn prefix_lists_as_go_irr() {
    let (_d, r, state) = app(WebConfig::default(), true);
    let get = |u: &str| {
        let r = r.clone();
        let u = u.to_string();
        async move { call(&r, "GET", &u, None, "").await }
    };
    // A set expands server-side, as bgpq4 does with !a.
    let (st, _, body) = get("/cisco/v4/AS-A").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "no ip prefix-list NN\nip prefix-list NN permit 192.0.2.0/24\n");
    let (_, _, body) = get("/juniper/v4/as-a?name=CUST-A").await;
    assert!(body.contains("policy-statement CUST-A {") && body.contains("route-filter 192.0.2.0/24 exact;"), "{body}");
    // A set is expanded once for all its lists: another name or vendor reuses the prefixes, here still
    // without a route added since.
    apply(&state, "route: 198.51.100.0/24\norigin: AS65000\nsource: T\n", 20);
    let (_, _, body) = get("/cisco/v4/AS-A?name=OTHER").await;
    assert_eq!(body, "no ip prefix-list OTHER\nip prefix-list OTHER permit 192.0.2.0/24\n");
    // bgpq4 refuses private and documentation ASNs as a target: an empty list.
    let (_, _, body) = get("/cisco/v4/AS65000").await;
    assert!(body.contains("! generated prefix-list NN is empty"), "{body}");
    let (_, _, body) = get("/bird/v6/AS-A").await;
    assert_eq!(body, "NN = [];\n", "go-irr's empty BIRD list");
    let (st, _, _) = get("/json/v4/AS-A?sources=T").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(get("/json/v4/AS-A?sources=NOPE").await.0, StatusCode::BAD_REQUEST);
    // The sources in the path, for clients that cannot send a query string (Arista EOS).
    let (st, _, by_path) = get("/cisco/v4/AS-A/t,T").await;
    assert_eq!((st, by_path), (StatusCode::OK, get("/cisco/v4/AS-A?sources=T").await.2));
    assert_eq!(get("/eos/v4/AS-A/T").await.2, "seq 1 permit 192.0.2.0/24\n");
    assert_eq!(get("/json/v4/AS-A/NOPE").await.0, StatusCode::BAD_REQUEST);
    assert_eq!(get("/json/v4/AS-A/T?sources=T").await.0, StatusCode::BAD_REQUEST, "one place or the other");
    assert_eq!(get("/cisco/v5/AS-A").await.0, StatusCode::BAD_REQUEST);
    assert_eq!(get("/cisco/v4/192.0.2.0").await.0, StatusCode::BAD_REQUEST);
    assert_eq!(get("/cisco/v4/AS-A?name=x%0Ano").await.0, StatusCode::BAD_REQUEST, "names go into router config");
    assert_eq!(get("/ext-acl/v6/AS-A").await.0, StatusCode::BAD_REQUEST, "bgpq4 has no IPv6 Cisco ACL");
    // Not aggregated: bgpq4 without -A.
    let (st, _, body) = get("/cisco/v4/AS-A?aggregate=false").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "no ip prefix-list NN\nip prefix-list NN permit 192.0.2.0/24\n", "a lone /24 reads the same either way");
    assert_eq!(get("/cisco/v4/AS-A?aggregate=maybe").await.0, StatusCode::BAD_REQUEST);
    // Object lookups only reach sources this server serves.
    assert_eq!(get("/api/object/T/route/192.0.2.0%2F24AS65000").await.0, StatusCode::OK);
    assert_eq!(get("/api/object/OTHER/route/192.0.2.0%2F24AS65000").await.0, StatusCode::NOT_FOUND);
    let (_, info, _) = get("/api/prefix-lists").await;
    assert_eq!(info["enabled"], true);
    assert_eq!(info["vendors"].as_array().unwrap().len(), 19);
    // The name goes in at generation: OpenBGPD quotes a list with any name but NN.
    let (_, _, body) = get("/openbgpd/v4/AS-A?name=CUST").await;
    assert_eq!(body, "CUST=\"prefix { \n\t192.0.2.0/24\n\t}\"\n");
    let (_, _, body) = get("/nokia/v4/AS-A").await;
    assert!(body.starts_with("configure router policy-options\n") && body.contains("    prefix 192.0.2.0/24 exact\n"), "{body}");
    // Junos prefix-lists: bgpq4 refuses -A and -R, so neither is applied unless asked for.
    let (st, _, body) = get("/junos-prefix-list/v4/AS-A").await;
    assert_eq!((st, body.as_str()), (StatusCode::OK, "policy-options {\nreplace:\n prefix-list NN {\n    192.0.2.0/24;\n }\n}\n"));
    assert_eq!(get("/junos-prefix-list/v4/AS-A?aggregate=true").await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn as_path_filters() {
    let (_d, r, _) = app(WebConfig::default(), true);
    let get = |u: &str| {
        let r = r.clone();
        let u = u.to_string();
        async move { call(&r, "GET", &u, None, "").await }
    };
    // AS-A is AS65000 (private: bgpq4 drops it) and AS-B's AS2.
    let (st, _, body) = get("/cisco/as-path-in/AS-A?asn=AS1&name=FROM-1").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "no ip as-path access-list FROM-1\nip as-path access-list FROM-1 permit ^1(_[0-9]+)*_(2)$\n");
    let (_, _, body) = get("/juniper/as-path-out/AS-A?asn=1").await;
    assert_eq!(body, "policy-options {\nreplace:\n as-path-group NN {\n  as-path a0 \"^(.)*(2)$\";\n }\n}\n");
    // An AS is its own argument.
    let (_, _, body) = get("/bird/as-path-in/AS2").await;
    assert_eq!(body, "NN = [\n    2\n];\n");
    assert_eq!(get("/cisco/as-path-in/AS-A").await.0, StatusCode::BAD_REQUEST, "a set needs ?asn=");
    assert_eq!(get("/cisco/as-path-in/AS-A?asn=x").await.0, StatusCode::BAD_REQUEST);
    assert_eq!(get("/arista/as-path-in/AS2").await.0, StatusCode::BAD_REQUEST, "bgpq4 -e refuses as-paths");
    assert_eq!(get("/bird/as-path-out/AS2").await.0, StatusCode::BAD_REQUEST, "bgpq4 has no BIRD -G");
}

/// The live stream ends at shutdown, so the graceful HTTP shutdown doesn't wait out its timeout.
#[tokio::test]
async fn event_stream_ends_at_shutdown() {
    let (_d, r, s) = app(WebConfig::default(), false);
    let resp = r.oneshot(Request::builder().uri("/api/events/stream").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = tokio::spawn(resp.into_body().collect());
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(!body.is_finished(), "open until shutdown");
    s.shutdown.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(2), body).await.expect("stream ended").unwrap().unwrap();
}

#[tokio::test]
async fn introspection_has_room_that_data_queries_do_not() {
    let (_d, r, _) = app(WebConfig::default(), true);
    let body = |q: &str| serde_json::to_string(&json!({ "query": q })).unwrap();
    // 15 deep, as GraphiQL's schema query: over the data limit of 12.
    let of_type = "ofType { ".repeat(10) + "name" + &" }".repeat(10);
    let (_, v, _) = call(&r, "POST", "/graphql", None, &body(&format!("{{ __schema {{ types {{ fields {{ type {{ {of_type} }} }} }} }} }}"))).await;
    assert!(v["errors"].is_null() && v["data"]["__schema"]["types"].is_array(), "{v}");
    // The same nesting under a data field, beside introspection, or through a root fragment: the data limit.
    let deep_data = format!("rpslObjects(rpslPk: [\"AS65000\"]) {{ {} rpslPk {} }}", "mntByObjs { ".repeat(14), " }".repeat(14));
    for q in [format!("{{ {deep_data} }}"), format!("{{ __typename {deep_data} }}"), format!("{{ ...F }} fragment F on Query {{ __schema {{ types {{ fields {{ type {{ {of_type} }} }} }} }} }}")] {
        let (_, v, _) = call(&r, "POST", "/graphql", None, &body(&q)).await;
        assert!(v["errors"][0]["message"].as_str().unwrap_or("").contains("nested too deep"), "{q}: {v}");
    }
}

#[tokio::test]
async fn status_page_names_the_server_when_configured() {
    let (_d, r, _) = app(WebConfig::default(), true);
    assert!(call(&r, "GET", "/v1/status/", None, "").await.2.starts_with("IRRD version "));
    let (_d, r, _) = app(WebConfig { status_server_name: Some("irr-x.example".into()), ..Default::default() }, true);
    let t = call(&r, "GET", "/v1/status/", None, "").await.2;
    assert!(t.starts_with("IRRD in irr-x.example running version "), "{t}");
}

/// graphql-js's `getIntrospectionQuery()` with its default options: what GraphiQL, Apollo and graphql-codegen send.
const INTROSPECTION_QUERY: &str = "query IntrospectionQuery { __schema { queryType { name kind } mutationType { name kind } subscriptionType { name kind } \
    types { ...FullType } directives { name description locations args { ...InputValue } } } } \
    fragment FullType on __Type { kind name description \
    fields(includeDeprecated: true) { name description args { ...InputValue } type { ...TypeRef } isDeprecated deprecationReason } \
    inputFields { ...InputValue } interfaces { ...TypeRef } \
    enumValues(includeDeprecated: true) { name description isDeprecated deprecationReason } possibleTypes { ...TypeRef } } \
    fragment InputValue on __InputValue { name description type { ...TypeRef } defaultValue } \
    fragment TypeRef on __Type { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name \
    ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } } } } } }";

#[tokio::test]
async fn introspection_lists_nest_only_as_deep_as_the_standard_query() {
    let (_d, r, _) = app(WebConfig::default(), true);
    let body = |q: &str| serde_json::to_string(&json!({ "query": q })).unwrap();
    let (st, v, text) = call(&r, "POST", "/graphql", None, &body(INTROSPECTION_QUERY)).await;
    assert_eq!(st, StatusCode::OK);
    assert!(v["errors"].is_null(), "{}", v["errors"]);
    let types = v["data"]["__schema"]["types"].as_array().unwrap();
    assert!(types.iter().any(|t| t["name"] == "RPSLRoute" && t["fields"].as_array().is_some_and(|f| !f.is_empty())));
    assert!(text.len() < 1 << 20, "{} bytes", text.len());
    // The names the limit goes by are introspection's alone: no data type has a field called the same.
    for t in types.iter().filter(|t| !t["name"].as_str().unwrap().starts_with("__")) {
        for f in t["fields"].as_array().into_iter().flatten() {
            assert!(!INTROSPECTION_LISTS.contains(&f["name"].as_str().unwrap()), "{}.{}", t["name"], f["name"]);
        }
    }
    // As deep as the standard query goes, spelled out and with every abstract type's implementers: still small.
    let (st, v, text) = call(&r, "POST", "/graphql", None, &body("{ __schema { types { interfaces { possibleTypes { name } } } } }")).await;
    assert!(st == StatusCode::OK && v["errors"].is_null() && text.len() < 100_000, "{st} {} bytes", text.len());

    // One list more multiplies the answer by the number of object classes, and so does each one after it.
    let pairs = |n: usize| format!("__schema {{ types {{ {} name {} }} }}", "interfaces { possibleTypes { ".repeat(n), "} } ".repeat(n));
    let refused = [
        "{ __schema { types { interfaces { possibleTypes { interfaces { name } } } } } }".to_string(),
        "{ __schema { types { fields { type { fields { type { fields { name } } } } } } } }".into(),
        format!("{{ {} }}", pairs(8)),
        // The data schema: beside a data field, and under one.
        format!("{{ asnPrefixes(asns: [65000]) {{ prefixes }} {} }}", pairs(4)),
        format!("{{ rpslObjects(rpslPk: [\"AS65000\"]) {{ rpslPk }} s: {} }}", pairs(2)),
        // Through fragments, an inline fragment and aliases.
        "{ __schema { types { ...A } } } fragment A on __Type { i: interfaces { ... on __Type { ...B } } } fragment B on __Type { p: possibleTypes { f: fields { name } } }".into(),
        "{ __type(name: \"RPSLObject\") { ...A } } fragment A on __Type { possibleTypes { ...B } } fragment B on __Type { interfaces { ...C } } \
         fragment C on __Type { possibleTypes { ...D } } fragment D on __Type { interfaces { name } }".into(),
    ];
    for q in &refused {
        let (st, v, _) = call(&r, "POST", "/graphql", None, &body(q)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{q}");
        assert_eq!(v["errors"][0]["message"], "Query nests introspection lists too deep.", "{q}");
    }
    // One such operation refuses its batch.
    let (st, _, _) = call(&r, "POST", "/graphql", None, &format!("[{},{}]", body("{ __typename }"), body(&refused[0]))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(m::GRAPHQL_REQUESTS.with_label_values(&["introspection_limit"]).get() > refused.len() as u64);

    // Aliases multiply the answer as well: each field below a list is answered once per element. The standard
    // query has room several times over; a request that asks for more is refused, whichever schema it is for
    // and however it is split over a batch.
    let cost = introspection_cost(&async_graphql::parser::parse_query(INTROSPECTION_QUERY).unwrap());
    assert_eq!((cost.lists, cost.fields), (3, 208));
    let aliases = |n: usize| (0..n).map(|i| format!("a{i}: name ")).collect::<String>();
    let names = |n: usize| format!("__schema {{ directives {{ args {{ {} }} }} }}", aliases(n));
    let (st, v, text) = call(&r, "POST", "/graphql", None, &body(&format!("{{ {} }}", names(999)))).await;
    assert!(st == StatusCode::OK && v["errors"].is_null() && text.len() < 1 << 20, "{st} {} bytes", text.len());
    let spread = format!("{{ __schema {{ types {{ ...A }} }} }} fragment A on __Type {{ ...B }} fragment B on __Type {{ fields {{ {} }} }}", aliases(1001));
    let many = [format!("{{ {} }}", names(1000)), format!("{{ __typename asnPrefixes(asns: [65000]) {{ prefixes }} {} }}", names(1000)), spread];
    let batch = format!("[{},{}]", body(&format!("{{ {} }}", names(600))), body(&format!("{{ {} }}", names(600))));
    for b in many.iter().map(|q| body(q)).chain([batch]) {
        let (st, v, _) = call(&r, "POST", "/graphql", None, &b).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{b}");
        assert_eq!(v["errors"][0]["message"], "Query selects too many introspection fields.");
    }
    // Fragments that spread each other are not followed round: async-graphql refuses them, as before.
    let cycle = "{ __schema { types { ...A } } } fragment A on __Type { interfaces { ...B } } fragment B on __Type { possibleTypes { ...A } }";
    let (st, v, _) = call(&r, "POST", "/graphql", None, &body(cycle)).await;
    assert!(st == StatusCode::OK && v["errors"][0]["message"].as_str().is_some_and(|m| m.contains("recursion depth")), "{st} {v}");
    // A chain of fragments longer than any client writes is refused rather than followed.
    let chain: String = (0..200).map(|i| format!(" fragment F{i} on __Type {{ ...F{} }}", i + 1)).collect();
    let (st, _, _) = call(&r, "POST", "/graphql", None, &body(&format!("{{ __type(name: \"Query\") {{ ...F0 }} }}{chain} fragment F200 on __Type {{ name }}"))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_graphql_request_stopped_at_its_budget_answers_with_the_limit_alone() {
    // Room for 200 fields on the route, not for 200 copies of its text.
    let (_d, r, s) = app_with(WebConfig::default(), true, Limits { max_response_bytes: 20_000, ..Default::default() });
    let query = |n: usize| {
        let fields: String = (0..n).map(|i| format!("a{i}: objectText ")).collect();
        json!({"query": format!(r#"{{ rpslObjects(rpslPk: ["192.0.2.0/24AS65000"]) {{ {fields} }} }}"#)}).to_string()
    };
    let (st, v, _) = call(&r, "POST", "/graphql", None, &query(3)).await;
    assert_eq!((st, &v["data"]["rpslObjects"][0]["a2"]), (StatusCode::OK, &json!(T1)));
    let stopped = json!({"data": null, "errors": [{"message": "Query response exceeds the configured maximum size."}]});
    let (st, v, text) = call(&r, "POST", "/graphql", None, &query(200)).await;
    assert_eq!((st, &v), (StatusCode::OK, &stopped), "{text}");
    // The operations of a batch share the budget: none of them is an answer.
    let (_, v, _) = call(&r, "POST", "/graphql", None, &format!("[{},{}]", query(3), query(200))).await;
    assert_eq!(v, json!([stopped, stopped]));
    assert_eq!(s.engine.budget_stats().0, 0);
}

#[tokio::test]
async fn dashboard_searches_run_under_one_budget() {
    // Room for the route once, not twice: a prefix search reads it as the exact match and again as a covering one.
    let once = Limits { max_response_bytes: T1.len() + T1.len() / 2, ..Default::default() };
    let (_d, r, s) = app_with(WebConfig::default(), true, once);
    let (st, v, _) = call(&r, "GET", "/api/reverse?attr=mnt-by&value=MNT-A", None, "").await;
    assert_eq!((st, &v["objects_total"]), (StatusCode::OK, &json!(1)));
    let (st, v, _) = call(&r, "GET", "/api/search?q=192.0.2.0/24", None, "").await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(v["error"], "Query response exceeds the configured maximum size.");
    assert_eq!(s.engine.budget_stats().0, 0, "given back once the search is over");

    // What they read counts against the server-wide limit, as for WHOIS and GraphQL.
    let (_d, r, s) = app_with(WebConfig::default(), true, Limits { max_total_response_bytes: 10, ..Default::default() });
    for uri in ["/api/reverse?attr=mnt-by&value=MNT-A", "/api/search?q=192.0.2.0/24", "/api/search?q=mnt-a", "/api/search?q=AS65000"] {
        let (st, v, _) = call(&r, "GET", uri, None, "").await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{uri}");
        assert_eq!(v["error"], "The server is answering too many large queries at once. Retry later.", "{uri}");
    }
    assert_eq!(s.engine.budget_stats().0, 0);
    // The query slot is held by the search itself, so a client that goes away does not free it early.
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(api::blocking(move || -> Result<(), irrd_query::QueryError> {
        seen_tx.send(()).unwrap();
        rx.recv().unwrap();
        Ok(())
    }));
    seen_rx.await.unwrap();
    task.abort();
    assert!(task.await.is_err_and(|e| e.is_cancelled()));
    assert!(crate::QUERY_SLOTS.available_permits() < 64, "the search still runs");
    tx.send(()).unwrap();
}

/// The router on a real socket, through `serve`.
async fn listening(cfg: WebConfig) -> (tempfile::TempDir, std::net::SocketAddr, Shared, tokio::task::JoinHandle<()>) {
    let (d, _, s) = app(cfg, true);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (d, addr, s.clone(), tokio::spawn(serve(listener, s)))
}

async fn send(addr: std::net::SocketAddr, bytes: &str) -> tokio::net::TcpStream {
    use tokio::io::AsyncWriteExt;
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    c.write_all(bytes.as_bytes()).await.unwrap();
    c
}

/// Read until the server closes the connection (a reset counts), or `within` has passed: then `None`.
async fn until_closed(c: &mut tokio::net::TcpStream, within: Duration) -> Option<String> {
    use tokio::io::AsyncReadExt;
    let mut got = vec![];
    tokio::time::timeout(within, c.read_to_end(&mut got)).await.ok()?.ok();
    Some(String::from_utf8_lossy(&got).into_owned())
}

/// Read until `marker` shows up.
async fn read_to(c: &mut tokio::net::TcpStream, marker: &str) -> String {
    use tokio::io::AsyncReadExt;
    let mut got = vec![];
    tokio::time::timeout(Duration::from_secs(5), async {
        while !String::from_utf8_lossy(&got).contains(marker) {
            let mut buf = [0u8; 4096];
            let n = c.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed before {marker:?}: {}", String::from_utf8_lossy(&got));
            got.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {marker:?} in {}", String::from_utf8_lossy(&got)));
    String::from_utf8_lossy(&got).into_owned()
}

const GET_HEALTH: &str = "GET /healthz HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";

#[tokio::test]
async fn http_connections_are_capped() {
    let (_d, addr, ..) = listening(WebConfig { max_connections: 2, ..Default::default() }).await;
    // Two clients that connect and say nothing hold both places.
    let (idle, _idle) = (send(addr, "").await, send(addr, "").await);
    let mut third = send(addr, GET_HEALTH).await;
    assert_eq!(until_closed(&mut third, Duration::from_secs(5)).await.as_deref(), Some(""), "the third connection is closed unanswered");
    // A place that is given up is taken again.
    drop(idle);
    let mut answer = String::new();
    for _ in 0..100 {
        answer = until_closed(&mut send(addr, GET_HEALTH).await, Duration::from_secs(5)).await.unwrap();
        if !answer.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}

#[tokio::test]
async fn slow_request_headers_time_out_and_open_streams_stay() {
    let (_d, addr, s, _) = listening(WebConfig { read_timeout: Duration::from_millis(300), ..Default::default() }).await;
    let mut stream = send(addr, "GET /api/events/stream HTTP/1.1\r\nHost: t\r\n\r\n").await;
    assert!(read_to(&mut stream, "\r\n\r\n").await.starts_with("HTTP/1.1 200"));
    // Nothing sent, and headers that never end: both are closed, neither is answered 200.
    let started = Instant::now();
    for hostile in ["", "GET /healthz HTTP/1.1\r\nHost: t\r\nX-Slow: "] {
        let mut c = send(addr, hostile).await;
        let answer = until_closed(&mut c, Duration::from_secs(5)).await.expect("closed at the header timeout");
        assert!(!answer.contains(" 200 "), "{answer}");
    }
    assert!(started.elapsed() >= Duration::from_millis(300), "not before the timeout");
    // A keep-alive connection is served again and again while its requests arrive in time.
    let mut c = send(addr, "GET /healthz HTTP/1.1\r\nHost: t\r\n\r\n").await;
    read_to(&mut c, "\r\n\r\n").await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    tokio::io::AsyncWriteExt::write_all(&mut c, GET_HEALTH.as_bytes()).await.unwrap();
    assert!(until_closed(&mut c, Duration::from_secs(5)).await.unwrap().contains("HTTP/1.1 200"));
    // The stream, open for several timeouts by now, still delivers.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let e = s.mirror.store.apply("T", vec![TimedOp { op: Op::Upsert { text: T2.into(), parsed: irrd_rpsl::parse_object(T2, None).unwrap() }, serial: 50, received_at: Instant::now() }], |_| {}).unwrap();
    s.mirror.events.send(Arc::new(e[0].clone())).unwrap();
    assert!(read_to(&mut stream, "\"serial\":50").await.contains("event: updates"));
}

#[tokio::test]
async fn a_graphql_body_that_does_not_arrive_times_out() {
    let (_d, addr, ..) = listening(WebConfig { read_timeout: Duration::from_millis(300), ..Default::default() }).await;
    let mut c = send(addr, "POST /graphql HTTP/1.1\r\nHost: t\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"query\":").await;
    let answer = read_to(&mut c, "}]}").await;
    assert!(answer.starts_with("HTTP/1.1 408") && answer.contains("Request body not received in time."), "{answer}");
    // In time, it is answered as ever.
    let body = r#"{"query":"{ __typename }"}"#;
    let mut c = send(addr, &format!("POST /graphql HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len())).await;
    let answer = until_closed(&mut c, Duration::from_secs(5)).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 200") && answer.contains("__typename"), "{answer}");
}

#[tokio::test]
async fn a_client_that_reads_nothing_of_a_response_is_dropped() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let stall = Duration::from_millis(200);
    // Nobody reads: the write that no longer fits fails after `stall`.
    let (io, _unread) = tokio::io::duplex(64);
    let mut w = WriteStall { io, stall, timer: None };
    let e = tokio::time::timeout(Duration::from_secs(5), w.write_all(&[0; 1024])).await.expect("bounded").unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
    // A slow reader is not a stalled one: each byte taken starts the wait anew.
    let (io, mut slow) = tokio::io::duplex(64);
    let mut w = WriteStall { io, stall, timer: None };
    let reader = tokio::spawn(async move {
        let mut total = 0;
        let mut buf = [0u8; 64];
        while total < 512 {
            tokio::time::sleep(Duration::from_millis(60)).await;
            total += slow.read(&mut buf).await.unwrap();
        }
    });
    w.write_all(&[0; 512]).await.expect("slow, not stalled");
    reader.await.unwrap();
}

#[tokio::test]
async fn a_connection_whose_client_reads_nothing_is_closed() {
    use tokio::io::AsyncWriteExt;
    // Through `serve`, on a real socket: hyper's writes there are vectored.
    let (_d, addr, ..) = listening(WebConfig { write_stall: Duration::from_millis(300), ..Default::default() }).await;
    // A small receive buffer, so that the answers back up soon.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let c = socket.connect(addr).await.unwrap();
    let (mut rd, mut wr) = c.into_split();
    // Far more answers than the socket buffers hold, asked for and not read.
    const REQUESTS: usize = 20_000;
    let asking = tokio::spawn(async move {
        let _ = wr.write_all("GET /metrics HTTP/1.1\r\nHost: t\r\n\r\n".repeat(REQUESTS).as_bytes()).await;
        wr
    });
    tokio::time::sleep(Duration::from_millis(1500)).await;
    // The server has given up by now: what it had sent is all there is, and the connection is closed.
    use tokio::io::AsyncReadExt;
    let mut got = vec![];
    let closed = tokio::time::timeout(Duration::from_secs(10), rd.read_to_end(&mut got)).await;
    assert!(closed.is_ok(), "still open with {} bytes read", got.len());
    let answers = String::from_utf8_lossy(&got).matches("HTTP/1.1 200").count();
    assert!(answers > 0 && answers < REQUESTS, "{answers} answers");
    asking.abort();
}

#[tokio::test]
async fn live_streams_are_limited() {
    // Half of the connections at most: 2 of 4.
    let (_d, r, _s) = app(WebConfig { max_connections: 4, ..Default::default() }, false);
    let open = || r.clone().oneshot(Request::builder().uri("/api/events/stream").body(Body::empty()).unwrap());
    let (a, b) = (open().await.unwrap(), open().await.unwrap());
    assert_eq!((a.status(), b.status()), (StatusCode::OK, StatusCode::OK));
    let third = open().await.unwrap();
    assert_eq!(third.status(), StatusCode::SERVICE_UNAVAILABLE);
    let v: serde_json::Value = serde_json::from_slice(&third.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(v["error"], "too many live event streams", "{v}");
    // A stream that ends makes room.
    drop(a);
    assert_eq!(open().await.unwrap().status(), StatusCode::OK);

    // With room for more connections than that, the limit is 256 streams.
    let (_d, r, _s) = app(WebConfig::default(), false);
    let open = || r.clone().oneshot(Request::builder().uri("/api/events/stream").body(Body::empty()).unwrap());
    let mut held = vec![];
    for _ in 0..crate::MAX_EVENT_STREAMS {
        held.push(open().await.unwrap());
    }
    assert!(held.iter().all(|r| r.status() == StatusCode::OK));
    assert_eq!((held.len(), open().await.unwrap().status()), (256, StatusCode::SERVICE_UNAVAILABLE));
}

#[tokio::test]
async fn serving_ends_at_shutdown_with_connections_open() {
    let (_d, addr, s, served) = listening(WebConfig::default()).await;
    let mut stream = send(addr, "GET /api/events/stream HTTP/1.1\r\nHost: t\r\n\r\n").await;
    read_to(&mut stream, "\r\n\r\n").await;
    let mut idle = send(addr, "").await;
    s.shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(5), served).await.expect("serve returns").unwrap();
    assert!(until_closed(&mut stream, Duration::from_secs(5)).await.is_some() && until_closed(&mut idle, Duration::from_secs(5)).await.is_some());
}

// ---------- RPKI explorer ----------

fn vrp(prefix: &str, asn: u32, max_length: u8, expires: Option<i64>) -> irrd_core::rpki::Roa {
    irrd_core::rpki::Roa { prefix: irrd_core::Prefix::parse(prefix).unwrap(), asn, max_length, trust_anchor: "ripe".into(), expires }
}

/// Routes in T and a pseudo-object in RPKI, an RPKI-aware engine and a view of the VRPs, ASPAs and keys.
fn rpki_app() -> (tempfile::TempDir, Router, Shared) {
    let (d, r, s) = app(WebConfig { branding: Branding { node: Some("ams".into()), ..Default::default() }, ..Default::default() }, true);
    for (i, t) in [
        "route: 192.0.2.128/25\norigin: AS65000\nsource: T\n",
        "route: 192.0.2.0/24\norigin: AS65009\nsource: T\n",
        "route: 198.51.100.0/24\norigin: AS65000\nsource: T\n",
        "route6: 2001:db8::/32\norigin: AS65000\nsource: T\n",
    ]
    .iter()
    .enumerate()
    {
        apply(&s, t, 10 + i as u64);
    }
    let mut w = s.mirror.store.begin_import("RPKI", 4096).unwrap();
    let pseudo = "route: 192.0.2.0/24\norigin: AS65000\nsource: RPKI\n";
    w.add(pseudo, &irrd_rpsl::parse_object(pseudo, None).unwrap()).unwrap();
    w.finish(|_| {}).unwrap();
    let mut sources = (*s.engine.sources()).clone();
    sources.push(SourceInfo { name: "RPKI".into(), ..Default::default() });
    s.engine.set_sources(sources);
    let roas = [vrp("192.0.2.0/24", 65000, 24, Some(1_900_000_000)), vrp("192.0.2.0/25", 65001, 25, None), vrp("2001:db8::/32", 65000, 48, None)];
    // RPKI-aware: queries hide the invalid routes, the explorer must not.
    s.engine.set_roas(Arc::new(irrd_core::rpki::RoaSet::new(&roas)));
    let aspas = std::collections::BTreeMap::from([(65000, vec![65001, 65002]), (65003, vec![65000])]);
    let keys = [irrd_core::rpki::RouterKey { asn: 65000, ski: "0A1B".into(), pubkey: "MFkw".into(), ta: "ripe".into(), expires: Some(1_800_000_000) }];
    let view = irrd_core::rpki_view::RpkiView::new(&roas, &aspas, &std::collections::BTreeMap::from([(65000, 1_900_000_000)]), &keys);
    s.engine.set_rpki_view(Arc::new(view));
    (d, r, s)
}

#[tokio::test]
async fn rpki_lookup_prefix() {
    let (_d, r, _s) = rpki_app();
    let (st, v, _) = call(&r, "GET", "/api/rpki/lookup?q=192.0.2.0/24", None, "").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!((&v["kind"], &v["query"], &v["prefix"], &v["node"], &v["bgp"]), (&json!("prefix"), &json!("192.0.2.0/24"), &json!("192.0.2.0/24"), &json!("ams"), &json!(null)));
    assert_eq!(v["rpki"]["covering"], json!([{"prefix": "192.0.2.0/24", "asn": 65000, "max_length": 24, "ta": "ripe", "expires": 1_900_000_000}]));
    assert_eq!(v["rpki"]["more_specific"], json!([{"prefix": "192.0.2.0/25", "asn": 65001, "max_length": 25, "ta": "ripe", "expires": null}]));
    assert_eq!(v["rpki"]["more_specific_total"], 1);
    // Exact and more-specific routes, never the RPKI pseudo-objects.
    assert_eq!(
        v["irr"],
        json!([
            {"source": "T", "pk": "192.0.2.0/24AS65000", "origin": 65000, "state": "valid"},
            {"source": "T", "pk": "192.0.2.0/24AS65009", "origin": 65009, "state": "invalid_asn"},
            {"source": "T", "pk": "192.0.2.128/25AS65000", "origin": 65000, "state": "invalid_length"},
        ])
    );
    assert_eq!(v["irr_total"], 3);
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=192.0.2.0/24&limit=1", None, "").await;
    assert_eq!((v["irr"].as_array().unwrap().len(), &v["irr_total"]), (1, &json!(3)));
}

#[tokio::test]
async fn rpki_lookup_asn() {
    let (_d, r, _s) = rpki_app();
    let (st, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000", None, "").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!((&v["kind"], &v["query"], &v["asn"], &v["node"], &v["bgp"]), (&json!("asn"), &json!("AS65000"), &json!(65000), &json!("ams"), &json!(null)));
    assert_eq!(
        v["rpki"],
        json!({
            "aspa": {"providers": [65001, 65002], "expires": 1_900_000_000},
            "customers": [65003], "customers_total": 1,
            "router_keys": [{"ski": "0A1B", "pubkey": "MFkw", "ta": "ripe", "expires": 1_800_000_000}],
        })
    );
    // BGP off: the ROAs' prefixes, whether they are announced unknown.
    assert_eq!(
        v["prefixes"],
        json!([
            {"prefix": "192.0.2.0/24", "announced": null, "sessions": [], "roas": [roa24()], "state": "valid"},
            {"prefix": "2001:db8::/32", "announced": null, "sessions": [], "roas": [roa6()], "state": "valid"},
        ])
    );
    assert_eq!(v["prefixes_total"], 2);
    assert_eq!(
        v["summary"],
        json!({"announced": null, "roas": 2, "roas_not_announced": null, "announced_without_roa": null, "aspa": {"providers": 2}, "customers": 1, "router_keys": 1, "irr_invalid": 1, "truncated": false})
    );
    assert_eq!(v["filter"], json!({"family": null, "state": null}));
    // Only the invalid routes of this origin, though the RPKI-aware queries hide them.
    assert_eq!(v["irr_invalid"], json!([{"source": "T", "pk": "192.0.2.128/25AS65000", "prefix": "192.0.2.128/25", "origin": 65000, "state": "invalid_length"}]));
    assert_eq!(v["irr_invalid_total"], 1);
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65003", None, "").await;
    assert_eq!((&v["rpki"]["aspa"]["providers"], &v["rpki"]["aspa"]["expires"], &v["summary"]["roas"]), (&json!([65000]), &json!(null), &json!(0)));
    assert_eq!((&v["prefixes"], &v["prefixes_total"]), (&json!([]), &json!(0)));
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65009", None, "").await;
    assert_eq!((&v["rpki"]["aspa"], &v["summary"]["aspa"]), (&json!(null), &json!(null)));
}

fn roa24() -> serde_json::Value {
    json!({"prefix": "192.0.2.0/24", "asn": 65000, "max_length": 24, "ta": "ripe", "expires": 1_900_000_000})
}

fn roa25() -> serde_json::Value {
    json!({"prefix": "192.0.2.0/25", "asn": 65001, "max_length": 25, "ta": "ripe", "expires": null})
}

fn roa6() -> serde_json::Value {
    json!({"prefix": "2001:db8::/32", "asn": 65000, "max_length": 48, "ta": "ripe", "expires": null})
}

/// IRR invalid rows carry prefix and origin apart, so no one has to split the glued key.
#[tokio::test]
async fn irr_invalid_rows_have_prefix_and_origin() {
    let (_d, r, _s) = rpki_app();
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000", None, "").await;
    assert_eq!(v["irr_invalid"], json!([{"source": "T", "pk": "192.0.2.128/25AS65000", "prefix": "192.0.2.128/25", "origin": 65000, "state": "invalid_length"}]));
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65009", None, "").await;
    assert_eq!(v["irr_invalid"], json!([{"source": "T", "pk": "192.0.2.0/24AS65009", "prefix": "192.0.2.0/24", "origin": 65009, "state": "invalid_asn"}]));
    assert_eq!((&v["irr_invalid_total"], &v["summary"]["irr_invalid"]), (&json!(1), &json!(1)));
}

#[tokio::test]
async fn rpki_lookup_without_view() {
    let (_d, r, _) = app(WebConfig::default(), true);
    for q in ["192.0.2.0/24", "AS65000"] {
        let (st, v, _) = call(&r, "GET", &format!("/api/rpki/lookup?q={q}"), None, "").await;
        assert_eq!(st, StatusCode::OK, "{q}: {v}");
        assert_eq!((&v["rpki"], &v["node"], &v["bgp"]), (&json!(null), &json!(null), &json!(null)), "{q}");
    }
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=192.0.2.0/24", None, "").await;
    assert_eq!(v["irr"], json!([{"source": "T", "pk": "192.0.2.0/24AS65000", "origin": 65000, "state": null}]));
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000", None, "").await;
    assert_eq!((&v["irr_invalid"], &v["irr_invalid_total"]), (&json!([]), &json!(0)));

    // RPKI configured, nothing loaded yet: the engine is RPKI-aware, as at startup, and there is no view.
    let (_d, r, s) = app(WebConfig::default(), true);
    s.engine.set_roas(Arc::new(irrd_core::rpki::RoaSet::default()));
    for q in ["192.0.2.0/24", "AS65000"] {
        let (st, v, _) = call(&r, "GET", &format!("/api/rpki/lookup?q={q}"), None, "").await;
        assert_eq!((st, &v["rpki"]), (StatusCode::OK, &json!(null)), "{q}: {v}");
    }
    // Data cleared as too old: no view again.
    s.engine.set_rpki_view(Arc::new(irrd_core::rpki_view::RpkiView::new(&[vrp("192.0.2.0/24", 65000, 24, None)], &Default::default(), &Default::default(), &[])));
    assert!(call(&r, "GET", "/api/rpki/lookup?q=192.0.2.0/24", None, "").await.1["rpki"].is_object());
    s.engine.clear_rpki_view();
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=192.0.2.0/24", None, "").await;
    assert_eq!(v["rpki"], json!(null));
    let (_, v, _) = call(&r, "GET", "/api/rpki/summary", None, "").await;
    assert_eq!(v["counts"], json!({"vrps": 0, "aspas": 0, "router_keys": 0}));
}

#[tokio::test]
async fn rpki_lookup_survives_the_scan_limits() {
    // No time at all: the IRR scans stop at their first check, after 4096 index entries.
    let (_d, r, s) = app_with(WebConfig::default(), true, Limits { max_query_time: Duration::ZERO, ..Default::default() });
    let mut w = s.mirror.store.begin_import("T", 1 << 20).unwrap();
    for i in 0..5000u32 {
        let t = format!("route: 10.{}.{}.0/24\norigin: AS65000\nsource: T\n", i / 256, i % 256);
        w.add(&t, &irrd_rpsl::parse_object(&t, None).unwrap()).unwrap();
    }
    w.finish(|st| st.serial = Some(20)).unwrap();
    let roas = [vrp("10.0.0.0/8", 65001, 8, None), vrp("10.0.0.0/16", 65001, 16, None)];
    s.engine.set_rpki_view(Arc::new(irrd_core::rpki_view::RpkiView::new(&roas, &Default::default(), &Default::default(), &[])));
    for q in ["0.0.0.0/1", "10.0.0.0/8"] {
        let (st, v, _) = call(&r, "GET", &format!("/api/rpki/lookup?q={q}"), None, "").await;
        assert_eq!(st, StatusCode::OK, "{q}: {v}");
        assert!(v["rpki"]["more_specific"].is_array(), "{q}: the RPKI part is answered: {v}");
        assert_eq!(v["irr_truncated"], json!(true), "{q}");
        assert!(v["irr"].as_array().unwrap().len() <= v["irr_total"].as_u64().unwrap() as usize);
    }
    let (st, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000", None, "").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert!(v["prefixes"].is_array());
    assert_eq!(v["irr_truncated"], json!(true));
    // Within the limits: not truncated.
    let (_d, r, _) = rpki_app();
    for q in ["0.0.0.0/1", "AS65000"] {
        let (_, v, _) = call(&r, "GET", &format!("/api/rpki/lookup?q={q}"), None, "").await;
        assert_eq!(v["irr_truncated"], json!(false), "{q}");
    }
}

#[tokio::test]
async fn rpki_lookup_inputs() {
    let (_d, r, _) = app(WebConfig::default(), true);
    for (q, kind, key, want) in [
        ("as52025", "asn", "asn", json!(52025)),
        ("AS%2052025", "asn", "asn", json!(52025)),
        ("52025", "asn", "asn", json!(52025)),
        ("1.1.1.1", "prefix", "prefix", json!("1.1.1.1/32")),
        ("2a05:dfc4::/32", "prefix", "prefix", json!("2a05:dfc4::/32")),
    ] {
        let (st, v, _) = call(&r, "GET", &format!("/api/rpki/lookup?q={q}"), None, "").await;
        assert_eq!(st, StatusCode::OK, "{q}: {v}");
        assert_eq!((&v["kind"], &v[key]), (&json!(kind), &want), "{q}");
    }
    for q in ["bogus", "", "192.0.2.1/24", "AS4294967296"] {
        let (st, v, _) = call(&r, "GET", &format!("/api/rpki/lookup?q={q}"), None, "").await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{q}: {v}");
        assert!(v["error"].is_string(), "{q}");
    }
}

#[tokio::test]
async fn rpki_lookup_short_prefix_is_cut() {
    let (_d, r, s) = app(WebConfig::default(), true);
    let roas: Vec<_> = (0..20).map(|i| vrp(&format!("10.{i}.0.0/16"), 65000, 24, None)).collect();
    s.engine.set_rpki_view(Arc::new(irrd_core::rpki_view::RpkiView::new(&roas, &Default::default(), &Default::default(), &[])));
    let (st, v, _) = call(&r, "GET", "/api/rpki/lookup?q=0.0.0.0/1&limit=5", None, "").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["rpki"]["more_specific"].as_array().unwrap().len(), 5);
    assert_eq!(v["rpki"]["more_specific_total"], 20);
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=0.0.0.0/1&limit=0", None, "").await;
    assert_eq!(v["rpki"]["more_specific"].as_array().unwrap().len(), 1, "clamped to at least one");
}

#[tokio::test]
async fn rpki_summary_shape() {
    use irrd_mirror::rpki::{ValidatorSummary, SUMMARY};
    // The only test here that sets the summary, which is process-wide.
    *SUMMARY.lock() = None;
    let (_d, r, _) = app(WebConfig { branding: Branding { node: Some("ams".into()), ..Default::default() }, ..Default::default() }, true);
    let (st, v, _) = call(&r, "GET", "/api/rpki/summary", None, "").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v, json!({"node": "ams", "validator": false, "summary": null, "counts": {"vrps": 0, "aspas": 0, "router_keys": 0}, "bgp": null}));

    let (_d, r, _) = rpki_app();
    let repos: Vec<_> = (0..7)
        .map(|i| irrd_rpki::fetch::RepoOutcome { uri: format!("rsync://repo{i}.example/"), method: "rsync", outcome: "failed", reason: Some("timeout".into()) })
        .collect();
    *SUMMARY.lock() = Some(Arc::new(ValidatorSummary {
        finished_ms: 1_700_000_000_000,
        elapsed_secs: 12.5,
        tas: vec![("ripe".into(), 3, 2, 1)],
        repos_by_outcome: [("rrdp/ok".to_string(), 10u64), ("rsync/failed".to_string(), 7)].into(),
        repos_not_synced: repos,
        rejected: Default::default(),
    }));
    let (st, v, _) = call(&r, "GET", "/api/rpki/summary?limit=3", None, "").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!((&v["node"], &v["validator"], &v["bgp"]), (&json!("ams"), &json!(false), &json!(null)));
    assert_eq!(v["counts"], json!({"vrps": 3, "aspas": 2, "router_keys": 1}));
    let sum = &v["summary"];
    assert_eq!((&sum["finished_ms"], &sum["elapsed_secs"], &sum["tas"]), (&json!(1_700_000_000_000u64), &json!(12.5), &json!([["ripe", 3, 2, 1]])));
    assert_eq!(sum["repos_by_outcome"], json!({"rrdp/ok": 10, "rsync/failed": 7}));
    assert_eq!(sum["repos_not_synced"].as_array().unwrap().len(), 3, "cut at the limit");
    assert_eq!(sum["repos_not_synced"][0], json!({"uri": "rsync://repo0.example/", "method": "rsync", "outcome": "failed", "reason": "timeout"}));
    assert_eq!(sum["repos_not_synced_total"], 7);
    let (_, v, _) = call(&r, "GET", "/api/rpki/summary", None, "").await;
    assert_eq!(v["summary"]["repos_not_synced"].as_array().unwrap().len(), 7, "200 by default");
    *SUMMARY.lock() = None;
}

// ---------- BGP in the RPKI explorer and the search ----------

fn announce(rib: &mut irrd_bgp::rib::Rib, session: &str, prefixes: &[&str], path: Vec<irrd_bgp::wire::Segment>) {
    let u = irrd_bgp::wire::Update { announced: prefixes.iter().map(|p| irrd_core::Prefix::parse(p).unwrap()).collect(), path: Some(irrd_bgp::wire::AsPath(path)), ..Default::default() };
    rib.apply(session, &u);
}

/// Two established sessions and one down. rc1: 192.0.2.0/24 via 65002 (prepended) to 65000, and a path
/// ending in an AS_SET. rc2: 192.0.2.0/24 via 65003, and the more specific 192.0.2.128/25 from 65001.
fn bgp_rib() -> irrd_bgp::rib::Rib {
    use irrd_bgp::rib::SessionState::{Established, Idle};
    use irrd_bgp::wire::Segment::{Seq, Set};
    let mut rib = irrd_bgp::rib::Rib::new();
    rib.set_state("rc1", Established, 1);
    rib.set_state("rc2", Established, 1);
    rib.set_state("rc3", Idle, 1);
    announce(&mut rib, "rc1", &["192.0.2.0/24"], vec![Seq(vec![65002, 65002, 65000])]);
    announce(&mut rib, "rc1", &["198.51.100.0/24"], vec![Seq(vec![65002]), Set(vec![65010, 65011])]);
    announce(&mut rib, "rc2", &["192.0.2.0/24"], vec![Seq(vec![65003, 65000])]);
    announce(&mut rib, "rc2", &["192.0.2.128/25"], vec![Seq(vec![65003, 65001])]);
    rib
}

/// The RIB dump for comparing a real table with BIRD's: admin token only; one line per route of the session,
/// `<prefix>\t<AS path as BIRD prints BGP.as_path>`.
#[tokio::test]
async fn bgp_rib_dump_needs_the_admin_token() {
    let (_d, r, s) = app(WebConfig::default(), true);
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(bgp_rib()));
    assert_eq!(call(&r, "GET", "/api/bgp/rib?session=rc1", None, "").await.0, StatusCode::FORBIDDEN, "no token configured: off");
    let (_d, r, s) = app(WebConfig { admin_token: Some("tok".into()), ..Default::default() }, true);
    assert_eq!(call(&r, "GET", "/api/bgp/rib?session=rc1", Some("tok"), "").await.0, StatusCode::NOT_FOUND, "no BGP receiver");
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(bgp_rib()));
    assert_eq!(call(&r, "GET", "/api/bgp/rib?session=rc1", None, "").await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&r, "GET", "/api/bgp/rib?session=rc1", Some("nope"), "").await.0, StatusCode::UNAUTHORIZED);
    let (st, _, text) = call(&r, "GET", "/api/bgp/rib?session=rc1", Some("tok"), "").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(text, "192.0.2.0/24\t65002 65002 65000\n198.51.100.0/24\t65002 {65010 65011}\n");
    let (_, _, text) = call(&r, "GET", "/api/bgp/rib?session=rc3", Some("tok"), "").await;
    assert_eq!(text, "", "a session that is down has no routes");
    assert_eq!(call(&r, "GET", "/api/bgp/rib?session=nobody", Some("tok"), "").await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&r, "GET", "/api/bgp/rib", Some("tok"), "").await.0, StatusCode::BAD_REQUEST);
}

/// Every search answer names the node it comes from (its BGP column is that node's view), as the RPKI ones do.
#[tokio::test]
async fn search_answers_carry_node() {
    let (_d, r, _) = rpki_app();
    for q in ["AS65000", "192.0.2.0/24", "as-a", "mnt-a", "nothing-matches"] {
        let (st, v, _) = call(&r, "GET", &format!("/api/search?q={q}"), None, "").await;
        assert_eq!(st, StatusCode::OK, "{q}: {v}");
        assert_eq!(v["node"], json!("ams"), "{q}: {v}");
    }
    let (_d, r, _) = app(WebConfig::default(), true);
    let (_, v, _) = call(&r, "GET", "/api/search?q=AS65000", None, "").await;
    assert_eq!(v["node"], json!(null), "no node name configured");
}

#[tokio::test]
async fn rpki_lookup_with_bgp() {
    let (_d, r, s) = rpki_app();
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(bgp_rib()));
    let sessions = json!([
        {"name": "rc1", "state": "established", "prefixes": 2},
        {"name": "rc2", "state": "established", "prefixes": 2},
        {"name": "rc3", "state": "idle", "prefixes": 0},
    ]);
    let (st, v, _) = call(&r, "GET", "/api/rpki/lookup?q=192.0.2.0/24", None, "").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let bgp = &v["bgp"];
    assert_eq!(bgp["sessions"], sessions);
    // Prepends collapse into one hop; each hop checks both directions (65000's ASPA lists 65001 and 65002,
    // 65003's lists 65000; 65002 has none). The two sessions carry different paths: two rows.
    assert_eq!(
        bgp["routes"],
        json!([
            {"prefix": "192.0.2.0/24", "origin": 65000, "path": [65002, 65002, 65000], "sessions": ["rc1"], "state": "valid", "relation": "exact",
             "hops": [{"from": 65002, "to": 65000, "a_lists_b": null, "b_lists_a": true}]},
            {"prefix": "192.0.2.0/24", "origin": 65000, "path": [65003, 65000], "sessions": ["rc2"], "state": "valid", "relation": "exact",
             "hops": [{"from": 65003, "to": 65000, "a_lists_b": true, "b_lists_a": false}]},
        ])
    );
    assert_eq!(bgp["routes_total"], 2);
    assert_eq!(
        bgp["more_specific"],
        json!([{"prefix": "192.0.2.128/25", "origin": 65001, "path": [65003, 65001], "sessions": ["rc2"], "state": "invalid_asn", "relation": "more_specific",
                "hops": [{"from": 65003, "to": 65001, "a_lists_b": false, "b_lists_a": null}], "conflicts": [roa24()], "conflicts_total": 1}])
    );
    assert_eq!((&bgp["more_specific_total"], &bgp["more_specific_truncated"]), (&json!(1), &json!(false)));
    assert_eq!(
        v["summary"],
        json!({"routes": [{"prefix": "192.0.2.0/24", "origin": 65000, "state": "valid", "roa": roa24()}],
               "default_route": false, "more_specific_routes": 1, "roas_covering": 1, "more_specific_roas": 1, "irr_routes": 3})
    );
    assert_eq!(v["rpki"], json!({"covering": [roa24()], "more_specific": [roa25()], "more_specific_total": 1, "more_specific_truncated": false}));

    // An address: the routes covering it. An AS_SET is an array in the path, has no origin and no hop.
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=198.51.100.7", None, "").await;
    assert_eq!(
        v["bgp"]["routes"],
        json!([{"prefix": "198.51.100.0/24", "origin": null, "path": [65002, [65010, 65011]], "sessions": ["rc1"], "state": "not_found", "hops": [], "relation": "covering"}])
    );
    assert_eq!(v["summary"]["routes"], json!([{"prefix": "198.51.100.0/24", "origin": null, "state": "not_found", "roa": null}]));

    let (st, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000", None, "").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["bgp"]["sessions"], sessions);
    let routes: Vec<_> = v["bgp"]["routes"].as_array().unwrap().iter().map(|r| (r["prefix"].clone(), r["sessions"].clone(), r["state"].clone(), r.get("relation").cloned())).collect();
    assert_eq!(routes, vec![(json!("192.0.2.0/24"), json!(["rc1"]), json!("valid"), None), (json!("192.0.2.0/24"), json!(["rc2"]), json!("valid"), None)]);
    assert_eq!((&v["bgp"]["routes_total"], &v["bgp"]["routes_truncated"]), (&json!(2), &json!(false)));
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65001", None, "").await;
    assert_eq!(v["bgp"]["routes"][0]["state"], "invalid_asn");

    let (_, v, _) = call(&r, "GET", "/api/rpki/summary", None, "").await;
    assert_eq!(v["bgp"], json!({"sessions": sessions}));

    // BGP without RPKI data: the routes are there, their state unknown and their hops unmarked.
    let (_d, r, s) = app(WebConfig::default(), true);
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(bgp_rib()));
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=192.0.2.0/24", None, "").await;
    assert_eq!(v["rpki"], json!(null));
    assert_eq!((&v["bgp"]["routes"][0]["state"], &v["bgp"]["routes"][0]["hops"]), (&json!("unknown"), &json!([])));
    assert_eq!(v["summary"]["routes"], json!([{"prefix": "192.0.2.0/24", "origin": 65000, "state": "unknown", "roa": null}]));
    assert_eq!((&v["summary"]["roas_covering"], &v["summary"]["more_specific_roas"]), (&json!(null), &json!(null)));
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000", None, "").await;
    assert_eq!(v["bgp"]["routes"][1]["state"], "unknown");
    assert_eq!(v["summary"]["announced"], json!({"prefixes": 1, "valid": 0, "invalid": 0, "not_found": 0, "unknown": 1}));
    assert_eq!(v["prefixes"], json!([{"prefix": "192.0.2.0/24", "announced": true, "sessions": ["rc1", "rc2"], "roas": [], "state": "unknown"}]));
}

#[tokio::test]
async fn rpki_lookup_bgp_short_prefix_is_cut() {
    let (_d, r, s) = app(WebConfig::default(), true);
    let mut rib = irrd_bgp::rib::Rib::new();
    let prefixes: Vec<String> = (0..20).map(|i| format!("10.{i}.0.0/16")).collect();
    announce(&mut rib, "rc1", &prefixes.iter().map(String::as_str).collect::<Vec<_>>(), vec![irrd_bgp::wire::Segment::Seq(vec![65001, 65000])]);
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(rib));
    for q in ["0.0.0.0/1", "10.0.0.0/8"] {
        let (st, v, _) = call(&r, "GET", &format!("/api/rpki/lookup?q={q}&limit=5"), None, "").await;
        assert_eq!(st, StatusCode::OK, "{q}: {v}");
        assert_eq!(v["bgp"]["more_specific"].as_array().unwrap().len(), 5, "{q}");
        assert_eq!((&v["bgp"]["more_specific_total"], &v["bgp"]["more_specific_truncated"]), (&json!(20), &json!(false)), "{q}");
        assert_eq!((&v["bgp"]["routes"], &v["bgp"]["routes_total"]), (&json!([]), &json!(0)), "{q}");
        assert_eq!((&v["summary"]["routes"], &v["summary"]["more_specific_routes"]), (&json!([]), &json!(20)), "{q}");
    }
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000&limit=5", None, "").await;
    assert_eq!((v["bgp"]["routes"].as_array().unwrap().len(), &v["bgp"]["routes_total"]), (5, &json!(20)));
    assert_eq!((v["prefixes"].as_array().unwrap().len(), &v["prefixes_total"]), (5, &json!(20)));
    assert_eq!(v["summary"]["announced"]["prefixes"], 20, "the summary counts past the limit");
}

/// A RIB with one session, `rc1`, each prefix originated by 65000 through 65001.
fn rib_from(prefixes: &[String]) -> irrd_bgp::rib::Rib {
    let mut rib = irrd_bgp::rib::Rib::new();
    announce(&mut rib, "rc1", &prefixes.iter().map(String::as_str).collect::<Vec<_>>(), vec![irrd_bgp::wire::Segment::Seq(vec![65001, 65000])]);
    rib
}

fn view_of(roas: &[irrd_core::rpki::Roa]) -> Arc<irrd_core::rpki_view::RpkiView> {
    Arc::new(irrd_core::rpki_view::RpkiView::new(roas, &Default::default(), &Default::default(), &[]))
}

/// 300 IPv4 routes, the last three invalid, and two IPv6 routes without a ROA.
fn many_routes_app() -> (tempfile::TempDir, Router, Shared) {
    let (d, r, s) = app(WebConfig::default(), true);
    let mut prefixes: Vec<String> = (0..297).map(|i| format!("10.{}.{}.0/24", i / 256, i % 256)).collect();
    prefixes.extend((0..3).map(|i| format!("11.0.{i}.0/25")));
    prefixes.extend(["2001:db8:1::/48".to_string(), "2001:db8:2::/48".to_string()]);
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(rib_from(&prefixes)));
    // 11.0.0.0/16 allows /24 at most: its /25s are invalid, and it is not announced. Nor is 198.51.100.0/24.
    s.engine.set_rpki_view(view_of(&[vrp("10.0.0.0/8", 65000, 24, None), vrp("11.0.0.0/16", 65000, 24, None), vrp("198.51.100.0/24", 65000, 24, None)]));
    (d, r, s)
}

/// The summary counts every route of the AS, not the first page.
#[tokio::test]
async fn as_summary_counts_everything() {
    let (_d, r, _s) = many_routes_app();
    let (st, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000", None, "").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let sum = &v["summary"];
    assert_eq!(sum["announced"], json!({"prefixes": 302, "valid": 297, "invalid": 3, "not_found": 2, "unknown": 0}));
    assert_eq!((&sum["roas"], &sum["roas_not_announced"], &sum["announced_without_roa"]), (&json!(3), &json!(2), &json!(2)));
    // 302 announced prefixes and the three ROAs' prefixes; the page is cut at 200.
    assert_eq!((v["prefixes"].as_array().unwrap().len(), &v["prefixes_total"]), (200, &json!(305)));
    assert_eq!((v["bgp"]["routes"].as_array().unwrap().len(), &v["bgp"]["routes_total"]), (200, &json!(302)));
    // Problems first: the invalid ones, then those without a ROA, then the ROAs not announced.
    let first: Vec<_> = v["prefixes"].as_array().unwrap()[..7].iter().map(|p| (p["prefix"].as_str().unwrap(), p["state"].as_str().unwrap(), p["announced"].as_bool().unwrap())).collect();
    assert_eq!(
        first,
        [
            ("11.0.0.0/25", "invalid_length", true), ("11.0.1.0/25", "invalid_length", true), ("11.0.2.0/25", "invalid_length", true),
            ("2001:db8:1::/48", "not_found", true), ("2001:db8:2::/48", "not_found", true),
            ("11.0.0.0/16", "valid", false), ("198.51.100.0/24", "valid", false),
        ]
    );
    // A ROA whose prefix is not announced itself, but routes within it are, is in use.
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000&limit=5000", None, "").await;
    let row = v["prefixes"].as_array().unwrap().iter().find(|p| p["prefix"] == "10.0.0.0/8").unwrap().clone();
    assert_eq!(row, json!({"prefix": "10.0.0.0/8", "announced": true, "sessions": [], "roas": [{"prefix": "10.0.0.0/8", "asn": 65000, "max_length": 24, "ta": "ripe", "expires": null}], "state": "valid"}));
}

/// "Invalid only" finds the invalid routes past the first page, and the summary still counts everything.
#[tokio::test]
async fn as_state_filter_beyond_first_page() {
    let (_d, r, _s) = many_routes_app();
    let (st, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000&state=invalid", None, "").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let prefixes = |list: &serde_json::Value| list.as_array().unwrap().iter().map(|r| r["prefix"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    let want = ["11.0.0.0/25", "11.0.1.0/25", "11.0.2.0/25"];
    assert_eq!((prefixes(&v["bgp"]["routes"]), &v["bgp"]["routes_total"]), (want.map(String::from).to_vec(), &json!(3)));
    assert_eq!((prefixes(&v["prefixes"]), &v["prefixes_total"]), (want.map(String::from).to_vec(), &json!(3)));
    assert_eq!(v["filter"], json!({"family": null, "state": "invalid"}));
    assert_eq!(v["summary"]["announced"]["prefixes"], 302, "summaries ignore the filters");
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000&state=not_found", None, "").await;
    assert_eq!(prefixes(&v["bgp"]["routes"]), ["2001:db8:1::/48", "2001:db8:2::/48"]);
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000&state=valid&limit=5000", None, "").await;
    assert_eq!((&v["bgp"]["routes_total"], &v["prefixes_total"]), (&json!(297), &json!(300)));
}

/// Two sessions with the same path for a prefix are one row; with different paths, two.
#[tokio::test]
async fn routes_merge_across_sessions() {
    use irrd_bgp::wire::Segment::Seq;
    let (_d, r, s) = rpki_app();
    let mut rib = irrd_bgp::rib::Rib::new();
    // rc2 first: the sessions of a row are listed by name, not by arrival.
    announce(&mut rib, "rc2", &["203.0.113.0/24"], vec![Seq(vec![65001, 65000])]);
    announce(&mut rib, "rc1", &["203.0.113.0/24"], vec![Seq(vec![65001, 65000])]);
    announce(&mut rib, "rc1", &["198.51.100.0/24"], vec![Seq(vec![65001, 65000])]);
    announce(&mut rib, "rc2", &["198.51.100.0/24"], vec![Seq(vec![65002, 65000])]);
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(rib));
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000", None, "").await;
    let rows: Vec<_> = v["bgp"]["routes"].as_array().unwrap().iter().map(|r| (r["prefix"].clone(), r["path"].clone(), r["sessions"].clone())).collect();
    assert_eq!(
        rows,
        vec![
            (json!("198.51.100.0/24"), json!([65001, 65000]), json!(["rc1"])),
            (json!("198.51.100.0/24"), json!([65002, 65000]), json!(["rc2"])),
            (json!("203.0.113.0/24"), json!([65001, 65000]), json!(["rc1", "rc2"])),
        ]
    );
    assert_eq!(v["bgp"]["routes_total"], 3);
    assert_eq!(v["summary"]["announced"]["prefixes"], 2);
    let row = v["prefixes"].as_array().unwrap().iter().find(|p| p["prefix"] == "198.51.100.0/24").unwrap().clone();
    assert_eq!(row["sessions"], json!(["rc1", "rc2"]));

    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=203.0.113.0/24", None, "").await;
    assert_eq!(
        v["bgp"]["routes"],
        json!([{"prefix": "203.0.113.0/24", "origin": 65000, "path": [65001, 65000], "sessions": ["rc1", "rc2"], "state": "not_found", "relation": "exact",
                "hops": [{"from": 65001, "to": 65000, "a_lists_b": null, "b_lists_a": true}]}])
    );
    assert_eq!(v["summary"]["routes"], json!([{"prefix": "203.0.113.0/24", "origin": 65000, "state": "not_found", "roa": null}]));
    // Two paths, one origin: one line in the summary.
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=198.51.100.0/24", None, "").await;
    assert_eq!((v["bgp"]["routes"].as_array().unwrap().len(), v["summary"]["routes"].as_array().unwrap().len()), (2, 1));
}

/// An invalid route names the covering ROAs, cut at 10 with their total; a valid or not-found one has none.
#[tokio::test]
async fn invalid_route_names_conflicting_roas() {
    let (_d, r, s) = app(WebConfig::default(), true);
    let mut roas: Vec<_> = (65100..65112).map(|asn| vrp("203.0.113.0/24", asn, 24, None)).collect();
    roas.push(vrp("198.51.100.0/24", 65000, 24, None));
    s.engine.set_rpki_view(view_of(&roas));
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(rib_from(&["203.0.113.0/24".into(), "198.51.100.0/24".into(), "192.0.2.0/24".into()])));
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=203.0.113.0/24", None, "").await;
    let route = &v["bgp"]["routes"][0];
    assert_eq!(route["state"], "invalid_asn");
    let asns: Vec<_> = route["conflicts"].as_array().unwrap().iter().map(|r| r["asn"].as_u64().unwrap()).collect();
    assert_eq!((asns, &route["conflicts_total"]), ((65100..65110).collect::<Vec<u64>>(), &json!(12)));
    let line = &v["summary"]["routes"][0];
    assert_eq!((&line["state"], &line["roa"], line["conflicts"].as_array().unwrap().len(), &line["conflicts_total"]), (&json!("invalid_asn"), &json!(null), 10, &json!(12)));

    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=198.51.100.0/24", None, "").await;
    assert_eq!(v["summary"]["routes"], json!([{"prefix": "198.51.100.0/24", "origin": 65000, "state": "valid", "roa": {"prefix": "198.51.100.0/24", "asn": 65000, "max_length": 24, "ta": "ripe", "expires": null}}]));

    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000", None, "").await;
    for route in v["bgp"]["routes"].as_array().unwrap() {
        let invalid = route["state"] == "invalid_asn";
        assert_eq!((route.get("conflicts").is_some(), route.get("conflicts_total").is_some()), (invalid, invalid), "{route}");
    }
    let row = &v["prefixes"][0];
    assert_eq!((&row["prefix"], &row["state"], row["conflicts"].as_array().unwrap().len(), &row["conflicts_total"]), (&json!("203.0.113.0/24"), &json!("invalid_asn"), 10, &json!(12)));
    assert!(v["prefixes"].as_array().unwrap()[1..].iter().all(|p| p.get("conflicts").is_none()), "{v}");
}

/// The AS's prefix table: one row per prefix, problems first.
#[tokio::test]
async fn as_prefix_table_flags() {
    use irrd_bgp::wire::Segment::Seq;
    let (_d, r, s) = rpki_app();
    let mut rib = bgp_rib();
    announce(&mut rib, "rc1", &["192.0.2.0/25", "203.0.113.0/24"], vec![Seq(vec![65002, 65000])]);
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(rib));
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000", None, "").await;
    assert_eq!(
        v["prefixes"],
        json!([
            {"prefix": "192.0.2.0/25", "announced": true, "sessions": ["rc1"], "roas": [roa24()], "state": "invalid_length", "conflicts": [roa24(), roa25()], "conflicts_total": 2},
            {"prefix": "203.0.113.0/24", "announced": true, "sessions": ["rc1"], "roas": [], "state": "not_found"},
            {"prefix": "2001:db8::/32", "announced": false, "sessions": [], "roas": [roa6()], "state": "valid"},
            {"prefix": "192.0.2.0/24", "announced": true, "sessions": ["rc1", "rc2"], "roas": [roa24()], "state": "valid"},
        ])
    );
    assert_eq!(
        v["summary"],
        json!({"announced": {"prefixes": 3, "valid": 1, "invalid": 1, "not_found": 1, "unknown": 0},
               "roas": 2, "roas_not_announced": 1, "announced_without_roa": 1,
               "aspa": {"providers": 2}, "customers": 1, "router_keys": 1, "irr_invalid": 1, "truncated": false})
    );
}

/// An address is looked up as a host prefix; each route says how it relates to the query; the default
/// route is left out of the decisive line unless it is what was asked.
#[tokio::test]
async fn prefix_summary_and_relation() {
    use irrd_bgp::wire::Segment::Seq;
    let (_d, r, s) = rpki_app();
    let mut rib = bgp_rib();
    announce(&mut rib, "rc1", &["0.0.0.0/0"], vec![Seq(vec![65002])]);
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(rib));
    let relations = |v: &serde_json::Value| v["bgp"]["routes"].as_array().unwrap().iter().map(|r| (r["prefix"].as_str().unwrap().to_string(), r["relation"].as_str().unwrap().to_string())).collect::<Vec<_>>();
    let pair = |p: &str, rel: &str| (p.to_string(), rel.to_string());

    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=192.0.2.1", None, "").await;
    assert_eq!((&v["prefix"], &v["input_was_address"]), (&json!("192.0.2.1/32"), &json!(true)));
    assert_eq!(relations(&v), [pair("192.0.2.0/24", "covering"), pair("192.0.2.0/24", "covering"), pair("0.0.0.0/0", "covering")]);
    assert_eq!(v["summary"]["routes"], json!([{"prefix": "192.0.2.0/24", "origin": 65000, "state": "valid", "roa": roa24()}]));

    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=192.0.2.0/24", None, "").await;
    assert_eq!(v["input_was_address"], json!(false));
    assert_eq!(relations(&v), [pair("192.0.2.0/24", "exact"), pair("192.0.2.0/24", "exact"), pair("0.0.0.0/0", "covering")]);

    // Only the default route carries it: no decisive line, the default route still listed.
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=203.0.113.0/24", None, "").await;
    assert_eq!(v["summary"]["routes"], json!([]));
    assert_eq!(relations(&v), [pair("0.0.0.0/0", "covering")]);

    // The default route itself is not looked up: it would walk the whole table.
    for q in ["0.0.0.0/0", "::/0", "0.0.0.0/0&state=invalid"] {
        let (st, v, _) = call(&r, "GET", &format!("/api/rpki/lookup?q={q}"), None, "").await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{q}: {v}");
        assert!(v["error"].as_str().unwrap().contains("default route"), "{q}: {v}");
    }
}

#[tokio::test]
async fn family_filter() {
    use irrd_bgp::wire::Segment::Seq;
    let (_d, r, s) = rpki_app();
    let mut rib = bgp_rib();
    announce(&mut rib, "rc2", &["2001:db8::/32"], vec![Seq(vec![65003, 65000])]);
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(rib));
    let prefixes = |list: &serde_json::Value| list.as_array().unwrap().iter().map(|r| r["prefix"].as_str().unwrap().to_string()).collect::<Vec<_>>();

    let (st, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000&family=6", None, "").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["filter"], json!({"family": 6, "state": null}));
    assert_eq!((prefixes(&v["prefixes"]), prefixes(&v["bgp"]["routes"])), (vec!["2001:db8::/32".to_string()], vec!["2001:db8::/32".to_string()]));
    assert_eq!((&v["irr_invalid"], &v["irr_invalid_total"]), (&json!([]), &json!(0)));
    assert_eq!((&v["summary"]["announced"]["prefixes"], &v["summary"]["irr_invalid"]), (&json!(2), &json!(1)), "summaries ignore the filters");

    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000&family=4", None, "").await;
    assert_eq!((prefixes(&v["prefixes"]), v["bgp"]["routes_total"].clone()), (vec!["192.0.2.0/24".to_string()], json!(2)));
    assert_eq!(v["irr_invalid_total"], 1);

    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=192.0.2.0/24&family=6", None, "").await;
    assert_eq!((&v["bgp"]["routes"], &v["bgp"]["routes_total"], &v["bgp"]["more_specific_total"]), (&json!([]), &json!(0), &json!(0)));
    assert_eq!((&v["rpki"]["covering"], &v["rpki"]["more_specific_total"], &v["irr"], &v["irr_total"]), (&json!([]), &json!(0), &json!([]), &json!(0)));
    assert_eq!((&v["summary"]["roas_covering"], &v["summary"]["irr_routes"], v["summary"]["routes"].as_array().unwrap().len()), (&json!(1), &json!(3), 1));
    // State filter on the IRR routes of a prefix.
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=192.0.2.0/24&state=invalid", None, "").await;
    assert_eq!((prefixes(&v["bgp"]["more_specific"]), &v["bgp"]["routes_total"], &v["irr_total"]), (vec!["192.0.2.128/25".to_string()], &json!(0), &json!(2)));

    // Empty means no filter; anything else unknown is refused.
    let (st, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000&family=&state=", None, "").await;
    assert_eq!((st, &v["filter"]), (StatusCode::OK, &json!({"family": null, "state": null})));
    for bad in ["family=5", "family=v4", "state=bogus", "state=invalid_asn"] {
        let (st, v, _) = call(&r, "GET", &format!("/api/rpki/lookup?q=AS65000&{bad}"), None, "").await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {v}");
        assert!(v["error"].is_string(), "{bad}");
    }
}

/// A short prefix with a state filter scans a bounded number of more-specific routes and says when it
/// stopped, rather than running past the budget.
#[tokio::test]
async fn short_prefix_state_filter_is_bounded() {
    let (_d, r, s) = app(WebConfig::default(), true);
    let prefixes: Vec<String> = (0..50).map(|i| format!("10.{i}.0.0/16")).collect();
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(rib_from(&prefixes)));
    // 10.0-31 valid, 10.32-49 invalid.
    s.engine.set_rpki_view(view_of(&[vrp("10.0.0.0/11", 65000, 16, None), vrp("10.32.0.0/11", 65009, 16, None)]));
    let lookup = |q: &str, scan: usize| {
        let q = crate::rpki_api::LookupQuery { q: q.into(), limit: None, family: None, state: Some("invalid".into()) };
        crate::rpki_api::lookup_now(&s, &q, scan).unwrap()
    };
    let v = lookup("0.0.0.0/1", 20);
    assert_eq!((&v["bgp"]["more_specific_total"], &v["bgp"]["more_specific_truncated"]), (&json!(0), &json!(true)));
    assert_eq!(v["summary"]["more_specific_routes"], 50, "the summary is exact: counted, not scanned");
    let v = lookup("0.0.0.0/1", 40);
    assert_eq!((v["bgp"]["more_specific"].as_array().unwrap().len(), &v["bgp"]["more_specific_truncated"]), (8, &json!(true)));
    // The same bound for the routes of an AS.
    let v = lookup("AS65000", 20);
    assert_eq!((&v["bgp"]["routes_total"], &v["bgp"]["routes_truncated"]), (&json!(0), &json!(true)));
    // The served bound is far above this: all of it.
    let (st, v, _) = call(&r, "GET", "/api/rpki/lookup?q=0.0.0.0/1&state=invalid&limit=5", None, "").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!((v["bgp"]["more_specific"].as_array().unwrap().len(), &v["bgp"]["more_specific_total"], &v["bgp"]["more_specific_truncated"]), (5, &json!(18), &json!(false)));
    assert!(v["bgp"]["more_specific"].as_array().unwrap().iter().all(|r| r["state"] == "invalid_asn"));
}

#[tokio::test]
async fn search_route_bgp_column() {
    // BGP off: route objects say so with null.
    let (_d, r, _) = rpki_app();
    let (_, v, _) = call(&r, "GET", "/api/search?q=192.0.2.0/24", None, "").await;
    assert_eq!(v["exact"][0]["pk"], "192.0.2.0/24AS65000");
    assert_eq!(v["exact"][0]["bgp"], json!(null));
    assert!(v["exact"][0].as_object().unwrap().contains_key("bgp"));

    let (_d, r, s) = rpki_app();
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(bgp_rib()));
    let (_, v, _) = call(&r, "GET", "/api/search?q=192.0.2.0/24", None, "").await;
    let bgp = |list: &str, pk: &str, source: &str| {
        v[list].as_array().unwrap().iter().find(|o| o["pk"] == pk && o["source"] == source).unwrap_or_else(|| panic!("{pk} in {list}: {v}"))["bgp"].clone()
    };
    // Announced by its origin, from two sessions: the origin once.
    assert_eq!(bgp("exact", "192.0.2.0/24AS65000", "T"), json!({"seen": true, "origins": [{"asn": 65000, "state": "valid"}]}));
    // Announced, but by another origin than the object's.
    assert_eq!(bgp("exact", "192.0.2.0/24AS65009", "T"), json!({"seen": false, "origins": [{"asn": 65000, "state": "valid"}]}));
    assert_eq!(bgp("more_specific", "192.0.2.128/25AS65000", "T"), json!({"seen": false, "origins": [{"asn": 65001, "state": "invalid_asn"}]}));
    let (_, v, _) = call(&r, "GET", "/api/search?q=2001:db8::/32", None, "").await;
    assert_eq!(v["exact"][0]["bgp"], json!({"seen": false, "origins": []}));

    // Only route objects in prefix searches get the column.
    let (_, v, _) = call(&r, "GET", "/api/search?q=AS65000", None, "").await;
    assert!(v["objects"].as_array().unwrap().iter().all(|o| o.get("bgp").is_none()), "{v}");

    // Without RPKI data the state is unknown.
    let (_d, r, s) = app(WebConfig::default(), true);
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(bgp_rib()));
    let (_, v, _) = call(&r, "GET", "/api/search?q=192.0.2.0/24", None, "").await;
    assert_eq!(v["exact"][0]["bgp"], json!({"seen": true, "origins": [{"asn": 65000, "state": "unknown"}]}));
}

/// Without a state filter, a short prefix copies only what the page shows, whatever the scan bound, and
/// its totals are the RIB's exact counts: nothing truncated.
#[tokio::test]
async fn unfiltered_short_prefix_copies_the_page_and_counts_exactly() {
    use irrd_bgp::wire::Segment::Seq;
    let (_d, _r, s) = app(WebConfig::default(), true);
    let mut rib = irrd_bgp::rib::Rib::new();
    let prefixes: Vec<String> = (0..30).map(|i| format!("10.{i}.0.0/16")).collect();
    let all: Vec<&str> = prefixes.iter().map(String::as_str).collect();
    // rc1 and rc2 agree on every prefix; rc2 differs on the first ten: 40 rows of 60 routes.
    announce(&mut rib, "rc1", &all, vec![Seq(vec![65001, 65000])]);
    announce(&mut rib, "rc2", &all[10..], vec![Seq(vec![65001, 65000])]);
    announce(&mut rib, "rc2", &all[..10], vec![Seq(vec![65002, 65000])]);
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(rib));
    let q = crate::rpki_api::LookupQuery { q: "0.0.0.0/1".into(), limit: Some(5), family: None, state: None };
    // A scan bound of 3 routes would cut a scan: an unfiltered lookup does not scan.
    let v = crate::rpki_api::lookup_now(&s, &q, 3).unwrap();
    let bgp = &v["bgp"];
    assert_eq!((bgp["more_specific"].as_array().unwrap().len(), &bgp["more_specific_total"], &bgp["more_specific_truncated"]), (5, &json!(40), &json!(false)), "{v}");
    assert_eq!(v["summary"]["more_specific_routes"], 40);
    assert_eq!(bgp["more_specific"][0]["sessions"], json!(["rc1"]), "a whole prefix: both of 10.0.0.0/16's rows");
    assert_eq!(bgp["more_specific"][1]["sessions"], json!(["rc2"]));
    let q = crate::rpki_api::LookupQuery { q: "10.20.0.0/16".into(), limit: Some(5), family: None, state: None };
    let v = crate::rpki_api::lookup_now(&s, &q, 3).unwrap();
    assert_eq!(v["bgp"]["routes"][0]["sessions"], json!(["rc1", "rc2"]));
    // The family filter cuts all or nothing of a prefix's more specifics, exactly too.
    let q = crate::rpki_api::LookupQuery { q: "0.0.0.0/1".into(), limit: Some(5), family: Some("6".into()), state: None };
    let v = crate::rpki_api::lookup_now(&s, &q, 3).unwrap();
    assert_eq!((&v["bgp"]["more_specific_total"], &v["bgp"]["more_specific_truncated"], &v["summary"]["more_specific_routes"]), (&json!(0), &json!(false), &json!(40)));
}

/// A state filter finds matches past the page; a scan that runs out of time stops and says so.
#[tokio::test]
async fn filtered_lookup_finds_matches_beyond_limit_within_the_deadline() {
    let prefixes: Vec<String> = (0..50).map(|i| format!("10.{i}.0.0/16")).collect();
    let roas = [vrp("10.0.0.0/11", 65000, 16, None), vrp("10.32.0.0/11", 65009, 16, None)];
    let (_d, r, s) = app(WebConfig::default(), true);
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(rib_from(&prefixes)));
    s.engine.set_rpki_view(view_of(&roas));
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=0.0.0.0/1&state=invalid&limit=3", None, "").await;
    let found: Vec<_> = v["bgp"]["more_specific"].as_array().unwrap().iter().map(|r| r["prefix"].as_str().unwrap().to_string()).collect();
    assert_eq!(found, ["10.32.0.0/16", "10.33.0.0/16", "10.34.0.0/16"]);
    assert_eq!((&v["bgp"]["more_specific_total"], &v["bgp"]["more_specific_truncated"], &v["summary"]["more_specific_routes"]), (&json!(18), &json!(false), &json!(50)));

    // No time at all: the request still answers, its scans cut and flagged.
    let (_d, r, s) = app_with(WebConfig::default(), true, Limits { max_query_time: Duration::ZERO, ..Default::default() });
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(rib_from(&prefixes)));
    s.engine.set_rpki_view(view_of(&roas));
    let (st, v, _) = call(&r, "GET", "/api/rpki/lookup?q=0.0.0.0/1&state=invalid", None, "").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["bgp"]["more_specific_truncated"], json!(true), "{v}");
    assert_eq!(v["summary"]["more_specific_routes"], 50, "the count needs no time");
    let (st, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000", None, "").await;
    assert_eq!((st, &v["bgp"]["routes_truncated"]), (StatusCode::OK, &json!(true)), "{v}");
}

/// An AS scan cut short (by the deadline or the scan bound) claims nothing about what it did not see: a
/// prefix it did not reach is neither announced nor not announced, and no ROA is counted as unused.
#[tokio::test]
async fn cut_as_scan_claims_nothing_it_did_not_see() {
    let prefixes: Vec<String> = (0..50).map(|i| format!("10.{i}.0.0/16")).collect();
    // 10.0.0.0/11 and 10.40.0.0/16 are in use; 172.16.0.0/16 is not.
    let roas = [vrp("10.0.0.0/11", 65000, 16, None), vrp("10.40.0.0/16", 65000, 16, None), vrp("172.16.0.0/16", 65000, 16, None)];
    let announced = |v: &serde_json::Value| -> Vec<(String, serde_json::Value)> {
        v["prefixes"].as_array().unwrap().iter().map(|r| (r["prefix"].as_str().unwrap().to_string(), r["announced"].clone())).collect()
    };

    // No time at all: nothing scanned.
    let (_d, r, s) = app_with(WebConfig::default(), true, Limits { max_query_time: Duration::ZERO, ..Default::default() });
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(rib_from(&prefixes)));
    s.engine.set_rpki_view(view_of(&roas));
    let (st, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000", None, "").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!((&v["summary"]["truncated"], &v["summary"]["roas_not_announced"]), (&json!(true), &json!(null)), "{v}");
    assert!(announced(&v).iter().all(|(_, a)| a.is_null()), "{v}");

    // Cut by the scan bound after three routes: those are announced, the rest unknown.
    let q = crate::rpki_api::LookupQuery { q: "AS65000".into(), limit: None, family: None, state: None };
    let (_d, _r, s) = app(WebConfig::default(), true);
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(rib_from(&prefixes)));
    s.engine.set_rpki_view(view_of(&roas));
    let v = crate::rpki_api::lookup_now(&s, &q, 3).unwrap();
    assert_eq!((&v["summary"]["truncated"], &v["summary"]["roas_not_announced"]), (&json!(true), &json!(null)), "{v}");
    let mut got = announced(&v);
    got.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        got,
        [
            ("10.0.0.0/11".to_string(), json!(true)),
            ("10.0.0.0/16".to_string(), json!(true)),
            ("10.1.0.0/16".to_string(), json!(true)),
            ("10.2.0.0/16".to_string(), json!(true)),
            ("10.40.0.0/16".to_string(), json!(null)),
            ("172.16.0.0/16".to_string(), json!(null)),
        ]
    );

    // The whole scan: exact, and the unused ROA is counted.
    let v = crate::rpki_api::lookup_now(&s, &q, 1000).unwrap();
    assert_eq!((&v["summary"]["truncated"], &v["summary"]["roas_not_announced"]), (&json!(false), &json!(1)), "{v}");
    let row = v["prefixes"].as_array().unwrap().iter().find(|r| r["prefix"] == "172.16.0.0/16").unwrap().clone();
    assert_eq!(row["announced"], json!(false));
}

/// Two origins announce one prefix, one valid and one invalid: the decisive line has one line per origin,
/// each with its reason, and the route table one row per path.
#[tokio::test]
async fn multi_origin_prefix_has_one_line_per_origin() {
    use irrd_bgp::wire::Segment::Seq;
    let (_d, r, s) = app(WebConfig::default(), true);
    s.engine.set_rpki_view(view_of(&[vrp("203.0.113.0/24", 65000, 24, None)]));
    let mut rib = irrd_bgp::rib::Rib::new();
    announce(&mut rib, "rc1", &["203.0.113.0/24"], vec![Seq(vec![65001, 65000])]);
    announce(&mut rib, "rc2", &["203.0.113.0/24"], vec![Seq(vec![65002, 65009])]);
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(rib));
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=203.0.113.0/24", None, "").await;
    let roa = json!({"prefix": "203.0.113.0/24", "asn": 65000, "max_length": 24, "ta": "ripe", "expires": null});
    assert_eq!(
        v["summary"]["routes"],
        json!([
            {"prefix": "203.0.113.0/24", "origin": 65000, "state": "valid", "roa": roa},
            {"prefix": "203.0.113.0/24", "origin": 65009, "state": "invalid_asn", "roa": null, "conflicts": [roa], "conflicts_total": 1},
        ])
    );
    let rows: Vec<_> = v["bgp"]["routes"].as_array().unwrap().iter().map(|r| (r["origin"].clone(), r["state"].clone(), r["sessions"].clone())).collect();
    assert_eq!(rows, [(json!(65000), json!("valid"), json!(["rc1"])), (json!(65009), json!("invalid_asn"), json!(["rc2"]))]);
}

/// Whether a default route covers the prefix is told whatever the filters cut from the route table.
#[tokio::test]
async fn default_route_survives_a_filter() {
    use irrd_bgp::wire::Segment::Seq;
    let (_d, r, s) = rpki_app();
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=203.0.113.0/24", None, "").await;
    assert_eq!(v["summary"]["default_route"], json!(null), "BGP view off");
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(bgp_rib()));
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=203.0.113.0/24", None, "").await;
    assert_eq!(v["summary"]["default_route"], json!(false));
    let mut rib = bgp_rib();
    announce(&mut rib, "rc1", &["0.0.0.0/0"], vec![Seq(vec![65002])]);
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(rib));
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=203.0.113.0/24&state=invalid", None, "").await;
    assert_eq!((&v["bgp"]["routes"], &v["summary"]["routes"], &v["summary"]["default_route"]), (&json!([]), &json!([]), &json!(true)), "{v}");
}

/// Before the first validator run only stored ROAs are known: no ASPA then means "not loaded",
/// never "has none", and the AS path carries no ASPA marks.
#[tokio::test]
async fn aspa_not_loaded_is_not_none() {
    use irrd_bgp::wire::Segment::Seq;
    let (_d, r, s) = app(WebConfig::default(), true);
    let mut rib = irrd_bgp::rib::Rib::new();
    announce(&mut rib, "rc1", &["192.0.2.0/24"], vec![Seq(vec![65001, 65000])]);
    s.engine.set_bgp(irrd_bgp::BgpView::from_rib(rib));
    let roas = [vrp("192.0.2.0/24", 65000, 24, None)];

    s.engine.set_rpki_view(Arc::new(irrd_core::rpki_view::RpkiView::roas_only(&roas)));
    for q in ["AS65000", "192.0.2.0/24"] {
        let (_, v, _) = call(&r, "GET", &format!("/api/rpki/lookup?q={q}"), None, "").await;
        assert_eq!(v["aspa_loaded"], json!(false), "{q}: {v}");
        assert!(v["bgp"]["routes"].as_array().unwrap().iter().all(|r| r["hops"] == json!([])), "{q}: no ASPA marks: {v}");
    }
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000", None, "").await;
    assert_eq!((&v["summary"]["aspa"], &v["summary"]["customers"], &v["summary"]["router_keys"]), (&json!(null), &json!(null), &json!(null)), "{v}");

    s.engine.set_rpki_view(view_of(&roas));
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000", None, "").await;
    assert_eq!((&v["aspa_loaded"], &v["summary"]["customers"], &v["summary"]["router_keys"]), (&json!(true), &json!(0), &json!(0)), "{v}");
    assert_eq!(v["bgp"]["routes"][0]["hops"].as_array().unwrap().len(), 1, "{v}");

    s.engine.clear_rpki_view();
    let (_, v, _) = call(&r, "GET", "/api/rpki/lookup?q=AS65000", None, "").await;
    assert_eq!(v["aspa_loaded"], json!(null), "no RPKI data at all: {v}");
}
