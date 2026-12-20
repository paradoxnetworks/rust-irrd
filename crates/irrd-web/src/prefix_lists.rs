//! Router prefix lists, as go-irr (github.com/JouanDeag/go-irr) serves them: `GET /{vendor}/{v4|v6}/{AS or
//! AS-SET}`, with go-irr's bgpq4 options (`-A -m 24|48 -R 24|48`, Junos as route-filters). The prefixes
//! come from this daemon's data as bgpq4 would fetch them (`!g`/`!6` for an AS, `!a` for a set), and
//! irrd_core::bgpq4, a port of bgpq4, turns them into router configuration. `?sources=` and `?name=`
//! work as in go-irr; results are cached. `/{vendor}/{af}/{target}/{sources}` is `?sources=` in the path.
//!
//! `/{vendor}/as-path-in/{target}` and `/as-path-out/` are bgpq4's `-f` and `-G` as-path filters, for the
//! ASes in the target (the AS itself, or a set's members as `!i set,1` gives them). bgpq4 takes the AS
//! the filter is for as their argument: `?asn=`, or the target when that is an AS.
use crate::Shared;
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use moka::sync::Cache;
use std::collections::HashMap;
use irrd_core::bgpq4::{generate, generate_as_path, special_asn, AsPath, Format};
use std::sync::Arc;
use std::time::Duration;

/// go-irr's vendors and the bgpq4 output each one asks for, then bgpq4's other outputs.
pub const VENDORS: &[(&str, Format)] = &[
    ("arista", Format::Arista),
    ("eos", Format::Arista),
    ("juniper", Format::JuniperRouteFilter),
    ("bird", Format::Bird),
    ("routeros6", Format::RouterOs6),
    ("routeros7", Format::RouterOs7),
    ("ios-xr", Format::IosXr),
    ("ext-acl", Format::CiscoExtAcl),
    ("cisco", Format::Cisco),
    ("json", Format::Json),
    ("junos-prefix-list", Format::JuniperPrefixList),
    ("junos-route-filter-list", Format::JuniperRouteFilterList),
    ("nokia", Format::Nokia),
    ("nokia-mdcli", Format::NokiaMd),
    ("srlinux", Format::NokiaSrl),
    ("huawei", Format::Huawei),
    ("huawei-xpl", Format::HuaweiXpl),
    ("openbgpd", Format::OpenBgpd),
    ("openbgpd-prefix-set", Format::OpenBgpdPrefixSet),
];

#[derive(Clone, Debug)]
pub struct PrefixListConfig {
    /// Default sources, in query order (the configuration's trusted set unless it says otherwise).
    pub sources: Vec<String>,
    /// go-irr's MATCH_PARENT: bgpq4 `-R 24` / `-R 48`.
    pub match_parent: bool,
    pub allow_source_override: bool,
    pub cache: Duration,
}

pub struct PrefixLists {
    pub cfg: PrefixListConfig,
    /// Finished lists.
    cache: Cache<String, Arc<String>>,
    /// The prefixes of an AS or set, by family, target and sources: what every list for it is made from.
    prefixes: Cache<String, Arc<Vec<irrd_core::Prefix>>>,
}

/// Why a list could not be made.
#[derive(Clone)]
enum Fail {
    /// The request's fault, or bgpq4's refusal of it.
    Bad(String),
    Limit(String),
    Internal,
    /// go-irr answers an empty list with a server error.
    Empty,
}

impl From<irrd_query::QueryError> for Fail {
    fn from(e: irrd_query::QueryError) -> Self {
        match e {
            irrd_query::QueryError::Limit(m) => Fail::Limit(m),
            irrd_query::QueryError::Invalid(m) => Fail::Bad(m),
            irrd_query::QueryError::Internal(e) => {
                tracing::error!(error = %e, "prefix list failed");
                Fail::Internal
            }
        }
    }
}

impl PrefixLists {
    pub fn new(cfg: PrefixListConfig) -> Self {
        let cache = Cache::builder().max_capacity(256 << 20).weigher(|k: &String, v: &Arc<String>| (k.len() + v.len()).min(u32::MAX as usize) as u32).time_to_live(cfg.cache).build();
        let prefixes = Cache::builder()
            .max_capacity(128 << 20)
            .weigher(|k: &String, v: &Arc<Vec<irrd_core::Prefix>>| (k.len() + v.len() * size_of::<irrd_core::Prefix>()).min(u32::MAX as usize) as u32)
            .time_to_live(cfg.cache)
            .build();
        PrefixLists { cfg, cache, prefixes }
    }
}

fn bad(msg: impl Into<String>) -> Response {
    (StatusCode::BAD_REQUEST, format!("{}\n", msg.into())).into_response()
}

/// go-irr's check after upper-casing and `_` to `:`: `^AS[A-Z0-9:-]{1,48}$`.
fn valid_target(t: &str) -> bool {
    t.len() >= 3 && t.len() <= 50 && t.starts_with("AS") && t[2..].bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b':' || b == b'-')
}

/// A list name goes into router configuration, so only plain identifier characters.
fn valid_name(n: &str) -> bool {
    (1..=64).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

/// go-irr's EOS variant: bgpq4's Arista list without the header lines.
fn strip_eos_headers(out: &str) -> String {
    let skip = |s: &str, n: usize| s.splitn(n + 1, '\n').nth(n).unwrap_or("").to_string();
    let rest = skip(out, 2);
    if rest.contains("deny") {
        skip(&rest, 1)
    } else {
        rest
    }
}

/// `/{vendor}/{af}/{target}/{sources}`: `?sources=` in the path, for clients that cannot send a query
/// string (Arista EOS `source` URLs). Our addition to go-irr's URLs.
pub async fn handle_path_sources(st: State<Shared>, vendor: &'static str, Path((af, target, sources)): Path<(String, String, String)>, Query(mut q): Query<HashMap<String, String>>) -> Response {
    if q.insert("sources".into(), sources).is_some() {
        return bad("sources are given in the path and in ?sources=: use one");
    }
    handle(st, Path((vendor.to_string(), af, target)), Query(q)).await
}

pub async fn handle(State(s): State<Shared>, Path((vendor, af, target)): Path<(String, String, String)>, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(pl) = s.prefix_lists.as_ref() else { return StatusCode::NOT_FOUND.into_response() };
    let vendor = vendor.to_lowercase();
    let Some(&(_, format)) = VENDORS.iter().find(|(v, _)| *v == vendor) else { return StatusCode::NOT_FOUND.into_response() };
    let (v6, max_len, as_path) = match af.to_lowercase().as_str() {
        "v4" => (false, 24u32, None),
        "v6" => (true, 48u32, None),
        "as-path-in" => (false, 0, Some(AsPath::Input)),
        "as-path-out" => (false, 0, Some(AsPath::Output)),
        _ => return bad("expected v4, v6, as-path-in or as-path-out"),
    };
    let target = target.to_uppercase().replace('_', ":");
    if !valid_target(&target) {
        return bad("expected an AS number (AS65000) or an as-set (AS-EXAMPLE, AS65000:AS-EXAMPLE)");
    }
    // `-A`, as go-irr always passes it, unless `?aggregate=` says otherwise. Junos prefix-lists are the
    // exception: bgpq4 refuses -A (and -R) for them, so they default to neither.
    let plain = format == Format::JuniperPrefixList;
    let aggregate = match q.get("aggregate").map(|v| v.to_ascii_lowercase()) {
        None => !plain,
        Some(v) if ["1", "true", "yes", "y", "on"].contains(&v.as_str()) => true,
        Some(v) if ["0", "false", "no", "n", "off"].contains(&v.as_str()) => false,
        Some(_) => return bad("aggregate must be true or false"),
    };
    let name = q.get("name").map(String::as_str).filter(|n| !n.is_empty());
    if name.is_some_and(|n| !valid_name(n)) {
        return bad("name may use letters, digits, '_', '-' and '.', up to 64 characters");
    }
    // bgpq4 -l: the name goes in at generation (OpenBGPD prints a list called anything but NN differently).
    let name = name.unwrap_or("NN").to_string();
    let is_set = target.starts_with("AS-") || target.split_once(':').is_some_and(|(_, rest)| rest.starts_with("AS-"));
    let asn = match (as_path, q.get("asn").filter(|v| !v.is_empty())) {
        (None, _) => 0,
        (Some(_), Some(v)) => match v.to_uppercase().strip_prefix("AS").unwrap_or(&v.to_uppercase()).parse::<u32>() {
            Ok(a) if (1..=irrd_core::bgpq4::MAX_ASN).contains(&a) => a,
            _ => return bad(format!("Invalid AS number: {v}")),
        },
        (Some(_), None) if !is_set => match target[2..].parse::<u32>() {
            Ok(a) if (1..=irrd_core::bgpq4::MAX_ASN).contains(&a) => a,
            _ => return bad(format!("Invalid AS number: {}", &target[2..])),
        },
        (Some(_), None) => return bad("an as-path filter for a set needs ?asn=, the AS it is for (bgpq4 -f/-G)"),
    };
    let known = s.engine.source_names();
    let mut sources: Vec<String> = match q.get("sources").filter(|v| !v.is_empty()) {
        Some(_) if !pl.cfg.allow_source_override => return (StatusCode::FORBIDDEN, "choosing sources is disabled on this server\n").into_response(),
        Some(v) => {
            let mut out = vec![];
            for src in v.split(',').map(|x| x.trim().to_uppercase()).filter(|x| !x.is_empty()) {
                if !known.contains(&src) {
                    return bad(format!("unknown source: {src}"));
                }
                if !out.contains(&src) {
                    out.push(src);
                }
            }
            out
        }
        None if pl.cfg.sources.is_empty() => {
            return (StatusCode::SERVICE_UNAVAILABLE, "no default sources for prefix lists on this server: choose them with ?sources=\n").into_response();
        }
        None => pl.cfg.sources.clone(),
    };
    sources.dedup();
    // Order-independent key, as go-irr.
    let mut sorted = sources.clone();
    sorted.sort();
    let key = format!("{vendor}/{af}/{target}/{aggregate}/{asn}/{name}/{}", sorted.join(","));

    let output = match pl.cache.get(&key) {
        Some(o) => o,
        None => {
            let _slot = crate::QUERY_SLOTS.acquire().await;
            let (st, k, list_name, vendor) = (s.clone(), key, name, vendor.clone());
            let match_parent = pl.cfg.match_parent && !plain;
            let prefix_key = format!("{v6}/{target}/{}", sorted.join(","));
            let made = tokio::task::spawn_blocking(move || {
                let pl = st.prefix_lists.as_ref().expect("checked above");
                let engine = &st.engine;
                // One request makes a list; others asking for the same one meanwhile wait for it.
                pl.cache.try_get_with(k, || -> Result<Arc<String>, Fail> {
                    let text = if let Some(kind) = as_path {
                        // An AS is itself; a set is its members as `!i set,1` lists them (bgpq4 skips the rest).
                        let asns: Vec<u32> = if is_set {
                            engine.members_for_set(&sources, &target, true, 0, &[], None)?.iter().filter_map(|m| m.strip_prefix("AS")?.parse().ok()).collect()
                        } else {
                            target[2..].parse::<u32>().into_iter().collect()
                        };
                        generate_as_path(asns, kind, format, asn, &list_name)
                    } else {
                        // The expansion is the costly part and the same for every vendor, name and option.
                        let prefixes = pl
                            .prefixes
                            .try_get_with(prefix_key, || -> Result<_, Fail> {
                                let family = Some(if v6 { 6 } else { 4 });
                                // main.c: "AS-..." or "ASn:AS-..." is a set (expanded with !a); "ASn" an AS (!g / !6).
                                Ok(Arc::new(if is_set {
                                    engine.routes_for_as_set(&sources, &target, family, &[])?.into_iter().collect()
                                } else {
                                    match target[2..].parse::<u32>() {
                                        Ok(asn) if !special_asn(asn) => engine.routes_for_origin(&sources, asn, family)?.into_iter().collect(),
                                        _ => vec![],
                                    }
                                }))
                            })
                            .map_err(|e| (*e).clone())?;
                        generate(prefixes.iter().copied(), v6, format, max_len, match_parent.then_some(max_len), aggregate, &list_name)
                    }
                    .map_err(Fail::Bad)?;
                    let text = if vendor == "eos" { strip_eos_headers(&text) } else { text };
                    let text = text.trim();
                    // go-irr: BIRD expects an empty list rather than nothing; any other empty answer (only /eos/
                    // has one: the header-less form of an empty list) is its "Internal Server Error".
                    match (text.is_empty(), vendor.as_str()) {
                        (true, "bird") => Ok(Arc::new(format!("{list_name} = [];\n"))),
                        (true, _) => Err(Fail::Empty),
                        _ => Ok(Arc::new(format!("{text}\n"))),
                    }
                })
            })
            .await;
            match made {
                Ok(Ok(o)) => o,
                Ok(Err(e)) => {
                    return match &*e {
                        Fail::Bad(m) => bad(m.as_str()),
                        Fail::Limit(m) => (StatusCode::UNPROCESSABLE_ENTITY, format!("{m}\n")).into_response(),
                        Fail::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response(),
                        Fail::Empty => (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error\n").into_response(),
                    }
                }
                Err(e) => {
                    tracing::error!(error = %e, "prefix list task failed");
                    return (StatusCode::INTERNAL_SERVER_ERROR, "internal error\n").into_response();
                }
            }
        }
    };
    let body = output.as_str().to_string();
    let kind = if vendor == "json" { "application/json" } else { "text/plain; charset=utf-8" };
    ([(header::CONTENT_TYPE, kind), (header::CACHE_CONTROL, "public, max-age=60")], body).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inputs_and_eos() {
        for ok in ["AS65000", "AS-EXAMPLE", "AS65000:AS-CUST", "AS1"] {
            assert!(valid_target(ok), "{ok}");
        }
        for bad in ["AS", "65000", "AS-X;rm", "AS-X Y", "as-x", &format!("AS{}", "1".repeat(49))] {
            assert!(!valid_target(bad), "{bad}");
        }
        assert!(valid_name("PL-CUST_1.v4"));
        assert!(!valid_name("x\nno ip prefix-list"));
        assert!(!valid_name(""));
        // bgpq4 -e output, as go-irr strips it for /eos/.
        let out = "no ip prefix-list NN\nip prefix-list NN\n    seq 1 permit 192.0.2.0/24\n";
        assert_eq!(strip_eos_headers(out), "    seq 1 permit 192.0.2.0/24\n");
        let empty = "no ip prefix-list NN\nip prefix-list NN\n    seq 1 deny 0.0.0.0/0\n";
        assert_eq!(strip_eos_headers(empty), "");
    }
}
