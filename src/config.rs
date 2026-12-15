//! TOML configuration with environment overrides. See `config/example.toml` for every setting.
use anyhow::{bail, Context, Result};
use irrd_mirror::SourceConfig;
use serde::{Deserialize, Deserializer};
use std::path::{Component, Path, PathBuf};

fn de_list<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::One(s) => vec![s],
        OneOrMany::Many(v) => v,
    })
}

#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Server {
    #[serde(deserialize_with = "de_list")]
    pub whois_listen: Vec<String>,
    pub http_listen: String,
    /// HTTP connections open at once; further ones are closed.
    pub http_max_connections: usize,
    pub whois_max_connections: usize,
    /// WHOIS connections one client (an IPv4 address or an IPv6 /64) may have open; 0: no limit of its own.
    pub whois_max_connections_per_client: usize,
    /// WHOIS queries of one client answered at once; its further ones wait. 0: no limit of its own.
    pub whois_max_queries_per_client: usize,
    pub whois_idle_timeout_seconds: u64,
    pub whois_rate_limit_qps: f64,
    pub whois_rate_limit_burst: f64,
    pub whois_max_query_bytes: usize,
    /// Log a WHOIS connection whose time (answering, sending, waiting for the client) adds up to this; 0 disables.
    pub whois_slow_log_seconds: f64,
    /// Run log lines as JSON instead of text.
    pub log_json: bool,
}

impl Default for Server {
    fn default() -> Self {
        Server {
            whois_listen: vec!["[::]:43".into()],
            http_listen: "[::]:8080".into(),
            http_max_connections: 10_000,
            whois_max_connections: 10_000,
            whois_max_connections_per_client: 1000,
            whois_max_queries_per_client: 250,
            whois_idle_timeout_seconds: 30,
            whois_rate_limit_qps: 0.0,
            whois_rate_limit_burst: 100.0,
            whois_max_query_bytes: 64 * 1024,
            whois_slow_log_seconds: 2.0,
            log_json: false,
        }
    }
}

#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Storage {
    pub engine: String,
    pub path: String,
    pub block_cache_mb: usize,
    pub write_buffer_mb: usize,
}

impl Default for Storage {
    fn default() -> Self {
        Storage { engine: "rocksdb".into(), path: "/var/lib/rust-irrd".into(), block_cache_mb: 256, write_buffer_mb: 64 }
    }
}

#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Performance {
    pub query_cache_mb: u64,
    /// KiB of object text per import write batch, and per chunk handed to the parser threads.
    pub import_batch_size: usize,
    pub import_threads: usize,
    pub max_concurrent_queries: usize,
    /// NRTMv3 operations per atomic commit.
    pub nrtm_group_size: usize,
}

impl Default for Performance {
    fn default() -> Self {
        Performance { query_cache_mb: 256, import_batch_size: 10_000, import_threads: 8, max_concurrent_queries: 1000, nrtm_group_size: 1000 }
    }
}

#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub max_set_depth: usize,
    pub max_set_members: usize,
    pub max_query_seconds: u64,
    pub max_response_mb: usize,
    /// Object text all WHOIS and GraphQL answers in progress may hold together; a query that would pass it fails.
    pub max_total_response_mb: usize,
    pub max_object_mb: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_set_depth: 256, max_set_members: 5_000_000, max_query_seconds: 60, max_response_mb: 512, max_total_response_mb: 2048, max_object_mb: 16 }
    }
}

#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Mirroring {
    pub enabled: bool,
    pub poll_interval_seconds: u64,
    pub retry_interval_seconds: u64,
    pub max_backoff_seconds: u64,
    pub snapshot_refresh_interval_hours: u64,
    pub min_reload_interval_seconds: u64,
    pub nrtm_timeout_seconds: u64,
}

impl Default for Mirroring {
    fn default() -> Self {
        Mirroring {
            enabled: true,
            poll_interval_seconds: 300,
            retry_interval_seconds: 60,
            max_backoff_seconds: 3600,
            snapshot_refresh_interval_hours: 24,
            min_reload_interval_seconds: 3600,
            nrtm_timeout_seconds: 300,
        }
    }
}

#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Graphql {
    pub enabled: bool,
    pub playground: bool,
    pub max_depth: usize,
    pub max_complexity: usize,
    pub request_timeout_seconds: u64,
    pub max_request_kb: usize,
    pub max_response_mb: usize,
    pub auth_token: Option<String>,
}

impl Default for Graphql {
    fn default() -> Self {
        Graphql { enabled: true, playground: true, max_depth: 12, max_complexity: 10_000, request_timeout_seconds: 60, max_request_kb: 1024, max_response_mb: 256, auth_token: None }
    }
}

#[derive(Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Web {
    pub admin_token: Option<String>,
    pub allow_unauthenticated_admin: bool,
    /// Names this server on the first line of /v1/status/: "IRRD in <name> running version ...", as the
    /// nginx sub_filter in front of IRRd 4 used to. Unset: "IRRD version ...", as IRRd.
    pub status_server_name: Option<String>,
    pub branding: Branding,
}

/// How the dashboard names itself and whom it credits. All optional; unset, it says "rust-irrd".
#[derive(Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Branding {
    /// Shown in the header and page titles, e.g. "irr.fyi".
    pub name: Option<String>,
    /// Which server this is, shown at the foot of the dashboard: useful behind anycast. E.g. "site-01".
    pub node: Option<String>,
    /// A "Powered by" credit linking here, e.g. "https://example.net".
    pub powered_by_url: Option<String>,
    /// The credit's text, and the logo's alt text.
    pub powered_by_name: Option<String>,
    /// The words before the credit; "Powered by" unset. E.g. "Powered and hosted by".
    pub powered_by_label: Option<String>,
    /// What this service is, for the About page. Blank lines separate paragraphs.
    pub about: Option<String>,
    /// SVG or PNG logo files for the credit, for light and dark themes (dark falls back to light).
    pub logo: Option<String>,
    pub logo_dark: Option<String>,
}

#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct History {
    pub enabled: bool,
    pub max_age_hours: u64,
    pub max_disk_mb: u64,
}

impl Default for History {
    fn default() -> Self {
        History { enabled: true, max_age_hours: 7 * 24, max_disk_mb: 2048 }
    }
}

/// RPKI-aware mode, as IRRd's `rpki` settings. Off unless `roa_source` (a ROA export to download) or
/// `tal_dir` (the built-in validator) is set; exactly one of them.
#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Rpki {
    /// ROA export in the rpki-client/Routinator JSON format, e.g. https://rpki.gin.ntt.net/api/export.json.
    pub roa_source: Option<String>,
    /// Directory of `.tal` files: turns on the built-in validator (a port of rpki-client), which fetches and
    /// validates the RPKI repositories itself instead of downloading an export.
    pub tal_dir: Option<String>,
    /// The validator's repository cache. Default: `rpki-cache` under `storage.path`.
    pub cache_dir: Option<String>,
    /// The validator's hard limit for one run, seconds (rpki-client's `-s`; 0: none). A repository gets a
    /// quarter of it.
    pub validator_timeout_seconds: u64,
    /// Repositories the validator syncs at once.
    pub validator_max_parallel: usize,
    /// RFC 8416 SLURM file applied to the ROAs.
    pub slurm_source: Option<String>,
    /// Seconds between ROA imports.
    pub roa_import_timer: u64,
    /// Remarks of pseudo-IRR objects; `{asn}` and `{prefix}` are filled in.
    pub pseudo_irr_remarks: String,
    /// Position of the RPKI pseudo-source in default query order, as a source `priority`. Last by default,
    /// as IRRd without `sources_default`.
    pub priority: i32,
    pub timeout_seconds: u64,
    pub max_mb: u64,
    /// Serve the loaded VRPs and ASPAs to routers over RTR on these addresses (e.g. `"[::]:8282"`,
    /// StayRTR's default port). Empty: no RTR server.
    pub rtr_listen: Vec<String>,
    /// Routers served at once over all `rtr_listen` addresses; further connections are closed.
    pub rtr_max_clients: usize,
    /// Of those, the most to one client (an IPv4 address or an IPv6 /64); 0: no limit of its own.
    pub rtr_max_clients_per_client: usize,
    /// Timers sent to routers in End of Data, seconds (RFC 8210 section 6; StayRTR's defaults).
    pub rtr_refresh: u32,
    pub rtr_retry: u32,
    pub rtr_expire: u32,
}

impl Default for Rpki {
    fn default() -> Self {
        Rpki {
            roa_source: None,
            tal_dir: None,
            cache_dir: None,
            validator_timeout_seconds: irrd_rpki::fetch::DEFAULT_TIMEOUT.as_secs(),
            validator_max_parallel: irrd_rpki::fetch::DEFAULT_MAX_PARALLEL,
            slurm_source: None,
            roa_import_timer: 3600,
            pseudo_irr_remarks: irrd_core::rpki::DEFAULT_PSEUDO_IRR_REMARKS.into(),
            priority: i32::MAX,
            timeout_seconds: 300,
            max_mb: 1024,
            rtr_listen: vec![],
            rtr_max_clients: 1000,
            rtr_max_clients_per_client: 100,
            rtr_refresh: 3600,
            rtr_retry: 600,
            rtr_expire: 7200,
        }
    }
}

impl Rpki {
    /// RPKI-aware mode is on, by either source.
    pub fn enabled(&self) -> bool {
        self.roa_source.is_some() || self.tal_dir.is_some()
    }

    /// The validator's cache directory given `storage.path`.
    pub fn cache_dir(&self, storage_path: &str) -> std::path::PathBuf {
        match &self.cache_dir {
            Some(d) => d.into(),
            None => std::path::Path::new(storage_path).join("rpki-cache"),
        }
    }
}

/// Receive-only BGP sessions from route collectors, whose routes the RPKI explorer shows (irrd-bgp). Off
/// unless `listen` is set. Passive: the neighbours connect.
#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Bgp {
    /// Addresses to listen on, e.g. `["[::]:1179"]` (not 179: that stays with a BGP daemon on the same host). Empty: off.
    pub listen: Vec<String>,
    pub local_as: u32,
    pub router_id: Option<std::net::Ipv4Addr>,
    /// Hold time offered, seconds; a session uses the smaller of it and the neighbour's.
    pub hold_time: u16,
    /// Prefixes one session may hold; one more ends the session (Cease) and drops its routes.
    pub max_prefixes: usize,
    /// The memory budget of the RIB, all sessions together, in MB (2^20 bytes) of its estimated heap
    /// (`irrd_bgp_rib_bytes`): past it, the session with the largest share of it ends (Cease 6/8) and its routes go.
    pub max_rib_mb: usize,
    /// Communities that mark a blackhole route besides RFC 7999's 65535:666, as `"ASN:value"` (each 0 to
    /// 65535): routes carrying one are not stored.
    pub blackhole_communities: Vec<String>,
    /// The only addresses allowed to connect; any other connection is closed unread.
    pub neighbors: Vec<BgpNeighbor>,
}

impl Default for Bgp {
    fn default() -> Self {
        let d = irrd_bgp::Config::default();
        Bgp { listen: vec![], local_as: 0, router_id: None, hold_time: d.hold_time, max_prefixes: d.max_prefixes, max_rib_mb: d.max_rib_bytes >> 20, blackhole_communities: vec![], neighbors: vec![] }
    }
}

#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BgpNeighbor {
    /// The session's name in the explorer, the logs and the metrics.
    pub name: String,
    pub address: std::net::IpAddr,
    pub remote_as: u32,
}

/// A standard community `"ASN:value"` (RFC 1997), both halves 0 to 65535, as the 32 bits on the wire.
fn community(s: &str) -> Option<u32> {
    let (asn, value) = s.split_once(':')?;
    Some((u32::from(asn.parse::<u16>().ok()?) << 16) | u32::from(value.parse::<u16>().ok()?))
}

impl Bgp {
    pub fn to_bgp(&self) -> irrd_bgp::Config {
        irrd_bgp::Config {
            listen: self.listen.clone(),
            local_as: self.local_as,
            router_id: self.router_id.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED),
            hold_time: self.hold_time,
            max_prefixes: self.max_prefixes,
            max_rib_bytes: self.max_rib_mb.saturating_mul(1 << 20),
            // validate() refused whatever does not parse
            blackhole_communities: self.blackhole_communities.iter().filter_map(|c| community(c)).collect(),
            neighbors: self.neighbors.iter().map(|n| irrd_bgp::Neighbor { name: n.name.clone(), address: n.address, remote_as: n.remote_as }).collect(),
        }
    }

    fn validate(&self) -> Result<()> {
        let (mut names, mut addrs) = (std::collections::HashSet::new(), std::collections::HashSet::new());
        for n in &self.neighbors {
            if n.name.trim().is_empty() {
                bail!("bgp.neighbors: every neighbour needs a name");
            }
            if !names.insert(&n.name) {
                bail!("bgp.neighbors name {} is configured twice", n.name);
            }
            // An IPv4-mapped IPv6 address is the IPv4 address: connections are matched that way.
            let a = n.address.to_canonical();
            if !addrs.insert(a) {
                bail!("bgp.neighbors address {a} is configured twice");
            }
            if n.remote_as == 0 {
                bail!("bgp.neighbors {}: remote_as must not be 0", n.name);
            }
        }
        if self.hold_time < 3 {
            bail!("bgp.hold_time must be at least 3 seconds (RFC 4271; 0, no hold timer, is not offered: a dead neighbour would keep its routes)");
        }
        if self.max_prefixes == 0 {
            bail!("bgp.max_prefixes must be at least 1");
        }
        if self.max_rib_mb == 0 {
            bail!("bgp.max_rib_mb must be at least 1");
        }
        if let Some(c) = self.blackhole_communities.iter().find(|c| community(c).is_none()) {
            bail!("bgp.blackhole_communities: {c:?} is not a community, e.g. \"64500:666\"");
        }
        if !self.listen.is_empty() {
            if self.neighbors.is_empty() {
                bail!("bgp.listen needs at least one [[bgp.neighbors]]: connections from any other address are refused");
            }
            for a in &self.listen {
                a.parse::<std::net::SocketAddr>().map_err(|_| anyhow::anyhow!("bgp.listen address {a} is not an address and port, e.g. [::]:1179"))?;
            }
            if self.local_as == 0 {
                bail!("bgp.local_as must be set when bgp.listen is");
            }
            if self.router_id.is_none_or(|r| r.is_unspecified()) {
                bail!("bgp.router_id must be set (an IPv4 address other than 0.0.0.0) when bgp.listen is");
            }
        }
        Ok(())
    }
}

#[derive(Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: Server,
    #[serde(default)]
    pub storage: Storage,
    #[serde(default)]
    pub performance: Performance,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub mirroring: Mirroring,
    #[serde(default)]
    pub graphql: Graphql,
    #[serde(default)]
    pub web: Web,
    #[serde(default)]
    pub history: History,
    #[serde(default)]
    pub rpki: Rpki,
    #[serde(default)]
    pub scopefilter: ScopeFilterConfig,
    #[serde(default)]
    pub prefix_lists: PrefixLists,
    #[serde(default)]
    pub bgp: Bgp,
    #[serde(default)]
    pub sources: Vec<SourceConfig>,
}

/// go-irr style prefix lists over HTTP (`/arista/v4/AS-EXAMPLE`, ...), generated natively.
#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct PrefixLists {
    pub enabled: bool,
    /// Sources used when a request names none. Unset: the trusted ones, TRUSTED_PREFIX_LIST_SOURCES
    /// that are enabled; `[]`: every source, in query order.
    pub sources: Option<Vec<String>>,
    /// go-irr's MATCH_PARENT (bgpq4 `-R 24` / `-R 48`).
    pub match_parent: bool,
    /// Let requests choose sources with `?sources=` (go-irr's ALLOW_SOURCE_OVERRIDE).
    pub allow_source_override: bool,
    pub cache_seconds: u64,
}

impl Default for PrefixLists {
    fn default() -> Self {
        PrefixLists { enabled: true, sources: None, match_parent: true, allow_source_override: true, cache_seconds: 300 }
    }
}

/// Where a registration is checked against the holder of the address space: RPKI (signed ROAs) and the
/// five RIRs' own databases. Third-party IRRs (RADB, ALTDB, NTTCOM, ...) accept objects without that check.
pub const TRUSTED_PREFIX_LIST_SOURCES: &[&str] = &["RPKI", "RIPE", "ARIN", "APNIC", "AFRINIC", "LACNIC"];

impl PrefixLists {
    /// The default sources in query order, given every source's name in that order.
    pub fn default_sources(&self, all: &[String]) -> Vec<String> {
        match &self.sources {
            None => all.iter().filter(|s| TRUSTED_PREFIX_LIST_SOURCES.contains(&s.as_str())).cloned().collect(),
            Some(list) if list.is_empty() => all.to_vec(),
            Some(list) => {
                let wanted: Vec<String> = list.iter().map(|s| s.to_uppercase()).collect();
                all.iter().filter(|s| wanted.contains(s)).cloned().collect()
            }
        }
    }
}

/// IRRd's `scopefilter`: route, route6 and aut-num objects for these prefixes (overlapping) or AS numbers
/// (single, or `"start-end"`) are out of scope and hidden like RPKI-invalid routes. Empty: off.
#[derive(Deserialize, Debug, Clone, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ScopeFilterConfig {
    #[serde(default)]
    pub prefixes: Vec<String>,
    #[serde(default)]
    pub asns: Vec<AsnSpec>,
}

/// An AS number or range, as a TOML integer or string.
#[derive(Deserialize, Debug, Clone, PartialEq)]
#[serde(untagged)]
pub enum AsnSpec {
    Num(u32),
    Text(String),
}

impl ScopeFilterConfig {
    pub fn build(&self) -> Result<irrd_core::scope::ScopeFilter> {
        let asns: Vec<String> = self.asns.iter().map(|a| match a { AsnSpec::Num(n) => n.to_string(), AsnSpec::Text(t) => t.clone() }).collect();
        irrd_core::scope::ScopeFilter::new(&self.prefixes, &asns).map_err(anyhow::Error::msg)
    }
}

/// `snapshot_url` accepts a string in TOML; the worker needs a list. Normalised before deserialising.
fn normalise_sources(root: &mut toml::Value) {
    if let Some(sources) = root.get_mut("sources").and_then(|s| s.as_array_mut()) {
        for s in sources {
            if let Some(tbl) = s.as_table_mut() {
                if let Some(toml::Value::String(u)) = tbl.get("snapshot_url").cloned() {
                    tbl.insert("snapshot_url".into(), toml::Value::Array(vec![toml::Value::String(u)]));
                }
            }
        }
    }
}

/// `RUST_IRRD__SECTION__KEY=value` overrides a setting, `RUST_IRRD__SOURCES__RADB__KEY=value` one source's.
/// Values are parsed as TOML when they can be, else taken as strings.
fn apply_env(root: &mut toml::Value, vars: impl Iterator<Item = (String, String)>) -> Result<()> {
    for (k, v) in vars {
        let Some(path) = k.strip_prefix("RUST_IRRD__") else { continue };
        let parts: Vec<String> = path.split("__").map(str::to_lowercase).collect();
        let value = format!("v = {v}").parse::<toml::Table>().ok().and_then(|mut t| t.remove("v")).unwrap_or(toml::Value::String(v));
        if parts.first().map(String::as_str) == Some("sources") {
            let [_, name, key] = parts.as_slice() else { bail!("{k}: expected RUST_IRRD__SOURCES__<NAME>__<KEY>") };
            let sources = root.get_mut("sources").and_then(|s| s.as_array_mut()).with_context(|| format!("{k}: no sources configured"))?;
            let source = sources
                .iter_mut()
                .find(|s| s.get("name").and_then(|n| n.as_str()).is_some_and(|n| n.eq_ignore_ascii_case(name)))
                .with_context(|| format!("{k}: no source named {name}"))?;
            source.as_table_mut().context("source is not a table")?.insert(key.clone(), value);
        } else {
            let (last, parents) = parts.split_last().with_context(|| format!("{k}: empty path"))?;
            let mut cur = root.as_table_mut().context("config root")?;
            for p in parents {
                cur = cur
                    .entry(p.clone())
                    .or_insert_with(|| toml::Value::Table(Default::default()))
                    .as_table_mut()
                    .with_context(|| format!("{k}: {p} is not a section"))?;
            }
            cur.insert(last.clone(), value);
        }
    }
    Ok(())
}

pub fn parse(text: &str, vars: impl Iterator<Item = (String, String)>) -> Result<Config> {
    let mut root: toml::Value = toml::from_str(text).context("configuration is not valid TOML")?;
    apply_env(&mut root, vars)?;
    normalise_sources(&mut root);
    let cfg: Config = root.try_into().context("invalid configuration")?;
    let mut names = std::collections::HashSet::new();
    for s in &cfg.sources {
        s.validate().map_err(anyhow::Error::msg)?;
        if !names.insert(&s.name) {
            bail!("source {} is configured twice", s.name);
        }
    }
    if cfg.rpki.roa_source.is_some() && cfg.rpki.tal_dir.is_some() {
        bail!("set only one of rpki.roa_source and rpki.tal_dir: a ROA export to download, or the built-in validator");
    }
    if cfg.rpki.tal_dir.is_none() && cfg.rpki.cache_dir.is_some() {
        bail!("rpki.cache_dir needs rpki.tal_dir (the built-in validator)");
    }
    let validator_defaults = Rpki::default();
    if cfg.rpki.tal_dir.is_none()
        && (cfg.rpki.validator_timeout_seconds != validator_defaults.validator_timeout_seconds
            || cfg.rpki.validator_max_parallel != validator_defaults.validator_max_parallel)
    {
        bail!("rpki.validator_timeout_seconds and rpki.validator_max_parallel need rpki.tal_dir (the built-in validator)");
    }
    if cfg.rpki.validator_max_parallel == 0 {
        bail!("rpki.validator_max_parallel must be at least 1");
    }
    if let Some(tal_dir) = &cfg.rpki.tal_dir {
        check_cache_dir(&cfg.rpki.cache_dir(&cfg.storage.path), Path::new(&cfg.storage.path), Path::new(tal_dir))?;
    }
    if cfg.rpki.enabled() {
        if cfg.sources.iter().any(|s| s.name.eq_ignore_ascii_case(irrd_core::rpki::PSEUDO_SOURCE)) {
            bail!("source name {} is reserved for the RPKI pseudo-source while rpki.roa_source or rpki.tal_dir is set", irrd_core::rpki::PSEUDO_SOURCE);
        }
        if cfg.rpki.roa_import_timer == 0 {
            bail!("rpki.roa_import_timer must be at least 1 second");
        }
    } else if !cfg.rpki.rtr_listen.is_empty() {
        bail!("rpki.rtr_listen needs rpki.roa_source or rpki.tal_dir: the RTR server serves the ROAs loaded from it");
    }
    // RFC 8210 section 6 ranges.
    let r = &cfg.rpki;
    if !(1..=86400).contains(&r.rtr_refresh) || !(1..=7200).contains(&r.rtr_retry) || !(600..=172800).contains(&r.rtr_expire) {
        bail!("rpki.rtr_refresh must be 1-86400, rtr_retry 1-7200 and rtr_expire 600-172800 seconds (RFC 8210 section 6)");
    }
    // Also the parse chunk: a few objects per chunk are parsed on one thread, and 0 means one at a time.
    if cfg.performance.import_batch_size < 64 {
        bail!("performance.import_batch_size is in KiB and must be at least 64");
    }
    if cfg.server.http_max_connections < 2 {
        bail!("server.http_max_connections must be at least 2");
    }
    if r.rtr_max_clients == 0 {
        bail!("rpki.rtr_max_clients must be at least 1");
    }
    // These size semaphores, which panic above their maximum.
    for (key, n) in [
        ("server.whois_max_connections", cfg.server.whois_max_connections),
        ("server.whois_max_queries_per_client", cfg.server.whois_max_queries_per_client),
        ("performance.max_concurrent_queries", cfg.performance.max_concurrent_queries),
        ("rpki.rtr_max_clients", r.rtr_max_clients),
    ] {
        if n > tokio::sync::Semaphore::MAX_PERMITS {
            bail!("{key} is too large");
        }
    }
    if r.rtr_expire <= r.rtr_refresh || r.rtr_expire <= r.rtr_retry {
        bail!("rpki.rtr_expire must be longer than rtr_refresh and rtr_retry (RFC 8210 section 6)");
    }
    cfg.scopefilter.build()?;
    cfg.bgp.validate()?;
    for s in cfg.prefix_lists.sources.iter().flatten() {
        let known = s.eq_ignore_ascii_case(irrd_core::rpki::PSEUDO_SOURCE) || cfg.sources.iter().any(|c| c.enabled && c.name.eq_ignore_ascii_case(s));
        if !known {
            bail!("prefix_lists.sources: {s} is not an enabled source");
        }
    }
    let b = &cfg.web.branding;
    if let Some(u) = &b.powered_by_url {
        if !(u.starts_with("https://") || u.starts_with("http://")) {
            bail!("web.branding.powered_by_url must be an http(s) URL");
        }
    }
    for f in [&b.logo, &b.logo_dark].into_iter().flatten() {
        if !(f.ends_with(".svg") || f.ends_with(".png")) {
            bail!("web.branding logo {f}: only .svg and .png files are served");
        }
        std::fs::metadata(f).with_context(|| format!("web.branding logo {f}"))?;
    }
    if cfg.storage.engine != "rocksdb" {
        bail!("storage.engine {:?}: this release supports rocksdb (see docs/BENCHMARKS.md for why)", cfg.storage.engine);
    }
    if cfg.web.allow_unauthenticated_admin && cfg.web.admin_token.is_some() {
        bail!("web.allow_unauthenticated_admin contradicts web.admin_token");
    }
    Ok(cfg)
}

/// Ruling R24: a validator run deletes everything in its cache that it did not use, so the cache must be a
/// directory of its own. Refused: the cache is `storage.path` or contains it (the database would go), or it is
/// `tal_dir`, contains it or is inside it (the TALs would go, or the cache would be read as TALs). The cache
/// inside `storage.path` is allowed: the default is `rpki-cache` there. Paths are compared as they resolve:
/// canonicalised (symlinks followed) where they exist, else made absolute and normalised lexically.
fn check_cache_dir(cache: &Path, storage: &Path, tal_dir: &Path) -> Result<()> {
    let (c, s, t) = (resolve_path(cache), resolve_path(storage), resolve_path(tal_dir));
    if s.starts_with(&c) {
        bail!(
            "rpki.cache_dir {} must not be storage.path or contain it: a validator run deletes everything in its \
             cache that it did not use. Give the cache a directory of its own (the default, rpki-cache under \
             storage.path, is one)",
            cache.display()
        );
    }
    if t.starts_with(&c) || c.starts_with(&t) {
        bail!(
            "rpki.cache_dir {} must not be tal_dir, contain it or be inside it: a validator run deletes everything \
             in its cache that it did not use. Give the cache a directory of its own",
            cache.display()
        );
    }
    Ok(())
}

/// `p` as it resolves: canonical if it exists; else absolute (against the working directory), with `.` and
/// `..` taken lexically, and its longest existing ancestor canonicalised.
fn resolve_path(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir().unwrap_or_default().join(p) };
    if let Ok(c) = std::fs::canonicalize(&abs) {
        return c;
    }
    let mut norm = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                norm.pop();
            }
            c => norm.push(c),
        }
    }
    let mut base = norm.clone();
    let mut rest = vec![];
    loop {
        if let Ok(c) = std::fs::canonicalize(&base) {
            return rest.iter().rev().fold(c, |acc, r| acc.join(r));
        }
        match base.file_name() {
            Some(f) => {
                rest.push(f.to_owned());
                base.pop();
            }
            None => return norm,
        }
    }
}

pub fn load(path: &str) -> Result<Config> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?;
    parse(&text, std::env::vars())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
[server]
whois_listen = "[::]:4343"
http_listen = "[::]:8081"
[storage]
path = "/tmp/x"
[[sources]]
name = "RADB"
snapshot_url = "https://example.net/radb.db.gz"
snapshot_serial_url = "https://example.net/RADB.CURRENTSERIAL"
nrtm_protocol = "v3"
nrtm_host = "example.net"
[[sources]]
name = "SPLIT"
snapshot_url = ["a.gz", "b.gz"]
"#;

    #[test]
    fn example_config_is_valid() {
        let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/config/example.toml")).unwrap();
        parse(&text, std::iter::empty()).unwrap();
    }

    #[test]
    fn config_rejects_both_sources() {
        let t = format!("{BASE}[rpki]\nroa_source = \"x.json\"\ntal_dir = \"tals\"\n");
        let e = parse(&t, std::iter::empty()).unwrap_err();
        assert!(format!("{e:#}").contains("only one of rpki.roa_source and rpki.tal_dir"), "{e:#}");
        let t = format!("{BASE}[rpki]\ncache_dir = \"c\"\n");
        let e = parse(&t, std::iter::empty()).unwrap_err();
        assert!(format!("{e:#}").contains("rpki.cache_dir needs rpki.tal_dir"), "{e:#}");
    }

    #[test]
    fn config_tal_dir_enables_rpki() {
        let t = format!("{BASE}[rpki]\ntal_dir = \"tals\"\nrtr_listen = [\"[::]:8282\"]\n");
        let c = parse(&t, std::iter::empty()).unwrap();
        assert!(c.rpki.enabled() && c.rpki.roa_source.is_none());
        assert_eq!(c.rpki.cache_dir(&c.storage.path), std::path::PathBuf::from("/tmp/x/rpki-cache"));
        let t = format!("{BASE}[rpki]\ntal_dir = \"tals\"\ncache_dir = \"/var/c\"\n");
        let c = parse(&t, std::iter::empty()).unwrap();
        assert_eq!(c.rpki.cache_dir(&c.storage.path), std::path::PathBuf::from("/var/c"));
        // The pseudo-source name is reserved in this mode as well.
        let t = format!("{BASE}[rpki]\ntal_dir = \"tals\"\n[[sources]]\nname = \"RPKI\"\nsnapshot_url = \"a.gz\"\n");
        assert!(parse(&t, std::iter::empty()).is_err());
        assert!(!parse(BASE, std::iter::empty()).unwrap().rpki.enabled());
    }

    /// Ruling R24: the commit deletes whatever in the cache a run did not use, so the cache may not hold the
    /// database or the TALs, nor sit inside the TAL directory.
    #[test]
    fn cache_dir_must_be_dedicated() {
        let refused = |rpki: &str, why: &str| {
            let t = format!("{BASE}[rpki]\n{rpki}\n");
            let e = parse(&t, std::iter::empty()).expect_err(rpki);
            assert!(format!("{e:#}").contains(why), "{rpki}: {e:#}");
        };
        let ok = |rpki: &str| {
            let t = format!("{BASE}[rpki]\n{rpki}\n");
            parse(&t, std::iter::empty()).unwrap_or_else(|e| panic!("{rpki}: {e:#}"));
        };
        let db = "must not be storage.path or contain it";
        // storage.path is /tmp/x
        refused("tal_dir = \"/etc/tals\"\ncache_dir = \"/tmp/x\"", db);
        refused("tal_dir = \"/etc/tals\"\ncache_dir = \"/tmp/x/\"", db);
        refused("tal_dir = \"/etc/tals\"\ncache_dir = \"/tmp/x/sub/..\"", db);
        refused("tal_dir = \"/etc/tals\"\ncache_dir = \"/tmp\"", db);
        refused("tal_dir = \"/etc/tals\"\ncache_dir = \"/\"", db);
        let tals = "must not be tal_dir, contain it or be inside it";
        refused("tal_dir = \"/var/c\"\ncache_dir = \"/var/c\"", tals);
        refused("tal_dir = \"/var/c/tals\"\ncache_dir = \"/var/c\"", tals);
        refused("tal_dir = \"/etc/t\"\ncache_dir = \"/etc/t/cache\"", tals);
        // the default cache, <storage.path>/rpki-cache, holding the TALs
        refused("tal_dir = \"/tmp/x/rpki-cache/tals\"", tals);
        // allowed: the default, and any directory of its own inside storage.path or elsewhere
        ok("tal_dir = \"/etc/tals\"");
        ok("tal_dir = \"/etc/tals\"\ncache_dir = \"/tmp/x/other-cache\"");
        ok("tal_dir = \"/etc/tals\"\ncache_dir = \"/tmp/xy\"");
        ok("tal_dir = \"/etc/t\"\ncache_dir = \"/etc/tals-cache\"");
        // Symlinks are resolved where the path exists.
        let d = tempfile::tempdir().unwrap();
        let (db_dir, link) = (d.path().join("db"), d.path().join("link"));
        std::fs::create_dir(&db_dir).unwrap();
        std::os::unix::fs::symlink(&db_dir, &link).unwrap();
        let t = format!(
            "[storage]\npath = \"{}\"\n[rpki]\ntal_dir = \"/etc/tals\"\ncache_dir = \"{}\"\n",
            db_dir.display(),
            link.join("missing/..").display()
        );
        let e = parse(&t, std::iter::empty()).unwrap_err();
        assert!(format!("{e:#}").contains(db), "{e:#}");
    }

    /// The validator's settings without the validator would be ignored: refused, as `cache_dir` is.
    #[test]
    fn validator_settings_need_tal_dir() {
        for rpki in ["roa_source = \"x.json\"\n", ""] {
            for setting in ["validator_timeout_seconds = 60", "validator_max_parallel = 4"] {
                let t = format!("{BASE}[rpki]\n{rpki}{setting}\n");
                let e = parse(&t, std::iter::empty()).unwrap_err();
                assert!(format!("{e:#}").contains("need rpki.tal_dir"), "{rpki}{setting}: {e:#}");
                let t = format!("{BASE}[rpki]\ntal_dir = \"tals\"\n{setting}\n");
                parse(&t, std::iter::empty()).unwrap();
            }
        }
    }

    #[test]
    fn parses_scalars_and_lists() {
        let c = parse(BASE, std::iter::empty()).unwrap();
        assert_eq!(c.server.whois_listen, ["[::]:4343"]);
        assert_eq!(c.sources[0].snapshot_url.len(), 1);
        assert_eq!(c.sources[1].snapshot_url, ["a.gz", "b.gz"]);
        assert_eq!(c.performance.import_batch_size, 10_000, "defaults");
    }

    #[test]
    fn env_overrides() {
        let vars = vec![
            ("RUST_IRRD__SERVER__HTTP_LISTEN".to_string(), "127.0.0.1:1".to_string()),
            ("RUST_IRRD__PERFORMANCE__QUERY_CACHE_MB".to_string(), "7".to_string()),
            ("RUST_IRRD__SOURCES__RADB__ENABLED".to_string(), "false".to_string()),
            ("RUST_IRRD__WEB__ADMIN_TOKEN".to_string(), "tok".to_string()),
            ("UNRELATED".to_string(), "x".to_string()),
        ];
        let c = parse(BASE, vars.into_iter()).unwrap();
        assert_eq!(c.server.http_listen, "127.0.0.1:1");
        assert_eq!(c.performance.query_cache_mb, 7);
        assert!(!c.sources[0].enabled);
        assert_eq!(c.web.admin_token.as_deref(), Some("tok"));
        assert!(parse(BASE, std::iter::once(("RUST_IRRD__SOURCES__NOPE__ENABLED".to_string(), "false".to_string()))).is_err());
    }

    #[test]
    fn rejects_bad_config() {
        assert!(parse("[server]\nbogus = 1\n", std::iter::empty()).is_err(), "unknown keys are errors");
        assert!(parse("not toml =", std::iter::empty()).is_err());
        assert!(parse("[storage]\nengine = \"postgres\"\n", std::iter::empty()).is_err());
        let dup = "[[sources]]\nname=\"A\"\nsnapshot_url=\"x\"\n[[sources]]\nname=\"A\"\nsnapshot_url=\"x\"\n";
        assert!(parse(dup, std::iter::empty()).is_err());
        assert!(parse("[[sources]]\nname=\"A\"\n", std::iter::empty()).is_err(), "nothing to mirror from");
        let both = "[web]\nadmin_token=\"t\"\nallow_unauthenticated_admin=true\n";
        assert!(parse(both, std::iter::empty()).is_err());
        assert!(parse("[server]\nhttp_max_connections = 1\n", std::iter::empty()).is_err(), "one for a stream, one for the rest");
        assert!(parse("[server]\nhttp_max_connections = 2\n", std::iter::empty()).is_ok());
        // In KiB, and the parse chunk too: 0 or a few would parse one object at a time, on one thread.
        for small in [0, 63] {
            assert!(parse(&format!("[performance]\nimport_batch_size = {small}\n"), std::iter::empty()).is_err(), "{small}");
        }
        assert!(parse("[performance]\nimport_batch_size = 64\n", std::iter::empty()).is_ok());
        let rtr = |v: &str| parse(&format!("[rpki]\nrtr_max_clients = {v}\n"), std::iter::empty());
        assert!(rtr("0").is_err());
        assert!(rtr("1").is_ok());
        // More than a semaphore holds: an error here, not a panic when the listener starts.
        assert!(rtr("9223372036854775807").is_err());
        assert!(parse("[server]\nwhois_max_queries_per_client = 9223372036854775807\n", std::iter::empty()).is_err());
    }

    #[test]
    fn journal_settings_are_checked() {
        let v3 = "[[sources]]\nname=\"A\"\nnrtm_protocol=\"v3\"\nnrtm_host=\"h\"\nkeep_journal=true\n";
        let c = parse(&format!("{v3}nrtm_access_list=[\"192.0.2.0/24\", \"2001:db8::1\"]\n"), std::iter::empty()).unwrap();
        assert!(c.sources[0].keep_journal);
        assert!(parse(&format!("{v3}nrtm_access_list=[\"192.0.2.0/33\"]\n"), std::iter::empty()).is_err(), "bad prefix");
        let snap = "[[sources]]\nname=\"A\"\nsnapshot_url=\"x\"\nkeep_journal=true\n";
        assert!(parse(snap, std::iter::empty()).is_err(), "no upstream serials to keep");
        assert!(parse(&format!("{v3}nrtm_fallback=\"up.example:43\"\n"), std::iter::empty()).is_ok());
        assert!(parse(&format!("{v3}nrtm_fallback=\"up.example\"\n"), std::iter::empty()).is_err(), "needs a port");
    }

    #[test]
    fn branding_is_checked() {
        let d = tempfile::tempdir().unwrap();
        let logo = d.path().join("logo.svg");
        std::fs::write(&logo, "<svg/>").unwrap();
        let cfg = |b: &str| {
            let p = d.path().join("c.toml");
            std::fs::write(&p, format!("[storage]\npath = \"{}\"\n[web.branding]\n{b}", d.path().join("db").display())).unwrap();
            load(p.to_str().unwrap())
        };
        let ok = cfg(&format!("name = \"irr.fyi\"\npowered_by_url = \"https://example.net\"\nlogo = \"{}\"\n", logo.display())).unwrap();
        assert_eq!(ok.web.branding.name.as_deref(), Some("irr.fyi"));
        assert_eq!(cfg("powered_by_label = \"Hosted by\"\n").unwrap().web.branding.powered_by_label.as_deref(), Some("Hosted by"));
        assert_eq!(cfg("about = \"\"\"\nOne.\n\nTwo.\"\"\"\n").unwrap().web.branding.about.as_deref(), Some("One.\n\nTwo."));
        assert!(cfg("powered_by_url = \"javascript:alert(1)\"\n").is_err(), "only http(s) links");
        assert!(cfg("logo = \"/etc/passwd\"\n").is_err(), "only .svg and .png");
        assert!(cfg("logo = \"/nonexistent.svg\"\n").is_err(), "must exist");
    }

    #[test]
    fn bgp_section() {
        let c = parse(BASE, std::iter::empty()).unwrap();
        assert!(c.bgp.listen.is_empty(), "off by default");
        assert_eq!((c.bgp.hold_time, c.bgp.max_prefixes, c.bgp.max_rib_mb), (90, 1_500_000, 600));
        assert_eq!(c.bgp.to_bgp().max_rib_bytes, 600 << 20);
        let on = r#"
[bgp]
listen = ["[::]:1179"]
local_as = 65000
router_id = "192.0.2.1"
[[bgp.neighbors]]
name = "collector-1"
address = "2001:db8::1"
remote_as = 64500
[[bgp.neighbors]]
name = "collector-2"
address = "192.0.2.2"
remote_as = 4200000000
"#;
        let c = parse(&format!("{BASE}{on}"), std::iter::empty()).unwrap();
        let b = c.bgp.to_bgp();
        assert_eq!(b.listen, ["[::]:1179"]);
        assert_eq!((b.local_as, b.router_id, b.hold_time, b.max_prefixes), (65000, "192.0.2.1".parse().unwrap(), 90, 1_500_000));
        assert_eq!(
            b.neighbors,
            vec![
                irrd_bgp::Neighbor { name: "collector-1".into(), address: "2001:db8::1".parse().unwrap(), remote_as: 64500 },
                irrd_bgp::Neighbor { name: "collector-2".into(), address: "192.0.2.2".parse().unwrap(), remote_as: 4_200_000_000 },
            ]
        );
        let refused = |toml: &str, why: &str| {
            let e = parse(&format!("{BASE}{toml}"), std::iter::empty()).expect_err(toml);
            assert!(format!("{e:#}").contains(why), "{toml}: {e:#}");
        };
        refused("[bgp]\nlisten = [\"[::]:1179\"]\nlocal_as = 65000\nrouter_id = \"192.0.2.1\"\n", "bgp.listen needs at least one [[bgp.neighbors]]");
        // The same address twice, also as an IPv4-mapped IPv6 address.
        refused(&on.replace("2001:db8::1", "192.0.2.2"), "192.0.2.2 is configured twice");
        refused(&on.replace("2001:db8::1", "::ffff:192.0.2.2"), "192.0.2.2 is configured twice");
        refused(&on.replace("collector-2", "collector-1"), "bgp.neighbors name collector-1 is configured twice");
        refused(&on.replace("local_as = 65000", "local_as = 0"), "bgp.local_as");
        refused(&on.replace("router_id = \"192.0.2.1\"\n", ""), "bgp.router_id");
        refused(&on.replace("[::]:1179", "nowhere"), "bgp.listen address nowhere");
        refused(&on.replace("local_as = 65000", "local_as = 65000\nhold_time = 2"), "bgp.hold_time");
        refused(&on.replace("local_as = 65000", "local_as = 65000\nhold_time = 0"), "bgp.hold_time");
        refused(&on.replace("remote_as = 64500", "remote_as = 0"), "remote_as");
        refused(&on.replace("local_as = 65000", "local_as = 65000\nmax_prefixes = 0"), "bgp.max_prefixes");
        refused(&on.replace("local_as = 65000", "local_as = 65000\nmax_rib_mb = 0"), "bgp.max_rib_mb");
        let small = parse(&format!("{BASE}{}", on.replace("local_as = 65000", "local_as = 65000\nmax_rib_mb = 8")), std::iter::empty()).unwrap();
        assert_eq!(small.bgp.to_bgp().max_rib_bytes, 8 << 20);
        assert!(c.bgp.to_bgp().blackhole_communities.is_empty(), "only RFC 7999's unless configured");
        let bh = parse(&format!("{BASE}{}", on.replace("local_as = 65000", "local_as = 65000\nblackhole_communities = [\"64500:666\", \"0:65535\"]")), std::iter::empty()).unwrap();
        assert_eq!(bh.bgp.to_bgp().blackhole_communities, [(64500 << 16) | 666, 65535]);
        for bad in ["666", "64500:", "65536:1", "1:65536", "64500:666:1", "a:b"] {
            refused(&on.replace("local_as = 65000", &format!("local_as = 65000\nblackhole_communities = [\"{bad}\"]")), "bgp.blackhole_communities");
        }
        refused(&on.replace("name = \"collector-1\"", "name = \"\""), "name");
        refused("[bgp]\nbogus = 1\n", "bogus");
        // Neighbours without listen: allowed (off), and still checked.
        parse(&format!("{BASE}{}", on.replace("listen = [\"[::]:1179\"]\n", "")), std::iter::empty()).unwrap();
        // The environment sets it too.
        let vars = [("RUST_IRRD__BGP__HOLD_TIME".to_string(), "30".to_string())];
        assert_eq!(parse(&format!("{BASE}{on}"), vars.into_iter()).unwrap().bgp.hold_time, 30);
    }

    #[test]
    fn prefix_lists_default_to_trusted_sources() {
        let all: Vec<String> = ["RPKI", "ARIN", "RIPE", "RADB", "NTTCOM", "APNIC"].map(String::from).to_vec();
        let p = PrefixLists::default();
        assert_eq!(p.default_sources(&all), ["RPKI", "ARIN", "RIPE", "APNIC"], "RIRs and RPKI, in query order");
        let every = PrefixLists { sources: Some(vec![]), ..Default::default() };
        assert_eq!(every.default_sources(&all), all);
        let chosen = PrefixLists { sources: Some(vec!["radb".into(), "RIPE".into()]), ..Default::default() };
        assert_eq!(chosen.default_sources(&all), ["RIPE", "RADB"], "query order, not list order");
        assert!(p.default_sources(&["RADB".to_string()]).is_empty(), "never widened to untrusted sources");
    }
}
