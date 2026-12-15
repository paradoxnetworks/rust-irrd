//! Port of IRRd's `WhoisQueryParser` and `WhoisQueryResponse`. One `Session` per connection.
use irrd_core::{parse_asn, ObjectClass, Prefix};
use irrd_query::{Engine, QueryError, RouteLookup};
use irrd_rpsl::{attributes, normalise, remove_auth_hashes, schema};
use irrd_storage::ObjectRecord;
use serde_json::{json, Map, Value};
use std::net::IpAddr;
use std::sync::Arc;

pub const VERSION_STRING: &str = concat!("IRRd -- version 4.5.0-compatible rust-irrd ", env!("CARGO_PKG_VERSION"));

#[derive(Copy, Clone, PartialEq, Debug)]
enum Mode {
    Irrd,
    Ripe,
}

enum Outcome {
    Success(Option<String>),
    KeyNotFound,
    Silent,
}

pub struct Response {
    pub bytes: Vec<u8>,
    pub error_kind: Option<&'static str>,
}

pub struct Session {
    engine: Arc<Engine>,
    sources: Vec<String>,
    excluded: Vec<String>,
    class_filter: Option<Vec<String>>,
    key_fields_only: bool,
    /// Hide RPKI-invalid routes from `!m`, `!r`, `!o` and RIPE-style queries; `!fno-rpki-filter` turns it off.
    rpki_filter: bool,
    /// Hide out-of-scope objects from the same queries; `!fno-scope-filter` turns it off.
    scope_filter: bool,
    pub multiple_commands: bool,
    pub timeout_secs: u64,
    pub user_agent: Option<String>,
    /// The connected client, for NRTM access lists. `None` is never permitted.
    pub client: Option<IpAddr>,
}

fn invalid(m: impl Into<String>) -> QueryError {
    QueryError::Invalid(m.into())
}

impl Session {
    pub fn new(engine: Arc<Engine>, timeout_secs: u64) -> Self {
        let sources = engine.source_names();
        Session {
            engine,
            sources,
            excluded: vec![],
            class_filter: None,
            key_fields_only: false,
            rpki_filter: true,
            scope_filter: true,
            multiple_commands: false,
            timeout_secs,
            user_agent: None,
            client: None,
        }
    }

    /// Answer one query line. Never panics or fails: errors become protocol-level error responses.
    pub fn handle(&mut self, query: &str) -> Response {
        self.key_fields_only = false;
        let mut query = query;
        if query.contains('\0') {
            return render(Mode::Irrd, Err(invalid("Queries may not contain null bytes")));
        }
        // irrdnet/irrd#985: clients sending `-V agent !command`.
        if let Some(rest) = query.strip_prefix("-V ") {
            if let Some((agent, remainder)) = rest.split_once(' ') {
                if remainder.starts_with('!') {
                    self.user_agent = Some(agent.to_string());
                    query = remainder;
                }
            }
        }
        if let Some(command) = query.strip_prefix('!') {
            let r = self.handle_irrd(command);
            render(Mode::Irrd, r)
        } else {
            let r = self.handle_ripe(query);
            render(Mode::Ripe, r)
        }
    }

    fn handle_irrd(&mut self, full: &str) -> Result<Outcome, QueryError> {
        let mut chars = full.chars();
        let Some(command) = chars.next() else { return Err(invalid("Missing IRRD command")) };
        let param = chars.as_str();
        if "tg6ijmnors".contains(command) && param.is_empty() {
            return Err(invalid(format!("Missing parameter for {command} query")));
        }
        let nonempty = |s: String| if s.is_empty() { Outcome::KeyNotFound } else { Outcome::Success(Some(s)) };
        let upper = full.to_uppercase();
        match command {
            '!' => {
                self.multiple_commands = true;
                Ok(Outcome::Silent)
            }
            _ if upper == "FNO-RPKI-FILTER" => {
                self.rpki_filter = false;
                Ok(Outcome::Success(Some("Filtering out RPKI invalids is disabled for !r and RIPE style queries for the rest of this connection.".into())))
            }
            _ if upper == "FNO-SCOPE-FILTER" => {
                self.scope_filter = false;
                Ok(Outcome::Success(Some("Filtering out out-of-scope objects is disabled for !r and RIPE style queries for the rest of this connection.".into())))
            }
            // Route preference is not implemented, so this filter never hides anything.
            _ if upper == "FNO-ROUTE-PREFERENCE-FILTER" => Ok(Outcome::Success(Some("Filtering out objects suppressed due to route preference is disabled for !r and RIPE style queries for the rest of this connection.".into()))),
            'v' => Ok(Outcome::Success(Some(VERSION_STRING.into()))),
            't' => {
                match param.parse::<u64>() {
                    Ok(t) if t > 0 && t <= 1000 => self.timeout_secs = t,
                    _ => return Err(invalid(format!("Invalid value for timeout: {param}"))),
                }
                Ok(Outcome::Success(None))
            }
            'g' => self.routes_for_origin(param, 4).map(nonempty),
            '6' => self.routes_for_origin(param, 6).map(nonempty),
            'a' => {
                let (ver, name) = match param.as_bytes().first() {
                    Some(b'4') => (Some(4), &param[1..]),
                    Some(b'6') => (Some(6), &param[1..]),
                    _ => (None, param),
                };
                if name.is_empty() {
                    return Err(invalid("Missing required set name for A query"));
                }
                let p = self.engine.routes_for_as_set(&self.sources, name, ver, &self.excluded)?;
                Ok(nonempty(join_prefixes(p.iter())))
            }
            'i' => {
                let (name, recursive) = match param.strip_suffix(",1") {
                    Some(n) => (n, true),
                    None => (param, false),
                };
                let m = self.engine.members_for_set(&self.sources, name, recursive, 0, &self.excluded, None)?;
                Ok(nonempty(m.join(" ")))
            }
            'j' => self.serial_range(param).map(|s| Outcome::Success(Some(s))),
            'J' => self.database_status(param).map(|s| Outcome::Success(Some(s))),
            'm' => {
                let (class, pk) = param
                    .split_once(',')
                    .ok_or_else(|| invalid(format!("Invalid argument for object lookup: {param}")))?;
                let pk = if class == "route" || class == "route6" {
                    pk.to_uppercase().replace([' ', '-'], "")
                } else {
                    pk.to_string()
                };
                let objs = self.engine.key_lookup(&self.sources, class, &pk, self.rpki_filter, self.scope_filter)?;
                Ok(nonempty(self.flatten(objs)))
            }
            'n' => {
                self.user_agent = Some(param.to_string());
                Ok(Outcome::Success(None))
            }
            'o' => {
                let objs = self.engine.attr_search(&self.sources, "mnt-by", &[param.to_string()])?;
                Ok(nonempty(self.flatten(objs)))
            }
            'r' => self.route_search_irrd(param).map(nonempty),
            's' => {
                match param {
                    "-*" => Ok(Outcome::Success(None)),
                    "-lc" => Ok(Outcome::Success(Some(self.sources.join(",")))),
                    list => {
                        let wanted: Vec<String> = list.split(',').map(str::to_string).collect();
                        self.sources = self.engine.resolve_sources(Some(&wanted))?;
                        Ok(Outcome::Success(None))
                    }
                }
            }
            'e' => {
                if param == "-lc" {
                    return Ok(Outcome::Success(Some(self.excluded.join(","))));
                }
                self.excluded = if param.is_empty() { vec![] } else { param.to_uppercase().split(',').map(str::to_string).collect() };
                Ok(Outcome::Success(None))
            }
            c => Err(invalid(format!("Unrecognised command: {c}"))),
        }
    }

    fn routes_for_origin(&self, origin: &str, ver: u8) -> Result<String, QueryError> {
        let asn = parse_asn(origin, false).map_err(QueryError::Invalid)?;
        let p = self.engine.routes_for_origin(&self.sources, asn, Some(ver))?;
        Ok(join_prefixes(p.iter()))
    }

    fn route_search_irrd(&mut self, param: &str) -> Result<String, QueryError> {
        let bad = || invalid(format!("Invalid input for route search: {param}"));
        let mut parts = param.split(',');
        let address = parts.next().unwrap_or("");
        let option = parts.next();
        if parts.next().is_some() {
            return Err(bad());
        }
        let prefix = Prefix::parse(address).ok_or_else(bad)?;
        let lookup = match option {
            None | Some("o") => RouteLookup::Exact,
            Some("l") => RouteLookup::LessSpecificOneLevel,
            Some("L") => RouteLookup::LessSpecificWithExact,
            Some("M") => RouteLookup::MoreSpecificWithoutExact,
            Some(o) => return Err(invalid(format!("Invalid route search option: {o}"))),
        };
        let mut objs = self.engine.route_search(&self.sources, prefix.range(), lookup, None)?;
        if self.rpki_filter {
            objs.retain(|o| self.engine.rpki_visible(o));
        }
        if self.scope_filter {
            objs.retain(|o| self.engine.scope_visible(o));
        }
        if option == Some("o") {
            let origins: Vec<String> = objs
                .iter()
                .filter_map(|o| irrd_rpsl::parse_object(&o.text, Some(&o.source)).ok()?.asn.map(|(a, _)| format!("AS{a}")))
                .collect();
            return Ok(origins.join(" "));
        }
        Ok(self.flatten(objs))
    }

    fn serial_range(&self, param: &str) -> Result<String, QueryError> {
        let requested: Vec<String> = if param == "-*" {
            self.engine.source_names()
        } else {
            param.split(',').map(|s| s.to_uppercase()).collect()
        };
        let mut lines = vec![];
        for s in &requested {
            if let Some(info) = self.engine.sources().iter().find(|i| i.name == *s) {
                let st = self.engine.store.source_state(s).map_err(QueryError::Internal)?;
                let range = st.serial.map_or("-".to_string(), |n| format!("0-{n}"));
                lines.push(format!("{s}:{}:{range}", if info.keep_journal { "Y" } else { "N" }));
            } else {
                lines.push(format!("{s}:X:Database unknown"));
            }
        }
        Ok(lines.join("\n"))
    }

    fn database_status(&self, param: &str) -> Result<String, QueryError> {
        let requested: Option<Vec<String>> = (param != "-*").then(|| param.split(',').map(|s| s.to_uppercase()).collect());
        let mut out = Map::new();
        for (name, status) in database_status(&self.engine, requested.as_deref())? {
            out.insert(name, status);
        }
        serde_json::to_string_pretty(&Value::Object(out))
            .map(|s| s.lines().map(reindent).collect::<Vec<_>>().join("\n"))
            .map_err(|e| QueryError::Internal(e.into()))
    }

    fn handle_ripe(&mut self, full: &str) -> Result<Outcome, QueryError> {
        let mut parts = full.split_whitespace();
        let mut result: Option<String> = None;
        let mut not_found = false;
        while let Some(part) = parts.next() {
            let Some(flag) = part.strip_prefix('-') else {
                let objs = self.engine.text_search(&self.sources, part)?;
                result = Some(self.flatten(objs));
                continue;
            };
            let arg = |parts: &mut std::str::SplitWhitespace<'_>| {
                parts.next().map(str::to_string).ok_or_else(|| invalid(format!("Missing argument for flag/search: {flag}")))
            };
            match flag {
                "k" => self.multiple_commands = true,
                "l" | "L" | "M" | "x" => {
                    let p = arg(&mut parts)?;
                    let prefix = Prefix::parse(&p).ok_or_else(|| invalid(format!("Invalid input for route search: {p}")))?;
                    let lookup = match flag {
                        "x" => RouteLookup::Exact,
                        "l" => RouteLookup::LessSpecificOneLevel,
                        "L" => RouteLookup::LessSpecificWithExact,
                        _ => RouteLookup::MoreSpecificWithoutExact,
                    };
                    let objs = self.engine.route_search(&self.sources, prefix.range(), lookup, None)?;
                    let r = self.flatten(objs);
                    not_found = r.is_empty();
                    result = Some(r);
                    break;
                }
                "i" => {
                    let attr = arg(&mut parts)?;
                    let value = arg(&mut parts)?;
                    let objs = self.engine.attr_search(&self.sources, &attr, &[value])?;
                    let r = self.flatten(objs);
                    not_found = r.is_empty();
                    result = Some(r);
                    break;
                }
                "s" => {
                    let list: Vec<String> = arg(&mut parts)?.split(',').map(str::to_string).collect();
                    self.sources = self.engine.resolve_sources(Some(&list))?;
                }
                "a" => self.sources = self.engine.source_names(),
                "T" => self.class_filter = Some(arg(&mut parts)?.split(',').map(str::to_lowercase).collect()),
                "t" => {
                    result = Some(template(&arg(&mut parts)?)?);
                    break;
                }
                "K" => self.key_fields_only = true,
                "V" => self.user_agent = Some(arg(&mut parts)?),
                "q" => {
                    let p = arg(&mut parts)?;
                    if p != "sources" {
                        return Err(invalid(format!("Unrecognised parameter: {p}")));
                    }
                    result = Some(self.nrtm_sources()?);
                }
                "g" => {
                    result = Some(self.nrtm_request(&arg(&mut parts)?)?);
                    break;
                }
                "F" | "r" => {}
                f => return Err(invalid(format!("Unrecognised flag/search: {f}"))),
            }
        }
        Ok(if not_found { Outcome::KeyNotFound } else { Outcome::Success(result) })
    }

    /// `-q sources`, as IRRd's `handle_nrtm_information_query`.
    fn nrtm_sources(&self) -> Result<String, QueryError> {
        let mut lines = vec![];
        for info in self.engine.sources().iter().filter(|i| i.name != irrd_core::rpki::PSEUDO_SOURCE) {
            let permission = if self.nrtm_permitted(info) { "X" } else { "N" };
            let range = journal_range(&self.engine, info)?.map_or("Unknown".to_string(), |(a, b)| format!("{a}-{b}"));
            lines.push(format!("{}:3:{permission}:{range}", info.name));
        }
        Ok(lines.join("\n"))
    }

    fn nrtm_permitted(&self, info: &irrd_query::SourceInfo) -> bool {
        let Some(ip) = self.client.map(|ip| ip.to_canonical()) else { return false };
        let Some(host) = Prefix::parse(&ip.to_string()) else { return false };
        info.nrtm_access_list.iter().any(|p| p.v6 == host.v6 && p.truncate(p.len) == host.truncate(p.len))
    }

    /// `-g SOURCE:VERSION:FIRST-LAST`: IRRd's `handle_nrtm_request` and `NRTMGenerator.generate`, with the
    /// same checks in the same order and the same messages.
    fn nrtm_request(&self, param: &str) -> Result<String, QueryError> {
        let [source, version, serial_range] = param.split(':').collect::<Vec<_>>()[..] else {
            return Err(invalid("Invalid parameter: must contain three elements"));
        };
        let bad_range = || invalid(format!("Invalid serial range: {serial_range}"));
        let [start, end] = serial_range.split('-').collect::<Vec<_>>()[..] else { return Err(bad_range()) };
        let start: u64 = start.trim().parse().map_err(|_| bad_range())?;
        let end: Option<u64> = if end == "LAST" { None } else { Some(end.trim().parse().map_err(|_| bad_range())?) };
        if version != "1" && version != "3" {
            return Err(invalid(format!("Invalid NRTM version: {version}")));
        }
        let source = source.to_uppercase();
        let sources = self.engine.sources();
        let Some(info) = sources.iter().find(|i| i.name == source && i.name != irrd_core::rpki::PSEUDO_SOURCE) else {
            return Err(invalid(format!("Unknown source: {source}")));
        };
        if !self.nrtm_permitted(info) {
            return Err(invalid("Access denied"));
        }
        if !info.keep_journal {
            return Err(invalid("No journal kept for this source, unable to serve NRTM queries"));
        }
        if self.engine.store.source_state(&source).map_err(QueryError::Internal)?.last_import_ms == 0 {
            return Err(invalid("There are no journal entries for this source."));
        }
        if let Some(end) = end.filter(|&e| e > 0 && e < start) {
            return Err(invalid(format!(
                "Start of the serial range ({start}) must be lower or equal to end of the serial range ({end})"
            )));
        }
        // ponytail: the whole answer is built in memory, as IRRd does; bounded by the journal's retention.
        let mut ops = vec![];
        let mut refusal = None;
        let mut window = None;
        let found = self
            .engine
            .store
            .journal(
                &source,
                |oldest, newest| {
                    let r = if start < oldest {
                        Err(format!("Serials {start} - {oldest} do not exist"))
                    } else if end.is_some_and(|e| e > newest) {
                        Err(format!("Serials {newest} - {} do not exist", end.unwrap_or(0)))
                    } else if end.is_none() && start == newest + 1 {
                        Ok(None)
                    } else if end.is_none() && start > newest {
                        Err(format!("Serials {newest} - {start} do not exist"))
                    } else {
                        Ok(Some((start, end.unwrap_or(newest))))
                    };
                    match r {
                        Ok(w) => {
                            window = w;
                            w
                        }
                        Err(m) => {
                            refusal = Some(m);
                            None
                        }
                    }
                },
                &mut |e| ops.push(e),
            )
            .map_err(QueryError::Internal)?;
        if found.is_none() {
            return Ok("% Warning: there are no updates available".into());
        }
        if let Some(m) = refusal {
            return Err(invalid(m));
        }
        let follower = |serial| irrd_query::Follower {
            address: self.client.map_or(IpAddr::from([0, 0, 0, 0]), |c| c.to_canonical()),
            agent: self.user_agent.clone(),
            serial,
            last_seen_ms: irrd_storage::now_ms(),
        };
        let Some((first, last)) = window else {
            self.engine.note_follower(&source, follower(start.saturating_sub(1)));
            return Ok("% Warning: there are no newer updates available".into());
        };
        // ponytail: noted once the answer is built; a client that drops mid-stream still shows as caught up.
        self.engine.note_follower(&source, follower(last));
        let mut out = vec![format!("%START Version: {version} {source} {first}-{last}\n")];
        for e in ops {
            let serial = if version == "3" { format!(" {}", e.serial) } else { String::new() };
            out.push(format!("{}{serial}\n\n{}", e.op, remove_auth_hashes(&e.text)));
        }
        out.push(format!("%END {source}"));
        Ok(out.join("\n"))
    }

    /// Render objects with one blank line between them, applying `-T`, `-K` and the RPKI filter.
    /// When RPKI-aware, routes outside the RPKI pseudo-source get an `rpki-ov-state` line, as in IRRd.
    fn flatten(&mut self, mut objs: Vec<ObjectRecord>) -> String {
        if let Some(classes) = self.class_filter.take() {
            objs.retain(|o| classes.iter().any(|c| c == o.class.name()));
        }
        if self.rpki_filter {
            objs.retain(|o| self.engine.rpki_visible(o));
        }
        if self.scope_filter {
            objs.retain(|o| self.engine.scope_visible(o));
        }
        if self.key_fields_only {
            return key_fields(&objs);
        }
        let mut out = String::with_capacity(objs.iter().map(|o| o.text.len() + 1).sum());
        for o in &objs {
            out.push_str(&o.text);
            if o.source != irrd_core::rpki::PSEUDO_SOURCE {
                if let Some(st) = self.engine.object_status(o) {
                    let comment = if st == irrd_core::rpki::RpkiStatus::NotFound { " # No ROAs found, or RPKI validation not enabled for source" } else { "" };
                    out.push_str(&format!("rpki-ov-state:  {}{comment}\n", st.name()));
                }
            }
            out.push('\n');
        }
        out.trim_end_matches(['\n', '\r']).to_string()
    }
}

/// serde_json pretty-prints with 2 spaces, IRRd's ujson with 4.
fn reindent(line: &str) -> String {
    let n = line.len() - line.trim_start_matches(' ').len();
    format!("{}{}", " ".repeat(n * 2), &line[n..])
}

fn join_prefixes<'a>(iter: impl Iterator<Item = &'a Prefix>) -> String {
    iter.map(|p| p.to_string()).collect::<Vec<_>>().join(" ")
}

fn key_fields(objs: &[ObjectRecord]) -> String {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for o in objs {
        let mut wanted: Vec<&str> = schema::fields(o.class).iter().filter(|f| f.primary).map(|f| f.name).collect();
        wanted.extend(["members", "mp-members"]);
        let mut text = String::new();
        for name in wanted {
            for attr in attributes(&o.text).flatten() {
                if attr.0.eq_ignore_ascii_case(name) {
                    let norm = normalise(&attr.1);
                    if name == "members" || name == "mp-members" {
                        for item in norm.split(',').map(str::trim).filter(|i| !i.is_empty()) {
                            text.push_str(&format!("{name}: {}\n", item.to_uppercase()));
                        }
                    } else {
                        text.push_str(&format!("{name}: {norm}\n"));
                    }
                }
            }
        }
        if seen.insert(text.clone()) {
            out.push(text);
        }
    }
    out.join("\n").trim_end_matches(['\n', '\r']).to_string()
}

fn template(class: &str) -> Result<String, QueryError> {
    let c = ObjectClass::from_name(class).ok_or_else(|| invalid(format!("Unknown object class: {class}")))?;
    let fields = schema::fields(c);
    let width = fields.iter().map(|f| f.name.len()).max().unwrap_or(0);
    let mut out = String::new();
    for f in fields {
        let mut meta = vec![];
        if f.primary && f.lookup {
            meta.push("primary/look-up key".to_string());
        } else if f.primary {
            meta.push("primary key".to_string());
        } else if f.lookup {
            meta.push("look-up key".to_string());
        }
        if !f.referring.is_empty() {
            meta.push(format!("{} references {}", if f.strong { "strong" } else { "weak" }, f.referring.join("/")));
        }
        out.push_str(&format!(
            "{}: {}  {}  {}  [{}]\n",
            f.name,
            " ".repeat(width - f.name.len()),
            if f.optional { "[optional] " } else { "[mandatory]" },
            if f.multiple { "[multiple]" } else { "[single]  " },
            meta.join(", ")
        ));
    }
    Ok(out)
}

/// Oldest and newest serial in a source's journal, if it keeps one.
fn journal_range(engine: &Engine, info: &irrd_query::SourceInfo) -> Result<Option<(u64, u64)>, QueryError> {
    if !info.keep_journal {
        return Ok(None);
    }
    engine.store.journal(&info.name, |_, _| None, &mut |_| {}).map_err(QueryError::Internal)
}

/// Per-source status, with IRRd's field names and order. Unknown sources get an error entry.
pub fn database_status(engine: &Engine, requested: Option<&[String]>) -> Result<Vec<(String, Value)>, QueryError> {
    let names = requested.map(<[String]>::to_vec).unwrap_or_else(|| engine.source_names());
    let mut out = vec![];
    for name in names {
        let all = engine.sources();
        let Some(info) = all.iter().find(|i| i.name == name) else {
            out.push((name, json!({"error": "Unknown source"})));
            continue;
        };
        let st = engine.store.source_state(&name).map_err(QueryError::Internal)?;
        let scope_enabled = engine.scope_enabled(&name);
        let journal = journal_range(engine, info)?;
        let iso = |ms: u64| (ms > 0).then(|| iso8601(ms));
        out.push((
            name,
            json!({
                "source_type": "regular",
                "authoritative": false,
                "object_class_filter": info.object_class_filter,
                "rpki_rov_filter": engine.rpki_aware() && !info.rpki_excluded,
                "scopefilter_enabled": scope_enabled,
                "route_preference": Value::Null,
                "local_journal_kept": info.keep_journal,
                "serial_oldest_journal": journal.map(|j| j.0),
                "serial_newest_journal": journal.map(|j| j.1),
                "serial_last_export": Value::Null,
                "serial_newest_mirror": st.serial,
                "nrtm4_client_session_id": st.nrtm4.as_ref().map(|n| n.session_id.clone()),
                "nrtm4_client_version": st.nrtm4.as_ref().map(|n| n.version),
                "nrtm4_server_session_id": Value::Null,
                "nrtm4_server_version": Value::Null,
                "nrtm4_server_last_update_notification_file_update": Value::Null,
                "nrtm4_server_last_snapshot_version": Value::Null,
                "rpsl_data_updated": iso(st.last_update_ms),
                "last_update": iso(st.last_update_ms),
                "synchronised_serials": info.nrtm_configured,
            }),
        ));
    }
    Ok(out)
}

/// `YYYY-MM-DDTHH:MM:SS+00:00` from epoch milliseconds. Civil-from-days per Howard Hinnant's algorithm.
pub fn iso8601(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rem) = ((secs / 86400) as i64, secs % 86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}+00:00", rem / 3600, rem / 60 % 60, rem % 60)
}

fn render(mode: Mode, r: Result<Outcome, QueryError>) -> Response {
    let mut error_kind = None;
    let bytes = match (mode, r) {
        (_, Ok(Outcome::Silent)) => vec![],
        (Mode::Irrd, Ok(Outcome::Success(Some(res)))) if !res.is_empty() => {
            let clean = remove_auth_hashes(&res);
            let mut b = format!("A{}\n", clean.len() + 1).into_bytes();
            b.extend_from_slice(clean.as_bytes());
            b.extend_from_slice(b"\nC\n");
            b
        }
        (Mode::Irrd, Ok(Outcome::Success(_))) => b"C\n".to_vec(),
        (Mode::Irrd, Ok(Outcome::KeyNotFound)) => b"D\n".to_vec(),
        (Mode::Ripe, Ok(Outcome::Success(Some(res)))) if !res.is_empty() => {
            format!("{}\n\n\n", remove_auth_hashes(&res)).into_bytes()
        }
        (Mode::Ripe, Ok(_)) => b"%  No entries found for the selected source(s).\n\n\n".to_vec(),
        (m, Err(e)) => {
            let msg = match &e {
                QueryError::Invalid(m) => {
                    error_kind = Some("invalid");
                    m.clone()
                }
                QueryError::Limit(m) => {
                    error_kind = Some("limit");
                    m.clone()
                }
                QueryError::Internal(err) => {
                    error_kind = Some("internal");
                    tracing::error!(error = %err, "whois query failed");
                    "An internal error occurred while processing this query.".to_string()
                }
            };
            match m {
                Mode::Irrd => format!("F {msg}\n").into_bytes(),
                Mode::Ripe => format!("%% ERROR: {msg}\n\n\n").into_bytes(),
            }
        }
    };
    Response { bytes, error_kind }
}

#[cfg(test)]
mod tests {
    use super::*;
    use irrd_query::{Limits, SourceInfo};
    use irrd_storage::{rocks::RocksConfig, Store};

    const A: &[&str] = &[
        "route: 192.0.2.0/24\ndescr: x\norigin: AS65000\nmnt-by: MNT-A\nsource: A\n",
        "route: 192.0.2.0/25\norigin: AS65001\nsource: A\n",
        "route6: 2001:db8::/32\norigin: AS65000\nsource: A\n",
        "as-set: AS-TEST\nmembers: AS65000, AS65001, AS-SUB\nsource: A\n",
        "as-set: AS-SUB\nmembers: AS65002\nsource: A\n",
        "mntner: MNT-A\nauth: MD5-PW $1$secrethash\nmnt-by: MNT-A\nsource: A\n",
        "aut-num: AS65000\nas-name: X\nsource: A\n",
    ];
    const B: &[&str] = &["route: 198.51.100.0/24\norigin: AS65000\nsource: B\n", "as-set: AS-TEST\nmembers: AS1\nsource: B\n"];

    pub(crate) fn engine() -> (tempfile::TempDir, Arc<Engine>) {
        let d = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open_rocks(d.path(), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap());
        let mut infos = vec![];
        for (name, objs, serial) in [("A", A, 41), ("B", B, 7)] {
            let mut w = store.begin_import(name, 4096).unwrap();
            for t in objs {
                w.add(t, &irrd_rpsl::parse_object(t, None).unwrap()).unwrap();
            }
            w.finish(|st| st.serial = Some(serial)).unwrap();
            infos.push(SourceInfo { name: name.into(), nrtm_configured: true, ..Default::default() });
        }
        (d, Arc::new(Engine::new(store, infos, Limits::default(), 8)))
    }

    fn q(s: &mut Session, query: &str) -> String {
        String::from_utf8(s.handle(query).bytes).unwrap()
    }

    fn session() -> (tempfile::TempDir, Session) {
        let (d, e) = engine();
        (d, Session::new(e, 30))
    }

    #[test]
    fn irrd_framing() {
        let (_d, mut s) = session();
        assert_eq!(q(&mut s, "!gAS65000"), "A29\n192.0.2.0/24 198.51.100.0/24\nC\n");
        assert_eq!(q(&mut s, "!gAS1"), "D\n");
        assert_eq!(q(&mut s, "!6as65000"), "A14\n2001:db8::/32\nC\n");
        assert_eq!(q(&mut s, "!g1"), "F Invalid AS number 1: must start with \"AS\"\n");
        assert_eq!(q(&mut s, "!"), "F Missing IRRD command\n");
        assert_eq!(q(&mut s, "!g"), "F Missing parameter for g query\n");
        assert_eq!(q(&mut s, "!z"), "F Unrecognised command: z\n");
        assert_eq!(q(&mut s, "!!"), "");
        assert!(s.multiple_commands);
        assert_eq!(q(&mut s, "!t60"), "C\n");
        assert_eq!(s.timeout_secs, 60);
        assert_eq!(q(&mut s, "!t0"), "F Invalid value for timeout: 0\n");
        assert_eq!(q(&mut s, "!nmyclient"), "C\n");
        assert!(q(&mut s, "!v").contains("IRRd -- version 4"));
        assert_eq!(q(&mut s, "a\0b"), "F Queries may not contain null bytes\n");
    }

    #[test]
    fn length_prefix_counts_bytes_and_trailing_newline() {
        let (_d, mut s) = session();
        let r = q(&mut s, "!gAS65001");
        let (head, rest) = r.split_once('\n').unwrap();
        let n: usize = head[1..].parse().unwrap();
        assert_eq!(rest.len(), n + 2, "A<n> counts the payload and its newline; C\\n follows");
        assert!(rest.ends_with("\nC\n"));
    }

    #[test]
    fn sets_and_sources() {
        let (_d, mut s) = session();
        assert_eq!(q(&mut s, "!iAS-TEST"), "A23\nAS-SUB AS65000 AS65001\nC\n");
        assert_eq!(q(&mut s, "!iAS-TEST,1"), "A24\nAS65000 AS65001 AS65002\nC\n");
        assert_eq!(q(&mut s, "!iAS-NONE"), "D\n");
        assert_eq!(q(&mut s, "!s-lc"), "A4\nA,B\nC\n");
        assert_eq!(q(&mut s, "!sb"), "C\n");
        assert_eq!(q(&mut s, "!s-lc"), "A2\nB\nC\n");
        assert_eq!(q(&mut s, "!iAS-TEST"), "A4\nAS1\nC\n", "source selection decides which AS-TEST");
        assert_eq!(q(&mut s, "!snope"), "F One or more selected sources are unavailable.\n");
        assert_eq!(q(&mut s, "!sa,b"), "C\n");
        assert_eq!(q(&mut s, "!a4AS-TEST"), "A42\n192.0.2.0/24 192.0.2.0/25 198.51.100.0/24\nC\n");
        assert_eq!(q(&mut s, "!a6AS-TEST"), "A14\n2001:db8::/32\nC\n");
        assert_eq!(q(&mut s, "!eAS-SUB"), "C\n");
        assert_eq!(q(&mut s, "!iAS-TEST,1"), "A16\nAS65000 AS65001\nC\n");
        assert_eq!(q(&mut s, "!e-lc"), "A7\nAS-SUB\nC\n");
        assert_eq!(q(&mut s, "!a"), "F Missing required set name for A query\n");
    }

    #[test]
    fn objects_and_route_search() {
        let (_d, mut s) = session();
        let r = q(&mut s, "!mroute,192.0.2.0/24AS65000");
        assert!(r.starts_with("A") && r.contains("origin: AS65000") && r.ends_with("\nC\n"));
        assert_eq!(q(&mut s, "!mroute,1.1.1.0/24AS1"), "D\n");
        assert_eq!(q(&mut s, "!mfoo"), "F Invalid argument for object lookup: foo\n");
        assert!(q(&mut s, "!r192.0.2.0/24").contains("192.0.2.0/24"));
        assert_eq!(q(&mut s, "!r192.0.2.0/24,o"), "A8\nAS65000\nC\n");
        assert!(q(&mut s, "!r192.0.2.0/25,l").contains("origin: AS65000"));
        assert!(q(&mut s, "!r192.0.2.0/24,M").contains("origin: AS65001"));
        assert_eq!(q(&mut s, "!r192.0.2.0/24,x"), "F Invalid route search option: x\n");
        assert_eq!(q(&mut s, "!rfoo"), "F Invalid input for route search: foo\n");
        assert!(q(&mut s, "!oMNT-A").contains("route: 192.0.2.0/24"));
    }

    #[test]
    fn scope_filter_and_its_switch() {
        let (_d, e) = engine();
        let mut s = Session::new(e.clone(), 30);
        assert!(q(&mut s, "!JA").contains("\"scopefilter_enabled\": false"));
        e.set_scope(Some(irrd_core::scope::ScopeFilter::new(&["198.51.100.0/24".into()], &["65001".into()]).unwrap()));
        assert!(q(&mut s, "!JA").contains("\"scopefilter_enabled\": true"));
        assert_eq!(q(&mut s, "!gAS65001"), "D\n", "origin out of scope");
        assert_eq!(q(&mut s, "!a4AS-TEST"), "A13\n192.0.2.0/24\nC\n", "prefix out of scope");
        assert!(!q(&mut s, "-T route 198.51.100.0/24").contains("198.51.100.0/24"), "hidden from RIPE-style queries");
        assert_eq!(
            q(&mut s, "!fno-scope-filter"),
            "A110\nFiltering out out-of-scope objects is disabled for !r and RIPE style queries for the rest of this connection.\nC\n"
        );
        assert!(q(&mut s, "-T route 198.51.100.0/24").contains("198.51.100.0/24"));
        assert_eq!(q(&mut s, "!gAS65001"), "D\n", "!g is not affected by !fno-scope-filter");
    }

    #[test]
    fn rpki_states_and_filter() {
        let (_d, e) = engine();
        let mut s = Session::new(e.clone(), 30);
        // Not RPKI-aware: no rpki-ov-state lines, and the status reports the filter off.
        assert!(!q(&mut s, "!r192.0.2.0/24").contains("rpki-ov-state"));
        assert!(q(&mut s, "!jA").contains("A:N:0-41"));
        assert!(q(&mut s, "!JA").contains("\"rpki_rov_filter\": false"));

        // ROA for AS65000 covering 192.0.2.0/24 exactly: the AS65001 /25 is invalid.
        let roas = irrd_core::rpki::load_roas(br#"{"roas": [{"asn": 65000, "prefix": "192.0.2.0/24", "maxLength": 24, "ta": "t"}]}"#, None).unwrap();
        e.set_roas(Arc::new(irrd_core::rpki::RoaSet::new(&roas)));
        let r = q(&mut s, "!r192.0.2.0/24");
        assert!(r.contains("origin: AS65000\nmnt-by: MNT-A\nsource: A\nrpki-ov-state:  valid\n"), "{r}");
        assert!(q(&mut s, "!JA").contains("\"rpki_rov_filter\": true"));
        let m = q(&mut s, "-r -T route 198.51.100.0/24");
        assert!(m.contains("rpki-ov-state:  not_found # No ROAs found, or RPKI validation not enabled for source\n"), "{m}");
        assert!(!q(&mut s, "!r192.0.2.0/24,M").contains("AS65001"), "invalid hidden from !r");
        assert_eq!(q(&mut s, "!mroute,192.0.2.0/25AS65001"), "D\n", "and from !m");
        assert!(!q(&mut s, "-M 192.0.2.0/24").contains("AS65001"), "and from RIPE-style queries");
        assert_eq!(q(&mut s, "!a4AS-TEST"), "A29\n192.0.2.0/24 198.51.100.0/24\nC\n", "!a always hides invalid");
        assert_eq!(q(&mut s, "!gAS65001"), "D\n", "!g always hides invalid");
        assert_eq!(
            q(&mut s, "!fno-rpki-filter"),
            "A103\nFiltering out RPKI invalids is disabled for !r and RIPE style queries for the rest of this connection.\nC\n"
        );
        let r = q(&mut s, "!r192.0.2.0/24,M");
        assert!(r.contains("origin: AS65001\nsource: A\nrpki-ov-state:  invalid\n"), "{r}");
        assert!(q(&mut s, "!mroute,192.0.2.0/25AS65001").contains("rpki-ov-state:  invalid"));
        assert_eq!(q(&mut s, "!gAS65001"), "D\n", "!g is not affected by !fno-rpki-filter");
        // A new connection filters again.
        let mut fresh = Session::new(e, 30);
        assert_eq!(q(&mut fresh, "!mroute,192.0.2.0/25AS65001"), "D\n");
    }

    #[test]
    fn password_hashes_never_leave_the_server() {
        let (_d, mut s) = session();
        for query in ["!mmntner,MNT-A", "MNT-A", "-i mnt-by MNT-A", "!oMNT-A"] {
            let r = q(&mut s, query);
            assert!(!r.contains("secrethash"), "{query}: {r}");
            assert!(r.contains("DummyValue") , "{query}: {r}");
        }
        let r = q(&mut s, "!mmntner,MNT-A");
        let (head, rest) = r.split_once('\n').unwrap();
        assert_eq!(head[1..].parse::<usize>().unwrap(), rest.len() - 2, "length is of the filtered text");
    }

    #[test]
    fn ripe_style() {
        let (_d, mut s) = session();
        let none = "%  No entries found for the selected source(s).\n\n\n";
        let r = q(&mut s, "-x 192.0.2.0/24");
        assert!(r.contains("origin: AS65000") && r.ends_with("source: A\n\n\n"), "{r:?}");
        assert_eq!(q(&mut s, "-x 203.0.113.0/24"), none);
        assert!(q(&mut s, "-l 192.0.2.0/25").contains("AS65000"));
        assert!(q(&mut s, "-L 192.0.2.0/25").contains("AS65001"));
        assert!(q(&mut s, "-M 192.0.2.0/24").contains("AS65001"));
        assert_eq!(q(&mut s, "-x"), "%% ERROR: Missing argument for flag/search: x\n\n\n");
        assert_eq!(q(&mut s, "-Z foo"), "%% ERROR: Unrecognised flag/search: Z\n\n\n");
        assert!(q(&mut s, "AS65000").contains("as-name"));
        assert!(q(&mut s, "as-test").contains("AS-TEST"));
        assert_eq!(q(&mut s, "-k"), none);
        assert!(s.multiple_commands);
        assert!(q(&mut s, "-r -F AS-SUB").contains("AS65002"));
        // -T applies to the next query only.
        assert_eq!(q(&mut s, "-T route AS-SUB"), none);
        assert!(q(&mut s, "AS-SUB").contains("AS65002"));
        assert_eq!(q(&mut s, "-s b AS-SUB"), none);
        assert!(q(&mut s, "-a AS-SUB").contains("AS65002"), "-a restores all sources");
        assert_eq!(q(&mut s, "-K AS-SUB"), "as-set: AS-SUB\nmembers: AS65002\n\n\n");
        assert!(q(&mut s, "-t route").contains("route:"));
        assert_eq!(q(&mut s, "-t nope"), "%% ERROR: Unknown object class: nope\n\n\n");
        assert_eq!(q(&mut s, "-q sources"), "A:3:N:Unknown\nB:3:N:Unknown\n\n\n");
        assert!(q(&mut s, "-g A:3:1-LAST").starts_with("%% ERROR"));
        assert!(q(&mut s, "-V agent !gAS65000").starts_with('A'), "user agent then IRRd command");
    }

    #[test]
    fn database_status_commands() {
        let (_d, mut s) = session();
        assert_eq!(q(&mut s, "!jA"), "A9\nA:N:0-41\nC\n");
        assert_eq!(q(&mut s, "!j-*"), "A17\nA:N:0-41\nB:N:0-7\nC\n");
        assert_eq!(q(&mut s, "!jX"), "A21\nX:X:Database unknown\nC\n");
        let r = q(&mut s, "!JA");
        let body = r.split_once('\n').unwrap().1.trim_end_matches("\nC\n");
        let v: Value = serde_json::from_str(body).unwrap();
        assert_eq!(v["A"]["serial_newest_mirror"], 41);
        assert_eq!(v["A"]["source_type"], "regular");
        assert!(body.contains("\n    \"A\": {\n        \"source_type\""), "4-space indent like IRRd");
        assert_eq!(serde_json::from_str::<Value>(q(&mut s, "!Jnope").split_once('\n').unwrap().1.trim_end_matches("\nC\n")).unwrap()["NOPE"]["error"], "Unknown source");
    }

    #[test]
    fn iso_dates() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00+00:00");
        assert_eq!(iso8601(1_700_000_000_123), "2023-11-14T22:13:20+00:00");
        assert_eq!(iso8601(1_709_164_800_000), "2024-02-29T00:00:00+00:00");
    }

    /// Source A journaled from serial 42 for 192.0.2.0/24 clients; B not journaled.
    fn nrtm_session() -> (tempfile::TempDir, Session) {
        let (d, e) = engine();
        let acl = vec![Prefix::parse("192.0.2.0/24").unwrap(), Prefix::parse("2001:db8::/32").unwrap()];
        let infos: Vec<SourceInfo> = e
            .sources()
            .iter()
            .map(|i| SourceInfo { keep_journal: i.name == "A", nrtm_access_list: acl.clone(), ..i.clone() })
            .collect();
        let e = Arc::new(Engine::new(e.store.clone(), infos, Limits::default(), 8));
        e.store.set_journaled(["A".to_string()].into()).unwrap();
        let op = |text: &str, serial| irrd_storage::TimedOp {
            op: irrd_storage::Op::Upsert { text: text.into(), parsed: irrd_rpsl::parse_object(text, None).unwrap() },
            serial,
            received_at: std::time::Instant::now(),
        };
        let del = irrd_storage::TimedOp {
            op: irrd_storage::Op::Delete { class: ObjectClass::AsSet, pk: "AS-SUB".into() },
            serial: 44,
            received_at: std::time::Instant::now(),
        };
        e.store
            .apply("A", vec![op("mntner: MNT-B\nauth: MD5-PW $1$secret\nsource: A\n", 42), op("as-set: AS-NEW\nsource: A\n", 43), del], |st| {
                st.serial = Some(44)
            })
            .unwrap();
        let mut s = Session::new(e, 30);
        s.client = Some("192.0.2.9".parse().unwrap());
        (d, s)
    }

    #[test]
    fn nrtm_serving_as_irrd() {
        let (_d, mut s) = nrtm_session();
        assert_eq!(q(&mut s, "-q sources"), "A:3:X:42-44\nB:3:X:Unknown\n\n\n");
        assert_eq!(
            q(&mut s, "-g A:3:43-LAST"),
            "%START Version: 3 A 43-44\n\nADD 43\n\nas-set: AS-NEW\nsource: A\n\nDEL 44\n\nas-set: AS-SUB\nmembers: AS65002\nsource: A\n\n%END A\n\n\n"
        );
        assert_eq!(q(&mut s, "-g a:1:42-42"), "%START Version: 1 A 42-42\n\nADD\n\nmntner: MNT-B\nauth: MD5-PW DummyValue  # Filtered for security\nsource: A\n\n%END A\n\n\n");
        assert_eq!(q(&mut s, "-g A:3:45-LAST"), "% Warning: there are no newer updates available\n\n\n");

        let err = |s: &mut Session, query: &str| q(s, query).strip_prefix("%% ERROR: ").map(|e| e.trim_end().to_string());
        let cases = [
            ("-g A:3", "Invalid parameter: must contain three elements"),
            ("-g A:3:x-LAST", "Invalid serial range: x-LAST"),
            ("-g A:3:1", "Invalid serial range: 1"),
            ("-g A:2:1-LAST", "Invalid NRTM version: 2"),
            ("-g NOPE:3:1-LAST", "Unknown source: NOPE"),
            ("-g B:3:1-LAST", "No journal kept for this source, unable to serve NRTM queries"),
            ("-g A:3:44-43", "Start of the serial range (44) must be lower or equal to end of the serial range (43)"),
            ("-g A:3:41-LAST", "Serials 41 - 42 do not exist"),
            ("-g A:3:42-50", "Serials 44 - 50 do not exist"),
            ("-g A:3:46-LAST", "Serials 44 - 46 do not exist"),
        ];
        for (query, want) in cases {
            assert_eq!(err(&mut s, query).as_deref(), Some(want), "{query}");
        }

        s.client = Some("::ffff:192.0.2.9".parse().unwrap());
        assert!(q(&mut s, "-g A:3:44-LAST").starts_with("%START"), "IPv4-mapped clients match IPv4 entries");
        s.client = Some("2001:db8::1".parse().unwrap());
        assert!(q(&mut s, "-g A:3:44-LAST").starts_with("%START"));
        s.client = Some("198.51.100.1".parse().unwrap());
        assert_eq!(err(&mut s, "-g A:3:44-LAST").as_deref(), Some("Access denied"));
        assert_eq!(q(&mut s, "-q sources"), "A:3:N:42-44\nB:3:N:Unknown\n\n\n");
        s.client = None;
        assert_eq!(err(&mut s, "-g A:3:44-LAST").as_deref(), Some("Access denied"));
        assert_eq!(q(&mut s, "!jA"), "A9\nA:Y:0-44\nC\n");
    }
}
