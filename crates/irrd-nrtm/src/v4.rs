//! NRTMv4 client, draft-ietf-grow-nrtm-v4-11. Section references below are to that draft.
use crate::{ops, ops::OpContext, NrtmError};
use anyhow::Context;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use irrd_import::{decompress, open_raw, ImportOptions, ImportStats, Progress, Staged, Tap};
use irrd_storage::{Nrtm4State, Store, TimedOp, UpdateEvent};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, Read};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_UNF_BYTES: u64 = 64 << 20;
const MAX_DELTA_BYTES: u64 = 512 << 20;
const RS: u8 = 0x1e;

pub struct V4Config<'a> {
    pub source: &'a str,
    pub notification_url: &'a str,
    /// Trust anchor when no key has been learned yet (5.6).
    pub initial_public_key: &'a str,
    pub class_filter: Option<&'a HashSet<String>>,
    pub timeout: Duration,
    pub import: ImportOptions,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct FileRef {
    version: u64,
    url: String,
    hash: String,
}

/// The JWS payload of 6.3. Unknown fields are ignored for forward compatibility.
#[derive(Deserialize, Debug)]
struct Unf {
    nrtm_version: u64,
    timestamp: String,
    #[serde(rename = "type")]
    kind: String,
    source: String,
    session_id: String,
    version: u64,
    snapshot: FileRef,
    #[serde(default)]
    deltas: Vec<FileRef>,
    next_signing_key: Option<String>,
}

#[derive(Deserialize, Debug)]
struct FileHeader {
    nrtm_version: u64,
    #[serde(rename = "type")]
    kind: String,
    source: String,
    session_id: String,
    version: u64,
}

#[derive(Deserialize)]
struct SnapshotRecord {
    object: String,
}

#[derive(Deserialize)]
#[serde(tag = "action")]
enum DeltaRecord {
    #[serde(rename = "add_modify")]
    AddModify { object: String },
    #[serde(rename = "delete")]
    Delete { object_class: String, primary_key: String },
}

/// A public key as text: PEM, or JWK JSON as some operators publish it.
fn parse_key(text: &str) -> Result<VerifyingKey, String> {
    let t = text.trim();
    if t.starts_with('{') {
        let jwk = p256::elliptic_curve::JwkEcKey::from_str(t).map_err(|e| format!("invalid JWK: {e}"))?;
        let pk = p256::PublicKey::from_jwk(&jwk).map_err(|e| format!("invalid JWK key: {e}"))?;
        return Ok(pk.into());
    }
    use p256::pkcs8::DecodePublicKey;
    VerifyingKey::from_public_key_pem(t).map_err(|e| format!("invalid public key: {e}"))
}

/// Verify JWS Compact Serialization with ES256 (6.4), returning the payload.
/// The algorithm comes from the signed header but only ES256 is accepted: `none`, MACs and anything
/// else are refused, so that an attacker cannot choose how the signature is checked.
fn verify_jws(jws: &[u8], key: &VerifyingKey) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(jws).map_err(|_| "JWS is not UTF-8")?.trim();
    let mut parts = text.split('.');
    let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err("not JWS Compact Serialization".into());
    };
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(h).map_err(|e| format!("JWS header: {e}"))?).map_err(|e| format!("JWS header: {e}"))?;
    match header.get("alg").and_then(|a| a.as_str()) {
        Some("ES256") => {}
        other => return Err(format!("unsupported JWS algorithm {other:?}: only ES256 is implemented")),
    }
    if header.get("crit").is_some() {
        return Err("JWS header has unsupported crit parameters".into());
    }
    let sig = URL_SAFE_NO_PAD.decode(s).map_err(|e| format!("JWS signature: {e}"))?;
    let sig = Signature::from_slice(&sig).map_err(|e| format!("JWS signature: {e}"))?;
    key.verify(format!("{h}.{p}").as_bytes(), &sig).map_err(|_| "signature does not verify".to_string())?;
    URL_SAFE_NO_PAD.decode(p).map_err(|e| format!("JWS payload: {e}"))
}

fn is_uuid_v4(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
        && b[14] == b'4'
        && matches!(b[19], b'8' | b'9' | b'a' | b'b' | b'A' | b'B')
}

/// 6.3: every structural rule of the notification file. Returns the file's age when it is stale.
fn validate_unf(unf: &Unf, source: &str, now: time::OffsetDateTime) -> Result<Option<i64>, String> {
    if unf.nrtm_version != 4 {
        return Err(format!("nrtm_version is {}, must be 4", unf.nrtm_version));
    }
    if unf.kind != "notification" {
        return Err(format!("type is {:?}, must be notification", unf.kind));
    }
    if !unf.source.eq_ignore_ascii_case(source) {
        return Err(format!("source is {}, expected {source}", unf.source));
    }
    if !is_uuid_v4(&unf.session_id) {
        return Err(format!("session_id {} is not a UUIDv4", unf.session_id));
    }
    if !unf.timestamp.ends_with('Z') {
        return Err(format!("timestamp {} must have time-offset Z", unf.timestamp));
    }
    let ts = time::OffsetDateTime::parse(&unf.timestamp, &time::format_description::well_known::Rfc3339)
        .map_err(|e| format!("invalid timestamp {}: {e}", unf.timestamp))?;
    let highest = unf.deltas.last().map_or(unf.snapshot.version, |d| d.version.max(unf.snapshot.version));
    if unf.version == 0 || unf.version != highest {
        return Err(format!("version {} must equal the highest snapshot or delta version {highest}", unf.version));
    }
    for pair in unf.deltas.windows(2) {
        if pair[1].version != pair[0].version + 1 {
            return Err("delta versions are not contiguous".to_string());
        }
    }
    for f in unf.deltas.iter().chain(std::iter::once(&unf.snapshot)) {
        if f.version == 0 {
            return Err("file version must be positive".into());
        }
        if f.hash.len() != 64 || !f.hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("hash {:?} is not hex SHA-256", f.hash));
        }
        check_relative(&f.url)?;
    }
    if let Some(k) = &unf.next_signing_key {
        parse_key(k).map_err(|e| format!("invalid next_signing_key: {e}"))?;
    }
    let age = (now - ts).whole_seconds();
    Ok((age > 24 * 3600).then_some(age))
}

/// File URLs MUST be relative (6.3). Refusing anything else stops a compromised notification file
/// from pointing the client at arbitrary hosts or local paths.
fn check_relative(url: &str) -> Result<(), String> {
    if url.contains("://") || url.starts_with('/') || url.starts_with('\\') || url.split('/').any(|s| s == "..") || url.contains('?') {
        return Err(format!("file URL {url:?} is not a plain relative path"));
    }
    Ok(())
}

fn join_url(base: &str, relative: &str) -> Result<String, String> {
    check_relative(relative)?;
    let dir = base.rsplit_once('/').map(|x| x.0).ok_or("notification URL has no path")?;
    Ok(format!("{dir}/{relative}"))
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Hashes of the snapshot and deltas in this file, keyed for comparison across files (5.4).
fn file_hashes(unf: &Unf) -> BTreeMap<String, (String, String)> {
    let mut m = BTreeMap::new();
    m.insert(format!("snapshot-{}", unf.snapshot.version), (unf.snapshot.url.clone(), unf.snapshot.hash.to_lowercase()));
    for d in &unf.deltas {
        m.insert(format!("delta-{}", d.version), (d.url.clone(), d.hash.to_lowercase()));
    }
    m
}

fn check_history(unf: &Unf, known: &BTreeMap<String, (String, String)>) -> Result<(), String> {
    for (k, (_, hash)) in file_hashes(unf) {
        if let Some((_, old_hash)) = known.get(&k) {
            if *old_hash != hash {
                return Err(format!("{k} has hash {hash}, but had {old_hash} in an earlier notification file: the server is rewriting history"));
            }
        }
    }
    Ok(())
}

fn validate_header(h: &FileHeader, kind: &str, source: &str, session: &str, version: u64) -> Result<(), String> {
    if h.nrtm_version != 4 {
        return Err(format!("{kind} header nrtm_version {}", h.nrtm_version));
    }
    if h.kind != kind {
        return Err(format!("header type {:?}, expected {kind}", h.kind));
    }
    if !h.source.eq_ignore_ascii_case(source) {
        return Err(format!("{kind} header source {}, expected {source}", h.source));
    }
    if h.session_id != session {
        return Err(format!("{kind} header session {}, expected {session}", h.session_id));
    }
    if h.version != version {
        return Err(format!("{kind} header version {}, expected {version}", h.version));
    }
    Ok(())
}

/// Reads RFC 7464 records one at a time, bounded by `max` bytes per record and `max_total` for the file.
struct JsonSeq<R> {
    r: R,
    max: u64,
    max_total: u64,
    /// Bytes consumed so far, separators and skipped empty records included: those cost a reader too.
    read: u64,
}

impl<R: BufRead> JsonSeq<R> {
    fn next_record(&mut self) -> Result<Option<Vec<u8>>, String> {
        loop {
            let mut buf = Vec::new();
            let n = (&mut self.r).take(self.max + 1).read_until(RS, &mut buf).map_err(|e| format!("read error: {e}"))?;
            if n == 0 {
                return Ok(None);
            }
            self.read += n as u64;
            if self.read > self.max_total {
                return Err(format!("exceeds the {} byte limit", self.max_total));
            }
            if buf.last() == Some(&RS) {
                buf.pop();
            } else if buf.len() as u64 > self.max {
                return Err("JSON sequence record too long".into());
            }
            if !buf.iter().all(u8::is_ascii_whitespace) {
                return Ok(Some(buf));
            }
        }
    }
}

/// What happened in one sync run.
#[derive(Debug, Default, Clone)]
pub struct V4Outcome {
    pub upstream_version: u64,
    pub local_version: u64,
    pub loaded_snapshot: Option<ImportStats>,
    pub deltas_applied: u64,
    pub stale_seconds: Option<i64>,
    pub rotated_key: bool,
}

/// One client pass: fetch and verify the notification file, then load a snapshot or apply deltas.
pub fn sync(
    store: &Arc<Store>,
    cfg: &V4Config,
    force_reload: bool,
    progress: Arc<Progress>,
    on_events: &mut dyn FnMut(Vec<UpdateEvent>),
) -> Result<V4Outcome, NrtmError> {
    let raw = irrd_import::fetch_small(cfg.notification_url, MAX_UNF_BYTES, cfg.timeout)
        .map_err(|e| NrtmError::from_fetch("notification file", e))?;
    sync_with_unf(store, cfg, &raw, force_reload, progress, on_events)
}

fn sync_with_unf(
    store: &Arc<Store>,
    cfg: &V4Config,
    raw_unf: &[u8],
    force_reload: bool,
    progress: Arc<Progress>,
    on_events: &mut dyn FnMut(Vec<UpdateEvent>),
) -> Result<V4Outcome, NrtmError> {
    let st = store.source_state(cfg.source).map_err(NrtmError::Other)?;
    let has_data = store.reader().map_err(NrtmError::Other)?.generation(cfg.source).map_err(NrtmError::Other)?.is_some();
    let known = st.nrtm4.clone().unwrap_or_default();

    // 5.6/9.6: current key, else the announced next key. A valid next key retires the old one for good.
    let (payload, used_key, rotated) = verify_unf(raw_unf, &known, cfg)?;
    let unf: Unf = serde_json::from_slice(&payload).map_err(|e| NrtmError::Rejected(format!("notification file: {e}")))?;
    let stale = validate_unf(&unf, cfg.source, time::OffsetDateTime::now_utc()).map_err(|e| NrtmError::Rejected(format!("notification file: {e}")))?;
    if let Some(age) = stale {
        // 5.6: SHOULD warn, MAY continue.
        tracing::warn!(source = cfg.source, age_seconds = age, "stale NRTMv4 notification file");
    }

    let mut out = V4Outcome { upstream_version: unf.version, local_version: known.version, stale_seconds: stale, rotated_key: rotated, ..Default::default() };
    let same_session = has_data && known.session_id == unf.session_id && known.version > 0;
    if same_session {
        if known.version > unf.version {
            // 5.4: must be rejected. One version behind is routine caching; more suggests a faulty server.
            let d = known.version - unf.version;
            let kind = if d == 1 { "single version older (likely cache)" } else { "much older: likely a faulty server" };
            return Err(NrtmError::Rejected(format!("notification file version {} is below local {}: {kind}", unf.version, known.version)));
        }
        check_history(&unf, &known.file_hashes).map_err(NrtmError::Rejected)?;
    }

    let new_state = |version: u64, unf: &Unf, old: &Nrtm4State| {
        // Hashes remain comparable for as long as the file references them; prune what fell out.
        let mut hashes = file_hashes(unf);
        for (k, v) in &old.file_hashes {
            if old.session_id == unf.session_id && !hashes.contains_key(k) && hashes.len() < 20_000 {
                hashes.insert(k.clone(), v.clone());
            }
        }
        Nrtm4State {
            session_id: unf.session_id.clone(),
            version,
            current_key: Some(used_key.clone()),
            next_key: unf.next_signing_key.clone(),
            file_hashes: hashes,
        }
    };

    let min_delta = unf.deltas.first().map(|d| d.version);
    let can_use_deltas = same_session
        && !force_reload
        && (known.version == unf.version || min_delta.is_some_and(|m| m <= known.version + 1));

    let mut applied_from = known.version;
    if !can_use_deltas {
        let new = new_state(unf.snapshot.version, &unf, &known);
        let stats = load_snapshot(store, cfg, &unf, new, progress)?;
        out.loaded_snapshot = Some(stats);
        out.local_version = unf.snapshot.version;
        applied_from = unf.snapshot.version;
    }
    for delta in unf.deltas.iter().filter(|d| d.version > applied_from) {
        let new = new_state(delta.version, &unf, &known);
        apply_delta(store, cfg, &unf, delta, new, on_events)?;
        out.deltas_applied += 1;
        out.local_version = delta.version;
    }
    // Record key changes and new hashes even when there was nothing to load.
    if out.loaded_snapshot.is_none() && out.deltas_applied == 0 {
        let new = new_state(known.version, &unf, &known);
        store.update_state(cfg.source, |s| s.nrtm4 = Some(new)).map_err(NrtmError::Other)?;
    }
    Ok(out)
}

fn verify_unf(raw: &[u8], known: &Nrtm4State, cfg: &V4Config) -> Result<(Vec<u8>, String, bool), NrtmError> {
    let rejected = NrtmError::Rejected;
    if let Some(cur) = &known.current_key {
        let key = parse_key(cur).map_err(rejected)?;
        let first_err = match verify_jws(raw, &key) {
            Ok(p) => return Ok((p, cur.clone(), false)),
            Err(e) => e,
        };
        if let Some(next) = &known.next_key {
            let key = parse_key(next).map_err(rejected)?;
            if let Ok(p) = verify_jws(raw, &key) {
                tracing::info!(source = cfg.source, "NRTMv4 signing key rotated");
                return Ok((p, next.clone(), true));
            }
        }
        return Err(NrtmError::Rejected(format!("notification file not signed by a known key: {first_err}")));
    }
    let key = parse_key(cfg.initial_public_key).map_err(|e| NrtmError::Rejected(format!("configured key: {e}")))?;
    let p = verify_jws(raw, &key).map_err(|e| NrtmError::Rejected(format!("notification file: {e}")))?;
    Ok((p, cfg.initial_public_key.to_string(), false))
}

fn load_snapshot(store: &Arc<Store>, cfg: &V4Config, unf: &Unf, new: Nrtm4State, progress: Arc<Progress>) -> Result<ImportStats, NrtmError> {
    let url = join_url(cfg.notification_url, &unf.snapshot.url).map_err(NrtmError::Rejected)?;
    tracing::info!(source = cfg.source, version = unf.snapshot.version, %url, "loading NRTMv4 snapshot");
    // As for a dump (`import_files`): `timeout` bounds each read only, so the whole has a deadline too.
    let deadline = Instant::now() + cfg.import.max_duration;
    let raw = open_raw(&url, cfg.timeout).map_err(|e| NrtmError::from_fetch("snapshot download", e))?;
    // Hash-verifying tee: the snapshot is parsed as it streams, and its data stays unreachable until the
    // hash of the whole file has matched at the end, satisfying "MUST NOT load any data" from a rejected file.
    let (tee, hasher) = Tap::new(raw, progress.clone(), deadline);
    let reader = decompress(tee).map_err(|e| NrtmError::Transient(format!("snapshot: {e:#}")))?;
    // Decompressed bytes, before an endless or exploding stream is staged until the disk is full.
    let mut seq = JsonSeq { r: reader, max: cfg.import.max_object_bytes as u64, max_total: cfg.import.max_bytes, read: 0 };
    let mut staged = Staged::begin(store, cfg.import.clone(), progress).map_err(NrtmError::Other)?;
    let run = (|| -> Result<(), NrtmError> {
        let rej = |e: String| NrtmError::Rejected(format!("snapshot: {e}"));
        let header = seq.next_record().map_err(rej)?.ok_or_else(|| rej("empty file".into()))?;
        let header: FileHeader = serde_json::from_slice(&header).map_err(|e| rej(format!("header: {e}")))?;
        validate_header(&header, "snapshot", cfg.source, &unf.session_id, unf.snapshot.version).map_err(rej)?;
        while let Some(rec) = seq.next_record().map_err(rej)? {
            let rec: SnapshotRecord = serde_json::from_slice(&rec).map_err(|e| rej(format!("record: {e}")))?;
            // Chunked by `Staged`, in objects and in bytes, as a dump is.
            staged.push(rec.object).map_err(NrtmError::Other)?;
        }
        staged.flush().map_err(NrtmError::Other)?;
        let got = hex::encode(hasher.lock().clone().finalize());
        if !got.eq_ignore_ascii_case(&unf.snapshot.hash) {
            return Err(rej(format!("hash {got} does not match signed hash {}", unf.snapshot.hash)));
        }
        Ok(())
    })();
    match run {
        Err(e) => {
            staged.abort().map_err(NrtmError::Other)?;
            Err(e)
        }
        Ok(()) => staged
            .activate(|st| {
                st.nrtm4 = Some(new);
                st.serial = None;
            })
            .map_err(NrtmError::Other),
    }
}

/// The most decompressed bytes of one delta file. The import limit is far above `MAX_DELTA_BYTES` unless
/// set lower, so in practice this is `MAX_DELTA_BYTES`.
fn delta_limit(import: &ImportOptions) -> u64 {
    MAX_DELTA_BYTES.min(import.max_bytes)
}

/// Verify, parse and fully validate one delta file before touching any data, then commit it in one
/// atomic write with its version: "processed either completely, or not at all" (5.4).
fn apply_delta(
    store: &Arc<Store>,
    cfg: &V4Config,
    unf: &Unf,
    delta: &FileRef,
    new: Nrtm4State,
    on_events: &mut dyn FnMut(Vec<UpdateEvent>),
) -> Result<(), NrtmError> {
    let url = join_url(cfg.notification_url, &delta.url).map_err(NrtmError::Rejected)?;
    let mut raw = Vec::new();
    open_raw(&url, cfg.timeout)
        .and_then(|r| r.take(MAX_DELTA_BYTES + 1).read_to_end(&mut raw).context("read"))
        .map_err(|e| NrtmError::from_fetch(&format!("delta {} download", delta.version), e))?;
    if raw.len() as u64 > MAX_DELTA_BYTES {
        return Err(NrtmError::Rejected(format!("delta {} exceeds {MAX_DELTA_BYTES} bytes", delta.version)));
    }
    let rej = |e: String| NrtmError::Rejected(format!("delta {}: {e}", delta.version));
    let got = sha256_hex(&raw);
    if !got.eq_ignore_ascii_case(&delta.hash) {
        return Err(rej(format!("hash {got} does not match signed hash {}", delta.hash)));
    }
    let reader = decompress(std::io::Cursor::new(raw)).map_err(|e| rej(e.to_string()))?;
    // A delta is held in memory whole until its one commit, and its compressed size says little about that:
    // each record is bounded as an object is, and their total as the download was.
    let mut seq = JsonSeq { r: reader, max: cfg.import.max_object_bytes as u64, max_total: delta_limit(&cfg.import), read: 0 };
    let header = seq.next_record().map_err(rej)?.ok_or_else(|| rej("empty file".into()))?;
    let header: FileHeader = serde_json::from_slice(&header).map_err(|e| rej(format!("header: {e}")))?;
    validate_header(&header, "delta", cfg.source, &unf.session_id, delta.version).map_err(rej)?;
    let ctx = OpContext { source: cfg.source, class_filter: cfg.class_filter };
    let mut group: Vec<TimedOp> = Vec::new();
    let mut records = 0;
    let at = Instant::now();
    while let Some(rec) = seq.next_record().map_err(rej)? {
        records += 1;
        let rec: DeltaRecord = serde_json::from_slice(&rec).map_err(|e| rej(format!("record {records}: {e}")))?;
        match rec {
            DeltaRecord::AddModify { object } => group.extend(ops::add(&ctx, object, delta.version, at)),
            DeltaRecord::Delete { object_class, primary_key } => group.push(ops::del_key(&ctx, &object_class, &primary_key, delta.version, at)),
        }
    }
    if records == 0 {
        return Err(rej("a delta file must contain at least one change".into()));
    }
    let t = Instant::now();
    let events = store
        .apply(cfg.source, group, |st| {
            st.nrtm4 = Some(new);
            st.serial = None;
        })
        .map_err(NrtmError::Other)?;
    irrd_metrics::DB_COMMIT_DURATION.with_label_values(&[cfg.source]).observe(t.elapsed().as_secs_f64());
    on_events(events);
    Ok(())
}

#[cfg(test)]
mod tests;
