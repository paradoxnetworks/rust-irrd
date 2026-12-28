//! NRTMv3 client over a blocking socket. The stream is parsed as it arrives: memory stays bounded and
//! valid prefixes commit in groups, each with the checkpoint of its last operation.
use crate::{ops, ops::OpContext, NrtmError};
use irrd_rpsl::{Paragraph, Paragraphs};
use irrd_storage::{Op, Store, TimedOp, UpdateEvent};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

pub struct V3Config<'a> {
    pub source: &'a str,
    pub host: &'a str,
    pub port: u16,
    /// `host:port` tried only when no address of `host` connects: the upstream behind a mirror serving
    /// its journal. Its serials are the same, so switching needs no reload.
    pub fallback: Option<&'a str>,
    /// Sent as `-V` to `host` when a fallback is set, so that the hub (a rust-irrd serving its journal) can
    /// show who follows it. Never sent to the fallback, the upstream itself.
    pub agent: Option<&'a str>,
    pub timeout: Duration,
    pub class_filter: Option<&'a HashSet<String>>,
    /// Operations per atomic commit.
    pub group_size: usize,
    pub max_object_bytes: usize,
    /// Treat a serial gap inside a stream as a reason to reload rather than a warning.
    pub reload_on_gap: bool,
    /// Polled while waiting on the socket: true abandons the read, so shutdown and reload don't wait
    /// out `timeout` on a silent upstream.
    pub stop: Option<&'a (dyn Fn() -> bool + Sync)>,
}

#[derive(Debug, Default, PartialEq)]
pub struct V3Outcome {
    pub ops: u64,
    pub gaps: u64,
    /// Last serial the stream covered, also the committed checkpoint.
    pub last_serial: Option<u64>,
    pub up_to_date: bool,
    /// The fallback answered, not `host`.
    pub via_fallback: bool,
}

/// How often a blocked read checks `V3Config::stop`.
const POLL: Duration = Duration::from_secs(1);
/// Per address. rr.level3.net lists an address that drops SYNs; waiting the whole NRTM timeout (300 s)
/// on it before trying the next one stalled every poll and every shutdown.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// A socket whose reads wait in `POLL` slices: an error after `timeout` without data, or as soon as
/// `stop` says so.
struct Conn<'a> {
    s: TcpStream,
    via_fallback: bool,
    timeout: Duration,
    stop: Option<&'a (dyn Fn() -> bool + Sync)>,
}

impl Read for Conn<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let started = Instant::now();
        loop {
            match self.s.read(buf) {
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    if self.stop.is_some_and(|f| f()) {
                        // Not `Interrupted`: std readers retry that.
                        return Err(std::io::Error::other("stopping"));
                    }
                    if started.elapsed() >= self.timeout {
                        return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out"));
                    }
                }
                r => return r,
            }
        }
    }
}

fn connect<'a>(cfg: &V3Config<'a>) -> Result<Conn<'a>, NrtmError> {
    let (host, port, timeout) = (cfg.host, cfg.port, cfg.timeout);
    let transient = |e: std::io::Error| NrtmError::Transient(format!("connect to {host}:{port}: {e}"));
    let mut last = None;
    let mut addrs: Vec<_> = match (host, port).to_socket_addrs() {
        Ok(a) => a.collect(),
        Err(e) if cfg.fallback.is_some() => {
            last = Some(e);
            vec![]
        }
        Err(e) => return Err(transient(e)),
    };
    let primary = addrs.len();
    if let Some(f) = cfg.fallback {
        match f.to_socket_addrs() {
            Ok(a) => addrs.extend(a),
            Err(e) => last = Some(e),
        }
    }
    for (i, a) in addrs.into_iter().enumerate() {
        if i == primary {
            tracing::warn!(source = cfg.source, %host, fallback = cfg.fallback, "NRTM host unreachable; using the fallback");
        }
        if cfg.stop.is_some_and(|f| f()) {
            return Err(NrtmError::Transient("stopping".into()));
        }
        match TcpStream::connect_timeout(&a, CONNECT_TIMEOUT.min(timeout)) {
            Ok(s) => {
                s.set_read_timeout(Some(POLL.min(timeout))).map_err(transient)?;
                s.set_write_timeout(Some(timeout)).map_err(transient)?;
                return Ok(Conn { s, timeout, stop: cfg.stop, via_fallback: i >= primary });
            }
            Err(e) => {
                tracing::debug!(source = cfg.source, %a, error = %e, "NRTM connect failed; trying next address");
                last = Some(e)
            }
        }
    }
    Err(transient(last.unwrap_or_else(|| std::io::Error::other("no addresses"))))
}

/// Ask the upstream for its serial range with `-q sources`. `None` when it doesn't say.
pub fn query_range(cfg: &V3Config) -> Result<Option<(u64, u64)>, NrtmError> {
    let mut s = connect(cfg)?;
    s.s.write_all(b"-q sources\n").map_err(|e| NrtmError::Transient(e.to_string()))?;
    let mut buf = Vec::new();
    // ponytail: IRRd closes after a single query; a server that doesn't simply hits the read timeout.
    let _ = s.take(1 << 20).read_to_end(&mut buf);
    Ok(parse_range(&String::from_utf8_lossy(&buf), cfg.source))
}

/// Find `SOURCE:3:X:first-last` in a `-q sources` response.
fn parse_range(text: &str, source: &str) -> Option<(u64, u64)> {
    text.lines().find_map(|l| {
        let mut f = l.split(':');
        if !f.next()?.eq_ignore_ascii_case(source) {
            return None;
        }
        let range = f.nth(2)?;
        let (a, b) = range.trim().split_once('-')?;
        Some((a.parse().ok()?, b.parse().ok()?))
    })
}

struct Start {
    version: u64,
    source: String,
    first: u64,
    last: u64,
}

/// `% START Version: 3 RIPE 100-200` with IRRd's whitespace tolerance.
fn parse_start(line: &str) -> Option<Start> {
    let rest = line.strip_prefix('%')?.trim_start();
    let rest = rest.strip_prefix("START")?.trim_start();
    let rest = rest.strip_prefix("Version:")?.trim_start();
    let mut f = rest.split_whitespace();
    let version = f.next()?.parse().ok()?;
    let source = f.next()?.to_uppercase();
    let (a, b) = f.next()?.split_once('-')?;
    Some(Start { version, source, first: a.parse().ok()?, last: b.parse().ok()? })
}

/// What a comment paragraph means for the stream.
fn classify_comment(p: &str, source: &str) -> Option<Comment> {
    let upper = p.trim().to_uppercase();
    let body = upper.trim_start_matches(['%', ' ']);
    if body == format!("END {source}") {
        return Some(Comment::End);
    }
    // IRRd's two: "no newer updates available" when current, "no updates available" with an empty journal.
    if body.starts_with("WARNING") && (body.contains("NO NEWER UPDATES") || body.contains("NO UPDATES AVAILABLE")) {
        return Some(Comment::UpToDate);
    }
    if body.starts_with("ERROR") {
        // IRRd: "Serials 1 - 5 do not exist". RIPE: "%ERROR:401: invalid range: Not within 10-20".
        // AFRINIC: "%ERROR:401: (Requesting serials older than 14 days will be rejected)".
        let gone = ["DO NOT EXIST", "SERIALS OLDER THAN", "INVALID RANGE", "NOT WITHIN", "OUT OF RANGE", "NOT AVAILABLE"];
        let msg = p.trim().to_string();
        return Some(if gone.iter().any(|g| upper.contains(g)) { Comment::JournalGone(msg) } else { Comment::Error(msg) });
    }
    None
}

/// The newest serial in a RIPE `%ERROR:401: invalid range: Not within <oldest>-<newest>` reply.
fn not_within_newest(msg: &str) -> Option<u64> {
    let upper = msg.to_uppercase();
    let rest = &upper[upper.find("NOT WITHIN")? + "NOT WITHIN".len()..];
    let (_, newest) = rest.trim().split_once('-')?;
    newest.trim().trim_end_matches('.').parse().ok()
}

enum Comment {
    End,
    UpToDate,
    JournalGone(String),
    Error(String),
}

/// Request updates after `local_serial` and apply them. Connects, sends, and runs `apply_stream`.
pub fn sync(
    store: &Store,
    cfg: &V3Config,
    local_serial: u64,
    on_events: &mut dyn FnMut(Vec<UpdateEvent>),
) -> Result<V3Outcome, NrtmError> {
    let mut s = connect(cfg)?;
    let via_fallback = s.via_fallback;
    let agent = cfg.agent.filter(|a| cfg.fallback.is_some() && !via_fallback && !a.is_empty() && !a.contains(char::is_whitespace));
    let query = match agent {
        Some(a) => format!("-V {a} -g {}:3:{}-LAST\n", cfg.source, local_serial + 1),
        None => format!("-g {}:3:{}-LAST\n", cfg.source, local_serial + 1),
    };
    s.s.write_all(query.as_bytes()).map_err(|e| NrtmError::Transient(format!("send: {e}")))?;
    let mut out = apply_stream(store, cfg, BufReader::with_capacity(1 << 16, s), local_serial, on_events)?;
    out.via_fallback = via_fallback;
    Ok(out)
}

/// Validate and apply one NRTM response.
pub fn apply_stream<R: BufRead>(
    store: &Store,
    cfg: &V3Config,
    reader: R,
    local_serial: u64,
    on_events: &mut dyn FnMut(Vec<UpdateEvent>),
) -> Result<V3Outcome, NrtmError> {
    let source = cfg.source;
    let ctx = OpContext { source, class_filter: cfg.class_filter };
    let mut paras = Paragraphs::new(reader, cfg.max_object_bytes, false);
    let mut start: Option<Start> = None;
    let mut current: Option<u64> = None;
    let mut group: Vec<TimedOp> = Vec::with_capacity(cfg.group_size);
    let mut out = V3Outcome::default();
    let io = |e: std::io::Error| NrtmError::Transient(format!("stream read for {source}: {e}"));

    let commit = |group: &mut Vec<TimedOp>, serial: u64, on_events: &mut dyn FnMut(Vec<UpdateEvent>)| -> Result<(), NrtmError> {
        let t = Instant::now();
        let events = store.apply(source, std::mem::take(group), |st| st.serial = Some(serial)).map_err(NrtmError::Other)?;
        irrd_metrics::DB_COMMIT_DURATION.with_label_values(&[source]).observe(t.elapsed().as_secs_f64());
        on_events(events);
        Ok(())
    };

    loop {
        let Some(p) = paras.next_item().map_err(io)? else {
            // A short read that never reached %END. Earlier groups are valid and stay committed.
            let what = if start.is_some() { "before %END" } else { "without a START line" };
            if !group.is_empty() {
                let serial = group.last().map_or(0, |o| o.serial);
                commit(&mut group, serial, on_events)?;
            }
            return Err(NrtmError::Transient(format!("NRTM stream for {source} ended {what}: connection lost or incomplete response")));
        };
        let p = match p {
            Paragraph::Text(p) => p,
            // Not the object of an ADD/DEL, so no serial to reject it under: refuse rather than skip it unseen.
            Paragraph::Oversized(head) => {
                return Err(NrtmError::Rejected(format!(
                    "paragraph in NRTM stream exceeds the {} byte object limit: {head}",
                    cfg.max_object_bytes
                )))
            }
        };
        let first_line = p.lines().next().unwrap_or("");
        if first_line.starts_with('%') || first_line.starts_with('#') {
            if let Some(st) = parse_start(first_line) {
                if start.is_some() {
                    return Err(NrtmError::Rejected(format!("second START line in NRTM stream: {first_line}")));
                }
                if st.source != source {
                    return Err(NrtmError::Rejected(format!("NRTM START line has source {}, expected {source}", st.source)));
                }
                if st.version != 1 && st.version != 3 {
                    return Err(NrtmError::Rejected(format!("unsupported NRTM version {}", st.version)));
                }
                if st.first > local_serial + 1 {
                    return Err(NrtmError::NeedsReload(format!(
                        "upstream stream starts at serial {}, but {} is next: {} serials are missing",
                        st.first, local_serial + 1, st.first - local_serial - 1
                    )));
                }
                start = Some(st);
                continue;
            }
            match classify_comment(&p, source) {
                Some(Comment::UpToDate) if start.is_none() => {
                    out.up_to_date = true;
                    return Ok(out);
                }
                // RIPE answers a request for newest+1 with "Not within <oldest>-<newest>": nothing new, not a lost journal.
                Some(Comment::JournalGone(m)) if start.is_none() && not_within_newest(&m) == Some(local_serial) => {
                    out.up_to_date = true;
                    return Ok(out);
                }
                Some(Comment::JournalGone(m)) => return Err(NrtmError::NeedsReload(format!("upstream journal unavailable: {m}"))),
                Some(Comment::Error(m)) if crate::is_refusal(&m) => {
                    return Err(NrtmError::Refused { message: format!("upstream refused: {m}"), retry_after: None })
                }
                Some(Comment::Error(m)) => return Err(NrtmError::Transient(format!("upstream error: {m}"))),
                Some(Comment::End) => {
                    let Some(st) = &start else {
                        return Err(NrtmError::Rejected("%END before START in NRTM stream".into()));
                    };
                    if let Some(c) = current {
                        if c > st.last && st.version != 3 {
                            return Err(NrtmError::Rejected(format!("expected operations up to serial {}, last was {c}", st.last)));
                        }
                    }
                    // Trust the header's range only when it does not regress below what we applied.
                    let checkpoint = st.last.max(current.unwrap_or(0)).max(local_serial);
                    commit(&mut group, checkpoint, on_events)?;
                    out.last_serial = Some(checkpoint);
                    return Ok(out);
                }
                _ => continue,
            }
        }
        let (word, line_serial) = match first_line.split_once(' ') {
            Some((w, n)) => (w, Some(n.trim())),
            None => (first_line.trim(), None),
        };
        if word != "ADD" && word != "DEL" {
            return Err(NrtmError::Rejected(format!("unexpected paragraph in NRTM stream: {}", first_line.chars().take(80).collect::<String>())));
        }
        let Some(st) = &start else {
            return Err(NrtmError::Rejected(format!("operation before START line: {first_line}")));
        };
        let expected = current.map_or(st.first, |c| c + 1);
        let serial = match line_serial {
            None => expected,
            Some(n) => {
                let n: u64 = n.parse().map_err(|_| NrtmError::Rejected(format!("bad serial in NRTM stream: {first_line}")))?;
                if n < expected {
                    return Err(NrtmError::Rejected(format!("out-of-order NRTM serial {n}, expected at least {expected}")));
                }
                if n > expected {
                    // IRRd treats gaps as legal: upstream filtering removes operations from streams.
                    // Never silently: counted in irrd_nrtm_serial_gaps_total, logged at debug (RIPE gaps
                    // every few minutes), and optionally a reload.
                    out.gaps += 1;
                    irrd_metrics::SERIAL_GAPS.with_label_values(&[source]).inc();
                    tracing::debug!(source, "NRTM serial gap: expected {expected}, got {n}");
                    if cfg.reload_on_gap {
                        return Err(NrtmError::NeedsReload(format!("serial gap: expected {expected}, got {n}")));
                    }
                }
                n
            }
        };
        current = Some(serial);
        let Some(object) = paras.next_item().map_err(io)? else {
            return Err(NrtmError::Transient(format!("NRTM stream for {source} ended after {first_line}")));
        };
        let at = Instant::now();
        // Serials at or below the checkpoint are duplicates from an overlapping range: skip, stay idempotent.
        if serial <= local_serial {
            continue;
        }
        let op = match object {
            Paragraph::Text(object) if word == "ADD" => ops::add(&ctx, object, serial, at),
            Paragraph::Text(object) => ops::del_text(&ctx, object, serial, at),
            // As IRRd does with an object it cannot parse: this one operation is recorded as rejected and
            // the serial advances. What is stored under its key, if anything, stays.
            Paragraph::Oversized(head) if word == "ADD" => Some(TimedOp {
                op: Op::Reject { op: "ADD", error: format!("object exceeds the {} byte object limit", cfg.max_object_bytes), text: head },
                serial,
                received_at: at,
            }),
            // A DEL is not passed over like that: an earlier, smaller version of the object may be stored
            // here (its oversized update was rejected as above, or the limit was lowered since), and its key
            // is not known from what is left of the text. Only a snapshot says what remains.
            Paragraph::Oversized(head) => {
                return Err(NrtmError::NeedsReload(format!(
                    "DEL {serial} carries an object over the {} byte object limit, so what it deletes is not known: {head}",
                    cfg.max_object_bytes
                )))
            }
        };
        if let Some(op) = op {
            group.push(op);
            out.ops += 1;
        }
        if group.len() >= cfg.group_size {
            commit(&mut group, serial, on_events)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use irrd_core::ObjectClass;
    use irrd_storage::{rocks::RocksConfig, EventStatus};
    use std::io::Cursor;
    use std::sync::Arc;

    fn setup() -> (tempfile::TempDir, Arc<Store>) {
        let d = tempfile::tempdir().unwrap();
        let s = Arc::new(Store::open_rocks(d.path(), RocksConfig { block_cache_mb: 8, write_buffer_mb: 8 }).unwrap());
        let t = "route: 192.0.2.0/24\norigin: AS1\nsource: T\n";
        let mut w = s.begin_import("T", 4096).unwrap();
        w.add(t, &irrd_rpsl::parse_object(t, None).unwrap()).unwrap();
        w.finish(|st| st.serial = Some(100)).unwrap();
        (d, s)
    }

    fn cfg<'a>() -> V3Config<'a> {
        V3Config { source: "T", host: "", port: 0, fallback: None, agent: None, timeout: Duration::from_secs(1), class_filter: None, group_size: 2, max_object_bytes: 1 << 20, reload_on_gap: false, stop: None }
    }

    fn run(s: &Store, c: &V3Config, stream: &str) -> (Result<V3Outcome, NrtmError>, Vec<UpdateEvent>) {
        let mut ev = vec![];
        let local = s.source_state("T").unwrap().serial.unwrap();
        let r = apply_stream(s, c, Cursor::new(stream.to_string()), local, &mut |e| ev.extend(e));
        (r, ev)
    }

    const ADD_A: &str = "ADD 101\n\nas-set: AS-A\nmembers: AS1\nsource: T\n\n";

    fn serial(s: &Store) -> u64 {
        s.source_state("T").unwrap().serial.unwrap()
    }

    #[test]
    fn oversized_object_is_one_rejected_operation() {
        let big = format!("as-set: AS-BIG\nmembers: {}\nsource: T\n\n", "AS1, ".repeat(100));
        let c = V3Config { max_object_bytes: 256, ..cfg() };
        let status = |ev: &[UpdateEvent]| ev.iter().map(|e| (e.serial, e.status)).collect::<Vec<_>>();

        // Mid-stream: serial 101 is rejected by name, 102 and 103 apply to their own objects.
        let (_d, s) = setup();
        let stream = format!("%START Version: 3 T 101-103\n\nADD 101\n\n{big}ADD 102\n\nas-set: AS-B\nsource: T\n\nADD 103\n\nas-set: AS-C\nsource: T\n\n%END T\n");
        let (r, ev) = run(&s, &c, &stream);
        let r = r.unwrap();
        assert_eq!((r.ops, r.last_serial, serial(&s)), (3, Some(103), 103));
        assert_eq!(status(&ev), [(101, EventStatus::Rejected), (102, EventStatus::Applied), (103, EventStatus::Applied)]);
        assert_eq!(ev[0].error.as_deref(), Some("object exceeds the 256 byte object limit"));
        assert_eq!((ev[0].op.as_str(), ev[0].text.as_deref()), ("ADD", Some("as-set: AS-BIG")));
        assert!(s.reader().unwrap().get("T", ObjectClass::AsSet, "AS-B").unwrap().is_some());
        assert!(s.reader().unwrap().get("T", ObjectClass::AsSet, "AS-C").unwrap().is_some());

        // A DEL of an object that grew past the limit: the smaller version stored here is what it deletes,
        // so the stream is not followed past it. The serial stays before the DEL and a reload is asked for.
        let (_d, s) = setup();
        let stream = format!("%START Version: 3 T 101-104\n\nADD 101\n\nas-set: AS-BIG\nsource: T\n\nADD 102\n\n{big}DEL 103\n\n{big}ADD 104\n\nas-set: AS-B\nsource: T\n\n%END T\n");
        let (r, ev) = run(&s, &c, &stream);
        assert!(matches!(&r, Err(NrtmError::NeedsReload(m)) if m.contains("DEL 103") && m.contains("as-set: AS-BIG")), "{r:?}");
        assert_eq!(status(&ev), [(101, EventStatus::Applied), (102, EventStatus::Rejected)]);
        assert_eq!(serial(&s), 102, "not past the delete");
        assert!(s.reader().unwrap().get("T", ObjectClass::AsSet, "AS-BIG").unwrap().is_some());
        assert!(s.reader().unwrap().get("T", ObjectClass::AsSet, "AS-B").unwrap().is_none());

        // Last before %END: the %END line is not taken for the object, and the stream ends cleanly.
        let (_d, s) = setup();
        let (r, ev) = run(&s, &c, &format!("%START Version: 3 T 101-101\n\nADD 101\n\n{big}%END T\n"));
        assert_eq!(r.unwrap().last_serial, Some(101));
        assert_eq!(status(&ev), [(101, EventStatus::Rejected)]);
        assert_eq!(ev[0].text.as_deref(), Some("as-set: AS-BIG"));

        // Where an ADD/DEL line belongs it cannot be accounted to a serial: the stream is refused.
        let (_d, s) = setup();
        let (r, ev) = run(&s, &c, &format!("%START Version: 3 T 101-101\n\n{big}{ADD_A}%END T\n"));
        assert!(matches!(&r, Err(NrtmError::Rejected(m)) if m.contains("256 byte object limit")), "{r:?}");
        assert!(ev.is_empty());
        assert_eq!(serial(&s), 100);
    }

    #[test]
    fn replay_applies_in_order_and_checkpoints() {
        let (_d, s) = setup();
        let stream = format!("% Comment\n\n%START Version: 3 T 101-104\n\n{ADD_A}DEL 102\n\nroute: 192.0.2.0/24\norigin: AS1\nsource: T\n\nADD 103\n\naut-num: AS1\nsource: T\n\nDEL 104\n\naut-num: AS1\n\n%END T\n");
        let (r, ev) = run(&s, &cfg(), &stream);
        let r = r.unwrap();
        assert_eq!((r.ops, r.gaps, r.last_serial), (4, 0, Some(104)));
        assert_eq!(serial(&s), 104);
        let rd = s.reader().unwrap();
        assert!(rd.get("T", ObjectClass::AsSet, "AS-A").unwrap().is_some());
        assert!(rd.get("T", ObjectClass::Route, "192.0.2.0/24AS1").unwrap().is_none());
        assert!(rd.get("T", ObjectClass::AutNum, "AS1").unwrap().is_none());
        assert_eq!(ev.iter().map(|e| e.serial).collect::<Vec<_>>(), [101, 102, 103, 104]);
        assert!(ev.iter().all(|e| e.status == EventStatus::Applied));
    }

    #[test]
    fn refusals_are_their_own_error() {
        let (_d, s) = setup();
        // rr.level3.net, 2026-11-04, to every address of ours.
        let (r, _) = run(&s, &cfg(), "%% ERROR: Access denied\n");
        assert!(matches!(r, Err(NrtmError::Refused { retry_after: None, .. })), "{r:?}");
        let (r, _) = run(&s, &cfg(), "%% ERROR: something else broke\n");
        assert!(matches!(r, Err(NrtmError::Transient(_))), "{r:?}");
    }

    #[test]
    fn up_to_date_and_range_without_ops() {
        let (_d, s) = setup();
        let (r, _) = run(&s, &cfg(), "% Warning: there are no newer updates available\n\n");
        assert!(r.unwrap().up_to_date);
        let (r, _) = run(&s, &cfg(), "% Warning (1): there are no newer updates available\n");
        assert!(r.unwrap().up_to_date);
        // IRRd with an empty journal, e.g. just after it reloaded the source.
        let (r, _) = run(&s, &cfg(), "% Warning: there are no updates available\n\n\n");
        assert!(r.unwrap().up_to_date);
        // RIPE (whois.ripe.net:4444, 2026-11-03), asked for newest+1. Local serial here is 100.
        let (r, _) = run(&s, &cfg(), "% The RIPE Database is subject to Terms and Conditions.\n\n%ERROR:401: invalid range: Not within 2278326-100\n\n");
        assert!(r.unwrap().up_to_date);
        assert_eq!(serial(&s), 100);
        // Filtered upstream: empty range still advances.
        let (r, _) = run(&s, &cfg(), "%START Version: 3 T 101-110 FILTERED\n\n% END T\n");
        assert_eq!(r.unwrap().last_serial, Some(110));
        assert_eq!(serial(&s), 110);
    }

    #[test]
    fn journal_loss_demands_reload() {
        let (_d, s) = setup();
        for msg in ["%% ERROR: Serials 1 - 6189802 do not exist\n", "%ERROR:401: invalid range: Not within 200-300\n", "%ERROR:401: invalid range: Not within 2-99\n"] {
            let (r, _) = run(&s, &cfg(), msg);
            assert!(matches!(r, Err(NrtmError::NeedsReload(_))), "{msg}");
        }
        // AFRINIC (whois.afrinic.net:43003, 2026-12-27), though its range still began at serial 1.
        let (r, _) = run(&s, &cfg(), "%ERROR:401: (Requesting serials older than 14 days will be rejected)\n\n");
        assert!(matches!(r, Err(NrtmError::NeedsReload(_))), "{r:?}");
        // A refusal is not a lost journal: no reload.
        let (r, _) = run(&s, &cfg(), "%% ERROR: access denied\n");
        assert!(matches!(r, Err(NrtmError::Refused { .. })), "{r:?}");
        let (r, _) = run(&s, &cfg(), "%START Version: 3 T 150-160\n\n%END T\n");
        assert!(matches!(r, Err(NrtmError::NeedsReload(_))), "stream starting past our serial");
        assert_eq!(serial(&s), 100);
    }

    #[test]
    fn invalid_streams_rejected_without_advancing() {
        let (_d, s) = setup();
        for (name, stream) in [
            ("wrong source", "%START Version: 3 OTHER 101-102\n\n%END OTHER\n".to_string()),
            ("wrong version", "%START Version: 9 T 101-102\n\n%END T\n".to_string()),
            ("no start", ADD_A.to_string()),
            ("second start", "%START Version: 3 T 101-102\n\n%START Version: 3 T 101-102\n".to_string()),
            ("end first", "%END T\n".to_string()),
            ("bad serial", "%START Version: 3 T 101-102\n\nADD x\n\nas-set: AS-X\nsource: T\n".to_string()),
            ("junk", "%START Version: 3 T 101-102\n\nFOO 1\n\n".to_string()),
        ] {
            let (r, _) = run(&s, &cfg(), &stream);
            assert!(matches!(r, Err(NrtmError::Rejected(_))), "{name}: {r:?}");
            assert_eq!(serial(&s), 100, "{name}");
        }
    }

    #[test]
    fn out_of_order_stops_and_keeps_only_valid_prefix() {
        let (_d, s) = setup();
        let stream = format!("%START Version: 3 T 101-105\n\n{ADD_A}ADD 102\n\naut-num: AS1\nsource: T\n\nADD 103\n\naut-num: AS3\nsource: T\n\nADD 103\n\naut-num: AS4\nsource: T\n\n%END T\n");
        let (r, _) = run(&s, &cfg(), &stream);
        assert!(matches!(r, Err(NrtmError::Rejected(_))));
        // The first group (size 2) committed with its own checkpoint; 103 was never committed.
        assert_eq!(serial(&s), 102);
        let rd = s.reader().unwrap();
        assert!(rd.get("T", ObjectClass::AutNum, "AS1").unwrap().is_some());
        assert!(rd.get("T", ObjectClass::AutNum, "AS3").unwrap().is_none());
    }

    #[test]
    fn truncated_stream_commits_prefix_and_resumes_exactly() {
        let (_d, s) = setup();
        let stream = format!("%START Version: 3 T 101-105\n\n{ADD_A}ADD 102\n\naut-num: AS1\nsource: T\n\nADD 103\n\naut-num: AS3\nsource: T\n\n");
        let (r, _) = run(&s, &cfg(), &stream);
        assert!(matches!(r, Err(NrtmError::Transient(_))));
        assert_eq!(serial(&s), 103, "resume point is the last applied operation");
        // Resuming: the upstream repeats nothing, next stream starts right after.
        let (r, _) = run(&s, &cfg(), "%START Version: 3 T 104-104\n\nADD 104\n\naut-num: AS5\nsource: T\n\n%END T\n");
        assert_eq!(r.unwrap().last_serial, Some(104));
        // A cut-off right after an ADD header commits nothing new.
        let (r, _) = run(&s, &cfg(), "%START Version: 3 T 105-105\n\nADD 105\n\n");
        assert!(matches!(r, Err(NrtmError::Transient(_))));
        assert_eq!(serial(&s), 104);
    }

    #[test]
    fn overlapping_range_is_idempotent() {
        let (_d, s) = setup();
        s.update_state("T", |st| st.serial = Some(102)).unwrap();
        let stream = "%START Version: 3 T 101-103\n\nADD 101\n\nas-set: AS-DUP1\nsource: T\n\nADD 102\n\nas-set: AS-DUP2\nsource: T\n\nADD 103\n\nas-set: AS-NEW\nsource: T\n\n%END T\n";
        let (r, _) = run(&s, &cfg(), stream);
        assert_eq!(r.unwrap().ops, 1);
        let rd = s.reader().unwrap();
        assert!(rd.get("T", ObjectClass::AsSet, "AS-DUP1").unwrap().is_none());
        assert!(rd.get("T", ObjectClass::AsSet, "AS-NEW").unwrap().is_some());
    }

    #[test]
    fn gaps_counted_or_reloaded_never_silent() {
        let (_d, s) = setup();
        let stream = "%START Version: 3 T 101-110\n\nADD 101\n\nas-set: AS-A\nsource: T\n\nADD 105\n\nas-set: AS-B\nsource: T\n\n%END T\n";
        let (r, _) = run(&s, &cfg(), stream);
        assert_eq!(r.unwrap().gaps, 1);
        assert_eq!(serial(&s), 110);
        let (_d, s) = setup();
        let c = V3Config { reload_on_gap: true, ..cfg() };
        let (r, _) = run(&s, &c, stream);
        assert!(matches!(r, Err(NrtmError::NeedsReload(_))));
    }

    #[test]
    fn bad_objects_recorded_not_applied_and_mirroring_continues() {
        let (_d, s) = setup();
        let stream = "%START Version: 3 T 101-105\n\nADD 101\n\nroute: bad\norigin: AS1\nsource: T\n\nADD 102\n\nas-set: AS-A\nsource: OTHER\n\nADD 103\n\npoem: X\nsource: T\n\nDEL 104\n\nas-set: AS-NOTHERE\n\nADD 105\n\nas-set: AS-OK\nsource: T\n\n%END T\n";
        let (r, ev) = run(&s, &cfg(), stream);
        assert_eq!(r.unwrap().last_serial, Some(105));
        let st: Vec<_> = ev.iter().map(|e| e.status).collect();
        assert_eq!(st, [EventStatus::Rejected, EventStatus::Rejected, EventStatus::Rejected, EventStatus::NotFound, EventStatus::Applied]);
        assert!(ev[0].error.as_ref().unwrap().contains("invalid prefix"));
    }

    #[test]
    fn class_filter_applies() {
        let (_d, s) = setup();
        let f = HashSet::from(["as-set".to_string()]);
        let c = V3Config { class_filter: Some(&f), ..cfg() };
        let (r, ev) = run(&s, &c, "%START Version: 3 T 101-102\n\nADD 101\n\naut-num: AS1\nsource: T\n\nADD 102\n\nas-set: AS-A\nsource: T\n\n%END T\n");
        r.unwrap();
        assert_eq!(ev[0].status, EventStatus::Filtered);
        assert!(s.reader().unwrap().get("T", ObjectClass::AutNum, "AS1").unwrap().is_none());
    }

    #[test]
    fn v1_style_without_line_serials() {
        let (_d, s) = setup();
        let (r, ev) = run(&s, &cfg(), "%START Version: 1 T 101-102\n\nADD\n\nas-set: AS-A\nsource: T\n\nADD\n\nas-set: AS-B\nsource: T\n\n%END T\n");
        assert_eq!(r.unwrap().last_serial, Some(102));
        assert_eq!(ev[1].serial, 102);
    }

    #[test]
    fn range_parsing() {
        let txt = "RADB:3:X:6189802-6852139\nPANIX:3:X:Unknown\nRIPE:3:N:1-2\n";
        assert_eq!(parse_range(txt, "RADB"), Some((6189802, 6852139)));
        assert_eq!(parse_range(txt, "ripe"), Some((1, 2)));
        assert_eq!(parse_range(txt, "PANIX"), None);
        assert_eq!(parse_range(txt, "NOPE"), None);
    }

    #[test]
    fn real_socket_roundtrip() {
        let (_d, s) = setup();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            let mut q = String::new();
            r.read_line(&mut q).unwrap();
            assert_eq!(q, "-g T:3:101-LAST\n");
            c.write_all(b"%START Version: 3 T 101-101\n\nADD 101\n\nas-set: AS-S\nsource: T\n\n%END T\n").unwrap();
        });
        let c = V3Config { host: "127.0.0.1", port, ..cfg() };
        let r = sync(&s, &c, 100, &mut |_| {}).unwrap();
        assert_eq!(r.last_serial, Some(101));
    }

    #[test]
    fn fallback_only_when_the_host_is_unreachable() {
        let (_d, s) = setup();
        let queries = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let serve = |serial: u64| {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let queries = queries.clone();
            std::thread::spawn(move || {
                for c in l.incoming().flatten() {
                    let mut r = BufReader::new(c.try_clone().unwrap());
                    let mut q = String::new();
                    r.read_line(&mut q).unwrap();
                    queries.lock().unwrap().push(q);
                    let mut c = c;
                    let _ = write!(c, "%START Version: 3 T {serial}-{serial}\n\nADD {serial}\n\nas-set: AS-S{serial}\nsource: T\n\n%END T\n");
                }
            });
            port
        };
        let (hub, upstream) = (serve(101), serve(102));
        let fb = format!("127.0.0.1:{upstream}");
        let c = V3Config { host: "127.0.0.1", port: hub, fallback: Some(&fb), agent: Some("node-1"), ..cfg() };
        let r = sync(&s, &c, 100, &mut |_| {}).unwrap();
        assert_eq!((r.last_serial, r.via_fallback), (Some(101), false), "the host while it answers");
        assert_eq!(queries.lock().unwrap().pop().unwrap(), "-V node-1 -g T:3:101-LAST\n", "the hub learns who follows it");
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let c = V3Config { host: "127.0.0.1", port: dead, fallback: Some(&fb), agent: Some("node-1"), ..cfg() };
        let r = sync(&s, &c, 101, &mut |_| {}).unwrap();
        assert_eq!((r.last_serial, r.via_fallback), (Some(102), true), "then the fallback");
        assert_eq!(queries.lock().unwrap().pop().unwrap(), "-g T:3:102-LAST\n", "the upstream gets a plain query");
        let c = V3Config { host: "no-such-host.invalid", port: hub, fallback: Some(&fb), ..cfg() };
        assert!(sync(&s, &c, 102, &mut |_| {}).is_ok(), "an unresolvable host falls back too");
    }

    #[test]
    fn silent_upstream_times_out_or_stops_early() {
        let (_d, s) = setup();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        // Accepts and never answers, like whois.ripe.net now and then.
        std::thread::spawn(move || {
            let held: Vec<_> = l.incoming().take(3).collect();
            std::thread::sleep(Duration::from_secs(30));
            drop(held);
        });
        let stopping = std::sync::atomic::AtomicBool::new(false);
        let stop = || stopping.load(std::sync::atomic::Ordering::Relaxed);
        let c = V3Config { host: "127.0.0.1", port, timeout: Duration::from_millis(2500), stop: Some(&stop), ..cfg() };

        let t = Instant::now();
        let e = sync(&s, &c, 100, &mut |_| {}).unwrap_err();
        assert!(e.to_string().contains("timed out"), "{e}");
        assert!(t.elapsed() >= Duration::from_millis(2500), "full timeout kept: {:?}", t.elapsed());

        // Stop while blocked in the read.
        let c = V3Config { timeout: Duration::from_secs(20), ..c };
        let t = Instant::now();
        let e = std::thread::scope(|sc| {
            sc.spawn(|| {
                std::thread::sleep(Duration::from_millis(300));
                stopping.store(true, std::sync::atomic::Ordering::Relaxed);
            });
            sync(&s, &c, 100, &mut |_| {}).unwrap_err()
        });
        assert!(e.to_string().contains("stopping"), "{e}");
        assert!(t.elapsed() < Duration::from_millis(2000), "stop seen within a poll: {:?}", t.elapsed());
        // Already stopping: no connect at all.
        assert!(query_range(&c).is_err());
    }
}
