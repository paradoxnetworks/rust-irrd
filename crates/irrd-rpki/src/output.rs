//! rpki-client 9.7 JSON output (`output-json.c` `output_json`, `outputheader_json`; layout from `json.c`), the
//! format `irrd_core::rpki::load_export` reads.
//!
//! The lists are sorted here as rpki-client's red-black trees sort them (`roa.c` `vrpcmp`, `aspa.c` `vapcmp`,
//! `cert.c` `brkcmp`), so the output does not depend on the walk order. `nonfunc_cas` is kept in the order of
//! [`Output::nonfunc_cas`]: rpki-client orders it by `certid` (the order certificates were first seen), which
//! the walk already produces.
//!
//! Metadata fields that differ from rpki-client (all documented on [`json_with`]): the `ccr_*_hash` keys are
//! not written, `usertime`/`systemtime` are 0, `vsps`/`uniquevsps` are 0; [`json`] also writes 0 for
//! `elapsedtime` and the `cachedir_*` counters, which only a fetching run ([`json_with`]) measures.

use crate::validate::{vrp_cmp, CommitStats, Output};
use std::fmt::Write as _;

/// `json.c`'s writer: one tab per nesting level, `compact` objects on one line (`{ a, b }`), commas as
/// `do_comma_indent` writes them. Only the calls `output_json` makes are ported (`json_do_array`/`object`'s
/// roll-back to an already-open array or object of the same name never triggers: every one is closed at once).
struct Json {
    buf: String,
    stack: Vec<Frame>,
}

struct Frame {
    array: bool,
    count: u32,
    compact: bool,
}

impl Json {
    fn start() -> Json {
        // `json_do_start`: level 0 is the START frame.
        Json { buf: "{\n".into(), stack: vec![Frame { array: false, count: 0, compact: false }] }
    }

    fn top(&mut self) -> &mut Frame {
        self.stack.last_mut().expect("json stack")
    }

    /// `do_comma_indent`.
    fn comma_indent(&mut self) {
        let level = self.stack.len() - 1;
        let f = self.top();
        let compact = f.compact;
        let first = f.count == 0;
        f.count += 1;
        if !first {
            self.buf.push(',');
            self.buf.push(if compact { ' ' } else { '\n' });
        }
        if !compact {
            self.buf.push('\t');
            for _ in 0..level {
                self.buf.push('\t');
            }
        }
    }

    /// `do_name`: arrays hold unnamed elements.
    fn name(&mut self, name: &str) {
        if !self.top().array {
            self.buf.push('"');
            self.buf.push_str(name);
            self.buf.push_str("\": ");
        }
    }

    fn open(&mut self, name: &str, array: bool, compact: bool) {
        self.comma_indent();
        self.name(name);
        let inherited = array && self.top().compact;
        let compact = if array { inherited } else { compact };
        let sp = if compact { ' ' } else { '\n' };
        self.buf.push(if array { '[' } else { '{' });
        self.buf.push(sp);
        self.stack.push(Frame { array, count: 0, compact });
    }

    /// `json_do_array`.
    fn array(&mut self, name: &str) {
        self.open(name, true, false);
    }

    /// `json_do_object`.
    fn object(&mut self, name: &str, compact: bool) {
        self.open(name, false, compact);
    }

    /// `json_do_end`.
    fn end(&mut self) {
        let f = self.stack.pop().expect("json stack");
        let c = if f.array { ']' } else { '}' };
        if f.compact {
            self.buf.push(' ');
        } else {
            self.buf.push('\n');
            for _ in 0..self.stack.len() {
                self.buf.push('\t');
            }
        }
        self.buf.push(c);
        self.top().count += 1;
    }

    /// `json_do_string`: `"` `\` and the C0 controls are escaped, `/` and bytes above 0x7e are not.
    fn string(&mut self, name: &str, v: &str) {
        self.comma_indent();
        self.name(name);
        self.buf.push('"');
        for c in v.chars() {
            match c {
                '"' => self.buf.push_str("\\\""),
                '\\' => self.buf.push_str("\\\\"),
                '\u{8}' => self.buf.push_str("\\b"),
                '\u{c}' => self.buf.push_str("\\f"),
                '\n' => self.buf.push_str("\\n"),
                '\r' => self.buf.push_str("\\r"),
                '\t' => self.buf.push_str("\\t"),
                c if c.is_ascii_control() => {
                    let _ = write!(self.buf, "\\u00{:02x}", c as u32);
                }
                c => self.buf.push(c),
            }
        }
        self.buf.push('"');
    }

    /// `json_do_int` / `json_do_uint`.
    fn int(&mut self, name: &str, v: impl std::fmt::Display) {
        self.comma_indent();
        self.name(name);
        let _ = write!(self.buf, "{v}");
    }

    /// `json_do_finish`.
    fn finish(mut self) -> Vec<u8> {
        while self.stack.len() > 1 {
            self.end();
        }
        self.buf.push_str("\n}\n");
        self.buf.into_bytes()
    }
}

/// `%FT%TZ` of a POSIX time (`gmtime` + `strftime`).
fn iso8601(t: i64) -> String {
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3600, secs % 3600 / 60, secs % 60)
}

/// `gethostname(3)` on Linux is the kernel's node name; empty if it cannot be read.
fn hostname() -> String {
    ["/proc/sys/kernel/hostname", "/etc/hostname"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn upper_hex(b: &[u8]) -> String {
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02X}");
        s
    })
}

/// What a run measured, for the metadata (`main.c`: `stats.elapsed_time`, `stats.repo_stats`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunInfo {
    /// Whole seconds from the start of the run to after the cache cleanup (`elapsedtime`).
    pub elapsed_secs: u64,
    /// What the cache cleanup did (`cachedir_*`).
    pub cachedir: CommitStats,
}

/// [`json_with`] for a run that measured nothing (a validation of the cache as it is): `elapsedtime` and the
/// `cachedir_*` counters are 0.
pub fn json(out: &Output, build_time: i64) -> Vec<u8> {
    json_with(out, build_time, &RunInfo::default())
}

/// The JSON document rpki-client 9.7 writes for `out`, with `build_time` (POSIX seconds) as `buildtime` and
/// the measurements of the run in `info`.
///
/// Metadata, field by field (`outputheader_json`):
/// - `buildmachine`: the host name, read as `gethostname` returns it (`/proc/sys/kernel/hostname`).
/// - `buildtime`: `build_time` as `%FT%TZ`, UTC.
/// - `elapsedtime`: `info.elapsed_secs`.
/// - `usertime`, `systemtime`: 0. rpki-client reports `getrusage(RUSAGE_SELF)` plus `RUSAGE_CHILDREN`, its
///   own processes. Here the run is threads of the daemon: `getrusage` needs `unsafe` FFI (the crate forbids
///   it), and the process-wide figure would count the daemon's other work, so no honest value exists.
/// - `ccr_mfts_hash`, `ccr_vrps_hash`, `ccr_vaps_hash`, `ccr_brks_hash`, `ccr_tas_hash`: not written. They are
///   hashes of rpki-client's CCR (RFC 9830-style canonical cache) encoding, which this crate does not produce;
///   writing placeholders would be invented output. `load_export` ignores them.
/// - `roas` .. `crls`, `repositories`, `vrps`, `uniquevrps`, `vaps`, `uniquevaps`, `tals`, `talfiles`: from
///   [`Output::stats`]; `invalidtals` is the TALs given minus the TALs loaded (`talsz - st->tals`).
/// - `vsps`, `uniquevsps`: 0 (signed prefix lists are only processed with `-x`; no experimental output).
/// - `cachedir_*`: `info.cachedir` (`new_files`, `del_files`, `del_dirs`, `extra_files`, `del_extra_files`).
pub fn json_with(out: &Output, build_time: i64, info: &RunInfo) -> Vec<u8> {
    let s = &out.stats;
    let cd = &info.cachedir;
    let mut j = Json::start();

    j.object("metadata", false);
    j.string("buildmachine", &hostname());
    j.string("buildtime", &iso8601(build_time));
    j.int("elapsedtime", info.elapsed_secs);
    j.int("usertime", 0);
    j.int("systemtime", 0);
    j.int("roas", s.roas);
    j.int("failedroas", s.failed_roas);
    j.int("invalidroas", s.invalid_roas);
    j.int("aspas", s.aspas);
    j.int("failedaspas", s.failed_aspas);
    j.int("invalidaspas", s.invalid_aspas);
    j.int("bgpsec_pubkeys", s.bgpsec_pubkeys);
    j.int("certificates", s.certificates);
    j.int("invalidcertificates", s.invalid_certificates);
    j.int("nonfunctionalcas", s.nonfunctional_cas);
    j.int("taks", s.taks);
    j.int("tals", s.tals);
    j.int("invalidtals", (s.talfiles.len() as u64).saturating_sub(s.tals));
    j.array("talfiles");
    for t in &s.talfiles {
        j.string("name", t);
    }
    j.end();
    j.int("manifests", s.manifests);
    j.int("failedmanifests", s.failed_manifests);
    j.int("crls", s.crls);
    j.int("repositories", s.repositories);
    j.int("vrps", s.vrps);
    j.int("uniquevrps", s.unique_vrps);
    j.int("vsps", 0);
    j.int("uniquevsps", 0);
    j.int("vaps", s.vaps);
    j.int("uniquevaps", s.unique_vaps);
    j.int("cachedir_new_files", cd.new_files);
    j.int("cachedir_del_files", cd.del_files);
    j.int("cachedir_del_dirs", cd.del_dirs);
    j.int("cachedir_superfluous_files", cd.extra_files);
    j.int("cachedir_del_superfluous_files", cd.del_extra_files);
    j.end();

    let mut vrps: Vec<_> = out.vrps.iter().collect();
    vrps.sort_by(|a, b| vrp_cmp((&a.prefix, a.max_len, a.asn), (&b.prefix, b.max_len, b.asn)));
    j.array("roas");
    for v in vrps {
        j.object("roa", true);
        j.int("asn", v.asn);
        j.string("prefix", &v.prefix.to_string());
        j.int("maxLength", v.max_len);
        j.string("ta", &v.ta);
        j.int("expires", v.expires);
        j.end();
    }
    j.end();

    let mut brks: Vec<_> = out.brks.iter().collect();
    brks.sort_by(|a, b| a.asid.cmp(&b.asid).then(a.ski.cmp(&b.ski)).then_with(|| a.pubkey_b64.cmp(&b.pubkey_b64)));
    j.array("bgpsec_keys");
    for b in brks {
        j.object("brks", false);
        j.int("asn", b.asid);
        j.string("ski", &upper_hex(&b.ski));
        j.string("pubkey", &b.pubkey_b64);
        j.string("ta", &b.ta);
        j.int("expires", b.expires);
        j.end();
    }
    j.end();

    j.array("nonfunc_cas");
    for n in &out.nonfunc_cas {
        j.object("nca", true);
        j.string("location", &n.location);
        j.string("ta", &n.ta);
        j.string("caRepository", &n.ca_repository);
        j.string("rpkiManifest", &n.rpki_manifest);
        j.string("ski", &upper_hex(&n.ski));
        j.end();
    }
    j.end();

    let mut aspas: Vec<_> = out.aspas.iter().collect();
    aspas.sort_by_key(|a| a.customer);
    j.array("aspas");
    for a in aspas {
        j.object("aspa", true);
        j.int("customer_asid", a.customer);
        j.int("expires", a.expires);
        j.array("providers");
        for p in &a.providers {
            j.int("provider", p);
        }
        j.end();
        j.end();
    }
    j.end();

    j.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validate::{AspaOut, Brk, NonFuncCa, Vrp};
    use irrd_core::Prefix;

    #[test]
    fn iso8601_matches_strftime() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(1_796_321_274), "2026-12-03T18:07:54Z");
        assert_eq!(iso8601(951_827_696), "2000-02-29T12:34:56Z");
    }

    #[test]
    fn layout_and_escaping() {
        let mut out = Output::default();
        out.stats.talfiles = vec!["a\"b\\c\n/d".into()];
        out.stats.tals = 1;
        out.vrps = vec![Vrp { prefix: Prefix::parse("2001:db8::/32").unwrap(), asn: 1, max_len: 48, ta: "t".into(), expires: 5 }];
        out.aspas = vec![AspaOut { customer: 9, providers: vec![], ta: "t".into(), expires: 7 }];
        let s = String::from_utf8(json(&out, 0)).unwrap();
        assert!(s.contains("\t\t\t\"a\\\"b\\\\c\\n/d\"\n\t\t],\n"), "{s}");
        assert!(s.contains("\t\"roas\": [\n\t\t{ \"asn\": 1, \"prefix\": \"2001:db8::/32\", \"maxLength\": 48, \"ta\": \"t\", \"expires\": 5 }\n\t],\n"));
        assert!(s.contains("\t\"bgpsec_keys\": [\n\n\t],\n\t\"nonfunc_cas\": [\n\n\t],\n"), "{s}");
        assert!(s.ends_with("\t\t{ \"customer_asid\": 9, \"expires\": 7, \"providers\": [  ] }\n\t]\n}\n"), "{s}");
        serde_json::from_str::<serde_json::Value>(&s).unwrap();
    }

    #[test]
    fn run_measurements_are_written() {
        let info = RunInfo {
            elapsed_secs: 42,
            cachedir: CommitStats { new_files: 1, del_files: 2, del_dirs: 3, extra_files: 4, del_extra_files: 5, invalid_withdrawn: 0 },
        };
        let v: serde_json::Value = serde_json::from_slice(&json_with(&Output::default(), 0, &info)).unwrap();
        let m = &v["metadata"];
        assert_eq!((m["elapsedtime"].as_u64(), m["usertime"].as_u64(), m["systemtime"].as_u64()), (Some(42), Some(0), Some(0)));
        let c = |k: &str| m[k].as_u64().unwrap();
        assert_eq!(
            [c("cachedir_new_files"), c("cachedir_del_files"), c("cachedir_del_dirs")],
            [1, 2, 3]
        );
        assert_eq!([c("cachedir_superfluous_files"), c("cachedir_del_superfluous_files")], [4, 5]);
        // json() is json_with() of a run that measured nothing.
        assert_eq!(json(&Output::default(), 7), json_with(&Output::default(), 7, &RunInfo::default()));
    }

    #[test]
    fn lists_are_sorted_as_rpki_clients_trees() {
        let vrp = |p: &str, a| Vrp { prefix: Prefix::parse(p).unwrap(), asn: a, max_len: 24, ta: "t".into(), expires: 1 };
        let brk = |asid, b: u8, k: &str| Brk { asid, ski: [b; 20], pubkey_b64: k.into(), ta: "t".into(), expires: 1 };
        let out = Output {
            vrps: vec![vrp("2001:db8::/32", 1), vrp("10.0.0.0/8", 2), vrp("10.0.0.0/8", 1)],
            aspas: vec![
                AspaOut { customer: 5, providers: vec![1, 2], ta: "t".into(), expires: 1 },
                AspaOut { customer: 3, providers: vec![4], ta: "t".into(), expires: 1 },
            ],
            brks: vec![brk(2, 1, "a"), brk(1, 9, "z"), brk(1, 9, "b"), brk(1, 2, "q")],
            nonfunc_cas: vec![NonFuncCa {
                location: "h/x.cer".into(),
                ta: "t".into(),
                ca_repository: "rsync://h/".into(),
                rpki_manifest: "rsync://h/x.mft".into(),
                ski: [0xab; 20],
            }],
            ..Output::default()
        };
        let v: serde_json::Value = serde_json::from_slice(&json(&out, 0)).unwrap();
        let asns: Vec<_> = v["roas"].as_array().unwrap().iter().map(|r| r["asn"].as_u64().unwrap()).collect();
        assert_eq!(asns, [1, 2, 1]);
        let cust: Vec<_> = v["aspas"].as_array().unwrap().iter().map(|r| r["customer_asid"].as_u64().unwrap()).collect();
        assert_eq!(cust, [3, 5]);
        let keys: Vec<_> = v["bgpsec_keys"].as_array().unwrap().iter().map(|r| r["pubkey"].as_str().unwrap().to_string()).collect();
        assert_eq!(keys, ["q", "b", "z", "a"]);
        assert_eq!(v["nonfunc_cas"][0]["ski"], "AB".repeat(20));
    }
}
