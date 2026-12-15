//! Per-TAL resource constraints: a port of rpki-client 9.7 `constraints.c`.
//!
//! A `.constraints` file next to a `.tal` file restricts which resources certificates under that trust
//! anchor may hold. rpki-client applies it to the EE certificate of every signed object and to BGPsec router
//! certificates (`cert_parse_ee_cert`, `proc_parser_cert`), always on the resources as written in the
//! certificate; an inheriting resource is never constrained. [`Constraints::permits`] is
//! `constraints_validate`; the validation walk calls it.
//!
//! # File syntax (`constraints_parse_talid`)
//!
//! One statement per line. `#` starts a comment that runs to the end of the line; blank lines are ignored;
//! leading and trailing white space is ignored. A statement is `allow` or `deny`, white space, and
//! * an IPv4 prefix `a.b.c.d/len` or range `a.b.c.d - e.f.g.h` (anything containing a `.`),
//! * an IPv6 prefix `addr/len` or range `addr - addr` (anything containing a `:`), or
//! * an AS number `n` or range `n - m`.
//!
//! Without any `allow` line of a kind (IP or AS) nothing of that kind is restricted; with one, only resources
//! within the allowed set pass (and IPv4 and IPv6 share one allow list: allowing only IPv4 forbids all IPv6).
//! A `deny` line forbids the resources whatever the allow list says.
//!
//! rpki-client dies (`errx`) on anything it cannot parse; so does this, with an error naming the line.
//!
//! # Differences from rpki-client
//!
//! * IPv4 prefixes without a slash or with fewer than four octets (`inet_net_pton`'s class based
//!   shorthand) are parsed as `inet_net_pton` does; its hexadecimal form (`0x0a000000/8`) is not supported
//!   and is an error here.
//! * An IPv6 prefix length must be plain decimal digits (`strtonum` would also take a sign or leading
//!   white space).
//! * **Fail closed (user decision).** rpki-client's `ip_addr_check_overlap` skips a deny entry that only
//!   touches the checked range at an end (`ips[i].max <= ip->min || ips[i].min >= ip->max`, although both
//!   bounds are inclusive), and `as_check_overlap` compares a checked AS range with a denied single AS
//!   number through `ases->range` of the *first* list entry, whose `max` reads as 0, so such a range is
//!   usually not caught. Here a resource that overlaps any `deny` entry by even one address or AS number is
//!   denied (`lo <= max && hi >= min`). This is a deliberate divergence: a trust anchor that oversteps its
//!   constraints is refused rather than let through on a C bug. The byte-for-byte oracle comparison therefore
//!   excludes these overstep cases; the table in the tests marks each row that differs.
//! * AS 0 and a singular AS range (`n - n`) are refused when the file is loaded, as `sbgp_parse_assysnum`
//!   does in rpki-client (after canonisation, so `deny 0` + `deny 1`, merged to `0 - 1`, is fine).
//! * Overlapping or duplicate entries, and inverted ranges, are errors, as `X509v3_addr_canonize` and
//!   `X509v3_asid_canonize` fail on them in rpki-client; adjacent entries are merged, as there.

use crate::resources::{AsRes, IpRes, Resources};
use std::fmt;
use std::path::Path;

type Range<T> = (T, T);

/// IP entries of both address families: inclusive `(first, last)`, sorted, disjoint, not adjacent.
/// IPv4 values live in the low 32 bits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct IpSet {
    v4: Vec<Range<u128>>,
    v6: Vec<Range<u128>>,
}

/// The parsed contents of one `.constraints` file.
///
/// A kind that has no `allow` line is `None`, which allows everything of that kind; likewise for `deny`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Constraints {
    allow_ips: Option<IpSet>,
    deny_ips: Option<IpSet>,
    allow_ases: Option<Vec<Range<u32>>>,
    deny_ases: Option<Vec<Range<u32>>>,
}

/// Why a constraints file could not be loaded.
#[derive(Debug)]
pub struct ConstraintsError {
    /// 1-based line number, or 0 if the whole file is meant.
    pub line: usize,
    pub reason: String,
}

impl fmt::Display for ConstraintsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            f.write_str(&self.reason)
        } else {
            write!(f, "line {}: {}", self.line, self.reason)
        }
    }
}

impl std::error::Error for ConstraintsError {}

/// The resource that `constraints_validate` refused (`as_warn` / `ip_warn`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Violation {
    /// An AS number (`first == last`) or range.
    As { first: u32, last: u32 },
    /// An address range of one family.
    Ip { v6: bool, first: u128, last: u128 },
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Violation::As { first, last } if first == last => write!(f, "AS {first}"),
            Violation::As { first, last } => write!(f, "AS range {first}--{last}"),
            Violation::Ip { v6, first, last } => {
                let a = |x: u128| irrd_core::Prefix { v6, net: x, len: if v6 { 128 } else { 32 } }.addr();
                write!(f, "{}--{}", a(first), a(last))
            }
        }
    }
}

/// C `isspace` in the C locale.
fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// One parsed entry with the line it came from.
struct Entry<T> {
    first: T,
    last: T,
    /// Written as a range (`n - m`), not as a single number; only AS entries care.
    range: bool,
    line: usize,
}

/// The entries of one statement kind, as collected while reading.
#[derive(Default)]
struct Collector {
    v4: Vec<Entry<u128>>,
    v6: Vec<Entry<u128>>,
    ases: Vec<Entry<u32>>,
    have_ips: bool,
    have_ases: bool,
}

impl Constraints {
    /// `constraints_parse_talid`: parse the contents of a `.constraints` file.
    pub fn parse(text: &str) -> Result<Constraints, ConstraintsError> {
        let (mut allow, mut deny) = (Collector::default(), Collector::default());
        for (i, raw) in text.split('\n').enumerate() {
            let err = |reason: String| ConstraintsError { line: i + 1, reason };
            let mut p = raw.as_bytes();
            if p.contains(&0) {
                return Err(err("NUL byte".into()));
            }
            // Leading white space, then a comment, then trailing white space.
            while p.first().is_some_and(|&b| is_space(b)) {
                p = &p[1..];
            }
            if let Some(h) = p.iter().position(|&b| b == b'#') {
                p = &p[..h];
            }
            while p.last().is_some_and(|&b| is_space(b)) {
                p = &p[..p.len() - 1];
            }
            if p.is_empty() {
                continue;
            }
            let text = std::str::from_utf8(p).map_err(|_| err("not valid UTF-8".into()))?;
            let (target, rest) = if let Some(r) = text.strip_prefix("allow") {
                (&mut allow, r)
            } else if let Some(r) = text.strip_prefix("deny") {
                (&mut deny, r)
            } else {
                return Err(err(format!("failed to parse {text}")));
            };
            // There must be white space after the keyword.
            if !rest.as_bytes().first().is_some_and(|&b| is_space(b)) {
                return Err(err(format!("failed to parse {text}")));
            }
            let arg = rest.trim_start_matches(|c: char| c.is_ascii() && is_space(c as u8));
            target.add(arg, i + 1).map_err(err)?;
        }
        Ok(Constraints {
            allow_ips: allow.ip_set("allow")?,
            deny_ips: deny.ip_set("deny")?,
            allow_ases: allow.as_set("allow")?,
            deny_ases: deny.as_set("deny")?,
        })
    }

    /// `constraints_load_talid`: the constraints file beside `tal_path` (`foo.tal` gives `foo.constraints`).
    /// `Ok(None)` if there is none; any other failure to read it, and any parse error, is an error.
    pub fn load(tal_path: &Path) -> Result<Option<Constraints>, ConstraintsError> {
        let name = tal_path.to_string_lossy();
        let len = name.len();
        if len < 5 || !name.as_bytes()[len - 4..].eq_ignore_ascii_case(b".tal") {
            return Ok(None);
        }
        let path = format!("{}.constraints", &name[..len - 4]);
        let whole = |reason: String| ConstraintsError { line: 0, reason: format!("{path}: {reason}") };
        let data = match std::fs::read(&path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(whole(e.to_string())),
        };
        let text = String::from_utf8(data).map_err(|_| whole("not valid UTF-8".into()))?;
        Constraints::parse(&text).map(Some).map_err(|e| ConstraintsError { line: e.line, reason: format!("{path}: {}", e.reason) })
    }

    /// `constraints_validate`: may a certificate with these resources (as written in the certificate,
    /// not resolved through its issuer) exist under this trust anchor? Returns the first resource that
    /// breaks the rules; AS numbers are checked before IP addresses, as rpki-client does.
    ///
    /// Each AS number or range, and each address prefix or range, of the certificate is checked on
    /// its own: it must not overlap a `deny` entry and, if there is an `allow` list, must lie within one
    /// allowed entry. An inheriting resource is not constrained.
    pub fn permits(&self, res: &Resources) -> Result<(), Violation> {
        if let AsRes::Ranges(list) = &res.asn {
            for &(first, last) in list {
                if !self.check_as(first, last) {
                    return Err(Violation::As { first, last });
                }
            }
        }
        for (v6, family) in [(false, &res.ip4), (true, &res.ip6)] {
            if let IpRes::Ranges(list) = family {
                for &(first, last) in list {
                    if !self.check_ip(v6, first, last) {
                        return Err(Violation::Ip { v6, first, last });
                    }
                }
            }
        }
        Ok(())
    }

    /// `constraints_check_as` for one range.
    fn check_as(&self, min: u32, max: u32) -> bool {
        if let Some(deny) = &self.deny_ases {
            if as_overlaps(min, max, deny) {
                return false;
            }
        }
        if let Some(allow) = &self.allow_ases {
            // as_check_covered
            if !allow.iter().any(|&(lo, hi)| min >= lo && max <= hi) {
                return false;
            }
        }
        true
    }

    /// `constraints_check_ips` for one range.
    fn check_ip(&self, v6: bool, min: u128, max: u128) -> bool {
        fn pick(s: &IpSet, v6: bool) -> std::slice::Iter<'_, Range<u128>> {
            if v6 { s.v6.iter() } else { s.v4.iter() }
        }
        if let Some(deny) = &self.deny_ips {
            // Inclusive overlap (a deliberate divergence from ip_addr_check_overlap, see the module comment).
            if pick(deny, v6).any(|&(lo, hi)| lo <= max && hi >= min) {
                return false;
            }
        }
        if let Some(allow) = &self.allow_ips {
            // ip_addr_check_covered: one allowed entry of the same family must enclose the range; no
            // entry of the family at all is not covered either.
            if !pick(allow, v6).any(|&(lo, hi)| lo <= min && hi >= max) {
                return false;
            }
        }
        true
    }
}

/// Does the AS number or range `min..=max` overlap any denied entry? Inclusive on both ends. rpki-client's
/// `as_check_overlap` is wrong for a range against a single denied number (see the module comment); this is
/// not.
fn as_overlaps(min: u32, max: u32, list: &[Range<u32>]) -> bool {
    list.iter().any(|&(lo, hi)| min <= hi && lo <= max)
}

impl Collector {
    /// Add the argument of one `allow` / `deny` line.
    fn add(&mut self, arg: &str, line: usize) -> Result<(), String> {
        if arg.contains('.') {
            self.have_ips = true;
            let (first, last) = parse_ip_entry(arg, false)?;
            self.v4.push(Entry { first, last, range: true, line });
        } else if arg.contains(':') {
            self.have_ips = true;
            let (first, last) = parse_ip_entry(arg, true)?;
            self.v6.push(Entry { first, last, range: true, line });
        } else {
            self.have_ases = true;
            let (first, last) = parse_as_entry(arg)?;
            self.ases.push(Entry { first, last, range: arg.contains('-'), line });
        }
        Ok(())
    }

    /// `X509v3_addr_canonize` on what was collected; `None` if no IP line was given.
    fn ip_set(&self, what: &str) -> Result<Option<IpSet>, ConstraintsError> {
        if !self.have_ips {
            return Ok(None);
        }
        let strip = |v: Vec<(u128, u128, bool)>| v.into_iter().map(|(a, b, _)| (a, b)).collect();
        Ok(Some(IpSet { v4: strip(canonize(&self.v4, what, "IPv4")?), v6: strip(canonize(&self.v6, what, "IPv6")?) }))
    }

    /// `X509v3_asid_canonize`; `None` if no AS line was given.
    fn as_set(&self, what: &str) -> Result<Option<Vec<Range<u32>>>, ConstraintsError> {
        if !self.have_ases {
            return Ok(None);
        }
        let wide: Vec<Entry<u128>> =
            self.ases.iter().map(|e| Entry { first: e.first as u128, last: e.last as u128, range: e.range, line: e.line }).collect();
        let ranges = canonize(&wide, what, "AS")?;
        // sbgp_parse_assysnum, run on the canonical list: AS 0 is reserved (`sbgp_as_id`) and a range must
        // span more than one number (`sbgp_as_range`). A merge of adjacent entries is a range.
        let fail = |reason: &str| ConstraintsError { line: 0, reason: format!("failed to parse AS identifiers {what}list: {reason}") };
        for &(a, b, range) in &ranges {
            if !range && a == 0 {
                return Err(fail("AS identifier zero is reserved"));
            }
            if range && a == b {
                return Err(fail("range is singular"));
            }
        }
        Ok(Some(ranges.into_iter().map(|(a, b, _)| (a as u32, b as u32)).collect()))
    }
}

/// Sort, reject inverted and overlapping entries (`X509v3_*_canonize` fails on them), merge adjacent ones.
/// The flag of each result says whether it is a range: written as one, or made by a merge.
fn canonize(entries: &[Entry<u128>], what: &str, kind: &str) -> Result<Vec<(u128, u128, bool)>, ConstraintsError> {
    let fail = |line: usize, reason: String| ConstraintsError { line, reason: format!("failed to canonize {kind} {what}list: {reason}") };
    let mut sorted: Vec<&Entry<u128>> = entries.iter().collect();
    for e in &sorted {
        if e.first > e.last {
            return Err(fail(e.line, "range is inverted".into()));
        }
    }
    sorted.sort_by_key(|e| (e.first, e.last));
    let mut out: Vec<(u128, u128, bool)> = vec![];
    let mut prev_line = 0;
    for e in sorted {
        if let Some(last) = out.last_mut() {
            if last.1 >= e.first {
                return Err(fail(e.line, format!("overlaps the entry on line {prev_line}")));
            }
            if last.1 + 1 == e.first {
                last.1 = e.last;
                last.2 = true;
                prev_line = e.line;
                continue;
            }
        }
        out.push((e.first, e.last, e.range));
        prev_line = e.line;
    }
    Ok(out)
}

/// `constraints_parse_ip`: a prefix, or a range around a `-`.
fn parse_ip_entry(arg: &str, v6: bool) -> Result<(u128, u128), String> {
    if !arg.contains('-') {
        return parse_prefix(arg, v6);
    }
    let (min, max) = split_range(arg);
    let one = |s: &str| -> Result<u128, String> {
        if v6 {
            s.parse::<std::net::Ipv6Addr>().map(u128::from).map_err(|_| format!("failed to parse {s}"))
        } else {
            s.parse::<std::net::Ipv4Addr>().map(|a| u32::from(a) as u128).map_err(|_| format!("failed to parse {s}"))
        }
    };
    Ok((one(min)?, one(max)?))
}

/// `constraints_split_range`: split at the first `-`, trimming the white space around it.
fn split_range(p: &str) -> (&str, &str) {
    let (min, max) = p.split_once('-').expect("caller checked for a dash");
    let ws = |c: char| c.is_ascii() && is_space(c as u8);
    (min.trim_end_matches(ws), max.trim_start_matches(ws))
}

/// `constraints_parse_ip_prefix`: libc `inet_net_pton` (OpenBSD semantics, as in rpki-client's `compat/`),
/// then `X509v3_addr_add_prefix`, which drops the host bits.
fn parse_prefix(s: &str, v6: bool) -> Result<(u128, u128), String> {
    let (addr, bits, width) = if v6 { pton6(s)? } else { pton4(s)? };
    let host = width - bits;
    let mask = if host == 0 { 0 } else if host == 128 { u128::MAX } else { (1u128 << host) - 1 };
    let first = addr & !mask;
    Ok((first, first | mask))
}

/// `inet_net_pton_ipv4`, decimal form. Returns the address (host order), the prefix length and 32.
fn pton4(s: &str) -> Result<(u128, u32, u32), String> {
    let bad = || format!("failed to parse {s}");
    let b = s.as_bytes();
    if b.len() > 2 && b[0] == b'0' && (b[1] == b'x' || b[1] == b'X') && b[2].is_ascii_hexdigit() {
        return Err(format!("failed to parse {s}: hexadecimal addresses are not supported"));
    }
    let mut i = 0;
    let mut octets: Vec<u8> = vec![];
    if !b.first().is_some_and(u8::is_ascii_digit) {
        return Err(bad());
    }
    // Dotted decimal digit string.
    loop {
        let mut tmp = 0u32;
        while i < b.len() && b[i].is_ascii_digit() {
            tmp = tmp * 10 + (b[i] - b'0') as u32;
            if tmp > 255 {
                return Err(bad());
            }
            i += 1;
        }
        if octets.len() == 4 {
            return Err(bad());
        }
        octets.push(tmp as u8);
        if i == b.len() || b[i] == b'/' {
            break;
        }
        if b[i] != b'.' {
            return Err(bad());
        }
        i += 1;
        if !b.get(i).is_some_and(u8::is_ascii_digit) {
            return Err(bad());
        }
    }
    let mut bits: Option<u32> = None;
    if i < b.len() && b[i] == b'/' && b.get(i + 1).is_some_and(u8::is_ascii_digit) {
        i += 1;
        let mut n = 0u32;
        while i < b.len() && b[i].is_ascii_digit() {
            n = n * 10 + (b[i] - b'0') as u32;
            if n > 32 {
                return Err(bad());
            }
            i += 1;
        }
        bits = Some(n);
    }
    if i != b.len() {
        return Err(bad());
    }
    // Without a width, infer it from the network class, widened to the octets given.
    let bits = bits.unwrap_or_else(|| {
        let class = match octets[0] {
            240..=255 => 32,
            224..=239 => 4,
            192..=223 => 24,
            128..=191 => 16,
            _ => 8,
        };
        class.max(octets.len() as u32 * 8)
    });
    let addr = octets.iter().chain(std::iter::repeat(&0)).take(4).fold(0u32, |a, &o| a << 8 | o as u32);
    Ok((addr as u128, bits, 32))
}

/// `inet_net_pton_ipv6`.
fn pton6(s: &str) -> Result<(u128, u32, u32), String> {
    let bad = || format!("failed to parse {s}");
    // The C buffer holds INET6_ADDRSTRLEN (46) plus "/128" and the NUL.
    if s.len() >= 51 {
        return Err(bad());
    }
    let (a, bits) = match s.split_once('/') {
        Some((a, n)) => {
            if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) || n.len() > 3 {
                return Err(bad());
            }
            let n: u32 = n.parse().map_err(|_| bad())?;
            if n > 128 {
                return Err(bad());
            }
            (a, n)
        }
        None => (s, 128),
    };
    let addr: std::net::Ipv6Addr = a.parse().map_err(|_| bad())?;
    Ok((u128::from(addr), bits, 128))
}

/// `constraints_parse_as`: a number or a range around a `-`.
fn parse_as_entry(arg: &str) -> Result<(u32, u32), String> {
    if !arg.contains('-') {
        let n = parse_asn(arg)?;
        return Ok((n, n));
    }
    let (min, max) = split_range(arg);
    Ok((parse_asn(min)?, parse_asn(max)?))
}

/// `s2i_ASN1_INTEGER`: decimal, or hexadecimal after `0x`; and the AS number must fit 32 bits, which
/// `sbgp_parse_assysnum` demands later in rpki-client.
fn parse_asn(s: &str) -> Result<u32, String> {
    let bad = || format!("failed to parse AS {s}");
    let (digits, radix) = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => (h, 16),
        None => (s, 10),
    };
    if digits.is_empty() || !digits.bytes().all(|b| (b as char).is_digit(radix)) {
        return Err(bad());
    }
    u32::from_str_radix(digits, radix).map_err(|_| format!("AS {s} is too big"))
}

#[cfg(test)]
mod tests;
