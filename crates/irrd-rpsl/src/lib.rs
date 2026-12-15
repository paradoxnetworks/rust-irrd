//! Lenient RPSL parsing for mirrored data, matching IRRd's non-strict import mode:
//! only the primary key, `source` and route `origin` can invalidate an object. Other
//! attributes, known or not, stay untouched in the original text.
use irrd_core::{parse_asn, IpRange, ObjectClass, Prefix};
use std::borrow::Cow;
use std::io::BufRead;

pub mod schema;

/// Attributes with a reverse index. Discriminants are persisted in keys: never renumber.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum LookupAttr {
    AdminC = 1,
    TechC = 2,
    ZoneC = 3,
    MntBy = 4,
    MemberOf = 5,
    Members = 6,
    MpMembers = 7,
    MbrsByRef = 8,
    Origin = 9,
    Person = 10,
    Role = 11,
    /// One word of a person or role name, for free-text search. Not a queryable RPSL attribute.
    NameWord = 12,
}

impl LookupAttr {
    pub const ALL: &'static [LookupAttr] = &[
        LookupAttr::AdminC, LookupAttr::TechC, LookupAttr::ZoneC, LookupAttr::MntBy, LookupAttr::MemberOf,
        LookupAttr::Members, LookupAttr::MpMembers, LookupAttr::MbrsByRef, LookupAttr::Origin,
        LookupAttr::Person, LookupAttr::Role,
    ];
    pub fn name(self) -> &'static str {
        match self {
            LookupAttr::AdminC => "admin-c",
            LookupAttr::TechC => "tech-c",
            LookupAttr::ZoneC => "zone-c",
            LookupAttr::MntBy => "mnt-by",
            LookupAttr::MemberOf => "member-of",
            LookupAttr::Members => "members",
            LookupAttr::MpMembers => "mp-members",
            LookupAttr::MbrsByRef => "mbrs-by-ref",
            LookupAttr::Origin => "origin",
            LookupAttr::Person => "person",
            LookupAttr::Role => "role",
            LookupAttr::NameWord => "name-word",
        }
    }
    pub fn from_name(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|a| a.name() == s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("empty object")]
    Empty,
    #[error("unknown object class: {0}")]
    UnknownClass(String),
    #[error("line {0}: neither continuation nor valid attribute")]
    BadLine(usize),
    #[error("line {0}: malformed attribute name")]
    BadAttrName(usize),
    #[error("primary key attribute \"{0}\" is missing")]
    MissingPk(&'static str),
    #[error("invalid primary key: {0}")]
    BadPk(String),
    #[error("object has no source attribute")]
    MissingSource,
}

/// Index-relevant data of one object. The original text stays the source of truth for everything else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedObject {
    pub class: ObjectClass,
    pub pk: String,
    pub source: Option<String>,
    /// Set for route, route6, inetnum, inet6num.
    pub ip: Option<IpRange>,
    /// Set for route/route6.
    pub prefix: Option<Prefix>,
    /// `(first, last)`: `origin` on routes, the number on aut-num, the range on as-block.
    pub asn: Option<(u32, u32)>,
    /// Upper-cased reverse-index values, one tuple per list element.
    pub lookups: Vec<(LookupAttr, String)>,
    /// Route-set members as IRRd reports them: names in original case, prefixes canonical.
    pub route_set_members: Vec<String>,
}

impl ParsedObject {
    pub fn values(&self, attr: LookupAttr) -> impl Iterator<Item = &str> {
        self.lookups.iter().filter(move |(a, _)| *a == attr).map(|(_, v)| v.as_str())
    }
}

/// Iterate over `(lowercase-safe name, raw value)` attributes, joining continuation lines with `\n`.
/// Yields `Err` once and stops on a line that is neither attribute nor continuation.
pub fn attributes(text: &str) -> Attributes<'_> {
    Attributes { lines: text.lines().enumerate().peekable() }
}

pub struct Attributes<'a> {
    lines: std::iter::Peekable<std::iter::Enumerate<std::str::Lines<'a>>>,
}

fn is_continuation(line: &str) -> bool {
    matches!(line.as_bytes().first(), Some(b' ' | b'\t' | b'+'))
}

impl<'a> Iterator for Attributes<'a> {
    type Item = Result<(&'a str, Cow<'a, str>), ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        let (no, line) = self.lines.next()?;
        let Some((name, value)) = line.split_once(':').filter(|_| !is_continuation(line)) else {
            self.lines = "".lines().enumerate().peekable();
            return Some(Err(ParseError::BadLine(no + 1)));
        };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            self.lines = "".lines().enumerate().peekable();
            return Some(Err(ParseError::BadAttrName(no + 1)));
        }
        let mut value = Cow::Borrowed(value.trim());
        while let Some((_, next)) = self.lines.peek() {
            if !is_continuation(next) {
                break;
            }
            let v = value.to_mut();
            v.push('\n');
            v.push_str(next[1..].trim());
            self.lines.next();
        }
        Some(Ok((name, value)))
    }
}

/// The significant part of a value: comments removed, continuation lines joined with commas.
pub fn normalise(value: &str) -> Cow<'_, str> {
    if !value.contains('\n') {
        return Cow::Borrowed(value.split('#').next().unwrap_or("").trim());
    }
    let parts: Vec<&str> = value
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim_matches(|c: char| matches!(c, '\n' | '\t' | ',' | ' ')))
        .filter(|l| !l.is_empty())
        .collect();
    Cow::Owned(parts.join(","))
}

fn pk_attr(class: ObjectClass) -> &'static str {
    match class {
        ObjectClass::Person | ObjectClass::Role => "nic-hdl",
        c => c.name(),
    }
}

fn lookup_attr_for(class: ObjectClass, name: &str) -> Option<LookupAttr> {
    use LookupAttr as L;
    use ObjectClass as C;
    let attr = L::from_name(name)?;
    let allowed = match attr {
        L::MntBy | L::AdminC | L::TechC => true,
        L::ZoneC => class == C::Domain,
        L::MemberOf => matches!(class, C::AutNum | C::InetRtr | C::Route | C::Route6),
        L::Members | L::MbrsByRef => matches!(class, C::AsSet | C::RouteSet | C::RtrSet),
        L::MpMembers => matches!(class, C::RouteSet | C::RtrSet),
        L::Origin => matches!(class, C::Route | C::Route6),
        L::Person => class == C::Person,
        L::Role => class == C::Role,
        L::NameWord => false,
    };
    allowed.then_some(attr)
}

fn is_list_attr(attr: LookupAttr) -> bool {
    use LookupAttr as L;
    matches!(attr, L::MntBy | L::MemberOf | L::Members | L::MpMembers | L::MbrsByRef)
}

fn canonical_member(item: &str) -> String {
    let (head, suffix) = item.split_once('^').map_or((item, None), |(h, s)| (h, Some(s)));
    match (Prefix::parse(head), suffix) {
        (Some(p), Some(s)) => format!("{p}^{s}"),
        (Some(p), None) => p.to_string(),
        _ => item.to_string(),
    }
}

/// Parse an object. With `default_source`, a missing `source` is allowed (NRTM DEL operations).
pub fn parse_object(text: &str, default_source: Option<&str>) -> Result<ParsedObject, ParseError> {
    // Legacy IRRd artifacts, irrd4#232: not objects, but not malformed either.
    if text.starts_with("*xx") {
        return Err(ParseError::UnknownClass("*xx".into()));
    }
    let mut attrs = attributes(text);
    let (first, first_value) = attrs.next().ok_or(ParseError::Empty)??;
    let class_name = first.to_ascii_lowercase();
    let class = ObjectClass::from_name(&class_name).ok_or(ParseError::UnknownClass(class_name))?;
    let pk_name = pk_attr(class);
    let mut pk_value: Option<Cow<str>> = None;
    let mut origin: Option<String> = None;
    let mut max_length: Option<String> = None;
    let mut source = None;
    let mut lookups = Vec::new();
    let mut route_set_members = Vec::new();

    for attr in std::iter::once(Ok((first, first_value))).chain(attrs) {
        let (name, value) = attr?;
        let name = name.to_ascii_lowercase();
        if name == pk_name && pk_value.is_none() {
            pk_value = Some(value.clone());
        }
        match name.as_str() {
            "source" => source = Some(normalise(&value).to_uppercase()),
            "origin" if matches!(class, ObjectClass::Route | ObjectClass::Route6) => {
                origin = Some(normalise(&value).into_owned())
            }
            "max-length" if matches!(class, ObjectClass::Route | ObjectClass::Route6) => {
                max_length = Some(normalise(&value).into_owned())
            }
            _ => {}
        }
        if let Some(attr) = lookup_attr_for(class, &name) {
            let norm = normalise(&value);
            if is_list_attr(attr) {
                for item in norm.split([',', ' ', '\t']).filter(|i| !i.is_empty()) {
                    if class == ObjectClass::RouteSet && matches!(attr, LookupAttr::Members | LookupAttr::MpMembers) {
                        route_set_members.push(canonical_member(item));
                    }
                    lookups.push((attr, item.to_uppercase()));
                }
            } else if !norm.is_empty() {
                let upper = norm.to_uppercase();
                if matches!(attr, LookupAttr::Person | LookupAttr::Role) {
                    let words = upper.split_whitespace().map(|w| (LookupAttr::NameWord, w.to_string()));
                    let mut seen = std::collections::HashSet::new();
                    lookups.extend(words.filter(|(_, w)| seen.insert(w.clone())));
                }
                lookups.push((attr, upper));
            }
        }
    }

    let source = match source {
        Some(s) if !s.is_empty() => Some(s),
        _ => match default_source {
            Some(d) => Some(d.to_uppercase()),
            None => return Err(ParseError::MissingSource),
        },
    };
    let raw_pk = pk_value.ok_or(ParseError::MissingPk(pk_name))?;
    let raw_pk = normalise(&raw_pk);
    if raw_pk.is_empty() || raw_pk.contains('\0') {
        return Err(ParseError::BadPk(raw_pk.into_owned()));
    }
    let bad = |m: &str| ParseError::BadPk(format!("{m}: {raw_pk}"));

    let mut out = ParsedObject { class, pk: String::new(), source, ip: None, prefix: None, asn: None, lookups, route_set_members };
    match class {
        ObjectClass::Route | ObjectClass::Route6 => {
            let want_v6 = class == ObjectClass::Route6;
            // IRRd's RPKI pseudo-objects: keyed by prefix, origin and max length, and a host prefix is
            // written as a bare address. Parsing them back to the same key keeps the store's index exact.
            let pseudo = out.source.as_deref() == Some(irrd_core::rpki::PSEUDO_SOURCE) && max_length.is_some();
            let prefix = Prefix::parse(&raw_pk)
                .filter(|p| p.v6 == want_v6 && (raw_pk.contains('/') || pseudo))
                .ok_or_else(|| bad("invalid prefix"))?;
            let origin_raw = origin.ok_or(ParseError::MissingPk("origin"))?;
            let asn = parse_asn(&origin_raw, false).map_err(ParseError::BadPk)?;
            out.pk = match max_length.as_deref().filter(|_| pseudo) {
                Some(ml) => {
                    let max_length = ml.parse().map_err(|_| bad("invalid max-length"))?;
                    irrd_core::rpki::Roa { prefix, asn, max_length, trust_anchor: String::new(), expires: None }.pseudo_pk().to_uppercase()
                }
                None => format!("{prefix}AS{asn}").to_uppercase(),
            };
            out.prefix = Some(prefix);
            out.ip = Some(prefix.range());
            out.asn = Some((asn, asn));
            // The index stores the canonical origin regardless of how it was written.
            out.lookups.retain(|(a, _)| *a != LookupAttr::Origin);
            out.lookups.push((LookupAttr::Origin, format!("AS{asn}")));
        }
        ObjectClass::Inet6Num => {
            let prefix = Prefix::parse(&raw_pk).filter(|p| p.v6).ok_or_else(|| bad("invalid prefix"))?;
            out.pk = prefix.to_string().to_uppercase();
            out.ip = Some(prefix.range());
        }
        ObjectClass::Inetnum => {
            let v = raw_pk.replace(',', "");
            let (a, b) = v.split_once('-').unwrap_or((&v, &v));
            let first: std::net::IpAddr = a.trim().parse().map_err(|_| bad("invalid address"))?;
            let last: std::net::IpAddr = b.trim().parse().map_err(|_| bad("invalid address"))?;
            let range = IpRange::new(first, last).ok_or_else(|| bad("invalid range"))?;
            out.pk = if v.contains('-') { format!("{first} - {last}") } else { first.to_string() };
            out.ip = Some(range);
        }
        ObjectClass::AutNum => {
            let asn = parse_asn(&raw_pk, false).map_err(ParseError::BadPk)?;
            out.pk = format!("AS{asn}");
            out.asn = Some((asn, asn));
        }
        ObjectClass::AsBlock => {
            let (a, b) = raw_pk.split_once('-').ok_or_else(|| bad("no hyphen in AS range"))?;
            let first = parse_asn(a, false).map_err(ParseError::BadPk)?;
            let last = parse_asn(b, false).map_err(ParseError::BadPk)?;
            if first > last {
                return Err(bad("first AS is higher than second AS"));
            }
            out.pk = format!("AS{first} - AS{last}");
            out.asn = Some((first, last));
        }
        _ => out.pk = raw_pk.to_uppercase(),
    }
    Ok(out)
}

/// Decode like IRRd's `errors="backslashreplace"`: valid UTF-8 unchanged, bad bytes become `\xNN`.
pub fn decode_backslashreplace(bytes: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(bytes) {
        Ok(s) => Cow::Borrowed(s),
        Err(_) => {
            let mut out = String::with_capacity(bytes.len() + 16);
            for chunk in bytes.utf8_chunks() {
                out.push_str(chunk.valid());
                for b in chunk.invalid() {
                    out.push_str(&format!("\\x{b:02x}"));
                }
            }
            Cow::Owned(out)
        }
    }
}

/// One item from `Paragraphs::next_item`.
#[derive(Debug, PartialEq)]
pub enum Paragraph {
    Text(String),
    /// A paragraph over the size limit, dropped. Carries the start of its first line.
    Oversized(String),
}

const OVERSIZED_PREFIX_CHARS: usize = 120;

/// Streaming paragraph splitter for dumps and NRTM data: holds one object in memory at a time.
pub struct Paragraphs<R> {
    reader: R,
    line: Vec<u8>,
    max_bytes: usize,
    strip_comments: bool,
    /// Paragraphs dropped for exceeding `max_bytes`.
    pub oversized: u64,
}

impl<R: BufRead> Paragraphs<R> {
    pub fn new(reader: R, max_bytes: usize, strip_comments: bool) -> Self {
        Paragraphs { reader, line: Vec::with_capacity(256), max_bytes, strip_comments, oversized: 0 }
    }

    /// Next paragraph, without its separating blank line. `None` at end of input. Paragraphs over the limit
    /// are skipped and counted in `oversized`: for input where every paragraph is an object on its own.
    pub fn next_paragraph(&mut self) -> std::io::Result<Option<String>> {
        loop {
            match self.next_item()? {
                Some(Paragraph::Text(p)) => return Ok(Some(p)),
                Some(Paragraph::Oversized(_)) => continue,
                None => return Ok(None),
            }
        }
    }

    /// As `next_paragraph`, but a paragraph over the limit is returned in its place rather than skipped, so
    /// a reader of position-dependent input (NRTMv3: an ADD/DEL line, then its object) stays in step.
    pub fn next_item(&mut self) -> std::io::Result<Option<Paragraph>> {
        let mut para = String::new();
        let mut too_big = false;
        loop {
            self.line.clear();
            let n = read_line_bounded(&mut self.reader, &mut self.line, self.max_bytes)?;
            if n == 0 {
                if too_big {
                    self.oversized += 1;
                    return Ok(Some(Paragraph::Oversized(para)));
                }
                return Ok((!para.trim().is_empty()).then_some(Paragraph::Text(para)));
            }
            while matches!(self.line.last(), Some(b'\n' | b'\r')) {
                self.line.pop();
            }
            if self.line.is_empty() {
                if too_big {
                    self.oversized += 1;
                    return Ok(Some(Paragraph::Oversized(para)));
                }
                if para.is_empty() {
                    continue;
                }
                return Ok(Some(Paragraph::Text(para)));
            }
            // As in IRRd, `#` comment lines always go; `%` lines only when stripping.
            if self.line[0] == b'#' || (self.strip_comments && self.line[0] == b'%') {
                continue;
            }
            if too_big {
                continue;
            }
            if para.len() + self.line.len() + 1 > self.max_bytes {
                too_big = true;
                // Keep the start of the first line only: enough to name the object in an error.
                let first = if para.is_empty() { &self.line[..] } else { para.lines().next().unwrap_or("").as_bytes() };
                let first = decode_backslashreplace(&first[..first.len().min(4 * OVERSIZED_PREFIX_CHARS)]);
                para = first.chars().take(OVERSIZED_PREFIX_CHARS).collect();
                continue;
            }
            para.push_str(&decode_backslashreplace(&self.line));
            para.push('\n');
        }
    }
}

/// `read_until` that stops storing past `max`, so one absurd line cannot grow memory without bound.
fn read_line_bounded<R: BufRead>(r: &mut R, out: &mut Vec<u8>, max: usize) -> std::io::Result<usize> {
    let mut total = 0;
    loop {
        let avail = r.fill_buf()?;
        if avail.is_empty() {
            return Ok(total);
        }
        let (take, done) = match memchr::memchr(b'\n', avail) {
            Some(i) => (i + 1, true),
            None => (avail.len(), false),
        };
        if out.len() + take <= max.saturating_add(2) {
            out.extend_from_slice(&avail[..take]);
        } else {
            // Keep the overlength marker: longer than max, and never a blank line.
            let room = (max + 2).saturating_sub(out.len());
            out.extend_from_slice(&avail[..take.min(room)]);
        }
        r.consume(take);
        total += take;
        if done {
            return Ok(total);
        }
    }
}

const HASH_NAMES: [&str; 3] = ["CRYPT-PW", "MD5-PW", "BCRYPT-PW"];

/// Replace password hashes in output, as IRRd does on every public query interface.
/// Scans case-insensitively for `CRYPT-PW`/`MD5-PW`/`BCRYPT-PW` and masks the rest of that line.
pub fn remove_auth_hashes(text: &str) -> Cow<'_, str> {
    // Nearly every answer has no hash: find that out without copying it.
    let b = text.as_bytes();
    let has_pw = memchr::memchr_iter(b'-', b).any(|i| b.get(i + 1..i + 3).is_some_and(|w| w.eq_ignore_ascii_case(b"PW")));
    if !has_pw {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    // Lines grouped into attributes: a first line, then its continuation lines (' ', '\t' or '+').
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut k = 0;
    while k < lines.len() {
        let mut end = k + 1;
        while end < lines.len() && lines[end].starts_with([' ', '\t', '+']) {
            end += 1;
        }
        let first = lines[k];
        let is_auth = first.get(..5).is_some_and(|n| n.eq_ignore_ascii_case("auth:"));
        let whole: String = lines[k..end].concat();
        let upper = whole.to_ascii_uppercase();
        // BCRYPT-PW contains CRYPT-PW: take the earliest position, whichever name matches there.
        let scheme = HASH_NAMES.iter().filter_map(|n| upper.find(n).map(|i| (i, *n))).min_by_key(|(i, _)| *i);
        match scheme {
            Some((at, _)) if is_auth => {
                // The whole value goes, however it is split over lines: only the scheme name stays.
                let name_end = at + upper[at..].find("-PW").map_or(0, |e| e + 3);
                let scheme_text = &whole[at..name_end];
                let lead_end = 5 + first[5..].len() - first[5..].trim_start().len();
                let lead = if first[5..].trim().is_empty() { "auth: " } else { &first[..lead_end.min(first.len())] };
                out.push_str(lead);
                out.push_str(scheme_text);
                out.push_str(" DummyValue  # Filtered for security");
                if whole.ends_with('\n') {
                    out.push('\n');
                }
            }
            _ => {
                // Elsewhere (a remark, say), mask what follows a scheme name on its line, as before.
                for segment in &lines[k..end] {
                    let (line, nl) = match segment.strip_suffix('\n') {
                        Some(l) => (l, "\n"),
                        None => (*segment, ""),
                    };
                    let up = line.to_ascii_uppercase();
                    match HASH_NAMES.iter().filter_map(|n| up.find(n).map(|i| (i, *n))).min_by_key(|(i, _)| *i) {
                        Some((i, name)) => {
                            out.push_str(&line[..i + name.len()]);
                            out.push_str(" DummyValue  # Filtered for security");
                        }
                        None => out.push_str(line),
                    }
                    out.push_str(nl);
                }
            }
        }
        k = end;
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn route_object() {
        let o = parse_object(
            "route:   192.0.2.0/24 # c\ndescr: x\norigin: as65000\nmnt-by: M1, M2\n+ M3\nmember-of: rs-a\nsource: radb\n",
            None,
        )
        .unwrap();
        assert_eq!(o.class, ObjectClass::Route);
        assert_eq!(o.pk, "192.0.2.0/24AS65000");
        assert_eq!(o.asn, Some((65000, 65000)));
        assert_eq!(o.source.as_deref(), Some("RADB"));
        assert_eq!(o.values(LookupAttr::MntBy).collect::<Vec<_>>(), ["M1", "M2", "M3"]);
        assert_eq!(o.values(LookupAttr::MemberOf).collect::<Vec<_>>(), ["RS-A"]);
        assert_eq!(o.values(LookupAttr::Origin).collect::<Vec<_>>(), ["AS65000"]);
    }

    #[test]
    fn route6_case_and_canonical() {
        let o = parse_object("route6: 2001:DB8:0::/48\norigin: AS1\nsource: X\n", None).unwrap();
        assert_eq!(o.pk, "2001:DB8::/48AS1");
        assert!(parse_object("route: 2001:db8::/32\norigin: AS1\nsource: X\n", None).is_err());
        assert!(parse_object("route6: 192.0.2.0/24\norigin: AS1\nsource: X\n", None).is_err());
    }

    #[test]
    fn host_bits_and_bad_origin_rejected() {
        assert!(matches!(parse_object("route: 192.0.2.1/24\norigin: AS1\nsource: X\n", None), Err(ParseError::BadPk(_))));
        assert!(matches!(parse_object("route: 192.0.2.0/24\norigin: 1\nsource: X\n", None), Err(ParseError::BadPk(_))));
        assert_eq!(parse_object("route: 192.0.2.0/24\nsource: X\n", None), Err(ParseError::MissingPk("origin")));
    }

    #[test]
    fn multiline_pk_like_irrd() {
        let o = parse_object("inetnum: 192.0.2.0 # one\n+- # two\n+192.0.2.255 # three\nsource: X\n", None).unwrap();
        assert_eq!(o.pk, "192.0.2.0 - 192.0.2.255");
        assert!(o.ip.is_some());
    }

    #[test]
    fn classes_and_pks() {
        let cases: &[(&str, ObjectClass, &str)] = &[
            ("aut-num: as1.10\nsource: X\n", ObjectClass::AutNum, "AS65546"),
            ("as-block: AS1 -   AS10\nsource: X\n", ObjectClass::AsBlock, "AS1 - AS10"),
            ("as-set: as-foo\nsource: X\n", ObjectClass::AsSet, "AS-FOO"),
            ("as-set: AS1:as-foo:AS2\nsource: X\n", ObjectClass::AsSet, "AS1:AS-FOO:AS2"),
            ("person: Some One\nnic-hdl: so1-test\nsource: X\n", ObjectClass::Person, "SO1-TEST"),
            ("role: Team\nnic-hdl: T1\nsource: X\n", ObjectClass::Role, "T1"),
            ("inet6num: 2001:db8::/32\nsource: X\n", ObjectClass::Inet6Num, "2001:DB8::/32"),
            ("domain: Example.net\nsource: X\n", ObjectClass::Domain, "EXAMPLE.NET"),
            ("key-cert: PGPKEY-1\nsource: X\n", ObjectClass::KeyCert, "PGPKEY-1"),
        ];
        for (text, class, pk) in cases {
            let o = parse_object(text, None).unwrap();
            assert_eq!((o.class, o.pk.as_str()), (*class, *pk), "{text}");
        }
    }

    #[test]
    fn route_set_members_keep_case_like_irrd() {
        let o = parse_object("route-set: RS-A\nmembers: RS-b-v4, 2A01:BC80::/48^+\nmp-members: 2001:DB8::/32\nsource: X\n", None).unwrap();
        assert_eq!(o.route_set_members, ["RS-b-v4", "2a01:bc80::/48^+", "2001:db8::/32"]);
        assert_eq!(o.values(LookupAttr::Members).next(), Some("RS-B-V4"), "indexes stay case-insensitive");
    }

    #[test]
    fn person_name_words_indexed_once() {
        let o = parse_object("person: Jan van Jan\nnic-hdl: J1\nsource: X\n", None).unwrap();
        assert_eq!(o.values(LookupAttr::Person).collect::<Vec<_>>(), ["JAN VAN JAN"]);
        assert_eq!(o.values(LookupAttr::NameWord).collect::<Vec<_>>(), ["JAN", "VAN"]);
    }

    #[test]
    fn malformed_is_error_not_panic() {
        assert_eq!(parse_object("", None), Err(ParseError::Empty));
        assert_eq!(parse_object("no colon\n", None), Err(ParseError::BadLine(1)));
        assert_eq!(parse_object("as-set: A\nbad line\nsource: X\n", None), Err(ParseError::BadLine(2)));
        assert_eq!(parse_object("bad name!: A\n", None), Err(ParseError::BadAttrName(1)));
        assert_eq!(parse_object("poem: a\nsource: X\n", None), Err(ParseError::UnknownClass("poem".into())));
        assert_eq!(parse_object("as-set: A\n", None), Err(ParseError::MissingSource));
        assert_eq!(parse_object("person: Foo\nsource: X\n", None), Err(ParseError::MissingPk("nic-hdl")));
        assert!(parse_object("as-set: A\n", Some("x")).is_ok());
        for garbage in [":\n", "::\n", " \n", "+\n", "route:\n", "é: é\n", "route: \u{0}\nsource: X\n"] {
            let _ = parse_object(garbage, None);
        }
    }

    #[test]
    fn unknown_attributes_kept_and_continuations_joined() {
        let t = "as-set: AS-A\nfoo-bar: baz\n  cont\n\tcont2\n+cont3\nsource: X\n";
        let v: Vec<_> = attributes(t).map(|a| a.unwrap()).collect();
        assert_eq!(v[1].0, "foo-bar");
        assert_eq!(v[1].1, "baz\ncont\ncont2\ncont3");
        assert!(parse_object(t, None).is_ok());
    }

    #[test]
    fn paragraphs_stream() {
        let input = "# head\n% c\n\n\nroute: a\n# mid\n% stripped\nb: c\r\n\n\n\nd: e";
        let mut p = Paragraphs::new(Cursor::new(input), 1024, true);
        assert_eq!(p.next_paragraph().unwrap().as_deref(), Some("route: a\nb: c\n"));
        assert_eq!(p.next_paragraph().unwrap().as_deref(), Some("d: e\n"));
        assert_eq!(p.next_paragraph().unwrap(), None);
        let mut p = Paragraphs::new(Cursor::new("%START x\n\nADD 1\n"), 1024, false);
        assert_eq!(p.next_paragraph().unwrap().as_deref(), Some("%START x\n"));
    }

    #[test]
    fn oversized_paragraph_is_reported_in_its_place() {
        let big = format!("as-set: AS-BIG\nmembers: {}\n", "AS1, ".repeat(40));
        let long_line = "x".repeat(500);
        let data = format!("ADD 5\n\n{big}\nADD 6\n\nas-set: AS-A\n\n{long_line}\n\n{big}");
        let mut p = Paragraphs::new(Cursor::new(data.as_bytes()), 64, false);
        let mut items = vec![];
        while let Some(i) = p.next_item().unwrap() {
            items.push(i);
        }
        let text = |s: &str| Paragraph::Text(s.into());
        let over = |s: &str| Paragraph::Oversized(s.into());
        assert_eq!(
            items,
            [text("ADD 5\n"), over("as-set: AS-BIG"), text("ADD 6\n"), text("as-set: AS-A\n"), over(&"x".repeat(66)), over("as-set: AS-BIG")]
        );
        assert_eq!(p.oversized, 3);
    }

    #[test]
    fn oversized_paragraphs_are_counted_and_skipped() {
        let big = "x: ".to_string() + &"y".repeat(5000);
        let input = format!("a: 1\n\n{big}\nz: 1\n\nb: 2\n");
        let mut p = Paragraphs::new(Cursor::new(input), 100, true);
        assert_eq!(p.next_paragraph().unwrap().as_deref(), Some("a: 1\n"));
        assert_eq!(p.next_paragraph().unwrap().as_deref(), Some("b: 2\n"));
        assert_eq!(p.oversized, 1);
    }

    #[test]
    fn latin1_backslash_replaced() {
        let mut p = Paragraphs::new(Cursor::new(b"descr: caf\xe9\n".to_vec()), 1024, true);
        assert_eq!(p.next_paragraph().unwrap().as_deref(), Some("descr: caf\\xe9\n"));
    }

    #[test]
    fn hashes_masked() {
        let t = "mntner: M\nauth: bcrypt-pw $2a$secret\nauth:   MD5-PW $1$secret # c\nauth: PGPKEY-1\nauth: crypt-pw abc\n";
        let o = remove_auth_hashes(t);
        assert!(!o.contains("secret") && !o.contains("abc"), "{o}");
        assert!(o.contains("auth: bcrypt-pw DummyValue  # Filtered for security\n"));
        assert!(o.contains("auth: PGPKEY-1\n"));
        // The hash on a continuation line after the scheme name.
        let o = remove_auth_hashes("mntner: M\nauth: BCRYPT-PW\n  $2a$10$secret\nauth:\n+ MD5-PW\n+ $1$also # note\nsource: X\n");
        assert!(!o.contains("secret") && !o.contains("$1$also"), "{o}");
        assert_eq!(o, "mntner: M\nauth: BCRYPT-PW DummyValue  # Filtered for security\nauth: MD5-PW DummyValue  # Filtered for security\nsource: X\n");
        // A blank or comment-only continuation before the hash does not let it through.
        let o = remove_auth_hashes("auth: MD5-PW\n+\n+ # comment\n+ $1$hidden\nsource: X\n");
        assert!(!o.contains("hidden"), "{o}");
        assert!(o.contains("auth:   MD5-PW") || o.contains("auth: MD5-PW"), "{o}");
        assert!(matches!(remove_auth_hashes("route: 1\n"), Cow::Borrowed(_)));
        assert!(matches!(remove_auth_hashes("as-set: AS-P\nmembers: AS1-\nremarks: x-p -\n"), Cow::Borrowed(_)));
        assert_eq!(remove_auth_hashes("auth: md5-Pw $1$secret\n"), "auth: md5-Pw DummyValue  # Filtered for security\n");
    }

    #[test]
    fn rpki_pseudo_objects_parse_back_to_their_key() {
        use irrd_core::rpki::{Roa, DEFAULT_PSEUDO_IRR_REMARKS};
        for (p, ml) in [("1.1.1.0/24", 24), ("1.1.1.0/24", 25), ("5.1.81.139/32", 32), ("2001:db8::1/128", 128), ("2001:db8::/32", 48)] {
            let roa = Roa { prefix: Prefix::parse(p).unwrap(), asn: 13335, max_length: ml, trust_anchor: "ripe".into(), expires: None };
            let o = parse_object(&roa.pseudo_text(DEFAULT_PSEUDO_IRR_REMARKS), None).unwrap();
            assert_eq!(o.pk, roa.pseudo_pk().to_uppercase(), "{p} ML{ml}");
            assert_eq!(o.prefix, Some(roa.prefix));
            assert_eq!(o.source.as_deref(), Some("RPKI"));
        }
        // Outside the RPKI source, max-length changes nothing and bare addresses stay invalid.
        let o = parse_object("route: 192.0.2.0/24\norigin: AS1\nmax-length: 25\nsource: RADB\n", None).unwrap();
        assert_eq!(o.pk, "192.0.2.0/24AS1");
        assert!(parse_object("route: 192.0.2.1\norigin: AS1\nmax-length: 32\nsource: RADB\n", None).is_err());
    }
}
