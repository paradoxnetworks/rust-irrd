//! A pull tokenizer for the XML subset RRDP (RFC 8182) uses, written to accept what rpki-client 9.7's
//! expat (`XML_ParserCreate("US-ASCII")`, no namespace processing) accepts for the three RRDP documents,
//! and nothing that could be dangerous.
//!
//! Accepted: an optional XML declaration at the very start, comments, processing instructions, elements
//! with quoted attributes, character data, CDATA sections inside the root, the five predefined entities
//! and numeric character references. Everything is ASCII (expat's US-ASCII override makes every byte
//! `>= 0x80` an error), and line ends are normalised as in XML 1.0 (`\r\n` and `\r` become `\n`).
//!
//! Refused, each with its own reason: `<!DOCTYPE` (rpki-client's doctype handler; entity declarations
//! only exist inside a DOCTYPE, so none can occur), any other `<!` construct, any entity other than the
//! predefined ones and character references (expat without a DTD: "undefined entity"), duplicate
//! attributes, mismatched tags, text outside the root element, more than one root, control characters,
//! `]]>` in text, `<` in an attribute value, and documents that end early.
//!
//! The tokenizer streams: it holds at most one buffer, one tag and one text piece at a time. The document
//! size is bounded by whoever supplies the reader.

use std::fmt;
use std::io::Read;

/// Bounds on what one document may contain, beyond the schema checks the callers make (ours: expat has
/// none, but RRDP documents are two levels deep with a handful of short attributes).
#[derive(Clone, Copy, Debug)]
pub struct XmlLimits {
    pub max_depth: usize,
    pub max_attrs: usize,
    pub max_name: usize,
    pub max_attr_value: usize,
    /// Character data is delivered in pieces of about this many bytes, so a document of nothing but
    /// whitespace or base64 never sits in memory as one string.
    pub text_chunk: usize,
}

impl Default for XmlLimits {
    fn default() -> Self {
        XmlLimits { max_depth: 8, max_attrs: 16, max_name: 128, max_attr_value: 4096, text_chunk: 32 * 1024 }
    }
}

/// An XML error: why, and the byte offset in the document where it was found.
#[derive(Debug)]
pub struct XmlError {
    pub reason: &'static str,
    pub offset: u64,
    /// The reader failed (HTTP body limit, cancel, transport): the original error.
    pub io: Option<std::io::Error>,
}

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "XML error at byte {}: {}", self.offset, self.reason)
    }
}

impl std::error::Error for XmlError {}

#[derive(Debug, PartialEq, Eq)]
pub struct Element {
    pub name: String,
    /// In document order; names are unique.
    pub attrs: Vec<(String, String)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Start(Element),
    End(String),
    /// Decoded character data (entities and CDATA resolved, line ends normalised).
    Text(String),
    /// The document is complete and the reader is at its end.
    Eof,
}

pub struct Reader<R: Read> {
    src: R,
    buf: Vec<u8>,
    pos: usize,
    len: usize,
    /// Bytes consumed before `buf[0]`.
    base: u64,
    limits: XmlLimits,
    stack: Vec<String>,
    pending_end: Option<String>,
    root_done: bool,
    done: bool,
    /// A `\r` was just turned into `\n`: skip an immediately following `\n`.
    skip_lf: bool,
}

type Res<T> = Result<T, XmlError>;

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b':'
}

fn name_char(b: u8) -> bool {
    name_start(b) || b.is_ascii_digit() || b == b'-' || b == b'.'
}

/// XML 1.0 `Char`.
fn xml_char(c: u32) -> Option<char> {
    match c {
        0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF => char::from_u32(c),
        _ => None,
    }
}

impl<R: Read> Reader<R> {
    pub fn new(src: R, limits: XmlLimits) -> Self {
        Reader {
            src,
            buf: vec![0; 64 * 1024],
            pos: 0,
            len: 0,
            base: 0,
            limits,
            stack: Vec::new(),
            pending_end: None,
            root_done: false,
            done: false,
            skip_lf: false,
        }
    }

    /// Give the reader back (to finish a hash, or to read what is left of the body).
    pub fn into_inner(self) -> R {
        self.src
    }

    fn offset(&self) -> u64 {
        self.base + self.pos as u64
    }

    fn err<T>(&self, reason: &'static str) -> Res<T> {
        Err(XmlError { reason, offset: self.offset(), io: None })
    }

    fn fill(&mut self) -> Res<bool> {
        if self.pos < self.len {
            return Ok(true);
        }
        self.base += self.len as u64;
        self.pos = 0;
        self.len = 0;
        loop {
            match self.src.read(&mut self.buf) {
                Ok(0) => return Ok(false),
                Ok(n) => {
                    self.len = n;
                    return Ok(true);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(XmlError { reason: "read error", offset: self.base, io: Some(e) }),
            }
        }
    }

    fn peek(&mut self) -> Res<Option<u8>> {
        Ok(if self.fill()? { Some(self.buf[self.pos]) } else { None })
    }

    fn bump(&mut self) {
        self.pos += 1;
    }

    fn next(&mut self) -> Res<Option<u8>> {
        let b = self.peek()?;
        if b.is_some() {
            self.bump();
        }
        Ok(b)
    }

    /// Take back the byte `next` just returned (no read happens between the two calls).
    fn unread(&mut self) {
        self.pos -= 1;
    }

    fn expect(&mut self, want: u8, reason: &'static str) -> Res<()> {
        match self.next()? {
            Some(b) if b == want => Ok(()),
            Some(_) => self.err(reason),
            None => self.err("unexpected end of document"),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], reason: &'static str) -> Res<()> {
        for &c in lit {
            self.expect(c, reason)?;
        }
        Ok(())
    }

    fn skip_ws(&mut self) -> Res<bool> {
        let mut any = false;
        while let Some(b) = self.peek()? {
            if !is_ws(b) {
                break;
            }
            any = true;
            self.bump();
        }
        Ok(any)
    }

    fn name(&mut self) -> Res<String> {
        let mut s = String::new();
        match self.peek()? {
            Some(b) if name_start(b) => {}
            Some(_) => return self.err("invalid name"),
            None => return self.err("unexpected end of document"),
        }
        while let Some(b) = self.peek()? {
            if !name_char(b) {
                break;
            }
            if s.len() >= self.limits.max_name {
                return self.err("name too long");
            }
            s.push(b as char);
            self.bump();
        }
        Ok(s)
    }

    /// One byte of data or an attribute value, validated: ASCII, no control characters other than tab,
    /// line feed and carriage return.
    fn checked(&self, b: u8) -> Res<u8> {
        if b >= 0x80 {
            return self.err("non-ASCII byte");
        }
        if b < 0x20 && !is_ws(b) {
            return self.err("control character");
        }
        Ok(b)
    }

    /// After `&`: `amp;` `lt;` `gt;` `quot;` `apos;` `#N;` `#xH;`.
    fn entity(&mut self) -> Res<char> {
        let mut name = String::new();
        loop {
            match self.next()? {
                Some(b';') => break,
                Some(b) if name.len() < 10 && (b.is_ascii_alphanumeric() || b == b'#') => name.push(b as char),
                Some(_) => return self.err("malformed entity reference"),
                None => return self.err("unexpected end of document"),
            }
        }
        match name.as_str() {
            "amp" => return Ok('&'),
            "lt" => return Ok('<'),
            "gt" => return Ok('>'),
            "quot" => return Ok('"'),
            "apos" => return Ok('\''),
            _ => {}
        }
        let Some(num) = name.strip_prefix('#') else {
            return self.err("undefined entity");
        };
        let (digits, radix) = match num.strip_prefix('x') {
            Some(h) => (h, 16),
            None => (num, 10),
        };
        if digits.is_empty() || !digits.bytes().all(|b| (b as char).is_digit(radix)) {
            return self.err("malformed character reference");
        }
        let Ok(code) = u32::from_str_radix(digits, radix) else {
            return self.err("invalid character reference");
        };
        match xml_char(code) {
            Some(c) => Ok(c),
            None => self.err("invalid character reference"),
        }
    }

    /// Line-end normalisation for one input byte of data: the byte to use, or `None` to drop it.
    fn eol(&mut self, b: u8) -> Option<u8> {
        if b == b'\r' {
            self.skip_lf = true;
            return Some(b'\n');
        }
        if b == b'\n' && self.skip_lf {
            self.skip_lf = false;
            return None;
        }
        self.skip_lf = false;
        Some(b)
    }

    /// `<?...?>` after the `<?`: the target and anything up to `?>`. A target `xml` is only the XML
    /// declaration, which `at_start` allows.
    fn pi(&mut self, at_start: bool) -> Res<()> {
        let target = self.name()?;
        if target.eq_ignore_ascii_case("xml") {
            if !(at_start && target == "xml") {
                return self.err("XML declaration not at the start of the document");
            }
            return self.xml_decl();
        }
        match self.peek()? {
            Some(b) if is_ws(b) => {}
            Some(b'?') => {}
            Some(_) => return self.err("malformed processing instruction"),
            None => return self.err("unexpected end of document"),
        }
        let mut prev = 0u8;
        loop {
            let Some(b) = self.next()? else {
                return self.err("unexpected end of document");
            };
            self.checked(b)?;
            if prev == b'?' && b == b'>' {
                return Ok(());
            }
            prev = b;
        }
    }

    /// The XML declaration after `<?xml`: `version`, then optional `encoding` and `standalone`. The
    /// encoding is ignored, as with expat's explicit US-ASCII.
    fn xml_decl(&mut self) -> Res<()> {
        let mut seen = 0;
        loop {
            let ws = self.skip_ws()?;
            match self.peek()? {
                Some(b'?') => {
                    self.bump();
                    self.expect(b'>', "malformed XML declaration")?;
                    break;
                }
                Some(_) if ws => {}
                Some(_) => return self.err("malformed XML declaration"),
                None => return self.err("unexpected end of document"),
            }
            let n = self.name()?;
            self.skip_ws()?;
            self.expect(b'=', "malformed XML declaration")?;
            self.skip_ws()?;
            let q = match self.next()? {
                Some(q @ (b'"' | b'\'')) => q,
                _ => return self.err("malformed XML declaration"),
            };
            let mut v = String::new();
            loop {
                match self.next()? {
                    Some(b) if b == q => break,
                    Some(b) if v.len() < 64 && (b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) => {
                        v.push(b as char);
                    }
                    Some(_) => return self.err("malformed XML declaration"),
                    None => return self.err("unexpected end of document"),
                }
            }
            let ok = match (seen, n.as_str()) {
                (0, "version") => {
                    v.strip_prefix("1.").is_some_and(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_digit()))
                }
                (1, "encoding") => !v.is_empty(),
                (1 | 2, "standalone") => v == "yes" || v == "no",
                _ => false,
            };
            if !ok {
                return self.err("malformed XML declaration");
            }
            seen += 1;
        }
        if seen == 0 {
            return self.err("malformed XML declaration");
        }
        Ok(())
    }

    /// After `<!`: comments, and in content CDATA (returned as text); DOCTYPE has its own error.
    fn bang(&mut self, in_root: bool) -> Res<Option<String>> {
        match self.peek()? {
            Some(b'-') => {
                self.bump();
                self.expect(b'-', "malformed comment")?;
                let mut dashes = 0;
                loop {
                    let Some(b) = self.next()? else {
                        return self.err("unexpected end of document");
                    };
                    self.checked(b)?;
                    match b {
                        b'-' => dashes += 1,
                        b'>' if dashes == 2 => return Ok(None),
                        _ if dashes >= 2 => return self.err("\"--\" inside a comment"),
                        _ => dashes = 0,
                    }
                }
            }
            Some(b'D') => self.err("DOCTYPE not allowed"),
            Some(b'[') if in_root => {
                self.bump();
                self.expect_lit(b"CDATA[", "malformed CDATA section")?;
                let mut out = String::new();
                let mut tail = [0u8; 2];
                loop {
                    let Some(b) = self.next()? else {
                        return self.err("unexpected end of document");
                    };
                    self.checked(b)?;
                    if b == b'>' && tail == [b']', b']'] {
                        out.truncate(out.len() - 2);
                        self.skip_lf = false;
                        return Ok(Some(out));
                    }
                    if let Some(c) = self.eol(b) {
                        if out.len() >= self.limits.text_chunk * 4 {
                            return self.err("CDATA section too large");
                        }
                        out.push(c as char);
                        tail = [tail[1], c];
                    }
                }
            }
            Some(_) => self.err("unsupported markup declaration"),
            None => self.err("unexpected end of document"),
        }
    }

    fn start_tag(&mut self) -> Res<Element> {
        let name = self.name()?;
        let mut attrs: Vec<(String, String)> = Vec::new();
        loop {
            let ws = self.skip_ws()?;
            match self.next()? {
                Some(b'>') => {
                    self.stack.push(name.clone());
                    return Ok(Element { name, attrs });
                }
                Some(b'/') => {
                    self.expect(b'>', "malformed empty-element tag")?;
                    self.stack.push(name.clone());
                    self.pending_end = Some(name.clone());
                    return Ok(Element { name, attrs });
                }
                Some(b) if name_start(b) => {
                    if !ws {
                        return self.err("whitespace required between attributes");
                    }
                    self.unread();
                    if attrs.len() >= self.limits.max_attrs {
                        return self.err("too many attributes");
                    }
                    let an = self.name()?;
                    self.skip_ws()?;
                    self.expect(b'=', "attribute without a value")?;
                    self.skip_ws()?;
                    let q = match self.next()? {
                        Some(q @ (b'"' | b'\'')) => q,
                        Some(_) => return self.err("unquoted attribute value"),
                        None => return self.err("unexpected end of document"),
                    };
                    let v = self.attr_value(q)?;
                    if attrs.iter().any(|(n, _)| *n == an) {
                        return self.err("duplicate attribute");
                    }
                    attrs.push((an, v));
                }
                Some(_) => return self.err("malformed start tag"),
                None => return self.err("unexpected end of document"),
            }
        }
    }

    fn attr_value(&mut self, q: u8) -> Res<String> {
        let mut v = String::new();
        self.skip_lf = false;
        loop {
            let Some(b) = self.next()? else {
                return self.err("unexpected end of document");
            };
            if b == q {
                return Ok(v);
            }
            if v.len() >= self.limits.max_attr_value {
                return self.err("attribute value too long");
            }
            match b {
                b'<' => return self.err("'<' in attribute value"),
                b'&' => {
                    self.skip_lf = false;
                    v.push(self.entity()?);
                }
                _ => {
                    let b = self.checked(b)?;
                    // Attribute-value normalisation: a literal tab or line end is one space.
                    match self.eol(b) {
                        Some(b'\n' | b'\t') => v.push(' '),
                        Some(c) => v.push(c as char),
                        None => {}
                    }
                }
            }
        }
    }

    fn end_tag(&mut self) -> Res<String> {
        let name = self.name()?;
        self.skip_ws()?;
        self.expect(b'>', "malformed end tag")?;
        match self.stack.pop() {
            Some(open) if open == name => Ok(name),
            _ => self.err("mismatched end tag"),
        }
    }

    fn after_start(&mut self, el: Element) -> Res<Event> {
        if self.stack.len() > self.limits.max_depth {
            return self.err("elements nested too deeply");
        }
        Ok(Event::Start(el))
    }

    /// The next event. After [`Event::Eof`] it keeps returning `Eof`.
    pub fn next_event(&mut self) -> Res<Event> {
        if let Some(n) = self.pending_end.take() {
            self.stack.pop();
            if self.stack.is_empty() {
                self.root_done = true;
            }
            return Ok(Event::End(n));
        }
        if self.done {
            return Ok(Event::Eof);
        }
        loop {
            if self.stack.is_empty() {
                // Prolog or epilog: whitespace, comments, PIs, and (before the root) the root start tag.
                self.skip_ws()?;
                match self.next()? {
                    None => {
                        if !self.root_done {
                            return self.err("unexpected end of document");
                        }
                        self.done = true;
                        return Ok(Event::Eof);
                    }
                    Some(b'<') => {
                        let first = self.offset() == 1;
                        match self.next()? {
                            Some(b'?') => self.pi(first)?,
                            Some(b'!') => {
                                self.bang(false)?;
                            }
                            Some(b) if name_start(b) && !self.root_done => {
                                self.unread();
                                let el = self.start_tag()?;
                                return self.after_start(el);
                            }
                            Some(b) if name_start(b) => return self.err("more than one root element"),
                            Some(b'/') => return self.err("mismatched end tag"),
                            Some(_) => return self.err("malformed markup"),
                            None => return self.err("unexpected end of document"),
                        }
                    }
                    Some(b) => {
                        self.checked(b)?;
                        return self.err("text outside the root element");
                    }
                }
                continue;
            }
            // Content.
            let mut text = String::new();
            let mut tail = [0u8; 2];
            loop {
                if text.len() >= self.limits.text_chunk {
                    return Ok(Event::Text(text));
                }
                let Some(b) = self.peek()? else {
                    return self.err("unexpected end of document");
                };
                match b {
                    b'<' => {
                        if !text.is_empty() {
                            return Ok(Event::Text(text));
                        }
                        self.bump();
                        self.skip_lf = false;
                        let Some(c) = self.next()? else {
                            return self.err("unexpected end of document");
                        };
                        match c {
                            b'/' => {
                                let n = self.end_tag()?;
                                if self.stack.is_empty() {
                                    self.root_done = true;
                                }
                                return Ok(Event::End(n));
                            }
                            b'?' => self.pi(false)?,
                            b'!' => {
                                if let Some(t) = self.bang(true)? {
                                    if !t.is_empty() {
                                        return Ok(Event::Text(t));
                                    }
                                }
                            }
                            c if name_start(c) => {
                                self.unread();
                                let el = self.start_tag()?;
                                return self.after_start(el);
                            }
                            _ => return self.err("malformed markup"),
                        }
                        // A comment or processing instruction: go on collecting text after it.
                    }
                    b'&' => {
                        self.bump();
                        self.skip_lf = false;
                        text.push(self.entity()?);
                        tail = [0, 0];
                    }
                    _ => {
                        self.bump();
                        let b = self.checked(b)?;
                        if let Some(c) = self.eol(b) {
                            if c == b'>' && tail == [b']', b']'] {
                                return self.err("\"]]>\" in character data");
                            }
                            tail = [tail[1], c];
                            text.push(c as char);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
