use super::*;

fn events(doc: &[u8]) -> Result<Vec<Event>, XmlError> {
    events_with(doc, XmlLimits::default())
}

fn events_with(doc: &[u8], limits: XmlLimits) -> Result<Vec<Event>, XmlError> {
    let mut r = Reader::new(doc, limits);
    let mut out = Vec::new();
    loop {
        let e = r.next_event()?;
        let eof = e == Event::Eof;
        // merge adjacent text pieces so assertions do not depend on chunking
        match (out.last_mut(), e) {
            (Some(Event::Text(a)), Event::Text(b)) => a.push_str(&b),
            (_, e) => out.push(e),
        }
        if eof {
            return Ok(out);
        }
    }
}

fn reason(doc: &[u8]) -> &'static str {
    events(doc).expect_err("document must be refused").reason
}

fn start(name: &str, attrs: &[(&str, &str)]) -> Event {
    Event::Start(Element {
        name: name.into(),
        attrs: attrs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(),
    })
}

#[test]
fn plain_document() {
    let ev = events(b"<?xml version=\"1.0\" encoding=\"US-ASCII\"?>\n<a x=\"1\" y='2'>\n <b/>text</a>\n").unwrap();
    assert_eq!(
        ev,
        vec![
            start("a", &[("x", "1"), ("y", "2")]),
            Event::Text("\n ".into()),
            start("b", &[]),
            Event::End("b".into()),
            Event::Text("text".into()),
            Event::End("a".into()),
            Event::Eof
        ]
    );
}

#[test]
fn predefined_entities_and_char_refs() {
    let ev = events(b"<a v=\"&lt;&amp;&gt;&quot;&apos;&#65;&#x42;\">&lt;&#10;&#x41;</a>").unwrap();
    assert_eq!(ev[0], start("a", &[("v", "<&>\"'AB")]));
    assert_eq!(ev[1], Event::Text("<\nA".into()));
}

#[test]
fn doctype_refused() {
    assert_eq!(reason(b"<!DOCTYPE a><a/>"), "DOCTYPE not allowed");
    assert_eq!(reason(b"<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY x \"y\">]><a>&x;</a>"), "DOCTYPE not allowed");
    assert_eq!(reason(b"<a><!DOCTYPE a></a>"), "DOCTYPE not allowed");
}

#[test]
fn undefined_and_custom_entities_refused() {
    assert_eq!(reason(b"<a>&x;</a>"), "undefined entity");
    assert_eq!(reason(b"<a v=\"&nbsp;\"/>"), "undefined entity");
    assert_eq!(reason(b"<a>&amp</a>"), "malformed entity reference");
    assert_eq!(reason(b"<a>&#0;</a>"), "invalid character reference");
    assert_eq!(reason(b"<a>&#xD800;</a>"), "invalid character reference");
    assert_eq!(reason(b"<a>&#;</a>"), "malformed character reference");
    assert_eq!(reason(b"<a>&#1114112;</a>"), "invalid character reference");
}

#[test]
fn schema_free_well_formedness() {
    assert_eq!(reason(b"<a></b>"), "mismatched end tag");
    assert_eq!(reason(b"<a><b></a></b>"), "mismatched end tag");
    assert_eq!(reason(b"<a x=\"1\" x=\"2\"/>"), "duplicate attribute");
    assert_eq!(reason(b"<a x=\"1\"y=\"2\"/>"), "whitespace required between attributes");
    assert_eq!(reason(b"<a x=1/>"), "unquoted attribute value");
    assert_eq!(reason(b"<a x/>"), "attribute without a value");
    assert_eq!(reason(b"<a x=\"<\"/>"), "'<' in attribute value");
    assert_eq!(reason(b"<a/><b/>"), "more than one root element");
    assert_eq!(reason(b"<a/>junk"), "text outside the root element");
    assert_eq!(reason(b"junk<a/>"), "text outside the root element");
    assert_eq!(reason(b"<a>"), "unexpected end of document");
    assert_eq!(reason(b""), "unexpected end of document");
    assert_eq!(reason(b"<a>]]></a>"), "\"]]>\" in character data");
    assert_eq!(reason(b"<a x=\"1\""), "unexpected end of document");
    assert_eq!(reason(b" <?xml version=\"1.0\"?><a/>"), "XML declaration not at the start of the document");
    assert_eq!(reason(b"<?xml version=\"2.0\"?><a/>"), "malformed XML declaration");
    assert_eq!(reason(b"<?xml?><a/>"), "malformed XML declaration");
    assert_eq!(reason(b"<a/><?xml version=\"1.0\"?>"), "XML declaration not at the start of the document");
}

#[test]
fn ascii_only_and_no_control_characters() {
    assert_eq!(reason("<a>é</a>".as_bytes()), "non-ASCII byte");
    assert_eq!(reason(b"\xEF\xBB\xBF<a/>"), "non-ASCII byte");
    assert_eq!(reason(b"<a>\x01</a>"), "control character");
    assert_eq!(reason(b"<a x=\"\x00\"/>"), "control character");
    assert_eq!(reason(b"<a x=\"\x80\"/>"), "non-ASCII byte");
}

#[test]
fn comments_pis_cdata() {
    let ev = events(b"<!-- c --><a><!-- x -->t<?pi data?>u<![CDATA[<&]]>v</a><!-- end -->").unwrap();
    assert_eq!(ev[1], Event::Text("tu<&v".into()));
    assert_eq!(reason(b"<a><!-- a -- b --></a>"), "\"--\" inside a comment");
    assert_eq!(reason(b"<a><!-- a ---></a>"), "\"--\" inside a comment");
    assert_eq!(reason(b"<a><!ELEMENT a></a>"), "unsupported markup declaration");
    assert_eq!(reason(b"<![CDATA[x]]><a/>"), "unsupported markup declaration");
}

#[test]
fn line_ends_are_normalised() {
    let ev = events(b"<a v=\"1\r\n2\t3\">x\r\ny\rz</a>").unwrap();
    assert_eq!(ev[0], start("a", &[("v", "1 2 3")]));
    assert_eq!(ev[1], Event::Text("x\ny\nz".into()));
}

#[test]
fn bounds() {
    let l = XmlLimits { max_depth: 2, ..XmlLimits::default() };
    assert!(events_with(b"<a><b/></a>", l).is_ok());
    assert_eq!(events_with(b"<a><b><c/></b></a>", l).unwrap_err().reason, "elements nested too deeply");
    let l = XmlLimits { max_attrs: 2, ..XmlLimits::default() };
    assert_eq!(events_with(b"<a x=\"1\" y=\"2\" z=\"3\"/>", l).unwrap_err().reason, "too many attributes");
    let l = XmlLimits { max_attr_value: 4, ..XmlLimits::default() };
    assert_eq!(events_with(b"<a x=\"12345\"/>", l).unwrap_err().reason, "attribute value too long");
    let l = XmlLimits { max_name: 3, ..XmlLimits::default() };
    assert_eq!(events_with(b"<abcd/>", l).unwrap_err().reason, "name too long");
}

#[test]
fn text_is_delivered_in_pieces() {
    let l = XmlLimits { text_chunk: 8, ..XmlLimits::default() };
    let doc = format!("<a>{}</a>", "x".repeat(100));
    let mut r = Reader::new(doc.as_bytes(), l);
    let mut pieces = 0;
    loop {
        match r.next_event().unwrap() {
            Event::Text(t) => {
                assert!(t.len() <= 8);
                pieces += 1;
            }
            Event::Eof => break,
            _ => {}
        }
    }
    assert!(pieces >= 12);
}

/// A reader that hands out one byte at a time exercises every refill path.
struct OneByte<'a>(&'a [u8]);

impl Read for OneByte<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.0.is_empty() {
            return Ok(0);
        }
        buf[0] = self.0[0];
        self.0 = &self.0[1..];
        Ok(1)
    }
}

#[test]
fn byte_at_a_time_matches_whole_buffer() {
    let doc: &[u8] = b"<?xml version=\"1.0\"?><!-- c --><a x=\"&amp;\">t&#65;<![CDATA[z]]><b y='1'/>\r\n</a>\n";
    let whole = events(doc).unwrap();
    let mut r = Reader::new(OneByte(doc), XmlLimits::default());
    let mut got = Vec::new();
    loop {
        let e = r.next_event().unwrap();
        let eof = e == Event::Eof;
        match (got.last_mut(), e) {
            (Some(Event::Text(a)), Event::Text(b)) => a.push_str(&b),
            (_, e) => got.push(e),
        }
        if eof {
            break;
        }
    }
    assert_eq!(whole, got);
}

#[test]
fn reader_errors_are_passed_on() {
    struct Bad;
    impl Read for Bad {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("boom"))
        }
    }
    let e = Reader::new(Bad, XmlLimits::default()).next_event().unwrap_err();
    assert_eq!(e.reason, "read error");
    assert_eq!(e.io.unwrap().to_string(), "boom");
}
