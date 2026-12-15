//! BGP-4 message codec (RFC 4271), receive side, with MP-BGP IPv4/IPv6 unicast (RFC 4760), 4-byte AS
//! numbers (RFC 6793) and revised UPDATE error handling (RFC 7606).
//!
//! The parsing is a port of OpenBGPD 9.3 (portable): the message header checks of `parse_header`, OPEN
//! parsing of `parse_open` and `parse_capabilities` (session_bgp.c), the UPDATE parsing of
//! `rde_update_dispatch`, `rde_attr_parse`, `rde_attr_missing`, `rde_get_mp_nexthop` and
//! `rde_as4byte_fixup` (rde.c), `aspath_merge` / `aspath_domerge` (rde_attr.c) and `aspath_verify`,
//! `nlri_get_prefix` and `nlri_get_prefix6` (util.c). Where OpenBGPD resets the session for an error that
//! RFC 7606 section 7 assigns "treat-as-withdraw" or "attribute discard", this follows RFC 7606; each such
//! place says so.
//!
//! Errors come back in three strengths (RFC 7606 section 2):
//! - session reset: [`decode`] returns a [`WireError`] carrying the NOTIFICATION to send;
//! - treat-as-withdraw: the [`Update`] has `treat_as_withdraw` set, and every prefix in `announced` must
//!   be handled as withdrawn;
//! - attribute discard: the attribute is dropped and listed in [`Update::discarded`]; the update stands.
//!
//! The codec logs nothing: it has no session to name. The caller logs and counts all three, and the
//! capabilities [`Open::ignored`] lists. Decoding never panics, whatever the input.
use irrd_core::Prefix;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const HEADER_LEN: usize = 19;
/// RFC 4271 maximum message size; extended messages (RFC 8654) are not negotiated.
pub const MAX_MSG_LEN: usize = 4096;
/// RFC 6793: the 2-byte stand-in for a 4-byte AS.
pub const AS_TRANS: u32 = 23456;
/// Longest AS path accepted, counted in AS numbers (each member of an AS_SET counts); a longer path is
/// treated as withdraw. OpenBGPD's `MAX_ASPATH_COUNT` is 750; this receiver's limit is 255.
pub const MAX_AS_PATH_LEN: usize = 255;
/// The treat-as-withdraw reason of an AS_PATH longer than [`MAX_AS_PATH_LEN`]; the RIB counts it apart.
pub const PATH_TOO_LONG: &str = "AS_PATH longer than 255 ASes";

const MSG_OPEN: u8 = 1;
const MSG_UPDATE: u8 = 2;
const MSG_NOTIFICATION: u8 = 3;
const MSG_KEEPALIVE: u8 = 4;

/// NOTIFICATION error codes (RFC 4271 section 4.5).
pub const ERR_HEADER: u8 = 1;
pub const ERR_OPEN: u8 = 2;
pub const ERR_UPDATE: u8 = 3;
pub const ERR_HOLD: u8 = 4;
pub const ERR_FSM: u8 = 5;
pub const ERR_CEASE: u8 = 6;

// Message Header Error subcodes.
const HDR_SYNC: u8 = 1;
const HDR_LEN: u8 = 2;
const HDR_TYPE: u8 = 3;
// OPEN Message Error subcodes.
const OPEN_UNSPECIFIC: u8 = 0;
const OPEN_VERSION: u8 = 1;
pub const OPEN_AS: u8 = 2;
const OPEN_BGPID: u8 = 3;
const OPEN_OPT: u8 = 4;
const OPEN_HOLDTIME: u8 = 6;
// UPDATE Message Error subcodes.
const UPD_ATTRLIST: u8 = 1;
const UPD_UNKNOWN_WK: u8 = 2;
const UPD_MISSING_WK: u8 = 3;
const UPD_ATTRFLAGS: u8 = 4;
const UPD_ATTRLEN: u8 = 5;
const UPD_ORIGIN: u8 = 6;
const UPD_NEXTHOP: u8 = 8;
const UPD_OPTATTR: u8 = 9;
const UPD_NETWORK: u8 = 10;
const UPD_ASPATH: u8 = 11;

// Path attribute flags (rde.h).
const ATTR_EXTLEN: u8 = 0x10;
const ATTR_PARTIAL: u8 = 0x20;
const ATTR_TRANSITIVE: u8 = 0x40;
const ATTR_OPTIONAL: u8 = 0x80;
const ATTR_DEFMASK: u8 = 0x0f | ATTR_EXTLEN;
const ATTR_WELL_KNOWN: u8 = ATTR_TRANSITIVE;

// Path attribute type codes.
const ATTR_UNDEF: u8 = 0;
const ATTR_ORIGIN: u8 = 1;
const ATTR_ASPATH: u8 = 2;
const ATTR_NEXTHOP: u8 = 3;
const ATTR_MED: u8 = 4;
const ATTR_LOCALPREF: u8 = 5;
const ATTR_ATOMIC_AGGREGATE: u8 = 6;
const ATTR_AGGREGATOR: u8 = 7;
const ATTR_COMMUNITIES: u8 = 8;
const ATTR_ORIGINATOR_ID: u8 = 9;
const ATTR_CLUSTER_LIST: u8 = 10;
const ATTR_MP_REACH_NLRI: u8 = 14;
const ATTR_MP_UNREACH_NLRI: u8 = 15;
const ATTR_EXT_COMMUNITIES: u8 = 16;
const ATTR_AS4_PATH: u8 = 17;
const ATTR_AS4_AGGREGATOR: u8 = 18;
const ATTR_LARGE_COMMUNITIES: u8 = 32;
const ATTR_OTC: u8 = 35;

// AS_PATH segment types.
const AS_SET: u8 = 1;
const AS_SEQUENCE: u8 = 2;
const AS_CONFED_SEQUENCE: u8 = 3;
const AS_CONFED_SET: u8 = 4;

const AFI_IPV4: u16 = 1;
const AFI_IPV6: u16 = 2;
const SAFI_UNICAST: u8 = 1;

const OPT_PARAM_CAPABILITIES: u8 = 2;
/// RFC 9072 extended optional parameters length.
const OPT_PARAM_EXT_LEN: u8 = 255;
const CAPA_MP: u8 = 1;
const CAPA_AS4BYTE: u8 = 65;

/// A protocol error that ends the session: the NOTIFICATION to send (`code`, `subcode`, `data`) and why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{reason} (NOTIFICATION {code}/{subcode})")]
pub struct WireError {
    pub code: u8,
    pub subcode: u8,
    pub data: Vec<u8>,
    pub reason: &'static str,
}

impl WireError {
    fn new(code: u8, subcode: u8, reason: &'static str) -> Self {
        WireError { code, subcode, data: Vec::new(), reason }
    }

    fn with(code: u8, subcode: u8, data: &[u8], reason: &'static str) -> Self {
        WireError { code, subcode, data: data.to_vec(), reason }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Open(Open),
    Update(Update),
    Notification { code: u8, subcode: u8, data: Vec<u8> },
    Keepalive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Open {
    pub version: u8,
    /// The 4-byte AS capability's AS if present, else My AS.
    pub asn: u32,
    pub hold_time: u16,
    pub router_id: u32,
    /// (AFI, SAFI) of each Multiprotocol Extensions capability, as sent (unknown pairs included).
    pub mp: Vec<(u16, u8)>,
    /// The peer sent a valid 4-byte AS capability.
    pub four_byte: bool,
    /// Malformed capabilities that were ignored (session_bgp.c `parse_capabilities` logs and skips them).
    pub ignored: Vec<&'static str>,
}

/// What a session negotiated, as far as decoding its UPDATEs goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Negotiated {
    /// Both sides sent the 4-byte AS capability: AS numbers in UPDATEs are 4 octets. (This receiver always
    /// sends it.)
    pub four_byte: bool,
    pub ipv4: bool,
    pub ipv6: bool,
}

impl Negotiated {
    /// The session's capabilities given the peer's OPEN and this receiver's (IPv4 and IPv6 unicast, 4-byte
    /// AS): a family is negotiated when both announced it; with none in common IPv4 unicast is assumed (RFC
    /// 4760 section 8; session.c `capa_neg_calc`).
    pub fn from_open(peer: &Open) -> Negotiated {
        let ipv4 = peer.mp.contains(&(AFI_IPV4, SAFI_UNICAST));
        let ipv6 = peer.mp.contains(&(AFI_IPV6, SAFI_UNICAST));
        Negotiated { four_byte: peer.four_byte, ipv4: ipv4 || !ipv6, ipv6 }
    }
}

/// An attribute dropped under RFC 7606 "attribute discard" (or RFC 6793 section 6); the update stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Discard {
    /// The attribute type code.
    pub attribute: u8,
    pub reason: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Update {
    /// Withdrawn Routes, then MP_UNREACH_NLRI.
    pub withdrawn: Vec<Prefix>,
    /// NLRI, then MP_REACH_NLRI. With `treat_as_withdraw` set these are withdrawn, not announced.
    pub announced: Vec<Prefix>,
    /// AS_PATH (merged with AS4_PATH on a 2-byte session); `None` when absent or malformed.
    pub path: Option<AsPath>,
    /// COMMUNITIES (RFC 1997), each `high << 16 | low`, in the order received.
    pub communities: Vec<u32>,
    /// Set when RFC 7606 says "treat-as-withdraw": the reason (the first error found).
    pub treat_as_withdraw: Option<&'static str>,
    /// Attributes discarded, in the order met.
    pub discarded: Vec<Discard>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct AsPath(pub Vec<Segment>);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Segment {
    Seq(Vec<u32>),
    Set(Vec<u32>),
}

impl Segment {
    fn ases(&self) -> &[u32] {
        match self {
            Segment::Seq(a) | Segment::Set(a) => a,
        }
    }

    fn is_set(&self) -> bool {
        matches!(self, Segment::Set(_))
    }
}

impl AsPath {
    /// The origin AS: the last AS of a trailing AS_SEQUENCE; `None` if the path ends in an AS_SET or is
    /// empty (rde_attr.c `aspath_extract_origin`, whose empty-path case means the local AS, which a
    /// receiver of external routes has no use for).
    pub fn origin(&self) -> Option<u32> {
        match self.0.last()? {
            Segment::Seq(a) => a.last().copied(),
            Segment::Set(_) => None,
        }
    }
}

/// As BIRD prints `BGP.as_path`: the ASes separated by spaces, an AS_SET in braces. The RIB dump uses it, to
/// compare a real table with a collector's `birdc show route all`.
impl std::fmt::Display for AsPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut first = true;
        for s in &self.0 {
            let (ases, set) = match s {
                Segment::Seq(a) => (a, false),
                Segment::Set(a) => (a, true),
            };
            if !first {
                f.write_str(" ")?;
            }
            first = false;
            if set {
                f.write_str("{")?;
            }
            for (i, a) in ases.iter().enumerate() {
                if i > 0 {
                    f.write_str(" ")?;
                }
                write!(f, "{a}")?;
            }
            if set {
                f.write_str("}")?;
            }
        }
        Ok(())
    }
}

/// A bounds-checked reader: every read returns `None` instead of running past the end.
struct Cur<'a>(&'a [u8]);

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The length of the message whose header this is, after the header checks of session_bgp.c
/// `parse_header`. ROUTE-REFRESH (type 5) is not supported and counts as an unknown type.
pub fn frame_len(header: &[u8; HEADER_LEN]) -> Result<usize, WireError> {
    let (marker, rest) = header.split_at(16);
    if marker.iter().any(|&b| b != 0xff) {
        return Err(WireError::new(ERR_HEADER, HDR_SYNC, "message header marker is not all ones"));
    }
    let len_field = [rest[0], rest[1]];
    let len = usize::from(u16::from_be_bytes(len_field));
    let ty = rest[2];
    let bad_len = |reason| Err(WireError::with(ERR_HEADER, HDR_LEN, &len_field, reason));
    if !(HEADER_LEN..=MAX_MSG_LEN).contains(&len) {
        return bad_len("message length out of range");
    }
    match ty {
        MSG_OPEN if len < HEADER_LEN + 10 => bad_len("OPEN shorter than 29 octets"),
        MSG_UPDATE if len < HEADER_LEN + 4 => bad_len("UPDATE shorter than 23 octets"),
        MSG_NOTIFICATION if len < HEADER_LEN + 2 => bad_len("NOTIFICATION shorter than 21 octets"),
        MSG_KEEPALIVE if len != HEADER_LEN => bad_len("KEEPALIVE longer than 19 octets"),
        MSG_OPEN | MSG_UPDATE | MSG_NOTIFICATION | MSG_KEEPALIVE => Ok(len),
        _ => Err(WireError::with(ERR_HEADER, HDR_TYPE, &[ty], "unknown message type")),
    }
}

/// Decode one whole message (`buf` starts with the 19-octet header and holds exactly the message), taking
/// UPDATEs of both families. `four_byte`: AS numbers in UPDATEs are 4 octets.
pub fn decode(buf: &[u8], four_byte: bool) -> Result<Message, WireError> {
    decode_negotiated(buf, Negotiated { four_byte, ipv4: true, ipv6: true })
}

/// [`decode`] for a session: an UPDATE with a prefix of a family the session did not negotiate resets it.
pub fn decode_negotiated(buf: &[u8], n: Negotiated) -> Result<Message, WireError> {
    let Some((header, body)) = buf.split_first_chunk::<HEADER_LEN>() else {
        return Err(WireError::new(ERR_HEADER, HDR_LEN, "message shorter than its header"));
    };
    if frame_len(header)? != buf.len() {
        return Err(WireError::with(ERR_HEADER, HDR_LEN, &header[16..18], "message size differs from its header"));
    }
    match header[18] {
        MSG_OPEN => decode_open(body).map(Message::Open),
        MSG_UPDATE => decode_update(body, n).map(Message::Update),
        MSG_NOTIFICATION => {
            let mut c = Cur(body);
            match (c.u8(), c.u8()) {
                (Some(code), Some(subcode)) => Ok(Message::Notification { code, subcode, data: c.rest().to_vec() }),
                _ => Err(WireError::new(ERR_HEADER, HDR_LEN, "NOTIFICATION shorter than 21 octets")),
            }
        }
        _ => Ok(Message::Keepalive),
    }
}

/// session_bgp.c `parse_open`: the checks that need no session configuration (the peer's AS against the
/// configured one is the session's to check). Hold times 1 and 2 are refused (RFC 4271 section 6.2;
/// OpenBGPD's default `min_holdtime` is 3).
fn decode_open(body: &[u8]) -> Result<Open, WireError> {
    let bad_len = || WireError::new(ERR_OPEN, OPEN_UNSPECIFIC, "corrupt OPEN: length mismatch");
    let mut c = Cur(body);
    let (Some(version), Some(my_as), Some(hold_time), Some(router_id), Some(optparamlen)) =
        (c.u8(), c.u16(), c.u16(), c.u32(), c.u8())
    else {
        return Err(bad_len());
    };
    if version != 4 {
        // RFC 4271 6.2: the data is the largest version supported, in 2 octets.
        return Err(WireError::with(ERR_OPEN, OPEN_VERSION, &[0, 4], "peer wants an unsupported BGP version"));
    }
    if my_as == 0 {
        return Err(WireError::new(ERR_OPEN, OPEN_AS, "peer requests unacceptable AS 0"));
    }
    if hold_time == 1 || hold_time == 2 {
        return Err(WireError::new(ERR_OPEN, OPEN_HOLDTIME, "peer requests unacceptable hold time"));
    }
    if router_id == 0 {
        return Err(WireError::new(ERR_OPEN, OPEN_BGPID, "peer BGP identifier 0 unacceptable"));
    }
    let mut open = Open { version, asn: u32::from(my_as), hold_time, router_id, mp: Vec::new(), four_byte: false, ignored: Vec::new() };
    if optparamlen != 0 {
        // RFC 9072: a first octet of 255 announces 2-octet lengths.
        let ext = c.0.first() == Some(&OPT_PARAM_EXT_LEN);
        let params_len = if ext {
            c.u8();
            usize::from(c.u16().ok_or_else(bad_len)?)
        } else {
            usize::from(optparamlen)
        };
        let mut params = Cur(c.take(params_len).ok_or_else(bad_len)?);
        while !params.is_empty() {
            let op_type = params.u8().ok_or_else(bad_len)?;
            let op_len = if ext { params.u16() } else { params.u8().map(u16::from) }.ok_or_else(bad_len)?;
            let op = params.take(usize::from(op_len)).ok_or_else(bad_len)?;
            if op_type != OPT_PARAM_CAPABILITIES {
                return Err(WireError::new(ERR_OPEN, OPEN_OPT, "OPEN has an unsupported optional parameter"));
            }
            parse_capabilities(op, &mut open)?;
        }
    }
    if !c.is_empty() {
        return Err(bad_len());
    }
    Ok(open)
}

/// session_bgp.c `parse_capabilities`, for the capabilities this receiver uses (Multiprotocol Extensions
/// and 4-byte AS); others are skipped. A malformed MP or AS4 capability is ignored, as there, and listed in
/// `ignored`.
fn parse_capabilities(buf: &[u8], open: &mut Open) -> Result<(), WireError> {
    let mut c = Cur(buf);
    while !c.is_empty() {
        let (Some(code), Some(len)) = (c.u8(), c.u8()) else {
            return Err(WireError::new(ERR_OPEN, OPEN_UNSPECIFIC, "bad capabilities: header too short"));
        };
        let Some(data) = c.take(usize::from(len)) else {
            return Err(WireError::new(ERR_OPEN, OPEN_UNSPECIFIC, "bad capabilities: length overruns the parameter"));
        };
        match code {
            CAPA_MP => {
                let mut d = Cur(data);
                match (len, d.u16(), d.u8(), d.u8()) {
                    (4, Some(afi), Some(_), Some(safi)) => {
                        if !open.mp.contains(&(afi, safi)) {
                            open.mp.push((afi, safi));
                        }
                    }
                    _ => open.ignored.push("bad multiprotocol capability"),
                }
            }
            CAPA_AS4BYTE => match Cur(data).u32() {
                Some(0) if len == 4 => return Err(WireError::new(ERR_OPEN, OPEN_AS, "peer requests unacceptable AS 0")),
                Some(asn) if len == 4 => {
                    open.asn = asn;
                    open.four_byte = true;
                }
                _ => {
                    open.ignored.push("bad 4-byte AS capability");
                    open.four_byte = false;
                }
            },
            _ => {}
        }
    }
    Ok(())
}

/// The OPEN this receiver sends (session_bgp.c `session_open`): capabilities MP IPv4 unicast, MP IPv6
/// unicast and 4-byte AS in one Capabilities parameter; My AS is `AS_TRANS` when `asn` needs 4 bytes.
pub fn encode_open(asn: u32, hold: u16, router_id: u32) -> Vec<u8> {
    let mut caps = Vec::with_capacity(18);
    for afi in [AFI_IPV4, AFI_IPV6] {
        caps.extend_from_slice(&[CAPA_MP, 4]);
        caps.extend_from_slice(&afi.to_be_bytes());
        caps.extend_from_slice(&[0, SAFI_UNICAST]);
    }
    caps.extend_from_slice(&[CAPA_AS4BYTE, 4]);
    caps.extend_from_slice(&asn.to_be_bytes());
    let my_as = u16::try_from(asn).unwrap_or(AS_TRANS as u16);
    let mut body = vec![4];
    body.extend_from_slice(&my_as.to_be_bytes());
    body.extend_from_slice(&hold.to_be_bytes());
    body.extend_from_slice(&router_id.to_be_bytes());
    // 20 octets: the parameter header and 18 octets of capabilities.
    body.extend_from_slice(&[caps.len() as u8 + 2, OPT_PARAM_CAPABILITIES, caps.len() as u8]);
    body.extend_from_slice(&caps);
    message(MSG_OPEN, &body)
}

pub fn encode_keepalive() -> Vec<u8> {
    message(MSG_KEEPALIVE, &[])
}

/// A NOTIFICATION; `data` is cut to what fits in a 4096-octet message.
pub fn encode_notification(code: u8, subcode: u8, data: &[u8]) -> Vec<u8> {
    let data = &data[..data.len().min(MAX_MSG_LEN - HEADER_LEN - 2)];
    let mut body = vec![code, subcode];
    body.extend_from_slice(data);
    message(MSG_NOTIFICATION, &body)
}

fn message(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(HEADER_LEN + body.len());
    m.extend_from_slice(&[0xff; 16]);
    // Callers keep bodies within MAX_MSG_LEN.
    m.extend_from_slice(&((HEADER_LEN + body.len()) as u16).to_be_bytes());
    m.push(ty);
    m.extend_from_slice(body);
    m
}

/// A treat-as-withdraw error: the reason, and the UPDATE error subcode and data that become a
/// NOTIFICATION if RFC 7606 section 5.2 escalates it to a session reset.
struct Withdraw {
    reason: &'static str,
    subcode: u8,
    data: Vec<u8>,
}

/// What `rde_attr_parse` collects from the path attributes.
#[derive(Default)]
struct Attrs<'a> {
    origin: bool,
    aspath: bool,
    nexthop: bool,
    path: Option<Vec<Segment>>,
    as4_path: Option<Vec<Segment>>,
    as4_aggregator: bool,
    aggregator_as: Option<u32>,
    discarded: Vec<Discard>,
    communities: Vec<u32>,
    reach: Option<&'a [u8]>,
    unreach: Option<&'a [u8]>,
    /// An attribute other than MP_UNREACH_NLRI was seen (RFC 7606 section 5.2).
    other: bool,
    withdraw: Option<Withdraw>,
}

impl Attrs<'_> {
    /// Record a treat-as-withdraw error; the first one is reported.
    fn withdraw(&mut self, subcode: u8, raw: &[u8], reason: &'static str) {
        if self.withdraw.is_none() {
            self.withdraw = Some(Withdraw { reason, subcode, data: raw.to_vec() });
        }
    }

    /// RFC 7606 "attribute discard": the attribute is dropped, the update stands.
    fn discard(&mut self, attribute: u8, reason: &'static str) {
        self.discarded.push(Discard { attribute, reason });
    }
}

/// rde.c `CHECK_FLAGS`: the Optional, Transitive and Partial bits are as `want`, Partial allowed if in
/// `may`.
fn flags_ok(flags: u8, want: u8, may: u8) -> bool {
    flags & !(ATTR_DEFMASK | may) == want
}

/// rde.c `rde_update_dispatch`.
fn decode_update(body: &[u8], n: Negotiated) -> Result<Update, WireError> {
    let four_byte = n.four_byte;
    let mut c = Cur(body);
    let withdrawn = c.u16().and_then(|n| c.take(usize::from(n)));
    let attrs = c.u16().and_then(|n| c.take(usize::from(n)));
    let (Some(withdrawn), Some(attrs)) = (withdrawn, attrs) else {
        return Err(WireError::new(ERR_UPDATE, UPD_ATTRLIST, "withdrawn routes or path attributes overrun the UPDATE"));
    };
    let nlri = c.rest();

    let mut a = parse_attrs(attrs, four_byte)?;

    // RFC 7606 5.2: with no reachable NLRI, the NLRI can't be known to be parsed; an attribute error
    // other than "attribute discard" resets the session.
    if nlri.is_empty() && a.reach.is_none() && a.other {
        if let Some(w) = a.withdraw.take() {
            return Err(WireError { code: ERR_UPDATE, subcode: w.subcode, data: w.data, reason: w.reason });
        }
    }

    // rde_attr_missing; RFC 7606 3(d): treat-as-withdraw. (Only external sessions: LOCAL_PREF isn't
    // required.)
    if !attrs.is_empty() || !nlri.is_empty() {
        let unreach_only = nlri.is_empty() && a.unreach.is_some() && a.reach.is_none();
        let missing = if unreach_only {
            None
        } else if !a.origin {
            Some(ATTR_ORIGIN)
        } else if !a.aspath {
            Some(ATTR_ASPATH)
        } else if !nlri.is_empty() && !a.nexthop {
            Some(ATTR_NEXTHOP)
        } else {
            None
        };
        if let Some(ty) = missing {
            a.withdraw(UPD_MISSING_WK, &[ty], "missing well-known attribute");
        }
    }

    // rde_as4byte_fixup
    if a.withdraw.is_none() && a.path.is_some() && (a.as4_path.is_some() || a.as4_aggregator) {
        if four_byte {
            if a.as4_path.is_some() {
                a.discard(ATTR_AS4_PATH, "AS4_PATH on a 4-byte AS session");
            }
            if a.as4_aggregator {
                a.discard(ATTR_AS4_AGGREGATOR, "AS4_AGGREGATOR on a 4-byte AS session");
            }
        } else if a.as4_aggregator && a.aggregator_as.is_some_and(|asn| asn != AS_TRANS) {
            // RFC 6793 4.2.3: with both AGGREGATOR and AS4_AGGREGATOR, an AGGREGATOR other than AS_TRANS
            // means AS4_AGGREGATOR and AS4_PATH are ignored. (OpenBGPD ignores AS4_PATH on such an
            // AGGREGATOR alone; the RFC merges then.)
        } else if let (Some(path), Some(as4)) = (&a.path, &a.as4_path) {
            match as4_merge(path, as4) {
                Some(merged) => a.path = Some(merged),
                None => {
                    a.path = None;
                    a.withdraw(UPD_ASPATH, &[], "AS4_PATH merge failed");
                }
            }
        }
    }

    let mut u = Update { communities: a.communities, path: a.path.map(AsPath), discarded: a.discarded, ..Update::default() };

    // rde_update_dispatch: IPv4 in the Withdrawn Routes or NLRI field needs IPv4 unicast negotiated.
    if !n.ipv4 && (!withdrawn.is_empty() || !nlri.is_empty()) {
        return Err(WireError::new(ERR_UPDATE, UPD_NETWORK, "IPv4 prefixes on a session without IPv4 unicast"));
    }
    let mut w = Cur(withdrawn);
    while !w.is_empty() {
        // RFC 7606 3(i), 5.3: checked as NLRI.
        let p = nlri_get_prefix(&mut w, false)
            .ok_or_else(|| WireError::new(ERR_UPDATE, UPD_NETWORK, "bad withdrawn prefix"))?;
        u.withdrawn.push(p);
    }

    if let Some(unreach) = a.unreach {
        let mut c = Cur(unreach);
        let bad = |reason| WireError::with(ERR_UPDATE, UPD_OPTATTR, unreach, reason);
        // A shorter attribute was refused by parse_attrs.
        match (c.u16(), c.u8()) {
            (Some(AFI_IPV6), Some(SAFI_UNICAST)) => {}
            // OpenBGPD: "bad MP withdraw for IPv4" (IPv4 is withdrawn in the Withdrawn Routes field).
            (Some(AFI_IPV4), Some(SAFI_UNICAST)) => return Err(bad("IPv4 unicast in MP_UNREACH_NLRI")),
            _ => return Err(bad("unsupported AFI/SAFI in MP_UNREACH_NLRI")),
        }
        if !n.ipv6 {
            return Err(bad("MP_UNREACH_NLRI for IPv6 unicast, which the session did not negotiate"));
        }
        while !c.is_empty() {
            u.withdrawn.push(nlri_get_prefix(&mut c, true).ok_or_else(|| bad("bad IPv6 withdrawn prefix"))?);
        }
    }

    let mut c = Cur(nlri);
    while !c.is_empty() {
        let p = nlri_get_prefix(&mut c, false);
        u.announced.push(p.ok_or_else(|| WireError::new(ERR_UPDATE, UPD_NETWORK, "bad NLRI prefix"))?);
    }

    if let Some(reach) = a.reach {
        let mut c = Cur(reach);
        let bad = |reason| WireError::with(ERR_UPDATE, UPD_OPTATTR, reach, reason);
        match (c.u16(), c.u8()) {
            (Some(AFI_IPV6), Some(SAFI_UNICAST)) => {}
            // rde_get_mp_nexthop: IPv4 in MP_REACH_NLRI only with extended next hops (RFC 8950), which this
            // receiver doesn't negotiate.
            (Some(AFI_IPV4), Some(SAFI_UNICAST)) => return Err(bad("IPv4 unicast in MP_REACH_NLRI")),
            _ => return Err(bad("unsupported AFI/SAFI in MP_REACH_NLRI")),
        }
        if !n.ipv6 {
            return Err(bad("MP_REACH_NLRI for IPv6 unicast, which the session did not negotiate"));
        }
        // rde_get_mp_nexthop: a global and an optional link-local address (RFC 2545), then the reserved
        // octet (RFC 4760). RFC 7606 7.11: a bad next hop length resets the session. OpenBGPD's refusal of
        // a link-local first address on a session without an interface scope is not ported: the next hop
        // is not used here.
        let nhlen = c.u8().ok_or_else(|| bad("MP_REACH_NLRI next hop missing"))?;
        if nhlen != 16 && nhlen != 32 {
            return Err(bad("bad IPv6 next hop length in MP_REACH_NLRI"));
        }
        c.take(usize::from(nhlen)).ok_or_else(|| bad("MP_REACH_NLRI next hop cut short"))?;
        c.u8().ok_or_else(|| bad("MP_REACH_NLRI reserved octet missing"))?;
        while !c.is_empty() {
            u.announced.push(nlri_get_prefix(&mut c, true).ok_or_else(|| bad("bad IPv6 NLRI prefix"))?);
        }
    }

    if let Some(w) = a.withdraw {
        u.treat_as_withdraw = Some(w.reason);
    }
    Ok(u)
}

/// The path attribute loop of `rde_update_dispatch` with `rde_attr_parse`. Errors are classified by RFC
/// 7606: `Err` for session reset, `Attrs::withdraw` for treat-as-withdraw, `discard` for attribute
/// discard. LOCAL_PREF, ORIGINATOR_ID and CLUSTER_LIST follow RFC 7606's external-peer rules (7.5, 7.9,
/// 7.10): a malformed one is discarded.
fn parse_attrs(attrs: &[u8], four_byte: bool) -> Result<Attrs<'_>, WireError> {
    let mut a = Attrs::default();
    let mut seen = [false; 256];
    let mut c = Cur(attrs);
    while !c.is_empty() {
        let start = attrs.len() - c.0.len();
        let flags = c.u8();
        let ty = c.u8();
        let len = match flags {
            Some(f) if f & ATTR_EXTLEN != 0 => c.u16(),
            Some(_) => c.u8().map(u16::from),
            None => None,
        };
        let (Some(flags), Some(ty), Some(len)) = (flags, ty, len) else {
            // RFC 7606 4: too few octets left for an attribute header: treat-as-withdraw; the NLRI is
            // still located by the Total Path Attribute Length. An MP attribute that can't be parsed
            // hides its NLRI (3(j)): session reset.
            if matches!(ty, Some(ATTR_MP_REACH_NLRI | ATTR_MP_UNREACH_NLRI)) {
                return Err(WireError::new(ERR_UPDATE, UPD_ATTRLIST, "MP attribute header cut short"));
            }
            a.other = true;
            a.withdraw(UPD_ATTRLIST, &[], "path attribute header cut short");
            break;
        };
        let Some(v) = c.take(usize::from(len)) else {
            // RFC 7606 4: the last attribute overruns the path attributes: as above.
            if ty == ATTR_MP_REACH_NLRI || ty == ATTR_MP_UNREACH_NLRI {
                return Err(WireError::new(ERR_UPDATE, UPD_ATTRLIST, "MP attribute overruns the path attributes"));
            }
            a.other = true;
            a.withdraw(UPD_ATTRLIST, &[], "path attribute overruns the path attributes");
            break;
        };
        let raw = &attrs[start..attrs.len() - c.0.len()];
        if ty != ATTR_MP_UNREACH_NLRI {
            a.other = true;
        }
        // RFC 7606 3(g): a repeated MP attribute resets the session; any other repeat is discarded
        // (OpenBGPD resets the session for both).
        if seen[usize::from(ty)] && ty != ATTR_MP_REACH_NLRI && ty != ATTR_MP_UNREACH_NLRI {
            a.discard(ty, "repeated attribute");
            continue;
        }
        seen[usize::from(ty)] = true;

        // RFC 7606 3(c): wrong Optional/Transitive/Partial flags are treat-as-withdraw unless the
        // attribute's rules say otherwise (OpenBGPD: session reset).
        let bad_flags = |a: &mut Attrs, want: u8, may: u8| {
            let bad = !flags_ok(flags, want, may);
            if bad {
                a.withdraw(UPD_ATTRFLAGS, raw, "bad attribute flags");
            }
            bad
        };
        match ty {
            // rde_attr_parse ignores and drops type code 0.
            ATTR_UNDEF => a.discard(ty, "type code 0"),
            ATTR_ORIGIN => {
                a.origin = true;
                if bad_flags(&mut a, ATTR_WELL_KNOWN, 0) {
                    continue;
                }
                // RFC 7606 7.1 (OpenBGPD resets the session for a bad length).
                match v {
                    [0..=2] => {}
                    [_] => a.withdraw(UPD_ORIGIN, raw, "bad ORIGIN value"),
                    _ => a.withdraw(UPD_ATTRLEN, raw, "bad ORIGIN length"),
                }
            }
            ATTR_ASPATH => {
                a.aspath = true;
                if bad_flags(&mut a, ATTR_WELL_KNOWN, 0) {
                    continue;
                }
                // RFC 7606 7.2: any malformed AS_PATH is treat-as-withdraw (OpenBGPD resets the session for
                // the errors other than AS_ERR_SOFT).
                match aspath_verify(v, four_byte) {
                    Ok(p) => a.path = Some(p),
                    Err(reason) => a.withdraw(UPD_ASPATH, raw, reason),
                }
            }
            ATTR_NEXTHOP => {
                a.nexthop = true;
                if bad_flags(&mut a, ATTR_WELL_KNOWN, 0) {
                    continue;
                }
                match v {
                    // OpenBGPD resets the session for a multicast next hop; RFC 4271 6.3 says a
                    // semantically incorrect NEXT_HOP is logged and the route ignored, without a
                    // NOTIFICATION.
                    [224..=239, _, _, _] => a.withdraw(UPD_NEXTHOP, raw, "multicast NEXT_HOP"),
                    [_, _, _, _] => {}
                    // RFC 7606 7.3
                    _ => a.withdraw(UPD_ATTRLEN, raw, "bad NEXT_HOP length"),
                }
            }
            // RFC 7606 7.4
            ATTR_MED => {
                if bad_flags(&mut a, ATTR_OPTIONAL, 0) {
                    continue;
                }
                if v.len() != 4 {
                    a.withdraw(UPD_ATTRLEN, raw, "bad MULTI_EXIT_DISC length");
                }
            }
            // RFC 7606 7.5, 7.9, 7.10: attribute discard, the external-peer rule (an internal peer's would be
            // treat-as-withdraw). Unused here, so discarding a malformed one loses nothing; OpenBGPD resets
            // the session for most of these errors.
            ATTR_LOCALPREF | ATTR_ORIGINATOR_ID | ATTR_CLUSTER_LIST => {
                let want = if ty == ATTR_LOCALPREF { ATTR_WELL_KNOWN } else { ATTR_OPTIONAL };
                let len_ok = if ty == ATTR_CLUSTER_LIST { !v.is_empty() && v.len().is_multiple_of(4) } else { v.len() == 4 };
                if !flags_ok(flags, want, 0) {
                    a.discard(ty, "bad attribute flags");
                } else if !len_ok {
                    a.discard(ty, "bad attribute length");
                }
            }
            // RFC 7606 7.6, 3(f): attribute discard.
            ATTR_ATOMIC_AGGREGATE => {
                if !flags_ok(flags, ATTR_WELL_KNOWN, 0) {
                    a.discard(ty, "bad ATOMIC_AGGREGATE flags");
                } else if !v.is_empty() {
                    a.discard(ty, "bad ATOMIC_AGGREGATE length");
                }
            }
            // RFC 7606 7.7, 3(f): attribute discard; AS 0 too (RFC 7607).
            ATTR_AGGREGATOR => {
                let asn = match (four_byte, v.len()) {
                    (true, 8) => Cur(v).u32(),
                    (false, 6) => Cur(v).u16().map(u32::from),
                    _ => None,
                };
                if !flags_ok(flags, ATTR_OPTIONAL | ATTR_TRANSITIVE, ATTR_PARTIAL) {
                    a.discard(ty, "bad AGGREGATOR flags");
                } else {
                    match asn {
                        None => a.discard(ty, "bad AGGREGATOR length"),
                        Some(0) => a.discard(ty, "AGGREGATOR with AS 0"),
                        Some(asn) => a.aggregator_as = Some(asn),
                    }
                }
            }
            // RFC 7606 7.8 (community_add)
            ATTR_COMMUNITIES => {
                if bad_flags(&mut a, ATTR_OPTIONAL | ATTR_TRANSITIVE, ATTR_PARTIAL) {
                    continue;
                }
                if v.is_empty() || !v.len().is_multiple_of(4) {
                    a.withdraw(UPD_OPTATTR, raw, "bad COMMUNITIES length");
                    continue;
                }
                let mut c = Cur(v);
                while let Some(x) = c.u32() {
                    a.communities.push(x);
                }
            }
            // RFC 7606 7.14 (community_ext_add); RFC 8092 5 (community_large_add); RFC 9234 5 (OTC).
            ATTR_EXT_COMMUNITIES | ATTR_LARGE_COMMUNITIES | ATTR_OTC => {
                let len_ok = match ty {
                    ATTR_EXT_COMMUNITIES => !v.is_empty() && v.len().is_multiple_of(8),
                    ATTR_LARGE_COMMUNITIES => !v.is_empty() && v.len().is_multiple_of(12),
                    _ => v.len() == 4,
                };
                if !bad_flags(&mut a, ATTR_OPTIONAL | ATTR_TRANSITIVE, ATTR_PARTIAL) && !len_ok {
                    a.withdraw(UPD_OPTATTR, raw, "bad attribute length");
                }
            }
            // RFC 7606 5.3 and 7.11: the MP attributes' errors reset the session; their content is checked
            // in decode_update.
            ATTR_MP_REACH_NLRI | ATTR_MP_UNREACH_NLRI => {
                if !flags_ok(flags, ATTR_OPTIONAL, 0) {
                    return Err(WireError::with(ERR_UPDATE, UPD_ATTRFLAGS, raw, "bad MP attribute flags"));
                }
                let reach = ty == ATTR_MP_REACH_NLRI;
                if v.len() < if reach { 5 } else { 3 } {
                    return Err(WireError::with(ERR_UPDATE, UPD_ATTRLEN, raw, "MP attribute too short"));
                }
                let slot = if reach { &mut a.reach } else { &mut a.unreach };
                if slot.is_some() {
                    return Err(WireError::new(ERR_UPDATE, UPD_ATTRLIST, "repeated MP attribute"));
                }
                *slot = Some(v);
            }
            // RFC 6793 6: a malformed AS4_PATH or AS4_AGGREGATOR is discarded.
            ATTR_AS4_PATH => {
                if bad_flags(&mut a, ATTR_OPTIONAL | ATTR_TRANSITIVE, ATTR_PARTIAL) {
                    continue;
                }
                match aspath_verify(v, true) {
                    Ok(p) => a.as4_path = Some(p),
                    Err(reason) => a.discard(ty, reason),
                }
            }
            ATTR_AS4_AGGREGATOR => {
                if bad_flags(&mut a, ATTR_OPTIONAL | ATTR_TRANSITIVE, ATTR_PARTIAL) {
                    continue;
                }
                match Cur(v).u32().filter(|_| v.len() == 8) {
                    None => a.discard(ty, "bad AS4_AGGREGATOR length"),
                    Some(0) => a.discard(ty, "AS4_AGGREGATOR with AS 0"),
                    Some(_) => a.as4_aggregator = true,
                }
            }
            // An unrecognized well-known attribute resets the session (RFC 4271 6.3); an unrecognized
            // optional one is accepted.
            _ if flags & ATTR_OPTIONAL == 0 => {
                return Err(WireError::with(ERR_UPDATE, UPD_UNKNOWN_WK, raw, "unrecognized well-known attribute"));
            }
            _ => {}
        }
    }
    Ok(a)
}

/// util.c `aspath_verify`, decoding as it goes (`aspath_inflate` for 2-byte ASes). Every error is
/// treat-as-withdraw for AS_PATH (RFC 7606 7.2) and attribute discard for AS4_PATH, so the first one is
/// returned. Confederation segments and AS 0 (RFC 7607) are OpenBGPD's soft errors; AS_SETs are
/// accepted.
fn aspath_verify(v: &[u8], four_byte: bool) -> Result<Vec<Segment>, &'static str> {
    if !v.len().is_multiple_of(2) {
        return Err("AS_PATH of odd length");
    }
    let mut c = Cur(v);
    let mut segs = Vec::new();
    let mut count = 0;
    while !c.is_empty() {
        let (Some(ty), Some(n)) = (c.u8(), c.u8()) else {
            return Err("AS_PATH segment header cut short");
        };
        if n == 0 {
            return Err("empty AS_PATH segment");
        }
        match ty {
            AS_SET | AS_SEQUENCE => {}
            AS_CONFED_SEQUENCE | AS_CONFED_SET => return Err("AS_PATH with a confederation segment"),
            _ => return Err("unknown AS_PATH segment type"),
        }
        let mut ases = Vec::with_capacity(usize::from(n));
        for _ in 0..n {
            let asn = if four_byte { c.u32() } else { c.u16().map(u32::from) };
            match asn {
                None => return Err("AS_PATH segment overruns the attribute"),
                Some(0) => return Err("AS_PATH with AS 0"),
                Some(asn) => ases.push(asn),
            }
        }
        count += usize::from(n);
        segs.push(if ty == AS_SET { Segment::Set(ases) } else { Segment::Seq(ases) });
    }
    if count > MAX_AS_PATH_LEN {
        return Err(PATH_TOO_LONG);
    }
    Ok(segs)
}

/// rde_attr.c `aspath_count`: path length for the merge, an AS_SET counting as 1.
fn aspath_count(p: &[Segment]) -> usize {
    p.iter().map(|s| if s.is_set() { 1 } else { s.ases().len() }).sum()
}

/// rde_attr.c `aspath_merge` and `aspath_domerge` (RFC 6793 4.2.3): the leading ASes of AS_PATH that
/// AS4_PATH lacks, then AS4_PATH, segment by segment. `None` (treat-as-withdraw) when the two don't line
/// up: segment types or lengths differ, or an AS other than AS_TRANS differs from AS4_PATH's. Those
/// checks are OpenBGPD policy, kept here; RFC 6793 itself just takes AS4_PATH's ASes.
///
/// OpenBGPD 9.3's `aspath_domerge` reads both ASes of a pair from the old path (`ibuf_get_n32(in, &as4)`);
/// this reads the second from AS4_PATH as the comments there describe.
fn as4_merge(path: &[Segment], as4: &[Segment]) -> Option<Vec<Segment>> {
    let (count, count4) = (aspath_count(path), aspath_count(as4));
    if count4 > count {
        // RFC 6793: AS4_PATH longer than AS_PATH is ignored.
        return Some(path.to_vec());
    }
    let wire_len = |p: &[Segment]| p.iter().map(|s| 2 + 4 * s.ases().len()).sum::<usize>();
    if wire_len(as4) > wire_len(path) {
        return None;
    }
    let pick = |asn: u32, asn4: u32| if asn == AS_TRANS { Some(asn4) } else { (asn == asn4).then_some(asn) };
    let mut cnt = count - count4;
    let mut out = Vec::new();
    let mut segs = path.iter();
    let mut segs4 = as4.iter();
    // The leading ASes only in AS_PATH; the segment where the merge starts may be split.
    let mut split: Option<(Vec<u32>, &[u32])> = None;
    while cnt > 0 {
        let s = segs.next()?;
        if s.is_set() {
            cnt -= 1;
            out.push(s.clone());
        } else if s.ases().len() > cnt {
            let (head, tail) = s.ases().split_at(cnt);
            split = Some((head.to_vec(), tail));
            cnt = 0;
        } else {
            cnt -= s.ases().len();
            out.push(s.clone());
        }
    }
    if let Some((mut head, tail)) = split {
        let s4 = segs4.next()?;
        if s4.is_set() || s4.ases().len() != tail.len() {
            return None;
        }
        for (&asn, &asn4) in tail.iter().zip(s4.ases()) {
            head.push(pick(asn, asn4)?);
        }
        out.push(Segment::Seq(head));
    }
    for s in segs {
        let s4 = segs4.next()?;
        if s.is_set() != s4.is_set() || s.ases().len() != s4.ases().len() {
            return None;
        }
        let ases = s.ases().iter().zip(s4.ases()).map(|(&a, &b)| pick(a, b)).collect::<Option<Vec<_>>>()?;
        out.push(if s.is_set() { Segment::Set(ases) } else { Segment::Seq(ases) });
    }
    Some(out)
}

/// util.c `nlri_get_prefix` / `nlri_get_prefix6` with `extract_prefix_buf`: a length octet and the
/// prefix's significant octets; host bits in the last octet are masked off. `None` for a length over
/// 32/128 or a prefix cut short (RFC 7606 5.3: session reset).
fn nlri_get_prefix(c: &mut Cur, v6: bool) -> Option<Prefix> {
    let len = c.u8()?;
    let max = if v6 { 128 } else { 32 };
    if len > max {
        return None;
    }
    let octets = c.take(usize::from(len).div_ceil(8))?;
    let mut addr = [0u8; 16];
    addr[..octets.len()].copy_from_slice(octets);
    let full = u128::from_be_bytes(addr);
    let masked = if len == 0 { 0 } else { full & (u128::MAX << (128 - u32::from(len))) };
    let ip = if v6 { IpAddr::V6(Ipv6Addr::from(masked)) } else { IpAddr::V4(Ipv4Addr::from((masked >> 96) as u32)) };
    Prefix::new(ip, len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(s.len().is_multiple_of(2), "odd hex: {s}");
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Frame `body` as a message of type `ty` (header with marker and length).
    fn frame(ty: u8, body: &[u8]) -> Vec<u8> {
        let mut m = vec![0xff; 16];
        m.extend_from_slice(&((HEADER_LEN + body.len()) as u16).to_be_bytes());
        m.push(ty);
        m.extend_from_slice(body);
        m
    }

    /// An UPDATE from hand-written hex for its three fields; the two length fields are filled in.
    fn upd(withdrawn: &str, attrs: &str, nlri: &str) -> Vec<u8> {
        let (w, a, n) = (hex(withdrawn), hex(attrs), hex(nlri));
        let mut b = (w.len() as u16).to_be_bytes().to_vec();
        b.extend_from_slice(&w);
        b.extend_from_slice(&(a.len() as u16).to_be_bytes());
        b.extend_from_slice(&a);
        b.extend_from_slice(&n);
        frame(2, &b)
    }

    fn p(s: &str) -> Prefix {
        Prefix::parse(s).unwrap()
    }

    fn update(m: &[u8], four_byte: bool) -> Update {
        match decode(m, four_byte) {
            Ok(Message::Update(u)) => u,
            other => panic!("not an UPDATE: {other:?}"),
        }
    }

    const ORIGIN_IGP: &str = "40 01 01 00";
    /// AS_PATH, 4-byte: AS_SEQUENCE 64500 64501.
    const PATH4: &str = "40 02 0a 02 02 0000fbf4 0000fbf5";
    const NEXT_HOP: &str = "40 03 04 c0000201";
    /// MP_REACH_NLRI, IPv6 unicast, next hop 2001:db8::1, NLRI 2001:db8::/32 and 2001:db8:100::/40.
    const MP_REACH6: &str = "80 0e 20 0002 01 10 20010db8000000000000000000000001 00 20 20010db8 28 20010db801";
    /// MP_UNREACH_NLRI, IPv6 unicast, 2001:db8:1::/48.
    const MP_UNREACH6: &str = "80 0f 0a 0002 01 30 20010db80001";

    #[test]
    fn decode_open_with_caps() {
        // My AS = AS_TRANS, hold 240, router ID 192.0.2.1; one Capabilities parameter: MP IPv4 unicast,
        // MP IPv6 unicast, route refresh (ignored), 4-byte AS 200000.
        let m = frame(1, &hex("04 5ba0 00f0 c0000201 16 02 14 01040001 0001 01040002 0001 0200 4104 00030d40"));
        let want = Open { version: 4, asn: 200_000, hold_time: 240, router_id: 0xc000_0201, mp: vec![(1, 1), (2, 1)], four_byte: true, ignored: vec![] };
        assert_eq!(decode(&m, false), Ok(Message::Open(want.clone())));

        // Without capabilities: the AS is My AS and the session is 2-byte.
        let m = frame(1, &hex("04 fbf4 005a 0a000001 00"));
        let Ok(Message::Open(o)) = decode(&m, false) else { panic!() };
        assert_eq!((o.asn, o.four_byte, o.mp), (64500, false, vec![]));

        // RFC 9072 extended optional parameters.
        let m = frame(1, &hex("04 5ba0 00f0 c0000201 ff ff 0009 02 0006 4104 00030d40"));
        let Ok(Message::Open(o)) = decode(&m, false) else { panic!() };
        assert_eq!((o.asn, o.four_byte), (200_000, true));

        // A malformed AS4 capability is ignored (session_bgp.c parse_capabilities), as is a bad MP capability.
        let m = frame(1, &hex("04 fbf4 005a 0a000001 0b 02 09 4102 0003 0103 000100"));
        let Ok(Message::Open(o)) = decode(&m, false) else { panic!() };
        assert_eq!((o.asn, o.four_byte, o.mp), (64500, false, vec![]));

        // Our own OPEN, byte for byte: MP IPv4 unicast, MP IPv6 unicast, 4-byte AS; AS_TRANS in My AS.
        let ours = encode_open(200_000, 90, 0xc000_0201);
        assert_eq!(ours, frame(1, &hex("04 5ba0 005a c0000201 14 02 12 01040001 0001 01040002 0001 4104 00030d40")));
        let Ok(Message::Open(o)) = decode(&ours, false) else { panic!() };
        assert_eq!(o, Open { version: 4, asn: 200_000, hold_time: 90, router_id: 0xc000_0201, mp: vec![(1, 1), (2, 1)], four_byte: true, ignored: vec![] });
        assert_eq!(&encode_open(64500, 90, 1)[20..22], &[0xfb, 0xf4]);

        // Errors: (OPEN body, code, subcode).
        let bad = [
            ("03 fbf4 005a 0a000001 00", 2, 1),   // version 3
            ("04 0000 005a 0a000001 00", 2, 2),   // AS 0
            ("04 fbf4 0002 0a000001 00", 2, 6),   // hold time 2
            ("04 fbf4 005a 00000000 00", 2, 3),   // BGP identifier 0
            ("04 fbf4 005a 0a000001 03 01 01 00", 2, 4), // unsupported optional parameter (authentication)
            ("04 fbf4 005a 0a000001 00 00", 2, 0), // trailing octet
            ("04 fbf4 005a 0a000001 08 02 06 4104 00000000", 2, 2), // 4-byte AS 0
            ("04 fbf4 005a 0a000001 04 02 02 4104", 2, 0), // capability overruns its parameter
            ("04 fbf4 005a 0a000001 05 02 06 4104", 2, 0), // parameter overruns the message
        ];
        for (body, code, sub) in bad {
            let e = decode(&frame(1, &hex(body)), false).expect_err(body);
            assert_eq!((e.code, e.subcode), (code, sub), "{body}: {e}");
        }
        let e = decode(&frame(1, &hex("03 fbf4 005a 0a000001 00")), false).unwrap_err();
        assert_eq!(e.data, vec![0, 4]);
    }

    #[test]
    fn decode_update_v4_and_mp_v6() {
        let attrs = format!("{MP_UNREACH6} {ORIGIN_IGP} {PATH4} {NEXT_HOP} {MP_REACH6}");
        // NLRI 192.0.2.0/24 and 198.51.101.0/23 (a host bit set: masked as OpenBGPD does); withdrawn 10.0.0.0/8.
        let m = upd("08 0a", &attrs, "18 c00002 17 c63365");
        let u = update(&m, true);
        assert_eq!(u.withdrawn, vec![p("10.0.0.0/8"), p("2001:db8:1::/48")]);
        assert_eq!(u.announced, vec![p("192.0.2.0/24"), p("198.51.100.0/23"), p("2001:db8::/32"), p("2001:db8:100::/40")]);
        assert_eq!(u.path, Some(AsPath(vec![Segment::Seq(vec![64500, 64501])])));
        assert_eq!(u.treat_as_withdraw, None);
        assert!(u.communities.is_empty());

        // IPv6 only, with a 32-byte (global + link-local) next hop and the extended-length flag.
        let reach = "90 0e 002a 0002 01 20 20010db8000000000000000000000001 fe800000000000000000000000000001 00 20 20010db8";
        let u = update(&upd("", &format!("{ORIGIN_IGP} {PATH4} {reach}"), ""), true);
        assert_eq!(u.announced, vec![p("2001:db8::/32")]);
        assert_eq!(u.treat_as_withdraw, None);

        // A withdraw-only MP_UNREACH_NLRI, and the End-of-RIB markers, decode to plain updates.
        let u = update(&upd("", MP_UNREACH6, ""), true);
        assert_eq!((u.withdrawn, u.announced, u.path, u.treat_as_withdraw), (vec![p("2001:db8:1::/48")], vec![], None, None));
        assert_eq!(update(&upd("", "", ""), true), Update::default());
        assert_eq!(update(&upd("", "80 0f 03 0002 01", ""), true), Update::default());

        // A 0-length prefix is the default route.
        let u = update(&upd("", &format!("{ORIGIN_IGP} {PATH4} {NEXT_HOP}"), "00"), true);
        assert_eq!(u.announced, vec![p("0.0.0.0/0")]);
    }

    #[test]
    fn as4_path_and_as_trans() {
        // 2-byte session: AS_PATH 64500 23456 23456, AS4_PATH 200000 300000 (RFC 6793 4.2.3).
        let path2 = "40 02 08 02 03 fbf4 5ba0 5ba0";
        let as4 = "c0 11 0a 02 02 00030d40 000493e0";
        let merged = Some(AsPath(vec![Segment::Seq(vec![64500, 200_000, 300_000])]));
        let u = update(&upd("", &format!("{ORIGIN_IGP} {path2} {NEXT_HOP} {as4}"), "18 c00002"), false);
        assert_eq!((u.path.clone(), u.treat_as_withdraw), (merged.clone(), None));
        assert_eq!(u.path.unwrap().origin(), Some(300_000));

        // AGGREGATOR alone, with AS_TRANS or another AS: merged (RFC 6793 4.2.3 ignores AS4_PATH only when
        // AS4_AGGREGATOR is there too).
        let u = update(&upd("", &format!("{ORIGIN_IGP} {path2} {NEXT_HOP} c0 07 06 5ba0 c0000201 {as4}"), "18 c00002"), false);
        assert_eq!(u.path, merged);
        let u = update(&upd("", &format!("{ORIGIN_IGP} {path2} {NEXT_HOP} c0 07 06 fbf4 c0000201 {as4}"), "18 c00002"), false);
        assert_eq!(u.path, merged);
        // AGGREGATOR and AS4_AGGREGATOR: with AS_TRANS merged; with another AS, AS4_PATH is ignored.
        let as4_agg = "c0 12 08 00030d40 c0000201";
        let u = update(&upd("", &format!("{ORIGIN_IGP} {path2} {NEXT_HOP} c0 07 06 5ba0 c0000201 {as4_agg} {as4}"), "18 c00002"), false);
        assert_eq!(u.path, merged);
        let u = update(&upd("", &format!("{ORIGIN_IGP} {path2} {NEXT_HOP} c0 07 06 fbf4 c0000201 {as4_agg} {as4}"), "18 c00002"), false);
        assert_eq!(u.path, Some(AsPath(vec![Segment::Seq(vec![64500, 23456, 23456])])));

        // Aligned segments after the split, including a set whose non-AS_TRANS AS equals AS4_PATH's:
        // AS_PATH [Seq 64500 23456] [Set 64501 23456], AS4_PATH [Seq 200000] [Set 64501 300000].
        let path2b = "40 02 0c 02 02 fbf4 5ba0 01 02 fbf5 5ba0";
        let as4b = "c0 11 10 02 01 00030d40 01 02 0000fbf5 000493e0";
        let u = update(&upd("", &format!("{ORIGIN_IGP} {path2b} {NEXT_HOP} {as4b}"), "18 c00002"), false);
        assert_eq!(
            (u.path, u.treat_as_withdraw),
            (Some(AsPath(vec![Segment::Seq(vec![64500, 200_000]), Segment::Set(vec![64501, 300_000])])), None)
        );
        // Equal counts: nothing taken from AS_PATH alone. AS_PATH [Seq 23456 64501], AS4_PATH [Seq 200000 64501].
        let u = update(&upd("", &format!("{ORIGIN_IGP} 40 02 06 02 02 5ba0 fbf5 {NEXT_HOP} c0 11 0a 02 02 00030d40 0000fbf5"), "18 c00002"), false);
        assert_eq!((u.path, u.treat_as_withdraw), (Some(AsPath(vec![Segment::Seq(vec![200_000, 64501])])), None));

        // AS4_PATH longer than AS_PATH: ignored.
        let long = "c0 11 12 02 04 00030d40 000493e0 000493e1 000493e2";
        let u = update(&upd("", &format!("{ORIGIN_IGP} {path2} {NEXT_HOP} {long}"), "18 c00002"), false);
        assert_eq!((u.path, u.treat_as_withdraw), (Some(AsPath(vec![Segment::Seq(vec![64500, 23456, 23456])])), None));

        // An AS that is not AS_TRANS and differs from AS4_PATH: the merge fails, treat-as-withdraw.
        let u = update(&upd("", &format!("{ORIGIN_IGP} 40 02 08 02 03 fbf4 fbf5 5ba0 {NEXT_HOP} c0 11 0a 02 02 0000fde7 000493e0"), "18 c00002"), false);
        assert!(u.treat_as_withdraw.is_some());
        assert_eq!(u.announced, vec![p("192.0.2.0/24")]);

        // A set before the split point and a sequence of the same shape in both paths.
        let path2 = "40 02 0e 01 02 fbf4 fbf5 02 03 fbf6 5ba0 5ba0";
        let u = update(&upd("", &format!("{ORIGIN_IGP} {path2} {NEXT_HOP} {as4}"), "18 c00002"), false);
        assert_eq!(u.path, Some(AsPath(vec![Segment::Set(vec![64500, 64501]), Segment::Seq(vec![64502, 200_000, 300_000])])));

        // A malformed AS4_PATH is discarded (RFC 6793 section 6), the update stands.
        let u = update(&upd("", &format!("{ORIGIN_IGP} 40 02 04 02 01 5ba0 {NEXT_HOP} c0 11 02 02 00"), "18 c00002"), false);
        assert_eq!((u.path, u.treat_as_withdraw), (Some(AsPath(vec![Segment::Seq(vec![23456])])), None));

        // A 4-byte session ignores AS4_PATH.
        let u = update(&upd("", &format!("{ORIGIN_IGP} 40 02 0a 02 02 0000fbf4 00005ba0 {NEXT_HOP} c0 11 06 02 01 000493e0"), "18 c00002"), true);
        assert_eq!(u.path, Some(AsPath(vec![Segment::Seq(vec![64500, 23456])])));
    }

    #[test]
    fn path_display_as_bird() {
        use Segment::*;
        assert_eq!(AsPath(vec![Seq(vec![64500, 64500, 4_200_000_000])]).to_string(), "64500 64500 4200000000");
        assert_eq!(AsPath(vec![Seq(vec![1]), Set(vec![3, 2]), Seq(vec![9])]).to_string(), "1 {3 2} 9");
        assert_eq!(AsPath(vec![]).to_string(), "");
    }

    #[test]
    fn origin_of_paths() {
        use Segment::*;
        assert_eq!(AsPath(vec![Seq(vec![1, 2, 3])]).origin(), Some(3));
        assert_eq!(AsPath(vec![Set(vec![5]), Seq(vec![7, 8])]).origin(), Some(8));
        assert_eq!(AsPath(vec![Seq(vec![1]), Set(vec![2, 3])]).origin(), None);
        assert_eq!(AsPath(vec![]).origin(), None);
    }

    #[derive(Debug, PartialEq)]
    enum Want {
        Ok,
        Withdraw,
        Reset(u8, u8),
    }

    #[test]
    fn malformed_updates() {
        let nh16 = "20010db8000000000000000000000001";
        let path100 = format!("40 02 ca 02 64 {}", "fbf4".repeat(100)); // 2-byte, 100 ASes
        // A 4-byte AS_PATH of n ASes in sequences of up to 255, with the extended-length flag.
        let long_path = |n: usize| {
            let (mut b, mut left) = (vec![], n);
            while left > 0 {
                let k = left.min(255);
                b.extend_from_slice(&[2, k as u8]);
                for _ in 0..k {
                    b.extend_from_slice(&64500u32.to_be_bytes());
                }
                left -= k;
            }
            let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
            format!("50 02 {:04x} {h}", b.len())
        };
        let base = format!("{ORIGIN_IGP} {PATH4} {NEXT_HOP}");
        let v4 = "18 c00002";
        let cases: Vec<(&str, Vec<u8>, bool, Want)> = vec![
            ("ORIGIN length 2", upd("", &format!("40 01 02 0000 {PATH4} {NEXT_HOP}"), v4), true, Want::Withdraw),
            ("ORIGIN value 3", upd("", &format!("40 01 01 03 {PATH4} {NEXT_HOP}"), v4), true, Want::Withdraw),
            ("ORIGIN with the optional flag", upd("", &format!("c0 01 01 00 {PATH4} {NEXT_HOP}"), v4), true, Want::Withdraw),
            ("NEXT_HOP length 5", upd("", &format!("{ORIGIN_IGP} {PATH4} 40 03 05 c000020100"), v4), true, Want::Withdraw),
            ("NEXT_HOP multicast", upd("", &format!("{ORIGIN_IGP} {PATH4} 40 03 04 e0000001"), v4), true, Want::Withdraw),
            ("MED length 3", upd("", &format!("{base} 80 04 03 000000"), v4), true, Want::Withdraw),
            ("LOCAL_PREF length 2: discarded", upd("", &format!("{base} 40 05 02 0000"), v4), true, Want::Ok),
            ("LOCAL_PREF with the optional flag: discarded", upd("", &format!("{base} c0 05 04 00000064"), v4), true, Want::Ok),
            ("ORIGINATOR_ID length 3: discarded", upd("", &format!("{base} 80 09 03 c00002"), v4), true, Want::Ok),
            ("CLUSTER_LIST length 6: discarded", upd("", &format!("{base} 80 0a 06 c0000201 0000"), v4), true, Want::Ok),
            ("CLUSTER_LIST length 0: discarded", upd("", &format!("{base} 80 0a 00"), v4), true, Want::Ok),
            ("AS_PATH segment count 0", upd("", &format!("{ORIGIN_IGP} 40 02 02 02 00 {NEXT_HOP}"), v4), true, Want::Withdraw),
            ("AS_PATH segment overrun", upd("", &format!("{ORIGIN_IGP} 40 02 06 02 02 0000fbf4 {NEXT_HOP}"), v4), true, Want::Withdraw),
            ("AS_PATH single octet left", upd("", &format!("{ORIGIN_IGP} 40 02 07 02 01 0000fbf4 02 {NEXT_HOP}"), v4), true, Want::Withdraw),
            ("AS_PATH segment type 5", upd("", &format!("{ORIGIN_IGP} 40 02 06 05 01 0000fbf4 {NEXT_HOP}"), v4), true, Want::Withdraw),
            ("AS_PATH confederation segment", upd("", &format!("{ORIGIN_IGP} 40 02 06 03 01 0000fbf4 {NEXT_HOP}"), v4), true, Want::Withdraw),
            ("AS_PATH with AS 0", upd("", &format!("{ORIGIN_IGP} 40 02 06 02 01 00000000 {NEXT_HOP}"), v4), true, Want::Withdraw),
            ("AS_PATH of 255 ASes", upd("", &format!("{ORIGIN_IGP} {} {NEXT_HOP}", long_path(255)), v4), true, Want::Ok),
            ("AS_PATH of 256 ASes", upd("", &format!("{ORIGIN_IGP} {} {NEXT_HOP}", long_path(256)), v4), true, Want::Withdraw),
            ("2-byte AS_PATH of 100 ASes", upd("", &format!("{ORIGIN_IGP} {path100} {NEXT_HOP}"), v4), false, Want::Ok),
            ("missing NEXT_HOP", upd("", &format!("{ORIGIN_IGP} {PATH4}"), v4), true, Want::Withdraw),
            ("missing ORIGIN with MP_REACH", upd("", &format!("{PATH4} {MP_REACH6}"), ""), true, Want::Withdraw),
            ("no attributes but NLRI", upd("", "", v4), true, Want::Withdraw),
            ("COMMUNITIES length 3", upd("", &format!("{base} c0 08 03 000000"), v4), true, Want::Withdraw),
            ("COMMUNITIES length 0", upd("", &format!("{base} c0 08 00"), v4), true, Want::Withdraw),
            ("EXT_COMMUNITIES length 4", upd("", &format!("{base} c0 10 04 00000000"), v4), true, Want::Withdraw),
            ("LARGE_COMMUNITIES length 11", upd("", &format!("{base} c0 20 0b 0000000000000000000000"), v4), true, Want::Withdraw),
            ("OTC length 2", upd("", &format!("{base} c0 23 02 0000"), v4), true, Want::Withdraw),
            ("ATOMIC_AGGREGATE length 1: discarded", upd("", &format!("{base} 40 06 01 00"), v4), true, Want::Ok),
            ("AGGREGATOR length 5: discarded", upd("", &format!("{base} c0 07 05 0000fbf400"), v4), true, Want::Ok),
            ("AGGREGATOR AS 0: discarded", upd("", &format!("{base} c0 07 08 00000000 c0000201"), v4), true, Want::Ok),
            ("AS4_AGGREGATOR length 6: discarded", upd("", &format!("{base} c0 12 06 fbf4c0000201"), v4), true, Want::Ok),
            ("duplicate ORIGIN: the second is discarded", upd("", &format!("{base} 40 01 01 07"), v4), true, Want::Ok),
            ("unknown optional transitive attribute: ignored", upd("", &format!("{base} c0 63 03 010203"), v4), true, Want::Ok),
            ("unknown optional non-transitive attribute: ignored", upd("", &format!("{base} 80 63 01 00"), v4), true, Want::Ok),
            ("attribute type 0: ignored", upd("", &format!("{base} 40 00 01 00"), v4), true, Want::Ok),
            ("unknown well-known attribute", upd("", &format!("{base} 40 63 01 00"), v4), true, Want::Reset(3, 2)),
            ("attribute overruns the path attributes, NLRI present", upd("", &format!("{base} c0 63 05 01"), v4), true, Want::Withdraw),
            ("attribute header cut short, NLRI present", upd("", &format!("{base} c0 63"), v4), true, Want::Withdraw),
            ("attribute overruns, no reachable NLRI", upd("08 0a", &format!("{ORIGIN_IGP} c0 63 05 01"), ""), true, Want::Reset(3, 1)),
            ("malformed ORIGIN beside MP_UNREACH, no reachable NLRI", upd("", &format!("{MP_UNREACH6} 40 01 02 0000"), ""), true, Want::Reset(3, 5)),
            ("discarded attribute beside MP_UNREACH: fine", upd("", &format!("{MP_UNREACH6} 40 06 01 00"), ""), true, Want::Ok),
            ("MP_REACH truncated NLRI", upd("", &format!("{ORIGIN_IGP} {PATH4} 80 0e 1a 0002 01 10 {nh16} 00 30 20010db8"), ""), true, Want::Reset(3, 9)),
            ("MP_REACH shorter than 5", upd("", &format!("{ORIGIN_IGP} {PATH4} 80 0e 04 00020110"), ""), true, Want::Reset(3, 5)),
            ("MP_REACH next hop cut short", upd("", &format!("{ORIGIN_IGP} {PATH4} 80 0e 08 0002 01 10 20010db8"), ""), true, Want::Reset(3, 9)),
            ("MP_REACH overruns the path attributes", upd("", &format!("{ORIGIN_IGP} {PATH4} 80 0e 40 0002 01 10 {nh16} 00"), ""), true, Want::Reset(3, 1)),
            ("MP_REACH next hop length 4", upd("", &format!("{ORIGIN_IGP} {PATH4} 80 0e 09 0002 01 04 c0000201 00"), ""), true, Want::Reset(3, 9)),
            ("MP_REACH IPv4 unicast", upd("", &format!("{ORIGIN_IGP} {PATH4} 80 0e 0d 0001 01 04 c0000201 00 18 c00002"), ""), true, Want::Reset(3, 9)),
            ("MP_REACH unsupported AFI/SAFI", upd("", &format!("{ORIGIN_IGP} {PATH4} 80 0e 15 0002 02 10 {nh16} 00"), ""), true, Want::Reset(3, 9)),
            ("MP_REACH transitive flag", upd("", &format!("{ORIGIN_IGP} {PATH4} c0 0e 20 0002 01 10 {nh16} 00 20 20010db8 28 20010db801"), ""), true, Want::Reset(3, 4)),
            ("duplicate MP_REACH", upd("", &format!("{ORIGIN_IGP} {PATH4} {MP_REACH6} {MP_REACH6}"), ""), true, Want::Reset(3, 1)),
            ("duplicate MP_UNREACH", upd("", &format!("{MP_UNREACH6} {MP_UNREACH6}"), ""), true, Want::Reset(3, 1)),
            ("MP_UNREACH shorter than 3", upd("", "80 0f 02 0002", ""), true, Want::Reset(3, 5)),
            ("MP_UNREACH IPv6 prefix length 129", upd("", "80 0f 05 0002 01 81 20", ""), true, Want::Reset(3, 9)),
            ("MP_UNREACH IPv4 unicast", upd("", "80 0f 05 0001 01 08 0a", ""), true, Want::Reset(3, 9)),
            ("NLRI prefix length 33", upd("", &base, "21 c000020000"), true, Want::Reset(3, 10)),
            ("NLRI prefix cut short", upd("", &base, "18 c000"), true, Want::Reset(3, 10)),
            ("withdrawn prefix cut short", upd("18 c000", "", ""), true, Want::Reset(3, 10)),
            ("withdrawn length past the message", frame(2, &hex("00ff 0000")), true, Want::Reset(3, 1)),
            ("path attribute length past the message", frame(2, &hex("0000 00ff 400101")), true, Want::Reset(3, 1)),
        ];
        for (name, m, four_byte, want) in cases {
            let got = match decode(&m, four_byte) {
                Ok(Message::Update(u)) if u.treat_as_withdraw.is_some() => {
                    // Treat-as-withdraw keeps the prefixes so the caller can withdraw them.
                    assert!(!u.announced.is_empty() || !u.withdrawn.is_empty(), "{name}: no prefixes kept");
                    Want::Withdraw
                }
                Ok(Message::Update(_)) => Want::Ok,
                Ok(other) => panic!("{name}: {other:?}"),
                Err(e) => Want::Reset(e.code, e.subcode),
            };
            assert_eq!(got, want, "{name}");
        }
    }

    #[test]
    fn truncation_never_panics() {
        let attrs = format!("{MP_UNREACH6} {ORIGIN_IGP} {PATH4} {NEXT_HOP} c0 08 04 ffff029a c0 07 08 0000fbf4 c0000201 {MP_REACH6}");
        let full = upd("08 0a", &attrs, "18 c00002 17 c63365");
        assert!(matches!(decode(&full, true), Ok(Message::Update(_))));
        let open = encode_open(200_000, 90, 1);
        for msg in [full, open] {
            for n in 0..msg.len() {
                // Cut short as received, and cut short with the header's length fixed up so the body parser
                // sees the truncated body.
                assert!(decode(&msg[..n], true).is_err());
                let mut m = msg[..n].to_vec();
                if n >= HEADER_LEN {
                    m[16..18].copy_from_slice(&(n as u16).to_be_bytes());
                }
                for four_byte in [true, false] {
                    let _ = decode(&m, four_byte);
                }
            }
            // Every single-octet change, with a few values, decodes or errs without panicking.
            for i in HEADER_LEN..msg.len() {
                for v in [0x00, 0x01, 0x02, 0x03, 0x04, 0x0f, 0x10, 0x20, 0x21, 0x40, 0x7f, 0x80, 0x81, 0xc0, 0xfe, 0xff] {
                    let mut m = msg.clone();
                    m[i] = v;
                    for four_byte in [true, false] {
                        let _ = decode(&m, four_byte);
                    }
                }
            }
        }
    }

    /// RFC 7606 attribute discards are returned for the session to log and count; the codec logs nothing.
    #[test]
    fn discards_are_returned() {
        let base = format!("{ORIGIN_IGP} {PATH4} {NEXT_HOP}");
        let u = update(&upd("", &format!("{base} 40 05 02 0000 40 06 01 00 40 01 01 00"), "18 c00002"), true);
        assert_eq!(
            u.discarded,
            vec![
                Discard { attribute: 5, reason: "bad attribute length" },
                Discard { attribute: 6, reason: "bad ATOMIC_AGGREGATE length" },
                Discard { attribute: 1, reason: "repeated attribute" },
            ]
        );
        assert_eq!((u.announced.len(), u.treat_as_withdraw), (1, None));
        // A 4-byte session discards AS4_PATH and AS4_AGGREGATOR.
        let m = upd("", &format!("{base} c0 11 06 02 01 000493e0 c0 12 08 00030d40 c0000201"), "18 c00002");
        let u = update(&m, true);
        assert_eq!(u.discarded.iter().map(|d| d.attribute).collect::<Vec<_>>(), vec![17, 18]);
        // A malformed AS4_PATH on a 2-byte session.
        let u = update(&upd("", &format!("{ORIGIN_IGP} 40 02 04 02 01 5ba0 {NEXT_HOP} c0 11 02 02 00"), "18 c00002"), false);
        assert_eq!(u.discarded, vec![Discard { attribute: 17, reason: "empty AS_PATH segment" }]);
        assert!(update(&upd("", &base, "18 c00002"), true).discarded.is_empty());
    }

    /// Bad MP and 4-byte AS capabilities are ignored and reported in `Open::ignored`.
    #[test]
    fn open_reports_ignored_capabilities() {
        let m = frame(1, &hex("04 fbf4 005a 0a000001 0b 02 09 4102 0003 0103 000100"));
        let Ok(Message::Open(o)) = decode(&m, false) else { panic!() };
        assert_eq!(o.ignored, vec!["bad 4-byte AS capability", "bad multiprotocol capability"]);
    }

    /// RFC 4760: the families both sides announced; none in common, or no MP capability, is IPv4 unicast.
    #[test]
    fn negotiated_families() {
        let open = |mp: Vec<(u16, u8)>, four_byte| Open { version: 4, asn: 1, hold_time: 90, router_id: 1, mp, four_byte, ignored: vec![] };
        let n = Negotiated::from_open(&open(vec![(1, 1), (2, 1), (1, 2)], true));
        assert_eq!(n, Negotiated { four_byte: true, ipv4: true, ipv6: true });
        assert_eq!(Negotiated::from_open(&open(vec![(2, 1)], false)), Negotiated { four_byte: false, ipv4: false, ipv6: true });
        assert_eq!(Negotiated::from_open(&open(vec![], true)), Negotiated { four_byte: true, ipv4: true, ipv6: false });
        assert_eq!(Negotiated::from_open(&open(vec![(1, 2)], true)), Negotiated { four_byte: true, ipv4: true, ipv6: false });
    }

    /// OpenBGPD rde_update_dispatch: a prefix of a family the session did not negotiate resets the session:
    /// in the Withdrawn Routes or NLRI field 3/10, in MP_REACH_NLRI or MP_UNREACH_NLRI 3/9.
    #[test]
    fn unnegotiated_family_resets() {
        let v4 = Negotiated { four_byte: true, ipv4: true, ipv6: false };
        let v6 = Negotiated { four_byte: true, ipv4: false, ipv6: true };
        let base = format!("{ORIGIN_IGP} {PATH4} {NEXT_HOP}");
        let code = |m: &[u8], n: Negotiated| decode_negotiated(m, n).map(|_| ()).map_err(|e| (e.code, e.subcode));
        assert_eq!(code(&upd("", &base, "18 c00002"), v6), Err((3, 10)));
        assert_eq!(code(&upd("08 0a", "", ""), v6), Err((3, 10)));
        assert_eq!(code(&upd("", &format!("{ORIGIN_IGP} {PATH4} {MP_REACH6}"), ""), v4), Err((3, 9)));
        assert_eq!(code(&upd("", MP_UNREACH6, ""), v4), Err((3, 9)));
        // In family: fine. An End-of-RIB carries no prefixes: fine on any session.
        assert_eq!(code(&upd("", &base, "18 c00002"), v4), Ok(()));
        assert_eq!(code(&upd("", &format!("{ORIGIN_IGP} {PATH4} {MP_REACH6}"), ""), v6), Ok(()));
        assert_eq!(code(&upd("", "", ""), v6), Ok(()));
        let e = decode_negotiated(&upd("", MP_UNREACH6, ""), v4).unwrap_err();
        assert_eq!(e.data, hex("0002 01 30 20010db80001"), "the attribute, as OpenBGPD sends it");
    }

    #[test]
    fn communities_parsed() {
        let comm = "c0 08 0c ffff029a cb39029a fbf40064";
        let u = update(&upd("", &format!("{ORIGIN_IGP} {PATH4} {NEXT_HOP} {comm}"), "18 c00002"), true);
        assert_eq!(u.communities, vec![0xffff_029a, (52025 << 16) | 666, (64500 << 16) | 100]);
        assert_eq!(u.treat_as_withdraw, None);
        // The partial bit is allowed on COMMUNITIES.
        let u = update(&upd("", &format!("{ORIGIN_IGP} {PATH4} {NEXT_HOP} e0 08 04 ffff029a"), "18 c00002"), true);
        assert_eq!(u.communities, vec![0xffff_029a]);
    }

    #[test]
    fn headers_and_other_messages() {
        assert_eq!(encode_keepalive(), hex("ffffffffffffffffffffffffffffffff 0013 04"));
        assert_eq!(decode(&encode_keepalive(), true), Ok(Message::Keepalive));
        let n = encode_notification(6, 2, &[1, 2]);
        assert_eq!(n, hex("ffffffffffffffffffffffffffffffff 0017 03 06 02 0102"));
        assert_eq!(decode(&n, true), Ok(Message::Notification { code: 6, subcode: 2, data: vec![1, 2] }));
        // Oversized NOTIFICATION data is cut to fit the 4096-octet message.
        let n = encode_notification(3, 1, &[0; 5000]);
        assert_eq!(n.len(), MAX_MSG_LEN);
        assert!(matches!(decode(&n, true), Ok(Message::Notification { .. })));

        let hdr = |s: &str| -> [u8; HEADER_LEN] { hex(s).try_into().unwrap() };
        assert_eq!(frame_len(&hdr("ffffffffffffffffffffffffffffffff 0017 02")), Ok(23));
        let bad = [
            ("ffffffffffffffffffffffffffffff00 0013 04", 1, 1), // marker
            ("ffffffffffffffffffffffffffffffff 0012 04", 1, 2), // shorter than a header
            ("ffffffffffffffffffffffffffffffff 1001 02", 1, 2), // longer than 4096
            ("ffffffffffffffffffffffffffffffff 0014 04", 1, 2), // KEEPALIVE with a body
            ("ffffffffffffffffffffffffffffffff 001c 01", 1, 2), // OPEN shorter than 29
            ("ffffffffffffffffffffffffffffffff 0016 02", 1, 2), // UPDATE shorter than 23
            ("ffffffffffffffffffffffffffffffff 0014 03", 1, 2), // NOTIFICATION shorter than 21
            ("ffffffffffffffffffffffffffffffff 0017 05", 1, 3), // ROUTE-REFRESH: not supported
            ("ffffffffffffffffffffffffffffffff 0017 09", 1, 3), // unknown type
        ];
        for (h, code, sub) in bad {
            let e = frame_len(&hdr(h)).expect_err(h);
            assert_eq!((e.code, e.subcode), (code, sub), "{h}");
        }
        let e = frame_len(&hdr("ffffffffffffffffffffffffffffffff 0012 04")).unwrap_err();
        assert_eq!(e.data, vec![0x00, 0x12]);
        let e = frame_len(&hdr("ffffffffffffffffffffffffffffffff 0017 09")).unwrap_err();
        assert_eq!(e.data, vec![9]);
        // The buffer must hold exactly the message the header describes.
        let mut k = encode_keepalive();
        k.push(0);
        assert_eq!(decode(&k, true).unwrap_err().subcode, 2);
    }
}
