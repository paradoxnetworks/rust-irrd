//! Shared domain types: object classes, AS numbers and IP ranges.
pub mod hash;
pub mod rpki;
pub mod rpki_view;
pub mod scope;
pub mod bgpq4;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

macro_rules! object_classes {
    ($($var:ident = $id:literal, $name:literal, $gql:literal;)*) => {
        /// The 19 RPSL classes IRRd stores. The discriminant is persisted in index keys: never renumber.
        #[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[repr(u8)]
        pub enum ObjectClass { $($var = $id),* }
        impl ObjectClass {
            pub const ALL: &'static [ObjectClass] = &[$(ObjectClass::$var),*];
            pub fn name(self) -> &'static str { match self { $(ObjectClass::$var => $name),* } }
            /// Name of the GraphQL type, identical to IRRd's Python class name.
            pub fn graphql_type(self) -> &'static str { match self { $(ObjectClass::$var => $gql),* } }
            pub fn from_name(s: &str) -> Option<Self> { match s { $($name => Some(ObjectClass::$var),)* _ => None } }
            pub fn from_id(i: u8) -> Option<Self> { match i { $($id => Some(ObjectClass::$var),)* _ => None } }
        }
    };
}
object_classes! {
    AsBlock = 1, "as-block", "RPSLAsBlock";
    AsSet = 2, "as-set", "RPSLAsSet";
    AutNum = 3, "aut-num", "RPSLAutNum";
    Domain = 4, "domain", "RPSLDomain";
    FilterSet = 5, "filter-set", "RPSLFilterSet";
    InetRtr = 6, "inet-rtr", "RPSLInetRtr";
    Inet6Num = 7, "inet6num", "RPSLInet6Num";
    Inetnum = 8, "inetnum", "RPSLInetnum";
    Irt = 9, "irt", "RPSLIrt";
    KeyCert = 10, "key-cert", "RPSLKeyCert";
    Mntner = 11, "mntner", "RPSLMntner";
    Organisation = 12, "organisation", "RPSLOrganisation";
    PeeringSet = 13, "peering-set", "RPSLPeeringSet";
    Person = 14, "person", "RPSLPerson";
    Role = 15, "role", "RPSLRole";
    Route = 16, "route", "RPSLRoute";
    RouteSet = 17, "route-set", "RPSLRouteSet";
    Route6 = 18, "route6", "RPSLRoute6";
    RtrSet = 19, "rtr-set", "RPSLRtrSet";
}
impl fmt::Display for ObjectClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Parse `AS65000`, `as65000`, `AS1.10` (asdot) into a 32-bit AS number.
/// With `permit_plain`, a bare `65000` is accepted too.
pub fn parse_asn(value: &str, permit_plain: bool) -> Result<u32, String> {
    let v = value.trim();
    let digits = match v.get(..2) {
        Some(p) if p.eq_ignore_ascii_case("as") => &v[2..],
        _ if permit_plain => v,
        _ => return Err(format!("Invalid AS number {}: must start with \"AS\"", v.to_uppercase())),
    };
    let bad = || format!("Invalid AS number {}: number part is not numeric or out of range", v.to_uppercase());
    if let Some((high, low)) = digits.split_once('.') {
        let (h, l): (u32, u32) = (high.parse().map_err(|_| bad())?, low.parse().map_err(|_| bad())?);
        if h > 65535 || l > 65535 {
            return Err(bad());
        }
        return Ok(h << 16 | l);
    }
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    digits.parse::<u32>().map_err(|_| bad())
}

/// An inclusive address range in one address family. All CIDR prefixes and inetnum ranges fit this.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IpRange {
    pub v6: bool,
    pub first: u128,
    pub last: u128,
}

fn bits(v6: bool) -> u8 {
    if v6 { 128 } else { 32 }
}

fn to_num(ip: IpAddr) -> (bool, u128) {
    match ip {
        IpAddr::V4(a) => (false, u32::from(a) as u128),
        IpAddr::V6(a) => (true, u128::from(a)),
    }
}

fn host_mask(v6: bool, len: u8) -> u128 {
    let host = bits(v6) - len;
    if host == 0 { 0 } else if host == 128 { u128::MAX } else { (1u128 << host) - 1 }
}

impl IpRange {
    pub fn new(first: IpAddr, last: IpAddr) -> Option<Self> {
        let (a, f) = to_num(first);
        let (b, l) = to_num(last);
        (a == b && f <= l).then_some(IpRange { v6: a, first: f, last: l })
    }

    /// Smallest CIDR prefix containing this range; identical to the range when it is a CIDR block.
    pub fn cover(&self) -> Prefix {
        let width = bits(self.v6);
        let diff = self.first ^ self.last;
        let len = if diff == 0 { width } else { width - (128 - diff.leading_zeros()) as u8 };
        Prefix { v6: self.v6, net: self.first & !host_mask(self.v6, len), len }
    }
}

/// A canonical CIDR prefix: `net` has no host bits set.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Prefix {
    pub v6: bool,
    pub net: u128,
    pub len: u8,
}

impl Prefix {
    pub fn new(ip: IpAddr, len: u8) -> Option<Self> {
        let (v6, net) = to_num(ip);
        (len <= bits(v6) && net & host_mask(v6, len) == 0).then_some(Prefix { v6, net, len })
    }

    /// Parse `a.b.c.d/len`, `a:b::/len` or a bare address (a host prefix).
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().split_once('/') {
            Some((ip, len)) => {
                if len.is_empty() || !len.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                Prefix::new(ip.parse().ok().or_else(|| dotted_decimal(ip))?, len.parse().ok()?)
            }
            None => {
                let ip: IpAddr = s.trim().parse().ok().or_else(|| dotted_decimal(s.trim()))?;
                Prefix::new(ip, if ip.is_ipv6() { 128 } else { 32 })
            }
        }
    }

    pub fn range(&self) -> IpRange {
        IpRange { v6: self.v6, first: self.net, last: self.net | host_mask(self.v6, self.len) }
    }

    /// The enclosing prefix of `len` bits; `len` must not exceed this prefix' length.
    pub fn truncate(&self, len: u8) -> Prefix {
        Prefix { v6: self.v6, net: self.net & !host_mask(self.v6, len), len }
    }

    pub fn addr(&self) -> IpAddr {
        addr(self.v6, self.net)
    }
}

/// `a.b.c.d` with leading zeros (`07.35.33.0`), which std rejects. IRRd parses with IPy, which reads
/// each octet as decimal and normalises the prefix (`7.35.33.0/27`), so such routes are accepted there.
fn dotted_decimal(s: &str) -> Option<IpAddr> {
    let mut o = [0u8; 4];
    let mut parts = s.split('.');
    for b in &mut o {
        let p = parts.next()?;
        if p.is_empty() || !p.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        *b = p.parse().ok()?;
    }
    parts.next().is_none().then_some(IpAddr::V4(Ipv4Addr::from(o)))
}

/// Remove `user:password@` from every URL in `s`, for text shown to anyone (status pages, the dashboard):
/// an operator may put credentials in a mirror URL, and errors often quote the URL.
pub fn redact_url_credentials(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains("://") || !s.contains('@') {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("://") {
        out.push_str(&rest[..i + 3]);
        rest = &rest[i + 3..];
        // A password may hold '/', '?', '#', quotes or brackets, so only whitespace (which a URL can't
        // contain) ends the token: mask up to its last '@'. That also masks a path containing '@', or
        // text glued to the URL, which only costs readability.
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        if let Some(at) = rest[..end].rfind('@') {
            out.push_str("***@");
            rest = &rest[at + 1..];
        }
    }
    out.push_str(rest);
    std::borrow::Cow::Owned(out)
}

pub fn addr(v6: bool, n: u128) -> IpAddr {
    if v6 { IpAddr::V6(Ipv6Addr::from(n)) } else { IpAddr::V4(Ipv4Addr::from(n as u32)) }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr(), self.len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asn_parsing() {
        assert_eq!(parse_asn("AS65000", false), Ok(65000));
        assert_eq!(parse_asn("as4294967295", false), Ok(u32::MAX));
        assert_eq!(parse_asn("AS1.10", false), Ok(65546));
        assert_eq!(parse_asn("65000", true), Ok(65000));
        assert!(parse_asn("65000", false).is_err());
        assert!(parse_asn("AS4294967296", false).is_err());
        assert!(parse_asn("AS", false).is_err());
        assert!(parse_asn("AS-FOO", false).is_err());
        assert!(parse_asn("AS+1", false).is_err());
        assert!(parse_asn("é1", false).is_err(), "non-ascii must not panic on slicing");
    }

    #[test]
    fn url_credentials_redacted() {
        assert_eq!(redact_url_credentials("ftp://anon:s3cret@ftp.example.net/db.gz"), "ftp://***@ftp.example.net/db.gz");
        assert_eq!(
            redact_url_credentials("GET https://u:p@a.example/x: 404, then ftp://b.example/y"),
            "GET https://***@a.example/x: 404, then ftp://b.example/y"
        );
        for pw in ["pa/ss", "pa?ss", "pa#ss", "p@ss", "pa'ss", "pa\"ss", "pa)ss", "pa]ss", "pa>ss"] {
            let text = format!("error fetching 'https://user:{pw}@host.example/db.gz': refused");
            let r = redact_url_credentials(&text);
            assert!(!r.contains("pa") && !r.contains("ss@") && r.contains("host.example/db.gz"), "{pw}: {r}");
        }
        assert_eq!(redact_url_credentials("mail lee@example.net"), "mail lee@example.net");
    }

    #[test]
    fn prefixes() {
        let p = Prefix::parse("192.0.2.0/24").unwrap();
        assert_eq!(p.to_string(), "192.0.2.0/24");
        assert_eq!(p.range().last, u32::from(Ipv4Addr::new(192, 0, 2, 255)) as u128);
        assert!(Prefix::parse("192.0.2.1/24").is_none(), "host bits rejected");
        assert!(Prefix::parse("192.0.2.0/33").is_none());
        assert_eq!(Prefix::parse("192.0.2.1").unwrap().len, 32);
        assert_eq!(Prefix::parse("2001:DB8::/32").unwrap().to_string(), "2001:db8::/32");
        assert_eq!(Prefix::parse("0.0.0.0/0").unwrap().range().last, u32::MAX as u128);
        assert_eq!(Prefix::parse("::/0").unwrap().range().last, u128::MAX);
        // IPy (IRRd) reads leading-zero octets as decimal: BELL's `route: 07.35.33.0/27`.
        assert_eq!(Prefix::parse("07.35.33.0/27").unwrap().to_string(), "7.35.33.0/27");
        assert_eq!(Prefix::parse("010.0.0.0/8").unwrap().to_string(), "10.0.0.0/8", "decimal, not octal");
        for bad in ["256.0.0.0/8", "1.2.3/24", "1.2.3.4.5/32", "1..2.3/32", "+1.2.3.0/24"] {
            assert!(Prefix::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn cover_of_range() {
        let r = IpRange::new("192.0.2.1".parse().unwrap(), "192.0.2.200".parse().unwrap()).unwrap();
        assert_eq!(r.cover().to_string(), "192.0.2.0/24");
        let r = Prefix::parse("10.0.0.0/8").unwrap().range();
        assert_eq!(r.cover().to_string(), "10.0.0.0/8");
        let r = IpRange::new("0.0.0.0".parse().unwrap(), "255.255.255.255".parse().unwrap()).unwrap();
        assert_eq!(r.cover().len, 0);
        let r = IpRange::new("1.2.3.4".parse().unwrap(), "1.2.3.4".parse().unwrap()).unwrap();
        assert_eq!(r.cover().len, 32);
    }
}
