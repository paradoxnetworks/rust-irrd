//! Test-only: an active BGP speaker with an UPDATE encoder, to feed the receiver (and BIRD, the oracle) over
//! TCP. The receiver itself has no UPDATE encoder; this one exists only under tests/.
#![allow(dead_code)]
use irrd_bgp::wire::{AsPath, Segment};
use irrd_core::Prefix;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

pub const OPEN: u8 = 1;
pub const UPDATE: u8 = 2;
pub const NOTIFICATION: u8 = 3;
pub const KEEPALIVE: u8 = 4;
pub const V4: (u16, u8) = (1, 1);
pub const V6: (u16, u8) = (2, 1);

/// A message: the 16-octet marker, the length, the type and `body`.
pub fn frame(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![0xff; 16];
    m.extend_from_slice(&((19 + body.len()) as u16).to_be_bytes());
    m.push(ty);
    m.extend_from_slice(body);
    m
}

/// An OPEN with 4-byte AS `asn`, the given multiprotocol families, and the 4-byte AS capability.
pub fn open(asn: u32, hold: u16, router_id: u32, families: &[(u16, u8)]) -> Vec<u8> {
    let mut caps = vec![];
    for &(afi, safi) in families {
        caps.extend_from_slice(&[1, 4]);
        caps.extend_from_slice(&afi.to_be_bytes());
        caps.extend_from_slice(&[0, safi]);
    }
    caps.extend_from_slice(&[65, 4]);
    caps.extend_from_slice(&asn.to_be_bytes());
    let my_as = u16::try_from(asn).unwrap_or(23456);
    let mut body = vec![4];
    body.extend_from_slice(&my_as.to_be_bytes());
    body.extend_from_slice(&hold.to_be_bytes());
    body.extend_from_slice(&router_id.to_be_bytes());
    body.extend_from_slice(&[caps.len() as u8 + 2, 2, caps.len() as u8]);
    body.extend_from_slice(&caps);
    frame(OPEN, &body)
}

/// An OPEN of a speaker without the 4-byte AS capability (RFC 6793's OLD speaker): 2-byte AS `asn`.
pub fn open_2byte(asn: u16, hold: u16, router_id: u32, families: &[(u16, u8)]) -> Vec<u8> {
    let mut caps = vec![];
    for &(afi, safi) in families {
        caps.extend_from_slice(&[1, 4]);
        caps.extend_from_slice(&afi.to_be_bytes());
        caps.extend_from_slice(&[0, safi]);
    }
    let mut body = vec![4];
    body.extend_from_slice(&asn.to_be_bytes());
    body.extend_from_slice(&hold.to_be_bytes());
    body.extend_from_slice(&router_id.to_be_bytes());
    body.extend_from_slice(&[caps.len() as u8 + 2, 2, caps.len() as u8]);
    body.extend_from_slice(&caps);
    frame(OPEN, &body)
}

pub fn keepalive() -> Vec<u8> {
    frame(KEEPALIVE, &[])
}

fn attr(flags: u8, ty: u8, v: &[u8]) -> Vec<u8> {
    let mut a = if v.len() > 255 {
        let mut a = vec![flags | 0x10, ty];
        a.extend_from_slice(&(v.len() as u16).to_be_bytes());
        a
    } else {
        vec![flags, ty, v.len() as u8]
    };
    a.extend_from_slice(v);
    a
}

fn nlri(p: &Prefix) -> Vec<u8> {
    let bytes: Vec<u8> = match p.addr() {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    };
    let mut out = vec![p.len];
    out.extend_from_slice(&bytes[..usize::from(p.len).div_ceil(8)]);
    out
}

/// AS_PATH with 4-byte ASes.
pub fn as_path(path: &AsPath) -> Vec<u8> {
    let mut v = vec![];
    for s in &path.0 {
        let (ty, ases) = match s {
            Segment::Set(a) => (1, a),
            Segment::Seq(a) => (2, a),
        };
        v.extend_from_slice(&[ty, ases.len() as u8]);
        for a in ases {
            v.extend_from_slice(&a.to_be_bytes());
        }
    }
    attr(0x40, 2, &v)
}

/// AS_PATH as a 2-byte session carries it: each AS that needs 4 bytes is AS_TRANS (RFC 6793).
pub fn as_path_2byte(path: &AsPath) -> Vec<u8> {
    let mut v = vec![];
    for s in &path.0 {
        let (ty, ases) = match s {
            Segment::Set(a) => (1, a),
            Segment::Seq(a) => (2, a),
        };
        v.extend_from_slice(&[ty, ases.len() as u8]);
        for &a in ases {
            v.extend_from_slice(&u16::try_from(a).unwrap_or(23456).to_be_bytes());
        }
    }
    attr(0x40, 2, &v)
}

/// The path attributes of an announcement on a 2-byte session: ORIGIN IGP, `path` as 2-byte AS_PATH, then
/// AS4_PATH (optional transitive, type 17, 4-byte ASes) if given, NEXT_HOP 127.0.0.1 (IPv4 only), COMMUNITIES.
pub fn attrs_2byte(path: &AsPath, as4: Option<&AsPath>, communities: &[u32], v4: bool) -> Vec<u8> {
    let mut a = attr(0x40, 1, &[0]);
    a.extend(as_path_2byte(path));
    if v4 {
        a.extend(attr(0x40, 3, &[127, 0, 0, 1]));
    }
    if !communities.is_empty() {
        let c: Vec<u8> = communities.iter().flat_map(|c| c.to_be_bytes()).collect();
        a.extend(attr(0xc0, 8, &c));
    }
    if let Some(p) = as4 {
        let mut v = as_path(p);
        // as_path() frames it as AS_PATH (well-known, type 2): AS4_PATH is optional transitive, type 17.
        v[0] = 0xc0 | (v[0] & 0x10);
        v[1] = 17;
        a.extend(v);
    }
    a
}

/// The path attributes of an announcement: ORIGIN IGP, AS_PATH, NEXT_HOP 127.0.0.1 (IPv4 only), COMMUNITIES.
/// IPv6 prefixes go in MP_REACH_NLRI with next hop ::1 (append with `mp_reach`).
pub fn attrs(path: &AsPath, communities: &[u32], v4: bool) -> Vec<u8> {
    let mut a = attr(0x40, 1, &[0]);
    a.extend(as_path(path));
    if v4 {
        a.extend(attr(0x40, 3, &[127, 0, 0, 1]));
    }
    if !communities.is_empty() {
        let c: Vec<u8> = communities.iter().flat_map(|c| c.to_be_bytes()).collect();
        a.extend(attr(0xc0, 8, &c));
    }
    a
}

/// An UPDATE from its three fields.
pub fn update_raw(withdrawn: &[u8], attrs: &[u8], nlri: &[u8]) -> Vec<u8> {
    let mut b = (withdrawn.len() as u16).to_be_bytes().to_vec();
    b.extend_from_slice(withdrawn);
    b.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    b.extend_from_slice(attrs);
    b.extend_from_slice(nlri);
    frame(UPDATE, &b)
}

/// Announce `prefixes` (one family) with `path` and `communities`.
pub fn announce(prefixes: &[Prefix], path: &AsPath, communities: &[u32]) -> Vec<u8> {
    let v6 = prefixes.first().is_some_and(|p| p.v6);
    let packed: Vec<u8> = prefixes.iter().flat_map(nlri).collect();
    if v6 {
        let mut mp = vec![0, 2, 1, 16];
        mp.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        mp.push(0);
        mp.extend_from_slice(&packed);
        let mut a = attrs(path, communities, false);
        a.extend(attr(0x80, 14, &mp));
        update_raw(&[], &a, &[])
    } else {
        update_raw(&[], &attrs(path, communities, true), &packed)
    }
}

/// Announce `prefixes` (one family) on a 2-byte session: `path` as 2-byte AS_PATH, with `as4` as AS4_PATH.
pub fn announce_2byte(prefixes: &[Prefix], path: &AsPath, as4: Option<&AsPath>, communities: &[u32]) -> Vec<u8> {
    let v6 = prefixes.first().is_some_and(|p| p.v6);
    let packed: Vec<u8> = prefixes.iter().flat_map(nlri).collect();
    if v6 {
        let mut mp = vec![0, 2, 1, 16];
        mp.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        mp.push(0);
        mp.extend_from_slice(&packed);
        let mut a = attrs_2byte(path, as4, communities, false);
        a.extend(attr(0x80, 14, &mp));
        update_raw(&[], &a, &[])
    } else {
        update_raw(&[], &attrs_2byte(path, as4, communities, true), &packed)
    }
}

/// Withdraw `prefixes` (one family).
pub fn withdraw(prefixes: &[Prefix]) -> Vec<u8> {
    let packed: Vec<u8> = prefixes.iter().flat_map(nlri).collect();
    if prefixes.first().is_some_and(|p| p.v6) {
        let mut mp = vec![0, 2, 1];
        mp.extend_from_slice(&packed);
        update_raw(&[], &attr(0x80, 15, &mp), &[])
    } else {
        update_raw(&packed, &[], &[])
    }
}

/// Announcements of `prefixes` (one family) in as few UPDATEs as fit in 4096 octets each.
pub fn announce_all(prefixes: &[Prefix], path: &AsPath, communities: &[u32]) -> Vec<Vec<u8>> {
    chunked(prefixes, announce(&[], path, communities).len(), |chunk| announce(chunk, path, communities))
}

/// [`announce_all`] for a 2-byte session, with `as4` as AS4_PATH.
pub fn announce_all_2byte(prefixes: &[Prefix], path: &AsPath, as4: Option<&AsPath>, communities: &[u32]) -> Vec<Vec<u8>> {
    chunked(prefixes, announce_2byte(&[], path, as4, communities).len(), |chunk| announce_2byte(chunk, path, as4, communities))
}

fn chunked(prefixes: &[Prefix], empty: usize, announce: impl Fn(&[Prefix]) -> Vec<u8>) -> Vec<Vec<u8>> {
    let fixed = empty + 40;
    let (mut out, mut chunk, mut size) = (vec![], vec![], fixed);
    for p in prefixes {
        let n = 1 + usize::from(p.len).div_ceil(8);
        if size + n > 4096 {
            out.push(announce(&chunk));
            chunk.clear();
            size = fixed;
        }
        chunk.push(*p);
        size += n;
    }
    if !chunk.is_empty() {
        out.push(announce(&chunk));
    }
    out
}

/// A TCP connection from `from` (any local address if `None`) to `to`.
pub async fn connect(to: SocketAddr, from: Option<IpAddr>) -> std::io::Result<TcpStream> {
    let sock = if to.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    if let Some(ip) = from {
        sock.bind(SocketAddr::new(ip, 0))?;
    }
    sock.connect(to).await
}

pub struct Speaker {
    pub stream: TcpStream,
    buf: Vec<u8>,
    /// Every octet received, in order.
    pub received: Vec<u8>,
}

impl Speaker {
    pub fn new(stream: TcpStream) -> Speaker {
        Speaker { stream, buf: vec![], received: vec![] }
    }

    /// Connect, send an OPEN and wait for the peer's OPEN and KEEPALIVE; then send a KEEPALIVE.
    pub async fn establish(to: SocketAddr, from: Option<IpAddr>, asn: u32, hold: u16, families: &[(u16, u8)]) -> Speaker {
        Speaker::establish_with(to, from, &open(asn, hold, 0x0a00_0001, families)).await
    }

    /// [`Speaker::establish`] with the given OPEN.
    pub async fn establish_with(to: SocketAddr, from: Option<IpAddr>, open: &[u8]) -> Speaker {
        let mut s = Speaker::new(connect(to, from).await.expect("connect"));
        s.send(open).await.expect("send OPEN");
        let m = s.recv().await.expect("an OPEN");
        assert_eq!(m[18], OPEN, "{m:?}");
        let m = s.recv().await.expect("a KEEPALIVE");
        assert_eq!(m[18], KEEPALIVE, "{m:?}");
        s.send(&keepalive()).await.expect("send KEEPALIVE");
        s
    }

    pub async fn send(&mut self, m: &[u8]) -> std::io::Result<()> {
        self.stream.write_all(m).await
    }

    /// The next whole message, or `None` at the end of the stream (or a reset).
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        loop {
            if self.buf.len() >= 19 {
                let len = usize::from(u16::from_be_bytes([self.buf[16], self.buf[17]]));
                if self.buf.len() >= len {
                    return Some(self.buf.drain(..len).collect());
                }
            }
            let mut chunk = [0u8; 4096];
            match self.stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return None,
                Ok(n) => {
                    self.buf.extend_from_slice(&chunk[..n]);
                    self.received.extend_from_slice(&chunk[..n]);
                }
            }
        }
    }

    /// The next message that is not a KEEPALIVE, waiting up to `wait`.
    pub async fn recv_skip_keepalives(&mut self, wait: Duration) -> Option<Vec<u8>> {
        tokio::time::timeout(wait, async {
            loop {
                match self.recv().await {
                    Some(m) if m[18] == KEEPALIVE => continue,
                    other => return other,
                }
            }
        })
        .await
        .ok()
        .flatten()
    }

    /// Read until the end of the stream, up to `wait`; the messages read.
    pub async fn drain(&mut self, wait: Duration) -> Vec<Vec<u8>> {
        let mut out = vec![];
        let _ = tokio::time::timeout(wait, async {
            while let Some(m) = self.recv().await {
                out.push(m);
            }
        })
        .await;
        out
    }
}

/// (code, subcode) of a NOTIFICATION message.
pub fn notification(m: &[u8]) -> (u8, u8) {
    assert_eq!(m[18], NOTIFICATION, "not a NOTIFICATION: {m:?}");
    (m[19], m[20])
}

pub fn seq(ases: &[u32]) -> AsPath {
    AsPath(vec![Segment::Seq(ases.to_vec())])
}

pub fn prefix(s: &str) -> Prefix {
    Prefix::parse(s).unwrap()
}
