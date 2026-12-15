#![forbid(unsafe_code)]
//! A receive-only BGP-4 speaker that takes full tables from route collectors.
//!
//! [`wire`] is the message codec: it parses OPEN, UPDATE, NOTIFICATION and KEEPALIVE messages (a port of
//! OpenBGPD's parsing) and encodes the only messages the receiver sends: OPEN, KEEPALIVE and
//! NOTIFICATION. There is no UPDATE encoder: the receiver never announces a route.
//!
//! [`rib`] holds the routes the sessions received, with interned AS paths, for the RPKI explorer.
//!
//! [`session`] runs the passive sessions: [`start`] listens, accepts only the configured neighbours and
//! fills the RIB it returns.

pub mod wire;
pub mod rib;
pub mod session;

pub use rib::BgpView;
pub use session::serve;

use std::net::{IpAddr, Ipv4Addr};
use tokio_util::sync::CancellationToken;

/// The receiver's settings, the daemon's `[bgp]` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Addresses to listen on, e.g. `"[::]:1179"`. Empty: off.
    pub listen: Vec<String>,
    pub local_as: u32,
    pub router_id: Ipv4Addr,
    /// The hold time offered in our OPEN, seconds; the session uses the smaller of it and the peer's.
    pub hold_time: u16,
    /// Prefixes one session may hold; one more sends Cease (6/1) and drops the session's routes.
    pub max_prefixes: usize,
    /// The RIB's estimated heap, all sessions together ([`rib::Rib::bytes`]): when an UPDATE takes it past
    /// this, the session with the largest share ([`rib::Rib::share`]) gets Cease (6/8, out of resources) and
    /// its routes go at once. The daemon's `bgp.max_rib_mb`.
    pub max_rib_bytes: usize,
    /// Communities that mark a blackhole route besides RFC 7999's 65535:666, as `(asn << 16) | value`:
    /// routes carrying one are not stored. The daemon's `bgp.blackhole_communities`.
    pub blackhole_communities: Vec<u32>,
    pub neighbors: Vec<Neighbor>,
}

impl Default for Config {
    fn default() -> Self {
        Config { listen: vec![], local_as: 0, router_id: Ipv4Addr::UNSPECIFIED, hold_time: 90, max_prefixes: 1_500_000, max_rib_bytes: 600 << 20, blackhole_communities: vec![], neighbors: vec![] }
    }
}

/// A peer allowed to connect: connections from any other address are closed unread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    /// The session's name in the RIB, the logs and the metrics' `session` label.
    pub name: String,
    pub address: IpAddr,
    pub remote_as: u32,
}

/// Listen on `cfg.listen` and run a session for each configured neighbour that connects, until `cancel`.
/// Must be called within the daemon's tokio runtime. Fails if an address can't be bound.
pub fn start(cfg: Config, cancel: CancellationToken) -> std::io::Result<BgpView> {
    let view = BgpView::new();
    let neighbors = cfg.neighbors.len();
    let bound = serve(cfg, view.clone(), cancel)?;
    tracing::info!(?bound, neighbors, "BGP listening");
    Ok(view)
}
