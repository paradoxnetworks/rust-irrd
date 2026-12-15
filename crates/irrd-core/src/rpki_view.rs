//! The RPKI data in use, indexed for the explorer: VRPs by prefix and by AS, ASPAs both ways, router keys.
use crate::rpki::{Roa, RouterKey};
use crate::Prefix;
use std::collections::{BTreeMap, HashMap};

/// Route origin validation with "invalid" refined: the same valid/invalid/not-found as
/// [`crate::rpki::RoaSet::validate`], invalid split by why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RovState {
    Valid,
    /// Covered, and no covering VRP has the origin (or the origin is an AS_SET).
    InvalidAsn,
    /// A covering VRP has the origin, but its max length is shorter than the prefix.
    InvalidLength,
    NotFound,
}

impl RovState {
    pub fn name(self) -> &'static str {
        match self {
            RovState::Valid => "valid",
            RovState::InvalidAsn => "invalid_asn",
            RovState::InvalidLength => "invalid_length",
            RovState::NotFound => "not_found",
        }
    }
}

/// What the ASPAs say about one AS path hop `a`–`b`; `None` where that AS has no ASPA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HopMark {
    /// `a`'s ASPA lists `b` as a provider.
    pub a_lists_b: Option<bool>,
    /// `b`'s ASPA lists `a` as a provider.
    pub b_lists_a: Option<bool>,
}

/// The VRPs, ASPAs and BGPsec router keys in use, indexed for lookups. Built whole on each change.
#[derive(Default)]
pub struct RpkiView {
    roas: Vec<Roa>,
    /// Per family (IPv4, IPv6): (network, length) to the VRPs there, by ASN then max length.
    by_prefix: [BTreeMap<(u128, u8), Vec<u32>>; 2],
    /// Per family, the lengths that have any VRP, ascending: covering probes only these.
    lengths: [Vec<u8>; 2],
    /// ASN to its VRPs, in prefix order.
    by_asn: HashMap<u32, Vec<u32>>,
    /// Customer AS to its providers, ascending.
    aspas: BTreeMap<u32, Vec<u32>>,
    aspa_expires: BTreeMap<u32, i64>,
    /// Provider AS to the customers whose ASPA lists it, ascending.
    customers: HashMap<u32, Vec<u32>>,
    keys: Vec<RouterKey>,
    keys_by_asn: HashMap<u32, Vec<u32>>,
    /// False when only ROAs are known (restored from storage before the first validator run):
    /// then an AS without an ASPA or router key is unknown, not "has none".
    aspa_loaded: bool,
}

impl RpkiView {
    /// ROAs only, as restored from storage: ASPAs and router keys come with the first validator run.
    pub fn roas_only(roas: &[Roa]) -> RpkiView {
        RpkiView { aspa_loaded: false, ..RpkiView::new(roas, &BTreeMap::new(), &BTreeMap::new(), &[]) }
    }

    /// Whether ASPAs and router keys are loaded; when false, their absence means "unknown".
    pub fn aspa_loaded(&self) -> bool {
        self.aspa_loaded
    }

    pub fn new(roas: &[Roa], aspas: &BTreeMap<u32, Vec<u32>>, aspa_expires: &BTreeMap<u32, i64>, keys: &[RouterKey]) -> RpkiView {
        let mut roas = roas.to_vec();
        roas.sort_by_key(|r| (r.prefix, r.asn, r.max_length));
        let mut v = RpkiView { aspa_expires: aspa_expires.clone(), keys: keys.to_vec(), aspa_loaded: true, ..Default::default() };
        for (i, r) in roas.iter().enumerate() {
            let f = r.prefix.v6 as usize;
            // Sorted input: each bucket is by ASN then max length, each AS's list in prefix order.
            v.by_prefix[f].entry((r.prefix.net, r.prefix.len)).or_default().push(i as u32);
            v.by_asn.entry(r.asn).or_default().push(i as u32);
            if !v.lengths[f].contains(&r.prefix.len) {
                v.lengths[f].push(r.prefix.len);
            }
        }
        for l in &mut v.lengths {
            l.sort_unstable();
        }
        v.roas = roas;
        for (&customer, providers) in aspas {
            let mut p = providers.clone();
            p.sort_unstable();
            p.dedup();
            for &provider in &p {
                v.customers.entry(provider).or_default().push(customer);
            }
            v.aspas.insert(customer, p);
        }
        // The ASPAs are visited in customer order, so each list is ascending already.
        for (i, k) in v.keys.iter().enumerate() {
            v.keys_by_asn.entry(k.asn).or_default().push(i as u32);
        }
        v
    }

    pub fn vrp_count(&self) -> usize {
        self.roas.len()
    }

    /// Customer ASes with an ASPA.
    pub fn aspa_count(&self) -> usize {
        self.aspas.len()
    }

    pub fn router_key_count(&self) -> usize {
        self.keys.len()
    }

    fn at<'a>(&'a self, idx: &'a [u32]) -> impl Iterator<Item = &'a Roa> {
        idx.iter().map(|&i| &self.roas[i as usize])
    }

    /// The VRPs whose prefix contains `p` (itself included), by prefix length, then ASN.
    pub fn covering(&self, p: &Prefix) -> Vec<&Roa> {
        let f = p.v6 as usize;
        let mut out = Vec::new();
        for &len in self.lengths[f].iter().take_while(|&&l| l <= p.len) {
            if let Some(idx) = self.by_prefix[f].get(&(p.truncate(len).net, len)) {
                out.extend(self.at(idx));
            }
        }
        out
    }

    /// The VRPs for prefixes strictly inside `p`, in address order: the first `limit`, and how many there are.
    pub fn more_specific(&self, p: &Prefix, limit: usize) -> (Vec<&Roa>, usize) {
        let r = p.range();
        let (mut out, mut total) = (Vec::new(), 0);
        // Every key from `p`'s network up to its last address with a longer length lies inside `p`.
        for (&(_, len), idx) in self.by_prefix[p.v6 as usize].range((r.first, 0)..=(r.last, u8::MAX)) {
            if len <= p.len {
                continue;
            }
            total += idx.len();
            out.extend(self.at(idx).take(limit.saturating_sub(out.len())));
        }
        (out, total)
    }

    /// The VRPs of an AS, in prefix order.
    pub fn by_asn(&self, asn: u32) -> Vec<&Roa> {
        self.by_asn.get(&asn).map_or_else(Vec::new, |idx| self.at(idx).collect())
    }

    /// The providers of a customer AS and the earliest expiry of its ASPAs, if it has any.
    pub fn aspa(&self, customer: u32) -> Option<(&[u32], Option<i64>)> {
        self.aspas.get(&customer).map(|p| (p.as_slice(), self.aspa_expires.get(&customer).copied()))
    }

    /// The customer ASes whose ASPA lists `provider`, ascending.
    pub fn customers_of(&self, provider: u32) -> &[u32] {
        self.customers.get(&provider).map_or(&[], Vec::as_slice)
    }

    /// The BGPsec router keys of an AS, in export order.
    pub fn router_keys(&self, asn: u32) -> Vec<&RouterKey> {
        self.keys_by_asn.get(&asn).map_or_else(Vec::new, |idx| idx.iter().map(|&i| &self.keys[i as usize]).collect())
    }

    /// Route origin validation of `p` from `origin`; `None` is an AS path ending in an AS_SET, which no VRP
    /// matches. AS0 VRPs never validate.
    pub fn rov(&self, p: &Prefix, origin: Option<u32>) -> RovState {
        let covering = self.covering(p);
        if covering.is_empty() {
            return RovState::NotFound;
        }
        let Some(asn) = origin.filter(|&a| a != 0) else { return RovState::InvalidAsn };
        let mut too_short = false;
        for r in covering.iter().filter(|r| r.asn == asn) {
            if p.len <= r.max_length {
                return RovState::Valid;
            }
            too_short = true;
        }
        if too_short { RovState::InvalidLength } else { RovState::InvalidAsn }
    }

    /// Both directions of a hop: whether `a`'s ASPA lists `b`, and `b`'s lists `a`.
    pub fn aspa_hop(&self, a: u32, b: u32) -> HopMark {
        let lists = |c: u32, p: u32| self.aspas.get(&c).map(|ps| ps.binary_search(&p).is_ok());
        HopMark { a_lists_b: lists(a, b), b_lists_a: lists(b, a) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpki::{RoaSet, RpkiStatus};
    use crate::Prefix;
    use std::collections::BTreeMap;

    fn p(s: &str) -> Prefix {
        Prefix::parse(s).unwrap()
    }

    fn roa(prefix: &str, asn: u32, max_length: u8) -> Roa {
        Roa { prefix: p(prefix), asn, max_length, trust_anchor: "ta".into(), expires: None }
    }

    fn view(roas: &[Roa]) -> RpkiView {
        RpkiView::new(roas, &BTreeMap::new(), &BTreeMap::new(), &[])
    }

    struct Lcg(u64);
    impl Lcg {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 33) % n
        }
    }

    /// A prefix in a small space, so that random VRPs and queries overlap: 10.0.0.0/14 or 2001:db8::/46.
    fn random_prefix(rng: &mut Lcg, lengths: &[u8]) -> Prefix {
        let len = lengths[rng.below(lengths.len() as u64) as usize];
        if rng.below(4) == 0 {
            let len = len + 32;
            let net = (0x2001_0db8u128 << 96) | ((rng.below(1 << 18) as u128) << 78);
            Prefix { v6: true, net, len }.truncate(len)
        } else {
            let net = (10u128 << 24) | rng.below(1 << 18) as u128;
            Prefix { v6: false, net, len }.truncate(len)
        }
    }

    #[test]
    fn rov_refines_invalid() {
        let v = view(&[roa("192.0.2.0/24", 65000, 24)]);
        assert_eq!(v.rov(&p("192.0.2.0/25"), Some(65000)), RovState::InvalidLength);
        assert_eq!(v.rov(&p("192.0.2.0/24"), Some(65001)), RovState::InvalidAsn);
        assert_eq!(v.rov(&p("198.51.100.0/24"), Some(65000)), RovState::NotFound);
        assert_eq!(v.rov(&p("192.0.2.0/24"), None), RovState::InvalidAsn, "an AS_SET origin matches no VRP");
        assert_eq!(v.rov(&p("192.0.2.0/24"), Some(65000)), RovState::Valid);
        assert_eq!(v.rov(&p("198.51.100.0/24"), None), RovState::NotFound);
        assert_eq!(
            [RovState::Valid, RovState::InvalidAsn, RovState::InvalidLength, RovState::NotFound].map(RovState::name),
            ["valid", "invalid_asn", "invalid_length", "not_found"]
        );

        let mut rng = Lcg(7);
        let asns = [0, 1, 64500, 65000, 4200000000];
        let roas: Vec<Roa> = (0..1000)
            .map(|_| {
                let prefix = random_prefix(&mut rng, &[8, 12, 14, 16, 18, 20]);
                let host = if prefix.v6 { 128 } else { 32 };
                let max_length = (prefix.len + rng.below(9) as u8).min(host);
                Roa { prefix, asn: asns[rng.below(5) as usize], max_length, trust_anchor: "ta".into(), expires: None }
            })
            .collect();
        let (v, set) = (view(&roas), RoaSet::new(&roas));
        let mut seen = [0usize; 4];
        for _ in 0..10_000 {
            let q = random_prefix(&mut rng, &[6, 10, 14, 16, 18, 20, 22, 24, 28, 32]);
            let asn = asns[rng.below(5) as usize];
            let (ours, theirs) = (v.rov(&q, Some(asn)), set.validate(&q, asn));
            let same = match ours {
                RovState::Valid => theirs == RpkiStatus::Valid,
                RovState::InvalidAsn | RovState::InvalidLength => theirs == RpkiStatus::Invalid,
                RovState::NotFound => theirs == RpkiStatus::NotFound,
            };
            assert!(same, "{q} AS{asn}: {ours:?} but RoaSet says {theirs:?}");
            if ours == RovState::InvalidLength {
                assert!(v.covering(&q).iter().any(|r| r.asn == asn && r.asn != 0 && r.max_length < q.len), "{q} AS{asn}");
            }
            seen[ours as usize] += 1;
        }
        assert!(seen.iter().all(|&n| n > 100), "every state is exercised: {seen:?}");
    }

    #[test]
    fn covering_and_by_asn_are_sorted() {
        let roas = [roa("10.0.0.0/16", 65002, 24), roa("10.0.0.0/8", 65001, 8), roa("10.0.0.0/16", 65000, 16), roa("10.1.0.0/16", 65000, 16)];
        let v = view(&roas);
        let c: Vec<(String, u32)> = v.covering(&p("10.0.0.0/24")).iter().map(|r| (r.prefix.to_string(), r.asn)).collect();
        assert_eq!(c, [("10.0.0.0/8".into(), 65001), ("10.0.0.0/16".into(), 65000), ("10.0.0.0/16".into(), 65002)]);
        assert_eq!(v.covering(&p("10.0.0.0/16")).len(), 3, "the exact prefix covers itself");
        assert!(v.covering(&p("10.0.0.0/7")).is_empty());
        let a: Vec<String> = v.by_asn(65000).iter().map(|r| r.prefix.to_string()).collect();
        assert_eq!(a, ["10.0.0.0/16", "10.1.0.0/16"]);
        assert!(v.by_asn(1).is_empty());
        assert_eq!(v.vrp_count(), 4);
    }

    #[test]
    fn more_specific_cuts_at_limit() {
        let roas: Vec<Roa> = (0..300u32).map(|i| roa(&format!("10.{}.{}.0/24", i / 256, i % 256), 65000, 24)).collect();
        let mut with_outside = roas.clone();
        with_outside.extend([roa("10.0.0.0/8", 65000, 8), roa("11.0.0.0/24", 65000, 24), roa("2001:db8::/32", 65000, 48)]);
        let v = view(&with_outside);
        let (items, total) = v.more_specific(&p("10.0.0.0/8"), 200);
        assert_eq!((items.len(), total), (200, 300), "the /8 itself and prefixes outside it are left out");
        assert!(items.windows(2).all(|w| w[0].prefix < w[1].prefix), "address order");
        let (items, total) = v.more_specific(&p("0.0.0.0/0"), 5);
        assert_eq!((items.len(), total), (5, 302), "IPv4 only");
        assert_eq!(v.more_specific(&p("::/0"), 10).1, 1);
        assert_eq!(v.more_specific(&p("10.0.1.0/24"), 10).1, 0);
    }

    #[test]
    fn aspa_hop_both_directions() {
        let aspas = BTreeMap::from([(65000, vec![65001]), (65003, vec![65001, 65002])]);
        let expires = BTreeMap::from([(65000, 1_900_000_000)]);
        let keys = [
            RouterKey { asn: 65000, ski: "AB".into(), pubkey: "k1".into(), ta: "ta".into(), expires: None },
            RouterKey { asn: 65001, ski: "CD".into(), pubkey: "k2".into(), ta: "ta".into(), expires: Some(5) },
        ];
        let v = RpkiView::new(&[], &aspas, &expires, &keys);
        assert_eq!(v.aspa_hop(65000, 65001), HopMark { a_lists_b: Some(true), b_lists_a: None });
        assert_eq!(v.aspa_hop(65000, 65002), HopMark { a_lists_b: Some(false), b_lists_a: None });
        assert_eq!(v.aspa_hop(65001, 65000), HopMark { a_lists_b: None, b_lists_a: Some(true) });
        assert_eq!(v.aspa_hop(65003, 65000), HopMark { a_lists_b: Some(false), b_lists_a: Some(false) });
        assert_eq!(v.aspa_hop(1, 2), HopMark { a_lists_b: None, b_lists_a: None });
        assert_eq!(v.aspa(65000), Some((&[65001][..], Some(1_900_000_000))));
        assert_eq!(v.aspa(65003), Some((&[65001, 65002][..], None)));
        assert_eq!(v.aspa(65001), None);
        assert_eq!(v.customers_of(65001), [65000, 65003]);
        assert_eq!(v.customers_of(65002), [65003]);
        assert!(v.customers_of(65000).is_empty());
        assert_eq!(v.router_keys(65001).iter().map(|k| k.ski.as_str()).collect::<Vec<_>>(), ["CD"]);
        assert!(v.router_keys(65002).is_empty());
        assert_eq!((v.aspa_count(), v.router_key_count()), (2, 2));
    }
}
