//! A port of bgpq4 1.12's prefix-list generation (github.com/bgp/bgpq4, BSD-2-Clause): its radix tree
//! (`sx_prefix.c`: insert, `-R` refine, `-A` aggregate), its prefix-list printers (`printer.c`) and its
//! as-path printers (`-f`, `-G`). Output is meant to be byte-identical to bgpq4's; tests compare with the
//! real bgpq4.
//! Nodes live in an arena; the algorithms, including their quirks, follow the C code line by line.
use crate::Prefix;
use std::fmt::Write;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct P {
    v6: bool,
    addr: [u8; 16],
    masklen: u32,
}

impl P {
    fn from_prefix(p: &Prefix) -> P {
        let mut addr = [0u8; 16];
        if p.v6 {
            addr = p.net.to_be_bytes();
        } else {
            addr[..4].copy_from_slice(&(p.net as u32).to_be_bytes());
        }
        P { v6: p.v6, addr, masklen: p.len as u32 }
    }

    fn nbytes(&self) -> usize {
        if self.v6 {
            16
        } else {
            4
        }
    }

    /// sx_prefix_adjust_masklen
    fn adjust_masklen(&mut self) {
        let nbytes = self.nbytes() as u32;
        if self.masklen == nbytes * 8 {
            return;
        }
        let mut i = nbytes - 1;
        while i > self.masklen / 8 {
            self.addr[i as usize] = 0;
            i -= 1;
        }
        for i in 1..=(8 - self.masklen % 8) {
            self.addr[(self.masklen / 8) as usize] &= (0xffu32 << i) as u8;
        }
    }

    /// sx_prefix_isbitset: bit `n`, counting from 1.
    fn isbitset(&self, n: i64) -> bool {
        let bits = if self.v6 { 128 } else { 32 };
        if !(0..=bits).contains(&n) {
            return false;
        }
        // C's (n - 1) / 8 and % 8 truncate towards zero; n >= 1 at every call site.
        let n = n - 1;
        let s = self.addr[(n / 8) as usize];
        s & (0x80u8 >> (n % 8)) != 0
    }

    /// inet_ntop as glibc formats it.
    fn addr_text(&self) -> String {
        if !self.v6 {
            return Ipv4Addr::new(self.addr[0], self.addr[1], self.addr[2], self.addr[3]).to_string();
        }
        let w: Vec<u16> = (0..8).map(|i| u16::from_be_bytes([self.addr[2 * i], self.addr[2 * i + 1]])).collect();
        // glibc writes an embedded IPv4 address when the longest zero run starts at word 0 and is 6 words
        // long, or 5 words followed by ffff.
        let (mut best, mut cur) = ((0usize, 0usize), (0usize, 0usize));
        for (i, x) in w.iter().enumerate() {
            if *x == 0 {
                if cur.1 == 0 {
                    cur.0 = i;
                }
                cur.1 += 1;
                if cur.1 > best.1 {
                    best = cur;
                }
            } else {
                cur.1 = 0;
            }
        }
        if best.1 >= 2 && best.0 == 0 && (best.1 == 6 || (best.1 == 5 && w[5] == 0xffff)) {
            let v4 = Ipv4Addr::new(self.addr[12], self.addr[13], self.addr[14], self.addr[15]);
            return if best.1 == 5 { format!("::ffff:{v4}") } else { format!("::{v4}") };
        }
        Ipv6Addr::from(self.addr).to_string()
    }

    fn text(&self) -> String {
        format!("{}/{}", self.addr_text(), self.masklen)
    }
}

/// sx_prefix_eqbits: the number of leading bits two prefixes share, bounded by their lengths.
fn eqbits(a: &P, b: &P) -> u32 {
    for i in 0..a.nbytes() {
        if a.addr[i] == b.addr[i] {
            continue;
        }
        let mut j = 0u32;
        while j < 8 && (i as u32) * 8 + j <= a.masklen && (i as u32) * 8 + j <= b.masklen {
            if (a.addr[i] & (0x80 >> j)) != (b.addr[i] & (0x80 >> j)) {
                return i as u32 * 8 + j;
            }
            j += 1;
        }
    }
    a.masklen.min(b.masklen)
}

#[derive(Clone, Debug)]
struct Node {
    parent: Option<usize>,
    l: Option<usize>,
    r: Option<usize>,
    son: Option<usize>,
    glue: bool,
    aggregate: bool,
    low: u32,
    hi: u32,
    prefix: P,
}

impl Node {
    fn new(prefix: P) -> Node {
        Node { parent: None, l: None, r: None, son: None, glue: false, aggregate: false, low: 0, hi: 0, prefix }
    }
}

/// Where a node hangs: the tree's head, or a parent's left or right.
#[derive(Copy, Clone)]
enum Slot {
    Head,
    L(usize),
    R(usize),
}

pub struct Tree {
    v6: bool,
    head: Option<usize>,
    n: Vec<Node>,
}

impl Tree {
    pub fn new(v6: bool) -> Tree {
        Tree { v6, head: None, n: vec![] }
    }

    pub fn is_empty(&self) -> bool {
        self.head.is_none()
    }

    fn alloc(&mut self, p: P) -> usize {
        self.n.push(Node::new(p));
        self.n.len() - 1
    }

    fn set(&mut self, slot: Slot, v: usize) {
        match slot {
            Slot::Head => self.head = Some(v),
            Slot::L(i) => self.n[i].l = Some(v),
            Slot::R(i) => self.n[i].r = Some(v),
        }
    }

    /// bgpq_expander_add_prefix: wrong family or longer than `maxlen` (0: no limit) is ignored.
    pub fn add(&mut self, p: &Prefix, maxlen: u32) {
        if p.v6 != self.v6 || (maxlen != 0 && p.len as u32 > maxlen) {
            return;
        }
        let mut pr = P::from_prefix(p);
        pr.adjust_masklen();
        self.insert(pr);
    }

    /// sx_radix_tree_insert
    fn insert(&mut self, prefix: P) -> usize {
        let Some(head) = self.head else {
            let h = self.alloc(prefix);
            self.head = Some(h);
            return h;
        };
        let mut candidate = Slot::Head;
        let mut chead = head;
        loop {
            let cp = self.n[chead].prefix;
            let eb = eqbits(&prefix, &cp);
            if eb < prefix.masklen && eb < cp.masklen {
                let mut neo = prefix;
                neo.masklen = eb;
                neo.adjust_masklen();
                let ret = self.alloc(prefix);
                let rn = self.alloc(neo);
                if prefix.isbitset(eb as i64 + 1) {
                    self.n[rn].l = Some(chead);
                    self.n[rn].r = Some(ret);
                } else {
                    self.n[rn].l = Some(ret);
                    self.n[rn].r = Some(chead);
                }
                self.n[rn].parent = self.n[chead].parent;
                self.n[chead].parent = Some(rn);
                self.n[ret].parent = Some(rn);
                self.n[rn].glue = true;
                self.set(candidate, rn);
                return ret;
            } else if eb == prefix.masklen && eb < cp.masklen {
                let ret = self.alloc(prefix);
                if cp.isbitset(eb as i64 + 1) {
                    self.n[ret].r = Some(chead);
                } else {
                    self.n[ret].l = Some(chead);
                }
                self.n[ret].parent = self.n[chead].parent;
                self.n[chead].parent = Some(ret);
                self.set(candidate, ret);
                return ret;
            } else if eb == cp.masklen && eb < prefix.masklen {
                let right = prefix.isbitset(eb as i64 + 1);
                let next = if right { self.n[chead].r } else { self.n[chead].l };
                match next {
                    Some(nx) => {
                        candidate = if right { Slot::R(chead) } else { Slot::L(chead) };
                        chead = nx;
                    }
                    None => {
                        let ret = self.alloc(prefix);
                        self.n[ret].parent = Some(chead);
                        if right {
                            self.n[chead].r = Some(ret);
                        } else {
                            self.n[chead].l = Some(ret);
                        }
                        return ret;
                    }
                }
            } else {
                // eb == both lengths: the same prefix.
                self.n[chead].glue = false;
                return chead;
            }
        }
    }

    /// Preorder: node, left, right (sx_radix_node_foreach).
    fn preorder(&self, from: usize, out: &mut Vec<usize>) {
        out.push(from);
        if let Some(l) = self.n[from].l {
            self.preorder(l, out);
        }
        if let Some(r) = self.n[from].r {
            self.preorder(r, out);
        }
    }

    fn set_glue_up_to(&mut self, from: usize, refine: u32) {
        let mut all = vec![];
        self.preorder(from, &mut all);
        for i in all {
            if self.n[i].prefix.masklen <= refine {
                self.n[i].glue = true;
            }
        }
    }

    /// `-R`: sx_radix_tree_refine
    pub fn refine(&mut self, refine: u32) {
        if let Some(h) = self.head {
            self.refine_node(h, refine);
        }
    }

    fn refine_node(&mut self, node: usize, refine: u32) {
        let (glue, ml, l, r) = (self.n[node].glue, self.n[node].prefix.masklen, self.n[node].l, self.n[node].r);
        if !glue && ml < refine {
            self.n[node].aggregate = true;
            self.n[node].low = ml;
            self.n[node].hi = refine;
            if let Some(l) = l {
                self.set_glue_up_to(l, refine);
                self.refine_node(l, refine);
            }
            if let Some(r) = r {
                self.set_glue_up_to(r, refine);
                self.refine_node(r, refine);
            }
        } else if !glue && ml == refine {
            if let Some(l) = l {
                self.refine_node(l, refine);
            }
            if let Some(r) = r {
                self.refine_node(r, refine);
            }
        } else if glue {
            if let Some(r) = r {
                self.refine_node(r, refine);
            }
            if let Some(l) = l {
                self.refine_node(l, refine);
            }
        }
    }

    /// `-A`: sx_radix_tree_aggregate
    pub fn aggregate(&mut self) {
        if let Some(h) = self.head {
            self.aggregate_node(h);
        }
    }

    fn new_son(&mut self, node: usize, hi: u32, low: u32) -> usize {
        let s = self.alloc(self.n[node].prefix);
        self.n[s].aggregate = true;
        self.n[s].hi = hi;
        self.n[s].low = low;
        s
    }

    fn aggregate_node(&mut self, node: usize) {
        if let Some(l) = self.n[node].l {
            self.aggregate_node(l);
        }
        if let Some(r) = self.n[node].r {
            self.aggregate_node(r);
        }
        let (Some(r), Some(l)) = (self.n[node].r, self.n[node].l) else { return };
        let nml = self.n[node].prefix.masklen;
        let (rn, ln) = (self.n[r].clone(), self.n[l].clone());
        let (rml, lml) = (rn.prefix.masklen, ln.prefix.masklen);
        if !rn.aggregate && !ln.aggregate && !rn.glue && !ln.glue && rml == lml {
            if rml == nml + 1 {
                self.n[node].aggregate = true;
                self.n[r].glue = true;
                self.n[l].glue = true;
                self.n[node].hi = rml;
                if self.n[node].glue {
                    self.n[node].glue = false;
                    self.n[node].low = rml;
                } else {
                    self.n[node].low = nml;
                }
            }
            if let (Some(rs), Some(ls)) = (rn.son, ln.son) {
                let (rsn, lsn) = (&self.n[rs], &self.n[ls]);
                if rsn.aggregate && lsn.aggregate && rsn.hi == lsn.hi && rsn.low == lsn.low && rml == nml + 1 && lml == nml + 1 {
                    let (hi, low) = (rsn.hi, rsn.low);
                    let s = self.new_son(node, hi, low);
                    self.n[node].son = Some(s);
                    self.n[rs].glue = true;
                    self.n[ls].glue = true;
                }
            }
        } else if rn.aggregate && ln.aggregate && rn.hi == ln.hi && rn.low == ln.low {
            if rml == nml + 1 && lml == nml + 1 {
                if self.n[node].glue {
                    self.n[r].glue = true;
                    self.n[l].glue = true;
                    self.n[node].aggregate = true;
                    self.n[node].glue = false;
                    self.n[node].hi = rn.hi;
                    self.n[node].low = rn.low;
                } else if rml == rn.low {
                    self.n[r].glue = true;
                    self.n[l].glue = true;
                    self.n[node].aggregate = true;
                    self.n[node].hi = rn.hi;
                    self.n[node].low = nml;
                } else {
                    let s = self.new_son(node, rn.hi, rn.low);
                    self.n[node].son = Some(s);
                    self.n[r].glue = true;
                    self.n[l].glue = true;
                    if let (Some(rs), Some(ls)) = (rn.son, ln.son) {
                        let (rsn, lsn) = (&self.n[rs], &self.n[ls]);
                        if rsn.hi == lsn.hi && rsn.low == lsn.low {
                            let (hi, low) = (rsn.hi, rsn.low);
                            let ss = self.new_son(node, hi, low);
                            self.n[s].son = Some(ss);
                            self.n[rs].glue = true;
                            self.n[ls].glue = true;
                        }
                    }
                }
            }
        } else if let Some(ls) = ln.son.filter(|&ls| rn.aggregate && self.n[ls].aggregate && rn.hi == self.n[ls].hi && rn.low == self.n[ls].low) {
            if rml == nml + 1 && lml == nml + 1 {
                if self.n[node].glue {
                    self.n[r].glue = true;
                    self.n[ls].glue = true;
                    self.n[node].aggregate = true;
                    self.n[node].glue = false;
                    self.n[node].hi = rn.hi;
                    self.n[node].low = rn.low;
                } else {
                    let s = self.new_son(node, rn.hi, rn.low);
                    self.n[node].son = Some(s);
                    self.n[r].glue = true;
                    self.n[ls].glue = true;
                }
            }
        } else if let Some(rs) = rn.son.filter(|&rs| ln.aggregate && self.n[rs].aggregate && ln.hi == self.n[rs].hi && ln.low == self.n[rs].low) {
            if lml == nml + 1 && rml == nml + 1 {
                if self.n[node].glue {
                    self.n[l].glue = true;
                    self.n[rs].glue = true;
                    self.n[node].aggregate = true;
                    self.n[node].glue = false;
                    self.n[node].hi = ln.hi;
                    self.n[node].low = ln.low;
                } else {
                    let s = self.new_son(node, ln.hi, ln.low);
                    self.n[node].son = Some(s);
                    self.n[l].glue = true;
                    self.n[rs].glue = true;
                }
            }
        }
    }

    /// Every node in print order, with its sons after it (the printers' `checkSon`); glue is skipped.
    fn printable(&self) -> Vec<&Node> {
        let mut order = vec![];
        if let Some(h) = self.head {
            self.preorder(h, &mut order);
        }
        let mut out = vec![];
        for i in order {
            let mut cur = Some(i);
            while let Some(c) = cur {
                if !self.n[c].glue {
                    out.push(&self.n[c]);
                }
                cur = self.n[c].son;
            }
        }
        out
    }
}

/// bgpq4's prefix outputs, with its flags.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Format {
    /// default (Cisco IOS prefix-list)
    Cisco,
    /// `-e`
    Arista,
    /// `-J -E`: a route-filter policy
    JuniperRouteFilter,
    /// `-b`
    Bird,
    /// `-K`
    RouterOs6,
    /// `-K7`
    RouterOs7,
    /// `-X`
    IosXr,
    /// `-E`: Cisco extended access-list (IPv4 only)
    CiscoExtAcl,
    /// `-j`
    Json,
    /// `-J`: a prefix-list (bgpq4 refuses `-A` and `-R` with it)
    JuniperPrefixList,
    /// `-J -z`
    JuniperRouteFilterList,
    /// `-N`: Nokia SR OS classic CLI
    Nokia,
    /// `-n`: Nokia SR OS MD-CLI
    NokiaMd,
    /// `-n2`: Nokia SR Linux
    NokiaSrl,
    /// `-U`
    Huawei,
    /// `-u`: Huawei XPL
    HuaweiXpl,
    /// `-B`
    OpenBgpd,
    /// `-B -E`: an OpenBGPD prefix-set
    OpenBgpdPrefixSet,
}

/// bgpq_vendor_t, for the as-path printers (which follow the vendor, not the prefix format) and their
/// error messages.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Vendor {
    Cisco = 0,
    Juniper = 1,
    CiscoXr = 2,
    Json = 3,
    Bird = 4,
    OpenBgpd = 5,
    Nokia = 7,
    Huawei = 8,
    HuaweiXpl = 9,
    Mikrotik6 = 10,
    Mikrotik7 = 11,
    NokiaMd = 12,
    Arista = 13,
    NokiaSrl = 14,
}

fn vendor(format: Format) -> Vendor {
    match format {
        Format::Cisco | Format::CiscoExtAcl => Vendor::Cisco,
        Format::Arista => Vendor::Arista,
        Format::JuniperRouteFilter | Format::JuniperPrefixList | Format::JuniperRouteFilterList => Vendor::Juniper,
        Format::Bird => Vendor::Bird,
        Format::RouterOs6 => Vendor::Mikrotik6,
        Format::RouterOs7 => Vendor::Mikrotik7,
        Format::IosXr => Vendor::CiscoXr,
        Format::Json => Vendor::Json,
        Format::Nokia => Vendor::Nokia,
        Format::NokiaMd => Vendor::NokiaMd,
        Format::NokiaSrl => Vendor::NokiaSrl,
        Format::Huawei => Vendor::Huawei,
        Format::HuaweiXpl => Vendor::HuaweiXpl,
        Format::OpenBgpd | Format::OpenBgpdPrefixSet => Vendor::OpenBgpd,
    }
}

/// bgpq4's output for `prefixes`, as `bgpq4 -4|-6 -A <format> -m maxlen [-R refine] -l name`.
/// `Err` carries bgpq4's fatal message where it refuses the combination.
pub fn generate(prefixes: impl IntoIterator<Item = Prefix>, v6: bool, format: Format, maxlen: u32, refine: Option<u32>, aggregate: bool, name: &str) -> Result<String, String> {
    if format == Format::CiscoExtAcl && v6 {
        return Err("Sorry, ipv6 access-lists not supported for Cisco yet.".into());
    }
    // main.c's checks, in its order.
    if format == Format::JuniperPrefixList {
        if aggregate {
            return Err("Sorry, aggregation (-A) does not work in Juniper prefix-lists. You can try route-filters (-E) or route-filter-lists (-z) instead of prefix-lists.".into());
        }
        if let Some(r) = refine {
            return Err(format!("Sorry, more-specific filters (-R {r}) is not supported for Juniper prefix-lists. Use router-filters (-E) or route-filter-lists (-z) instead"));
        }
    }
    let bits = if v6 { 128 } else { 32 };
    // main.c: a maxlen equal to the address size is no limit.
    let maxlen = if maxlen >= bits { 0 } else { maxlen };
    let mut t = Tree::new(v6);
    for p in prefixes {
        t.add(&p, maxlen);
    }
    if let Some(r) = refine {
        t.refine(r);
    }
    if aggregate {
        t.aggregate();
    }
    Ok(render(&t, v6, format, name))
}

fn render(t: &Tree, v6: bool, format: Format, name: &str) -> String {
    let mut f = String::new();
    let fam = if v6 { "ipv6" } else { "ip" };
    let any = if v6 { "::/0" } else { "0.0.0.0/0" };
    let nodes = t.printable();
    match format {
        Format::Cisco => {
            let _ = writeln!(f, "no {fam} prefix-list {name}");
            if t.is_empty() {
                let _ = writeln!(f, "! generated prefix-list {name} is empty");
                let _ = writeln!(f, "{fam} prefix-list {name} deny {any}");
            }
            for n in nodes {
                let fam = if n.prefix.v6 { "ipv6" } else { "ip" };
                let p = n.prefix.text();
                if n.aggregate {
                    if n.low > n.prefix.masklen {
                        let _ = writeln!(f, "{fam} prefix-list {name} permit {p} ge {} le {}", n.low, n.hi);
                    } else {
                        let _ = writeln!(f, "{fam} prefix-list {name} permit {p} le {}", n.hi);
                    }
                } else {
                    let _ = writeln!(f, "{fam} prefix-list {name} permit {p}");
                }
            }
        }
        Format::Arista => {
            let _ = writeln!(f, "no {fam} prefix-list {name}");
            if t.is_empty() {
                let _ = writeln!(f, "! generated prefix-list {name} is empty");
                let _ = writeln!(f, "{fam} prefix-list {name}\n   seq 1 deny {any}");
            } else {
                let _ = writeln!(f, "{fam} prefix-list {name}");
                for (i, n) in nodes.iter().enumerate() {
                    let seq = i + 1;
                    let p = n.prefix.text();
                    if n.aggregate {
                        if n.low > n.prefix.masklen {
                            let _ = writeln!(f, "    seq {seq} permit {p} ge {} le {}", n.low, n.hi);
                        } else {
                            let _ = writeln!(f, "    seq {seq} permit {p} le {}", n.hi);
                        }
                    } else {
                        let _ = writeln!(f, "    seq {seq} permit {p}");
                    }
                }
            }
        }
        Format::JuniperRouteFilter => {
            let _ = write!(f, "policy-options {{\n policy-statement {name} {{ \nreplace:\n  from {{\n");
            if t.is_empty() {
                let _ = writeln!(f, "    route-filter {}/0 orlonger reject;", if v6 { "::" } else { "0.0.0.0" });
            }
            for n in nodes {
                let p = n.prefix.text();
                if !n.aggregate {
                    let _ = writeln!(f, "    route-filter {p} exact;");
                } else if n.low > n.prefix.masklen {
                    let _ = writeln!(f, "    route-filter {p} prefix-length-range /{}-/{};", n.low, n.hi);
                } else {
                    let _ = writeln!(f, "    route-filter {p} upto /{};", n.hi);
                }
            }
            f.push_str("  }\n }\n}\n");
        }
        Format::Bird => {
            if !t.is_empty() {
                let _ = write!(f, "{name} = [");
                for (i, n) in nodes.iter().enumerate() {
                    let comma = if i > 0 { "," } else { "" };
                    let p = n.prefix.text();
                    if !n.aggregate {
                        let _ = write!(f, "{comma}\n    {p}");
                    } else if n.low > n.prefix.masklen {
                        let _ = write!(f, "{comma}\n    {p}{{{},{}}}", n.low, n.hi);
                    } else {
                        let _ = write!(f, "{comma}\n    {p}{{{},{}}}", n.prefix.masklen, n.hi);
                    }
                }
                f.push_str("\n];\n");
            }
        }
        Format::RouterOs6 | Format::RouterOs7 => {
            if t.is_empty() {
                let _ = writeln!(f, "# generated prefix-list {name} is empty");
            }
            for n in nodes {
                let chain = if n.prefix.v6 { "V6" } else { "V4" };
                let p = n.prefix.text();
                match (format, n.aggregate) {
                    (Format::RouterOs6, true) => {
                        let _ = writeln!(f, "/routing filter add action=accept chain=\"{name}-{chain}\" prefix={p} prefix-length={}-{}", n.low, n.hi);
                    }
                    (Format::RouterOs6, false) => {
                        let _ = writeln!(f, "/routing filter add action=accept chain=\"{name}-{chain}\" prefix={p}");
                    }
                    (_, true) => {
                        let _ = writeln!(f, "/routing filter rule add chain=\"{name}-{chain}\"  rule=\"if (dst in {p} && dst-len in {}-{}) {{accept}}\"", n.low, n.hi);
                    }
                    (_, false) => {
                        let _ = writeln!(f, "/routing filter rule add chain=\"{name}-{chain}\" rule=\"if (dst=={p}) {{accept}}\"");
                    }
                }
            }
        }
        Format::IosXr => {
            let _ = writeln!(f, "no prefix-set {name}");
            let _ = writeln!(f, "prefix-set {name}");
            for (i, n) in nodes.iter().enumerate() {
                let sep = if i > 0 { ",\n " } else { " " };
                let p = n.prefix.text();
                if !n.aggregate {
                    let _ = write!(f, "{sep}{p}");
                } else if n.low > n.prefix.masklen {
                    let _ = write!(f, "{sep}{p} ge {} le {}", n.low, n.hi);
                } else {
                    let _ = write!(f, "{sep}{p} le {}", n.hi);
                }
            }
            f.push_str("\nend-set\n");
        }
        Format::CiscoExtAcl => {
            let _ = writeln!(f, "no ip access-list extended {name}");
            if t.is_empty() {
                let _ = writeln!(f, "! generated access-list {name} is empty");
                let _ = writeln!(f, "ip access-list extended {name} deny any any");
            } else {
                let _ = writeln!(f, "ip access-list extended {name}");
                for n in nodes {
                    ext_acl_line(&mut f, n);
                }
            }
        }
        Format::Json => {
            let _ = write!(f, "{{ \"{name}\": [");
            for (i, n) in nodes.iter().enumerate() {
                let comma = if i > 0 { "," } else { "" };
                let p = format!("{}\\/{}", n.prefix.addr_text(), n.prefix.masklen);
                if !n.aggregate {
                    let _ = write!(f, "{comma}\n    {{ \"prefix\": \"{p}\", \"exact\": true }}");
                } else if n.low > n.prefix.masklen {
                    let _ = write!(f, "{comma}\n    {{ \"prefix\": \"{p}\", \"exact\": false,\n      \"greater-equal\": {}, \"less-equal\": {} }}", n.low, n.hi);
                } else {
                    let _ = write!(f, "{comma}\n    {{ \"prefix\": \"{p}\", \"exact\": false, \"less-equal\": {} }}", n.hi);
                }
            }
            f.push_str("\n] }\n");
        }
        Format::JuniperPrefixList => {
            // bgpq4_print_jprefix prints every non-glue node as it is and never follows sons; without -A
            // and -R (refused above) there are none.
            let _ = write!(f, "policy-options {{\nreplace:\n prefix-list {name} {{\n");
            let mut order = vec![];
            if let Some(h) = t.head {
                t.preorder(h, &mut order);
            }
            for i in order.into_iter().filter(|&i| !t.n[i].glue) {
                let _ = writeln!(f, "    {};", t.n[i].prefix.text());
            }
            f.push_str(" }\n}\n");
        }
        Format::JuniperRouteFilterList => {
            let _ = write!(f, "policy-options {{\nreplace:\n  route-filter-list {name} {{\n");
            if t.is_empty() {
                let _ = writeln!(f, "    {}/0 orlonger reject;", if v6 { "::" } else { "0.0.0.0" });
            }
            for n in nodes {
                let p = n.prefix.text();
                if !n.aggregate {
                    let _ = writeln!(f, "    {p} exact;");
                } else if n.low > n.prefix.masklen {
                    let _ = writeln!(f, "    {p} prefix-length-range /{}-/{};", n.low, n.hi);
                } else {
                    let _ = writeln!(f, "    {p} upto /{};", n.hi);
                }
            }
            f.push_str("  }\n}\n");
        }
        Format::Nokia => {
            let _ = write!(f, "configure router policy-options\nbegin\nno prefix-list \"{name}\"\nprefix-list \"{name}\"\n");
            for n in nodes {
                let p = n.prefix.text();
                if !n.aggregate {
                    let _ = writeln!(f, "    prefix {p} exact");
                } else {
                    let low = if n.low > n.prefix.masklen { n.low } else { n.prefix.masklen };
                    let _ = writeln!(f, "    prefix {p} prefix-length-range {low}-{}", n.hi);
                }
            }
            f.push_str("exit\ncommit\n");
        }
        Format::NokiaMd => {
            let _ = write!(f, "/configure policy-options\ndelete prefix-list \"{name}\"\nprefix-list \"{name}\" {{\n");
            for n in nodes {
                let p = n.prefix.text();
                if !n.aggregate {
                    let _ = write!(f, "    prefix {p} type exact {{\n    }}\n");
                } else if n.low > n.prefix.masklen {
                    let _ = write!(f, "    prefix {p} type range {{\n        start-length {}\n        end-length {}\n    }}\n", n.low, n.hi);
                } else {
                    let _ = write!(f, "    prefix {p} type through {{\n        through-length {}\n    }}\n", n.hi);
                }
            }
            f.push_str("}\n");
        }
        Format::NokiaSrl => {
            let _ = write!(f, "/routing-policy\ndelete prefix-set \"{name}\"\nprefix-set \"{name}\" {{\n");
            for n in nodes {
                let p = n.prefix.text();
                if !n.aggregate {
                    let _ = writeln!(f, "    prefix {p} mask-length-range exact {{ }}");
                } else {
                    let _ = writeln!(f, "    prefix {p} mask-length-range {}..{} {{ }}", n.low.max(n.prefix.masklen), n.hi);
                }
            }
            f.push_str("}\n");
        }
        Format::Huawei => {
            let _ = writeln!(f, "undo ip {fam}-prefix {name}");
            if t.is_empty() {
                let _ = writeln!(f, "ip {fam}-prefix {name} deny {any}");
            }
            for n in nodes {
                let fam = if n.prefix.v6 { "ipv6" } else { "ip" };
                let p = format!("{} {}", n.prefix.addr_text(), n.prefix.masklen);
                if !n.aggregate {
                    let _ = writeln!(f, "ip {fam}-prefix {name} permit {p}");
                } else if n.low > n.prefix.masklen {
                    let _ = writeln!(f, "ip {fam}-prefix {name} permit {p} greater-equal {} less-equal {}", n.low, n.hi);
                } else {
                    let _ = writeln!(f, "ip {fam}-prefix {name} permit {p} less-equal {}", n.hi);
                }
            }
        }
        Format::HuaweiXpl => {
            let _ = writeln!(f, "no xpl {fam}-prefix-list {name}\nxpl {fam}-prefix-list {name}");
            for (i, n) in nodes.iter().enumerate() {
                let sep = if i > 0 { ",\n " } else { " " };
                let p = format!("{} {}", n.prefix.addr_text(), n.prefix.masklen);
                if !n.aggregate {
                    let _ = write!(f, "{sep} {p}");
                } else if n.low > n.prefix.masklen {
                    let _ = write!(f, "{sep} {p} ge {} le {}", n.low, n.hi);
                } else {
                    let _ = write!(f, "{sep} {p} le {}", n.hi);
                }
            }
            f.push_str("\nend-list\n");
        }
        Format::OpenBgpd => {
            // bgpq4_print_openbgpd_prefixlist with no -a: the AS is 0, so an empty list is still printed.
            if t.is_empty() {
                let _ = writeln!(f, "# generated prefix-list {name} (AS 0) is empty");
                f.push_str("# use -a <asn> to generate \"deny from ASN <asn>\" instead of this list\n");
            }
            let quoted = name != "NN";
            if quoted {
                let _ = write!(f, "{name}=\"");
            }
            f.push_str("prefix { ");
            openbgpd_prefixes(&mut f, &nodes);
            f.push_str("\n\t}");
            if quoted {
                f.push('"');
            }
            f.push('\n');
        }
        Format::OpenBgpdPrefixSet => {
            let _ = write!(f, "prefix-set {name} {{");
            openbgpd_prefixes(&mut f, &nodes);
            f.push_str("\n}\n");
        }
    }
    f
}

/// bgpq4_print_openbgpd_prefix
fn openbgpd_prefixes(f: &mut String, nodes: &[&Node]) {
    for n in nodes {
        let p = n.prefix.text();
        if !n.aggregate {
            let _ = write!(f, "\n\t{p}");
        } else if n.low == n.hi {
            let _ = write!(f, "\n\t{p} prefixlen = {}", n.hi);
        } else {
            let low = if n.low > n.prefix.masklen { n.low } else { n.prefix.masklen };
            let _ = write!(f, "\n\t{p} prefixlen {low} - {}", n.hi);
        }
    }
}

/// bgpq4's as-path generations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AsPath {
    /// `-f ASN`: paths received from ASN that end in one of the ASes
    Input,
    /// `-G ASN`: paths that end in one of the ASes
    Output,
}

/// The largest AS number bgpq4's parseasnumber accepts.
pub const MAX_ASN: u32 = 65535 * 65535;

/// bgpq4's output for `bgpq4 <vendor> -f|-G asn -l name AS...`: `asns` are the expanded ASes (bgpq4 drops
/// AS_TRANS, documentation and private ASNs as it adds them; so does this). `Err` is bgpq4's refusal.
pub fn generate_as_path(asns: impl IntoIterator<Item = u32>, kind: AsPath, format: Format, asn: u32, name: &str) -> Result<String, String> {
    if !(1..=MAX_ASN).contains(&asn) {
        return Err(format!("Invalid AS number: {asn}"));
    }
    let v = vendor(format);
    // main.c refuses these before the printers (-e turns on sequencing, which is for prefix-lists only).
    if v == Vendor::Arista {
        return Err("Sorry, prefix-lists sequencing (-s) can't be  used for non prefix-list".into());
    }
    if kind == AsPath::Output {
        match v {
            Vendor::Bird => return Err("Sorry, only prefix-lists and as-paths/as-sets supported for BIRD output".into()),
            Vendor::Json => return Err("Sorry, only prefix-lists and as-paths/as-sets supported for JSON output".into()),
            _ => {}
        }
    }
    // main.c's per-vendor default -W.
    let width = match (kind, v) {
        (AsPath::Input, Vendor::Cisco | Vendor::Mikrotik6 | Vendor::Mikrotik7) => 4,
        (AsPath::Input, Vendor::CiscoXr) => 6,
        (AsPath::Input, Vendor::Juniper | Vendor::Nokia | Vendor::NokiaMd | Vendor::NokiaSrl) => 8,
        (AsPath::Input, Vendor::Bird) => 10,
        (AsPath::Output, Vendor::Cisco) => 5,
        (AsPath::Output, Vendor::CiscoXr) => 7,
        // bgpq_expander_init's default.
        _ => 8,
    };
    let mut list: std::collections::BTreeSet<u32> = asns.into_iter().filter(|&a| !special_asn(a)).collect();
    let mut f = String::new();
    // Each line holds up to `width` ASes.
    let chunks = |list: &std::collections::BTreeSet<u32>| -> Vec<Vec<u32>> { list.iter().copied().collect::<Vec<_>>().chunks(width).map(<[u32]>::to_vec).collect() };
    let join = |c: &[u32], sep: &str| c.iter().map(u32::to_string).collect::<Vec<_>>().join(sep);
    match (kind, v) {
        (_, Vendor::Cisco) => {
            let _ = writeln!(f, "no ip as-path access-list {name}");
            if list.is_empty() {
                let _ = writeln!(f, "ip as-path access-list {name} deny .*");
                return Ok(f);
            }
            if list.remove(&asn) {
                match kind {
                    AsPath::Input => writeln!(f, "ip as-path access-list {name} permit ^{asn}(_{asn})*$"),
                    AsPath::Output => writeln!(f, "ip as-path access-list {name} permit ^(_{asn})*$"),
                }
                .ok();
            }
            for c in chunks(&list) {
                match kind {
                    AsPath::Input => writeln!(f, "ip as-path access-list {name} permit ^{asn}(_[0-9]+)*_({})$", join(&c, "|")),
                    AsPath::Output => writeln!(f, "ip as-path access-list {name} permit ^(_[0-9]+)*_({})$", join(&c, "|")),
                }
                .ok();
            }
        }
        (_, Vendor::CiscoXr) => {
            let _ = write!(f, "as-path-set {name}");
            // The -f printer starts with comma = 1, so its first regex always follows a comma.
            let mut comma = kind == AsPath::Input;
            if list.remove(&asn) {
                match kind {
                    AsPath::Input => write!(f, "\n  ios-regex '^{asn}(_{asn})*$'"),
                    AsPath::Output => write!(f, "\n  ios-regex '^(_{asn})*$'"),
                }
                .ok();
                comma = true;
            }
            for c in chunks(&list) {
                let lead = if comma { "," } else { "" };
                match kind {
                    AsPath::Input => write!(f, "{lead}\n  ios-regex '^{asn}(_[0-9]+)*_({})$'", join(&c, "|")),
                    AsPath::Output => write!(f, "{lead}\n  ios-regex '^(_[0-9]+)*_({})$'", join(&c, "|")),
                }
                .ok();
                comma = true;
            }
            f.push_str("\nend-set\n");
        }
        (_, Vendor::Juniper) => {
            let _ = write!(f, "policy-options {{\nreplace:\n as-path-group {name} {{\n");
            let mut line = 0;
            if list.remove(&asn) {
                let _ = writeln!(f, "  as-path a{line} \"^{asn}({asn})*$\";");
                line += 1;
            }
            let cs = chunks(&list);
            for c in &cs {
                match kind {
                    AsPath::Input => writeln!(f, "  as-path a{line} \"^{asn}(.)*({})$\";", join(c, "|")),
                    AsPath::Output => writeln!(f, "  as-path a{line} \"^(.)*({})$\";", join(c, "|")),
                }
                .ok();
                line += 1;
            }
            if line == 0 {
                // The two printers indent this differently.
                f.push_str(if kind == AsPath::Input { "  as-path aNone \"!.*\";\n" } else { " as-path aNone \"!.*\";\n" });
            }
            f.push_str(" }\n}\n");
        }
        (AsPath::Input, Vendor::Bird) => {
            let _ = write!(f, "{name} = [");
            if list.is_empty() {
                f.push_str("];\n");
                return Ok(f);
            }
            for (i, c) in chunks(&list).iter().enumerate() {
                let _ = write!(f, "{}\n    {}", if i > 0 { "," } else { "" }, join(c, ", "));
            }
            f.push_str("\n];\n");
        }
        (AsPath::Input, Vendor::Json) => {
            let _ = write!(f, "{{\"{name}\": [");
            for (i, c) in chunks(&list).iter().enumerate() {
                let _ = write!(f, "{}\n  {}", if i > 0 { "," } else { "" }, join(c, ","));
            }
            f.push_str("\n]}\n");
        }
        (_, Vendor::OpenBgpd) => {
            let dir = if kind == AsPath::Input { "from" } else { "to" };
            if list.is_empty() {
                let _ = writeln!(f, "deny {dir} AS {asn}");
            }
            for a in &list {
                let _ = writeln!(f, "allow {dir} AS {asn} AS {a}");
            }
        }
        (_, Vendor::Nokia) => {
            match kind {
                AsPath::Input => write!(f, "configure router policy-options\nbegin\nno as-path-group \"{name}\"\n"),
                AsPath::Output => write!(f, "configure router policy-options\nbegin\nno as-path-group\"{name}\"\n"),
            }
            .ok();
            let _ = writeln!(f, "as-path-group \"{name}\"");
            let mut line = 1;
            if list.remove(&asn) {
                let _ = writeln!(f, "  entry {line} expression \"{asn}+\"");
                line += 1;
            }
            for c in chunks(&list) {
                match kind {
                    AsPath::Input => writeln!(f, "  entry {line} expression \"{asn}.*[{}]\"", join(&c, " ")),
                    AsPath::Output => writeln!(f, "  entry {line} expression \".*[{}]\"", join(&c, " ")),
                }
                .ok();
                line += 1;
            }
            if kind == AsPath::Input {
                f.push_str("exit\ncommit\n");
            }
        }
        (_, Vendor::NokiaMd) => {
            let _ = write!(f, "/configure policy-options\ndelete as-path-group \"{name}\"\nas-path-group \"{name}\" {{\n");
            let mut line = 1;
            if list.remove(&asn) {
                let _ = write!(f, "  entry {line} {{\n    expression \"{asn}+\"\n  }}\n");
                line += 1;
            }
            for c in chunks(&list) {
                match kind {
                    AsPath::Input => write!(f, "  entry {line} {{\n    expression \"{asn}.*[{}]\"\n  }}\n", join(&c, " ")),
                    AsPath::Output => write!(f, "  entry {line} {{\n    expression \".*[{}]\"\n  }}\n", join(&c, " ")),
                }
                .ok();
                line += 1;
            }
            f.push_str("}\n");
        }
        (_, Vendor::Huawei) => {
            let _ = writeln!(f, "undo ip as-path-filter {name}");
            // -f checks for an empty list before taking the AS itself out, -G after.
            if kind == AsPath::Input && list.is_empty() {
                let _ = writeln!(f, "ip as-path-filter {name} deny .*");
                return Ok(f);
            }
            if list.remove(&asn) {
                match kind {
                    AsPath::Input => writeln!(f, "ip as-path-filter {name} permit ^{asn}(_{asn})*$"),
                    AsPath::Output => writeln!(f, "ip as-path-filter {name} permit ^(_{asn})*$"),
                }
                .ok();
            }
            if kind == AsPath::Output && list.is_empty() {
                let _ = writeln!(f, "ip as-path-filter {name} deny .*");
                return Ok(f);
            }
            for c in chunks(&list) {
                match kind {
                    AsPath::Input => writeln!(f, "ip as-path-filter {name} permit ^{asn}(_[0-9]+)*_({})$", join(&c, "|")),
                    AsPath::Output => writeln!(f, "ip as-path-filter {name} permit ^(_[0-9]+)*_({})$", join(&c, "|")),
                }
                .ok();
            }
        }
        (_, Vendor::HuaweiXpl) => {
            let _ = write!(f, "xpl as-path-list {name}");
            let mut comma = kind == AsPath::Input;
            if list.remove(&asn) {
                match kind {
                    AsPath::Input => write!(f, "\n  regular ^{asn}(_{asn})*$"),
                    AsPath::Output => write!(f, "\n  regular ^(_{asn})*$"),
                }
                .ok();
                comma = true;
            }
            for c in chunks(&list) {
                let lead = if comma { "," } else { "" };
                match kind {
                    AsPath::Input => write!(f, "{lead}\n  regular ^{asn}(_[0-9]+)*_({})$", join(&c, "|")),
                    AsPath::Output => write!(f, "{lead}\n  regular ^(_[0-9]+)*_({})$", join(&c, "|")),
                }
                .ok();
                comma = true;
            }
            f.push_str("\nend-list\n");
        }
        // bgpq4_print_aspath / _oaspath: "Unknown vendor %i".
        _ => return Err(format!("Unknown vendor {}", v as u32)),
    }
    Ok(f)
}

/// bgpq_expander_add_as: bgpq4 refuses these ASes (AS_TRANS, documentation and private ranges).
pub fn special_asn(asn: u32) -> bool {
    asn == 23456 || asn >= 4_200_000_000 || (64496..=65551).contains(&asn)
}

/// bgpq4_print_ceacl: IPv4 only, with 32-bit masks as the C code computes them.
fn ext_acl_line(f: &mut String, n: &Node) {
    let ip = |v: u32| Ipv4Addr::from(v).to_string();
    let addr = ip(u32::from_be_bytes([n.prefix.addr[0], n.prefix.addr[1], n.prefix.addr[2], n.prefix.addr[3]]));
    let ml = n.prefix.masklen;
    let shr = |x: u32| if x >= 32 { 0 } else { 0xffff_ffffu32 >> x };
    let shl = |x: u32| if x >= 32 { 0 } else { 0xffff_ffffu32 << x };
    if n.aggregate {
        let wild2 = if n.hi == 32 { 0 } else { shr(n.hi) };
        let wildaddr = shr(ml) & !wild2;
        let mask = if n.low == 32 { 0xffff_ffff } else { shl(32 - n.low) };
        let wildmask = shr(n.low) & !wild2;
        if wildaddr != 0 {
            let _ = write!(f, " permit ip {addr} {} ", ip(wildaddr));
        } else {
            let _ = write!(f, " permit ip host {addr} ");
        }
        if wildmask != 0 {
            let _ = writeln!(f, "{} {}", ip(mask), ip(wildmask));
        } else {
            let _ = writeln!(f, "host {}", ip(mask));
        }
    } else {
        let netmask = if ml == 32 { 0 } else { shl(32 - ml) };
        let _ = writeln!(f, " permit ip host {addr} host {}", ip(netmask));
    }
}

#[cfg(test)]
mod tests;
