//! rsync's checksums for protocol 27: openrsync `hash.c` (`hash_fast`, `hash_slow`, `hash_file_*`) and
//! `md4.c`. MD4 is rsync's block and file checksum here, not a security primitive: the data it covers is
//! validated by the RPKI signatures afterwards.

/// MD4 (RFC 1320).
#[derive(Clone)]
pub(crate) struct Md4 {
    state: [u32; 4],
    buf: [u8; 64],
    buf_len: usize,
    len: u64,
}

impl Md4 {
    pub(crate) fn new() -> Md4 {
        Md4 { state: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476], buf: [0; 64], buf_len: 0, len: 0 }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let n = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + n].copy_from_slice(&data[..n]);
            self.buf_len += n;
            data = &data[n..];
            if self.buf_len < 64 {
                return;
            }
            let b = self.buf;
            self.block(&b);
            self.buf_len = 0;
        }
        while data.len() >= 64 {
            let (b, rest) = data.split_at(64);
            self.block(b.try_into().expect("64 bytes"));
            data = rest;
        }
        self.buf[..data.len()].copy_from_slice(data);
        self.buf_len = data.len();
    }

    pub(crate) fn finish(mut self) -> [u8; 16] {
        let bits = self.len.wrapping_mul(8);
        let pad_len = if self.buf_len < 56 { 56 - self.buf_len } else { 120 - self.buf_len };
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        pad[pad_len..pad_len + 8].copy_from_slice(&bits.to_le_bytes());
        // `update` would count the padding into `len`; that no longer matters.
        self.update(&pad[..pad_len + 8]);
        debug_assert_eq!(self.buf_len, 0);
        let mut out = [0u8; 16];
        for (o, s) in out.chunks_exact_mut(4).zip(self.state) {
            o.copy_from_slice(&s.to_le_bytes());
        }
        out
    }

    fn block(&mut self, b: &[u8; 64]) {
        let mut x = [0u32; 16];
        for (w, c) in x.iter_mut().zip(b.chunks_exact(4)) {
            *w = u32::from_le_bytes(c.try_into().expect("4 bytes"));
        }
        let [mut a, mut b2, mut c, mut d] = self.state;
        let f = |x: u32, y: u32, z: u32| (x & y) | (!x & z);
        let g = |x: u32, y: u32, z: u32| (x & y) | (x & z) | (y & z);
        let h = |x: u32, y: u32, z: u32| x ^ y ^ z;
        for &i in &[0usize, 4, 8, 12] {
            a = a.wrapping_add(f(b2, c, d)).wrapping_add(x[i]).rotate_left(3);
            d = d.wrapping_add(f(a, b2, c)).wrapping_add(x[i + 1]).rotate_left(7);
            c = c.wrapping_add(f(d, a, b2)).wrapping_add(x[i + 2]).rotate_left(11);
            b2 = b2.wrapping_add(f(c, d, a)).wrapping_add(x[i + 3]).rotate_left(19);
        }
        const K2: u32 = 0x5a82_7999;
        for i in 0..4 {
            a = a.wrapping_add(g(b2, c, d)).wrapping_add(x[i]).wrapping_add(K2).rotate_left(3);
            d = d.wrapping_add(g(a, b2, c)).wrapping_add(x[i + 4]).wrapping_add(K2).rotate_left(5);
            c = c.wrapping_add(g(d, a, b2)).wrapping_add(x[i + 8]).wrapping_add(K2).rotate_left(9);
            b2 = b2.wrapping_add(g(c, d, a)).wrapping_add(x[i + 12]).wrapping_add(K2).rotate_left(13);
        }
        const K3: u32 = 0x6ed9_eba1;
        for &i in &[0usize, 2, 1, 3] {
            a = a.wrapping_add(h(b2, c, d)).wrapping_add(x[i]).wrapping_add(K3).rotate_left(3);
            d = d.wrapping_add(h(a, b2, c)).wrapping_add(x[i + 8]).wrapping_add(K3).rotate_left(9);
            c = c.wrapping_add(h(d, a, b2)).wrapping_add(x[i + 4]).wrapping_add(K3).rotate_left(11);
            b2 = b2.wrapping_add(h(c, d, a)).wrapping_add(x[i + 12]).wrapping_add(K3).rotate_left(15);
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b2);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
    }
}

/// openrsync `hash_fast` (rsync `get_checksum1`): the rolling checksum of a block, over *signed* bytes.
pub(crate) fn rolling(data: &[u8]) -> u32 {
    let (mut a, mut b) = (0u32, 0u32);
    for &c in data {
        a = a.wrapping_add(c as i8 as i32 as u32);
        b = b.wrapping_add(a);
    }
    (a & 0xffff).wrapping_add(b << 16)
}

/// openrsync `hash_slow` (rsync `get_checksum2` for protocol 27, `CSUM_MD4_OLD`): MD4 of the block followed
/// by the seed in little-endian order. rsync appends the seed only when it is non-zero; openrsync always
/// does. The server computes the block sums it matches against, so rsync's rule is followed.
pub(crate) fn block_sum(data: &[u8], seed: i32) -> [u8; 16] {
    let mut m = Md4::new();
    m.update(data);
    if seed != 0 {
        m.update(&seed.to_le_bytes());
    }
    m.finish()
}

/// openrsync `hash_file_start` (rsync `sum_init` for `CSUM_MD4_OLD`): the whole-file checksum starts with
/// the seed, always.
pub(crate) fn file_sum(seed: i32) -> Md4 {
    let mut m = Md4::new();
    m.update(&seed.to_le_bytes());
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(d: &[u8]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn md4(d: &[u8]) -> String {
        let mut m = Md4::new();
        m.update(d);
        hex(&m.finish())
    }

    #[test]
    fn md4_rfc1320_vectors() {
        assert_eq!(md4(b""), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(md4(b"a"), "bde52cb31de33e46245e05fbdbd6fb24");
        assert_eq!(md4(b"abc"), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(md4(b"message digest"), "d9130a8164549fe818874806e1c7014b");
        assert_eq!(md4(b"abcdefghijklmnopqrstuvwxyz"), "d79e1c308aa5bbcdeea8ed63df412da9");
        assert_eq!(
            md4(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"),
            "043f8582f241db351ce627e153e7f0e4"
        );
        assert_eq!(
            md4(b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"),
            "e33b4ddc9c38f2199c3e7b164fcc0536"
        );
    }

    #[test]
    fn md4_incremental_equals_one_shot() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        for split in [0, 1, 55, 56, 63, 64, 65, 128, 999] {
            let mut m = Md4::new();
            m.update(&data[..split]);
            m.update(&data[split..]);
            assert_eq!(hex(&m.finish()), md4(&data), "split {split}");
        }
    }

    #[test]
    fn rolling_uses_signed_bytes() {
        // openrsync hash_fast over signed char: 0xff counts as -1.
        assert_eq!(rolling(&[]), 0);
        assert_eq!(rolling(&[1, 2, 3]), (6 & 0xffff) + ((1 + 3 + 6) << 16));
        let a = (-1i32) as u32;
        assert_eq!(rolling(&[0xff]), (a & 0xffff).wrapping_add(a << 16));
        // the 4-way unrolled loop of hash_fast gives the same value as the plain one
        let data: Vec<u8> = (0..777u32).map(|i| (i * 131) as u8).collect();
        let (mut x, mut y) = (0u32, 0u32);
        let mut i = 0;
        let d: Vec<u32> = data.iter().map(|&c| c as i8 as i32 as u32).collect();
        while i + 4 < d.len() {
            y = y
                .wrapping_add(x.wrapping_add(d[i]).wrapping_mul(4))
                .wrapping_add(d[i + 1].wrapping_mul(3))
                .wrapping_add(d[i + 2].wrapping_mul(2))
                .wrapping_add(d[i + 3]);
            x = x.wrapping_add(d[i]).wrapping_add(d[i + 1]).wrapping_add(d[i + 2]).wrapping_add(d[i + 3]);
            i += 4;
        }
        for &c in &d[i..] {
            x = x.wrapping_add(c);
            y = y.wrapping_add(x);
        }
        assert_eq!(rolling(&data), (x & 0xffff).wrapping_add(y << 16));
    }

    #[test]
    fn seeds_block_after_and_file_before() {
        let mut m = Md4::new();
        m.update(b"data");
        m.update(&7i32.to_le_bytes());
        assert_eq!(block_sum(b"data", 7), m.finish());
        assert_eq!(hex(&block_sum(b"data", 0)), md4(b"data"));
        let mut f = file_sum(7);
        f.update(b"data");
        let mut m = Md4::new();
        m.update(&7i32.to_le_bytes());
        m.update(b"data");
        assert_eq!(f.finish(), m.finish());
    }
}
