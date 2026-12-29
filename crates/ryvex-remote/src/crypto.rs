//! The primitives of the secure channel between a build and its workers
//! ([`crate::channel`]), written here so that RYVEX depends on nothing:
//! HMAC-SHA-256 (RFC 2104) and HKDF-SHA-256 (RFC 5869), X25519 (RFC 7748),
//! ChaCha20, Poly1305 and the two together, ChaCha20-Poly1305 (RFC 8439),
//! and the random numbers of the system. SHA-256 is that of `ryvex-ir`.
//!
//! Nothing here branches on a secret nor reads memory at an address that
//! depends on one: additions, multiplications, shifts and masks only. The
//! tests check each primitive on the vectors of its RFC.

use ryvex_ir::sha256::Sha256;

/// The size of the tag of ChaCha20-Poly1305.
pub const TAG: usize = 16;

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    h.finish()
}

/// HMAC-SHA-256 of `parts`, one after the other.
pub fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&sha256(&[key]));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(&block.map(|b| b ^ 0x36));
    for part in parts {
        inner.update(part);
    }
    sha256(&[&block.map(|b| b ^ 0x5c), &inner.finish()])
}

/// HKDF-Extract: a key of the secret `ikm`.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac(salt, &[ikm])
}

/// HKDF-Expand: fills `out` (of 255 times 32 bytes at most) from the key
/// `prk`.
pub fn hkdf_expand(prk: &[u8; 32], info: &[u8], out: &mut [u8]) {
    assert!(out.len() <= 255 * 32, "HKDF gives 8160 bytes at most");
    let mut last = [0u8; 32];
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        let before: &[u8] = if i == 0 { &[] } else { &last };
        last = hmac(prk, &[before, info, &[i as u8 + 1]]);
        chunk.copy_from_slice(&last[..chunk.len()]);
    }
}

/// Whether two strings of bytes are the same, in a time that tells nothing
/// of where they differ.
pub fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut differ = 0u8;
    for (x, y) in a.iter().zip(b) {
        // The compiler must not stop at the first difference.
        differ = std::hint::black_box(differ | (x ^ y));
    }
    differ == 0
}

/// An element of the field of 2^255 - 19 elements: five limbs of 51 bits,
/// each a little over at times (below 2^54 before a multiplication).
#[derive(Clone, Copy)]
struct Fe([u64; 5]);

const LIMB: u64 = (1 << 51) - 1;

impl Fe {
    const ZERO: Fe = Fe([0; 5]);
    const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    /// The bit 255 is not read (RFC 7748, section 5).
    fn from_bytes(b: &[u8; 32]) -> Fe {
        // The 51 bits from bit `at` on.
        let limb = |at: usize| {
            let mut word = [0u8; 8];
            let from = at / 8;
            let n = (32 - from).min(8);
            word[..n].copy_from_slice(&b[from..from + n]);
            (u64::from_le_bytes(word) >> (at % 8)) & LIMB
        };
        Fe([limb(0), limb(51), limb(102), limb(153), limb(204)])
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut l = self.0;
        // Below 2^255 + a little.
        for _ in 0..2 {
            let mut carry = 0;
            for x in &mut l {
                *x += carry;
                carry = *x >> 51;
                *x &= LIMB;
            }
            l[0] += carry * 19;
        }
        // 1 when the value is 2^255 - 19 or more: then that is taken off,
        // by adding 19 and leaving the bit 255.
        let mut over = (l[0] + 19) >> 51;
        for x in &l[1..] {
            over = (x + over) >> 51;
        }
        l[0] += 19 * over;
        let mut carry = 0;
        for x in &mut l {
            *x += carry;
            carry = *x >> 51;
            *x &= LIMB;
        }
        let words = [l[0] | l[1] << 51, l[1] >> 13 | l[2] << 38, l[2] >> 26 | l[3] << 25, l[3] >> 39 | l[4] << 12];
        let mut out = [0u8; 32];
        for (chunk, w) in out.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            *chunk = w.to_le_bytes();
        }
        out
    }

    fn add(self, o: Fe) -> Fe {
        Fe(std::array::from_fn(|i| self.0[i] + o.0[i]))
    }

    /// `self - o`, with four times the modulus added so that no limb goes
    /// below 0 (`o` comes from a multiplication: its limbs are under 2^52).
    fn sub(self, o: Fe) -> Fe {
        const FOUR_P: [u64; 5] = [(LIMB - 18) * 4, LIMB * 4, LIMB * 4, LIMB * 4, LIMB * 4];
        Fe(std::array::from_fn(|i| self.0[i] + FOUR_P[i] - o.0[i]))
    }

    fn carried(mut r: [u128; 5]) -> Fe {
        let mut out = [0u64; 5];
        let mut carry = 0u128;
        for i in 0..5 {
            r[i] += carry;
            carry = r[i] >> 51;
            out[i] = r[i] as u64 & LIMB;
        }
        let first = out[0] as u128 + carry * 19;
        out[0] = first as u64 & LIMB;
        out[1] += (first >> 51) as u64;
        Fe(out)
    }

    fn mul(self, o: Fe) -> Fe {
        let (a, b) = (self.0, o.0);
        let mut r = [0u128; 5];
        for i in 0..5 {
            for j in 0..5 {
                // 2^255 is 19.
                let wrapped = if i + j >= 5 { 19 } else { 1 };
                r[(i + j) % 5] += a[i] as u128 * (b[j] * wrapped) as u128;
            }
        }
        Fe::carried(r)
    }

    fn square(self) -> Fe {
        self.mul(self)
    }

    fn times(self, n: u32) -> Fe {
        Fe::carried(self.0.map(|x| x as u128 * n as u128))
    }

    /// The inverse: the power 2^255 - 21, whose bits are all 1 but those at
    /// 2 and 4 (the exponent is no secret).
    fn invert(self) -> Fe {
        let mut r = Fe::ONE;
        for bit in (0..255).rev() {
            r = r.square();
            if bit != 2 && bit != 4 {
                r = r.mul(self);
            }
        }
        r
    }

    /// Swaps two elements when `swap` is 1, without a branch on it.
    fn swap(a: &mut Fe, b: &mut Fe, swap: u64) {
        let mask = std::hint::black_box(0u64.wrapping_sub(swap));
        for (x, y) in a.0.iter_mut().zip(&mut b.0) {
            let t = mask & (*x ^ *y);
            *x ^= t;
            *y ^= t;
        }
    }
}

/// X25519: the point `u` times the secret `scalar`.
pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] = k[31] & 127 | 64;
    // The ladder of RFC 7748, section 5.
    let x1 = Fe::from_bytes(u);
    let (mut x2, mut z2, mut x3, mut z3) = (Fe::ONE, Fe::ZERO, x1, Fe::ONE);
    let mut swapped = 0;
    for t in (0..255).rev() {
        let bit = (k[t / 8] >> (t % 8) & 1) as u64;
        Fe::swap(&mut x2, &mut x3, swapped ^ bit);
        Fe::swap(&mut z2, &mut z3, swapped ^ bit);
        swapped = bit;
        let (a, b) = (x2.add(z2), x2.sub(z2));
        let (aa, bb) = (a.square(), b.square());
        let e = aa.sub(bb);
        let (da, cb) = (x3.sub(z3).mul(a), x3.add(z3).mul(b));
        x3 = da.add(cb).square();
        z3 = x1.mul(da.sub(cb).square());
        x2 = aa.mul(bb);
        z2 = e.mul(aa.add(e.times(121665)));
    }
    Fe::swap(&mut x2, &mut x3, swapped);
    Fe::swap(&mut z2, &mut z3, swapped);
    x2.mul(z2.invert()).to_bytes()
}

/// The public key of a secret of X25519.
pub fn x25519_public(scalar: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519(scalar, &base)
}

/// How many blocks of ChaCha20 are made at once: the compiler makes
/// vectors of them.
const LANES: usize = 4;

/// `LANES` blocks of the stream of ChaCha20, from the block `counter` on.
fn chacha20_blocks(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> [u8; 64 * LANES] {
    let mut start = [[0u32; LANES]; 16];
    for (word, v) in start.iter_mut().zip([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]) {
        *word = [v; LANES];
    }
    for (word, chunk) in start[4..12].iter_mut().zip(key.as_chunks::<4>().0) {
        *word = [u32::from_le_bytes(*chunk); LANES];
    }
    start[12] = std::array::from_fn(|lane| counter.wrapping_add(lane as u32));
    for (word, chunk) in start[13..].iter_mut().zip(nonce.as_chunks::<4>().0) {
        *word = [u32::from_le_bytes(*chunk); LANES];
    }
    let mut x = start;
    let mut quarter = |a: usize, b: usize, c: usize, d: usize| {
        for (sum, other, turned, by) in [(a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)] {
            for lane in 0..LANES {
                x[sum][lane] = x[sum][lane].wrapping_add(x[other][lane]);
                x[turned][lane] = (x[turned][lane] ^ x[sum][lane]).rotate_left(by);
            }
        }
    };
    for _ in 0..10 {
        quarter(0, 4, 8, 12);
        quarter(1, 5, 9, 13);
        quarter(2, 6, 10, 14);
        quarter(3, 7, 11, 15);
        quarter(0, 5, 10, 15);
        quarter(1, 6, 11, 12);
        quarter(2, 7, 8, 13);
        quarter(3, 4, 9, 14);
    }
    let mut out = [0u8; 64 * LANES];
    for (lane, block) in out.as_chunks_mut::<64>().0.iter_mut().enumerate() {
        for (i, chunk) in block.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            *chunk = x[i][lane].wrapping_add(start[i][lane]).to_le_bytes();
        }
    }
    out
}

/// Encrypts or decrypts `data` in place, with the stream from the block
/// `counter` on. The counter must not pass 2^32 - 1: 256 GiB, far over the
/// records of the channel.
pub fn chacha20(key: &[u8; 32], nonce: &[u8; 12], mut counter: u32, data: &mut [u8]) {
    for chunk in data.chunks_mut(64 * LANES) {
        let stream = chacha20_blocks(key, nonce, counter);
        for (b, s) in chunk.iter_mut().zip(stream) {
            *b ^= s;
        }
        counter = counter.wrapping_add(LANES as u32);
    }
}

/// Poly1305: a tag of bytes, under a key used once. Three limbs of 44, 44
/// and 42 bits.
struct Poly1305 {
    r: [u64; 3],
    h: [u64; 3],
    end: u128,
}

const M44: u64 = (1 << 44) - 1;
const M42: u64 = (1 << 42) - 1;

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Poly1305 {
        let (r, end) = key.split_at(16);
        let r = u128::from_le_bytes(r.try_into().expect("16 bytes")) & 0x0ffffffc_0ffffffc_0ffffffc_0fffffff;
        Poly1305 {
            r: [r as u64 & M44, (r >> 44) as u64 & M44, (r >> 88) as u64],
            h: [0; 3],
            end: u128::from_le_bytes(end.try_into().expect("16 bytes")),
        }
    }

    /// Adds a block of 16 bytes, with the bit 128 set when it is `whole` (a
    /// last one cut short has that bit after its end), and multiplies.
    fn block(&mut self, b: &[u8; 16], whole: bool) {
        let m = u128::from_le_bytes(*b);
        let [r0, r1, r2] = self.r.map(u128::from);
        let h0 = (self.h[0] + (m as u64 & M44)) as u128;
        let h1 = (self.h[1] + ((m >> 44) as u64 & M44)) as u128;
        let h2 = (self.h[2] + ((m >> 88) as u64 | (whole as u64) << 40)) as u128;
        // 2^132 is 20 (2^130 is 5).
        let (s1, s2) = (r1 * 20, r2 * 20);
        let d0 = h0 * r0 + h1 * s2 + h2 * s1;
        let d1 = h0 * r1 + h1 * r0 + h2 * s2 + (d0 >> 44);
        let d2 = h0 * r2 + h1 * r1 + h2 * r0 + (d1 >> 44);
        let low = (d0 as u64 & M44) + (d2 >> 42) as u64 * 5;
        self.h = [low & M44, (d1 as u64 & M44) + (low >> 44), d2 as u64 & M42];
    }

    /// The bytes of `data`, zeros after them up to a multiple of 16 (what
    /// ChaCha20-Poly1305 asks).
    fn padded(&mut self, data: &[u8]) {
        let (blocks, rest) = data.as_chunks::<16>();
        for b in blocks {
            self.block(b, true);
        }
        if !rest.is_empty() {
            let mut last = [0u8; 16];
            last[..rest.len()].copy_from_slice(rest);
            self.block(&last, true);
        }
    }

    fn finish(self) -> [u8; TAG] {
        let mut h = self.h;
        // Twice around: each limb whole, the value under 2^130.
        for _ in 0..2 {
            h[1] += h[0] >> 44;
            h[0] &= M44;
            h[2] += h[1] >> 44;
            h[1] &= M44;
            h[0] += (h[2] >> 42) * 5;
            h[2] &= M42;
        }
        h[1] += h[0] >> 44;
        h[0] &= M44;
        // Less 2^130 - 5 when it is that or more, without a branch.
        let g0 = h[0] + 5;
        let g1 = h[1] + (g0 >> 44);
        let g2 = h[2] + (g1 >> 44);
        let mask = std::hint::black_box(0u64.wrapping_sub(g2 >> 42));
        let pick = |h: u64, g: u64, limb: u64| h & !mask | g & limb & mask;
        let (l0, l1, l2) = (pick(h[0], g0, M44), pick(h[1], g1, M44), pick(h[2], g2, M42));
        let value = l0 as u128 | (l1 as u128) << 44 | (l2 as u128) << 88;
        value.wrapping_add(self.end).to_le_bytes()
    }
}

/// The key of Poly1305 for one nonce: the first half of the block 0.
fn poly1305_key(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let mut out = [0u8; 32];
    chacha20(key, nonce, 0, &mut out);
    out
}

fn tag_of(key: &[u8; 32], nonce: &[u8; 12], ad: &[u8], sealed: &[u8]) -> [u8; TAG] {
    let mut mac = Poly1305::new(&poly1305_key(key, nonce));
    mac.padded(ad);
    mac.padded(sealed);
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&(ad.len() as u64).to_le_bytes());
    lengths[8..].copy_from_slice(&(sealed.len() as u64).to_le_bytes());
    mac.block(&lengths, true);
    mac.finish()
}

/// ChaCha20-Poly1305: encrypts `data` in place and gives the tag of it and
/// of `ad`. A nonce serves once under a key.
pub fn seal(key: &[u8; 32], nonce: &[u8; 12], ad: &[u8], data: &mut [u8]) -> [u8; TAG] {
    chacha20(key, nonce, 1, data);
    tag_of(key, nonce, ad, data)
}

/// Decrypts `data` in place when `tag` is that of it and of `ad`; else
/// leaves it as it is and says no.
#[must_use]
pub fn open(key: &[u8; 32], nonce: &[u8; 12], ad: &[u8], data: &mut [u8], tag: &[u8]) -> bool {
    if !same(&tag_of(key, nonce, ad, data), tag) {
        return false;
    }
    chacha20(key, nonce, 1, data);
    true
}

/// 32 random bytes of the system, fit for a key.
pub fn random() -> Result<[u8; 32], String> {
    let mut out = [0u8; 32];
    fill(&mut out).map_err(|e| format!("the random numbers of the system: {e}"))?;
    // A system that gives zeros gives nothing.
    if out == [0; 32] {
        return Err("the random numbers of the system are all zeros".into());
    }
    Ok(out)
}

/// getentropy: the generator of the kernel, once it has what it needs.
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn fill(out: &mut [u8; 32]) -> std::io::Result<()> {
    unsafe extern "C" {
        fn getentropy(buffer: *mut u8, length: usize) -> i32;
    }
    // SAFETY: getentropy writes the 32 bytes of `out` (it takes 256 at most).
    match unsafe { getentropy(out.as_mut_ptr(), out.len()) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android", target_os = "macos"))))]
fn fill(out: &mut [u8; 32]) -> std::io::Result<()> {
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, out)
}

/// ProcessPrng, which the standard library uses for its own.
#[cfg(windows)]
fn fill(out: &mut [u8; 32]) -> std::io::Result<()> {
    #[link(name = "bcryptprimitives", kind = "raw-dylib")]
    unsafe extern "system" {
        fn ProcessPrng(buffer: *mut u8, length: usize) -> i32;
    }
    // SAFETY: ProcessPrng writes the 32 bytes of `out`.
    match unsafe { ProcessPrng(out.as_mut_ptr(), out.len()) } {
        0 => Err(std::io::Error::last_os_error()),
        _ => Ok(()),
    }
}

#[cfg(not(any(unix, windows)))]
fn fill(_: &mut [u8; 32]) -> std::io::Result<()> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "none that RYVEX knows here"))
}

/// The bytes a text in hexadecimal says (two digits each); `None` when it
/// is not one.
pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    let digit = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs.iter().map(|[a, b]| Some(digit(*a)? << 4 | digit(*b)?)).collect()
}

/// The vectors of `tests/vectors/crypto.txt`.
#[cfg(test)]
pub mod vectors {
    use std::collections::HashMap;

    pub struct Case {
        pub kind: String,
        pub name: String,
        fields: HashMap<String, String>,
    }

    impl Case {
        pub fn text(&self, field: &str) -> &str {
            self.fields.get(field).unwrap_or_else(|| panic!("no {field} in {}", self.name))
        }

        pub fn bytes(&self, field: &str) -> Vec<u8> {
            super::from_hex(self.text(field)).unwrap_or_else(|| panic!("{field} of {}", self.name))
        }

        pub fn array<const N: usize>(&self, field: &str) -> [u8; N] {
            self.bytes(field).try_into().unwrap_or_else(|_| panic!("the size of {field} of {}", self.name))
        }
    }

    /// The cases of a kind.
    pub fn of(kind: &str) -> Vec<Case> {
        let mut all: Vec<Case> = vec![];
        for line in include_str!("../tests/vectors/crypto.txt").lines().filter(|l| !l.starts_with('#')) {
            let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
            if word == "case" {
                let (kind, name) = rest.split_once(' ').unwrap();
                all.push(Case { kind: kind.into(), name: name.into(), fields: HashMap::new() });
            } else {
                all.last_mut().unwrap().fields.insert(word.into(), rest.into());
            }
        }
        all.retain(|c| c.kind == kind);
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_and_hkdf_of_their_rfc() {
        let cases = vectors::of("hmac");
        assert_eq!(cases.len(), 7);
        for c in cases {
            // One of them is cut to 128 bits.
            let out = c.bytes("out");
            let data = c.bytes("data");
            assert_eq!(hmac(&c.bytes("key"), &[&data])[..out.len()], out, "{}", c.name);
            let (a, b) = data.split_at(data.len() / 3);
            assert_eq!(hmac(&c.bytes("key"), &[a, b])[..out.len()], out, "{} in two parts", c.name);
        }
        let cases = vectors::of("hkdf");
        assert_eq!(cases.len(), 3);
        for c in cases {
            let prk = hkdf_extract(&c.bytes("salt"), &c.bytes("ikm"));
            assert_eq!(prk[..], c.bytes("prk"), "{}", c.name);
            let mut okm = vec![0; c.bytes("okm").len()];
            hkdf_expand(&prk, &c.bytes("info"), &mut okm);
            assert_eq!(okm, c.bytes("okm"), "{}", c.name);
        }
    }

    #[test]
    fn x25519_of_its_rfc() {
        let cases = vectors::of("x25519");
        assert_eq!(cases.len(), 2);
        for c in cases {
            assert_eq!(x25519(&c.array("scalar"), &c.array("point")), c.array("out"), "{}", c.name);
        }
        for c in vectors::of("x25519-pair") {
            let (a, b) = (c.array("a"), c.array("b"));
            assert_eq!(x25519_public(&a), c.array("apub"));
            assert_eq!(x25519_public(&b), c.array("bpub"));
            assert_eq!(x25519(&a, &c.array("bpub")), c.array("shared"));
            assert_eq!(x25519(&b, &c.array("apub")), c.array("shared"));
        }
        for c in vectors::of("x25519-iterated") {
            let mut k = [0u8; 32];
            k[0] = 9;
            let mut u = k;
            for i in 1..=1000 {
                (k, u) = (x25519(&k, &u), k);
                if i == 1 {
                    assert_eq!(k, c.array("one"));
                }
            }
            assert_eq!(k, c.array("thousand"));
        }
    }

    /// Coordinates of the edges of the field, and the points of small order,
    /// whose product is 0 whatever the secret.
    #[test]
    fn x25519_at_the_edges_of_the_field() {
        let k = [0x42; 32];
        let edge = |low: u8, high: u8| {
            let mut p = [0xff; 32];
            (p[0], p[31]) = (low, high);
            p
        };
        let small = |low: u8| {
            let mut p = [0; 32];
            p[0] = low;
            p
        };
        // 2^255 - 19 + n is n, and the bit 255 is not read.
        for n in [2u8, 9, 18] {
            let (wrapped, plain) = (edge(0xed + n, 0x7f), small(n));
            assert_eq!(x25519(&k, &wrapped), x25519(&k, &plain), "{n}");
            assert_eq!(x25519(&k, &edge(0xed + n, 0xff)), x25519(&k, &plain), "{n}, with the bit 255");
        }
        // 0, 1, -1, and the first two over the modulus.
        for p in [small(0), small(1), edge(0xec, 0x7f), edge(0xed, 0x7f), edge(0xee, 0x7f)] {
            assert_eq!(x25519(&k, &p), [0; 32], "{p:?}");
        }
    }

    #[test]
    fn chacha20_and_poly1305_of_their_rfc() {
        let cases = vectors::of("chacha20");
        assert_eq!(cases.len(), 8);
        for c in cases {
            let mut data = c.bytes("input");
            chacha20(&c.array("key"), &c.array("nonce"), c.text("counter").parse().unwrap(), &mut data);
            assert_eq!(data, c.bytes("out"), "{}", c.name);
        }
        let cases = vectors::of("poly1305");
        assert_eq!(cases.len(), 11);
        for c in cases {
            let data = c.bytes("data");
            let mut mac = Poly1305::new(&c.array("key"));
            let (blocks, rest) = data.as_chunks::<16>();
            blocks.iter().for_each(|b| mac.block(b, true));
            if !rest.is_empty() {
                let mut last = [0u8; 16];
                last[..rest.len()].copy_from_slice(rest);
                last[rest.len()] = 1;
                mac.block(&last, false);
            }
            assert_eq!(mac.finish(), c.array("tag"), "{}", c.name);
        }
        let cases = vectors::of("poly1305-key");
        assert_eq!(cases.len(), 3);
        for c in cases {
            assert_eq!(poly1305_key(&c.array("key"), &c.array("nonce")), c.array("out"), "{}", c.name);
        }
    }

    #[test]
    fn chacha20_poly1305_of_its_rfc() {
        let cases = vectors::of("aead");
        assert_eq!(cases.len(), 2);
        for c in cases {
            let (key, nonce, ad) = (c.array("key"), c.array("nonce"), c.bytes("ad"));
            let mut data = c.bytes("plain");
            let tag = seal(&key, &nonce, &ad, &mut data);
            let sealed = c.bytes("sealed");
            assert_eq!([&data[..], &tag].concat(), sealed, "{}", c.name);
            assert!(open(&key, &nonce, &ad, &mut data, &tag));
            assert_eq!(data, c.bytes("plain"), "{}", c.name);
            // A bit changed anywhere, in the text, the tag or what goes with
            // them: refused, and nothing decrypted.
            for at in 0..sealed.len() {
                let mut bad = sealed.clone();
                bad[at] ^= 1 << (at % 8);
                let (text, tag) = bad.split_at_mut(sealed.len() - TAG);
                let before = text.to_vec();
                assert!(!open(&key, &nonce, &ad, text, tag), "{} byte {at}", c.name);
                assert_eq!(text, before);
            }
            let (text, tag) = sealed.split_at(sealed.len() - TAG);
            for at in 0..ad.len() {
                let mut bad = ad.clone();
                bad[at] ^= 0x80;
                assert!(!open(&key, &nonce, &bad, &mut text.to_vec(), tag));
            }
            let mut other = nonce;
            other[11] ^= 1;
            assert!(!open(&key, &other, &ad, &mut text.to_vec(), tag));
            assert!(!open(&key, &nonce, &ad, &mut text.to_vec(), &tag[..15]));
        }
    }

    #[test]
    fn small_helpers() {
        assert!(same(b"", b"") && same(b"abc", b"abc"));
        assert!(!same(b"abc", b"abd") && !same(b"abc", b"ab"));
        assert_eq!(from_hex("00ffA1"), Some(vec![0, 0xff, 0xa1]));
        assert_eq!(from_hex("0"), None);
        assert_eq!(from_hex("0g"), None);
        assert_eq!(from_hex("+1"), None);
        let (a, b) = (random().unwrap(), random().unwrap());
        assert_ne!(a, b);
    }
}
