//! Vectors of 16 bytes in the XMM registers, with SSE2 alone, which every
//! x86-64 has. What SSE2 has no instruction for (a product of `i8` or of
//! `i64` lanes, shifts of bytes, comparisons of `i64` but equality, most
//! shuffles of bytes, the conversions but those of `i32` and `f32`) is made
//! lane by lane before ([`native`], [`ryvex_ir::vector::expand`]).
//!
//! A build for a processor with more ([`ryvex_codegen::cpu`]) uses it:
//! with SSE4.1, `pmulld` for the products of `i32` lanes, `pextrb`,
//! `pextrd`, `pextrq`, `pinsrb`, `pinsrd`, `pinsrq` and `insertps` for the
//! lanes, `pcmpeqq`, the minimum and maximum (`pminud`, `pmaxsb`...) for
//! the comparisons that SSE2 makes with a flip of the sign bits or a
//! negation, `pblendw` and `blendps` for the shuffles that keep each lane
//! in its place; with SSSE3, `palignr` and `pshufb` for the other shuffles,
//! each made whole; with SSE4.2, `pcmpgtq` for the comparisons of `i64`;
//! with AVX, the encodings of VEX, whose three operands spare a copy before
//! most operations (those of the floats too, see [`crate::inst::Asm::vex`]),
//! and with AVX2 the broadcasts of bytes and words; with FMA, the fused
//! multiplication-additions of vectors (`vfmadd231pd`, see [`Lower::fma`]).
//!
//! The vectors of 32 bytes are in ymm registers ([`super::avx`]): the same
//! instructions, in the encoding of VEX of 32 bytes.

use super::*;
use ryvex_codegen::cpu::{self, Features};
use ryvex_codegen::{blend, pairs};
use ryvex_ir::{FmaOp, Function, Lane};

/// Whether an operation on vectors is lowered as it is.
pub fn native(f: &Function, inst: &I, ty: Type) -> bool {
    let Some(lane) = ty.lane() else { return true };
    if ty.is_wide() {
        return super::avx::native(f, inst, lane);
    }
    let lane_of = |v: Value| f.ty(v).and_then(Type::lane).expect("a vector");
    let cpu = cpu::current();
    match *inst {
        I::VBin(op, ..) => match op {
            BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor => !lane.is_float(),
            BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv => lane.is_float(),
            BinOp::Mul | BinOp::AShr => matches!(lane, Lane::I16 | Lane::I32),
            BinOp::Shl | BinOp::LShr => matches!(lane, Lane::I16 | Lane::I32 | Lane::I64),
            _ => false,
        },
        I::VIcmp(c, a, _) => lane_of(a) != Lane::I64 || matches!(c, ICond::Eq | ICond::Ne) || cpu.has(Features::SSE4_2),
        I::VFcmp(..) => true,
        // `roundps`, `roundpd`; `fround` lane by lane.
        I::Unary(op, _) => cpu.has(Features::SSE4_1) && round_imm(op).is_some(),
        // `vfmadd231pd` (FMA); else `fmuladd` is `mulpd` then `addpd`
        // (`ryvex_codegen::fma`), `fma` a call per lane.
        I::Fma(op, ..) => op == FmaOp::MulAdd || cpu.has(Features::FMA),
        I::VShuffle(_, _, picks) => plan(lane, &low16(&picks), cpu).is_some(),
        I::Cast(op, a) => matches!(
            (op, lane_of(a), lane),
            (CastOp::Bitcast, ..) | (CastOp::SIToF, Lane::I32, Lane::F32) | (CastOp::FToSI, Lane::F32, Lane::I32)
        ),
        _ => true,
    }
}

/// The picks of a shuffle of 16 bytes.
fn low16(picks: &[u8; 32]) -> [u8; 16] {
    picks[..16].try_into().expect("16 picks")
}

/// How a shuffle is made; the operands are 0 (the first) and 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Plan {
    Copy(usize),
    /// `pshufd` of one operand.
    Pshufd(usize, u8),
    /// The first operand, then `shufps` with the second: two doublewords
    /// of each.
    Shufps(usize, usize, u8),
    /// `pshuflw`, then `pshufhw`, of one operand.
    Words(usize, u8, u8),
    /// The low (or high) lanes of two operands, interleaved: `punpckl*`.
    Unpack(Sse, usize, usize),
    /// The low halves of the lanes of two operands, as wide as two lanes
    /// of the shuffle: `packuswb` or `packssdw` of these halves extended.
    Pack(Sse, usize, usize),
    /// Each lane in its place, of the first operand or of the second:
    /// `pblendw` or `blendps` (SSE4.1) of the second into the
    /// first where the bits of the immediate are set.
    Blend(Sse, u8),
    /// The bytes `n` to `n + 15` of two operands one after the other, the
    /// first of them low (SSSE3): `palignr high, low, n`.
    Palignr(usize, usize, u8),
    /// Bytes of one operand (SSSE3): `pshufb` by a constant.
    Pshufb(usize, u128),
    /// Bytes of both: `pshufb` of each by a constant (zeros where a byte
    /// comes from the other), then `por`.
    Pshufb2(u128, u128),
}

/// The picks of a shuffle in lanes `k` times wider, when each wide lane is
/// a wide lane of an operand.
pub(super) fn widen(picks: &[u8], k: usize) -> Option<Vec<u8>> {
    picks
        .chunks(k)
        .map(|c| {
            ((c[0] as usize).is_multiple_of(k) && c.iter().enumerate().all(|(t, &p)| p == c[0] + t as u8))
                .then(|| c[0] / k as u8)
        })
        .collect()
}

/// `[x0, y0, x1, y1, ...]` of the low halves of two operands (or of the
/// high ones): whether it is that, of which half, and the operands.
fn interleaves(picks: &[u8]) -> Option<(bool, usize, usize)> {
    let n = picks.len();
    for high in [false, true] {
        for (x, y) in [(0, 1), (1, 0)] {
            let base = if high { n / 2 } else { 0 };
            if (0..n / 2)
                .all(|i| picks[2 * i] as usize == base + i + x * n && picks[2 * i + 1] as usize == base + i + y * n)
            {
                return Some((high, x, y));
            }
        }
    }
    None
}

/// `[x0, x2, x4, ..., y0, y2, ...]`, every other lane of two operands:
/// the operands.
fn evens(picks: &[u8]) -> Option<(usize, usize)> {
    let n = picks.len();
    let (x, y) = (picks[0] as usize / n, picks[n / 2] as usize / n);
    let lane = |i: usize| if i < n / 2 { x * n + 2 * i } else { y * n + 2 * i - n };
    (0..n).all(|i| picks[i] as usize == lane(i)).then_some((x, y))
}

/// The immediate of `pshufd` or `shufps`: four fields of two bits.
pub(super) fn imm4(idx: impl Iterator<Item = u8>) -> u8 {
    idx.enumerate().fold(0, |m, (i, x)| m | (x & 3) << (2 * i))
}

/// How a shuffle is made with what the processor has, if it is made
/// whole: with SSE2 alone, then with SSE4.1 and SSSE3.
pub(super) fn plan(lane: Lane, picks: &[u8; 16], cpu: Features) -> Option<Plan> {
    plan_sse2(lane, picks).or_else(|| plan_ssse3(lane, picks, cpu))
}

/// The shuffles of SSE4.1 (blends) and SSSE3 (bytes), from the byte each
/// byte of the result is: `16 * operand + byte`.
fn plan_ssse3(lane: Lane, picks: &[u8; 16], cpu: Features) -> Option<Plan> {
    if !cpu.has(Features::SSSE3) {
        return None;
    }
    let n = lane.count() as usize;
    let w = lane.bytes() as usize;
    let bytes: Vec<usize> = (0..16)
        .map(|j| {
            let p = picks[j / w] as usize;
            16 * (p / n) + (p % n) * w + j % w
        })
        .collect();
    if cpu.has(Features::SSE4_1) && (0..16).all(|j| bytes[j] % 16 == j) {
        // A blend: by words, floats or doubles, each from one operand.
        let from_b = |k: usize, size: usize| bytes[k * size..(k + 1) * size].iter().all(|&b| b >= 16);
        let from_a = |k: usize, size: usize| bytes[k * size..(k + 1) * size].iter().all(|&b| b < 16);
        let mask = |size: usize| {
            (0..16 / size).try_fold(0u8, |m, k| match (from_a(k, size), from_b(k, size)) {
                (true, _) => Some(m),
                (_, true) => Some(m | 1 << k),
                _ => None,
            })
        };
        let blend = match lane {
            Lane::F32 => mask(4).map(|m| Plan::Blend(Sse::BLENDPS, m)),
            _ => mask(2).map(|m| Plan::Blend(Sse::PBLENDW, m)),
        };
        if blend.is_some() {
            return blend;
        }
    }
    // The bytes `s` to `s + 15` of `low:high`.
    for (low, high) in [(0, 1), (1, 0), (0, 0), (1, 1)] {
        let at = |b: usize| if b / 16 == low { Some(b % 16) } else { None };
        let joined = |b: usize| at(b).or_else(|| (b / 16 == high).then_some(16 + b % 16));
        let Some(s) = joined(bytes[0]) else { continue };
        if (1..16).contains(&s)
            && (0..16).all(|j| joined(bytes[j]) == Some(s + j) || low == high && at(bytes[j]) == Some((s + j) % 16))
        {
            return Some(Plan::Palignr(high, low, s as u8));
        }
    }
    let mask = |op: usize| {
        (0..16).fold(0u128, |m, j| {
            let b = if bytes[j] / 16 == op { (bytes[j] % 16) as u128 } else { 0x80 };
            m | b << (8 * j)
        })
    };
    if let Some(op) = (0..2).find(|&op| bytes.iter().all(|&b| b / 16 == op)) {
        return Some(Plan::Pshufb(op, mask(op)));
    }
    Some(Plan::Pshufb2(mask(0), mask(1)))
}

fn plan_sse2(lane: Lane, picks: &[u8; 16]) -> Option<Plan> {
    let n = lane.count() as usize;
    let picks = &picks[..n];
    let k = 4 / lane.bytes().min(4) as usize;
    let dwords = if lane.bytes() == 8 {
        Some(picks.iter().flat_map(|&p| [2 * p, 2 * p + 1]).collect())
    } else {
        widen(picks, k)
    };
    if let Some(d) = dwords {
        let src = |i: usize| d[i] as usize / 4;
        let idx = d.iter().map(|&x| x % 4);
        if (0..4).all(|i| src(i) == src(0)) {
            return Some(if (0..4).all(|i| d[i] % 4 == i as u8) {
                Plan::Copy(src(0))
            } else {
                Plan::Pshufd(src(0), imm4(idx))
            });
        }
        if let Some((high, x, y)) = interleaves(&d) {
            return Some(Plan::Unpack(if high { Sse::PUNPCKHDQ } else { Sse::PUNPCKLDQ }, x, y));
        }
        if src(0) == src(1) && src(2) == src(3) {
            return Some(Plan::Shufps(src(0), src(2), imm4(idx)));
        }
        return None;
    }
    let words = if lane == Lane::I8 { widen(picks, 2) } else { Some(picks.to_vec()) };
    if let Some(w) = words {
        let s = w[0] as usize / 8;
        let idx: Vec<u8> = w.iter().map(|&x| x % 8).collect();
        if w.iter().all(|&x| x as usize / 8 == s) && idx[..4].iter().all(|&x| x < 4) && idx[4..].iter().all(|&x| x >= 4)
        {
            return Some(Plan::Words(s, imm4(idx[..4].iter().copied()), imm4(idx[4..].iter().map(|x| x - 4))));
        }
        if let Some((high, x, y)) = interleaves(&w) {
            return Some(Plan::Unpack(if high { Sse::PUNPCKHWD } else { Sse::PUNPCKLWD }, x, y));
        }
        return evens(&w).map(|(x, y)| Plan::Pack(Sse::PACKSSDW, x, y));
    }
    if let Some((x, y)) = evens(picks) {
        return Some(Plan::Pack(Sse::PACKUSWB, x, y));
    }
    let (high, x, y) = interleaves(picks)?;
    Some(Plan::Unpack(if high { Sse::PUNPCKHBW } else { Sse::PUNPCKLBW }, x, y))
}

/// The identity of `pshuflw`, `pshufhw`.
const SAME: u8 = 0xe4;

impl Lower<'_> {
    /// A temporary vector, of 32 bytes in an operation on them.
    pub(super) fn vtmp(&mut self) -> Reg {
        self.tmp(if self.wide { Class::Wide } else { Class::Vector })
    }

    /// Whether the processor has `f`.
    pub(super) fn has(&self, f: Features) -> bool {
        cpu::current().has(f)
    }

    /// `op dst, src`: in the encoding of VEX with AVX.
    pub(super) fn sse(&mut self, op: Sse, dst: Reg, src: Reg) {
        self.sse_with(op, dst, src, None)
    }

    pub(super) fn sse_imm(&mut self, op: Sse, dst: Reg, src: Reg, imm: u8) {
        self.sse_with(op, dst, src, Some(imm))
    }

    fn sse_with(&mut self, op: Sse, dst: Reg, src: Reg, imm: Option<u8>) {
        if self.has(Features::AVX) {
            let wide = self.wide;
            self.e(Inst::Vex { op, dst, a: None, src, imm, wide })
        } else {
            self.e(Inst::Sse { op, dst, src, imm })
        }
    }

    /// `d = a op b`: a copy of `a` then `op d, b`, or one instruction of
    /// VEX with AVX.
    pub(super) fn sse3(&mut self, op: Sse, d: Reg, a: Reg, b: Reg) {
        self.sse3_with(op, d, a, b, None)
    }

    pub(super) fn sse3_imm(&mut self, op: Sse, d: Reg, a: Reg, b: Reg, imm: u8) {
        self.sse3_with(op, d, a, b, Some(imm))
    }

    fn sse3_with(&mut self, op: Sse, d: Reg, a: Reg, b: Reg, imm: Option<u8>) {
        if self.has(Features::AVX) {
            let wide = self.wide;
            return self.e(Inst::Vex { op, dst: d, a: Some(a), src: b, imm, wide });
        }
        self.e(Inst::MovF { dst: d, src: a });
        self.sse_with(op, d, b, imm)
    }

    /// `d = a` shifted by a constant (see [`Inst::SseShift`]).
    fn shift_imm(&mut self, op: u8, ext: u8, d: Reg, a: Reg, imm: u8) {
        if self.has(Features::AVX) {
            let wide = self.wide;
            return self.e(Inst::VexShift { op, ext, dst: d, src: a, imm, wide });
        }
        self.e(Inst::MovF { dst: d, src: a });
        self.e(Inst::SseShift { op, ext, dst: d, imm })
    }

    /// A copy of a vector, of 16 bytes or of 32.
    pub(super) fn vcopy(&mut self, d: Reg, src: Reg) {
        if self.wide { self.e(Inst::MovY { dst: d, src }) } else { self.e(Inst::MovF { dst: d, src }) }
    }

    /// The 16 bytes `bits` in `d` (in each of its halves, of 32 bytes).
    pub(super) fn vconst(&mut self, d: Reg, bits: u128) {
        if self.wide {
            return self.vconst32(d, [bits, bits]);
        }
        let (lo, hi) = (bits as u64, (bits >> 64) as u64);
        if bits == 0 {
            return self.e(Inst::VZero { dst: d, wide: false });
        }
        if bits == u128::MAX {
            return self.e(Inst::VOnes { dst: d, wide: false });
        }
        let g = self.tmp(Class::Int);
        self.e(Inst::MovImm { dst: g, imm: lo });
        if hi == lo {
            let t = self.vtmp();
            self.e(Inst::MovIF { s: Size::Q, dst: t, src: g });
            return self.sse_imm(Sse::PSHUFD, d, t, 0x44);
        }
        // movq clears the high half.
        self.e(Inst::MovIF { s: Size::Q, dst: d, src: g });
        if hi != 0 {
            let (g2, t) = (self.tmp(Class::Int), self.vtmp());
            self.e(Inst::MovImm { dst: g2, imm: hi });
            self.e(Inst::MovIF { s: Size::Q, dst: t, src: g2 });
            self.sse(Sse::PUNPCKLQDQ, d, t)
        }
    }

    /// `d = !d`.
    fn vnot(&mut self, d: Reg) {
        let ones = self.vtmp();
        let wide = self.wide;
        self.e(Inst::VOnes { dst: ones, wide });
        self.sse(Sse::PXOR, d, ones)
    }

    /// An operation on vectors (or `bitcast` between them, `load`,
    /// `store`, `select`, `copy` of one).
    pub(super) fn vector(&mut self, v: Value) {
        let f = &self.p.func;
        let t = f.ty(v);
        let wide = |x: Value| f.ty(x).is_some_and(Type::is_wide);
        let of_wide = match *f.inst(v) {
            I::VExtract(a, _) | I::VHalf(a, _) | I::Store(a, ..) => wide(a),
            _ => wide(v),
        };
        if of_wide {
            self.wide = true;
            self.wide_vector(v);
            self.wide = false;
            return;
        }
        match f.inst(v).clone() {
            I::VConst(bytes) => {
                let d = self.reg(v);
                self.vconst(d, ryvex_ir::vector::from_bytes(&bytes)[0])
            }
            I::VSplat(x) => {
                let lane = t.and_then(Type::lane).expect("a vector");
                let (rx, d) = (self.reg(x), self.reg(v));
                self.splat(d, rx, lane)
            }
            I::VExtract(a, k) => {
                let lane = self.ty(a).lane().expect("a vector");
                let (ra, d) = (self.reg(a), self.reg(v));
                self.extract(d, ra, lane, k)
            }
            // A scalar with zeros above it, which `movd` and `movq` give, as
            // the load of a float does.
            I::VInsert(a, x, 0) if matches!(f.inst(a), I::VConst(b) if *b == [0; 32]) && self.clears(x) => {
                let (rx, d) = (self.reg(x), self.reg(v));
                match self.ty(x) {
                    Type::F32 | Type::F64 => self.e(Inst::MovF { dst: d, src: rx }),
                    Type::I64 => self.e(Inst::MovIF { s: Size::Q, dst: d, src: rx }),
                    _ => self.e(Inst::MovIF { s: Size::D, dst: d, src: rx }),
                }
            }
            I::VInsert(a, x, k) => {
                let lane = self.ty(a).lane().expect("a vector");
                let (ra, rx, d) = (self.reg(a), self.reg(x), self.reg(v));
                self.insert(d, ra, rx, lane, k)
            }
            I::VBin(op, a, b) => self.vbin(v, op, a, b),
            I::Unary(op, a) => self.vround(v, op, a),
            I::VIcmp(c, a, b) => self.vicmp(v, c, a, b),
            I::VFcmp(c, a, b) => self.vfcmp(v, c, a, b),
            I::VShuffle(a, b, picks) => {
                let lane = t.and_then(Type::lane).expect("a vector");
                let plan = plan(lane, &low16(&picks), cpu::current()).expect("shuffles refused are made lane by lane");
                let ops = [self.reg(a), self.reg(b)];
                let d = self.reg(v);
                if let Plan::Pack(op, x, y) = plan {
                    let fits = [a, b].map(|v| self.fits_half(v, op));
                    return self.pack(d, op, [x, y].map(|x| (ops[x], fits[x])));
                }
                self.shuffle(d, ops, plan)
            }
            I::Cast(..) | I::Copy(_) | I::Load(..) | I::Store(..) | I::Select(..) => self.vmove(v),
            i => unreachable!("not an operation on vectors: {i:?}"),
        }
    }

    /// A rounding of the lanes of a vector of floats: `roundps` or
    /// `roundpd` (SSE4.1), of 16 bytes or (with [`Lower::wide`]) 32.
    pub(super) fn vround(&mut self, v: Value, op: UnOp, a: Value) {
        let lane = self.ty(v).lane().expect("a vector");
        let sse = if lane == Lane::F64 { Sse::ROUNDPD } else { Sse::ROUNDPS };
        let (ra, d) = (self.reg(a), self.reg(v));
        self.sse_imm(sse, d, ra, round_imm(op).expect("fround is made lane by lane"))
    }

    /// `d` = `rx` in every lane.
    pub(super) fn splat(&mut self, d: Reg, rx: Reg, lane: Lane) {
        match lane {
            Lane::F32 => self.sse_imm(Sse::PSHUFD, d, rx, 0),
            Lane::F64 => self.sse_imm(Sse::PSHUFD, d, rx, 0x44),
            Lane::I64 => {
                let t = self.vtmp();
                self.e(Inst::MovIF { s: Size::Q, dst: t, src: rx });
                self.sse_imm(Sse::PSHUFD, d, t, 0x44)
            }
            Lane::I8 | Lane::I16 if self.has(Features::AVX2) => {
                let t = self.vtmp();
                self.e(Inst::MovIF { s: Size::D, dst: t, src: rx });
                let op = if lane == Lane::I8 { Sse::VPBROADCASTB } else { Sse::VPBROADCASTW };
                self.sse(op, d, t)
            }
            _ => {
                // A byte or a word repeated in 32 bits by a product.
                let src = match lane {
                    Lane::I32 => rx,
                    _ => {
                        let g = self.tmp(Class::Int);
                        let imm = if lane == Lane::I8 { 0x0101_0101 } else { 0x1_0001 };
                        self.e(Inst::ImulImm { s: Size::D, dst: g, src: rx, imm });
                        g
                    }
                };
                let t = self.vtmp();
                self.e(Inst::MovIF { s: Size::D, dst: t, src });
                self.sse_imm(Sse::PSHUFD, d, t, 0)
            }
        }
    }

    /// `d` = lane `k` of `ra`.
    pub(super) fn extract(&mut self, d: Reg, ra: Reg, lane: Lane, k: u8) {
        match lane {
            Lane::F32 | Lane::F64 if k == 0 => self.e(Inst::MovF { dst: d, src: ra }),
            Lane::F32 => self.sse_imm(Sse::PSHUFD, d, ra, k),
            Lane::F64 => self.sse_imm(Sse::PSHUFD, d, ra, 0xee),
            Lane::I32 | Lane::I64 if k != 0 && self.has(Features::SSE4_1) => {
                self.sse_imm(if lane == Lane::I32 { Sse::PEXTRD } else { Sse::PEXTRQ }, d, ra, k)
            }
            Lane::I8 if self.has(Features::SSE4_1) => self.sse_imm(Sse::PEXTRB, d, ra, k),
            Lane::I32 | Lane::I64 => {
                let s = if lane == Lane::I32 { Size::D } else { Size::Q };
                let src = if k == 0 {
                    ra
                } else {
                    let t = self.vtmp();
                    self.sse_imm(Sse::PSHUFD, t, ra, if lane == Lane::I32 { k } else { 0xee });
                    t
                };
                self.e(Inst::MovFI { s, dst: d, src })
            }
            Lane::I16 => self.sse_imm(Sse::PEXTRW, d, ra, k),
            Lane::I8 => {
                self.sse_imm(Sse::PEXTRW, d, ra, k / 2);
                if k % 2 == 1 {
                    self.e(Inst::ShiftImm { op: Shift::Shr, s: Size::D, dst: d, imm: 8 })
                } else {
                    self.e(Inst::Ext { signed: false, from: Size::B, dst: d, src: d })
                }
            }
        }
    }

    /// Whether a scalar is alone in a register of vectors once it is there,
    /// zeros above it: an integer, whose register has none above its bits,
    /// or a float just loaded.
    fn clears(&self, x: Value) -> bool {
        self.ty(x).is_int() || matches!(self.p.func.inst(x), I::Load(..))
    }

    /// `d` = `ra` with `rx` in its lane `k`.
    pub(super) fn insert(&mut self, d: Reg, ra: Reg, rx: Reg, lane: Lane, k: u8) {
        match lane {
            Lane::F32 if k == 0 => self.sse3(Sse::MOVSS, d, ra, rx),
            Lane::F32 if self.has(Features::SSE4_1) => self.sse3_imm(Sse::INSERTPS, d, ra, rx, k << 4),
            Lane::I8 | Lane::I32 | Lane::I64 if self.has(Features::SSE4_1) => {
                let op = match lane {
                    Lane::I8 => Sse::PINSRB,
                    Lane::I32 => Sse::PINSRD,
                    _ => Sse::PINSRQ,
                };
                self.sse3_imm(op, d, ra, rx, k)
            }
            Lane::F64 => self.sse3(if k == 0 { Sse::MOVSD } else { Sse::UNPCKLPD }, d, ra, rx),
            Lane::I64 => {
                let t = self.vtmp();
                self.e(Inst::MovIF { s: Size::Q, dst: t, src: rx });
                self.sse3(if k == 0 { Sse::MOVSD } else { Sse::PUNPCKLQDQ }, d, ra, t)
            }
            Lane::I32 if k == 0 => {
                let t = self.vtmp();
                self.e(Inst::MovIF { s: Size::D, dst: t, src: rx });
                self.sse3(Sse::MOVSS, d, ra, t)
            }
            // Two words.
            Lane::I32 | Lane::F32 => {
                let g = self.tmp(Class::Int);
                if lane == Lane::F32 {
                    self.e(Inst::MovFI { s: Size::D, dst: g, src: rx });
                } else {
                    self.e(Inst::Mov { s: Size::Q, dst: g, src: rx });
                }
                self.e(Inst::MovF { dst: d, src: ra });
                self.sse_imm(Sse::PINSRW, d, g, 2 * k);
                self.e(Inst::ShiftImm { op: Shift::Shr, s: Size::D, dst: g, imm: 16 });
                self.sse_imm(Sse::PINSRW, d, g, 2 * k + 1)
            }
            Lane::I16 => self.sse3_imm(Sse::PINSRW, d, ra, rx, k),
            // The word of the byte, changed.
            Lane::I8 => {
                let (g, h) = (self.tmp(Class::Int), self.tmp(Class::Int));
                self.e(Inst::MovF { dst: d, src: ra });
                self.sse_imm(Sse::PEXTRW, g, d, k / 2);
                self.e(Inst::Mov { s: Size::Q, dst: h, src: rx });
                if k.is_multiple_of(2) {
                    self.e(Inst::AluImm { op: Alu::And, s: Size::D, dst: g, imm: 0xff00 });
                } else {
                    self.e(Inst::AluImm { op: Alu::And, s: Size::D, dst: g, imm: 0xff });
                    self.e(Inst::ShiftImm { op: Shift::Shl, s: Size::D, dst: h, imm: 8 });
                }
                self.e(Inst::Alu { op: Alu::Or, s: Size::D, dst: g, src: h });
                self.sse_imm(Sse::PINSRW, d, g, k / 2)
            }
        }
    }

    pub(super) fn vfcmp(&mut self, v: Value, c: FCond, a: Value, b: Value) {
        let double = self.ty(a).lane() == Some(Lane::F64);
        let cmp = if double { Sse::CMPPD } else { Sse::CMPPS };
        let (ra, rb, d) = (self.reg(a), self.reg(b), self.reg(v));
        // eq, lt, le, neq (true when unordered); gt and ge with the
        // operands swapped.
        let (x, y, pred) = match c {
            FCond::Eq => (ra, rb, 0),
            FCond::Lt => (ra, rb, 1),
            FCond::Le => (ra, rb, 2),
            FCond::Ne => (ra, rb, 4),
            FCond::Gt => (rb, ra, 1),
            FCond::Ge => (rb, ra, 2),
        };
        self.sse3_imm(cmp, d, x, y, pred)
    }

    /// A shuffle by its plan, of 16 bytes or (each half the same) of 32.
    pub(super) fn shuffle(&mut self, d: Reg, ops: [Reg; 2], plan: Plan) {
        // AVX alone shuffles the floats of 32 bytes only.
        let floats = self.wide && !self.has(Features::AVX2);
        match plan {
            Plan::Copy(s) => self.vcopy(d, ops[s]),
            Plan::Pshufd(s, imm) if floats => self.sse_imm(Sse::VPERMILPS, d, ops[s], imm),
            Plan::Pshufd(s, imm) => self.sse_imm(Sse::PSHUFD, d, ops[s], imm),
            Plan::Shufps(x, y, imm) => self.sse3_imm(Sse::SHUFPS, d, ops[x], ops[y], imm),
            Plan::Words(s, lo, hi) => {
                let mut src = ops[s];
                if lo != SAME {
                    self.sse_imm(Sse::PSHUFLW, d, src, lo);
                    src = d;
                }
                if hi != SAME {
                    self.sse_imm(Sse::PSHUFHW, d, src, hi);
                    src = d;
                }
                if src != d {
                    self.vcopy(d, src)
                }
            }
            Plan::Unpack(op, x, y) if floats => {
                let op = if op == Sse::PUNPCKLDQ { Sse::UNPCKLPS } else { Sse::UNPCKHPS };
                self.sse3(op, d, ops[x], ops[y])
            }
            Plan::Unpack(op, x, y) => self.sse3(op, d, ops[x], ops[y]),
            Plan::Pack(op, x, y) => self.pack(d, op, [x, y].map(|x| (ops[x], false))),
            // `vblendps` of 32 bytes: a bit for each of the 8 floats.
            Plan::Blend(Sse::BLENDPS, imm) if self.wide => {
                self.sse3_imm(Sse::BLENDPS, d, ops[0], ops[1], imm | imm << 4)
            }
            Plan::Blend(op, imm) => self.sse3_imm(op, d, ops[0], ops[1], imm),
            Plan::Palignr(high, low, n) => self.sse3_imm(Sse::PALIGNR, d, ops[high], ops[low], n),
            Plan::Pshufb(s, mask) => {
                let m = self.vtmp();
                self.vconst(m, mask);
                self.sse3(Sse::PSHUFB, d, ops[s], m)
            }
            Plan::Pshufb2(m0, m1) => {
                let (m, n, t) = (self.vtmp(), self.vtmp(), self.vtmp());
                self.vconst(m, m0);
                self.vconst(n, m1);
                self.sse3(Sse::PSHUFB, t, ops[1], n);
                self.sse3(Sse::PSHUFB, d, ops[0], m);
                self.sse(Sse::POR, d, t)
            }
        }
    }

    /// The low halves of the lanes of two vectors, by `op`, each lane given
    /// its low half first, that the instruction keeps as it is: with zeros
    /// above for bytes, its sign for words. A vector that `fits` has that
    /// already.
    fn pack(&mut self, d: Reg, op: Sse, [x, y]: [(Reg, bool); 2]) {
        let (group, ext, half) = if op == Sse::PACKUSWB { (0x71, 2, 8) } else { (0x72, 4, 16) };
        let mut low = |(r, fits): (Reg, bool)| {
            if fits {
                return r;
            }
            let (up, t) = (self.vtmp(), self.vtmp());
            self.shift_imm(group, 6, up, r, half);
            self.shift_imm(group, ext, t, up, half);
            t
        };
        let a = low(x);
        let b = if x == y { a } else { low(y) };
        self.sse3(op, d, a, b)
    }

    /// Whether the instruction `op` that packs lanes in halves keeps those of
    /// `v` as they are: numbers from 0 to 255 in lanes of 16 bits for
    /// `packuswb`, from -32768 to 32767 in lanes of 32 for `packssdw`.
    fn fits_half(&self, mut v: Value, op: Sse) -> bool {
        let f = &self.p.func;
        while let I::Cast(CastOp::Bitcast, x) = *f.inst(v)
            && f.ty(x).is_some_and(Type::is_vector)
        {
            v = x;
        }
        let (lane, half) = if op == Sse::PACKUSWB { (Lane::I16, 8) } else { (Lane::I32, 16) };
        if f.ty(v) != Some(Type::Vector(lane)) {
            return false;
        }
        let words = lane == Lane::I32;
        // The numbers of a constant that are never negative there.
        let most = if words { 0x7fff } else { 0xff };
        let small = |m: Value| match f.inst(m) {
            I::VConst(bytes) => (0..lane.count()).all(|i| ryvex_ir::vector::lane_bits(bytes, lane, i) <= most),
            _ => false,
        };
        let by = |k: Value| if let I::Iconst(k) = *f.inst(k) { k } else { 0 };
        let right = |k: u64, least: u64| (least..lane.bits() as u64).contains(&k);
        match *f.inst(v) {
            I::VBin(BinOp::And, a, b) => small(a) || small(b),
            I::VBin(BinOp::LShr, _, k) => right(by(k), half + words as u64),
            I::VBin(BinOp::AShr, _, k) => words && right(by(k), half),
            I::VIcmp(..) => words,
            _ => false,
        }
    }

    /// `bitcast` (or a conversion) between vectors, `load`, `store`,
    /// `select`, `copy` of one, of 16 bytes or of 32.
    pub(super) fn vmove(&mut self, v: Value) {
        let wide = self.wide;
        match self.p.func.inst(v).clone() {
            I::Cast(op, a) => {
                let (ra, d) = (self.reg(a), self.reg(v));
                match op {
                    CastOp::Bitcast => self.vcopy(d, ra),
                    CastOp::SIToF => self.sse(Sse::CVTDQ2PS, d, ra),
                    CastOp::FToSI => self.sse(Sse::CVTTPS2DQ, d, ra),
                    _ => unreachable!("conversions refused are made lane by lane"),
                }
            }
            I::Copy(a) => {
                let (ra, d) = (self.reg(a), self.reg(v));
                self.vcopy(d, ra)
            }
            I::Load(a, off) => {
                let ((base, index), d) = (self.address(a), self.reg(v));
                if wide {
                    self.e(Inst::LoadY { dst: d, base, index, off })
                } else {
                    self.e(Inst::LoadV { dst: d, base, index, off })
                }
            }
            I::Store(x, a, off) => {
                let (src, (base, index)) = (self.reg(x), self.address(a));
                if wide {
                    self.e(Inst::StoreY { src, base, index, off })
                } else {
                    self.e(Inst::StoreV { src, base, index, off })
                }
            }
            I::Select(c, a, b) => {
                let (ra, rb) = (self.reg(a), self.reg(b));
                let d = self.reg(v);
                self.vcopy(d, rb);
                let cc = self.truth(c);
                if wide {
                    self.e(Inst::CmovY { cc, dst: d, src: ra })
                } else {
                    self.e(Inst::CmovF { cc, dst: d, src: ra })
                }
            }
            i => unreachable!("not an operation on vectors: {i:?}"),
        }
    }

    /// The instruction that computes `op` on vectors of `lane` alone, of 32
    /// bytes when `wide`: `d = a op b` (`paddd`, `addpd`...).
    pub(super) fn simple_vbin(&self, op: BinOp, lane: Lane, wide: bool) -> Option<Sse> {
        let by = |w: [Sse; 4]| match lane.bytes() {
            1 => w[0],
            2 => w[1],
            4 => w[2],
            _ => w[3],
        };
        match (op, lane) {
            (BinOp::Add, _) => Some(by([Sse::PADDB, Sse::PADDW, Sse::PADDD, Sse::PADDQ])),
            (BinOp::Sub, _) => Some(by([Sse::PSUBB, Sse::PSUBW, Sse::PSUBD, Sse::PSUBQ])),
            // AVX alone: the logic of floats, on 32 bytes.
            (BinOp::And, _) if wide && !self.has(Features::AVX2) => Some(Sse::ANDPS),
            (BinOp::Or, _) if wide && !self.has(Features::AVX2) => Some(Sse::ORPS),
            (BinOp::Xor, _) if wide && !self.has(Features::AVX2) => Some(Sse::XORPS),
            (BinOp::And, _) => Some(Sse::PAND),
            (BinOp::Or, _) => Some(Sse::POR),
            (BinOp::Xor, _) => Some(Sse::PXOR),
            (BinOp::Mul, Lane::I16) => Some(Sse::PMULLW),
            (BinOp::FAdd, Lane::F32) => Some(Sse::ADDPS),
            (BinOp::FSub, Lane::F32) => Some(Sse::SUBPS),
            (BinOp::FMul, Lane::F32) => Some(Sse::MULPS),
            (BinOp::FDiv, Lane::F32) => Some(Sse::DIVPS),
            (BinOp::FAdd, _) => Some(Sse::ADDPD),
            (BinOp::FSub, _) => Some(Sse::SUBPD),
            (BinOp::FMul, _) => Some(Sse::MULPD),
            (BinOp::FDiv, _) => Some(Sse::DIVPD),
            _ => None,
        }
    }

    /// The instruction that makes a choice whole, when it is the least or
    /// the greatest of integers: SSE2 has those of unsigned bytes and of
    /// signed words, SSE4.1 those of the other lanes up to 32 bits.
    pub(super) fn least_or_greatest(&self, c: blend::Blend) -> Option<Sse> {
        let m = blend::min_max(&self.p.func, c)?;
        let sse2 = matches!((m.lane, m.signed), (Lane::I8, false) | (Lane::I16, true));
        if !sse2 && !self.has(Features::SSE4_1) {
            return None;
        }
        let (min, max) = match (m.lane, m.signed) {
            (Lane::I8, false) => (Sse::PMINUB, Sse::PMAXUB),
            (Lane::I8, true) => (Sse::PMINSB, Sse::PMAXSB),
            (Lane::I16, false) => (Sse::PMINUW, Sse::PMAXUW),
            (Lane::I16, true) => (Sse::PMINSW, Sse::PMAXSW),
            (Lane::I32, false) => (Sse::PMINUD, Sse::PMAXUD),
            (Lane::I32, true) => (Sse::PMINSD, Sse::PMAXSD),
            _ => return None,
        };
        Some(if m.greatest { max } else { min })
    }

    /// The subtraction of unsigned lanes that stops at 0.
    pub(super) fn saturated(&self, s: blend::Saturated) -> Option<Sse> {
        match s.lane {
            Lane::I8 => Some(Sse::PSUBUSB),
            Lane::I16 => Some(Sse::PSUBUSW),
            _ => None,
        }
    }

    /// The instructions that compute what `v` ends, with their operands
    /// (without the second, zeros) and what they leave out, the one that
    /// leaves out the most first: the sum of eight bytes or of their
    /// differences, the sum of two products, one product, the mean.
    pub(super) fn whole(&self, v: Value) -> Vec<(Sse, Value, Option<Value>, Vec<Value>)> {
        let f = &self.p.func;
        let mut out = vec![];
        if let Some(p) = pairs::bytes(f, v) {
            let mut made = p.made.clone();
            let x = pairs::bare(f, p.a, &mut made);
            if let Some((Lane::I8, [a, b], more)) = blend::apart(f, x) {
                made.push(x);
                made.extend(more);
                out.push((Sse::PSADBW, a, Some(b), made));
            }
            out.push((Sse::PSADBW, p.a, None, p.made));
        } else if let Some(p) = pairs::pairs(f, v).or_else(|| pairs::product(f, v))
            && p.from == Lane::I16
            && let Some(b) = p.b
        {
            out.push((Sse::PMADDWD, p.a, Some(b), p.made));
        } else if let Some(m) = blend::mean(f, v).filter(|m| m.up) {
            let sse = if m.lane == Lane::I8 { Sse::PAVGB } else { Sse::PAVGW };
            out.push((sse, m.a, Some(m.b), m.made));
        }
        out
    }

    pub(super) fn vbin(&mut self, v: Value, op: BinOp, a: Value, b: Value) {
        let lane = self.ty(v).lane().expect("a vector");
        let whole = self.whole(v).into_iter().find(|w| w.3.iter().all(|m| self.fused[m.index()]));
        if let Some((sse, a, b, _)) = whole {
            let (ra, d) = (self.reg(a), self.reg(v));
            let rb = match b {
                Some(b) => self.reg(b),
                None => {
                    let zero = self.vtmp();
                    self.vconst(zero, 0);
                    zero
                }
            };
            return self.sse3(sse, d, ra, rb);
        }
        if let Some(s) = blend::saturated(&self.p.func, v)
            && self.fused[s.made[0].index()]
            && let Some(sse) = self.saturated(s)
        {
            let (ra, rb, d) = (self.reg(s.a), self.reg(s.b), self.reg(v));
            return self.sse3(sse, d, ra, rb);
        }
        if let Some(c) = blend::blend(&self.p.func, v)
            && self.fused[c.made[1].index()]
            && let Some(sse) = self.least_or_greatest(c)
        {
            let (ra, rb, d) = (self.reg(c.a), self.reg(c.b), self.reg(v));
            return self.sse3(sse, d, ra, rb);
        }
        if let Some(sse) = self.simple_vbin(op, lane, self.wide) {
            // A load folded into the operation ([`Lower::foldable_load`]),
            // with AVX: its second operand.
            let loaded = |x: Value| self.fused[x.index()] && matches!(self.p.func.inst(x), I::Load(..));
            let (a, b, folded) = match (loaded(a), loaded(b)) {
                (_, true) => (a, b, true),
                (true, false) => (b, a, true),
                _ => (a, b, false),
            };
            let (ra, d) = (self.reg(a), self.reg(v));
            if folded {
                let I::Load(at, off) = *self.p.func.inst(b) else { unreachable!() };
                let (base, index) = self.address(at);
                let wide = self.wide;
                return self.e(Inst::VexMem { op: sse, dst: d, a: ra, base, index, off, wide });
            }
            let rb = self.reg(b);
            return self.sse3(sse, d, ra, rb);
        }
        let (ra, d) = (self.reg(a), self.reg(v));
        match op {
            BinOp::Mul if self.has(Features::SSE4_1) => {
                let rb = self.reg(b);
                self.sse3(Sse::PMULLD, d, ra, rb)
            }
            // The products of the even lanes and of the odd ones, of 64
            // bits (`pmuludq`), their low halves put back together.
            BinOp::Mul => {
                let rb = self.reg(b);
                let (even, odd, ob) = (self.vtmp(), self.vtmp(), self.vtmp());
                self.sse3(Sse::PMULUDQ, even, ra, rb);
                self.sse_imm(Sse::PSHUFD, odd, ra, 0xf5);
                self.sse_imm(Sse::PSHUFD, ob, rb, 0xf5);
                self.sse(Sse::PMULUDQ, odd, ob);
                self.sse_imm(Sse::PSHUFD, d, even, 0x08);
                let t = self.vtmp();
                self.sse_imm(Sse::PSHUFD, t, odd, 0x08);
                self.sse(Sse::PUNPCKLDQ, d, t)
            }
            BinOp::Shl | BinOp::LShr | BinOp::AShr => {
                let bits = lane.bits();
                // 71, 72, 73 for words, doublewords, quadwords; `/ext` by
                // the operation.
                let group = match lane.bytes() {
                    2 => 0x71,
                    4 => 0x72,
                    _ => 0x73,
                };
                let ext = match op {
                    BinOp::Shl => 6,
                    BinOp::LShr => 2,
                    _ => 4,
                };
                if let I::Iconst(c) = *self.p.func.inst(b) {
                    let imm = (c % bits as u64) as u8;
                    if imm != 0 {
                        self.shift_imm(group, ext, d, ra, imm)
                    } else {
                        self.vcopy(d, ra)
                    }
                    return;
                }
                // The count, modulo the bits of a lane (SSE2 gives 0 beyond).
                let rb = self.reg(b);
                let (g, t) = (self.tmp(Class::Int), self.vtmp());
                self.e(Inst::Mov { s: Size::Q, dst: g, src: rb });
                self.e(Inst::AluImm { op: Alu::And, s: Size::D, dst: g, imm: bits as i32 - 1 });
                self.e(Inst::MovIF { s: Size::D, dst: t, src: g });
                let sse = match (op, lane.bytes()) {
                    (BinOp::Shl, 2) => Sse::PSLLW,
                    (BinOp::Shl, 4) => Sse::PSLLD,
                    (BinOp::Shl, _) => Sse::PSLLQ,
                    (BinOp::LShr, 2) => Sse::PSRLW,
                    (BinOp::LShr, 4) => Sse::PSRLD,
                    (BinOp::LShr, _) => Sse::PSRLQ,
                    (_, 2) => Sse::PSRAW,
                    _ => Sse::PSRAD,
                };
                self.sse3(sse, d, ra, t)
            }
            _ => unreachable!("operations refused are made lane by lane"),
        }
    }

    pub(super) fn vicmp(&mut self, v: Value, c: ICond, a: Value, b: Value) {
        let lane = self.ty(a).lane().expect("a vector");
        let (mut ra, mut rb, d) = (self.reg(a), self.reg(b), self.reg(v));
        if lane == Lane::I64 && matches!(c, ICond::Eq | ICond::Ne) && self.has(Features::SSE4_1) {
            self.sse3(Sse::PCMPEQQ, d, ra, rb);
            if c == ICond::Ne {
                self.vnot(d)
            }
            return;
        }
        // With SSE4.1, `a <= b` is `min(a, b) == a` and `a >= b` is
        // `max(a, b) == a`: in their order, those of `>` and `<` negated.
        if lane != Lane::I64
            && self.has(Features::SSE4_1)
            && !matches!(c, ICond::Eq | ICond::Ne | ICond::Sgt | ICond::Slt)
        {
            let (min, max, eq) = match (lane, matches!(c, ICond::Sle | ICond::Sge)) {
                (Lane::I8, true) => (Sse::PMINSB, Sse::PMAXSB, Sse::PCMPEQB),
                (Lane::I8, false) => (Sse::PMINUB, Sse::PMAXUB, Sse::PCMPEQB),
                (Lane::I16, true) => (Sse::PMINSW, Sse::PMAXSW, Sse::PCMPEQW),
                (Lane::I16, false) => (Sse::PMINUW, Sse::PMAXUW, Sse::PCMPEQW),
                (_, true) => (Sse::PMINSD, Sse::PMAXSD, Sse::PCMPEQD),
                (_, false) => (Sse::PMINUD, Sse::PMAXUD, Sse::PCMPEQD),
            };
            let (op, not) = match c {
                ICond::Sle | ICond::Ule => (min, false),
                ICond::Sge | ICond::Uge => (max, false),
                ICond::Ugt => (min, true),
                _ => (max, true),
            };
            let t = self.vtmp();
            self.sse3(op, t, ra, rb);
            self.sse3(eq, d, t, ra);
            if not {
                self.vnot(d)
            }
            return;
        }
        if lane == Lane::I64 && !matches!(c, ICond::Eq | ICond::Ne) {
            // SSE4.2: `pcmpgtq`, as the other widths below.
        } else if lane == Lane::I64 {
            // Equal when both halves are: the comparison of the
            // doublewords, and with its halves swapped.
            let t = self.vtmp();
            self.sse3(Sse::PCMPEQD, d, ra, rb);
            self.sse_imm(Sse::PSHUFD, t, d, 0xb1);
            self.sse(Sse::PAND, d, t);
            if c == ICond::Ne {
                self.vnot(d)
            }
            return;
        }
        let (eq, gt) = match lane {
            Lane::I8 => (Sse::PCMPEQB, Sse::PCMPGTB),
            Lane::I16 => (Sse::PCMPEQW, Sse::PCMPGTW),
            Lane::I64 => (Sse::PCMPEQQ, Sse::PCMPGTQ),
            _ => (Sse::PCMPEQD, Sse::PCMPGTD),
        };
        // Unsigned: the sign bit of each lane flipped, then compared as signed.
        if matches!(c, ICond::Ult | ICond::Ule | ICond::Ugt | ICond::Uge) {
            let sign = (0..16 / lane.bytes()).fold(0u128, |m, i| m | 1 << (i * lane.bits() + lane.bits() - 1));
            let (bias, xa, xb) = (self.vtmp(), self.vtmp(), self.vtmp());
            self.vconst(bias, sign);
            self.sse3(Sse::PXOR, xa, ra, bias);
            self.sse3(Sse::PXOR, xb, rb, bias);
            (ra, rb) = (xa, xb);
        }
        let (op, x, y, not) = match c {
            ICond::Eq => (eq, ra, rb, false),
            ICond::Ne => (eq, ra, rb, true),
            ICond::Sgt | ICond::Ugt => (gt, ra, rb, false),
            ICond::Slt | ICond::Ult => (gt, rb, ra, false),
            ICond::Sge | ICond::Uge => (gt, rb, ra, true),
            ICond::Sle | ICond::Ule => (gt, ra, rb, true),
        };
        self.sse3(op, d, x, y);
        if not {
            self.vnot(d)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn picks(p: &[u8]) -> [u8; 16] {
        let mut a = [0; 16];
        a[..p.len()].copy_from_slice(p);
        a
    }

    #[test]
    fn shuffles_are_planned() {
        assert_eq!(plan_sse2(Lane::I32, &picks(&[0, 1, 2, 3])), Some(Plan::Copy(0)));
        assert_eq!(plan_sse2(Lane::F32, &picks(&[3, 2, 1, 0])), Some(Plan::Pshufd(0, 0x1b)));
        assert_eq!(plan_sse2(Lane::F32, &picks(&[0, 1, 4, 5])), Some(Plan::Shufps(0, 1, 0x44)));
        assert_eq!(plan_sse2(Lane::I32, &picks(&[0, 4, 1, 5])), Some(Plan::Unpack(Sse::PUNPCKLDQ, 0, 1)));
        assert_eq!(plan_sse2(Lane::F64, &picks(&[1, 2])), Some(Plan::Shufps(0, 1, 0x4e)));
        assert_eq!(plan_sse2(Lane::I64, &picks(&[3, 3])), Some(Plan::Pshufd(1, 0xee)));
        assert_eq!(plan_sse2(Lane::I16, &picks(&[1, 0, 3, 2, 4, 5, 7, 6])), Some(Plan::Words(0, 0xb1, 0xb4)));
        assert_eq!(
            plan_sse2(Lane::I8, &picks(&[2, 3, 0, 1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])),
            Some(Plan::Words(0, 0xe1, SAME))
        );
        assert_eq!(
            plan_sse2(Lane::I8, &picks(&[8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31])),
            Some(Plan::Unpack(Sse::PUNPCKHBW, 0, 1))
        );
        assert_eq!(plan_sse2(Lane::I8, &picks(&[1, 0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])), None);
        let evens: Vec<u8> = (0..16).map(|i| 2 * i).collect();
        assert_eq!(plan_sse2(Lane::I8, &picks(&evens)), Some(Plan::Pack(Sse::PACKUSWB, 0, 1)));
        let words = Some(Plan::Pack(Sse::PACKSSDW, 1, 0));
        assert_eq!(plan_sse2(Lane::I16, &picks(&[8, 10, 12, 14, 0, 2, 4, 6])), words);
        assert_eq!(plan_sse2(Lane::I32, &picks(&[0, 4, 2, 6])), None);
        assert_eq!(plan(Lane::I32, &picks(&[0, 4, 2, 6]), Features::BASELINE), None);
    }

    #[test]
    fn shuffles_of_ssse3_and_sse41_are_planned() {
        let v2 = Features::X86_64_V2;
        let ssse3 = Features::BASELINE.with(Features::SSSE3);
        assert_eq!(plan(Lane::I32, &picks(&[0, 5, 2, 7]), v2), Some(Plan::Blend(Sse::PBLENDW, 0xcc)));
        assert_eq!(plan(Lane::F32, &picks(&[4, 1, 2, 7]), v2), Some(Plan::Blend(Sse::BLENDPS, 0b1001)));
        // Two doubles: always a shuffle of SSE2.
        assert_eq!(plan(Lane::F64, &picks(&[0, 3]), v2), Some(Plan::Shufps(0, 1, 0xe4)));
        // Without SSE4.1, no blend: bytes.
        assert!(matches!(plan(Lane::I32, &picks(&[0, 5, 2, 7]), ssse3), Some(Plan::Pshufb2(..))));
        assert_eq!(plan(Lane::I32, &picks(&[1, 2, 3, 4]), v2), Some(Plan::Palignr(1, 0, 4)));
        assert_eq!(plan(Lane::I32, &picks(&[5, 6, 7, 0]), v2), Some(Plan::Palignr(0, 1, 4)));
        assert_eq!(
            plan(Lane::I8, &picks(&[3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2]), v2),
            Some(Plan::Palignr(0, 0, 3))
        );
        let rev: Vec<u8> = (0..16).rev().collect();
        let mask = (0..16).fold(0u128, |m, j| m | (15 - j as u128) << (8 * j));
        assert_eq!(plan(Lane::I8, &picks(&rev), v2), Some(Plan::Pshufb(0, mask)));
        let mut any = [0u8; 16];
        any[..8].copy_from_slice(&[7, 12, 3, 3, 0, 15, 9, 1]);
        let Some(Plan::Pshufb2(m0, m1)) = plan(Lane::I16, &any, v2) else { panic!() };
        assert_eq!(m0 as u16, 0x0f0e);
        assert_eq!(m1 as u16, 0x8080);
        assert_eq!((m1 >> 16) as u16, 0x0908);
    }
}
