//! Vectors of 32 bytes in ymm registers, for a processor with AVX (the
//! others split them in two vectors of 16 bytes before, see
//! [`ryvex_codegen::prepare::split_wide`]). AVX computes on the floats of
//! 32 bytes and makes their logic (`vandps`...), their comparisons and the
//! conversions between `i32` and `f32`; AVX2 adds the integers (sums,
//! products of `i16` and `i32`, shifts, comparisons), the broadcasts and the
//! shuffles across the halves (`vpermq`, `vpermd`). The others are made by
//! halves before ([`native`], [`ryvex_ir::vector::expand`]): two operations
//! of 16 bytes, the halves taken by `vextractf128` and put back together by
//! `vinsertf128`, as LLVM does.
//!
//! The same instructions as those of 16 bytes ([`super::simd`]), in the
//! encoding of VEX of 32 bytes: those helpers read [`Lower::wide`].

use super::simd::{Plan, imm4, plan, widen};
use super::*;
use ryvex_codegen::cpu::{self, Features};
use ryvex_ir::vector::Bits;
use ryvex_ir::{FmaOp, Function, Lane};

/// Whether an operation whose result is a vector of 32 bytes is lowered as
/// it is.
pub fn native(f: &Function, inst: &I, lane: Lane) -> bool {
    let cpu = cpu::current();
    let avx2 = cpu.has(Features::AVX2);
    let lane_of = |v: Value| f.ty(v).and_then(Type::lane).expect("a vector");
    match *inst {
        I::VBin(op, ..) => match op {
            BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv => lane.is_float(),
            BinOp::And | BinOp::Or | BinOp::Xor => !lane.is_float(),
            BinOp::Add | BinOp::Sub => avx2 && !lane.is_float(),
            BinOp::Mul | BinOp::AShr => avx2 && matches!(lane, Lane::I16 | Lane::I32),
            BinOp::Shl | BinOp::LShr => avx2 && matches!(lane, Lane::I16 | Lane::I32 | Lane::I64),
            _ => false,
        },
        I::VIcmp(..) => avx2,
        I::VFcmp(..) => true,
        I::Unary(op, _) => round_imm(op).is_some(),
        I::Fma(op, ..) => op == FmaOp::MulAdd || cpu.has(Features::FMA),
        I::VShuffle(_, _, picks) => plan_wide(lane, &picks, cpu).is_some(),
        I::Cast(op, a) => matches!(
            (op, lane_of(a), lane),
            (CastOp::Bitcast, ..) | (CastOp::SIToF, Lane::I32, Lane::F32) | (CastOp::FToSI, Lane::F32, Lane::I32)
        ),
        _ => true,
    }
}

/// How a shuffle of 32 bytes is made; the operands are 0 and 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wide {
    /// Each half of the result a half of an operand, numbered from 0 (the
    /// low half of the first) to 3: `vperm2f128` by the immediate, or a
    /// copy, or `vinsertf128`.
    Halves(u8),
    /// The same shuffle of 16 bytes in each half, of the same half of the
    /// operands.
    InLane(Plan),
    /// AVX2: the quadwords of one operand, `vpermq` or `vpermpd`.
    Permq(usize, u8),
    /// AVX2: the doublewords of one operand, `vpermd` or `vpermps` by a
    /// constant of their indices.
    Permd(usize, [u8; 8]),
}

/// How a shuffle of 32 bytes is made whole, if it is.
fn plan_wide(lane: Lane, picks: &[u8; 32], cpu: Features) -> Option<Wide> {
    let n = 32 / lane.bytes() as usize;
    let h = n / 2;
    let picks = &picks[..n];
    if let Some(w) = widen(picks, h) {
        return Some(Wide::Halves(w[0] | w[1] << 4));
    }
    // Each lane from the same half of an operand, the same way in both.
    let operand = |i: usize| picks[i] as usize / n;
    let within = |i: usize| picks[i] as usize % n;
    if (0..n).all(|i| within(i) / h == i / h)
        && (0..h).all(|i| operand(i) == operand(i + h) && within(i) % h == within(i + h) % h)
    {
        let mut p16 = [0u8; 16];
        for (i, p) in p16.iter_mut().enumerate().take(h) {
            *p = (operand(i) * h + within(i) % h) as u8;
        }
        if let Some(p) = plan(lane, &p16, cpu)
            && (cpu.has(Features::AVX2)
                || matches!(
                    p,
                    Plan::Copy(_)
                        | Plan::Pshufd(..)
                        | Plan::Shufps(..)
                        | Plan::Blend(Sse::BLENDPS, _)
                        | Plan::Unpack(Sse::PUNPCKLDQ | Sse::PUNPCKHDQ, ..)
                ))
        {
            return Some(Wide::InLane(p));
        }
    }
    if !cpu.has(Features::AVX2) {
        return None;
    }
    let op = operand(0);
    if (0..n).any(|i| operand(i) != op) {
        return None;
    }
    let picks: Vec<u8> = picks.iter().map(|&p| p % n as u8).collect();
    match lane.bytes() {
        8 => Some(Wide::Permq(op, imm4(picks.iter().copied()))),
        4 => Some(Wide::Permd(op, picks.try_into().expect("8 lanes"))),
        b => {
            let dwords = widen(&picks, 4 / b as usize)?;
            Some(Wide::Permd(op, dwords.try_into().expect("8 lanes")))
        }
    }
}

impl Lower<'_> {
    /// An operation on vectors of 32 bytes, or on one of them: [`Lower::wide`]
    /// is set.
    pub(super) fn wide_vector(&mut self, v: Value) {
        let f = &self.p.func;
        let t = f.ty(v);
        match f.inst(v).clone() {
            I::VConst(bytes) => {
                let d = self.reg(v);
                self.vconst32(d, ryvex_ir::vector::from_bytes(&bytes))
            }
            I::VSplat(x) => {
                let lane = t.and_then(Type::lane).expect("a vector");
                let (rx, d) = (self.reg(x), self.reg(v));
                self.wide_splat(d, rx, lane)
            }
            // A lane of the low half is read in the register; one of the
            // high half, in that half taken out.
            I::VExtract(a, k) => {
                let ta = self.ty(a);
                let (lane, h) = (ta.lane().expect("a vector"), ta.lanes() as u8 / 2);
                let (ra, d) = (self.reg(a), self.reg(v));
                let src = if k < h { ra } else { self.high_half(ra) };
                self.wide = false;
                self.extract(d, src, lane, k % h)
            }
            I::VInsert(a, x, k) => {
                let ta = self.ty(a);
                let (lane, h) = (ta.lane().expect("a vector"), ta.lanes() as u8 / 2);
                let (ra, rx, d) = (self.reg(a), self.reg(x), self.reg(v));
                let src = if k < h { ra } else { self.high_half(ra) };
                let t = self.vtmp();
                self.wide = false;
                self.insert(t, src, rx, lane, k % h);
                self.e(Inst::Vex { op: Sse::VINSERTF128, dst: d, a: Some(ra), src: t, imm: Some(k / h), wide: true })
            }
            I::VHalf(a, 0) => {
                let (ra, d) = (self.reg(a), self.reg(v));
                self.e(Inst::MovF { dst: d, src: ra })
            }
            I::VHalf(a, _) => {
                let (ra, d) = (self.reg(a), self.reg(v));
                self.e(Inst::Vex { op: Sse::VEXTRACTF128, dst: d, a: None, src: ra, imm: Some(1), wide: true })
            }
            I::VConcat(a, b) => {
                let (ra, rb, d) = (self.reg(a), self.reg(b), self.reg(v));
                self.e(Inst::Vex { op: Sse::VINSERTF128, dst: d, a: Some(ra), src: rb, imm: Some(1), wide: true })
            }
            I::VBin(op, a, b) => self.vbin(v, op, a, b),
            I::Unary(op, a) => self.vround(v, op, a),
            I::VIcmp(c, a, b) => self.vicmp(v, c, a, b),
            I::VFcmp(c, a, b) => self.vfcmp(v, c, a, b),
            I::VShuffle(a, b, picks) => {
                let lane = t.and_then(Type::lane).expect("a vector");
                let plan = plan_wide(lane, &picks, cpu::current()).expect("shuffles refused are made by halves");
                let ops = [self.reg(a), self.reg(b)];
                let d = self.reg(v);
                self.wide_shuffle(d, ops, lane, plan)
            }
            I::Cast(..) | I::Copy(_) | I::Load(..) | I::Store(..) | I::Select(..) => self.vmove(v),
            i => unreachable!("not an operation on vectors: {i:?}"),
        }
    }

    /// The high half of `src`, in a register of its own.
    fn high_half(&mut self, src: Reg) -> Reg {
        let t = self.vtmp();
        self.e(Inst::Vex { op: Sse::VEXTRACTF128, dst: t, a: None, src, imm: Some(1), wide: true });
        t
    }

    /// The 32 bytes `bits` in `d`: each half made as one of 16 bytes,
    /// then put together.
    pub(super) fn vconst32(&mut self, d: Reg, [lo, hi]: Bits) {
        self.wide = false;
        if lo == 0 && hi == 0 {
            // vpxor of 16 bytes clears the others.
            self.e(Inst::VZero { dst: d, wide: true });
        } else if lo == u128::MAX && hi == u128::MAX && self.has(Features::AVX2) {
            self.e(Inst::VOnes { dst: d, wide: true });
        } else {
            let t = self.vtmp();
            self.vconst(t, lo);
            let u = if hi == lo {
                t
            } else {
                let u = self.vtmp();
                self.vconst(u, hi);
                u
            };
            self.e(Inst::Vex { op: Sse::VINSERTF128, dst: d, a: Some(t), src: u, imm: Some(1), wide: true })
        }
        self.wide = true;
    }

    /// `d` = `rx` in every lane: a broadcast with AVX2, else the vector of
    /// 16 bytes twice.
    fn wide_splat(&mut self, d: Reg, rx: Reg, lane: Lane) {
        if self.has(Features::AVX2) {
            let (op, src) = match lane {
                Lane::F32 => (Sse::VBROADCASTSS, rx),
                Lane::F64 => (Sse::VBROADCASTSD, rx),
                _ => {
                    let t = self.vtmp();
                    let s = if lane == Lane::I64 { Size::Q } else { Size::D };
                    self.e(Inst::MovIF { s, dst: t, src: rx });
                    let op = match lane {
                        Lane::I8 => Sse::VPBROADCASTB,
                        Lane::I16 => Sse::VPBROADCASTW,
                        Lane::I32 => Sse::VPBROADCASTD,
                        _ => Sse::VPBROADCASTQ,
                    };
                    (op, t)
                }
            };
            return self.e(Inst::Vex { op, dst: d, a: None, src, imm: None, wide: true });
        }
        let t = self.vtmp();
        self.wide = false;
        self.splat(t, rx, lane);
        self.wide = true;
        self.e(Inst::Vex { op: Sse::VINSERTF128, dst: d, a: Some(t), src: t, imm: Some(1), wide: true })
    }

    fn wide_shuffle(&mut self, d: Reg, ops: [Reg; 2], lane: Lane, plan: Wide) {
        let float = lane.is_float();
        match plan {
            Wide::Halves(0x10) => self.vcopy(d, ops[0]),
            Wide::Halves(0x32) => self.vcopy(d, ops[1]),
            // The low half of an operand, then the low half of another:
            // `vinsertf128`.
            Wide::Halves(imm) if imm & 0x11 == 0 => {
                let (lo, hi) = (ops[(imm & 2) as usize / 2], ops[(imm >> 4 & 2) as usize / 2]);
                self.e(Inst::Vex { op: Sse::VINSERTF128, dst: d, a: Some(lo), src: hi, imm: Some(1), wide: true })
            }
            Wide::Halves(imm) => self.e(Inst::Vex {
                op: Sse::VPERM2F128,
                dst: d,
                a: Some(ops[0]),
                src: ops[1],
                imm: Some(imm),
                wide: true,
            }),
            Wide::InLane(p) => self.shuffle(d, ops, p),
            Wide::Permq(s, imm) => {
                let op = if float { Sse::VPERMPD } else { Sse::VPERMQ };
                self.e(Inst::Vex { op, dst: d, a: None, src: ops[s], imm: Some(imm), wide: true })
            }
            Wide::Permd(s, idx) => {
                let bits = idx.iter().enumerate().fold([0u128; 2], |mut b, (i, &x)| {
                    b[i / 4] |= (x as u128) << (32 * (i % 4));
                    b
                });
                let t = self.tmp(Class::Wide);
                self.vconst32(t, bits);
                let op = if float { Sse::VPERMPS } else { Sse::VPERMD };
                self.e(Inst::Vex { op, dst: d, a: Some(t), src: ops[s], imm: None, wide: true })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn picks(p: &[u8]) -> [u8; 32] {
        let mut a = [0; 32];
        a[..p.len()].copy_from_slice(p);
        a
    }

    #[test]
    fn shuffles_of_32_bytes_are_planned() {
        let v3 = Features::X86_64_V3;
        let avx = Features::X86_64_V2.with(Features::AVX);
        // The halves swapped; the low halves of both.
        assert_eq!(plan_wide(Lane::I32, &picks(&[4, 5, 6, 7, 0, 1, 2, 3]), v3), Some(Wide::Halves(0x01)));
        assert_eq!(plan_wide(Lane::F64, &picks(&[0, 1, 4, 5]), avx), Some(Wide::Halves(0x20)));
        // The same in each half.
        assert_eq!(
            plan_wide(Lane::F32, &picks(&[1, 0, 3, 2, 5, 4, 7, 6]), avx),
            Some(Wide::InLane(Plan::Pshufd(0, 0xb1)))
        );
        assert_eq!(
            plan_wide(Lane::I32, &picks(&[0, 8, 1, 9, 4, 12, 5, 13]), v3),
            Some(Wide::InLane(Plan::Unpack(Sse::PUNPCKLDQ, 0, 1)))
        );
        // Across the halves.
        assert_eq!(plan_wide(Lane::I64, &picks(&[3, 2, 1, 0]), v3), Some(Wide::Permq(0, 0x1b)));
        assert_eq!(plan_wide(Lane::I64, &picks(&[3, 2, 1, 0]), avx), None);
        assert_eq!(
            plan_wide(Lane::F32, &picks(&[7, 6, 5, 4, 3, 2, 1, 0]), v3),
            Some(Wide::Permd(0, [7, 6, 5, 4, 3, 2, 1, 0]))
        );
        assert_eq!(plan_wide(Lane::I32, &picks(&[0, 9, 2, 11, 4, 13, 6, 0]), v3), None);
    }
}
