//! Vectors of 16 bytes in the registers of Advanced SIMD (NEON), which
//! every AArch64 has, their multiplication-additions fused (`fmla`). Only
//! the product of `i64` lanes is made lane by lane before ([`native`],
//! [`ryvex_ir::vector::expand`]).

use super::*;
use ryvex_codegen::{blend, pairs};
use ryvex_ir::{Function, Lane};

/// Whether an operation on vectors is lowered as it is.
pub fn native(_: &Function, inst: &I, ty: Type) -> bool {
    match *inst {
        I::VBin(op, ..) => match op {
            BinOp::Mul => ty.lane() != Some(Lane::I64),
            BinOp::Add
            | BinOp::Sub
            | BinOp::And
            | BinOp::Or
            | BinOp::Xor
            | BinOp::Shl
            | BinOp::LShr
            | BinOp::AShr
            | BinOp::FAdd
            | BinOp::FSub
            | BinOp::FMul
            | BinOp::FDiv => true,
            _ => false,
        },
        _ => true,
    }
}

const ADD: u32 = 0x4e20_8400;
const SUB: u32 = 0x6e20_8400;
const MUL: u32 = 0x4e20_9c00;
const AND: u32 = 0x4e20_1c00;
const ORR: u32 = 0x4ea0_1c00;
const EOR: u32 = 0x6e20_1c00;
const CMEQ: u32 = 0x6e20_8c00;
const CMGT: u32 = 0x4e20_3400;
const CMGE: u32 = 0x4e20_3c00;
const CMHI: u32 = 0x6e20_3400;
const CMHS: u32 = 0x6e20_3c00;
const SSHL: u32 = 0x4e20_4400;
const USHL: u32 = 0x6e20_4400;
const FADD: u32 = 0x4e20_d400;
const FSUB: u32 = 0x4ea0_d400;
const FMUL: u32 = 0x6e20_dc00;
const FDIV: u32 = 0x6e20_fc00;
/// `fmla vd.4s, vn.4s, vm.4s`: `vd += vn * vm`, rounded once; `fmls`:
/// `vd -= vn * vm`.
const FMLA: u32 = 0x4e20_cc00;
const FMLS: u32 = 0x4ea0_cc00;
const SMAX: u32 = 0x4e20_6400;
const SMIN: u32 = 0x4e20_6c00;
const UMAX: u32 = 0x6e20_6400;
const UMIN: u32 = 0x6e20_6c00;
const FCMEQ: u32 = 0x4e20_e400;
const FCMGE: u32 = 0x6e20_e400;
const FCMGT: u32 = 0x6ea0_e400;
const NOT: u32 = 0x6e20_5800;
const SCVTF: u32 = 0x4e21_d800;
const UCVTF: u32 = 0x6e21_d800;
const FCVTZS: u32 = 0x4ea1_b800;
const FCVTZU: u32 = 0x6ea1_b800;
const SHL_IMM: u32 = 0x4f00_5400;
const SSHR_IMM: u32 = 0x4f00_0400;
const USHR_IMM: u32 = 0x6f00_0400;
const DUP_GENERAL: u32 = 0x4e00_0c00;
const DUP_ELEMENT: u32 = 0x4e00_0400;
/// `ld1r {vt.2d}, [xn]`: 8 bytes of memory in both halves.
const LD1R_2D: u32 = 0x4d40_cc00;
const UMOV: u32 = 0x0e00_3c00;
const INS_GENERAL: u32 = 0x4e00_1c00;
const INS_ELEMENT: u32 = 0x6e00_0400;
const EXT: u32 = 0x6e00_0000;
/// The sums of pairs of lanes, extended, and those of the lanes as they are;
/// the products of the low halves, and of the high ones, extended.
const SADDLP: u32 = 0x4e20_2800;
const UADDLP: u32 = 0x6e20_2800;
const ADDP: u32 = 0x4e20_bc00;
const SMULL: u32 = 0x0e20_c000;
const SMULL2: u32 = 0x4e20_c000;
/// The means, with 1 added or not, and the difference without its sign.
const URHADD: u32 = 0x6e20_1400;
const UHADD: u32 = 0x6e20_0400;
const UABD: u32 = 0x6e20_7400;
const REV64: u32 = 0x4e20_0800;
/// The difference of unsigned lanes, 0 where it would be negative.
const UQSUB: u32 = 0x6e20_2c00;
const TBL: u32 = 0x4e00_0000;
/// `zip1`, `zip2`: the lanes of the low, or the high, halves in turn;
/// `uzp1`, `uzp2`: every other lane, from the first or the second.
const ZIP1: u32 = 0x4e00_3800;
const ZIP2: u32 = 0x4e00_7800;
const UZP1: u32 = 0x4e00_1800;
const UZP2: u32 = 0x4e00_5800;
const BSL: u32 = 0x6e60_1c00;

/// The field `size` (bits 22 and 23) of a lane of integers; for floats,
/// bit 22 says `f64`.
fn size(lane: Lane) -> u32 {
    match lane {
        Lane::F32 => 0,
        Lane::F64 => 1 << 22,
        _ => lane.bytes().trailing_zeros() << 22,
    }
}

/// `imm5` of lane `k`, at bits 16 to 20.
fn imm5(lane: Lane, k: u8) -> u32 {
    let s = lane.bytes().trailing_zeros();
    ((k as u32) << (s + 1) | 1 << s) << 16
}

/// What [`Lower::whole`] finds: words with their operands, the size of the
/// lanes in them.
#[derive(Clone, Copy, Debug)]
pub(super) enum Whole {
    Pairs(u32, Value),
    Of(u32, Value, Value),
    /// The size of the lanes multiplied alone.
    Products(u32, Value, Value),
}

/// How a shuffle is made; the operands are 0 (the first) and 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plan {
    Copy(usize),
    /// Every lane the lane `k` of an operand.
    Dup(usize, u8),
    /// `ext`: the bytes of two operands one after the other, from byte `n`.
    Ext(usize, usize, u8),
    /// [`ZIP1`] and the others, of two operands.
    Zip(u32, usize, usize),
    /// The lanes of each half in the other order: `rev64`.
    Turn(usize),
    /// `tbl` of the bytes.
    Table,
}

fn plan(lane: Lane, picks: &[u8; 16]) -> Plan {
    let n = lane.count() as usize;
    let picks = &picks[..n];
    let src = |p: u8| p as usize / n;
    if picks.iter().all(|&p| p == picks[0]) {
        return Plan::Dup(src(picks[0]), picks[0] % n as u8);
    }
    let first = picks[0] as usize;
    if picks.iter().enumerate().all(|(i, &p)| p as usize == (first + i) % (2 * n)) {
        let x = first / n;
        let at = (first % n) as u8;
        return if at == 0 { Plan::Copy(x) } else { Plan::Ext(x, 1 - x, at * lane.bytes() as u8) };
    }
    // From one operand, turned: the operand twice.
    let base = src(picks[0]) * n;
    if picks.iter().all(|&p| src(p) == src(picks[0]))
        && picks.iter().enumerate().all(|(i, &p)| p as usize == base + (first - base + i) % n)
    {
        return Plan::Ext(src(picks[0]), src(picks[0]), ((first - base) * lane.bytes() as usize) as u8);
    }
    let half = n / 2;
    if picks.iter().enumerate().all(|(i, &p)| p as usize == base + i / half * half + half - 1 - i % half) {
        return Plan::Turn(src(picks[0]));
    }
    for (word, first, step) in [(ZIP1, 0, 1), (ZIP2, n / 2, 1), (UZP1, 0, 2), (UZP2, 1, 2)] {
        // The operand and the lane of it that lane `i` is.
        let at = |i: usize| if step == 1 { (i % 2, first + i / 2) } else { (2 * i / n, first + 2 * i % n) };
        let (x, y) = (src(picks[0]), src(picks[if step == 1 { 1 } else { n / 2 }]));
        if (0..n).all(|i| picks[i] as usize == [x, y][at(i).0] * n + at(i).1) {
            return Plan::Zip(word, x, y);
        }
    }
    Plan::Table
}

impl Lower<'_> {
    fn vtmp(&mut self) -> Reg {
        self.tmp(Class::Vector)
    }

    fn neon3(&mut self, word: u32, dst: Reg, a: Reg, b: Reg) {
        self.e(Inst::Neon3 { word, dst, a, b })
    }

    fn neon2(&mut self, word: u32, dst: Reg, src: Reg) {
        self.e(Inst::Neon2 { word, dst, src })
    }

    /// The 16 bytes `bits` in `d`.
    fn vconst(&mut self, d: Reg, bits: u128) {
        let (lo, hi) = (bits as u64, (bits >> 64) as u64);
        if bits == 0 || bits == u128::MAX {
            return self.e(Inst::VSplatBit { ones: bits != 0, dst: d });
        }
        let g = self.tmp(Class::Int);
        self.e(Inst::MovImm { dst: g, imm: lo });
        if hi == lo {
            return self.neon2(DUP_GENERAL | imm5(Lane::I64, 0), d, g);
        }
        // fmov clears the high half.
        self.e(Inst::FMovFromInt { double: true, dst: d, src: g });
        if hi != 0 {
            let g2 = self.tmp(Class::Int);
            self.e(Inst::MovImm { dst: g2, imm: hi });
            self.e(Inst::NeonTied { word: INS_GENERAL | imm5(Lane::I64, 1), dst: d, src: g2, b: None })
        }
    }

    /// An operation on vectors (or a conversion, a `select` of them).
    pub(super) fn vector(&mut self, v: Value) {
        let f = &self.p.func;
        let t = f.ty(v);
        match f.inst(v).clone() {
            I::VConst(bytes) => {
                let d = self.reg(v);
                self.vconst(d, ryvex_ir::vector::from_bytes(&bytes)[0])
            }
            // `ld1r {vd.2d}, [xn]`: the load of `x` made here.
            I::VSplat(x) if self.fused[x.index()] => {
                let I::Load(a, 0) = *f.inst(x) else { unreachable!("a load fused into its splat") };
                let (ra, d) = (self.reg(a), self.reg(v));
                self.neon2(LD1R_2D, d, ra)
            }
            I::VSplat(x) => {
                let lane = t.and_then(Type::lane).expect("a vector");
                let (rx, d) = (self.reg(x), self.reg(v));
                let word = if lane.is_float() { DUP_ELEMENT } else { DUP_GENERAL };
                self.neon2(word | imm5(lane, 0), d, rx)
            }
            I::VExtract(a, k) => {
                let lane = self.ty(a).lane().expect("a vector");
                let (ra, d) = (self.reg(a), self.reg(v));
                match lane {
                    Lane::F32 | Lane::F64 if k == 0 => self.e(Inst::MovF { dst: d, src: ra }),
                    Lane::F32 | Lane::F64 => self.neon2(DUP_ELEMENT | imm5(lane, k), d, ra),
                    // `umov`, of 64 bits for a lane of 64.
                    Lane::I64 => self.neon2(UMOV | 1 << 30 | imm5(lane, k), d, ra),
                    _ => self.neon2(UMOV | imm5(lane, k), d, ra),
                }
            }
            I::VInsert(a, x, k) => {
                let lane = self.ty(a).lane().expect("a vector");
                let (ra, rx, d) = (self.reg(a), self.reg(x), self.reg(v));
                self.e(Inst::MovV { dst: d, src: ra });
                let word = if lane.is_float() { INS_ELEMENT } else { INS_GENERAL };
                self.e(Inst::NeonTied { word: word | imm5(lane, k), dst: d, src: rx, b: None })
            }
            I::VBin(op, a, b) => self.vbin(v, op, a, b),
            I::VIcmp(c, a, b) => {
                let lane = self.ty(a).lane().expect("a vector");
                let (ra, rb, d) = (self.reg(a), self.reg(b), self.reg(v));
                let (word, x, y, not) = match c {
                    ICond::Eq => (CMEQ, ra, rb, false),
                    ICond::Ne => (CMEQ, ra, rb, true),
                    ICond::Sgt => (CMGT, ra, rb, false),
                    ICond::Sge => (CMGE, ra, rb, false),
                    ICond::Slt => (CMGT, rb, ra, false),
                    ICond::Sle => (CMGE, rb, ra, false),
                    ICond::Ugt => (CMHI, ra, rb, false),
                    ICond::Uge => (CMHS, ra, rb, false),
                    ICond::Ult => (CMHI, rb, ra, false),
                    ICond::Ule => (CMHS, rb, ra, false),
                };
                self.neon3(word | size(lane), d, x, y);
                if not {
                    self.neon2(NOT, d, d)
                }
            }
            I::VFcmp(c, a, b) => {
                let lane = self.ty(a).lane().expect("a vector");
                let (ra, rb, d) = (self.reg(a), self.reg(b), self.reg(v));
                // Ordered but `une`: false when a lane is NaN.
                let (word, x, y, not) = match c {
                    FCond::Eq => (FCMEQ, ra, rb, false),
                    FCond::Ne => (FCMEQ, ra, rb, true),
                    FCond::Gt => (FCMGT, ra, rb, false),
                    FCond::Ge => (FCMGE, ra, rb, false),
                    FCond::Lt => (FCMGT, rb, ra, false),
                    FCond::Le => (FCMGE, rb, ra, false),
                };
                self.neon3(word | size(lane), d, x, y);
                if not {
                    self.neon2(NOT, d, d)
                }
            }
            I::VShuffle(a, b, picks) => {
                let lane = t.and_then(Type::lane).expect("a vector");
                let ops = [self.reg(a), self.reg(b)];
                let d = self.reg(v);
                match plan(lane, picks[..16].try_into().expect("16 picks")) {
                    Plan::Copy(s) => self.e(Inst::MovV { dst: d, src: ops[s] }),
                    Plan::Dup(s, k) => self.neon2(DUP_ELEMENT | imm5(lane, k), d, ops[s]),
                    Plan::Ext(x, y, at) => self.neon3(EXT | (at as u32) << 11, d, ops[x], ops[y]),
                    Plan::Zip(word, x, y) => {
                        let size = lane.bytes().trailing_zeros() << 22;
                        self.neon3(word | size, d, ops[x], ops[y])
                    }
                    Plan::Turn(s) => self.neon2(REV64 | lane.bytes().trailing_zeros() << 22, d, ops[s]),
                    Plan::Table => {
                        // The bytes of each lane; those of the second operand
                        // from 16, which `tbl` of the first gives as 0 (and
                        // those of the first, less 16, for the second).
                        let w = lane.bytes() as usize;
                        let bytes: Vec<u8> = (0..16).map(|i| picks[i / w] * w as u8 + (i % w) as u8).collect();
                        let index =
                            |shift: u8| u128::from_le_bytes(std::array::from_fn(|i| bytes[i].wrapping_sub(shift)));
                        let from_a = bytes.iter().any(|&x| x < 16);
                        let from_b = bytes.iter().any(|&x| x >= 16);
                        let mut parts = vec![];
                        for (s, used) in [(0, from_a), (1, from_b)] {
                            if used {
                                let (idx, part) = (self.vtmp(), self.vtmp());
                                self.vconst(idx, index(16 * s as u8));
                                self.neon3(TBL, part, ops[s], idx);
                                parts.push(part);
                            }
                        }
                        match parts[..] {
                            [p] => self.e(Inst::MovV { dst: d, src: p }),
                            [p, q] => self.neon3(ORR, d, p, q),
                            _ => unreachable!("16 bytes"),
                        }
                    }
                }
            }
            // `fmla`, into a copy of the addend: both operations, fused
            // where the target has the instruction, which every AArch64
            // has; `fmls` of a negated factor.
            I::Fma(..) => {
                let ([a, b, c], neg_product, _) = ryvex_codegen::fma::operands(f, v, &self.fused);
                let (ra, rb, rc, d) = (self.reg(a), self.reg(b), self.reg(c), self.reg(v));
                let lane = t.and_then(Type::lane).expect("a vector");
                let word = if neg_product { FMLS } else { FMLA };
                self.e(Inst::MovV { dst: d, src: rc });
                self.e(Inst::NeonTied { word: word | size(lane), dst: d, src: ra, b: Some(rb) })
            }
            // `frintm v.4s`...: every rounding has its instruction.
            I::Unary(op, a) => {
                let (ra, d) = (self.reg(a), self.reg(v));
                let wide = if t.and_then(Type::lane) == Some(Lane::F64) { 1 << 22 } else { 0 };
                let (_, word) = crate::inst::frint(op).expect("a rounding");
                self.neon2(word | wide, d, ra)
            }
            I::Cast(op, a) => {
                let (ra, d) = (self.reg(a), self.reg(v));
                let to = t.and_then(Type::lane).expect("a vector");
                let wide = if to.bytes() == 8 { 1 << 22 } else { 0 };
                match op {
                    CastOp::Bitcast => self.e(Inst::MovV { dst: d, src: ra }),
                    CastOp::SIToF => self.neon2(SCVTF | wide, d, ra),
                    CastOp::UIToF => self.neon2(UCVTF | wide, d, ra),
                    CastOp::FToSI => self.neon2(FCVTZS | wide, d, ra),
                    CastOp::FToUI => self.neon2(FCVTZU | wide, d, ra),
                    _ => unreachable!("no other conversion of vectors"),
                }
            }
            // A mask of the condition in every bit, then `bsl`.
            I::Select(c, a, b) => {
                let (rc, ra, rb) = (self.reg(c), self.reg(a), self.reg(b));
                let (d, m) = (self.reg(v), self.tmp(Class::Int));
                self.e(Inst::CmpImm { wide: wide(self.ty(c)), a: rc, imm: 0 });
                self.e(Inst::Cset { cond: Cond::Ne, dst: m });
                self.e(Inst::Neg { wide: true, dst: m, src: m });
                self.neon2(DUP_GENERAL | imm5(Lane::I64, 0), d, m);
                self.e(Inst::NeonTied { word: BSL, dst: d, src: ra, b: Some(rb) })
            }
            i => unreachable!("not an operation on vectors: {i:?}"),
        }
    }

    /// The instruction that makes a choice whole, when it is the least or
    /// the greatest of integers of up to 32 bits.
    pub(super) fn least_or_greatest(&self, c: blend::Blend) -> Option<u32> {
        let m = blend::min_max(&self.p.func, c)?;
        if m.lane == Lane::I64 || m.lane.is_float() {
            return None;
        }
        let word = match (m.greatest, m.signed) {
            (false, true) => SMIN,
            (true, true) => SMAX,
            (false, false) => UMIN,
            (true, false) => UMAX,
        };
        Some(word | size(m.lane))
    }

    /// What one instruction or a few compute of what `v` ends, and what they
    /// leave out: the sums of pairs of lanes or of their products, the mean,
    /// the difference without its sign.
    pub(super) fn whole(&self, v: Value) -> Option<(Whole, Vec<Value>)> {
        let f = &self.p.func;
        if let Some(p) = pairs::pairs(f, v) {
            return match p.b {
                None => Some((Whole::Pairs(if p.signed { SADDLP } else { UADDLP } | size(p.from), p.a), p.made)),
                Some(b) if p.from != Lane::I32 => Some((Whole::Products(size(p.from), p.a, b), p.made)),
                _ => None,
            };
        }
        if let Some(m) = blend::mean(f, v) {
            let word = if m.up { URHADD } else { UHADD };
            return Some((Whole::Of(word | size(m.lane), m.a, m.b), m.made));
        }
        let (lane, [a, b], made) = blend::apart(f, v)?;
        (lane != Lane::I64).then_some((Whole::Of(UABD | size(lane), a, b), made))
    }

    fn vbin(&mut self, v: Value, op: BinOp, a: Value, b: Value) {
        let lane = self.ty(v).lane().expect("a vector");
        if let Some((whole, made)) = self.whole(v)
            && made.iter().all(|m| self.fused[m.index()])
        {
            let d = self.reg(v);
            match whole {
                Whole::Pairs(word, a) => {
                    let ra = self.reg(a);
                    self.neon2(word, d, ra)
                }
                Whole::Of(word, a, b) => {
                    let (ra, rb) = (self.reg(a), self.reg(b));
                    self.neon3(word, d, ra, rb)
                }
                // The products of the low halves and of the high ones, then
                // the sums of those next to one another.
                Whole::Products(from, a, b) => {
                    let (ra, rb) = (self.reg(a), self.reg(b));
                    let (low, high) = (self.vtmp(), self.vtmp());
                    self.neon3(SMULL | from, low, ra, rb);
                    self.neon3(SMULL2 | from, high, ra, rb);
                    self.neon3(ADDP | size(lane), d, low, high)
                }
            }
            return;
        }
        // Every lane has it.
        if let Some(s) = blend::saturated(&self.p.func, v)
            && self.fused[s.made[0].index()]
        {
            let (ra, rb, d) = (self.reg(s.a), self.reg(s.b), self.reg(v));
            return self.neon3(UQSUB | size(lane), d, ra, rb);
        }
        if let Some(c) = blend::blend(&self.p.func, v)
            && self.fused[c.made[1].index()]
        {
            let (ra, rb, d) = (self.reg(c.a), self.reg(c.b), self.reg(v));
            if let Some(word) = self.least_or_greatest(c) {
                return self.neon3(word, d, ra, rb);
            }
            let m = self.reg(c.mask);
            self.e(Inst::MovV { dst: d, src: m });
            return self.e(Inst::NeonTied { word: BSL, dst: d, src: ra, b: Some(rb) });
        }
        let (ra, d) = (self.reg(a), self.reg(v));
        let word = match op {
            BinOp::Add => Some(ADD),
            BinOp::Sub => Some(SUB),
            BinOp::Mul => Some(MUL),
            BinOp::And => Some(AND),
            BinOp::Or => Some(ORR),
            BinOp::Xor => Some(EOR),
            BinOp::FAdd => Some(FADD),
            BinOp::FSub => Some(FSUB),
            BinOp::FMul => Some(FMUL),
            BinOp::FDiv => Some(FDIV),
            _ => None,
        };
        if let Some(word) = word {
            // The logical operations have no size.
            let size = if matches!(op, BinOp::And | BinOp::Or | BinOp::Xor) { 0 } else { size(lane) };
            let rb = self.reg(b);
            return self.neon3(word | size, d, ra, rb);
        }
        let bits = lane.bits();
        if let Some(c) = self.constant(b) {
            let k = (c % bits as u64) as u32;
            if k == 0 {
                return self.e(Inst::MovV { dst: d, src: ra });
            }
            // immh:immb: the bits of a lane and the count.
            let word = match op {
                BinOp::Shl => SHL_IMM | (bits + k) << 16,
                BinOp::LShr => USHR_IMM | (2 * bits - k) << 16,
                _ => SSHR_IMM | (2 * bits - k) << 16,
            };
            return self.neon2(word, d, ra);
        }
        // The count modulo the bits of a lane in every lane, negative to
        // shift right (`ushl`, `sshl`).
        let rb = self.reg(b);
        let (g, mask, n) = (self.tmp(Class::Int), self.tmp(Class::Int), self.vtmp());
        self.e(Inst::MovImm { dst: mask, imm: bits as u64 - 1 });
        self.e(Inst::Alu { op: AluOp::And, wide: true, dst: g, a: rb, b: mask });
        if op != BinOp::Shl {
            self.e(Inst::Neg { wide: true, dst: g, src: g });
        }
        self.neon2(DUP_GENERAL | imm5(lane, 0), n, g);
        let word = if op == BinOp::AShr { SSHL } else { USHL };
        self.neon3(word | size(lane), d, ra, n)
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
        assert_eq!(plan(Lane::I32, &picks(&[0, 1, 2, 3])), Plan::Copy(0));
        assert_eq!(plan(Lane::I32, &picks(&[4, 5, 6, 7])), Plan::Copy(1));
        assert_eq!(plan(Lane::F32, &picks(&[2, 2, 2, 2])), Plan::Dup(0, 2));
        assert_eq!(plan(Lane::I32, &picks(&[1, 2, 3, 4])), Plan::Ext(0, 1, 4));
        assert_eq!(plan(Lane::I32, &picks(&[7, 0, 1, 2])), Plan::Ext(1, 0, 12));
        assert_eq!(plan(Lane::I16, &picks(&[2, 3, 4, 5, 6, 7, 0, 1])), Plan::Ext(0, 0, 4));
        assert_eq!(plan(Lane::I32, &picks(&[3, 2, 1, 0])), Plan::Table);
        assert_eq!(plan(Lane::I32, &picks(&[1, 0, 3, 2])), Plan::Turn(0));
        assert_eq!(plan(Lane::I16, &picks(&[11, 10, 9, 8, 15, 14, 13, 12])), Plan::Turn(1));
        assert_eq!(plan(Lane::I64, &picks(&[1, 0])), Plan::Ext(0, 0, 8));
        assert_eq!(plan(Lane::I32, &picks(&[0, 4, 1, 5])), Plan::Zip(ZIP1, 0, 1));
        assert_eq!(plan(Lane::F32, &picks(&[6, 2, 7, 3])), Plan::Zip(ZIP2, 1, 0));
        assert_eq!(plan(Lane::I16, &picks(&[0, 2, 4, 6, 8, 10, 12, 14])), Plan::Zip(UZP1, 0, 1));
        assert_eq!(plan(Lane::I16, &picks(&[1, 3, 5, 7, 1, 3, 5, 7])), Plan::Zip(UZP2, 0, 0));
        assert_eq!(plan(Lane::I16, &picks(&[1, 3, 5, 7, 1, 3, 5, 8])), Plan::Table);
        assert_eq!(
            plan(Lane::I8, &picks(&[8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15])),
            Plan::Zip(ZIP2, 0, 0)
        );
    }
}
