//! Vectors of 16 bytes in the XMM registers, with SSE2 alone, which every
//! x86-64 has. What SSE2 has no instruction for (a product of `i8` or of
//! `i64` lanes, shifts of bytes, comparisons of `i64` but equality, most
//! shuffles of bytes, the conversions but those of `i32` and `f32`) is made
//! lane by lane before ([`native`], [`ryvex_ir::vector::expand`]).

use super::*;
use ryvex_ir::{Function, Lane};

/// Whether an operation on vectors is lowered as it is.
pub fn native(f: &Function, inst: &I, ty: Type) -> bool {
    let Some(lane) = ty.lane() else { return true };
    let lane_of = |v: Value| f.ty(v).and_then(Type::lane).expect("a vector");
    match *inst {
        I::VBin(op, ..) => match op {
            BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor => !lane.is_float(),
            BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv => lane.is_float(),
            BinOp::Mul | BinOp::AShr => matches!(lane, Lane::I16 | Lane::I32),
            BinOp::Shl | BinOp::LShr => matches!(lane, Lane::I16 | Lane::I32 | Lane::I64),
            _ => false,
        },
        I::VIcmp(c, a, _) => lane_of(a) != Lane::I64 || matches!(c, ICond::Eq | ICond::Ne),
        I::VFcmp(..) => true,
        I::VShuffle(_, _, picks) => plan(lane, &picks).is_some(),
        I::Cast(op, a) => matches!(
            (op, lane_of(a), lane),
            (CastOp::Bitcast, ..) | (CastOp::SIToF, Lane::I32, Lane::F32) | (CastOp::FToSI, Lane::F32, Lane::I32)
        ),
        _ => true,
    }
}

/// How a shuffle is made; the operands are 0 (the first) and 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plan {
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
}

/// The picks of a shuffle in lanes `k` times wider, when each wide lane is
/// a wide lane of an operand.
fn widen(picks: &[u8], k: usize) -> Option<Vec<u8>> {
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

/// The immediate of `pshufd` or `shufps`: four fields of two bits.
fn imm4(idx: impl Iterator<Item = u8>) -> u8 {
    idx.enumerate().fold(0, |m, (i, x)| m | (x & 3) << (2 * i))
}

fn plan(lane: Lane, picks: &[u8; 16]) -> Option<Plan> {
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
        return None;
    }
    let (high, x, y) = interleaves(picks)?;
    Some(Plan::Unpack(if high { Sse::PUNPCKHBW } else { Sse::PUNPCKLBW }, x, y))
}

/// The identity of `pshuflw`, `pshufhw`.
const SAME: u8 = 0xe4;

impl Lower<'_> {
    fn vtmp(&mut self) -> Reg {
        self.tmp(Class::Vector)
    }

    fn sse(&mut self, op: Sse, dst: Reg, src: Reg) {
        self.e(Inst::Sse { op, dst, src, imm: None })
    }

    fn sse_imm(&mut self, op: Sse, dst: Reg, src: Reg, imm: u8) {
        self.e(Inst::Sse { op, dst, src, imm: Some(imm) })
    }

    /// `d = a op b`.
    fn sse3(&mut self, op: Sse, d: Reg, a: Reg, b: Reg) {
        self.e(Inst::MovF { dst: d, src: a });
        self.sse(op, d, b)
    }

    /// The 16 bytes `bits` in `d`.
    fn vconst(&mut self, d: Reg, bits: u128) {
        let (lo, hi) = (bits as u64, (bits >> 64) as u64);
        if bits == 0 {
            return self.e(Inst::VZero { dst: d });
        }
        if bits == u128::MAX {
            return self.e(Inst::VOnes { dst: d });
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
        self.e(Inst::VOnes { dst: ones });
        self.sse(Sse::PXOR, d, ones)
    }

    /// An operation on vectors (or `bitcast` between them, `load`,
    /// `store`, `select`, `copy` of one).
    pub(super) fn vector(&mut self, v: Value) {
        let f = &self.p.func;
        let t = f.ty(v);
        match f.inst(v).clone() {
            I::VConst(bytes) => {
                let d = self.reg(v);
                self.vconst(d, u128::from_le_bytes(bytes))
            }
            I::VSplat(x) => {
                let lane = t.and_then(Type::lane).expect("a vector");
                let (rx, d) = (self.reg(x), self.reg(v));
                match lane {
                    Lane::F32 => self.sse_imm(Sse::PSHUFD, d, rx, 0),
                    Lane::F64 => self.sse_imm(Sse::PSHUFD, d, rx, 0x44),
                    Lane::I64 => {
                        let t = self.vtmp();
                        self.e(Inst::MovIF { s: Size::Q, dst: t, src: rx });
                        self.sse_imm(Sse::PSHUFD, d, t, 0x44)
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
            I::VExtract(a, k) => {
                let lane = self.ty(a).lane().expect("a vector");
                let (ra, d) = (self.reg(a), self.reg(v));
                match lane {
                    Lane::F32 | Lane::F64 if k == 0 => self.e(Inst::MovF { dst: d, src: ra }),
                    Lane::F32 => self.sse_imm(Sse::PSHUFD, d, ra, k),
                    Lane::F64 => self.sse_imm(Sse::PSHUFD, d, ra, 0xee),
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
            I::VInsert(a, x, k) => {
                let lane = self.ty(a).lane().expect("a vector");
                let (ra, rx, d) = (self.reg(a), self.reg(x), self.reg(v));
                match lane {
                    Lane::F32 if k == 0 => self.sse3(Sse::MOVSS, d, ra, rx),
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
                    Lane::I16 => {
                        self.e(Inst::MovF { dst: d, src: ra });
                        self.sse_imm(Sse::PINSRW, d, rx, k)
                    }
                    // The word of the byte, changed.
                    Lane::I8 => {
                        let (g, h) = (self.tmp(Class::Int), self.tmp(Class::Int));
                        self.e(Inst::MovF { dst: d, src: ra });
                        self.sse_imm(Sse::PEXTRW, g, d, k / 2);
                        self.e(Inst::Mov { s: Size::Q, dst: h, src: rx });
                        if k % 2 == 0 {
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
            I::VBin(op, a, b) => self.vbin(v, op, a, b),
            I::VIcmp(c, a, b) => self.vicmp(v, c, a, b),
            I::VFcmp(c, a, b) => {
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
                self.e(Inst::MovF { dst: d, src: x });
                self.sse_imm(cmp, d, y, pred)
            }
            I::VShuffle(a, b, picks) => {
                let lane = t.and_then(Type::lane).expect("a vector");
                let plan = plan(lane, &picks).expect("shuffles refused are made lane by lane");
                let ops = [self.reg(a), self.reg(b)];
                let d = self.reg(v);
                match plan {
                    Plan::Copy(s) => self.e(Inst::MovF { dst: d, src: ops[s] }),
                    Plan::Pshufd(s, imm) => self.sse_imm(Sse::PSHUFD, d, ops[s], imm),
                    Plan::Shufps(x, y, imm) => {
                        self.e(Inst::MovF { dst: d, src: ops[x] });
                        self.sse_imm(Sse::SHUFPS, d, ops[y], imm)
                    }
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
                            self.e(Inst::MovF { dst: d, src })
                        }
                    }
                    Plan::Unpack(op, x, y) => self.sse3(op, d, ops[x], ops[y]),
                }
            }
            I::Cast(op, a) => {
                let (ra, d) = (self.reg(a), self.reg(v));
                match op {
                    CastOp::Bitcast => self.e(Inst::MovF { dst: d, src: ra }),
                    CastOp::SIToF => self.sse(Sse::CVTDQ2PS, d, ra),
                    CastOp::FToSI => self.sse(Sse::CVTTPS2DQ, d, ra),
                    _ => unreachable!("conversions refused are made lane by lane"),
                }
            }
            I::Copy(a) => {
                let (ra, d) = (self.reg(a), self.reg(v));
                self.e(Inst::MovF { dst: d, src: ra })
            }
            I::Load(a, off) => {
                let ((base, index), d) = (self.address(a), self.reg(v));
                self.e(Inst::LoadV { dst: d, base, index, off })
            }
            I::Store(x, a, off) => {
                let (src, (base, index)) = (self.reg(x), self.address(a));
                self.e(Inst::StoreV { src, base, index, off })
            }
            I::Select(c, a, b) => {
                let (rc, ra, rb) = (self.reg(c), self.reg(a), self.reg(b));
                let d = self.reg(v);
                self.e(Inst::MovF { dst: d, src: rb });
                self.e(Inst::Test { s: op_size(self.ty(c)), a: rc, b: rc });
                self.e(Inst::CmovF { cc: Cc::Ne, dst: d, src: ra })
            }
            i => unreachable!("not an operation on vectors: {i:?}"),
        }
    }

    fn vbin(&mut self, v: Value, op: BinOp, a: Value, b: Value) {
        let lane = self.ty(v).lane().expect("a vector");
        let (ra, d) = (self.reg(a), self.reg(v));
        let by = |w: [Sse; 4]| match lane.bytes() {
            1 => w[0],
            2 => w[1],
            4 => w[2],
            _ => w[3],
        };
        let simple = match (op, lane) {
            (BinOp::Add, _) => Some(by([Sse::PADDB, Sse::PADDW, Sse::PADDD, Sse::PADDQ])),
            (BinOp::Sub, _) => Some(by([Sse::PSUBB, Sse::PSUBW, Sse::PSUBD, Sse::PSUBQ])),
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
        };
        if let Some(sse) = simple {
            let rb = self.reg(b);
            return self.sse3(sse, d, ra, rb);
        }
        match op {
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
                    self.e(Inst::MovF { dst: d, src: ra });
                    if imm != 0 {
                        self.e(Inst::SseShift { op: group, ext, dst: d, imm })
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

    fn vicmp(&mut self, v: Value, c: ICond, a: Value, b: Value) {
        let lane = self.ty(a).lane().expect("a vector");
        let (mut ra, mut rb, d) = (self.reg(a), self.reg(b), self.reg(v));
        if lane == Lane::I64 {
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
        assert_eq!(plan(Lane::I32, &picks(&[0, 1, 2, 3])), Some(Plan::Copy(0)));
        assert_eq!(plan(Lane::F32, &picks(&[3, 2, 1, 0])), Some(Plan::Pshufd(0, 0x1b)));
        assert_eq!(plan(Lane::F32, &picks(&[0, 1, 4, 5])), Some(Plan::Shufps(0, 1, 0x44)));
        assert_eq!(plan(Lane::I32, &picks(&[0, 4, 1, 5])), Some(Plan::Unpack(Sse::PUNPCKLDQ, 0, 1)));
        assert_eq!(plan(Lane::F64, &picks(&[1, 2])), Some(Plan::Shufps(0, 1, 0x4e)));
        assert_eq!(plan(Lane::I64, &picks(&[3, 3])), Some(Plan::Pshufd(1, 0xee)));
        assert_eq!(plan(Lane::I16, &picks(&[1, 0, 3, 2, 4, 5, 7, 6])), Some(Plan::Words(0, 0xb1, 0xb4)));
        assert_eq!(
            plan(Lane::I8, &picks(&[2, 3, 0, 1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])),
            Some(Plan::Words(0, 0xe1, SAME))
        );
        assert_eq!(
            plan(Lane::I8, &picks(&[8, 24, 9, 25, 10, 26, 11, 27, 12, 28, 13, 29, 14, 30, 15, 31])),
            Some(Plan::Unpack(Sse::PUNPCKHBW, 0, 1))
        );
        assert_eq!(plan(Lane::I8, &picks(&[1, 0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])), None);
        assert_eq!(plan(Lane::I32, &picks(&[0, 4, 2, 6])), None);
    }
}
