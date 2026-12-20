//! Instruction selection: from the IR to i686 instructions on virtual
//! registers.
//!
//! How values live in registers:
//!
//! - `i8` and `i16` are zero-extended in a 32-bit register: operations that
//!   could set the upper bits (add, sub, mul, shl, neg, not, signed
//!   division) clear them after;
//! - `i32` and `ptr` fill a register (a `ptr` is a 32-bit address);
//! - `i64` is a pair of registers, the low half and the high half: `add` and
//!   `adc`, `sub` and `sbb`, `shld` and `shrd`, a comparison of the low
//!   halves then a subtraction with borrow of the high ones. Its divisions
//!   call functions of [`crate::helpers`]; its conversions to and from
//!   floats go through the x87 unit, which reads and writes 64-bit integers;
//! - `f32` and `f64` are in XMM registers (SSE2).
//!
//! The i386 convention passes every argument on the stack, in 4-byte words
//! (8 bytes for `i64` and `f64`, low half first), and gives results back in
//! eax, edx:eax for an `i64`, st0 for a float. Further results (the IR's
//! `result`) follow in the registers left of eax, edx and ecx for integers,
//! in xmm0, xmm1... for floats. A function that returns its result through
//! an address (`sret`) takes it off the stack itself (`ret 4`).

use crate::inst::*;
use ryvex_codegen::divconst::{self, Op};
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{Class, Reg, VBlock, VCode};
use ryvex_codegen::srcmap::{Marks, Origin};
use ryvex_ir::{BinOp, Block, CastOp, FCond, ICond, Inst as I, SysOp, Term, Type, UnOp, Value};

pub struct Lowered {
    pub code: VCode<Inst>,
    /// (size, alignment) of the slots of the IR.
    pub slots: Vec<(u32, u32)>,
    /// The slot of each `slot` instruction of the IR: its index in
    /// [`Lowered::slots`], and its value (for a debugger,
    /// [`ryvex_codegen::srcmap::Recorder::slots`]).
    pub slot_values: Vec<(u32, Value)>,
    /// Bytes of arguments the calls of the function pass on the stack.
    pub outgoing: u32,
    /// The virtual register of each value of the IR, by its index (the
    /// low half of an `i64`): where a debugger finds it
    /// ([`ryvex_codegen::srcmap::Recorder::value_pairs`]).
    pub values: Vec<Option<Reg>>,
    /// The virtual register of the high half of each `i64`.
    pub high: Vec<Option<Reg>>,
}

/// The function that divides two `i64`, unsigned, and its signed sibling:
/// `(a, b, rem: i32) -> i64`, the quotient, or the remainder when `rem` is
/// not 0.
pub const UDIVMOD: &str = "__ryvex_i686_udivmod";
pub const SDIVMOD: &str = "__ryvex_i686_sdivmod";

fn class(t: Type) -> Class {
    if t.is_float() { Class::Float } else { Class::Int }
}

fn icc(c: ICond) -> Cc {
    match c {
        ICond::Eq => Cc::E,
        ICond::Ne => Cc::Ne,
        ICond::Slt => Cc::L,
        ICond::Sle => Cc::Le,
        ICond::Sgt => Cc::G,
        ICond::Sge => Cc::Ge,
        ICond::Ult => Cc::B,
        ICond::Ule => Cc::Be,
        ICond::Ugt => Cc::A,
        ICond::Uge => Cc::Ae,
    }
}

/// The unsigned condition of a signed one.
fn unsigned(c: ICond) -> ICond {
    match c {
        ICond::Slt => ICond::Ult,
        ICond::Sle => ICond::Ule,
        ICond::Sgt => ICond::Ugt,
        ICond::Sge => ICond::Uge,
        c => c,
    }
}

/// A word of the arguments of a call.
#[derive(Clone, Copy, Debug)]
enum Word {
    Int(Reg),
    F32(Reg),
    F64(Reg),
}

impl Word {
    fn bytes(self) -> u32 {
        if let Word::F64(_) = self { 8 } else { 4 }
    }
}

/// Where a result of a call is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResLoc {
    /// A general register (two for an `i64`, low half first).
    Int(u8),
    /// st0, through the temporary area of the frame.
    St0,
    /// An XMM register: a float, or an integer once eax, edx and ecx are
    /// taken (its low 32 bits; the 64 of an `i64`).
    Xmm(u8),
}

/// How many XMM registers hold results: xmm0 to xmm5. xmm6 and xmm7, the
/// scratch registers of the allocator, would be overwritten by a reload
/// between the placing of a result and the `ret`, or between the call and
/// the reading of the result.
const RESULT_XMMS: u8 = 6;

/// The locations of the results of a function, for each its registers: st0
/// for a first result that is a float, then eax, edx and ecx for integers
/// (an `i64` takes two), xmm0 to xmm5 for floats and for the integers that
/// do not find general registers. `None` when they do not fit: results are
/// never in memory (see [`ryvex_codegen::results`]).
pub fn result_locs(types: &[Type]) -> Option<Vec<Vec<ResLoc>>> {
    let mut ints: &[u8] = &[EAX, EDX, ECX];
    let mut xmms = XMM0..XMM0 + RESULT_XMMS;
    let mut out = vec![];
    for (i, &t) in types.iter().enumerate() {
        out.push(match t {
            Type::F32 | Type::F64 if i == 0 => vec![ResLoc::St0],
            Type::I64 if ints.len() >= 2 => {
                let r = vec![ResLoc::Int(ints[0]), ResLoc::Int(ints[1])];
                ints = &ints[2..];
                r
            }
            Type::F32 | Type::F64 | Type::I64 => vec![ResLoc::Xmm(xmms.next()?)],
            _ => match ints.split_first() {
                Some((&r, rest)) => {
                    ints = rest;
                    vec![ResLoc::Int(r)]
                }
                None => vec![ResLoc::Xmm(xmms.next()?)],
            },
        });
    }
    Some(out)
}

/// The bytes of a value on the stack: 8 for `i64` and `f64`, 4 for the
/// others.
fn word_bytes(t: Type) -> u32 {
    if matches!(t, Type::I64 | Type::F64) { 8 } else { 4 }
}

/// The offsets of the parameters in the words of the arguments.
pub fn arg_offsets(types: &[Type]) -> (Vec<u32>, u32) {
    let mut off = 0;
    let offsets = types
        .iter()
        .map(|t| {
            let at = off;
            off += word_bytes(*t);
            at
        })
        .collect();
    (offsets, off)
}

struct Lower<'a> {
    p: &'a Prepared,
    code: VCode<Inst>,
    lo: Vec<Option<Reg>>,
    hi: Vec<Option<Reg>>,
    slots: Vec<(u32, u32)>,
    slot_values: Vec<(u32, Value)>,
    out: Vec<Inst>,
    outgoing: u32,
    /// Comparisons folded into the branch that reads them.
    fused: Vec<bool>,
}

pub fn lower(p: &Prepared) -> Lowered {
    let f = &p.func;
    let mut l = Lower {
        p,
        code: VCode { blocks: vec![], classes: vec![] },
        lo: vec![None; f.insts.len()],
        hi: vec![None; f.insts.len()],
        slots: vec![],
        slot_values: vec![],
        out: vec![],
        outgoing: 0,
        fused: vec![false; f.insts.len()],
    };
    for (bi, &b) in p.order.iter().enumerate() {
        let mut marks = Marks::of(b);
        if bi == 0 {
            l.params();
        }
        let data = f.block(b);
        if let Term::Br(c, ..) = data.term
            && let I::Icmp(..) = f.inst(c)
            && p.uses[c.index()] == 1
            && data.insts.contains(&c)
        {
            l.fused[c.index()] = true;
        }
        for &v in &data.insts {
            if !l.fused[v.index()] {
                marks.mark(&l.out, Origin::Inst(v));
                l.inst(v);
            }
        }
        marks.mark(&l.out, Origin::Term(b));
        l.term(b);
        let succs = data.term.successors().iter().map(|s| p.cfg.order[s.index()]).collect();
        let insts = std::mem::take(&mut l.out);
        l.code.blocks.push(VBlock { insts, succs, marks: marks.0 });
    }
    Lowered { code: l.code, slots: l.slots, slot_values: l.slot_values, outgoing: l.outgoing, values: l.lo, high: l.hi }
}

impl Lower<'_> {
    fn ty(&self, v: Value) -> Type {
        self.p.func.value_type(v)
    }

    /// The register of a value; the low half of an `i64`.
    fn reg(&mut self, v: Value) -> Reg {
        if let Some(r) = self.lo[v.index()] {
            return r;
        }
        let r = self.code.new_reg(class(self.ty(v)));
        self.lo[v.index()] = Some(r);
        r
    }

    /// The two halves of an `i64`.
    fn pair(&mut self, v: Value) -> (Reg, Reg) {
        let lo = self.reg(v);
        if let Some(r) = self.hi[v.index()] {
            return (lo, r);
        }
        let r = self.code.new_reg(Class::Int);
        self.hi[v.index()] = Some(r);
        (lo, r)
    }

    fn tmp(&mut self, c: Class) -> Reg {
        self.code.new_reg(c)
    }

    fn e(&mut self, i: Inst) {
        self.out.push(i)
    }

    fn block_index(&self, b: Block) -> usize {
        self.p.cfg.order[b.index()]
    }

    fn konst(&self, v: Value) -> Option<u64> {
        match self.p.func.inst(v) {
            I::Iconst(x) => Some(*x),
            _ => None,
        }
    }

    /// The constant of a value of 32 bits or less, as an immediate.
    fn imm(&self, v: Value) -> Option<i32> {
        self.konst(v).map(|x| x as u32 as i32)
    }

    /// A register that is not 0 when the integer `v` is not: `v`, or the
    /// two halves of an `i64` or'ed.
    fn truth(&mut self, v: Value) -> Reg {
        if self.ty(v) != Type::I64 {
            return self.reg(v);
        }
        let (lo, hi) = self.pair(v);
        let t = self.tmp(Class::Int);
        self.mov(t, lo);
        self.e(Inst::Alu { op: Alu::Or, dst: t, src: hi });
        t
    }

    fn mov(&mut self, dst: Reg, src: Reg) {
        self.e(Inst::Mov { dst, src })
    }

    fn mov_t(&mut self, t: Type, dst: Reg, src: Reg) {
        if t.is_float() { self.e(Inst::MovF { dst, src }) } else { self.mov(dst, src) }
    }

    fn zero(&mut self) -> Reg {
        let r = self.tmp(Class::Int);
        self.e(Inst::MovImm { dst: r, imm: 0 });
        r
    }

    /// Clears the bits above an `i8` or `i16`.
    fn narrow(&mut self, d: Reg, t: Type) {
        match t {
            Type::I8 => self.e(Inst::AluImm { op: Alu::And, dst: d, imm: 0xff }),
            Type::I16 => self.e(Inst::AluImm { op: Alu::And, dst: d, imm: 0xffff }),
            _ => {}
        }
    }

    fn kind(t: Type) -> Kind {
        match t {
            Type::F32 => Kind::F32,
            Type::F64 => Kind::F64,
            _ => Kind::Int,
        }
    }

    /// The words a value takes among the arguments of a call.
    fn words(&mut self, v: Value) -> Vec<Word> {
        match self.ty(v) {
            Type::I64 => {
                let (lo, hi) = self.pair(v);
                vec![Word::Int(lo), Word::Int(hi)]
            }
            Type::F32 => vec![Word::F32(self.reg(v))],
            Type::F64 => vec![Word::F64(self.reg(v))],
            _ => vec![Word::Int(self.reg(v))],
        }
    }

    fn params(&mut self) {
        let f = &self.p.func;
        let (offsets, _) = arg_offsets(&f.params);
        let params: Vec<(Value, u32)> = f
            .block(f.entry())
            .insts
            .iter()
            .filter_map(|&v| match f.inst(v) {
                I::Param(i) => Some((v, *i)),
                _ => None,
            })
            .collect();
        for (v, i) in params {
            let t = self.ty(v);
            let at = offsets[i as usize];
            if t == Type::I64 {
                let (lo, hi) = self.pair(v);
                self.e(Inst::LoadFrame { kind: Kind::Int, dst: lo, at: FrameRef::InArg(at) });
                self.e(Inst::LoadFrame { kind: Kind::Int, dst: hi, at: FrameRef::InArg(at + 4) });
            } else {
                let d = self.reg(v);
                self.e(Inst::LoadFrame { kind: Lower::kind(t), dst: d, at: FrameRef::InArg(at) });
                self.narrow(d, t);
            }
        }
    }

    /// A call: the arguments stored at the bottom of the frame, then the
    /// results taken from their registers. `results`: the values of the
    /// results, in order, with their types.
    fn call(&mut self, words: Vec<Word>, sret: bool, target: Result<String, Reg>, results: &[(Value, Type)]) {
        let mut off = 0;
        for w in words {
            let (kind, src) = match w {
                Word::Int(r) => (Kind::Int, r),
                Word::F32(r) => (Kind::F32, r),
                Word::F64(r) => (Kind::F64, r),
            };
            self.e(Inst::StoreArg { kind, src, off });
            off += w.bytes();
        }
        self.outgoing = self.outgoing.max(off);
        let types: Vec<Type> = results.iter().map(|r| r.1).collect();
        let locs = result_locs(&types).expect("results refused before lowering");
        let mut rets = vec![];
        let mut x87 = None;
        for (loc, &t) in locs.iter().zip(&types) {
            for &l in loc {
                match l {
                    ResLoc::Int(r) | ResLoc::Xmm(r) => rets.push(Reg::phys(r)),
                    ResLoc::St0 => x87 = Some(t == Type::F64),
                }
            }
        }
        let pop = if sret { 4 } else { 0 };
        match target {
            Ok(sym) => self.e(Inst::CallSym { sym, args: vec![], rets, pop, x87 }),
            Err(target) => self.e(Inst::CallReg { target, args: vec![], rets, pop, x87 }),
        }
        for (&(v, t), loc) in results.iter().zip(&locs) {
            match (t, &loc[..]) {
                (Type::I64, &[ResLoc::Int(lo), ResLoc::Int(hi)]) => {
                    let (dl, dh) = self.pair(v);
                    self.mov(dl, Reg::phys(lo));
                    self.mov(dh, Reg::phys(hi));
                }
                (Type::I64, &[ResLoc::Xmm(r)]) => {
                    let (lo, hi) = self.pair(v);
                    let tmp = self.tmp(Class::Float);
                    self.e(Inst::UnpackF64 { lo, hi, src: Reg::phys(r), tmp });
                }
                (_, [ResLoc::St0]) => {
                    let d = self.reg(v);
                    self.e(Inst::FromCall { double: t == Type::F64, dst: d });
                }
                (_, &[ResLoc::Int(r)]) => {
                    let d = self.reg(v);
                    self.mov(d, Reg::phys(r));
                    self.narrow(d, t);
                }
                (Type::F32 | Type::F64, &[ResLoc::Xmm(r)]) => {
                    let d = self.reg(v);
                    self.e(Inst::MovF { dst: d, src: Reg::phys(r) });
                }
                (_, &[ResLoc::Xmm(r)]) => {
                    let d = self.reg(v);
                    self.e(Inst::MovFI { dst: d, src: Reg::phys(r) });
                    self.narrow(d, t);
                }
                _ => unreachable!("the locations of a result"),
            }
        }
    }

    /// The results of a call: its own value (`ret`, even if nothing reads
    /// it: a float must leave st0), then those `result` reads after it.
    fn call_results(&mut self, v: Value, ret: Option<Type>) -> Vec<(Value, Type)> {
        let f = &self.p.func;
        let mut results: Vec<(Value, Type)> = vec![];
        if let Some(t) = ret {
            results.push((v, t));
            let block = f.blocks.iter().find(|b| b.insts.contains(&v)).expect("placed");
            let at = block.insts.iter().position(|&x| x == v).expect("placed");
            let mut extra: Vec<(u32, Value)> = block.insts[at + 1..]
                .iter()
                .map_while(|&x| match f.inst(x) {
                    I::Result(c, n) if *c == v => Some((*n, x)),
                    _ => None,
                })
                .collect();
            extra.sort();
            results.extend(extra.into_iter().map(|(_, x)| (x, f.value_type(x))));
        }
        results
    }

    fn inst(&mut self, v: Value) {
        let f = &self.p.func;
        let t = f.ty(v);
        match f.inst(v).clone() {
            I::VConst(_)
            | I::VBin(..)
            | I::VIcmp(..)
            | I::VFcmp(..)
            | I::VSplat(_)
            | I::VExtract(..)
            | I::VInsert(..)
            | I::VShuffle(..)
            | I::VHalf(..)
            | I::VConcat(..) => {
                unreachable!("vectors are scalarized before")
            }
            // Results are taken with their call, extra results at `ret`.
            I::Param(_) | I::Nop | I::Debug(..) | I::Phi(_) | I::Result(..) | I::RetExtra(..) => {}
            I::SwiftCall(..) => unreachable!("refused before lowering"),
            // The exception leaves eax, and the selector edx when it is read.
            // The size is copied: the instruction rounds it in place.
            I::Alloca(size, align) => {
                let (s, tmp) = (self.reg(size), self.tmp(Class::Int));
                self.e(Inst::Mov { dst: tmp, src: s });
                let d = self.reg(v);
                self.e(Inst::StackAlloc { size: tmp, align, dst: d })
            }
            I::StackSave => {
                let d = self.reg(v);
                self.e(Inst::ReadSp { dst: d })
            }
            // Above the return address.
            I::StackArgs(_) => {
                let d = self.reg(v);
                self.e(Inst::LeaFrame { dst: d, at: FrameRef::InArg(0) })
            }
            I::StackRestore(level) => {
                let r = self.reg(level);
                self.e(Inst::WriteSp { src: r })
            }
            I::LandingPad { .. } => {
                self.e(Inst::Landing);
                let d = self.reg(v);
                self.mov(d, Reg::phys(EAX));
                let selector = f.blocks.iter().flat_map(|b| &b.insts).find(|&&x| *f.inst(x) == I::Result(v, 1));
                if let Some(&x) = selector {
                    let d = self.reg(x);
                    self.mov(d, Reg::phys(EDX));
                }
            }
            I::TypeId(sym) => {
                let at = f.catch_types().iter().position(|t| t.as_deref() == Some(&sym)).expect("counted");
                let d = self.reg(v);
                self.e(Inst::MovImm { dst: d, imm: at as u32 + 1 })
            }
            I::Iconst(x) => {
                if t == Some(Type::I64) {
                    let (lo, hi) = self.pair(v);
                    self.e(Inst::MovImm { dst: lo, imm: x as u32 });
                    self.e(Inst::MovImm { dst: hi, imm: (x >> 32) as u32 });
                } else {
                    let d = self.reg(v);
                    self.e(Inst::MovImm { dst: d, imm: x as u32 })
                }
            }
            I::Fconst(x) => {
                let d = self.reg(v);
                if t == Some(Type::F64) {
                    let bits = x.to_bits();
                    let (lo, hi) = (self.tmp(Class::Int), self.tmp(Class::Int));
                    self.e(Inst::MovImm { dst: lo, imm: bits as u32 });
                    self.e(Inst::MovImm { dst: hi, imm: (bits >> 32) as u32 });
                    let tmp = self.tmp(Class::Float);
                    self.e(Inst::PackF64 { dst: d, lo, hi, tmp });
                } else {
                    let g = self.tmp(Class::Int);
                    self.e(Inst::MovImm { dst: g, imm: (x as f32).to_bits() });
                    self.e(Inst::MovIF { dst: d, src: g });
                }
            }
            I::Copy(a) => {
                let t = t.expect("typed");
                if t == Type::I64 {
                    let ((dl, dh), (al, ah)) = (self.pair(v), self.pair(a));
                    self.mov(dl, al);
                    self.mov(dh, ah);
                } else {
                    let (d, a) = (self.reg(v), self.reg(a));
                    self.mov_t(t, d, a)
                }
            }
            I::Bin(op, a, b) => self.bin(v, op, a, b),
            I::Fma(..) => unreachable!("the multiplication-additions are computed before (`ryvex_codegen::fma`)"),
            I::Unary(op, a) => self.unary(v, op, a),
            I::Icmp(c, a, b) => {
                let cc = self.compare(c, a, b);
                let d = self.reg(v);
                self.e(Inst::Setcc { cc, dst: d })
            }
            I::Fcmp(c, a, b) => {
                let double = self.ty(a) == Type::F64;
                let (ra, rb) = (self.reg(a), self.reg(b));
                let d = self.reg(v);
                match c {
                    FCond::Gt | FCond::Ge => {
                        self.e(Inst::Ucomi { double, a: ra, b: rb });
                        self.e(Inst::Setcc { cc: if c == FCond::Gt { Cc::A } else { Cc::Ae }, dst: d })
                    }
                    FCond::Lt | FCond::Le => {
                        self.e(Inst::Ucomi { double, a: rb, b: ra });
                        self.e(Inst::Setcc { cc: if c == FCond::Lt { Cc::A } else { Cc::Ae }, dst: d })
                    }
                    FCond::Eq | FCond::Ne => {
                        let t2 = self.tmp(Class::Int);
                        self.e(Inst::Ucomi { double, a: ra, b: rb });
                        let (c1, c2, op) =
                            if c == FCond::Eq { (Cc::E, Cc::Np, Alu::And) } else { (Cc::Ne, Cc::P, Alu::Or) };
                        self.e(Inst::Setcc { cc: c1, dst: d });
                        self.e(Inst::Setcc { cc: c2, dst: t2 });
                        self.e(Inst::Alu { op, dst: d, src: t2 })
                    }
                }
            }
            I::Cast(op, a) => self.cast(v, op, a),
            I::Select(c, a, b) => {
                let t = t.expect("typed");
                let rc = self.truth(c);
                if t == Type::I64 {
                    let ((dl, dh), (al, ah), (bl, bh)) = (self.pair(v), self.pair(a), self.pair(b));
                    self.mov(dl, bl);
                    self.mov(dh, bh);
                    self.e(Inst::Test { a: rc, b: rc });
                    self.e(Inst::Cmov { cc: Cc::Ne, dst: dl, src: al });
                    self.e(Inst::Cmov { cc: Cc::Ne, dst: dh, src: ah });
                } else {
                    let (ra, rb) = (self.reg(a), self.reg(b));
                    let d = self.reg(v);
                    self.mov_t(t, d, rb);
                    self.e(Inst::Test { a: rc, b: rc });
                    if t.is_float() {
                        self.e(Inst::CmovF { cc: Cc::Ne, dst: d, src: ra })
                    } else {
                        self.e(Inst::Cmov { cc: Cc::Ne, dst: d, src: ra })
                    }
                }
            }
            I::Load(a, off) => {
                let t = t.expect("typed");
                let base = self.reg(a);
                match t {
                    Type::I64 => {
                        let (lo, hi) = self.pair(v);
                        self.e(Inst::Load { s: Size::D, dst: lo, base, off });
                        self.e(Inst::Load { s: Size::D, dst: hi, base, off: off.wrapping_add(4) });
                    }
                    Type::F32 | Type::F64 => {
                        let d = self.reg(v);
                        self.e(Inst::LoadF { double: t == Type::F64, dst: d, base, off })
                    }
                    _ => {
                        let s = match t {
                            Type::I8 => Size::B,
                            Type::I16 => Size::W,
                            _ => Size::D,
                        };
                        let d = self.reg(v);
                        self.e(Inst::Load { s, dst: d, base, off })
                    }
                }
            }
            I::Store(x, a, off) => {
                let tx = self.ty(x);
                let base = self.reg(a);
                match tx {
                    Type::I64 => {
                        let (lo, hi) = self.pair(x);
                        self.e(Inst::Store { s: Size::D, src: lo, base, off });
                        self.e(Inst::Store { s: Size::D, src: hi, base, off: off.wrapping_add(4) });
                    }
                    Type::F32 | Type::F64 => {
                        let src = self.reg(x);
                        self.e(Inst::StoreF { double: tx == Type::F64, src, base, off })
                    }
                    _ => {
                        let s = match tx {
                            Type::I8 => Size::B,
                            Type::I16 => Size::W,
                            _ => Size::D,
                        };
                        let src = self.reg(x);
                        self.e(Inst::Store { s, src, base, off })
                    }
                }
            }
            I::Slot { size, align } => {
                self.slots.push((size, align));
                self.slot_values.push((self.slots.len() as u32 - 1, v));
                let d = self.reg(v);
                self.e(Inst::LeaFrame { dst: d, at: FrameRef::Slot(self.slots.len() as u32 - 1) })
            }
            I::Addr(sym) => {
                let d = self.reg(v);
                self.e(Inst::LeaSym { dst: d, sym })
            }
            I::Call(callee, args, sret) => {
                let words = args.iter().flat_map(|&a| self.words(a)).collect();
                let results = self.call_results(v, t);
                self.call(words, sret, Ok(callee), &results)
            }
            I::CallInd(p, args, sret) => {
                let target = self.reg(p);
                let words = args.iter().flat_map(|&a| self.words(a)).collect();
                let results = self.call_results(v, t);
                self.call(words, sret, Err(target), &results)
            }
            I::Sys(op, args) => self.sys(v, op, &args),
        }
    }

    fn sys(&mut self, v: Value, op: SysOp, args: &[Value]) {
        // Linux on i386: the number in eax, the arguments in ebx, ecx, edx,
        // esi. The clock and the sleep are those of 64-bit times
        // (`clock_gettime64`, `clock_nanosleep_time64`), whose structure is
        // two `i64`, as the IR has it.
        let regs: Vec<Reg> = args.iter().map(|&a| self.reg(a)).collect();
        let (nr, dests, consts, clear_esi): (u32, &[u8], &[(u8, u32)], bool) = match op {
            SysOp::Write => (4, &[EBX, ECX, EDX], &[], false),
            SysOp::Exit => (252, &[EBX], &[], false),
            SysOp::Read => (3, &[EBX, ECX, EDX], &[], false),
            SysOp::Clock => (403, &[EBX, ECX], &[], false),
            // The monotonic clock, a relative time, no time left asked.
            SysOp::Sleep => (407, &[EDX], &[(EBX, 1), (ECX, 0)], true),
            // getrandom, without flags.
            SysOp::Random => (355, &[EBX, ECX], &[(EDX, 0)], false),
        };
        let mut used = vec![];
        for (&r, &p) in regs.iter().zip(dests) {
            self.mov(Reg::phys(p), r);
            used.push(Reg::phys(p));
        }
        for &(p, k) in consts {
            self.e(Inst::MovImm { dst: Reg::phys(p), imm: k });
            used.push(Reg::phys(p));
        }
        self.e(Inst::MovImm { dst: Reg::phys(EAX), imm: nr });
        used.push(Reg::phys(EAX));
        self.e(Inst::Int80 { args: used, clear_esi });
        if op == SysOp::Exit {
            return self.e(Inst::Ud2);
        }
        let (lo, hi) = self.pair(v);
        self.mov(lo, Reg::phys(EAX));
        self.mov(hi, lo);
        self.e(Inst::ShiftImm { op: Shift::Sar, dst: hi, imm: 31 });
    }

    /// Compares `a` and `b` for `c`: the condition of the flags that holds
    /// when `a c b` does.
    fn compare(&mut self, c: ICond, a: Value, b: Value) -> Cc {
        let t = self.ty(a);
        if t == Type::I64 {
            return self.compare64(c, a, b);
        }
        // A `ptr` is an integer of 64 bits whose upper half is clear: never
        // negative.
        let c = if t == Type::Ptr { unsigned(c) } else { c };
        let signed = matches!(c, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
        if signed && t.bits() < 32 {
            // The signs of `i8` and `i16`, kept zero-extended.
            let from = if t == Type::I8 { Size::B } else { Size::W };
            let ra = self.reg(a);
            let xa = self.tmp(Class::Int);
            self.e(Inst::Ext { signed: true, from, dst: xa, src: ra });
            match self.konst(b) {
                Some(k) => self.e(Inst::AluImm { op: Alu::Cmp, dst: xa, imm: t.sext(k) as i32 }),
                None => {
                    let rb = self.reg(b);
                    let xb = self.tmp(Class::Int);
                    self.e(Inst::Ext { signed: true, from, dst: xb, src: rb });
                    self.e(Inst::Alu { op: Alu::Cmp, dst: xa, src: xb })
                }
            }
            return icc(c);
        }
        let ra = self.reg(a);
        match self.imm(b) {
            Some(k) => self.e(Inst::AluImm { op: Alu::Cmp, dst: ra, imm: k }),
            None => {
                let rb = self.reg(b);
                self.e(Inst::Alu { op: Alu::Cmp, dst: ra, src: rb })
            }
        }
        icc(c)
    }

    fn compare64(&mut self, c: ICond, a: Value, b: Value) -> Cc {
        if matches!(c, ICond::Eq | ICond::Ne) {
            let (al, ah) = self.pair(a);
            let (t, u) = (self.tmp(Class::Int), self.tmp(Class::Int));
            self.mov(t, al);
            self.mov(u, ah);
            match self.konst(b) {
                Some(k) => {
                    self.e(Inst::AluImm { op: Alu::Xor, dst: t, imm: k as u32 as i32 });
                    self.e(Inst::AluImm { op: Alu::Xor, dst: u, imm: (k >> 32) as u32 as i32 });
                }
                None => {
                    let (bl, bh) = self.pair(b);
                    self.e(Inst::Alu { op: Alu::Xor, dst: t, src: bl });
                    self.e(Inst::Alu { op: Alu::Xor, dst: u, src: bh });
                }
            }
            self.e(Inst::Alu { op: Alu::Or, dst: t, src: u });
            return icc(c);
        }
        // x - y with borrow: the flags of `x < y` (signed: L, unsigned: B)
        // and of `x >= y`.
        let (x, y, cc) = match c {
            ICond::Slt => (a, b, Cc::L),
            ICond::Sge => (a, b, Cc::Ge),
            ICond::Sgt => (b, a, Cc::L),
            ICond::Sle => (b, a, Cc::Ge),
            ICond::Ult => (a, b, Cc::B),
            ICond::Uge => (a, b, Cc::Ae),
            ICond::Ugt => (b, a, Cc::B),
            _ => (b, a, Cc::Ae),
        };
        let (xl, xh) = self.pair(x);
        let t = self.tmp(Class::Int);
        match self.konst(y) {
            Some(k) => {
                self.e(Inst::AluImm { op: Alu::Cmp, dst: xl, imm: k as u32 as i32 });
                self.mov(t, xh);
                self.e(Inst::AluImm { op: Alu::Sbb, dst: t, imm: (k >> 32) as u32 as i32 });
            }
            None => {
                let (yl, yh) = self.pair(y);
                self.e(Inst::Alu { op: Alu::Cmp, dst: xl, src: yl });
                self.mov(t, xh);
                self.e(Inst::Alu { op: Alu::Sbb, dst: t, src: yh });
            }
        }
        cc
    }

    fn unary(&mut self, v: Value, op: UnOp, a: Value) {
        let t = self.ty(v);
        if t == Type::I64 {
            let ((dl, dh), (al, ah)) = (self.pair(v), self.pair(a));
            self.mov(dl, al);
            self.mov(dh, ah);
            if op == UnOp::Neg {
                self.e(Inst::Neg { dst: dl });
                self.e(Inst::AluImm { op: Alu::Adc, dst: dh, imm: 0 });
                self.e(Inst::Neg { dst: dh });
            } else {
                self.e(Inst::Not { dst: dl });
                self.e(Inst::Not { dst: dh });
            }
            return;
        }
        let (d, ra) = (self.reg(v), self.reg(a));
        match op {
            UnOp::Neg | UnOp::Not => {
                self.mov(d, ra);
                self.e(if op == UnOp::Neg { Inst::Neg { dst: d } } else { Inst::Not { dst: d } });
                self.narrow(d, t)
            }
            UnOp::FNeg => {
                self.e(Inst::MovF { dst: d, src: ra });
                let (tmp, gp) = (self.tmp(Class::Float), self.tmp(Class::Int));
                self.e(Inst::FNeg { double: t == Type::F64, dst: d, tmp, gp })
            }
            UnOp::FSqrt => {
                self.e(Inst::MovF { dst: d, src: ra });
                self.e(Inst::FAlu { op: FOp::Sqrt, double: t == Type::F64, dst: d, src: d })
            }
            _ => unreachable!("the roundings of floats are computed before (`ryvex_codegen::rounding`)"),
        }
    }

    fn bin(&mut self, v: Value, op: BinOp, a: Value, b: Value) {
        let t = self.ty(v);
        if t == Type::I64 {
            return self.bin64(v, op, a, b);
        }
        if t == Type::Ptr {
            return self.bin_ptr(v, op, a, b);
        }
        self.bin_int(v, t, op, a, b)
    }

    /// The operations on integers of 32 bits or less, and on floats.
    fn bin_int(&mut self, v: Value, t: Type, op: BinOp, a: Value, b: Value) {
        // The constant second, as an immediate, for the operations that do
        // not care about order.
        let (a, b) = match op {
            BinOp::Add | BinOp::And | BinOp::Or | BinOp::Xor | BinOp::Mul
                if self.konst(a).is_some() && self.konst(b).is_none() =>
            {
                (b, a)
            }
            _ => (a, b),
        };
        let d = self.reg(v);
        let ra = self.reg(a);
        if t.is_float() {
            let rb = self.reg(b);
            let fop = match op {
                BinOp::FAdd => FOp::Add,
                BinOp::FSub => FOp::Sub,
                BinOp::FMul => FOp::Mul,
                _ => FOp::Div,
            };
            self.e(Inst::MovF { dst: d, src: ra });
            self.e(Inst::FAlu { op: fop, double: t == Type::F64, dst: d, src: rb });
            return;
        }
        let alu = match op {
            BinOp::Add => Some(Alu::Add),
            BinOp::Sub => Some(Alu::Sub),
            BinOp::And => Some(Alu::And),
            BinOp::Or => Some(Alu::Or),
            BinOp::Xor => Some(Alu::Xor),
            _ => None,
        };
        if let Some(alu) = alu {
            self.mov(d, ra);
            match self.imm(b) {
                Some(imm) => self.e(Inst::AluImm { op: alu, dst: d, imm }),
                None => {
                    let rb = self.reg(b);
                    self.e(Inst::Alu { op: alu, dst: d, src: rb })
                }
            }
            if matches!(op, BinOp::Add | BinOp::Sub) {
                self.narrow(d, t);
            }
            return;
        }
        let bits = t.bits().min(32);
        match op {
            BinOp::Mul => {
                let rb = self.reg(b);
                self.mov(d, ra);
                self.e(Inst::Imul { dst: d, src: rb });
                self.narrow(d, t)
            }
            BinOp::Shl | BinOp::LShr | BinOp::AShr => {
                let sh = match op {
                    BinOp::Shl => Shift::Shl,
                    BinOp::LShr => Shift::Shr,
                    _ => Shift::Sar,
                };
                // A `ptr` shifts as the 32 bits it has.
                let count = self.konst(b).map(|x| (x % bits as u64) as u8);
                if count.is_none() {
                    let rb = self.reg(b);
                    self.mov(Reg::phys(ECX), rb);
                    if bits < 32 {
                        self.e(Inst::AluImm { op: Alu::And, dst: Reg::phys(ECX), imm: bits as i32 - 1 });
                    }
                }
                if sh == Shift::Sar && bits < 32 {
                    let from = if bits == 8 { Size::B } else { Size::W };
                    self.e(Inst::Ext { signed: true, from, dst: d, src: ra });
                } else {
                    self.mov(d, ra);
                }
                match count {
                    Some(imm) => self.e(Inst::ShiftImm { op: sh, dst: d, imm }),
                    None => self.e(Inst::Shift { op: sh, dst: d }),
                }
                if sh != Shift::Shr {
                    self.narrow(d, t)
                }
            }
            BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem => {
                if let Some(c) = self.konst(b)
                    && self.div_const(op, t, d, ra, c)
                {
                    return;
                }
                let signed = matches!(op, BinOp::SDiv | BinOp::SRem);
                let (mut xa, mut xb) = (ra, self.reg(b));
                if signed && bits < 32 {
                    let from = if bits == 8 { Size::B } else { Size::W };
                    let (ta, tb) = (self.tmp(Class::Int), self.tmp(Class::Int));
                    self.e(Inst::Ext { signed: true, from, dst: ta, src: xa });
                    self.e(Inst::Ext { signed: true, from, dst: tb, src: xb });
                    (xa, xb) = (ta, tb);
                    // `MIN / -1` overflows `i8` and `i16`, not the 32-bit
                    // division: it traps here.
                    let (t1, t2) = (self.tmp(Class::Int), self.tmp(Class::Int));
                    self.mov(t1, xa);
                    self.e(Inst::AluImm { op: Alu::Xor, dst: t1, imm: -(1 << (bits - 1)) });
                    self.mov(t2, xb);
                    self.e(Inst::Not { dst: t2 });
                    self.e(Inst::Alu { op: Alu::Or, dst: t1, src: t2 });
                    self.e(Inst::TrapIf { cc: Cc::E });
                }
                self.mov(Reg::phys(EAX), xa);
                if signed {
                    self.e(Inst::Cdq);
                } else {
                    self.e(Inst::MovImm { dst: Reg::phys(EDX), imm: 0 });
                }
                self.e(Inst::Div { signed, src: xb });
                let res = if matches!(op, BinOp::SDiv | BinOp::UDiv) { EAX } else { EDX };
                self.mov(d, Reg::phys(res));
                if signed {
                    self.narrow(d, t);
                }
            }
            _ => unreachable!("handled above"),
        }
    }

    /// A division or a remainder of `ra` by the constant `c`, into `d`, of
    /// 32 bits or less (a `ptr` is unsigned here), by a multiplication and
    /// shifts (see [`divconst`]): `i8` and `i16` as divisions of 32 bits.
    /// `false`: the divisor is 0, or -1 for a signed division, which stay
    /// divisions.
    fn div_const(&mut self, op: BinOp, t: Type, d: Reg, ra: Reg, c: u64) -> bool {
        let signed = matches!(op, BinOp::SDiv | BinOp::SRem);
        let rem = matches!(op, BinOp::SRem | BinOp::URem);
        let bits = t.bits().min(32);
        let c = if signed { t.sext(c) as u64 } else { c & ((1u64 << bits) - 1) };
        if divconst::plan(c, 32, signed).is_none() {
            return false;
        }
        let x = if signed && bits < 32 {
            let s = self.tmp(Class::Int);
            let from = if bits == 8 { Size::B } else { Size::W };
            self.e(Inst::Ext { signed: true, from, dst: s, src: ra });
            s
        } else {
            ra
        };
        let r = divconst::emit(&mut Div { l: self }, x, c, 32, signed, rem).expect("a plan");
        self.mov(d, r);
        self.narrow(d, t);
        true
    }

    /// The operations on a `ptr`, an integer of 64 bits whose upper half is
    /// clear: signed ones are unsigned, and a shift by 32 or more leaves 0.
    fn bin_ptr(&mut self, v: Value, op: BinOp, a: Value, b: Value) {
        let op = match op {
            BinOp::SDiv => BinOp::UDiv,
            BinOp::SRem => BinOp::URem,
            BinOp::AShr => BinOp::LShr,
            op => op,
        };
        if !matches!(op, BinOp::Shl | BinOp::LShr) {
            return self.bin_int(v, Type::Ptr, op, a, b);
        }
        let sh = if op == BinOp::Shl { Shift::Shl } else { Shift::Shr };
        let (d, ra) = (self.reg(v), self.reg(a));
        match self.konst(b).map(|k| k % 64) {
            Some(k) if k >= 32 => self.e(Inst::MovImm { dst: d, imm: 0 }),
            Some(k) => {
                self.mov(d, ra);
                self.e(Inst::ShiftImm { op: sh, dst: d, imm: k as u8 })
            }
            None => {
                let rb = self.reg(b);
                self.mov(Reg::phys(ECX), rb);
                let hi = self.zero();
                self.mov(d, ra);
                self.e(Inst::Shift64 { op: sh, lo: d, hi })
            }
        }
    }

    fn bin64(&mut self, v: Value, op: BinOp, a: Value, b: Value) {
        let (dl, dh) = self.pair(v);
        let (al, ah) = self.pair(a);
        let pair_op = match op {
            BinOp::Add => Some((Alu::Add, Alu::Adc)),
            BinOp::Sub => Some((Alu::Sub, Alu::Sbb)),
            BinOp::And => Some((Alu::And, Alu::And)),
            BinOp::Or => Some((Alu::Or, Alu::Or)),
            BinOp::Xor => Some((Alu::Xor, Alu::Xor)),
            _ => None,
        };
        if let Some((low, high)) = pair_op {
            self.mov(dl, al);
            self.mov(dh, ah);
            match self.konst(b) {
                Some(k) => {
                    self.e(Inst::AluImm { op: low, dst: dl, imm: k as u32 as i32 });
                    self.e(Inst::AluImm { op: high, dst: dh, imm: (k >> 32) as u32 as i32 });
                }
                None => {
                    let (bl, bh) = self.pair(b);
                    self.e(Inst::Alu { op: low, dst: dl, src: bl });
                    self.e(Inst::Alu { op: high, dst: dh, src: bh });
                }
            }
            return;
        }
        match op {
            BinOp::Mul => {
                // lo(a) * lo(b) in edx:eax, plus the cross products in the
                // high half.
                let (bl, bh) = self.pair(b);
                let (t1, t2) = (self.tmp(Class::Int), self.tmp(Class::Int));
                self.mov(t1, ah);
                self.e(Inst::Imul { dst: t1, src: bl });
                self.mov(t2, al);
                self.e(Inst::Imul { dst: t2, src: bh });
                self.e(Inst::Alu { op: Alu::Add, dst: t1, src: t2 });
                self.mov(Reg::phys(EAX), al);
                self.e(Inst::Mul { signed: false, src: bl });
                self.e(Inst::Alu { op: Alu::Add, dst: Reg::phys(EDX), src: t1 });
                self.mov(dl, Reg::phys(EAX));
                self.mov(dh, Reg::phys(EDX));
            }
            BinOp::Shl | BinOp::LShr | BinOp::AShr => {
                let sh = match op {
                    BinOp::Shl => Shift::Shl,
                    BinOp::LShr => Shift::Shr,
                    _ => Shift::Sar,
                };
                match self.konst(b).map(|k| (k % 64) as u8) {
                    Some(k) if k < 32 => {
                        self.mov(dl, al);
                        self.mov(dh, ah);
                        if k > 0 {
                            if sh == Shift::Shl {
                                self.e(Inst::ShldImm { right: false, dst: dh, src: dl, imm: k });
                                self.e(Inst::ShiftImm { op: sh, dst: dl, imm: k });
                            } else {
                                self.e(Inst::ShldImm { right: true, dst: dl, src: dh, imm: k });
                                self.e(Inst::ShiftImm { op: sh, dst: dh, imm: k });
                            }
                        }
                    }
                    Some(k) => {
                        let k = k - 32;
                        match sh {
                            Shift::Shl => {
                                self.mov(dh, al);
                                self.e(Inst::ShiftImm { op: sh, dst: dh, imm: k });
                                self.e(Inst::MovImm { dst: dl, imm: 0 });
                            }
                            Shift::Shr => {
                                self.mov(dl, ah);
                                self.e(Inst::ShiftImm { op: sh, dst: dl, imm: k });
                                self.e(Inst::MovImm { dst: dh, imm: 0 });
                            }
                            Shift::Sar => {
                                self.mov(dl, ah);
                                self.e(Inst::ShiftImm { op: sh, dst: dl, imm: k });
                                self.mov(dh, ah);
                                self.e(Inst::ShiftImm { op: sh, dst: dh, imm: 31 });
                            }
                        }
                    }
                    None => {
                        let bl = self.reg(b);
                        self.mov(Reg::phys(ECX), bl);
                        self.mov(dl, al);
                        self.mov(dh, ah);
                        self.e(Inst::Shift64 { op: sh, lo: dl, hi: dh });
                    }
                }
            }
            BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem => {
                let signed = matches!(op, BinOp::SDiv | BinOp::SRem);
                let rem = matches!(op, BinOp::SRem | BinOp::URem);
                let (bl, bh) = self.pair(b);
                let flag = self.tmp(Class::Int);
                self.e(Inst::MovImm { dst: flag, imm: rem as u32 });
                let words = vec![Word::Int(al), Word::Int(ah), Word::Int(bl), Word::Int(bh), Word::Int(flag)];
                let sym = if signed { SDIVMOD } else { UDIVMOD };
                self.call(words, false, Ok(sym.into()), &[(v, Type::I64)]);
            }
            _ => unreachable!("float operations are not on i64"),
        }
    }

    fn cast(&mut self, v: Value, op: CastOp, a: Value) {
        let (from, to) = (self.ty(a), self.ty(v));
        let size_of = |t: Type| match t {
            Type::I8 => Size::B,
            Type::I16 => Size::W,
            _ => Size::D,
        };
        match op {
            CastOp::Zext => {
                let ra = self.reg(a);
                if to == Type::I64 {
                    let (dl, dh) = self.pair(v);
                    self.mov(dl, ra);
                    self.e(Inst::MovImm { dst: dh, imm: 0 });
                } else {
                    let d = self.reg(v);
                    self.mov(d, ra)
                }
            }
            CastOp::Sext => {
                let ra = self.reg(a);
                if to == Type::I64 {
                    let (dl, dh) = self.pair(v);
                    self.e(Inst::Ext { signed: true, from: size_of(from), dst: dl, src: ra });
                    self.mov(dh, dl);
                    self.e(Inst::ShiftImm { op: Shift::Sar, dst: dh, imm: 31 });
                } else {
                    let d = self.reg(v);
                    self.e(Inst::Ext { signed: true, from: size_of(from), dst: d, src: ra });
                    self.narrow(d, to)
                }
            }
            CastOp::Trunc => {
                let ra = self.reg(a);
                let d = self.reg(v);
                match to {
                    Type::I8 | Type::I16 => self.e(Inst::Ext { signed: false, from: size_of(to), dst: d, src: ra }),
                    _ => self.mov(d, ra),
                }
            }
            CastOp::Bitcast => match (from, to) {
                (Type::I64, Type::F64) | (Type::Ptr, Type::F64) => {
                    let (lo, hi) = if from == Type::I64 {
                        self.pair(a)
                    } else {
                        let lo = self.reg(a);
                        (lo, self.zero())
                    };
                    let d = self.reg(v);
                    let tmp = self.tmp(Class::Float);
                    self.e(Inst::PackF64 { dst: d, lo, hi, tmp })
                }
                (Type::F64, Type::I64) => {
                    let ra = self.reg(a);
                    let (lo, hi) = self.pair(v);
                    let tmp = self.tmp(Class::Float);
                    self.e(Inst::UnpackF64 { lo, hi, src: ra, tmp })
                }
                (Type::F64, Type::Ptr) | (Type::F32, _) => {
                    let ra = self.reg(a);
                    let d = self.reg(v);
                    self.e(Inst::MovFI { dst: d, src: ra })
                }
                (_, Type::F32) => {
                    let ra = self.reg(a);
                    let d = self.reg(v);
                    self.e(Inst::MovIF { dst: d, src: ra })
                }
                (Type::Ptr, Type::I64) => {
                    let ra = self.reg(a);
                    let (dl, dh) = self.pair(v);
                    self.mov(dl, ra);
                    self.e(Inst::MovImm { dst: dh, imm: 0 });
                }
                // `i64` to `ptr`: the low half; the others are of the same
                // width.
                _ => {
                    let ra = self.reg(a);
                    let d = self.reg(v);
                    self.mov(d, ra)
                }
            },
            CastOp::SIToF | CastOp::UIToF => {
                let double = to == Type::F64;
                let signed = op == CastOp::SIToF;
                let d = self.reg(v);
                match from {
                    Type::I64 => {
                        let (lo, hi) = self.pair(a);
                        self.e(Inst::I64ToF { double, unsigned: !signed, dst: d, lo, hi })
                    }
                    // Unsigned 32 bits, and addresses: through 64 bits, the
                    // upper half clear.
                    Type::I32 if !signed => {
                        let lo = self.reg(a);
                        let hi = self.zero();
                        self.e(Inst::I64ToF { double, unsigned: false, dst: d, lo, hi })
                    }
                    Type::Ptr => {
                        let lo = self.reg(a);
                        let hi = self.zero();
                        self.e(Inst::I64ToF { double, unsigned: false, dst: d, lo, hi })
                    }
                    Type::I8 | Type::I16 if signed => {
                        let ra = self.reg(a);
                        let s = self.tmp(Class::Int);
                        self.e(Inst::Ext { signed: true, from: size_of(from), dst: s, src: ra });
                        self.e(Inst::CvtIF { double, dst: d, src: s })
                    }
                    _ => {
                        let ra = self.reg(a);
                        self.e(Inst::CvtIF { double, dst: d, src: ra })
                    }
                }
            }
            CastOp::FToSI | CastOp::FToUI => {
                let double = from == Type::F64;
                let signed = op == CastOp::FToSI;
                let src = self.reg(a);
                let tmp = self.tmp(Class::Float);
                match to {
                    Type::I64 => {
                        let (lo, hi) = self.pair(v);
                        self.e(Inst::FToInt { double, signed, bits: 64, lo, hi: Some(hi), src, tmp })
                    }
                    // An address holds the low half of the 64-bit result.
                    Type::Ptr => {
                        let lo = self.reg(v);
                        let hi = self.tmp(Class::Int);
                        self.e(Inst::FToInt { double, signed, bits: 64, lo, hi: Some(hi), src, tmp })
                    }
                    _ => {
                        let lo = self.reg(v);
                        self.e(Inst::FToInt { double, signed, bits: to.bits(), lo, hi: None, src, tmp })
                    }
                }
            }
            CastOp::FExt | CastOp::FTrunc => {
                let ra = self.reg(a);
                let d = self.reg(v);
                self.e(Inst::CvtFF { to_double: op == CastOp::FExt, dst: d, src: ra })
            }
        }
    }

    fn term(&mut self, b: Block) {
        let f = &self.p.func;
        let next = self.p.next_block(b);
        match f.block(b).term.clone() {
            Term::Ret(v) => {
                let mut values: Vec<Value> = v.into_iter().collect();
                let mut extra: Vec<(u32, Value)> = f
                    .block(b)
                    .insts
                    .iter()
                    .filter_map(|&x| match f.inst(x) {
                        I::RetExtra(n, y) => Some((*n, *y)),
                        _ => None,
                    })
                    .collect();
                extra.sort();
                values.extend(extra.into_iter().map(|e| e.1));
                let types: Vec<Type> = values.iter().map(|&x| self.ty(x)).collect();
                let locs = result_locs(&types).expect("results refused before lowering");
                let mut rets = vec![];
                let mut x87 = None;
                for ((x, t), loc) in values.into_iter().zip(types).zip(locs) {
                    match (t, &loc[..]) {
                        (Type::I64, &[ResLoc::Int(lo), ResLoc::Int(hi)]) => {
                            let (xl, xh) = self.pair(x);
                            self.mov(Reg::phys(lo), xl);
                            self.mov(Reg::phys(hi), xh);
                            rets.extend([Reg::phys(lo), Reg::phys(hi)]);
                        }
                        (Type::I64, &[ResLoc::Xmm(p)]) => {
                            let (lo, hi) = self.pair(x);
                            let tmp = self.tmp(Class::Float);
                            self.e(Inst::PackF64 { dst: Reg::phys(p), lo, hi, tmp });
                            rets.push(Reg::phys(p));
                        }
                        (_, &[ResLoc::St0]) => {
                            let r = self.reg(x);
                            x87 = Some((r, t == Type::F64));
                        }
                        (Type::F32 | Type::F64, &[ResLoc::Xmm(p)]) | (_, &[ResLoc::Int(p)]) => {
                            let r = self.reg(x);
                            self.mov_t(t, Reg::phys(p), r);
                            rets.push(Reg::phys(p));
                        }
                        (_, &[ResLoc::Xmm(p)]) => {
                            let r = self.reg(x);
                            self.e(Inst::MovIF { dst: Reg::phys(p), src: r });
                            rets.push(Reg::phys(p));
                        }
                        _ => unreachable!("the locations of a result"),
                    }
                }
                let pop = if f.sret { 4 } else { 0 };
                self.e(Inst::Ret { rets, x87, pop })
            }
            Term::Jump(to) => {
                let moves = self.p.phi_moves(b, to);
                let mut temps = vec![];
                for (phi, src) in moves {
                    let t = self.ty(phi);
                    if t == Type::I64 {
                        let (sl, sh) = self.pair(src);
                        let (tl, th) = (self.tmp(Class::Int), self.tmp(Class::Int));
                        self.mov(tl, sl);
                        self.mov(th, sh);
                        temps.push((phi, t, tl, Some(th)));
                    } else {
                        let s = self.reg(src);
                        let tmp = self.tmp(class(t));
                        self.mov_t(t, tmp, s);
                        temps.push((phi, t, tmp, None));
                    }
                }
                for (phi, t, tl, th) in temps {
                    match th {
                        Some(th) => {
                            let (dl, dh) = self.pair(phi);
                            self.mov(dl, tl);
                            self.mov(dh, th);
                        }
                        None => {
                            let d = self.reg(phi);
                            self.mov_t(t, d, tl);
                        }
                    }
                }
                let target = self.block_index(to);
                self.e(Inst::Jmp { target })
            }
            Term::Br(c, then, other) => {
                let cc = if self.fused[c.index()] {
                    let I::Icmp(cond, a, b) = f.inst(c).clone() else { unreachable!() };
                    self.compare(cond, a, b)
                } else {
                    let r = self.truth(c);
                    self.e(Inst::Test { a: r, b: r });
                    Cc::Ne
                };
                let (ti, ei) = (self.block_index(then), self.block_index(other));
                if next == Some(then) {
                    self.e(Inst::Jcc { cc: cc.invert(), target: ei });
                    self.e(Inst::Jmp { target: ti })
                } else {
                    self.e(Inst::Jcc { cc, target: ti });
                    self.e(Inst::Jmp { target: ei })
                }
            }
            Term::Switch(x, cases, default) => {
                let t = self.ty(x);
                for (k, to) in cases {
                    // A case with bits above the type never matches a value.
                    if k & !t.mask() != 0 || (t == Type::Ptr && k >> 32 != 0) {
                        continue;
                    }
                    let target = self.block_index(to);
                    if t == Type::I64 {
                        let (xl, xh) = self.pair(x);
                        let (u, w) = (self.tmp(Class::Int), self.tmp(Class::Int));
                        self.mov(u, xl);
                        self.e(Inst::AluImm { op: Alu::Xor, dst: u, imm: k as u32 as i32 });
                        self.mov(w, xh);
                        self.e(Inst::AluImm { op: Alu::Xor, dst: w, imm: (k >> 32) as u32 as i32 });
                        self.e(Inst::Alu { op: Alu::Or, dst: u, src: w });
                    } else {
                        let r = self.reg(x);
                        self.e(Inst::AluImm { op: Alu::Cmp, dst: r, imm: k as u32 as i32 });
                    }
                    self.e(Inst::Jcc { cc: Cc::E, target });
                }
                let target = self.block_index(default);
                self.e(Inst::Jmp { target })
            }
            Term::Trap => self.e(Inst::Ud2),
            // The call is the last of the block, its results are copied.
            Term::Invoke(to, landing) => {
                let block = self.block_index(landing);
                self.e(Inst::UnwindTo { block });
                let target = self.block_index(to);
                self.e(Inst::Jmp { target })
            }
            // `_Unwind_Resume` does not return.
            Term::Resume(v) => {
                let r = self.reg(v);
                self.call(vec![Word::Int(r)], false, Ok("_Unwind_Resume".into()), &[]);
                self.e(Inst::Ud2)
            }
        }
    }
}

/// The operations of a division of 32 bits by a constant (see
/// [`divconst::emit`]), each into a register of its own.
struct Div<'a, 'b> {
    l: &'a mut Lower<'b>,
}

impl Div<'_, '_> {
    /// A new register holding `a`.
    fn copy(&mut self, a: Reg) -> Reg {
        let dst = self.l.tmp(Class::Int);
        self.l.mov(dst, a);
        dst
    }
}

impl divconst::Emitter for Div<'_, '_> {
    type Reg = Reg;

    fn constant(&mut self, c: u64) -> Reg {
        let dst = self.l.tmp(Class::Int);
        self.l.e(Inst::MovImm { dst, imm: c as u32 });
        dst
    }

    fn op(&mut self, op: Op, a: Reg, b: Reg) -> Reg {
        let dst = self.copy(a);
        let alu = match op {
            Op::Add => Alu::Add,
            Op::Sub => Alu::Sub,
            Op::And => Alu::And,
            Op::Mul => {
                self.l.e(Inst::Imul { dst, src: b });
                return dst;
            }
        };
        self.l.e(Inst::Alu { op: alu, dst, src: b });
        dst
    }

    fn shift_right(&mut self, arith: bool, a: Reg, k: u32) -> Reg {
        let dst = self.copy(a);
        self.l.e(Inst::ShiftImm { op: if arith { Shift::Sar } else { Shift::Shr }, dst, imm: k as u8 });
        dst
    }

    fn mul_high(&mut self, signed: bool, a: Reg, b: Reg, k: u32) -> Reg {
        self.l.mov(Reg::phys(EAX), a);
        self.l.e(Inst::Mul { signed, src: b });
        let h = self.copy(Reg::phys(EDX));
        if k == 0 { h } else { self.shift_right(signed, h, k) }
    }
}
