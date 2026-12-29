//! Instruction selection: from the IR to MIPS instructions on virtual
//! registers.
//!
//! How integers live in 64-bit registers:
//!
//! - `i8` and `i16` are zero-extended: operations that could set the upper
//!   bits (add, sub, mul, shl, neg, signed division) clear them after;
//! - `i32` is sign-extended, as the 32-bit instructions leave it, as they
//!   want their operands (`addu`, `srl`, `div` and the like are not defined
//!   on anything else), and as the n64 convention passes it. Signed and
//!   unsigned comparisons on 64 bits then order `i32` values as on 32 bits,
//!   and only `zext` to 64 bits clears the upper half. Constants of type
//!   `i32` are written sign-extended for the same reason;
//! - `i64` and `ptr` fill the register.
//!
//! An `f32` is in its register in the single format: its copies are
//! `mov.s`, those of an `f64` `mov.d`.

use crate::inst::*;
use ryvex_codegen::divconst::{self, Op};
use ryvex_codegen::fields::{self, Field};
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{Class, Reg, VBlock, VCode};
use ryvex_codegen::srcmap::Origin;
use ryvex_codegen::switches::Table;
use ryvex_ir::{BinOp, Block, CastOp, FCond, ICond, Inst as I, SysOp, Term, Type, UnOp, Value};
use std::collections::HashMap;

pub struct Lowered {
    pub code: VCode<Inst>,
    /// (size, alignment) of the slots of the IR.
    pub slots: Vec<(u32, u32)>,
    /// The slot of each `slot` instruction of the IR: its index in
    /// [`Lowered::slots`], and its value (for a debugger,
    /// [`ryvex_codegen::srcmap::Recorder::slots`]).
    pub slot_values: Vec<(u32, Value)>,
    /// Bytes of arguments passed on the stack by the calls of the function.
    pub outgoing: u32,
    /// The virtual register of each value of the IR, by its index: where
    /// a debugger finds it ([`ryvex_codegen::srcmap::Recorder::values`]).
    pub values: Vec<Option<Reg>>,
}

/// What a function knows of the module it is in.
#[derive(Default)]
pub struct Known<'a> {
    /// The types of the results after the first of the functions the
    /// module defines, by name: a call must know them all to find the
    /// registers of those it reads, when the optimizer removed a `result`
    /// nobody reads from before one that is read.
    pub signatures: std::collections::HashMap<&'a str, &'a [Type]>,
    /// The alignment of the data objects the module defines, by name.
    pub data_align: std::collections::HashMap<&'a str, u32>,
}

struct Lower<'a> {
    p: &'a Prepared,
    known: &'a Known<'a>,
    code: VCode<Inst>,
    vregs: Vec<Option<Reg>>,
    slots: Vec<(u32, u32)>,
    slot_values: Vec<(u32, Value)>,
    out: Vec<Inst>,
    outgoing: u32,
    /// Comparisons folded into the branch that reads them.
    fused: Vec<bool>,
    /// The masks that make the shift before them too.
    fields: HashMap<Value, Field>,
    /// The `i32` of a caller or of a callee are extended already
    /// ([`ryvex_codegen::cpu::extended_words`]).
    extended: bool,
    /// The tables of jumps so far.
    tables: usize,
    /// The address the entries of the tables of jumps are counted from
    /// ([`Inst::TableBase`]), when one is read in a loop: computed once, at
    /// the start of the function.
    table_base: Option<Reg>,
}

fn class(t: Type) -> Class {
    if t.is_float() { Class::Float } else { Class::Int }
}

const fn zero() -> Reg {
    Reg::phys(ZERO)
}

/// The bits a constant of type `t` has in a register.
pub fn repr(t: Type, x: u64) -> i64 {
    if t == Type::I32 { x as u32 as i32 as i64 } else { x as i64 }
}

/// Where the arguments of a call go: a register, or 8 bytes on the stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgLoc {
    Reg(u8),
    Stack(u32),
}

/// The n64 convention for a function whose parameters are all known: each
/// argument has a place by its position. The first eight go in registers,
/// an integer in the one of a0 to a7 of its place, a float in the one of
/// f12 to f19 (the other register of the place stays unused); the others
/// on the stack, 8 bytes each. Gives the number of those too.
pub fn classify(types: &[Type]) -> (Vec<ArgLoc>, u32) {
    let locs = types
        .iter()
        .enumerate()
        .map(|(i, t)| match (i < 8, t.is_float()) {
            (true, true) => ArgLoc::Reg(FLOAT_ARGS[i]),
            (true, false) => ArgLoc::Reg(INT_ARGS[i]),
            _ => ArgLoc::Stack(i as u32 - 8),
        })
        .collect();
    (locs, types.len().saturating_sub(8) as u32)
}

/// The registers of the results of a call: integers in v0 then v1, floats
/// in f0 then f2, as C returns a structure of two fields; beyond, which
/// only functions of the IR have, see [`INT_RESULTS`] and [`FLOAT_RESULTS`].
/// `None` when they do not fit: results are never in memory (see
/// [`ryvex_codegen::results`]).
pub fn result_regs(types: &[Type]) -> Option<Vec<u8>> {
    let (mut ni, mut nf) = (0, 0);
    types
        .iter()
        .map(|t| {
            if t.is_float() {
                nf += 1;
                FLOAT_RESULTS.get(nf - 1).copied()
            } else {
                ni += 1;
                INT_RESULTS.get(ni - 1).copied()
            }
        })
        .collect()
}

pub fn lower(p: &Prepared, known: &Known) -> Lowered {
    let f = &p.func;
    let mut l = Lower {
        p,
        known,
        code: VCode { blocks: vec![], classes: vec![], early: vec![] },
        vregs: vec![None; f.insts.len()],
        slots: vec![],
        slot_values: vec![],
        out: vec![],
        outgoing: 0,
        fused: vec![false; f.insts.len()],
        fields: HashMap::new(),
        extended: ryvex_codegen::cpu::extended_words(f),
        tables: 0,
        table_base: None,
    };
    for (bi, &b) in p.order.iter().enumerate() {
        let mut marks = p.marks(b);
        if bi == 0 {
            l.params();
            if p.order.iter().any(|&b| p.table_in_loop(b)) {
                let dst = l.tmp(Class::Int);
                l.e(Inst::TableBase { dst, number: SHARED_BASE });
                l.table_base = Some(dst);
            }
        }
        let data = f.block(b);
        if let Term::Br(c, ..) = data.term
            && let I::Icmp(..) = f.inst(c)
            && p.uses[c.index()] == 1
            && data.insts.contains(&c)
        {
            l.fused[c.index()] = true;
        }
        l.fields.extend(fields::shifted(f, &data.insts, &p.uses, &mut l.fused, |_| true));
        for &v in &data.insts {
            if !l.fused[v.index()] {
                marks.mark(&l.out, Origin::Inst(v));
                l.inst(v);
            }
        }
        marks.mark(&l.out, p.end(b));
        l.term(b);
        p.block_done();
        let succs = data.term.successors().iter().map(|s| p.cfg.order[s.index()]).collect();
        let insts = std::mem::take(&mut l.out);
        l.code.blocks.push(VBlock { insts, succs, marks: marks.0 });
    }
    Lowered { code: l.code, slots: l.slots, slot_values: l.slot_values, outgoing: l.outgoing, values: l.vregs }
}

impl Lower<'_> {
    fn ty(&self, v: Value) -> Type {
        self.p.func.value_type(v)
    }

    fn reg(&mut self, v: Value) -> Reg {
        self.p.read(v);
        if let Some(r) = self.vregs[v.index()] {
            return r;
        }
        let r = self.code.new_reg(class(self.ty(v)));
        self.vregs[v.index()] = Some(r);
        r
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

    /// The register bits of a constant value.
    fn konst(&self, v: Value) -> Option<i64> {
        match self.p.func.inst(v) {
            I::Iconst(x) => Some(repr(self.ty(v), *x)),
            _ => None,
        }
    }

    /// The constant of a value, if it fits a signed 16-bit immediate.
    fn imm(&self, v: Value) -> Option<i32> {
        self.konst(v).filter(|x| (-32768..32768).contains(x)).map(|x| x as i32)
    }

    /// The constant of a value, if it fits the unsigned 16-bit immediate of
    /// the logical operations.
    fn logical_imm(&self, v: Value) -> Option<i32> {
        self.konst(v).filter(|x| (0..65536).contains(x)).map(|x| x as i32)
    }

    /// Whether the `bytes` bytes at `a + off` that the access `v` reads or
    /// writes are aligned on their size: when the access says nothing of
    /// its address, as clang takes an access of LLVM with the alignment of
    /// its type, or says enough, but not when it only hints its alignment
    /// (see [`ryvex_ir::Function::trusted_aligned`]); or in a slot of the
    /// frame or a data object of the module.
    fn aligned(&self, v: Value, a: Value, off: i32, bytes: u32) -> bool {
        if bytes == 1 || self.p.func.trusted_aligned(v, bytes) {
            return true;
        }
        let align = match self.p.func.inst(a) {
            I::Slot { size, align } => slot_align(*size, *align),
            I::Addr(sym) => self.known.data_align.get(sym.as_str()).copied().unwrap_or(1),
            _ => 1,
        };
        align >= bytes && off % bytes as i32 == 0
    }

    /// The register of a value; `$zero` for the constant 0.
    fn reg_or_zero(&mut self, v: Value) -> Reg {
        if self.konst(v) == Some(0) { zero() } else { self.reg(v) }
    }

    fn alu(&mut self, op: AluOp, dst: Reg, a: Reg, b: Reg) {
        self.e(Inst::Alu { op, dst, a, b })
    }

    fn alu_imm(&mut self, op: ImmOp, dst: Reg, src: Reg, imm: i32) {
        self.e(Inst::AluImm { op, dst, src, imm })
    }

    /// Clears the bits of `src` above `bits`, into `dst`.
    fn zext(&mut self, dst: Reg, src: Reg, bits: u32) {
        if bits < 64 { self.e(Inst::Zext { dst, src, bits }) } else { self.mov_int(dst, src) }
    }

    /// Copies the low `bits` of `src` sign-extended to 64 bits into `dst`.
    fn sext(&mut self, dst: Reg, src: Reg, bits: u32) {
        if bits < 64 { self.e(Inst::Sext { dst, src, bits }) } else { self.mov_int(dst, src) }
    }

    /// Brings a value of type `t` in `d` to the form of its type, after an
    /// operation on 64 bits.
    fn normalize(&mut self, d: Reg, t: Type) {
        match t {
            Type::I8 | Type::I16 => self.zext(d, d, t.bits()),
            Type::I32 => self.sext(d, d, 32),
            _ => {}
        }
    }

    fn mov_int(&mut self, dst: Reg, src: Reg) {
        self.e(Inst::Mov { dst, src })
    }

    fn mov(&mut self, t: Type, dst: Reg, src: Reg) {
        if t.is_float() {
            self.e(Inst::FMov { double: t == Type::F64, dst, src })
        } else {
            self.e(Inst::Mov { dst, src })
        }
    }

    /// Moves a value of type `t` between registers of any class (floats in
    /// integer registers for arguments).
    fn mov_any(&mut self, t: Type, dst: Reg, src: Reg, dst_float: bool, src_float: bool) {
        let double = t == Type::F64;
        match (dst_float, src_float) {
            (true, false) => self.e(Inst::MovIF { double, dst, src }),
            (false, true) => self.e(Inst::MovFI { double, dst, src }),
            _ => self.mov(t, dst, src),
        }
    }

    fn width(t: Type) -> Width {
        match t {
            Type::F32 => Width::S,
            Type::F64 => Width::D,
            _ => Width::X,
        }
    }

    fn params(&mut self) {
        let f = &self.p.func;
        let (locs, _) = classify(&f.params);
        let params: Vec<(Value, u32)> = f
            .block(f.entry())
            .insts
            .iter()
            .filter_map(|&v| match f.inst(v) {
                I::Param(i) => Some((v, *i)),
                _ => None,
            })
            .collect();
        // Every parameter leaves its register before anything else runs.
        for (v, i) in params {
            let t = self.ty(v);
            let d = self.reg(v);
            match locs[i as usize] {
                ArgLoc::Reg(r) => self.mov_any(t, d, Reg::phys(r), t.is_float(), r >= F0),
                ArgLoc::Stack(k) => self.e(Inst::LoadFrame { w: Lower::width(t), dst: d, at: FrameRef::InArg(k) }),
            }
            if t != Type::I32 || !self.extended {
                self.normalize(d, t);
            }
        }
    }

    fn call(&mut self, args: &[Value], ret: Option<Type>, target: Result<String, Reg>, result: Option<Value>) {
        let types: Vec<Type> = args.iter().map(|&a| self.ty(a)).collect();
        let (locs, stack) = classify(&types);
        self.outgoing = self.outgoing.max(stack * 8);
        let mut arg_regs = vec![];
        // Stack arguments first: they may need registers of their own.
        for (&a, loc) in args.iter().zip(&locs) {
            if let ArgLoc::Stack(k) = loc {
                let r = self.reg(a);
                self.e(Inst::StoreArg { w: Lower::width(self.ty(a)), src: r, off: 8 * *k as i32 });
            }
        }
        for (&a, loc) in args.iter().zip(&locs) {
            if let ArgLoc::Reg(p) = loc {
                let t = self.ty(a);
                let r = self.reg(a);
                self.mov_any(t, Reg::phys(*p), r, *p >= F0, t.is_float());
                arg_regs.push(Reg::phys(*p));
            }
        }
        // The results: the call's own, then those `result` reads after it,
        // each with its number.
        let mut results: Vec<(u32, Value, Type)> = vec![];
        if let (Some(v), Some(t)) = (result, ret) {
            results.push((0, v, t));
            let f = &self.p.func;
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
            results.extend(extra.into_iter().map(|(n, x)| (n, x, self.ty(x))));
        }
        // The types of every result of the callee, read or not, when the
        // module defines it; else those read, taken to be all of them.
        let known = target.as_ref().ok().and_then(|sym| self.known.signatures.get(sym.as_str()));
        let types: Vec<Type> = match (known, ret) {
            (Some(extra), Some(t)) => std::iter::once(t).chain(extra.iter().copied()).collect(),
            _ => results.iter().map(|r| r.2).collect(),
        };
        // A callee whose results do not fit is refused when it is compiled.
        let read: Vec<Type> = results.iter().map(|r| r.2).collect();
        let regs = result_regs(&types).or_else(|| result_regs(&read)).expect("results refused before lowering");
        let results: Vec<(Value, Type, Reg)> = results
            .into_iter()
            .enumerate()
            .map(|(i, (n, v, t))| (v, t, Reg::phys(regs[if known.is_some() { n as usize } else { i }])))
            .collect();
        let rets: Vec<Reg> = results.iter().map(|r| r.2).collect();
        match target {
            Ok(sym) => self.e(Inst::CallSym { sym, args: arg_regs, rets }),
            Err(target) => self.e(Inst::CallReg { target, args: arg_regs, rets }),
        }
        // The integer of a structure with a float is not extended: alone, a
        // result is one of C.
        let extended = self.extended && results.len() == 1;
        for (v, t, r) in results {
            let d = self.reg(v);
            self.mov(t, d, r);
            if t != Type::I32 || !extended {
                self.normalize(d, t);
            }
        }
    }

    fn inst(&mut self, v: Value) {
        let f = &self.p.func;
        let t = f.ty(v);
        match ryvex_codegen::prepare::made(f, v) {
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
            // Only what is left of an empty statement: the others are refused.
            I::Asm(_) => {}
            // The exception leaves a0, and the selector a1 when it is read.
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
                self.mov_int(d, Reg::phys(A0));
                let selector = f.blocks.iter().flat_map(|b| &b.insts).find(|&&x| *f.inst(x) == I::Result(v, 1));
                if let Some(&x) = selector {
                    let (d, t) = (self.reg(x), self.ty(x));
                    self.mov_int(d, Reg::phys(A1));
                    self.normalize(d, t);
                }
            }
            I::TypeId(sym) => {
                let at = f.catch_types().iter().position(|t| t.as_deref() == Some(&sym)).expect("counted");
                let d = self.reg(v);
                self.e(Inst::LoadImm { dst: d, imm: at as u64 + 1 })
            }
            I::Iconst(x) => {
                let d = self.reg(v);
                self.e(Inst::LoadImm { dst: d, imm: repr(t.expect("typed"), x) as u64 })
            }
            I::Fconst(x) => {
                let double = t == Some(Type::F64);
                // The 32 bits of an `f32` sign-extended: fewer instructions.
                let bits = if double { x.to_bits() } else { (x as f32).to_bits() as i32 as u64 };
                let src = if bits == 0 {
                    zero()
                } else {
                    let tmp = self.tmp(Class::Int);
                    self.e(Inst::LoadImm { dst: tmp, imm: bits });
                    tmp
                };
                let d = self.reg(v);
                self.e(Inst::MovIF { double, dst: d, src })
            }
            I::Copy(a) => {
                let (d, a) = (self.reg(v), self.reg(a));
                self.mov(t.expect("typed"), d, a)
            }
            I::Bin(op, a, b, _) => self.bin(v, op, a, b),
            I::Fma(..) => unreachable!("the multiplication-additions are computed before (`ryvex_codegen::fma`)"),
            I::Unary(op, a) => {
                let t = t.expect("typed");
                let (d, ra) = (self.reg(v), self.reg(a));
                match op {
                    UnOp::Neg => {
                        let op = if t == Type::I32 { AluOp::Subu } else { AluOp::Dsubu };
                        self.alu(op, d, zero(), ra);
                        if t.bits() < 32 {
                            self.zext(d, d, t.bits());
                        }
                    }
                    UnOp::Not => match t {
                        Type::I8 => self.alu_imm(ImmOp::Xori, d, ra, 0xff),
                        Type::I16 => self.alu_imm(ImmOp::Xori, d, ra, 0xffff),
                        _ => self.alu(AluOp::Nor, d, ra, zero()),
                    },
                    UnOp::Clz => self.e(Inst::Clz { wide: t == Type::I64, dst: d, src: ra }),
                    UnOp::Bswap => self.e(Inst::Bswap { wide: t == Type::I64, dst: d, src: ra }),
                    UnOp::FNeg => self.e(Inst::FNeg { double: t == Type::F64, dst: d, src: ra }),
                    UnOp::FSqrt => self.e(Inst::FSqrt { double: t == Type::F64, dst: d, src: ra }),
                    _ => unreachable!("the roundings of floats are computed before (`ryvex_codegen::rounding`)"),
                }
            }
            I::Icmp(c, a, b) => self.icmp(v, c, a, b),
            I::Fcmp(c, a, b) => {
                let double = self.ty(a) == Type::F64;
                let (ra, rb) = (self.reg(a), self.reg(b));
                let d = self.reg(v);
                // All false for NaN, but "not equal": unordered or not equal.
                let (cond, x, y) = match c {
                    FCond::Eq => (FloatCond::Eq, ra, rb),
                    FCond::Ne => (FloatCond::Une, ra, rb),
                    FCond::Lt => (FloatCond::Lt, ra, rb),
                    FCond::Le => (FloatCond::Le, ra, rb),
                    FCond::Gt => (FloatCond::Lt, rb, ra),
                    FCond::Ge => (FloatCond::Le, rb, ra),
                };
                self.e(Inst::FCmp { cond, double, dst: d, a: x, b: y });
            }
            I::Cast(op, a) => self.cast(v, op, a),
            I::Select(c, a, b) => {
                let t = t.expect("typed");
                let (rc, ra, rb) = (self.reg(c), self.reg(a), self.reg(b));
                let d = self.reg(v);
                if t.is_float() {
                    self.e(Inst::FSelect { double: t == Type::F64, dst: d, cond: rc, a: ra, b: rb });
                } else {
                    // d = b ^ (cond != 0 ? a ^ b : 0)
                    let x = self.tmp(Class::Int);
                    self.alu(AluOp::Xor, x, ra, rb);
                    self.e(Inst::ZeroIfZero { dst: x, cond: rc });
                    self.alu(AluOp::Xor, d, rb, x);
                }
            }
            I::Load(a, off) => {
                let t = t.expect("typed");
                let aligned = self.aligned(v, a, off, t.bytes());
                let (base, d) = (self.reg(a), self.reg(v));
                let op = match t {
                    Type::Vector(_) | Type::Wide(_) => unreachable!("vectors are scalarized before"),
                    Type::I8 => LoadOp::Bu,
                    Type::I16 => LoadOp::Hu,
                    Type::I32 => LoadOp::W,
                    Type::F32 | Type::F64 => {
                        return self.e(Inst::FLoad { double: t == Type::F64, dst: d, base, off, aligned });
                    }
                    Type::I64 | Type::Ptr => LoadOp::D,
                };
                self.e(Inst::Load { op, dst: d, base, off, aligned })
            }
            I::Store(x, a, off) => {
                let tx = self.ty(x);
                let src = if tx.is_float() { self.reg(x) } else { self.reg_or_zero(x) };
                let aligned = self.aligned(v, a, off, tx.bytes());
                let base = self.reg(a);
                let op = match tx {
                    Type::Vector(_) | Type::Wide(_) => unreachable!("vectors are scalarized before"),
                    Type::I8 => StoreOp::B,
                    Type::I16 => StoreOp::H,
                    Type::I32 => StoreOp::W,
                    Type::F32 | Type::F64 => {
                        return self.e(Inst::FStore { double: tx == Type::F64, src, base, off, aligned });
                    }
                    Type::I64 | Type::Ptr => StoreOp::D,
                };
                self.e(Inst::Store { op, src, base, off, aligned })
            }
            I::Slot { size, align } => {
                self.slots.push((size, align));
                self.slot_values.push((self.slots.len() as u32 - 1, v));
                let d = self.reg(v);
                let slot = self.slots.len() as u32 - 1;
                self.e(Inst::LeaFrame { dst: d, at: FrameRef::Slot(slot) });
                self.e(Inst::ZeroSlot { slot, size })
            }
            I::Addr(sym) => {
                let d = self.reg(v);
                self.e(Inst::LeaSym { dst: d, sym })
            }
            I::Call(callee, args, _) => self.call(&args, t, Ok(callee), t.map(|_| v)),
            I::CallInd(p, args, _) => {
                let target = self.reg(p);
                self.call(&args, t, Err(target), t.map(|_| v))
            }
            I::CallAs(..) => unreachable!("refused before lowering"),
            I::Sys(op, args) => {
                let regs: Vec<Reg> = args.iter().map(|&a| self.reg(a)).collect();
                // The numbers of the n64 convention; `zeroed` are arguments
                // of the system call the request does not have.
                let (nr, dests, zeroed): (u64, &[u8], &[u8]) = match op {
                    SysOp::Write => (5001, &[A0, A1, A2], &[]),
                    // exit_group.
                    SysOp::Exit => (5205, &[A0], &[]),
                    SysOp::Read => (5000, &[A0, A1, A2], &[]),
                    // clock_gettime.
                    SysOp::Clock => (5222, &[A0, A1], &[]),
                    // nanosleep, without the time left.
                    SysOp::Sleep => (5034, &[A0], &[A1]),
                    // getrandom, without flags.
                    SysOp::Random => (5313, &[A0, A1], &[A2]),
                };
                for (&r, &p) in regs.iter().zip(dests) {
                    self.mov_int(Reg::phys(p), r);
                }
                for &p in zeroed {
                    self.e(Inst::LoadImm { dst: Reg::phys(p), imm: 0 });
                }
                self.e(Inst::LoadImm { dst: Reg::phys(V0), imm: nr });
                let mut sys_args: Vec<Reg> = dests.iter().chain(zeroed).map(|&p| Reg::phys(p)).collect();
                sys_args.push(Reg::phys(V0));
                self.e(Inst::Syscall { args: sys_args, rets: vec![Reg::phys(V0)] });
                match op {
                    SysOp::Exit => self.e(Inst::Trap),
                    _ => {
                        let d = self.reg(v);
                        self.mov_int(d, Reg::phys(V0))
                    }
                }
            }
        }
    }

    /// The constant of a value read as signed, if it fits a 16-bit immediate.
    fn signed_imm(&self, v: Value) -> Option<i32> {
        match self.p.func.inst(v) {
            I::Iconst(x) => Some(self.ty(v).sext(*x)).filter(|x| (-32768..32768).contains(x)).map(|x| x as i32),
            _ => None,
        }
    }

    /// An operand of a signed comparison: `i8` and `i16` sign-extended first.
    fn signed_operand(&mut self, v: Value) -> Reg {
        let t = self.ty(v);
        if t.bits() >= 32 {
            return self.reg_or_zero(v);
        }
        let s = self.tmp(Class::Int);
        match self.p.func.inst(v) {
            I::Iconst(0) => return zero(),
            I::Iconst(k) => self.e(Inst::LoadImm { dst: s, imm: t.sext(*k) as u64 }),
            _ => {
                let r = self.reg(v);
                self.sext(s, r, t.bits())
            }
        }
        s
    }

    fn icmp(&mut self, v: Value, c: ICond, a: Value, b: Value) {
        let d = self.reg(v);
        match c {
            ICond::Eq | ICond::Ne => {
                let ra = self.reg(a);
                let x = if self.konst(b) == Some(0) {
                    ra
                } else {
                    let x = self.tmp(Class::Int);
                    match self.logical_imm(b) {
                        Some(k) => self.alu_imm(ImmOp::Xori, x, ra, k),
                        None => {
                            let rb = self.reg(b);
                            self.alu(AluOp::Xor, x, ra, rb)
                        }
                    }
                    x
                };
                if c == ICond::Eq { self.alu_imm(ImmOp::Sltiu, d, x, 1) } else { self.alu(AluOp::Sltu, d, zero(), x) }
            }
            _ => {
                let signed = matches!(c, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
                // a < b, b < a, then the opposite for <= and >=.
                let swap = matches!(c, ICond::Sgt | ICond::Ule | ICond::Ugt | ICond::Sle);
                let invert = matches!(c, ICond::Sle | ICond::Sge | ICond::Ule | ICond::Uge);
                let ra = if signed { self.signed_operand(a) } else { self.reg_or_zero(a) };
                let k = if signed { self.signed_imm(b) } else { self.imm(b) };
                match (swap, k) {
                    (false, Some(k)) => {
                        self.alu_imm(if signed { ImmOp::Slti } else { ImmOp::Sltiu }, d, ra, k);
                    }
                    _ => {
                        let rb = if signed { self.signed_operand(b) } else { self.reg_or_zero(b) };
                        let (x, y) = if swap { (rb, ra) } else { (ra, rb) };
                        self.alu(if signed { AluOp::Slt } else { AluOp::Sltu }, d, x, y);
                    }
                }
                if invert {
                    self.alu_imm(ImmOp::Xori, d, d, 1);
                }
            }
        }
    }

    /// A mask of the bits in a row of a value, or of its low bits, in one
    /// instruction and without its constant; whether `v` is one.
    fn mask(&mut self, v: Value) -> bool {
        let f = &self.p.func;
        let (value, low, bits) = match self.fields.get(&v) {
            Some(x) => (x.value, x.low, x.bits),
            _ => match fields::kept(f, v) {
                Some((a, bits)) if bits > 16 => (a, 0, bits),
                _ => match fields::cleared(f, v) {
                    Some((a, bits)) => {
                        let (dst, src) = (self.reg(v), self.reg(a));
                        self.e(Inst::Clear { dst, src, bits });
                        return true;
                    }
                    None => return false,
                },
            },
        };
        let (dst, src) = (self.reg(v), self.reg(value));
        self.e(Inst::Field { dst, src, low, bits });
        true
    }

    fn bin(&mut self, v: Value, op: BinOp, a: Value, b: Value) {
        if self.mask(v) {
            return;
        }
        let t = self.ty(v);
        let bits = t.bits();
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
            return self.e(Inst::FAlu { op: fop, double: t == Type::F64, dst: d, a: ra, b: rb });
        }
        let word = t == Type::I32;
        let narrow = bits < 32;
        match op {
            BinOp::Add | BinOp::Sub => {
                let k = self.konst(b).map(|k| if op == BinOp::Sub { k.wrapping_neg() } else { k });
                match k.filter(|k| (-32768..32768).contains(k)) {
                    Some(k) => self.alu_imm(if word { ImmOp::Addiu } else { ImmOp::Daddiu }, d, ra, k as i32),
                    None => {
                        let rb = self.reg(b);
                        let alu = match (op, word) {
                            (BinOp::Add, false) => AluOp::Daddu,
                            (BinOp::Add, true) => AluOp::Addu,
                            (_, false) => AluOp::Dsubu,
                            (_, true) => AluOp::Subu,
                        };
                        self.alu(alu, d, ra, rb)
                    }
                }
                if narrow {
                    self.zext(d, d, bits);
                }
            }
            BinOp::And | BinOp::Or | BinOp::Xor => {
                let (alu, imm) = match op {
                    BinOp::And => (AluOp::And, ImmOp::Andi),
                    BinOp::Or => (AluOp::Or, ImmOp::Ori),
                    _ => (AluOp::Xor, ImmOp::Xori),
                };
                match self.logical_imm(b) {
                    Some(k) => self.alu_imm(imm, d, ra, k),
                    None => {
                        let rb = self.reg(b);
                        self.alu(alu, d, ra, rb)
                    }
                }
            }
            BinOp::UMulH | BinOp::SMulH => {
                let rb = self.reg(b);
                self.alu(if op == BinOp::SMulH { AluOp::Dmulh } else { AluOp::Dmulhu }, d, ra, rb)
            }
            BinOp::Mul => {
                let rb = self.reg(b);
                self.alu(if word { AluOp::Mul } else { AluOp::Dmul }, d, ra, rb);
                if narrow {
                    self.zext(d, d, bits);
                }
            }
            BinOp::Shl | BinOp::LShr | BinOp::AShr => {
                let count = self.konst(b).map(|k| (k as u64 % bits as u64) as i32);
                // An `i8` or `i16` to shift right arithmetically: its sign first.
                let src = if op == BinOp::AShr && narrow {
                    let s = self.tmp(Class::Int);
                    self.sext(s, ra, bits);
                    s
                } else {
                    ra
                };
                match count {
                    Some(k) => {
                        let imm = match (op, word) {
                            (BinOp::Shl, false) => ImmOp::Dsll,
                            (BinOp::Shl, true) => ImmOp::Sll,
                            (BinOp::LShr, false) => ImmOp::Dsrl,
                            (BinOp::LShr, true) => ImmOp::Srl,
                            (_, false) => ImmOp::Dsra,
                            (_, true) => ImmOp::Sra,
                        };
                        self.alu_imm(imm, d, src, k)
                    }
                    None => {
                        let mut rb = self.reg(b);
                        if narrow {
                            let m = self.tmp(Class::Int);
                            self.alu_imm(ImmOp::Andi, m, rb, bits as i32 - 1);
                            rb = m;
                        }
                        let alu = match (op, word) {
                            (BinOp::Shl, false) => AluOp::Dsllv,
                            (BinOp::Shl, true) => AluOp::Sllv,
                            (BinOp::LShr, false) => AluOp::Dsrlv,
                            (BinOp::LShr, true) => AluOp::Srlv,
                            (_, false) => AluOp::Dsrav,
                            (_, true) => AluOp::Srav,
                        };
                        self.alu(alu, d, src, rb)
                    }
                }
                if narrow && op != BinOp::LShr {
                    self.zext(d, d, bits);
                }
            }
            BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem => {
                if let Some(c) = self.konst(b)
                    && self.div_const(op, t, d, ra, c as u64)
                {
                    return;
                }
                let signed = matches!(op, BinOp::SDiv | BinOp::SRem);
                let div = match op {
                    BinOp::SDiv => DivOp::Div,
                    BinOp::UDiv => DivOp::Divu,
                    BinOp::SRem => DivOp::Mod,
                    _ => DivOp::Modu,
                };
                let (mut xa, mut xb) = (ra, self.reg(b));
                if signed && narrow {
                    let (ta, tb) = (self.tmp(Class::Int), self.tmp(Class::Int));
                    self.sext(ta, xa, bits);
                    self.sext(tb, xb, bits);
                    (xa, xb) = (ta, tb);
                }
                let check = ryvex_codegen::cpu::checks_divisions();
                let min = (signed && check).then(|| i64::MIN >> (64 - bits));
                self.e(Inst::Div { op: div, word, dst: d, a: xa, b: xb, min, check });
                if signed && narrow {
                    self.zext(d, d, bits);
                }
            }
            _ => unreachable!("float operations are handled above"),
        }
    }

    /// A division or a remainder of `ra` by the constant `c`, into `d`,
    /// by a multiplication and shifts (see [`divconst`]): `i8` and `i16` as
    /// divisions of 32 bits. `false`: the divisor is 0, or -1 for a signed
    /// division, which stay divisions.
    fn div_const(&mut self, op: BinOp, t: Type, d: Reg, ra: Reg, c: u64) -> bool {
        let signed = matches!(op, BinOp::SDiv | BinOp::SRem);
        let rem = matches!(op, BinOp::SRem | BinOp::URem);
        let bits = t.bits();
        let width = if bits == 64 { 64 } else { 32 };
        let c = if signed { t.sext(c) as u64 } else { c & t.mask() };
        if divconst::plan(c, width, signed).is_none() {
            return false;
        }
        // An `i32` is kept sign-extended, the smaller types zero-extended:
        // both are numbers of 32 bits sign-extended, once a signed `i8` or
        // `i16` has its sign.
        let x = if signed && bits < 32 {
            let s = self.tmp(Class::Int);
            self.sext(s, ra, bits);
            s
        } else {
            ra
        };
        let r = divconst::emit(&mut Div { l: self, word: width == 32 }, x, c, width, signed, rem).expect("a plan");
        if bits < 32 {
            self.zext(d, r, bits)
        } else {
            self.mov_int(d, r)
        }
        true
    }

    fn cast(&mut self, v: Value, op: CastOp, a: Value) {
        let (from, to) = (self.ty(a), self.ty(v));
        let ra = self.reg(a);
        let d = self.reg(v);
        match op {
            CastOp::Zext => {
                // One that is not negative has zeros above.
                if from == Type::I32 && to.bits() == 64 && !ryvex_codegen::bits::not_negative(&self.p.func, a) {
                    self.zext(d, ra, 32)
                } else {
                    self.mov_int(d, ra)
                }
            }
            // Its register is sign-extended.
            CastOp::Sext if from == Type::I32 => self.mov_int(d, ra),
            CastOp::Sext => {
                self.sext(d, ra, from.bits());
                if to.bits() < 32 {
                    self.zext(d, d, to.bits())
                }
            }
            CastOp::Trunc if ryvex_codegen::bits::fits(&self.p.func, a, to.bits().min(31)) => self.mov_int(d, ra),
            CastOp::Trunc => match to {
                Type::I32 => self.sext(d, ra, 32),
                _ => self.zext(d, ra, to.bits()),
            },
            CastOp::Bitcast => match (from.is_float(), to.is_float()) {
                (false, true) => self.e(Inst::MovIF { double: to == Type::F64, dst: d, src: ra }),
                (true, false) => self.e(Inst::MovFI { double: from == Type::F64, dst: d, src: ra }),
                _ => self.mov(to, d, ra),
            },
            CastOp::SIToF | CastOp::UIToF => {
                // The value on 64 bits first: `i32` is sign-extended and the
                // smaller types zero-extended already.
                let signed = op == CastOp::SIToF;
                let src = match (from.bits(), signed) {
                    (64, _) | (32, true) | (8 | 16, false) => ra,
                    (32, false) => {
                        let z = self.tmp(Class::Int);
                        self.zext(z, ra, 32);
                        z
                    }
                    (b, _) => {
                        let s = self.tmp(Class::Int);
                        self.sext(s, ra, b);
                        s
                    }
                };
                let unsigned = !signed && from.bits() == 64;
                self.e(Inst::CvtIF { double: to == Type::F64, unsigned, dst: d, src })
            }
            CastOp::FToSI | CastOp::FToUI => self.e(Inst::FToI {
                double: from == Type::F64,
                signed: op == CastOp::FToSI,
                bits: to.bits(),
                dst: d,
                src: ra,
            }),
            CastOp::FExt => self.e(Inst::CvtFF { to_double: true, dst: d, src: ra }),
            CastOp::FTrunc => self.e(Inst::CvtFF { to_double: false, dst: d, src: ra }),
        }
    }

    /// The registers and condition of a branch on `a cond b`.
    fn branch_cond(&mut self, c: ICond, a: Value, b: Value) -> (Cond, Reg, Reg) {
        let (ra, rb) = if matches!(c, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge) {
            (self.signed_operand(a), self.signed_operand(b))
        } else {
            (self.reg_or_zero(a), self.reg_or_zero(b))
        };
        match c {
            ICond::Eq => (Cond::Eq, ra, rb),
            ICond::Ne => (Cond::Ne, ra, rb),
            ICond::Slt => (Cond::Lt, ra, rb),
            ICond::Sge => (Cond::Ge, ra, rb),
            ICond::Sgt => (Cond::Lt, rb, ra),
            ICond::Sle => (Cond::Ge, rb, ra),
            ICond::Ult => (Cond::Ltu, ra, rb),
            ICond::Uge => (Cond::Geu, ra, rb),
            ICond::Ugt => (Cond::Ltu, rb, ra),
            ICond::Ule => (Cond::Geu, rb, ra),
        }
    }

    /// The copies of the phis of `to` on the edge from `b`, which are
    /// parallel: every source is read before any phi is written.
    fn phi_copies(&mut self, b: Block, to: Block) {
        let moves = self.p.phi_moves(b, to);
        let temps: Vec<(Reg, Value, Type)> = moves
            .iter()
            .map(|&(phi, src)| {
                let t = self.ty(phi);
                let tmp = self.tmp(class(t));
                let s = self.reg(src);
                self.mov(t, tmp, s);
                (tmp, phi, t)
            })
            .collect();
        for (tmp, phi, t) in temps {
            let d = self.reg(phi);
            self.mov(t, d, tmp);
        }
    }

    /// A jump to the block of `table` of the value `r` of type `t`, or to
    /// `default`: the distance of the value from the start of the table, as
    /// an integer without a sign, is below the length of the table for the
    /// values in it only.
    fn jump_table(&mut self, t: Type, r: Reg, table: &Table, default: Block) {
        // Of 32 bits for an `i32`, whose register is sign-extended.
        let (sub, add) = if t == Type::I32 { (AluOp::Subu, ImmOp::Addiu) } else { (AluOp::Dsubu, ImmOp::Daddiu) };
        let index = if table.low == 0 {
            r
        } else {
            let (low, index) = (repr(t, table.low), self.tmp(Class::Int));
            if (-0x7fff..0x8000).contains(&low) {
                self.alu_imm(add, index, r, -low as i32);
            } else {
                let tmp = self.tmp(Class::Int);
                self.e(Inst::LoadImm { dst: tmp, imm: low as u64 });
                self.alu(sub, index, r, tmp);
            }
            index
        };
        let below = self.tmp(Class::Int);
        match i32::try_from(table.blocks.len()) {
            Ok(len) if ImmOp::Sltiu.range().contains(&len) => self.alu_imm(ImmOp::Sltiu, below, index, len),
            _ => {
                self.e(Inst::LoadImm { dst: below, imm: table.blocks.len() as u64 });
                self.alu(AluOp::Sltu, below, index, below);
            }
        }
        let target = self.block_index(default);
        self.e(Inst::Branch { cond: Cond::Eq, a: below, b: zero(), target });
        let targets: std::sync::Arc<[usize]> = table.blocks.iter().map(|&b| self.block_index(b)).collect();
        let number = self.tables;
        self.tables += 1;
        let (base, from) = match self.table_base {
            Some(base) => (base, SHARED_BASE),
            None => {
                let dst = self.tmp(Class::Int);
                self.e(Inst::TableBase { dst, number });
                (dst, number)
            }
        };
        self.e(Inst::TableJump { index, base, from, table: number, targets });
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
                let regs = result_regs(&types).expect("results refused before lowering");
                let mut rets = vec![];
                for ((x, t), r) in values.into_iter().zip(types.clone()).zip(regs) {
                    let src = self.reg(x);
                    self.mov(t, Reg::phys(r), src);
                    rets.push(Reg::phys(r));
                }
                self.e(Inst::Ret { rets })
            }
            Term::Jump(to) => {
                self.phi_copies(b, to);
                let target = self.block_index(to);
                self.e(Inst::Jump { target })
            }
            Term::Br(c, then, other) => {
                // The copies of an edge back to the head of a loop, before
                // the branch (see `prepare::latch_copies`).
                if let Some(to) = self.p.latch[b.index()] {
                    self.phi_copies(b, to);
                    self.code.early.push(self.p.copied(b, to, &[&self.vregs]));
                }
                let (cond, x, y) = if self.fused[c.index()] {
                    let I::Icmp(cond, a, b) = f.inst(c).clone() else { unreachable!() };
                    self.branch_cond(cond, a, b)
                } else {
                    (Cond::Ne, self.reg(c), zero())
                };
                let (ti, ei) = (self.block_index(then), self.block_index(other));
                if next == Some(then) {
                    self.e(Inst::Branch { cond: cond.invert(), a: x, b: y, target: ei });
                    self.e(Inst::Jump { target: ti })
                } else {
                    self.e(Inst::Branch { cond, a: x, b: y, target: ti });
                    self.e(Inst::Jump { target: ei })
                }
            }
            Term::Switch(x, cases, default) => {
                let t = self.ty(x);
                let r = self.reg(x);
                if let Some(table) = self.p.table(&cases, default) {
                    return self.jump_table(t, r, &table, default);
                }
                for (k, to) in cases {
                    // A case with bits above the type never matches a value.
                    if k & !t.mask() != 0 {
                        continue;
                    }
                    let k = repr(t, k);
                    let rk = if k == 0 {
                        zero()
                    } else {
                        let tmp = self.tmp(Class::Int);
                        self.e(Inst::LoadImm { dst: tmp, imm: k as u64 });
                        tmp
                    };
                    let target = self.block_index(to);
                    self.e(Inst::Branch { cond: Cond::Eq, a: r, b: rk, target });
                }
                let target = self.block_index(default);
                self.e(Inst::Jump { target })
            }
            Term::Trap => self.e(Inst::Trap),
            // The call is the last of the block, its results are copied.
            Term::Invoke(to, landing) => {
                let block = self.block_index(landing);
                self.e(Inst::UnwindTo { block });
                let target = self.block_index(to);
                self.e(Inst::Jump { target })
            }
            // `_Unwind_Resume` does not return.
            Term::Resume(v) => {
                let r = self.reg(v);
                let a0 = Reg::phys(A0);
                self.mov_int(a0, r);
                self.e(Inst::CallSym { sym: "_Unwind_Resume".into(), args: vec![a0], rets: vec![] });
                self.e(Inst::Trap)
            }
        }
    }
}

/// The operations of a division by a constant (see [`divconst::emit`]):
/// with `word`, on numbers of 32 bits kept sign-extended, as an `i32` is
/// and as the instructions of 32 bits want them.
struct Div<'a, 'b> {
    l: &'a mut Lower<'b>,
    word: bool,
}

impl Div<'_, '_> {
    fn out(&mut self) -> Reg {
        self.l.tmp(Class::Int)
    }
}

impl divconst::Emitter for Div<'_, '_> {
    type Reg = Reg;

    fn constant(&mut self, c: u64) -> Reg {
        if c == 0 {
            return zero();
        }
        let dst = self.out();
        let imm = if self.word { c as u32 as i32 as u64 } else { c };
        self.l.e(Inst::LoadImm { dst, imm });
        dst
    }

    fn op(&mut self, op: Op, a: Reg, b: Reg) -> Reg {
        let dst = self.out();
        let alu = match (op, self.word) {
            (Op::Add, false) => AluOp::Daddu,
            (Op::Add, true) => AluOp::Addu,
            (Op::Sub, false) => AluOp::Dsubu,
            (Op::Sub, true) => AluOp::Subu,
            (Op::Mul, false) => AluOp::Dmul,
            (Op::Mul, true) => AluOp::Mul,
            (Op::And, _) => AluOp::And,
        };
        self.l.alu(alu, dst, a, b);
        dst
    }

    fn shift_right(&mut self, arith: bool, a: Reg, k: u32) -> Reg {
        let dst = self.out();
        let op = match (arith, self.word) {
            (false, false) => ImmOp::Dsrl,
            (false, true) => ImmOp::Srl,
            (true, false) => ImmOp::Dsra,
            (true, true) => ImmOp::Sra,
        };
        self.l.alu_imm(op, dst, a, k as i32);
        dst
    }

    fn mul_high(&mut self, signed: bool, a: Reg, b: Reg, k: u32) -> Reg {
        let h = self.out();
        let op = match (signed, self.word) {
            (false, false) => AluOp::Dmulhu,
            (false, true) => AluOp::Mulhu,
            (true, false) => AluOp::Dmulh,
            (true, true) => AluOp::Mulh,
        };
        self.l.alu(op, h, a, b);
        if k == 0 { h } else { self.shift_right(signed, h, k) }
    }
}
