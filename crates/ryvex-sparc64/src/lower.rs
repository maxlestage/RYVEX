//! Instruction selection: from the IR to SPARC instructions on virtual
//! registers.
//!
//! How integers live in 64-bit registers:
//!
//! - `i8` and `i16` are zero-extended: operations that could set the upper
//!   bits (add, sub, mul, shl, neg, not, signed division) clear them after;
//! - `i32` is sign-extended, as the convention passes an `int`: the
//!   arithmetic is on 64 bits, and its result is extended again. Signed and
//!   unsigned comparisons on 64 bits then order `i32` values as on 32 bits,
//!   and only `zext` to 64 bits clears the upper half. Constants of type
//!   `i32` are written sign-extended for the same reason;
//! - `i64` and `ptr` fill the register.
//!
//! The convention wants an argument or a result of fewer than 64 bits
//! extended by who makes it, as its C type says: the forms above are those
//! of `int`, `unsigned char` and `unsigned short`. What comes in (a
//! parameter, the result of a call) is brought to its form again.
//!
//! An `f32` is in the first half of its register, as a single; a copy
//! moves the 64 bits whatever the format.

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
    /// The most doublewords of parameters a call of the function has: each
    /// argument has one in the frame of the caller, those in registers too.
    pub outgoing: u32,
    /// What the function asks that the convention has no place for.
    pub refused: Option<String>,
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
    refused: Option<String>,
    /// Comparisons folded into the branch that reads them.
    fused: Vec<bool>,
    /// The masks that make the shift before them too.
    fields: HashMap<Value, Field>,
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

/// The bits a constant of type `t` has in a register.
pub fn repr(t: Type, x: u64) -> i64 {
    if t == Type::I32 { x as u32 as i32 as i64 } else { x as i64 }
}

/// Where the arguments of a call go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgLoc {
    /// A register: for an integer, the number of its register among the
    /// six; for a float, the register.
    Int(u8),
    Float(u8),
    /// A float register through the doubleword of the argument (see
    /// [`Inst::HomeArgs`]).
    LateFloat,
    /// The doubleword of the argument in the frame of the caller.
    Stack,
}

/// The convention for a function whose parameters are all known: each
/// argument has a doubleword of the parameters, in order. An integer among
/// the first 6 goes in `%o0` to `%o5` instead, a float among the first 16
/// in the float register of its position: `%d(2n)` for a double, `%f(2n +
/// 1)` for a single. The position of an argument is its index.
pub fn classify(types: &[Type]) -> Vec<ArgLoc> {
    types
        .iter()
        .enumerate()
        .map(|(i, t)| match (t.is_float(), i as u32) {
            (false, i) if i < INT_ARGS.len() as u32 => ArgLoc::Int(i as u8),
            (true, i) if i < LATE_FLOAT_ARG => ArgLoc::Float(D0 + i as u8),
            (true, i) if i < FLOAT_ARG_SLOTS => ArgLoc::LateFloat,
            _ => ArgLoc::Stack,
        })
        .collect()
}

/// The registers of the results of a call, as the caller reads them or,
/// with `callee`, as the function that returns writes them: each in the
/// register of its position, an integer from `%o0` (`%i0`), a float from
/// `%d0`. `None` when one is beyond [`INT_RESULTS`] or [`FLOAT_RESULTS`].
pub fn result_regs(types: &[Type], callee: bool) -> Option<Vec<u8>> {
    types
        .iter()
        .enumerate()
        .map(|(i, t)| {
            if t.is_float() {
                (i < FLOAT_RESULTS).then(|| D0 + i as u8)
            } else {
                (i < INT_RESULTS).then(|| if callee { I0 } else { O0 } + i as u8)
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
        refused: None,
        fused: vec![false; f.insts.len()],
        fields: HashMap::new(),
        tables: 0,
        table_base: None,
    };
    // A truncation stored: the store takes the wider register.
    for x in ryvex_codegen::unaligned::stored_truncations(f, &p.uses, 64) {
        l.fused[x.index()] = true;
    }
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
        l.fields.extend(fields::shifted(f, &data.insts, &p.uses, &mut l.fused, |x| x.bits > 12));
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
    Lowered {
        code: l.code,
        slots: l.slots,
        slot_values: l.slot_values,
        outgoing: l.outgoing,
        refused: l.refused,
        values: l.vregs,
    }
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

    /// Whether the `bytes` bytes at `a + off` that the access `v` reads or
    /// writes are aligned on their size: unless it only hints its
    /// alignment ([`ryvex_ir::Function::trusted_aligned`]), or in a slot of
    /// the frame or a data object of the module where it is.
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

    /// The registers of results of the types given; when one is beyond
    /// those of the convention, the function is refused.
    fn results(&mut self, types: &[Type], callee: bool) -> Vec<u8> {
        result_regs(types, callee).unwrap_or_else(|| {
            self.refused = Some(format!(
                "results beyond the registers of the convention: an integer after the first {INT_RESULTS}, or a float after the first {FLOAT_RESULTS}"
            ));
            types.iter().map(|t| if t.is_float() { D0 } else { O0 }).collect()
        })
    }

    fn alu(&mut self, op: AluOp, dst: Reg, a: Reg, b: Reg) {
        self.e(Inst::Alu { op, dst, a, b })
    }

    fn alu_imm(&mut self, op: AluOp, dst: Reg, src: Reg, imm: i32) {
        self.e(Inst::AluImm { op, dst, src, imm })
    }

    /// `a op b`, the second operand as an immediate when it is a constant
    /// the operation takes.
    fn alu_value(&mut self, op: AluOp, dst: Reg, a: Reg, b: Value) {
        match self.konst(b).filter(|k| op.immediates().contains(k)) {
            Some(k) => self.alu_imm(op, dst, a, k as i32),
            None => {
                let rb = self.reg(b);
                self.alu(op, dst, a, rb)
            }
        }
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
        if t.is_float() { self.e(Inst::FMov { dst, src }) } else { self.e(Inst::Mov { dst, src }) }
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
        let locs = classify(&f.params);
        let params: Vec<(Value, u32)> = f
            .block(f.entry())
            .insts
            .iter()
            .filter_map(|&v| match f.inst(v) {
                I::Param(i) => Some((v, *i)),
                _ => None,
            })
            .collect();
        // The floats of the registers kept for values in memory, before
        // anything is reloaded into those.
        let late: Vec<(u32, Width)> = params
            .iter()
            .filter(|&&(_, i)| locs[i as usize] == ArgLoc::LateFloat)
            .map(|&(v, i)| (i, Lower::width(self.ty(v))))
            .collect();
        if !late.is_empty() {
            self.e(Inst::HomeArgs { floats: late });
        }
        // Every parameter leaves its register before anything else runs.
        for (v, i) in params {
            let t = self.ty(v);
            let d = self.reg(v);
            match locs[i as usize] {
                ArgLoc::Int(n) => self.mov_int(d, Reg::phys(I0 + n)),
                ArgLoc::Float(r) if t == Type::F32 => self.e(Inst::SingleFromArg { dst: d, src: Reg::phys(r) }),
                ArgLoc::Float(r) => self.e(Inst::FMov { dst: d, src: Reg::phys(r) }),
                ArgLoc::LateFloat | ArgLoc::Stack => {
                    self.e(Inst::LoadFrame { w: Lower::width(t), dst: d, at: FrameRef::InArg(i) })
                }
            }
            self.normalize(d, t);
        }
    }

    fn call(&mut self, args: &[Value], ret: Option<Type>, target: Result<String, Reg>, result: Option<Value>) {
        let types: Vec<Type> = args.iter().map(|&a| self.ty(a)).collect();
        let locs = classify(&types);
        self.outgoing = self.outgoing.max(args.len() as u32);
        let mut arg_regs = vec![];
        let mut late = vec![];
        // The arguments that go through their doublewords first: they may
        // need registers of their own.
        for (i, (&a, loc)) in args.iter().zip(&locs).enumerate() {
            if matches!(loc, ArgLoc::Stack | ArgLoc::LateFloat) {
                let w = Lower::width(self.ty(a));
                let r = self.reg(a);
                self.e(Inst::StoreArg { w, src: r, at: i as u32 });
                if *loc == ArgLoc::LateFloat {
                    late.push((i as u32, w));
                }
            }
        }
        for (&a, loc) in args.iter().zip(&locs) {
            let (t, r) = (self.ty(a), self.reg(a));
            let p = match *loc {
                ArgLoc::Int(n) => {
                    let p = Reg::phys(INT_ARGS[n as usize]);
                    self.mov_int(p, r);
                    p
                }
                ArgLoc::Float(p) => {
                    let p = Reg::phys(p);
                    if t == Type::F32 {
                        self.e(Inst::SingleToArg { dst: p, src: r })
                    } else {
                        self.e(Inst::FMov { dst: p, src: r })
                    }
                    p
                }
                ArgLoc::LateFloat | ArgLoc::Stack => continue,
            };
            arg_regs.push(p);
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
        let regs = self.results(&types, false);
        let results: Vec<(Value, Type, Reg)> = results
            .into_iter()
            .enumerate()
            .map(|(i, (n, v, t))| (v, t, Reg::phys(regs[if known.is_some() { n as usize } else { i }])))
            .collect();
        let rets: Vec<Reg> = results.iter().map(|r| r.2).collect();
        match target {
            Ok(sym) => self.e(Inst::CallSym { sym, args: arg_regs, rets, late }),
            Err(target) => self.e(Inst::CallReg { target, args: arg_regs, rets, late }),
        }
        for (v, t, r) in results {
            let d = self.reg(v);
            self.mov(t, d, r);
            self.normalize(d, t);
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
            // The exception comes in %i0, and the selector in %i1 when it is
            // read.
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
            // The doubleword past the registers: the room the caller leaves
            // for them is below.
            I::StackArgs(_) => {
                let d = self.reg(v);
                self.e(Inst::ArgAddr { dst: d, at: INT_ARGS.len() as u32 })
            }
            I::StackRestore(level) => {
                let r = self.reg(level);
                self.e(Inst::WriteSp { src: r })
            }
            I::LandingPad { .. } => {
                self.e(Inst::Landing);
                let d = self.reg(v);
                self.mov_int(d, Reg::phys(I0));
                let selector = f.blocks.iter().flat_map(|b| &b.insts).find(|&&x| *f.inst(x) == I::Result(v, 1));
                if let Some(&x) = selector {
                    let (d, t) = (self.reg(x), self.ty(x));
                    self.mov_int(d, Reg::phys(I1));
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
                let bits = if double { x.to_bits() } else { (x as f32).to_bits() as u64 };
                let tmp = self.tmp(Class::Int);
                self.e(Inst::LoadImm { dst: tmp, imm: bits });
                let d = self.reg(v);
                self.e(Inst::MovIF { double, dst: d, src: tmp })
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
                        self.e(Inst::Neg { dst: d, src: ra });
                        self.normalize(d, t)
                    }
                    UnOp::Not => {
                        self.e(Inst::Not { dst: d, src: ra });
                        if t.bits() < 32 {
                            self.normalize(d, t)
                        }
                    }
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
                let cond = match c {
                    FCond::Eq => FloatCond::Eq,
                    FCond::Ne => FloatCond::Ne,
                    FCond::Lt => FloatCond::Lt,
                    FCond::Le => FloatCond::Le,
                    FCond::Gt => FloatCond::Gt,
                    FCond::Ge => FloatCond::Ge,
                };
                self.e(Inst::FCmp { cond, double, dst: d, a: ra, b: rb });
            }
            I::Cast(op, a) => self.cast(v, op, a),
            I::Select(c, a, b) => {
                let t = t.expect("typed");
                let (rc, ra, rb) = (self.reg(c), self.reg(a), self.reg(b));
                let d = self.reg(v);
                if t.is_float() {
                    self.e(Inst::FSelect { dst: d, cond: rc, a: ra, b: rb });
                } else {
                    // d = b ^ (cond != 0 ? a ^ b : 0), each instruction
                    // reading two values at most.
                    let x = self.tmp(Class::Int);
                    self.alu(AluOp::Xor, x, ra, rb);
                    self.e(Inst::ZeroIfZero { dst: x, cond: rc });
                    self.alu(AluOp::Xor, d, rb, x);
                }
            }
            I::Load(a, off) => {
                let t = t.expect("typed");
                let (base, d) = (self.reg(a), self.reg(v));
                let op = match t {
                    Type::Vector(_) | Type::Wide(_) => unreachable!("vectors are scalarized before"),
                    Type::I8 => LDUB,
                    Type::I16 => LDUH,
                    Type::I32 => LDSW,
                    Type::F32 => LDF,
                    Type::F64 => LDDF,
                    Type::I64 | Type::Ptr => LDX,
                };
                let aligned = self.aligned(v, a, off, op.bytes());
                self.e(Inst::Load { op, dst: d, base, off, aligned })
            }
            I::Store(x, a, off) => {
                let tx = self.ty(x);
                let stored = ryvex_codegen::unaligned::stored(&self.p.func, x, &self.fused);
                let (src, base) = (self.reg(stored), self.reg(a));
                let op = match tx {
                    Type::Vector(_) | Type::Wide(_) => unreachable!("vectors are scalarized before"),
                    Type::I8 => STB,
                    Type::I16 => STH,
                    Type::I32 => STW,
                    Type::F32 => STF,
                    Type::F64 => STDF,
                    Type::I64 | Type::Ptr => STX,
                };
                let aligned = self.aligned(v, a, off, op.bytes());
                self.e(Inst::Store { op, src, base, off, aligned })
            }
            I::Slot { size, align } => {
                self.slots.push((size, align));
                self.slot_values.push((self.slots.len() as u32 - 1, v));
                let d = self.reg(v);
                let slot = self.slots.len() as u32 - 1;
                self.e(Inst::Slot { dst: d, slot })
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
                // Linux: the arguments from `%o0`, the result in `%o0`,
                // made negative for an error; `zeroed` are arguments of the
                // system call the request does not have.
                let (nr, dests, zeroed): (u32, &[u8], &[u8]) = match op {
                    SysOp::Write => (SYS_WRITE, &[O0, O1, O2], &[]),
                    SysOp::Exit => (SYS_EXIT_GROUP, &[O0], &[]),
                    SysOp::Read => (SYS_READ, &[O0, O1, O2], &[]),
                    SysOp::Clock => (SYS_CLOCK_GETTIME, &[O0, O1], &[]),
                    // Without the time left.
                    SysOp::Sleep => (SYS_NANOSLEEP, &[O0], &[O1]),
                    // Without flags.
                    SysOp::Random => (SYS_GETRANDOM, &[O0, O1], &[O2]),
                };
                for (&r, &p) in regs.iter().zip(dests) {
                    self.mov_int(Reg::phys(p), r);
                }
                for &p in zeroed {
                    self.e(Inst::LoadImm { dst: Reg::phys(p), imm: 0 });
                }
                let sys_args: Vec<Reg> = dests.iter().chain(zeroed).map(|&p| Reg::phys(p)).collect();
                self.e(Inst::Syscall { nr, args: sys_args, rets: vec![Reg::phys(O0)] });
                match op {
                    SysOp::Exit => self.e(Inst::Trap),
                    _ => {
                        let d = self.reg(v);
                        self.mov_int(d, Reg::phys(O0))
                    }
                }
            }
        }
    }

    /// An operand of a signed comparison: `i8` and `i16` sign-extended first.
    fn signed_operand(&mut self, v: Value) -> Reg {
        let t = self.ty(v);
        if t.bits() >= 32 {
            return self.reg(v);
        }
        let s = self.tmp(Class::Int);
        match self.p.func.inst(v) {
            I::Iconst(k) => self.e(Inst::LoadImm { dst: s, imm: t.sext(*k) as u64 }),
            _ => {
                let r = self.reg(v);
                self.sext(s, r, t.bits())
            }
        }
        s
    }

    /// The operands and the condition of the comparison `a c b`: those of a
    /// signed one as signed numbers, the second as an immediate when the
    /// comparison takes it.
    fn compare(&mut self, c: ICond, a: Value, b: Value) -> (Cond, Reg, Rhs) {
        let cond = match c {
            ICond::Eq => Cond::Eq,
            ICond::Ne => Cond::Ne,
            ICond::Slt => Cond::Lt,
            ICond::Sge => Cond::Ge,
            ICond::Sgt => Cond::Gt,
            ICond::Sle => Cond::Le,
            ICond::Ult => Cond::Ltu,
            ICond::Uge => Cond::Geu,
            ICond::Ugt => Cond::Gtu,
            ICond::Ule => Cond::Leu,
        };
        let signed = matches!(c, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
        let ra = if signed { self.signed_operand(a) } else { self.reg(a) };
        let k = match self.p.func.inst(b) {
            I::Iconst(x) if signed => Some(self.ty(b).sext(*x)),
            _ => self.konst(b),
        };
        let rhs = match k.filter(|k| cond.immediates().contains(k)) {
            Some(k) => Rhs::Imm(k as i32),
            None if signed => Rhs::Reg(self.signed_operand(b)),
            None => Rhs::Reg(self.reg(b)),
        };
        (cond, ra, rhs)
    }

    fn icmp(&mut self, v: Value, c: ICond, a: Value, b: Value) {
        let d = self.reg(v);
        let (cond, a, b) = self.compare(c, a, b);
        self.e(Inst::SetCond { cond, dst: d, a, b })
    }

    /// A mask of bits in a row, too many for the constant of an instruction:
    /// two shifts; whether `v` is one.
    fn mask(&mut self, v: Value) -> bool {
        let (value, low, bits) = match (self.fields.get(&v), fields::kept(&self.p.func, v)) {
            (Some(x), _) => (x.value, x.low, x.bits),
            (_, Some((a, bits))) if bits > 12 => (a, 0, bits),
            _ => return false,
        };
        let (dst, src) = (self.reg(v), self.reg(value));
        if low == 0 && bits == 32 {
            self.zext(dst, src, bits);
            return true;
        }
        let high = self.tmp(Class::Int);
        self.alu_imm(AluOp::Sllx, high, src, (64 - low - bits) as i32);
        self.alu_imm(AluOp::Srlx, dst, high, (64 - bits) as i32);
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
                match k.filter(|k| AluOp::Add.immediates().contains(k)) {
                    Some(k) => self.alu_imm(AluOp::Add, d, ra, k as i32),
                    None => {
                        let rb = self.reg(b);
                        self.alu(if op == BinOp::Add { AluOp::Add } else { AluOp::Sub }, d, ra, rb)
                    }
                }
                self.normalize(d, t)
            }
            // The forms of the types are kept by these.
            BinOp::And | BinOp::Or | BinOp::Xor => {
                let alu = match op {
                    BinOp::And => AluOp::And,
                    BinOp::Or => AluOp::Or,
                    _ => AluOp::Xor,
                };
                self.alu_value(alu, d, ra, b)
            }
            BinOp::Mul => {
                self.alu_value(AluOp::Mul, d, ra, b);
                self.normalize(d, t)
            }
            BinOp::Shl | BinOp::LShr | BinOp::AShr => {
                // An `i8` or `i16` to shift right arithmetically: its sign first.
                let src = if op == BinOp::AShr && narrow {
                    let s = self.tmp(Class::Int);
                    self.sext(s, ra, bits);
                    s
                } else {
                    ra
                };
                // The shifts of `i32` read 5 bits of the amount and those
                // of 64 bits 6, as the types want; to the right, the ones
                // of `i32` move its low 32 bits.
                let alu = match (op, word) {
                    (BinOp::Shl, true) => AluOp::Sll,
                    (BinOp::Shl, false) => AluOp::Sllx,
                    (BinOp::LShr, true) => AluOp::Srl,
                    (BinOp::LShr, false) => AluOp::Srlx,
                    (_, true) => AluOp::Sra,
                    (_, false) => AluOp::Srax,
                };
                match self.konst(b).map(|k| (k as u64 % bits as u64) as i32) {
                    Some(k) => self.alu_imm(alu, d, src, k),
                    None => {
                        // The amount modulo the bits of a narrow type.
                        let mut rb = self.reg(b);
                        if narrow {
                            let count = self.tmp(Class::Int);
                            self.zext(count, rb, bits.trailing_zeros());
                            rb = count;
                        }
                        self.alu(alu, d, src, rb)
                    }
                }
                // Shifts to the right of the narrow types leave their form,
                // and so does the arithmetic one of `i32`; its logical one
                // by nothing leaves a bit 31 that is not extended.
                match (op, t) {
                    (BinOp::LShr, Type::I8 | Type::I16) | (BinOp::AShr, Type::I32) => {}
                    _ => self.normalize(d, t),
                }
            }
            BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem => {
                if let Some(c) = self.konst(b)
                    && self.div_const(op, t, d, ra, c as u64)
                {
                    return;
                }
                let signed = matches!(op, BinOp::SDiv | BinOp::SRem);
                let rem = matches!(op, BinOp::SRem | BinOp::URem);
                // Both operands on 64 bits, as the division reads them.
                let (mut xa, mut xb) = (ra, self.reg(b));
                let extend = (signed && narrow) || (!signed && word);
                if extend {
                    let (ta, tb) = (self.tmp(Class::Int), self.tmp(Class::Int));
                    if signed {
                        self.sext(ta, xa, bits);
                        self.sext(tb, xb, bits);
                    } else {
                        self.zext(ta, xa, 32);
                        self.zext(tb, xb, 32);
                    }
                    (xa, xb) = (ta, tb);
                }
                let min = signed.then(|| i64::MIN >> (64 - bits));
                self.e(Inst::Div { rem, signed, dst: d, a: xa, b: xb, min });
                if extend {
                    self.normalize(d, t)
                }
            }
            _ => unreachable!("float operations are handled above"),
        }
    }

    /// A division or a remainder of `ra` by the constant `c`, into `d`, of
    /// `i8`, `i16` or `i32` (as divisions of 32 bits), by a multiplication
    /// and shifts (see [`divconst`]). `false`: the divisor is 0, or -1 for a
    /// signed division, which stay divisions, and every division of 64
    /// bits: SPARC V9 has no instruction for the high half of a product of
    /// 64 bits (`umulxhi` came with VIS 3).
    fn div_const(&mut self, op: BinOp, t: Type, d: Reg, ra: Reg, c: u64) -> bool {
        let signed = matches!(op, BinOp::SDiv | BinOp::SRem);
        let rem = matches!(op, BinOp::SRem | BinOp::URem);
        let bits = t.bits();
        if bits == 64 {
            return false;
        }
        let c = if signed { t.sext(c) as u64 } else { c & t.mask() };
        if divconst::plan(c, 32, signed).is_none() {
            return false;
        }
        let x = if signed && bits < 32 {
            let s = self.tmp(Class::Int);
            self.sext(s, ra, bits);
            s
        } else {
            ra
        };
        let r = divconst::emit(&mut Div { l: self }, x, c, 32, signed, rem).expect("a plan");
        // The low 32 bits are the result: to the form of the type.
        if bits < 32 {
            self.zext(d, r, bits)
        } else {
            self.sext(d, r, 32)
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
        let index = self.tmp(Class::Int);
        let low = repr(t, table.low);
        if low == 0 {
            self.mov_int(index, r);
        } else if (-0xfff..0x1000).contains(&low) {
            self.alu_imm(AluOp::Add, index, r, -low as i32);
        } else {
            let tmp = self.tmp(Class::Int);
            self.e(Inst::LoadImm { dst: tmp, imm: low as u64 });
            self.alu(AluOp::Sub, index, r, tmp);
        }
        // An `i32` is sign-extended in its register: a table that goes over
        // the greatest one goes on with the least.
        if t == Type::I32 && low + table.blocks.len() as i64 - 1 > i32::MAX as i64 {
            self.sext(index, index, 32);
        }
        let len = table.blocks.len() as i64;
        let rhs = if Cond::Geu.immediates().contains(&len) {
            Rhs::Imm(len as i32)
        } else {
            let tmp = self.tmp(Class::Int);
            self.e(Inst::LoadImm { dst: tmp, imm: len as u64 });
            Rhs::Reg(tmp)
        };
        let target = self.block_index(default);
        self.e(Inst::Branch { cond: Cond::Geu, a: index, b: rhs, target });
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
                let o0 = Reg::phys(O0);
                self.mov_int(o0, r);
                self.e(Inst::CallSym { sym: "_Unwind_Resume".into(), args: vec![o0], rets: vec![], late: vec![] });
                self.e(Inst::Trap)
            }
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
                let mut rets = vec![];
                let regs = self.results(&types, true);
                for ((x, t), r) in values.into_iter().zip(types).zip(regs) {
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
                    self.compare(cond, a, b)
                } else {
                    (Cond::Ne, self.reg(c), Rhs::Imm(0))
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
                    let rhs = if Cond::Eq.immediates().contains(&k) {
                        Rhs::Imm(k as i32)
                    } else {
                        let tmp = self.tmp(Class::Int);
                        self.e(Inst::LoadImm { dst: tmp, imm: k as u64 });
                        Rhs::Reg(tmp)
                    };
                    let target = self.block_index(to);
                    self.e(Inst::Branch { cond: Cond::Eq, a: r, b: rhs, target });
                }
                let target = self.block_index(default);
                self.e(Inst::Jump { target })
            }
            Term::Trap | Term::Unreachable => self.e(Inst::Trap),
        }
    }
}

/// The operations of a division of 32 bits by a constant (see
/// [`divconst::emit`]): the numbers in the low half of their registers, the
/// upper half left as the instructions of 64 bits leave it (`srl` and
/// `sra` read only the low half), extended before a product is taken on 64
/// bits.
struct Div<'a, 'b> {
    l: &'a mut Lower<'b>,
}

impl Div<'_, '_> {
    fn out(&mut self) -> Reg {
        self.l.tmp(Class::Int)
    }

    fn shift(&mut self, op: AluOp, a: Reg, k: u32) -> Reg {
        let dst = self.out();
        self.l.alu_imm(op, dst, a, k as i32);
        dst
    }
}

impl divconst::Emitter for Div<'_, '_> {
    type Reg = Reg;

    fn constant(&mut self, c: u64) -> Reg {
        let dst = self.out();
        self.l.e(Inst::LoadImm { dst, imm: c as u32 as i32 as u64 });
        dst
    }

    fn op(&mut self, op: Op, a: Reg, b: Reg) -> Reg {
        let dst = self.out();
        let alu = match op {
            Op::Add => AluOp::Add,
            Op::Sub => AluOp::Sub,
            Op::Mul => AluOp::Mul,
            Op::And => AluOp::And,
        };
        self.l.alu(alu, dst, a, b);
        dst
    }

    fn shift_right(&mut self, arith: bool, a: Reg, k: u32) -> Reg {
        self.shift(if arith { AluOp::Sra } else { AluOp::Srl }, a, k)
    }

    fn mul_high(&mut self, signed: bool, a: Reg, b: Reg, k: u32) -> Reg {
        // Both extended to 64 bits (`sra` or `srl` by 0), their whole
        // product, its high 32 bits.
        let ext = if signed { AluOp::Sra } else { AluOp::Srl };
        let (wa, wb) = (self.shift(ext, a, 0), self.shift(ext, b, 0));
        let p = self.out();
        self.l.alu(AluOp::Mul, p, wa, wb);
        self.shift(if signed { AluOp::Srax } else { AluOp::Srlx }, p, 32 + k)
    }
}
