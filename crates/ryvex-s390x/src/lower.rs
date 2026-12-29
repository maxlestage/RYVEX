//! Instruction selection: from the IR to s390x instructions on virtual
//! registers.
//!
//! How integers live in 64-bit registers:
//!
//! - `i8` and `i16` are zero-extended: operations that could set the upper
//!   bits (add, sub, mul, shl, neg, signed division) clear them after;
//! - `i32` is sign-extended, as the convention passes an `int`. Every
//!   operation is done on 64 bits, and those that could leave something
//!   else above bit 31 (add, sub, mul, shl, neg) extend their result again.
//!   Signed and unsigned comparisons on 64 bits then order `i32` values as
//!   on 32 bits, and only `zext` to 64 bits clears the upper half.
//!   Constants of type `i32` are written sign-extended for the same reason;
//! - `i64` and `ptr` fill the register.
//!
//! The convention wants an argument or a result of fewer than 64 bits
//! extended by who makes it, as its C type says: the forms above are those
//! of `int`, `unsigned char` and `unsigned short`. What comes in (a
//! parameter, the result of a call) is brought to its form again, so
//! callers of any C type are served; a C function that takes or returns
//! `unsigned int`, `short` or `signed char` reads an extension the types of
//! the IR cannot ask for.
//!
//! An `f32` is in the upper half of its register, as the processor keeps
//! it; a copy moves the 64 bits whatever the format.

use crate::inst::*;
use ryvex_codegen::divconst::{self, Op};
use ryvex_codegen::fields::{self, Field};
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, Reg, Sibling, VBlock, VCode};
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
    /// What the function asks that the convention has no place for.
    pub refused: Option<String>,
    /// The virtual register of each value of the IR, by its index: where
    /// a debugger finds it ([`ryvex_codegen::srcmap::Recorder::values`]).
    pub values: Vec<Option<Reg>>,
}

/// The types of the results after the first of the functions the module
/// defines, by name: a call must know them all to find the registers of
/// those it reads, when the optimizer removed a `result` nobody reads from
/// before one that is read.
pub type Signatures<'a> = std::collections::HashMap<&'a str, &'a [Type]>;

struct Lower<'a> {
    p: &'a Prepared,
    signatures: &'a Signatures<'a>,
    code: VCode<Inst>,
    vregs: Vec<Option<Reg>>,
    slots: Vec<(u32, u32)>,
    slot_values: Vec<(u32, Value)>,
    /// Whether the call being lowered ends the function, and may be a jump
    /// ([`ryvex_ir::siblings`]).
    last: bool,
    /// The call was one: the block returns no more.
    left: bool,
    out: Vec<Inst>,
    outgoing: u32,
    refused: Option<String>,
    /// Comparisons folded into the branch that reads them.
    fused: Vec<bool>,
    /// The masks that make the shift before them too.
    fields: HashMap<Value, Field>,
    /// The tables of jumps so far.
    tables: usize,
}

/// A comparison, for a branch or a flag: of two registers, or of a register
/// and a constant of 8 bits.
#[derive(Clone, Copy)]
enum Test {
    Reg(Cond, Reg, Reg),
    Imm(Cond, Reg, i16),
}

impl Test {
    fn invert(self) -> Test {
        match self {
            Test::Reg(c, a, b) => Test::Reg(c.invert(), a, b),
            Test::Imm(c, a, k) => Test::Imm(c.invert(), a, k),
        }
    }
}

fn class(t: Type) -> Class {
    if t.is_float() { Class::Float } else { Class::Int }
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

/// The convention for a function whose parameters are all known: the first
/// five integers in `%r2` to `%r6`, the first four floats in `%f0`, `%f2`,
/// `%f4` and `%f6`, the others on the stack in order, 8 bytes each. Gives
/// the number of those too.
pub fn classify(types: &[Type]) -> (Vec<ArgLoc>, u32) {
    let (mut ni, mut nf, mut stack) = (0, 0, 0);
    let locs = types
        .iter()
        .map(|t| {
            let (regs, n): (&[u8], &mut usize) =
                if t.is_float() { (&FLOAT_ARGS, &mut nf) } else { (&INT_ARGS, &mut ni) };
            match regs.get(*n) {
                Some(&r) => {
                    *n += 1;
                    ArgLoc::Reg(r)
                }
                None => {
                    stack += 1;
                    ArgLoc::Stack(stack - 1)
                }
            }
        })
        .collect();
    (locs, stack)
}

/// Where an argument on the stack is in its 8 bytes: a single is in the
/// last four, an integer fills them, extended.
fn stack_offset(t: Type, slot: u32) -> u32 {
    8 * slot + if t == Type::F32 { 4 } else { 0 }
}

/// The registers of the results of a call: `%r2` and `%f0`, as in C; then,
/// for the further results only functions of the IR have, [`INT_RESULTS`]
/// and [`FLOAT_RESULTS`]. `None` beyond those.
pub fn result_regs(types: &[Type]) -> Option<Vec<u8>> {
    let (mut ni, mut nf) = (0, 0);
    types
        .iter()
        .map(|t| {
            let (regs, n): (&[u8], &mut usize) =
                if t.is_float() { (&FLOAT_RESULTS, &mut nf) } else { (&INT_RESULTS, &mut ni) };
            *n += 1;
            regs.get(*n - 1).copied()
        })
        .collect()
}

pub fn lower(p: &Prepared, signatures: &Signatures) -> Lowered {
    let f = &p.func;
    let mut l = Lower {
        p,
        signatures,
        code: VCode { blocks: vec![], classes: vec![], early: vec![] },
        vregs: vec![None; f.insts.len()],
        slots: vec![],
        slot_values: vec![],
        last: false,
        left: false,
        out: vec![],
        outgoing: 0,
        refused: None,
        fused: vec![false; f.insts.len()],
        fields: HashMap::new(),
        tables: 0,
    };
    // The registers cleared before a return would be those of the arguments.
    let clears = ryvex_codegen::zero_regs::current().is_some();
    for (bi, &b) in p.order.iter().enumerate() {
        let mut marks = p.marks(b);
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
        // A negation of a float read once, as the addend of a
        // multiplication-addition of the block: `msdbr`.
        for x in ryvex_codegen::fma::negations(f, &data.insts, &p.uses, false) {
            l.fused[x.index()] = true;
        }
        let last = if clears { None } else { ryvex_ir::siblings::jump(f, b) };
        l.left = false;
        l.fields.extend(fields::shifted(f, &data.insts, &p.uses, &mut l.fused, |_| true));
        for &v in &data.insts {
            if !l.fused[v.index()] {
                marks.mark(&l.out, Origin::Inst(v));
                l.last = last == Some(v);
                l.inst(v);
            }
        }
        let mut succs = vec![];
        if !l.left {
            marks.mark(&l.out, p.end(b));
            l.term(b);
            succs = data.term.successors().iter().map(|s| p.cfg.order[s.index()]).collect();
        }
        p.block_done();
        let insts = std::mem::take(&mut l.out);
        l.code.blocks.push(VBlock { insts, succs, marks: marks.0 });
    }
    regalloc::drop_unreached(&mut l.code.blocks);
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

    /// The registers of results of the types given; when there are more
    /// than the convention has, the function is refused.
    fn results(&mut self, types: &[Type]) -> Vec<u8> {
        result_regs(types).unwrap_or_else(|| {
            self.refused =
                Some(format!("more than {} integer or {} float results", INT_RESULTS.len(), FLOAT_RESULTS.len()));
            types.iter().map(|t| if t.is_float() { F0 } else { R2 }).collect()
        })
    }

    fn alu(&mut self, op: AluOp, dst: Reg, a: Reg, b: Reg) {
        self.e(Inst::Alu { op, dst, a, b })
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

    /// A constant in a register of its own.
    fn constant(&mut self, x: i64) -> Reg {
        let tmp = self.tmp(Class::Int);
        self.e(Inst::LoadImm { dst: tmp, imm: x as u64 });
        tmp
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
                ArgLoc::Reg(r) => self.mov(t, d, Reg::phys(r)),
                ArgLoc::Stack(k) => {
                    self.e(Inst::LoadFrame { w: Lower::width(t), dst: d, at: FrameRef::InArg(stack_offset(t, k)) })
                }
            }
            self.normalize(d, t);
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
                let (t, r) = (self.ty(a), self.reg(a));
                self.e(Inst::StoreArg { w: Lower::width(t), src: r, off: stack_offset(t, *k) as i32 });
            }
        }
        for (&a, loc) in args.iter().zip(&locs) {
            if let ArgLoc::Reg(p) = loc {
                let t = self.ty(a);
                let r = self.reg(a);
                self.mov(t, Reg::phys(*p), r);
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
        let known = target.as_ref().ok().and_then(|sym| self.signatures.get(sym.as_str()));
        let types: Vec<Type> = match (known, ret) {
            (Some(extra), Some(t)) => std::iter::once(t).chain(extra.iter().copied()).collect(),
            _ => results.iter().map(|r| r.2).collect(),
        };
        let regs = self.results(&types);
        let results: Vec<(Value, Type, Reg)> = results
            .into_iter()
            .enumerate()
            .map(|(i, (n, v, t))| (v, t, Reg::phys(regs[if known.is_some() { n as usize } else { i }])))
            .collect();
        let rets: Vec<Reg> = results.iter().map(|r| r.2).collect();
        // The last thing the function does, for a caller that finds the
        // results where this one would leave them. A function gives %r6
        // back as it was, though an argument may be there.
        let read: Vec<Type> = results.iter().map(|r| r.1).collect();
        let own: Vec<Reg> = self.results(&read).into_iter().map(Reg::phys).collect();
        if self.last && stack == 0 && own.eq(&rets) && !arg_regs.contains(&Reg::phys(R6)) {
            let to = match target {
                Ok(sym) => Sibling::Symbol(sym),
                Err(target) => {
                    let to = Reg::phys(T1);
                    self.e(Inst::Mov { dst: to, src: target });
                    arg_regs.push(to);
                    Sibling::Register(to)
                }
            };
            self.left = true;
            return self.e(Inst::Ret { rets: arg_regs, to: Some(to) });
        }
        match target {
            Ok(sym) => self.e(Inst::CallSym { sym, args: arg_regs, rets }),
            Err(target) => self.e(Inst::CallReg { target, args: arg_regs, rets }),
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
            // The exception leaves %r6, and the selector %r7 when it is read.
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
            // Above the register save area of the caller's frame.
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
                self.mov_int(d, Reg::phys(R6));
                let selector = f.blocks.iter().flat_map(|b| &b.insts).find(|&&x| *f.inst(x) == I::Result(v, 1));
                if let Some(&x) = selector {
                    let (d, t) = (self.reg(x), self.ty(x));
                    self.mov_int(d, Reg::phys(7));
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
                // The bits as the register holds them: those of a single in
                // its upper half.
                let bits = if double { x.to_bits() } else { ((x as f32).to_bits() as u64) << 32 };
                let d = self.reg(v);
                if bits == 0 {
                    self.e(Inst::FZero { dst: d })
                } else {
                    let src = self.constant(bits as i64);
                    self.e(Inst::MovIF { double: true, dst: d, src })
                }
            }
            I::Copy(a) => {
                let (d, a) = (self.reg(v), self.reg(a));
                self.mov(t.expect("typed"), d, a)
            }
            I::Bin(op, a, b, _) => self.bin(v, op, a, b),
            // `madbr`, or `msdbr` for a negated addend; the product negated
            // is a `lcdbr` of its own.
            I::Fma(..) => {
                let ([a, b, c], neg_product, sub) = ryvex_codegen::fma::operands(f, v, &self.fused);
                debug_assert!(!neg_product, "no negation of the product is taken");
                let double = self.ty(v) == Type::F64;
                let (ra, rb, rc, d) = (self.reg(a), self.reg(b), self.reg(c), self.reg(v));
                self.e(Inst::FMadd { sub, double, dst: d, a: ra, b: rb, c: rc })
            }
            I::Unary(op, a) => {
                let t = t.expect("typed");
                let (d, ra) = (self.reg(v), self.reg(a));
                match op {
                    UnOp::Neg => {
                        self.e(Inst::Neg { dst: d, src: ra });
                        self.normalize(d, t)
                    }
                    UnOp::Not => match t {
                        Type::I8 | Type::I16 => self.e(Inst::XorImm { dst: d, src: ra, imm: t.mask() as u32 }),
                        _ => self.e(Inst::Not { dst: d, src: ra }),
                    },
                    UnOp::Bswap => {
                        self.e(Inst::Bswap { wide: t == Type::I64, dst: d, src: ra });
                        self.normalize(d, t)
                    }
                    UnOp::FNeg => self.e(Inst::FNeg { double: t == Type::F64, dst: d, src: ra }),
                    UnOp::FSqrt => self.e(Inst::FSqrt { double: t == Type::F64, dst: d, src: ra }),
                    op => {
                        // 0: the mode of the processor.
                        let m3 = match op {
                            UnOp::FRint => 0,
                            UnOp::FRound => 1,
                            UnOp::FNearest => 4,
                            UnOp::FTrunc => 5,
                            UnOp::FCeil => 6,
                            _ => 7,
                        };
                        self.e(Inst::FRint { double: t == Type::F64, m3, dst: d, src: ra })
                    }
                }
            }
            I::Icmp(c, a, b) => {
                let d = self.reg(v);
                match self.test(c, a, b) {
                    Test::Reg(cond, a, b) => self.e(Inst::Cmp { cond, dst: d, a, b }),
                    Test::Imm(cond, a, imm) => self.e(Inst::CmpImm { cond, dst: d, a, imm: imm as i64 }),
                }
            }
            I::Fcmp(c, a, b) => {
                let double = self.ty(a) == Type::F64;
                let (ra, rb) = (self.reg(a), self.reg(b));
                let d = self.reg(v);
                // All false for NaN, but "not equal": anything but equal.
                let mask = match c {
                    FCond::Eq => CC_EQ,
                    FCond::Ne => CC_LT | CC_GT | CC_NAN,
                    FCond::Lt => CC_LT,
                    FCond::Le => CC_LT | CC_EQ,
                    FCond::Gt => CC_GT,
                    FCond::Ge => CC_GT | CC_EQ,
                };
                self.e(Inst::FCmp { mask, double, dst: d, a: ra, b: rb });
            }
            I::Cast(op, a) => self.cast(v, op, a),
            I::Select(c, a, b) => {
                let t = t.expect("typed");
                let (rc, ra, rb) = (self.reg(c), self.reg(a), self.reg(b));
                let d = self.reg(v);
                if t.is_float() {
                    self.e(Inst::FSelect { dst: d, cond: rc, a: ra, b: rb });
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
                let (base, d) = (self.reg(a), self.reg(v));
                let op = match t {
                    Type::Vector(_) | Type::Wide(_) => unreachable!("vectors are scalarized before"),
                    Type::I8 => LoadOp::Bu,
                    Type::I16 => LoadOp::Hu,
                    Type::I32 => LoadOp::W,
                    Type::F32 | Type::F64 => {
                        return self.e(Inst::FLoad { double: t == Type::F64, dst: d, base, off });
                    }
                    Type::I64 | Type::Ptr => LoadOp::D,
                };
                self.e(Inst::Load { op, dst: d, base, off })
            }
            I::Store(x, a, off) => {
                let tx = self.ty(x);
                let (src, base) = (self.reg(x), self.reg(a));
                let op = match tx {
                    Type::Vector(_) | Type::Wide(_) => unreachable!("vectors are scalarized before"),
                    Type::I8 => StoreOp::B,
                    Type::I16 => StoreOp::H,
                    Type::I32 => StoreOp::W,
                    Type::F32 | Type::F64 => {
                        return self.e(Inst::FStore { double: tx == Type::F64, src, base, off });
                    }
                    Type::I64 | Type::Ptr => StoreOp::D,
                };
                self.e(Inst::Store { op, src, base, off })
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
                // The numbers of Linux on s390x; `zeroed` are arguments of
                // the system call the request does not have.
                let (nr, dests, zeroed): (u16, &[u8], &[u8]) = match op {
                    SysOp::Write => (4, &[R2, R3, R4], &[]),
                    // exit_group.
                    SysOp::Exit => (248, &[R2], &[]),
                    SysOp::Read => (3, &[R2, R3, R4], &[]),
                    // clock_gettime.
                    SysOp::Clock => (260, &[R2, R3], &[]),
                    // nanosleep, without the time left.
                    SysOp::Sleep => (162, &[R2], &[R3]),
                    // getrandom, without flags.
                    SysOp::Random => (349, &[R2, R3], &[R4]),
                };
                for (&r, &p) in regs.iter().zip(dests) {
                    self.mov_int(Reg::phys(p), r);
                }
                for &p in zeroed {
                    self.e(Inst::LoadImm { dst: Reg::phys(p), imm: 0 });
                }
                let sys_args: Vec<Reg> = dests.iter().chain(zeroed).map(|&p| Reg::phys(p)).collect();
                self.e(Inst::Syscall { nr, args: sys_args, rets: vec![Reg::phys(R2)] });
                match op {
                    SysOp::Exit => self.e(Inst::Trap),
                    _ => {
                        let d = self.reg(v);
                        self.mov_int(d, Reg::phys(R2))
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
        match self.p.func.inst(v) {
            I::Iconst(k) => self.constant(t.sext(*k)),
            _ => {
                let s = self.tmp(Class::Int);
                let r = self.reg(v);
                self.sext(s, r, t.bits());
                s
            }
        }
    }

    /// How to compare `a` and `b`: both as they are in their registers, or
    /// sign-extended for a signed comparison of `i8` or `i16`; `b` as a
    /// constant when it is one of 8 bits.
    fn test(&mut self, c: ICond, a: Value, b: Value) -> Test {
        let signed = matches!(c, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
        let cond = match c {
            ICond::Eq => Cond::Eq,
            ICond::Ne => Cond::Ne,
            ICond::Slt => Cond::Lt,
            ICond::Sle => Cond::Le,
            ICond::Sgt => Cond::Gt,
            ICond::Sge => Cond::Ge,
            ICond::Ult => Cond::Ltu,
            ICond::Ule => Cond::Leu,
            ICond::Ugt => Cond::Gtu,
            ICond::Uge => Cond::Geu,
        };
        let ra = if signed { self.signed_operand(a) } else { self.reg(a) };
        // The constant as the register of `b` would hold it for this
        // comparison.
        let k = match self.p.func.inst(b) {
            I::Iconst(x) if signed => Some(self.ty(b).sext(*x)),
            _ => self.konst(b),
        };
        let range = if cond.unsigned() { 0..256 } else { -128..128 };
        match k.filter(|k| range.contains(k)) {
            Some(k) => Test::Imm(cond, ra, k as i16),
            None => Test::Reg(cond, ra, if signed { self.signed_operand(b) } else { self.reg(b) }),
        }
    }

    fn branch(&mut self, test: Test, target: usize) {
        match test {
            Test::Reg(cond, a, b) => self.e(Inst::Branch { cond, a, b, target }),
            Test::Imm(cond, a, imm) => self.e(Inst::BranchImm { cond, a, imm, target }),
        }
    }

    /// A mask of the bits in a row of a value, or of its low bits, in one
    /// instruction and without its constant; whether `v` is one.
    fn mask(&mut self, v: Value) -> bool {
        let f = &self.p.func;
        let (value, low, bits) = match self.fields.get(&v) {
            Some(x) => (x.value, x.low, x.bits),
            _ => match fields::kept(f, v) {
                Some((a, bits)) => (a, 0, bits),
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
                match k.and_then(|k| i32::try_from(k).ok()) {
                    Some(k) => self.e(Inst::AddImm { dst: d, src: ra, imm: k }),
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
                let rb = self.reg(b);
                self.alu(alu, d, ra, rb)
            }
            BinOp::UMulH => {
                let rb = self.reg(b);
                self.e(Inst::MulHigh { dst: d, a: ra, b: rb })
            }
            BinOp::Mul => {
                let rb = self.reg(b);
                self.alu(AluOp::Mul, d, ra, rb);
                self.normalize(d, t)
            }
            BinOp::Shl | BinOp::LShr | BinOp::AShr => {
                let alu = match op {
                    BinOp::Shl => AluOp::Shl,
                    BinOp::LShr => AluOp::Shr,
                    _ => AluOp::Sar,
                };
                // What is shifted, on 64 bits: the zeros above an `i32`
                // shifted right, the sign above an `i8` or `i16` shifted
                // right arithmetically.
                let src = match op {
                    BinOp::LShr if word => {
                        let z = self.tmp(Class::Int);
                        self.zext(z, ra, 32);
                        z
                    }
                    BinOp::AShr if narrow => {
                        let s = self.tmp(Class::Int);
                        self.sext(s, ra, bits);
                        s
                    }
                    _ => ra,
                };
                match self.konst(b) {
                    Some(k) => {
                        let amount = (k as u64 % bits as u64) as u8;
                        self.e(Inst::ShiftImm { op: alu, dst: d, src, amount })
                    }
                    None => {
                        // The processor reads 6 bits of the amount.
                        let mut rb = self.reg(b);
                        if bits < 64 {
                            let mask = self.constant(bits as i64 - 1);
                            let m = self.tmp(Class::Int);
                            self.alu(AluOp::And, m, rb, mask);
                            rb = m;
                        }
                        self.alu(alu, d, src, rb)
                    }
                }
                match op {
                    BinOp::Shl => self.normalize(d, t),
                    // No shift at all leaves bit 31 of an `i32` where it was.
                    BinOp::LShr if word => self.sext(d, d, 32),
                    BinOp::AShr if narrow => self.zext(d, d, bits),
                    _ => {}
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
                if (signed && narrow) || (!signed && word) {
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
                let limit = (signed && bits < 64).then(|| 1u32 << (bits - 1));
                self.e(Inst::Div { signed, rem, dst: d, a: xa, b: xb, limit });
                if (signed && narrow) || (!signed && word) {
                    self.normalize(d, t)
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
        let mut div = Div { l: self, word: width == 32, constants: vec![] };
        let r = divconst::emit(&mut div, x, c, width, signed, rem).expect("a plan");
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
        } else if (-0x7fff_ffff..=0x7fff_ffff).contains(&low) {
            self.e(Inst::AddImm { dst: index, src: r, imm: -low as i32 });
        } else {
            let tmp = self.constant(low);
            self.alu(AluOp::Sub, index, r, tmp);
        }
        // An `i32` is sign-extended in its register: a table that goes over
        // the greatest one goes on with the least.
        if t == Type::I32 && low + table.blocks.len() as i64 - 1 > i32::MAX as i64 {
            self.sext(index, index, 32);
        }
        let len = table.blocks.len() as i64;
        let test = match u8::try_from(len) {
            Ok(len) => Test::Imm(Cond::Geu, index, len as i16),
            Err(_) => Test::Reg(Cond::Geu, index, self.constant(len)),
        };
        let target = self.block_index(default);
        self.branch(test, target);
        let targets: std::sync::Arc<[usize]> = table.blocks.iter().map(|&b| self.block_index(b)).collect();
        let number = self.tables;
        self.tables += 1;
        self.e(Inst::TableJump { index, table: number, targets });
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
                let mut rets = vec![];
                let regs = self.results(&types);
                for ((x, t), r) in values.into_iter().zip(types).zip(regs) {
                    let src = self.reg(x);
                    self.mov(t, Reg::phys(r), src);
                    rets.push(Reg::phys(r));
                }
                self.e(Inst::Ret { rets, to: None })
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
                let test = if self.fused[c.index()] {
                    let I::Icmp(cond, a, b) = f.inst(c).clone() else { unreachable!() };
                    self.test(cond, a, b)
                } else {
                    Test::Imm(Cond::Ne, self.reg(c), 0)
                };
                let (ti, ei) = (self.block_index(then), self.block_index(other));
                if next == Some(then) {
                    self.branch(test.invert(), ei);
                    self.e(Inst::Jump { target: ti })
                } else {
                    self.branch(test, ti);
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
                    let target = self.block_index(to);
                    let test = match i8::try_from(k) {
                        Ok(k) => Test::Imm(Cond::Eq, r, k as i16),
                        Err(_) => Test::Reg(Cond::Eq, r, self.constant(k)),
                    };
                    self.branch(test, target);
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
                let r2 = Reg::phys(R2);
                self.mov_int(r2, r);
                self.e(Inst::CallSym { sym: "_Unwind_Resume".into(), args: vec![r2], rets: vec![] });
                self.e(Inst::Trap)
            }
        }
    }
}

/// The operations of a division by a constant (see [`divconst::emit`]),
/// with the instructions of 64 bits of a z196: with `word`, on numbers of
/// 32 bits kept sign-extended, as an `i32` is, their whole products taken
/// on 64 bits; of 64 bits, the high half of a product by `mlgr`, unsigned,
/// corrected for the signs when signed.
struct Div<'a, 'b> {
    l: &'a mut Lower<'b>,
    word: bool,
    /// The registers of the constants, with their values.
    constants: Vec<(Reg, u64)>,
}

impl Div<'_, '_> {
    fn out(&mut self) -> Reg {
        self.l.tmp(Class::Int)
    }

    fn alu(&mut self, op: AluOp, a: Reg, b: Reg) -> Reg {
        let dst = self.out();
        self.l.alu(op, dst, a, b);
        dst
    }

    fn shift(&mut self, op: AluOp, a: Reg, amount: u32) -> Reg {
        let dst = self.out();
        self.l.e(Inst::ShiftImm { op, dst, src: a, amount: amount as u8 });
        dst
    }
}

impl divconst::Emitter for Div<'_, '_> {
    type Reg = Reg;

    fn constant(&mut self, c: u64) -> Reg {
        let c = if self.word { c as u32 as i32 as u64 } else { c };
        let dst = self.l.constant(c as i64);
        self.constants.push((dst, c));
        dst
    }

    fn op(&mut self, op: Op, a: Reg, b: Reg) -> Reg {
        let alu = match op {
            Op::Add => AluOp::Add,
            Op::Sub => AluOp::Sub,
            Op::Mul => AluOp::Mul,
            Op::And => AluOp::And,
        };
        let dst = self.alu(alu, a, b);
        if self.word && op != Op::And {
            self.l.sext(dst, dst, 32);
        }
        dst
    }

    fn shift_right(&mut self, arith: bool, a: Reg, k: u32) -> Reg {
        if arith {
            return self.shift(AluOp::Sar, a, k);
        }
        let src = if self.word {
            let z = self.out();
            self.l.zext(z, a, 32);
            z
        } else {
            a
        };
        // Shifted by 1 or more, a number of 32 bits has the sign 0.
        self.shift(AluOp::Shr, src, k)
    }

    fn mul_high(&mut self, signed: bool, a: Reg, b: Reg, k: u32) -> Reg {
        if self.word {
            let p = if signed {
                self.alu(AluOp::Mul, a, b)
            } else {
                let (za, zb) = (self.out(), self.out());
                self.l.zext(za, a, 32);
                self.l.zext(zb, b, 32);
                self.alu(AluOp::Mul, za, zb)
            };
            // The high 32 bits, shifted, sign-extended (unsigned and
            // shifted by 1 or more, the sign is 0).
            let op = if signed || k == 0 { AluOp::Sar } else { AluOp::Shr };
            return self.shift(op, p, 32 + k);
        }
        let mut h = self.out();
        self.l.e(Inst::MulHigh { dst: h, a, b });
        if signed {
            // The signed high half: less `b` if `a` is negative, less `a` if
            // `b` is (`b` is the constant, whose sign is known).
            let sign = self.shift(AluOp::Sar, a, 63);
            let fix = self.alu(AluOp::And, sign, b);
            h = self.alu(AluOp::Sub, h, fix);
            let b_negative = self.constants.iter().find(|c| c.0 == b).map(|c| (c.1 as i64) < 0);
            match b_negative {
                Some(false) => {}
                Some(true) => h = self.alu(AluOp::Sub, h, a),
                None => {
                    let sign = self.shift(AluOp::Sar, b, 63);
                    let fix = self.alu(AluOp::And, sign, a);
                    h = self.alu(AluOp::Sub, h, fix);
                }
            }
        }
        if k == 0 { h } else { self.shift(if signed { AluOp::Sar } else { AluOp::Shr }, h, k) }
    }
}
