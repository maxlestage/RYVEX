//! Instruction selection: from the IR to PowerPC instructions on virtual
//! registers.
//!
//! How integers live in 64-bit registers:
//!
//! - `i8` and `i16` are zero-extended: operations that could set the upper
//!   bits (add, sub, mul, shl, neg, signed division) clear them after;
//! - `i32` is sign-extended, as the ELFv2 convention passes an `int`: the
//!   arithmetic is on 64 bits, and `extsw` brings its result back to this
//!   form. Signed and unsigned comparisons on 64 bits then order `i32`
//!   values as on 32 bits, and only `zext` to 64 bits clears the upper half.
//!   Constants of type `i32` are written sign-extended for the same reason;
//! - `i64` and `ptr` fill the register.
//!
//! An `f32` is in its register in the double format, as the processor keeps
//! every float: loads and stores of 4 bytes convert it, and its arithmetic
//! rounds to single precision.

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
    /// Bytes of the parameters of the calls of the function, in its frame:
    /// 0 without calls, else room for the 8 doublewords of the registers at
    /// least (a callee may save them there).
    pub outgoing: u32,
    /// The virtual register of each value of the IR, by its index: where
    /// a debugger finds it ([`ryvex_codegen::srcmap::Recorder::values`]).
    pub values: Vec<Option<Reg>>,
}

/// The types of the results after the first of the functions a module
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
    out: Vec<Inst>,
    outgoing: u32,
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

/// Where the arguments of a call go: a register, or a doubleword of the
/// parameters in the frame of the caller, by its number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgLoc {
    Reg(u8),
    Stack(u32),
}

/// The ELFv2 convention for a function whose parameters are all known: each
/// argument has a doubleword of the parameters, in order. Those of the first
/// 8 doublewords go in r3 to r10 instead, each register tied to its
/// doubleword; a float goes in the next of f1 to f13 while there is one, and
/// its doubleword and integer register stay unused. Gives the number of
/// doublewords too.
pub fn classify(types: &[Type]) -> (Vec<ArgLoc>, u32) {
    let mut nf = 0;
    let locs = types
        .iter()
        .enumerate()
        .map(|(i, t)| {
            if t.is_float() && nf < FLOAT_ARGS.len() {
                nf += 1;
                ArgLoc::Reg(FLOAT_ARGS[nf - 1])
            } else if !t.is_float() && i < INT_ARGS.len() {
                ArgLoc::Reg(INT_ARGS[i])
            } else {
                ArgLoc::Stack(i as u32)
            }
        })
        .collect();
    (locs, types.len() as u32)
}

/// The registers of the results of a call: integers in r3 to r10, floats in
/// f1 to f13, the registers of the arguments (r11 and r12 are the scratch
/// registers, r13 the thread pointer, f14 and after are kept by a call).
/// `None` when they do not fit: results are never in memory (see
/// [`ryvex_codegen::results`]).
pub fn result_regs(types: &[Type]) -> Option<Vec<u8>> {
    let (mut ni, mut nf) = (0u8, 0u8);
    types
        .iter()
        .map(|t| {
            if t.is_float() {
                nf += 1;
                (nf <= 13).then_some(F1 + nf - 1)
            } else {
                ni += 1;
                (ni <= 8).then_some(R3 + ni - 1)
            }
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
        out: vec![],
        outgoing: 0,
        fused: vec![false; f.insts.len()],
        fields: HashMap::new(),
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
        // A negation of a float read once, as the addend of a
        // multiplication-addition of the block: `fmsub`.
        for x in ryvex_codegen::fma::negations(f, &data.insts, &p.uses, false) {
            l.fused[x.index()] = true;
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

    /// The constant of a value, if it fits the unsigned 16-bit immediate of
    /// the logical operations.
    fn logical_imm(&self, v: Value) -> Option<i32> {
        self.konst(v).filter(|x| (0..0x1_0000).contains(x)).map(|x| x as i32)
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
                ArgLoc::Stack(k) => self.e(Inst::LoadFrame { w: Lower::width(t), dst: d, at: FrameRef::InArg(k) }),
            }
            self.normalize(d, t);
        }
    }

    fn call(&mut self, args: &[Value], ret: Option<Type>, target: Result<String, Reg>, result: Option<Value>) {
        let types: Vec<Type> = args.iter().map(|&a| self.ty(a)).collect();
        let (locs, doublewords) = classify(&types);
        self.outgoing = self.outgoing.max(8 * doublewords.max(INT_ARGS.len() as u32));
        let mut arg_regs = vec![];
        // Stack arguments first: they may need registers of their own.
        for (&a, loc) in args.iter().zip(&locs) {
            if let ArgLoc::Stack(k) = loc {
                let r = self.reg(a);
                self.e(Inst::StoreArg { w: Lower::width(self.ty(a)), src: r, at: *k });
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
            // The exception leaves r3, and the selector r4 when it is read.
            // r2 is not read here, whatever the unwinder left in it: the
            // epilogue takes back the caller's from the frame.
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
                self.e(Inst::Mov { dst: d, src: Reg::phys(R3) });
                let selector = f.blocks.iter().flat_map(|b| &b.insts).find(|&&x| *f.inst(x) == I::Result(v, 1));
                if let Some(&x) = selector {
                    let d = self.reg(x);
                    self.e(Inst::Mov { dst: d, src: Reg::phys(R4) })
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
            // `fmadd`, or `fmsub` for a negated addend; `fnmadd` and
            // `fnmsub` negate the result, not the product.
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
                        Type::I8 | Type::I16 => self.alu_imm(ImmOp::Xori, d, ra, t.mask() as i32),
                        _ => self.e(Inst::Not { dst: d, src: ra }),
                    },
                    UnOp::Clz => self.e(Inst::Cntlz { wide: t == Type::I64, dst: d, src: ra }),
                    UnOp::FNeg => self.e(Inst::FNeg { dst: d, src: ra }),
                    UnOp::FSqrt => self.e(Inst::FSqrt { double: t == Type::F64, dst: d, src: ra }),
                    op => {
                        let word = crate::inst::frint(op).expect("fnearest is computed before");
                        self.e(Inst::FRint { word, dst: d, src: ra })
                    }
                }
            }
            I::Icmp(c, a, b) => self.icmp(v, c, a, b),
            I::Fcmp(c, a, b) => {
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
                self.e(Inst::FCmp { cond, dst: d, a: ra, b: rb });
            }
            I::Cast(op, a) => self.cast(v, op, a),
            I::Select(c, a, b) => {
                let t = t.expect("typed");
                let (rc, ra, rb) = (self.reg(c), self.reg(a), self.reg(b));
                let d = self.reg(v);
                if t.is_float() {
                    self.e(Inst::FSelect { dst: d, cond: rc, a: ra, b: rb });
                } else {
                    // In two instructions: each reads two values at most.
                    self.e(Inst::Test { src: rc });
                    self.e(Inst::ISel { dst: d, a: ra, b: rb });
                }
            }
            I::Load(a, off) => {
                let t = t.expect("typed");
                let (base, d) = (self.reg(a), self.reg(v));
                let op = match t {
                    Type::Vector(_) | Type::Wide(_) => unreachable!("vectors are scalarized before"),
                    Type::I8 => LBZ,
                    Type::I16 => LHZ,
                    Type::I32 => LWA,
                    Type::F32 => LFS,
                    Type::F64 => LFD,
                    Type::I64 | Type::Ptr => LD,
                };
                self.e(Inst::Load { op, dst: d, base, off })
            }
            I::Store(x, a, off) => {
                let tx = self.ty(x);
                let (src, base) = (self.reg(x), self.reg(a));
                let op = match tx {
                    Type::Vector(_) | Type::Wide(_) => unreachable!("vectors are scalarized before"),
                    Type::I8 => STB,
                    Type::I16 => STH,
                    Type::I32 => STW,
                    Type::F32 => STFS,
                    Type::F64 => STFD,
                    Type::I64 | Type::Ptr => STD,
                };
                self.e(Inst::Store { op, src, base, off })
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
                // Linux: the arguments from r3, the result in r3, made
                // negative for an error; `zeroed` are arguments of the system
                // call the request does not have.
                let (nr, dests, zeroed): (u32, &[u8], &[u8]) = match op {
                    SysOp::Write => (SYS_WRITE, &[R3, R4, R5], &[]),
                    SysOp::Exit => (SYS_EXIT_GROUP, &[R3], &[]),
                    SysOp::Read => (SYS_READ, &[R3, R4, R5], &[]),
                    SysOp::Clock => (SYS_CLOCK_GETTIME, &[R3, R4], &[]),
                    // Without the time left.
                    SysOp::Sleep => (SYS_NANOSLEEP, &[R3], &[R4]),
                    // Without flags.
                    SysOp::Random => (SYS_GETRANDOM, &[R3, R4], &[R5]),
                };
                for (&r, &p) in regs.iter().zip(dests) {
                    self.mov_int(Reg::phys(p), r);
                }
                for &p in zeroed {
                    self.e(Inst::LoadImm { dst: Reg::phys(p), imm: 0 });
                }
                let sys_args: Vec<Reg> = dests.iter().chain(zeroed).map(|&p| Reg::phys(p)).collect();
                self.e(Inst::Syscall { nr, args: sys_args, rets: vec![Reg::phys(R3)] });
                match op {
                    SysOp::Exit => self.e(Inst::Trap),
                    _ => {
                        let d = self.reg(v);
                        self.mov_int(d, Reg::phys(R3))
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
                match k.filter(|k| (-0x8000..0x8000).contains(k)) {
                    Some(k) => self.alu_imm(ImmOp::Addi, d, ra, k as i32),
                    None => {
                        let rb = self.reg(b);
                        self.alu(if op == BinOp::Add { AluOp::Add } else { AluOp::Sub }, d, ra, rb)
                    }
                }
                self.normalize(d, t)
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
                self.alu(if op == BinOp::SMulH { AluOp::Mulhd } else { AluOp::Mulhdu }, d, ra, rb)
            }
            BinOp::Mul => {
                let rb = self.reg(b);
                self.alu(AluOp::Mul, d, ra, rb);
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
                // The low 32 bits of an `i32`, sign-extended in its register,
                // are what its logical shift to the right moves.
                match self.konst(b).map(|k| (k as u64 % bits as u64) as i32) {
                    Some(k) => {
                        let imm = match op {
                            BinOp::Shl => ImmOp::Sldi,
                            BinOp::LShr if word => ImmOp::Srwi,
                            BinOp::LShr => ImmOp::Srdi,
                            _ => ImmOp::Sradi,
                        };
                        self.alu_imm(imm, d, src, k)
                    }
                    None => {
                        // The count modulo the bits of the type: the shifts
                        // read more of it.
                        let rb = self.reg(b);
                        let count = self.tmp(Class::Int);
                        self.zext(count, rb, bits.trailing_zeros());
                        let alu = match op {
                            BinOp::Shl => AluOp::Sld,
                            BinOp::LShr if word => AluOp::Srw,
                            BinOp::LShr => AluOp::Srd,
                            _ => AluOp::Srad,
                        };
                        self.alu(alu, d, src, count)
                    }
                }
                // Shifts to the right of the narrow types leave their form,
                // and so does the arithmetic one of `i32`.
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
                let (mut xa, mut xb) = (ra, self.reg(b));
                if signed && narrow {
                    let (ta, tb) = (self.tmp(Class::Int), self.tmp(Class::Int));
                    self.sext(ta, xa, bits);
                    self.sext(tb, xb, bits);
                    (xa, xb) = (ta, tb);
                }
                let check = ryvex_codegen::cpu::checks_divisions();
                let min = (signed && check).then(|| i64::MIN >> (64 - bits));
                self.e(Inst::Div { rem, signed, word: word && !signed, dst: d, a: xa, b: xb, min, check });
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
        // A signed `i8` or `i16` with its sign, as a number of 32 bits.
        let x = if signed && bits < 32 {
            let s = self.tmp(Class::Int);
            self.sext(s, ra, bits);
            s
        } else {
            ra
        };
        let r = divconst::emit(&mut Div { l: self, word: width == 32 }, x, c, width, signed, rem).expect("a plan");
        // The low 32 bits are the result: to the form of the type.
        match bits {
            64 => self.mov_int(d, r),
            32 => self.sext(d, r, 32),
            _ => self.zext(d, r, bits),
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
            CastOp::FToSI | CastOp::FToUI => {
                self.e(Inst::FToI { signed: op == CastOp::FToSI, bits: to.bits(), dst: d, src: ra })
            }
            // The register holds the double format already.
            CastOp::FExt => self.e(Inst::FMov { dst: d, src: ra }),
            CastOp::FTrunc => self.e(Inst::FRound { dst: d, src: ra }),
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
        } else if (-0x7fff..0x8000).contains(&low) {
            self.alu_imm(ImmOp::Addi, index, r, -low as i32);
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
            // The call is the last of the block, its results are copied.
            Term::Invoke(to, landing) => {
                let block = self.block_index(landing);
                self.e(Inst::UnwindTo { block });
                let target = self.block_index(to);
                self.e(Inst::Jump { target })
            }
            // `_Unwind_Resume` does not return. A call: the frame has the
            // header and the parameter save area of the callee.
            Term::Resume(v) => {
                self.outgoing = self.outgoing.max(8 * INT_ARGS.len() as u32);
                let r = self.reg(v);
                let r3 = Reg::phys(R3);
                self.e(Inst::Mov { dst: r3, src: r });
                self.e(Inst::CallSym { sym: "_Unwind_Resume".into(), args: vec![r3], rets: vec![] });
                self.e(Inst::Trap)
            }
        }
    }
}

/// The operations of a division by a constant (see [`divconst::emit`]):
/// with `word`, on numbers of 32 bits in the low half of their registers,
/// the upper half left as the instructions leave it (the shifts and the
/// multiplications of 32 bits read only the low half).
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
        let dst = self.out();
        let imm = if self.word { c as u32 as i32 as u64 } else { c };
        self.l.e(Inst::LoadImm { dst, imm });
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
        let dst = self.out();
        let op = match (arith, self.word) {
            (false, false) => ImmOp::Srdi,
            (false, true) => ImmOp::Srwi,
            (true, false) => ImmOp::Sradi,
            (true, true) => ImmOp::Srawi,
        };
        self.l.alu_imm(op, dst, a, k as i32);
        dst
    }

    fn mul_high(&mut self, signed: bool, a: Reg, b: Reg, k: u32) -> Reg {
        let h = self.out();
        let op = match (signed, self.word) {
            (false, false) => AluOp::Mulhdu,
            (false, true) => AluOp::Mulhwu,
            (true, false) => AluOp::Mulhd,
            (true, true) => AluOp::Mulhw,
        };
        self.l.alu(op, h, a, b);
        if k == 0 { h } else { self.shift_right(signed, h, k) }
    }
}
