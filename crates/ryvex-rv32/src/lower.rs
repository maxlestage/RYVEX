//! Instruction selection: from the IR to RISC-V 32 instructions on virtual
//! registers (those of [`ryvex_rv64::inst`], which RV32 shares).
//!
//! How values live in registers:
//!
//! - `i8` and `i16` are zero-extended in a 32-bit register: operations that
//!   could set the upper bits (add, sub, mul, shl, neg, not, signed
//!   division) clear them after;
//! - `i32` and `ptr` fill a register (a `ptr` is a 32-bit address, never
//!   negative: its signed operations are unsigned ones, and a shift by 32 or
//!   more leaves 0);
//! - `i64` is a pair of registers, the low half and the high half: carries
//!   by `sltu`, products by `mul` and `mulhu`, shifts by a variable count
//!   without branches (the results for a count below 32 and from 32 on,
//!   chosen by a mask). Its divisions and its conversions to and from floats
//!   call functions of [`ryvex_codegen::int64`];
//! - `f32` and `f64` are in float registers (the D extension). The bits of
//!   an `f64` go to and from a pair through 8 bytes of the frame: RV32 has no
//!   move between a 64-bit float register and integer ones.
//!
//! The ILP32D convention: integers in a0 to a7, an `i64` in two of them
//! (its low half in a7 and its high half on the stack when only a7 is
//! left), floats in fa0 to fa7, then in the integer registers left (an
//! `f64` as two words), then on the stack in words of 4 bytes, those of 8
//! bytes aligned to 8. A result is in a0 (a0 and a1 for an `i64`) or fa0.
//! Further results (the IR's `result`), which C does not have, follow in the
//! registers left of a0 to a7 and fa0 to fa7, then on the stack after the
//! arguments, where the caller leaves room for them.

use crate::NAMES;
use ryvex_codegen::divconst::{self, Op};
use ryvex_codegen::int64::Helper;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{self, Class, Reg, Sibling, VBlock, VCode};
use ryvex_codegen::srcmap::Origin;
use ryvex_codegen::switches::Table;
use ryvex_ir::{BinOp, Block, CastOp, FCond, ICond, Inst as I, SysOp, Term, Type, UnOp, Value};
use ryvex_rv64::inst::*;

pub struct Lowered {
    pub code: VCode<Inst>,
    /// (size, alignment) of the slots of the IR, and of the 8 bytes through
    /// which the bits of an `f64` go.
    pub slots: Vec<(u32, u32)>,
    /// The slot of each `slot` instruction of the IR: its index in
    /// [`Lowered::slots`], and its value (for a debugger,
    /// [`ryvex_codegen::srcmap::Recorder::slots`]).
    pub slot_values: Vec<(u32, Value)>,
    /// Bytes of arguments, and of results on the stack, of the calls of the
    /// function.
    pub outgoing: u32,
    /// The virtual register of each value of the IR, by its index (the
    /// low half of an `i64`): where a debugger finds it
    /// ([`ryvex_codegen::srcmap::Recorder::value_pairs`]).
    pub values: Vec<Option<Reg>>,
    /// The virtual register of the high half of each `i64`.
    pub high: Vec<Option<Reg>>,
}

fn class(t: Type) -> Class {
    if t.is_float() { Class::Float } else { Class::Int }
}

const fn zero() -> Reg {
    Reg::phys(ZERO)
}

/// Where a word of an argument or a result is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// An integer register: the whole value, or one of its words.
    Gpr(u8),
    /// A float register: the whole value; for a result, also one word of an
    /// integer (see [`result_locs`]).
    Fpr(u8),
    /// The stack, this many bytes above the stack pointer of the call: the
    /// whole value, or one of its words.
    Stack(u32),
}

/// Whether a value takes two words.
fn wide(t: Type) -> bool {
    matches!(t, Type::I64 | Type::F64)
}

/// The ILP32D convention: where each argument goes (its words, low first),
/// and the bytes they take on the stack.
pub fn classify(types: &[Type]) -> (Vec<Vec<Part>>, u32) {
    let (mut ni, mut nf, mut stack) = (0u8, 0u8, 0u32);
    let locs = types
        .iter()
        .map(|&t| {
            if t.is_float() && nf < 8 {
                nf += 1;
                return vec![Part::Fpr(FA0 + nf - 1)];
            }
            if !wide(t) {
                if ni < 8 {
                    ni += 1;
                    return vec![Part::Gpr(A0 + ni - 1)];
                }
                stack += 4;
                return vec![Part::Stack(stack - 4)];
            }
            if ni <= 6 {
                ni += 2;
                vec![Part::Gpr(A0 + ni - 2), Part::Gpr(A0 + ni - 1)]
            } else if ni == 7 {
                // The low half in a7, the high half on the stack.
                ni = 8;
                stack += 4;
                vec![Part::Gpr(A7), Part::Stack(stack - 4)]
            } else {
                stack = stack.next_multiple_of(8) + 8;
                vec![Part::Stack(stack - 8), Part::Stack(stack - 4)]
            }
        })
        .collect();
    (locs, stack)
}

/// Where the results of a function are: integers in a0 to a7 (an `i64` in
/// two of them), floats in fa0 to fa7, and the words of the integers that
/// find no integer register in the float registers left, one each. `None`
/// when they do not fit: results are never in memory, where a caller that
/// reads only the first ones would leave no room for the others (see
/// [`ryvex_codegen::results`]).
pub fn result_locs(types: &[Type]) -> Option<Vec<Vec<Part>>> {
    let mut ni = 0u8;
    let mut floats = (FA0..FA0 + 8).map(Part::Fpr);
    types
        .iter()
        .map(|&t| {
            if t.is_float() {
                Some(vec![floats.next()?])
            } else if t == Type::I64 && ni <= 6 {
                ni += 2;
                Some(vec![Part::Gpr(A0 + ni - 2), Part::Gpr(A0 + ni - 1)])
            } else if t != Type::I64 && ni < 8 {
                ni += 1;
                Some(vec![Part::Gpr(A0 + ni - 1)])
            } else if t == Type::I64 {
                Some(vec![floats.next()?, floats.next()?])
            } else {
                Some(vec![floats.next()?])
            }
        })
        .collect()
}

/// A value at a call: a word (an integer of 32 bits or less, or a `ptr`),
/// the two words of an `i64`, a float.
#[derive(Clone, Copy, Debug)]
enum Opnd {
    Word(Reg),
    Pair(Reg, Reg),
    F32(Reg),
    F64(Reg),
}

impl Opnd {
    /// The type the convention places it as.
    fn ty(self) -> Type {
        match self {
            Opnd::Word(_) => Type::I32,
            Opnd::Pair(..) => Type::I64,
            Opnd::F32(_) => Type::F32,
            Opnd::F64(_) => Type::F64,
        }
    }
}

struct Lower<'a> {
    p: &'a Prepared,
    code: VCode<Inst>,
    lo: Vec<Option<Reg>>,
    hi: Vec<Option<Reg>>,
    slots: Vec<(u32, u32)>,
    slot_values: Vec<(u32, Value)>,
    /// Whether the call being lowered ends the function, and may be a jump
    /// ([`ryvex_ir::siblings`]).
    last: bool,
    /// The call was one: the block returns no more.
    left: bool,
    out: Vec<Inst>,
    outgoing: u32,
    /// Comparisons folded into the branch that reads them.
    fused: Vec<bool>,
    /// The slot through which the bits of an `f64` go, once there is one.
    scratch: Option<u32>,
    /// The tables of jumps so far.
    tables: usize,
}

pub fn lower(p: &Prepared) -> Lowered {
    let f = &p.func;
    let mut l = Lower {
        p,
        code: VCode { blocks: vec![], classes: vec![], early: vec![] },
        lo: vec![None; f.insts.len()],
        hi: vec![None; f.insts.len()],
        slots: vec![],
        slot_values: vec![],
        last: false,
        left: false,
        out: vec![],
        outgoing: 0,
        fused: vec![false; f.insts.len()],
        scratch: None,
        tables: 0,
    };
    // A truncation stored: the store takes the wider register.
    for x in ryvex_codegen::unaligned::stored_truncations(f, &p.uses, 32) {
        l.fused[x.index()] = true;
    }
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
        for c in ryvex_rv64::lower::chosen(f, &data.insts, &p.uses) {
            l.fused[c.index()] = true;
        }
        // A negation of a float read once, by a multiplication-addition of
        // the block: `fmsub`, `fnmsub` or `fnmadd` negate it.
        for x in ryvex_codegen::fma::negations(f, &data.insts, &p.uses, true) {
            l.fused[x.index()] = true;
        }
        let last = if clears { None } else { ryvex_ir::siblings::jump(f, b) };
        l.left = false;
        // A statement that jumps to blocks itself.
        let goto = ryvex_rv64::asm::at_end(p, b, true);
        for v in goto.iter().flat_map(|g| [Some(g.statement), g.compared]).flatten() {
            l.fused[v.index()] = true;
        }
        for &v in &data.insts {
            if !l.fused[v.index()] {
                marks.mark(&l.out, Origin::Inst(v));
                l.last = last == Some(v);
                l.inst(v);
            }
        }
        let mut succs = vec![];
        if !l.left {
            if let Some(g) = &goto {
                marks.mark(&l.out, Origin::Inst(g.statement));
                let labels = g.labels.iter().map(|&b| l.block_index(b)).collect();
                ryvex_rv64::asm::goto(&mut l, g, labels, true);
                let target = l.block_index(g.next);
                l.e(Inst::Jump { target });
            } else {
                marks.mark(&l.out, p.end(b));
                l.term(b);
            }
            succs = data.term.successors().iter().map(|s| p.cfg.order[s.index()]).collect();
        }
        p.block_done();
        let insts = std::mem::take(&mut l.out);
        l.code.blocks.push(VBlock { insts, succs, marks: marks.0 });
    }
    regalloc::drop_unreached(&mut l.code.blocks);
    Lowered { code: l.code, slots: l.slots, slot_values: l.slot_values, outgoing: l.outgoing, values: l.lo, high: l.hi }
}

impl ryvex_rv64::asm::Selection for Lower<'_> {
    fn function(&self) -> &ryvex_ir::Function {
        &self.p.func
    }

    fn register(&mut self, v: Value) -> Reg {
        self.reg(v)
    }

    fn temporary(&mut self, class: Class) -> Reg {
        self.tmp(class)
    }

    fn emit(&mut self, inst: Inst) {
        self.e(inst)
    }

    fn canonical(&mut self, d: Reg, t: Type) {
        self.narrow(d, t)
    }
}

impl Lower<'_> {
    fn ty(&self, v: Value) -> Type {
        self.p.func.value_type(v)
    }

    /// The register of a value; the low half of an `i64`.
    fn reg(&mut self, v: Value) -> Reg {
        self.p.read(v);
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

    fn itmp(&mut self) -> Reg {
        self.code.new_reg(Class::Int)
    }

    fn e(&mut self, i: Inst) {
        self.out.push(i)
    }

    fn block_index(&self, b: Block) -> usize {
        self.p.cfg.order[b.index()]
    }

    /// The bits a value of type `t` holds: those of the type, 32 for a
    /// `ptr`.
    fn mask(t: Type) -> u64 {
        if t == Type::Ptr { 0xffff_ffff } else { t.mask() }
    }

    /// The constant of a value, its bits above the type cleared.
    fn konst(&self, v: Value) -> Option<u64> {
        match self.p.func.inst(v) {
            I::Iconst(x) => Some(x & Lower::mask(self.ty(v))),
            _ => None,
        }
    }

    /// The constant of a value of 32 bits or less, if it fits a 12-bit
    /// immediate (as the bits of its register).
    fn imm(&self, v: Value) -> Option<i32> {
        self.konst(v).map(|x| x as u32 as i32).filter(|x| (-2048..2048).contains(x))
    }

    /// The register of a value of 32 bits or less; x0 for the constant 0.
    fn reg_or_zero(&mut self, v: Value) -> Reg {
        if self.konst(v) == Some(0) { zero() } else { self.reg(v) }
    }

    /// The halves of an `i64`; x0 for a half of a constant that is 0.
    fn pair_or_zero(&mut self, v: Value) -> (Reg, Reg) {
        let (lo, hi) = self.pair(v);
        match self.konst(v) {
            Some(k) => (if k as u32 == 0 { zero() } else { lo }, if k >> 32 == 0 { zero() } else { hi }),
            None => (lo, hi),
        }
    }

    fn li(&mut self, dst: Reg, k: u32) {
        self.e(Inst::LoadImm { dst, imm: k as u64 })
    }

    /// A register holding `k`: x0 for 0.
    fn const_reg(&mut self, k: u32) -> Reg {
        if k == 0 {
            return zero();
        }
        let r = self.itmp();
        self.li(r, k);
        r
    }

    fn alu(&mut self, op: AluOp, dst: Reg, a: Reg, b: Reg) {
        self.e(Inst::Alu { op, dst, a, b })
    }

    fn alu_imm(&mut self, op: ImmOp, dst: Reg, src: Reg, imm: i32) {
        self.e(Inst::AluImm { op, dst, src, imm })
    }

    /// `op` into a new register.
    fn alu_t(&mut self, op: AluOp, a: Reg, b: Reg) -> Reg {
        let d = self.itmp();
        self.alu(op, d, a, b);
        d
    }

    fn alu_imm_t(&mut self, op: ImmOp, src: Reg, imm: i32) -> Reg {
        let d = self.itmp();
        self.alu_imm(op, d, src, imm);
        d
    }

    fn mov(&mut self, dst: Reg, src: Reg) {
        self.e(Inst::Mov { dst, src })
    }

    fn mov_t(&mut self, t: Type, dst: Reg, src: Reg) {
        if t.is_float() { self.e(Inst::FMov { dst, src }) } else { self.mov(dst, src) }
    }

    /// Clears the bits of `src` above `bits`, into `dst`.
    fn zext(&mut self, dst: Reg, src: Reg, bits: u32) {
        match bits {
            8 => self.alu_imm(ImmOp::Andi, dst, src, 255),
            16 => {
                self.alu_imm(ImmOp::Slli, dst, src, 16);
                self.alu_imm(ImmOp::Srli, dst, dst, 16);
            }
            _ => self.mov(dst, src),
        }
    }

    /// The low `bits` of `src` sign-extended to 32 bits, into `dst`.
    fn sext(&mut self, dst: Reg, src: Reg, bits: u32) {
        match bits {
            8 | 16 => {
                self.alu_imm(ImmOp::Slli, dst, src, 32 - bits as i32);
                self.alu_imm(ImmOp::Srai, dst, dst, 32 - bits as i32);
            }
            _ => self.mov(dst, src),
        }
    }

    /// Clears the bits above an `i8` or an `i16` in `d`.
    fn narrow(&mut self, d: Reg, t: Type) {
        if matches!(t, Type::I8 | Type::I16) {
            self.zext(d, d, t.bits())
        }
    }

    /// The address of the 8 bytes through which the bits of an `f64` go.
    fn scratch(&mut self) -> Reg {
        let slot = match self.scratch {
            Some(s) => s,
            None => {
                self.slots.push((8, 8));
                let s = self.slots.len() as u32 - 1;
                self.scratch = Some(s);
                s
            }
        };
        let base = self.itmp();
        self.e(Inst::LeaFrame { dst: base, at: FrameRef::Slot(slot) });
        base
    }

    /// An `f64` of the bits of two words, into `d`.
    fn f64_from_words(&mut self, d: Reg, lo: Reg, hi: Reg) {
        let base = self.scratch();
        self.e(Inst::Store { op: StoreOp::Sw, src: lo, base, off: 0 });
        self.e(Inst::Store { op: StoreOp::Sw, src: hi, base, off: 4 });
        self.e(Inst::FLoad { double: true, dst: d, base, off: 0 });
    }

    /// The bits of an `f64`, as two words.
    fn f64_to_words(&mut self, src: Reg) -> (Reg, Reg) {
        let base = self.scratch();
        self.e(Inst::FStore { double: true, src, base, off: 0 });
        let (lo, hi) = (self.itmp(), self.itmp());
        self.e(Inst::Load { op: LoadOp::Lw, dst: lo, base, off: 0 });
        self.e(Inst::Load { op: LoadOp::Lw, dst: hi, base, off: 4 });
        (lo, hi)
    }

    /// A value as a call passes it.
    fn opnd(&mut self, v: Value) -> Opnd {
        match self.ty(v) {
            Type::I64 => {
                let (lo, hi) = self.pair(v);
                Opnd::Pair(lo, hi)
            }
            Type::F32 => Opnd::F32(self.reg(v)),
            Type::F64 => Opnd::F64(self.reg(v)),
            _ => Opnd::Word(self.reg(v)),
        }
    }

    /// The words of a value placed in integer registers or on the stack.
    fn words_of(&mut self, o: Opnd) -> Vec<Reg> {
        match o {
            Opnd::Word(r) => vec![r],
            Opnd::Pair(lo, hi) => vec![lo, hi],
            Opnd::F32(r) => {
                let w = self.itmp();
                self.e(Inst::MovFI { double: false, dst: w, src: r });
                vec![w]
            }
            Opnd::F64(r) => {
                let (lo, hi) = self.f64_to_words(r);
                vec![lo, hi]
            }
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
            let parts = locs[i as usize].clone();
            if let [Part::Fpr(r)] = parts[..] {
                let d = self.reg(v);
                self.e(Inst::FMov { dst: d, src: Reg::phys(r) });
                continue;
            }
            if let (Type::F32, &[Part::Stack(at)]) | (Type::F64, &[Part::Stack(at), Part::Stack(_)]) = (t, &parts[..]) {
                let w = if t == Type::F64 { Width::D } else { Width::S };
                let d = self.reg(v);
                self.e(Inst::LoadFrame { w, dst: d, at: FrameRef::InArgAt(at) });
                continue;
            }
            // In words.
            let words: Vec<Reg> = parts
                .iter()
                .map(|&p| {
                    let w = self.itmp();
                    match p {
                        Part::Gpr(r) => self.mov(w, Reg::phys(r)),
                        Part::Stack(at) => self.e(Inst::LoadFrame { w: Width::X, dst: w, at: FrameRef::InArgAt(at) }),
                        Part::Fpr(_) => unreachable!("a word in a float register"),
                    }
                    w
                })
                .collect();
            match t {
                Type::I64 => {
                    let (lo, hi) = self.pair(v);
                    self.mov(lo, words[0]);
                    self.mov(hi, words[1]);
                }
                Type::F64 => {
                    let d = self.reg(v);
                    self.f64_from_words(d, words[0], words[1]);
                }
                Type::F32 => {
                    let d = self.reg(v);
                    self.e(Inst::MovIF { double: false, dst: d, src: words[0] });
                }
                _ => {
                    let d = self.reg(v);
                    self.mov(d, words[0]);
                    self.narrow(d, t);
                }
            }
        }
    }

    /// A call: the arguments in their registers and on the stack, then the
    /// results taken from theirs, each with the type of its value.
    fn call(&mut self, args: Vec<Opnd>, target: Result<String, Reg>, results: &[(Opnd, Type)]) {
        let types: Vec<Type> = args.iter().map(|a| a.ty()).collect();
        let (locs, args_bytes) = classify(&types);
        let rtypes: Vec<Type> = results.iter().map(|r| r.0.ty()).collect();
        let rlocs = result_locs(&rtypes).expect("results refused before lowering");
        self.outgoing = self.outgoing.max(args_bytes);
        // The words of every argument first, then the stack, then the
        // registers: nothing runs between these moves and the call.
        let mut moves: Vec<(Part, Opnd, Option<Reg>)> = vec![];
        for (&a, parts) in args.iter().zip(&locs) {
            match (a, &parts[..]) {
                (Opnd::F32(r) | Opnd::F64(r), &[p @ (Part::Fpr(_) | Part::Stack(_))]) => moves.push((p, a, Some(r))),
                // An `f64` all on the stack, aligned to 8.
                (Opnd::F64(r), &[p @ Part::Stack(_), Part::Stack(_)]) => moves.push((p, a, Some(r))),
                _ => {
                    let words = self.words_of(a);
                    for (&p, w) in parts.iter().zip(words) {
                        moves.push((p, Opnd::Word(w), Some(w)));
                    }
                }
            }
        }
        for &(p, a, r) in &moves {
            if let (Part::Stack(off), Some(src)) = (p, r) {
                let w = match a {
                    Opnd::F32(_) => Width::S,
                    Opnd::F64(_) => Width::D,
                    _ => Width::X,
                };
                self.e(Inst::StoreArg { w, src, off: off as i32 });
            }
        }
        let mut arg_regs = vec![];
        for &(p, _, r) in &moves {
            let src = r.expect("a register");
            match p {
                Part::Gpr(g) => {
                    self.mov(Reg::phys(g), src);
                    arg_regs.push(Reg::phys(g));
                }
                Part::Fpr(x) => {
                    self.e(Inst::FMov { dst: Reg::phys(x), src });
                    arg_regs.push(Reg::phys(x));
                }
                Part::Stack(_) => {}
            }
        }
        let rets: Vec<Reg> = rlocs
            .iter()
            .flatten()
            .map(|p| match *p {
                Part::Gpr(r) | Part::Fpr(r) => Reg::phys(r),
                Part::Stack(_) => unreachable!("results are in registers"),
            })
            .collect();
        // The last thing the function does, for a caller that finds the
        // results in the same registers.
        if self.last && args_bytes == 0 {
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
        for (&(o, t), parts) in results.iter().zip(&rlocs) {
            self.take_result(o, t, parts);
        }
    }

    /// A result of a call, from where the convention leaves it.
    fn take_result(&mut self, o: Opnd, t: Type, parts: &[Part]) {
        let word = |l: &mut Lower, d: Reg, p: Part| match p {
            Part::Gpr(r) => l.mov(d, Reg::phys(r)),
            Part::Fpr(r) => l.e(Inst::MovFI { double: false, dst: d, src: Reg::phys(r) }),
            Part::Stack(_) => unreachable!("results are in registers"),
        };
        match (o, parts) {
            (Opnd::F32(d) | Opnd::F64(d), &[Part::Fpr(r)]) => self.e(Inst::FMov { dst: d, src: Reg::phys(r) }),
            (Opnd::Pair(lo, hi), &[a, b]) => {
                word(self, lo, a);
                word(self, hi, b);
            }
            (Opnd::Word(d), &[p]) => {
                word(self, d, p);
                self.narrow(d, t);
            }
            _ => unreachable!("the place of a result"),
        }
    }

    /// The results of a call: its own value, then those `result` reads
    /// after it.
    fn call_results(&mut self, v: Value, ret: Option<Type>) -> Vec<(Opnd, Type)> {
        let f = &self.p.func;
        let mut values: Vec<Value> = vec![];
        if ret.is_some() {
            values.push(v);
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
            values.extend(extra.into_iter().map(|(_, x)| x));
        }
        values.into_iter().map(|x| (self.opnd(x), self.ty(x))).collect()
    }

    /// Calls a function of [`ryvex_codegen::int64`].
    fn helper(&mut self, h: Helper, args: Vec<Opnd>, result: Opnd, t: Type) {
        self.call(args, Ok(NAMES.name(h).into()), &[(result, t)])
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
            I::Asm(asm) => ryvex_rv64::asm::lower(self, v, &asm, true),
            I::LandingPad { .. } | I::TypeId(_) | I::CallAs(..) => unreachable!("refused before lowering"),
            // The low half of the size, copied: the instruction rounds it
            // in place.
            I::Alloca(size, align) => {
                let (s, tmp) = (self.reg(size), self.itmp());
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
                self.e(Inst::LeaFrame { dst: d, at: FrameRef::InArgAt(0) })
            }
            I::StackRestore(level) => {
                let r = self.reg(level);
                self.e(Inst::WriteSp { src: r })
            }
            I::Iconst(x) => {
                let t = t.expect("typed");
                let x = x & Lower::mask(t);
                if t == Type::I64 {
                    let (lo, hi) = self.pair(v);
                    self.li(lo, x as u32);
                    self.li(hi, (x >> 32) as u32);
                } else {
                    let d = self.reg(v);
                    self.li(d, x as u32)
                }
            }
            I::Fconst(x) => {
                let d = self.reg(v);
                if t == Some(Type::F64) {
                    self.fconst64(d, x)
                } else {
                    let bits = (x as f32).to_bits();
                    let src = self.const_reg(bits);
                    self.e(Inst::MovIF { double: false, dst: d, src })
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
            I::Bin(op, a, b, _) => self.bin(v, op, a, b),
            // `fmadd`, or with negations `fmsub`, `fnmsub`, `fnmadd`.
            I::Fma(..) => {
                let ([a, b, c], neg_product, neg_addend) = ryvex_codegen::fma::operands(f, v, &self.fused);
                let opcode = fmadd(neg_product, neg_addend);
                let double = self.ty(v) == Type::F64;
                let (ra, rb, rc, d) = (self.reg(a), self.reg(b), self.reg(c), self.reg(v));
                self.e(Inst::FMadd { opcode, double, dst: d, a: ra, b: rb, c: rc })
            }
            I::Unary(op, a) => self.unary(v, op, a),
            I::Icmp(c, a, b) => {
                let r = self.icmp(c, a, b);
                let d = self.reg(v);
                self.mov(d, r)
            }
            I::Fcmp(c, a, b) => {
                let double = self.ty(a) == Type::F64;
                let (ra, rb) = (self.reg(a), self.reg(b));
                let d = self.reg(v);
                let (op, x, y) = match c {
                    FCond::Eq | FCond::Ne => (FCmpOp::Eq, ra, rb),
                    FCond::Lt => (FCmpOp::Lt, ra, rb),
                    FCond::Le => (FCmpOp::Le, ra, rb),
                    FCond::Gt => (FCmpOp::Lt, rb, ra),
                    FCond::Ge => (FCmpOp::Le, rb, ra),
                };
                self.e(Inst::FCmp { op, double, dst: d, a: x, b: y });
                if c == FCond::Ne {
                    // Unordered or not equal: true for NaN.
                    self.alu_imm(ImmOp::Xori, d, d, 1);
                }
            }
            I::Cast(op, a) => self.cast(v, op, a),
            I::Select(c, a, b) => self.select(v, c, a, b),
            I::Load(a, off) => {
                let t = t.expect("typed");
                let base = self.reg(a);
                match t {
                    Type::I64 => {
                        let (lo, hi) = self.pair(v);
                        self.e(Inst::Load { op: LoadOp::Lw, dst: lo, base, off });
                        self.e(Inst::Load { op: LoadOp::Lw, dst: hi, base, off: off.wrapping_add(4) });
                    }
                    Type::F32 | Type::F64 => {
                        let d = self.reg(v);
                        self.e(Inst::FLoad { double: t == Type::F64, dst: d, base, off })
                    }
                    _ => {
                        let op = match t {
                            Type::I8 => LoadOp::Lbu,
                            Type::I16 => LoadOp::Lhu,
                            _ => LoadOp::Lw,
                        };
                        let d = self.reg(v);
                        self.e(Inst::Load { op, dst: d, base, off })
                    }
                }
            }
            I::Store(x, a, off) => {
                let tx = self.ty(x);
                let base = self.reg(a);
                match tx {
                    Type::I64 => {
                        let (lo, hi) = self.pair_or_zero(x);
                        self.e(Inst::Store { op: StoreOp::Sw, src: lo, base, off });
                        self.e(Inst::Store { op: StoreOp::Sw, src: hi, base, off: off.wrapping_add(4) });
                    }
                    Type::F32 | Type::F64 => {
                        let src = self.reg(x);
                        self.e(Inst::FStore { double: tx == Type::F64, src, base, off })
                    }
                    _ => {
                        let op = match tx {
                            Type::I8 => StoreOp::Sb,
                            Type::I16 => StoreOp::Sh,
                            _ => StoreOp::Sw,
                        };
                        let src = self.reg_or_zero(ryvex_codegen::unaligned::stored(f, x, &self.fused));
                        self.e(Inst::Store { op, src, base, off })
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
            I::Call(callee, args, _) => {
                let args = args.iter().map(|&a| self.opnd(a)).collect();
                let results = self.call_results(v, t);
                self.call(args, Ok(callee), &results)
            }
            I::CallInd(p, args, _) => {
                let target = self.reg(p);
                let args = args.iter().map(|&a| self.opnd(a)).collect();
                let results = self.call_results(v, t);
                self.call(args, Err(target), &results)
            }
            I::Sys(op, args) => self.sys(v, op, &args),
        }
    }

    /// An `f64` constant: from an integer or an `f32` it is equal to, or its
    /// bits through memory.
    fn fconst64(&mut self, d: Reg, x: f64) {
        let bits = x.to_bits();
        if ((x as i32) as f64).to_bits() == bits {
            let src = self.const_reg(x as i32 as u32);
            return self.e(Inst::CvtIF { double: true, from: IntKind::W, dst: d, src });
        }
        // A NaN would lose its payload in `fcvt.d.s`.
        if !x.is_nan() && ((x as f32) as f64).to_bits() == bits {
            let src = self.const_reg((x as f32).to_bits());
            let s = self.tmp(Class::Float);
            self.e(Inst::MovIF { double: false, dst: s, src });
            return self.e(Inst::CvtFF { to_double: true, dst: d, src: s });
        }
        let (lo, hi) = (self.const_reg(bits as u32), self.const_reg((bits >> 32) as u32));
        self.f64_from_words(d, lo, hi)
    }

    fn sys(&mut self, v: Value, op: SysOp, args: &[Value]) {
        // Linux on RISC-V 32: the number in a7, the arguments from a0 (the
        // low half of an `i64`), the result in a0. The clock and the sleep
        // are those of 64-bit times (`clock_gettime64`,
        // `clock_nanosleep_time64`, the only ones of the architecture),
        // whose structure is two `i64`, as the IR has it.
        let regs: Vec<Reg> = args.iter().map(|&a| self.reg(a)).collect();
        let (nr, dests, consts): (u32, &[u8], &[(u8, u32)]) = match op {
            SysOp::Write => (64, &[A0, A1, A2], &[]),
            SysOp::Exit => (94, &[A0], &[]),
            SysOp::Read => (63, &[A0, A1, A2], &[]),
            SysOp::Clock => (403, &[A0, A1], &[]),
            // The monotonic clock, a relative time, no time left asked.
            SysOp::Sleep => (407, &[A0 + 2], &[(A0, 1), (A1, 0), (A0 + 3, 0)]),
            // getrandom, without flags.
            SysOp::Random => (278, &[A0, A1], &[(A2, 0)]),
        };
        let mut used = vec![];
        for (&r, &p) in regs.iter().zip(dests) {
            self.mov(Reg::phys(p), r);
            used.push(Reg::phys(p));
        }
        for &(p, k) in consts {
            self.li(Reg::phys(p), k);
            used.push(Reg::phys(p));
        }
        self.li(Reg::phys(A7), nr);
        used.push(Reg::phys(A7));
        self.e(Inst::Ecall { args: used, rets: vec![Reg::phys(A0)] });
        if op == SysOp::Exit {
            return self.e(Inst::Trap);
        }
        let (lo, hi) = self.pair(v);
        self.mov(lo, Reg::phys(A0));
        self.alu_imm(ImmOp::Srai, hi, lo, 31);
    }

    /// The constant of a value read as signed, if it fits a 12-bit
    /// immediate.
    fn signed_imm(&self, v: Value) -> Option<i32> {
        let t = self.ty(v);
        self.konst(v).map(|k| t.sext(k) as i32).filter(|x| (-2048..2048).contains(x))
    }

    /// An operand of a signed comparison: `i8` and `i16` sign-extended first.
    fn signed_operand(&mut self, v: Value) -> Reg {
        let t = self.ty(v);
        if t.bits() >= 32 {
            return self.reg_or_zero(v);
        }
        match self.konst(v) {
            Some(0) => zero(),
            Some(k) => self.const_reg(t.sext(k) as u32),
            None => {
                let r = self.reg(v);
                let s = self.itmp();
                self.sext(s, r, t.bits());
                s
            }
        }
    }

    /// `a c b`, 1 or 0, in a new register.
    fn icmp(&mut self, c: ICond, a: Value, b: Value) -> Reg {
        let t = self.ty(a);
        if t == Type::I64 {
            return self.icmp64(c, a, b);
        }
        // A `ptr` is never negative.
        let c = if t == Type::Ptr { unsigned(c) } else { c };
        let d = self.itmp();
        match c {
            ICond::Eq | ICond::Ne => {
                let ra = self.reg_or_zero(a);
                let x = if self.konst(b) == Some(0) {
                    ra
                } else {
                    match self.imm(b) {
                        Some(k) => self.alu_imm_t(ImmOp::Xori, ra, k),
                        None => {
                            let rb = self.reg(b);
                            self.alu_t(AluOp::Xor, ra, rb)
                        }
                    }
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
        d
    }

    /// A comparison of two `i64`: of the high halves, then of the low ones
    /// (unsigned) when the high ones are equal.
    fn icmp64(&mut self, c: ICond, a: Value, b: Value) -> Reg {
        let ((al, ah), (bl, bh)) = (self.pair_or_zero(a), self.pair_or_zero(b));
        let d = self.itmp();
        if matches!(c, ICond::Eq | ICond::Ne) {
            let x = self.alu_t(AluOp::Xor, al, bl);
            let y = self.alu_t(AluOp::Xor, ah, bh);
            let z = self.alu_t(AluOp::Or, x, y);
            if c == ICond::Eq {
                self.alu_imm(ImmOp::Sltiu, d, z, 1)
            } else {
                self.alu(AluOp::Sltu, d, zero(), z)
            }
            return d;
        }
        let signed = matches!(c, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
        let swap = matches!(c, ICond::Sgt | ICond::Ule | ICond::Ugt | ICond::Sle);
        let invert = matches!(c, ICond::Sle | ICond::Sge | ICond::Ule | ICond::Uge);
        let ((xl, xh), (yl, yh)) = if swap { ((bl, bh), (al, ah)) } else { ((al, ah), (bl, bh)) };
        let high_less = self.alu_t(if signed { AluOp::Slt } else { AluOp::Sltu }, xh, yh);
        let differ = self.alu_t(AluOp::Xor, xh, yh);
        let same = self.alu_imm_t(ImmOp::Sltiu, differ, 1);
        let low_less = self.alu_t(AluOp::Sltu, xl, yl);
        let both = self.alu_t(AluOp::And, same, low_less);
        self.alu(AluOp::Or, d, high_less, both);
        if invert {
            self.alu_imm(ImmOp::Xori, d, d, 1);
        }
        d
    }

    /// A register that is not 0 when the integer `v` is not.
    fn truth(&mut self, v: Value) -> Reg {
        if self.ty(v) != Type::I64 {
            return self.reg(v);
        }
        let (lo, hi) = self.pair(v);
        self.alu_t(AluOp::Or, lo, hi)
    }

    fn select(&mut self, v: Value, c: Value, a: Value, b: Value) {
        let t = self.ty(v);
        if t.is_float() {
            let rc = self.truth(c);
            let (ra, rb) = (self.reg(a), self.reg(b));
            let d = self.reg(v);
            return self.e(Inst::FSelect { dst: d, cond: rc, a: ra, b: rb });
        }
        let fused = self.fused[c.index()];
        if t != Type::I64 {
            let (cond, x, y) = if fused {
                let I::Icmp(cond, a, b) = self.p.func.inst(c).clone() else { unreachable!() };
                self.branch_cond(cond, a, b)
            } else {
                (Cond::Ne, self.truth(c), zero())
            };
            // A constant is written first, straight in the register.
            let constant = |v: Value| matches!(self.p.func.inst(v), I::Iconst(_));
            let (cond, first, other) = if constant(a) && !constant(b) { (cond.invert(), a, b) } else { (cond, b, a) };
            let (first, other) = (self.reg(first), self.reg_or_zero(other));
            let d = self.reg(v);
            self.mov(d, first);
            return self.e(Inst::MovIf { cond, a: x, b: y, dst: d, src: other });
        }
        if fused {
            self.inst(c);
        }
        // mask = cond != 0 ? -1 : 0; d = b ^ ((a ^ b) & mask)
        let mask = self.itmp();
        if matches!(self.p.func.inst(c), I::Icmp(..) | I::Fcmp(..)) {
            let rc = self.reg(c);
            self.alu(AluOp::Sub, mask, zero(), rc);
        } else {
            let rc = self.truth(c);
            self.alu_imm(ImmOp::Sltiu, mask, rc, 1);
            self.alu_imm(ImmOp::Addi, mask, mask, -1);
        }
        let halves: Vec<(Reg, Reg, Reg)> = if t == Type::I64 {
            let ((dl, dh), (al, ah), (bl, bh)) = (self.pair(v), self.pair(a), self.pair(b));
            vec![(dl, al, bl), (dh, ah, bh)]
        } else {
            let (d, ra, rb) = (self.reg(v), self.reg(a), self.reg(b));
            vec![(d, ra, rb)]
        };
        for (d, ra, rb) in halves {
            let x = self.alu_t(AluOp::Xor, ra, rb);
            let y = self.alu_t(AluOp::And, x, mask);
            self.alu(AluOp::Xor, d, rb, y);
        }
    }

    fn unary(&mut self, v: Value, op: UnOp, a: Value) {
        let t = self.ty(v);
        if t == Type::I64 {
            let ((dl, dh), (al, ah)) = (self.pair(v), self.pair(a));
            if op == UnOp::Neg {
                // 0 - a: a borrow from the high half when the low one is
                // not 0.
                let borrow = self.alu_t(AluOp::Sltu, zero(), al);
                let h = self.alu_t(AluOp::Sub, zero(), ah);
                self.alu(AluOp::Sub, dl, zero(), al);
                self.alu(AluOp::Sub, dh, h, borrow);
            } else {
                self.alu_imm(ImmOp::Xori, dl, al, -1);
                self.alu_imm(ImmOp::Xori, dh, ah, -1);
            }
            return;
        }
        let (d, ra) = (self.reg(v), self.reg(a));
        match op {
            UnOp::Neg => {
                self.alu(AluOp::Sub, d, zero(), ra);
                self.narrow(d, t);
            }
            UnOp::Not => {
                if t == Type::I8 {
                    self.alu_imm(ImmOp::Xori, d, ra, 255)
                } else {
                    self.alu_imm(ImmOp::Xori, d, ra, -1);
                    self.narrow(d, t);
                }
            }
            UnOp::FNeg => self.e(Inst::FAlu { op: FOp::Sgnjn, double: t == Type::F64, dst: d, a: ra, b: ra }),
            UnOp::FSqrt => self.e(Inst::FAlu { op: FOp::Sqrt, double: t == Type::F64, dst: d, a: ra, b: ra }),
            // Those of `f64` are computed before (`ryvex_codegen::rounding`).
            op => round(self, op, false, d, ra),
        }
    }

    fn bin(&mut self, v: Value, op: BinOp, a: Value, b: Value) {
        let t = self.ty(v);
        if t == Type::I64 {
            return self.bin64(v, op, a, b);
        }
        if t.is_float() {
            let (d, ra, rb) = (self.reg(v), self.reg(a), self.reg(b));
            let fop = match op {
                BinOp::FAdd => FOp::Add,
                BinOp::FSub => FOp::Sub,
                BinOp::FMul => FOp::Mul,
                _ => FOp::Div,
            };
            return self.e(Inst::FAlu { op: fop, double: t == Type::F64, dst: d, a: ra, b: rb });
        }
        // A `ptr` is never negative.
        let op = match (t, op) {
            (Type::Ptr, BinOp::SDiv) => BinOp::UDiv,
            (Type::Ptr, BinOp::SRem) => BinOp::URem,
            (Type::Ptr, BinOp::AShr) => BinOp::LShr,
            (_, op) => op,
        };
        let bits = t.bits().min(32);
        let narrow = bits < 32;
        let d = self.reg(v);
        let ra = self.reg_or_zero(a);
        match op {
            BinOp::Add | BinOp::Sub => {
                let k = self.konst(b).map(|k| if op == BinOp::Sub { (k as u32).wrapping_neg() } else { k as u32 });
                match k.map(|k| k as i32).filter(|k| (-2048..2048).contains(k)) {
                    Some(k) => self.alu_imm(ImmOp::Addi, d, ra, k),
                    None => {
                        let rb = self.reg_or_zero(b);
                        self.alu(if op == BinOp::Add { AluOp::Add } else { AluOp::Sub }, d, ra, rb)
                    }
                }
                self.narrow(d, t);
            }
            BinOp::And | BinOp::Or | BinOp::Xor => {
                let (alu, imm) = match op {
                    BinOp::And => (AluOp::And, ImmOp::Andi),
                    BinOp::Or => (AluOp::Or, ImmOp::Ori),
                    _ => (AluOp::Xor, ImmOp::Xori),
                };
                match self.imm(b) {
                    Some(k) => self.alu_imm(imm, d, ra, k),
                    None => {
                        let rb = self.reg_or_zero(b);
                        self.alu(alu, d, ra, rb)
                    }
                }
            }
            BinOp::Mul => {
                let rb = self.reg_or_zero(b);
                self.alu(AluOp::Mul, d, ra, rb);
                self.narrow(d, t);
            }
            BinOp::Shl | BinOp::LShr | BinOp::AShr if t == Type::Ptr => self.shift_ptr(d, op, ra, b),
            BinOp::Shl | BinOp::LShr | BinOp::AShr => {
                let count = self.konst(b).map(|k| (k % bits as u64) as i32);
                // An `i8` or `i16` to shift right arithmetically: its sign first.
                let src = if op == BinOp::AShr && narrow {
                    let s = self.itmp();
                    self.sext(s, ra, bits);
                    s
                } else {
                    ra
                };
                match count {
                    Some(k) => {
                        let imm = match op {
                            BinOp::Shl => ImmOp::Slli,
                            BinOp::LShr => ImmOp::Srli,
                            _ => ImmOp::Srai,
                        };
                        self.alu_imm(imm, d, src, k)
                    }
                    None => {
                        let mut rb = self.reg(b);
                        if narrow {
                            rb = self.alu_imm_t(ImmOp::Andi, rb, bits as i32 - 1);
                        }
                        let alu = match op {
                            BinOp::Shl => AluOp::Sll,
                            BinOp::LShr => AluOp::Srl,
                            _ => AluOp::Sra,
                        };
                        self.alu(alu, d, src, rb)
                    }
                }
                if narrow && op != BinOp::LShr {
                    self.narrow(d, t);
                }
            }
            BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem => {
                if let Some(c) = self.konst(b)
                    && self.div_const(op, t, bits, d, ra, c)
                {
                    return;
                }
                let signed = matches!(op, BinOp::SDiv | BinOp::SRem);
                let div = match op {
                    BinOp::SDiv => DivOp::Div,
                    BinOp::UDiv => DivOp::Divu,
                    BinOp::SRem => DivOp::Rem,
                    _ => DivOp::Remu,
                };
                let (mut xa, mut xb) = (ra, self.reg(b));
                if signed && narrow {
                    let (ta, tb) = (self.itmp(), self.itmp());
                    self.sext(ta, xa, bits);
                    self.sext(tb, xb, bits);
                    (xa, xb) = (ta, tb);
                }
                let check = ryvex_codegen::cpu::checks_divisions();
                let min = (signed && check).then(|| (i32::MIN >> (32 - bits)) as i64);
                self.e(Inst::Div { op: div, word: false, dst: d, a: xa, b: xb, min, check });
                if signed && narrow {
                    self.narrow(d, t);
                }
            }
            _ => unreachable!("float operations are handled above"),
        }
    }

    /// A division or a remainder of `ra` (of `bits` bits, 32 or fewer) by
    /// the constant `c`, into `d`, by a multiplication (`mulh`, `mulhu`) and
    /// shifts (see [`divconst`]): `i8` and `i16` as divisions of 32 bits.
    /// `false`: the divisor is 0, or -1 for a signed division, which stay
    /// divisions.
    fn div_const(&mut self, op: BinOp, t: Type, bits: u32, d: Reg, ra: Reg, c: u64) -> bool {
        let signed = matches!(op, BinOp::SDiv | BinOp::SRem);
        let rem = matches!(op, BinOp::SRem | BinOp::URem);
        let c = if signed { t.sext(c) as u64 } else { c & ((1u64 << bits) - 1) };
        if divconst::plan(c, 32, signed).is_none() {
            return false;
        }
        let x = if signed && bits < 32 {
            let s = self.itmp();
            self.sext(s, ra, bits);
            s
        } else {
            ra
        };
        let r = divconst::emit(&mut Div { l: self }, x, c, 32, signed, rem).expect("a plan");
        self.mov(d, r);
        self.narrow(d, t);
        true
    }

    /// A shift of a `ptr`: by its count modulo 64, 0 from 32 on.
    fn shift_ptr(&mut self, d: Reg, op: BinOp, ra: Reg, b: Value) {
        let (alu, imm) = if op == BinOp::Shl { (AluOp::Sll, ImmOp::Slli) } else { (AluOp::Srl, ImmOp::Srli) };
        match self.konst(b).map(|k| k % 64) {
            Some(k) if k >= 32 => self.li(d, 0),
            Some(k) => self.alu_imm(imm, d, ra, k as i32),
            None => {
                let rb = self.reg(b);
                let shifted = self.alu_t(alu, ra, rb);
                // -1 below 32, 0 from 32 on.
                let big = self.alu_imm_t(ImmOp::Srli, rb, 5);
                let big = self.alu_imm_t(ImmOp::Andi, big, 1);
                let keep = self.alu_imm_t(ImmOp::Addi, big, -1);
                self.alu(AluOp::And, d, shifted, keep)
            }
        }
    }

    fn bin64(&mut self, v: Value, op: BinOp, a: Value, b: Value) {
        let (dl, dh) = self.pair(v);
        let (al, ah) = self.pair_or_zero(a);
        match op {
            BinOp::Add => {
                let (bl, bh) = self.pair_or_zero(b);
                let lo = self.alu_t(AluOp::Add, al, bl);
                let carry = self.alu_t(AluOp::Sltu, lo, al);
                let h = self.alu_t(AluOp::Add, ah, bh);
                self.alu(AluOp::Add, dh, h, carry);
                self.mov(dl, lo);
            }
            BinOp::Sub => {
                let (bl, bh) = self.pair_or_zero(b);
                let borrow = self.alu_t(AluOp::Sltu, al, bl);
                let h = self.alu_t(AluOp::Sub, ah, bh);
                self.alu(AluOp::Sub, dl, al, bl);
                self.alu(AluOp::Sub, dh, h, borrow);
            }
            BinOp::And | BinOp::Or | BinOp::Xor => {
                let (alu, imm) = match op {
                    BinOp::And => (AluOp::And, ImmOp::Andi),
                    BinOp::Or => (AluOp::Or, ImmOp::Ori),
                    _ => (AluOp::Xor, ImmOp::Xori),
                };
                let k = self.konst(b);
                let (bl, bh) = self.pair_or_zero(b);
                for (d, x, y, half) in [(dl, al, bl, k.map(|k| k as u32)), (dh, ah, bh, k.map(|k| (k >> 32) as u32))] {
                    match half.map(|h| h as i32).filter(|h| (-2048..2048).contains(h)) {
                        Some(h) => self.alu_imm(imm, d, x, h),
                        None => self.alu(alu, d, x, y),
                    }
                }
            }
            BinOp::Mul => {
                // lo(a) * lo(b) on 64 bits, plus the cross products in the
                // high half.
                let (bl, bh) = self.pair_or_zero(b);
                let high = self.alu_t(AluOp::Mulhu, al, bl);
                let c1 = self.alu_t(AluOp::Mul, al, bh);
                let c2 = self.alu_t(AluOp::Mul, ah, bl);
                let s = self.alu_t(AluOp::Add, high, c1);
                self.alu(AluOp::Mul, dl, al, bl);
                self.alu(AluOp::Add, dh, s, c2);
            }
            BinOp::Shl | BinOp::LShr | BinOp::AShr => match self.konst(b).map(|k| (k % 64) as i32) {
                Some(k) => self.shift64_const(op, (dl, dh), (al, ah), k),
                None => {
                    let n = self.reg(b);
                    self.shift64(op, (dl, dh), (al, ah), n)
                }
            },
            BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem => {
                let signed = matches!(op, BinOp::SDiv | BinOp::SRem);
                let rem = matches!(op, BinOp::SRem | BinOp::URem);
                let (al, ah) = self.pair(a);
                let (bl, bh) = self.pair(b);
                let flag = self.const_reg(rem as u32);
                let h = if signed { Helper::SDivMod } else { Helper::UDivMod };
                let args = vec![Opnd::Pair(al, ah), Opnd::Pair(bl, bh), Opnd::Word(flag)];
                self.helper(h, args, Opnd::Pair(dl, dh), Type::I64)
            }
            _ => unreachable!("float operations are not on i64"),
        }
    }

    /// A shift of an `i64` by a constant below 64.
    fn shift64_const(&mut self, op: BinOp, (dl, dh): (Reg, Reg), (al, ah): (Reg, Reg), k: i32) {
        if k == 0 {
            self.mov(dl, al);
            return self.mov(dh, ah);
        }
        match (op, k < 32) {
            (BinOp::Shl, true) => {
                let x = self.alu_imm_t(ImmOp::Slli, ah, k);
                let y = self.alu_imm_t(ImmOp::Srli, al, 32 - k);
                self.alu(AluOp::Or, dh, x, y);
                self.alu_imm(ImmOp::Slli, dl, al, k);
            }
            (BinOp::Shl, false) => {
                self.alu_imm(ImmOp::Slli, dh, al, k - 32);
                self.li(dl, 0);
            }
            (_, true) => {
                let x = self.alu_imm_t(ImmOp::Srli, al, k);
                let y = self.alu_imm_t(ImmOp::Slli, ah, 32 - k);
                self.alu(AluOp::Or, dl, x, y);
                let imm = if op == BinOp::LShr { ImmOp::Srli } else { ImmOp::Srai };
                self.alu_imm(imm, dh, ah, k);
            }
            (BinOp::LShr, false) => {
                self.alu_imm(ImmOp::Srli, dl, ah, k - 32);
                self.li(dh, 0);
            }
            (_, false) => {
                self.alu_imm(ImmOp::Srai, dl, ah, k - 32);
                self.alu_imm(ImmOp::Srai, dh, ah, 31);
            }
        }
    }

    /// A shift of an `i64` by the count in `n` (modulo 64), without
    /// branches: the halves for a count below 32 and for one from 32 on,
    /// one chosen by a mask. `sll`, `srl` and `sra` read the count modulo
    /// 32; `x >> 1 >> (31 - n)` is `x >> (32 - n)`, and 0 for a count of 0.
    fn shift64(&mut self, op: BinOp, (dl, dh): (Reg, Reg), (al, ah): (Reg, Reg), n: Reg) {
        let inverse = self.alu_imm_t(ImmOp::Xori, n, -1);
        let big = self.alu_imm_t(ImmOp::Srli, n, 5);
        let big = self.alu_imm_t(ImmOp::Andi, big, 1);
        // `small` is -1 below 32, 0 from 32 on; `large` the opposite.
        let small = self.alu_imm_t(ImmOp::Addi, big, -1);
        let large = self.alu_t(AluOp::Sub, zero(), big);
        if op == BinOp::Shl {
            let x = self.alu_t(AluOp::Sll, ah, n);
            let y = self.alu_imm_t(ImmOp::Srli, al, 1);
            let y = self.alu_t(AluOp::Srl, y, inverse);
            let high = self.alu_t(AluOp::Or, x, y);
            let low = self.alu_t(AluOp::Sll, al, n);
            let h1 = self.alu_t(AluOp::And, high, small);
            let h2 = self.alu_t(AluOp::And, low, large);
            self.alu(AluOp::Or, dh, h1, h2);
            self.alu(AluOp::And, dl, low, small);
            return;
        }
        let x = self.alu_t(AluOp::Srl, al, n);
        let y = self.alu_imm_t(ImmOp::Slli, ah, 1);
        let y = self.alu_t(AluOp::Sll, y, inverse);
        let low = self.alu_t(AluOp::Or, x, y);
        let high = self.alu_t(if op == BinOp::LShr { AluOp::Srl } else { AluOp::Sra }, ah, n);
        let l1 = self.alu_t(AluOp::And, low, small);
        let l2 = self.alu_t(AluOp::And, high, large);
        self.alu(AluOp::Or, dl, l1, l2);
        if op == BinOp::LShr {
            self.alu(AluOp::And, dh, high, small);
        } else {
            let sign = self.alu_imm_t(ImmOp::Srai, ah, 31);
            let h1 = self.alu_t(AluOp::And, high, small);
            let h2 = self.alu_t(AluOp::And, sign, large);
            self.alu(AluOp::Or, dh, h1, h2);
        }
    }

    fn cast(&mut self, v: Value, op: CastOp, a: Value) {
        let (from, to) = (self.ty(a), self.ty(v));
        match op {
            CastOp::Zext => {
                let ra = self.reg(a);
                if to == Type::I64 {
                    let (dl, dh) = self.pair(v);
                    self.mov(dl, ra);
                    self.li(dh, 0);
                } else {
                    let d = self.reg(v);
                    self.mov(d, ra)
                }
            }
            CastOp::Sext => {
                let ra = self.reg(a);
                if to == Type::I64 && from == Type::Ptr {
                    // An address is never negative.
                    let (dl, dh) = self.pair(v);
                    self.mov(dl, ra);
                    self.li(dh, 0);
                } else if to == Type::I64 {
                    let (dl, dh) = self.pair(v);
                    self.sext(dl, ra, from.bits());
                    self.alu_imm(ImmOp::Srai, dh, dl, 31);
                } else {
                    let d = self.reg(v);
                    self.sext(d, ra, from.bits());
                    self.narrow(d, to)
                }
            }
            CastOp::Trunc => {
                let ra = self.reg(a);
                let d = self.reg(v);
                self.zext(d, ra, to.bits().min(32))
            }
            CastOp::Bitcast => self.bitcast(v, from, to, a),
            CastOp::SIToF | CastOp::UIToF => {
                let double = to == Type::F64;
                let signed = op == CastOp::SIToF;
                let d = self.reg(v);
                if from == Type::I64 {
                    let (lo, hi) = self.pair(a);
                    let flag = self.const_reg(!signed as u32);
                    let (h, result) =
                        if double { (Helper::ToF64, Opnd::F64(d)) } else { (Helper::ToF32, Opnd::F32(d)) };
                    return self.helper(h, vec![Opnd::Pair(lo, hi), Opnd::Word(flag)], result, to);
                }
                let ra = self.reg(a);
                let (kind, src) = match from {
                    // An address is never negative.
                    Type::Ptr => (IntKind::Wu, ra),
                    Type::I32 if signed => (IntKind::W, ra),
                    Type::I32 => (IntKind::Wu, ra),
                    _ if signed => {
                        let s = self.itmp();
                        self.sext(s, ra, from.bits());
                        (IntKind::W, s)
                    }
                    _ => (IntKind::W, ra),
                };
                self.e(Inst::CvtIF { double, from: kind, dst: d, src })
            }
            CastOp::FToSI | CastOp::FToUI => {
                let double = from == Type::F64;
                let signed = op == CastOp::FToSI;
                let src = self.reg(a);
                if matches!(to, Type::I64 | Type::Ptr) {
                    // As 64 bits; an address holds the low half.
                    let x = if double {
                        src
                    } else {
                        let x = self.tmp(Class::Float);
                        self.e(Inst::CvtFF { to_double: true, dst: x, src });
                        x
                    };
                    let flag = self.const_reg(!signed as u32);
                    let result = if to == Type::I64 {
                        let (lo, hi) = self.pair(v);
                        Opnd::Pair(lo, hi)
                    } else {
                        let lo = self.reg(v);
                        Opnd::Pair(lo, self.itmp())
                    };
                    return self.helper(Helper::FromF64, vec![Opnd::F64(x), Opnd::Word(flag)], result, Type::I64);
                }
                let d = self.reg(v);
                self.e(Inst::FToI { double, signed, bits: to.bits(), dst: d, src })
            }
            CastOp::FExt | CastOp::FTrunc => {
                let (d, ra) = (self.reg(v), self.reg(a));
                self.e(Inst::CvtFF { to_double: op == CastOp::FExt, dst: d, src: ra })
            }
        }
    }

    fn bitcast(&mut self, v: Value, from: Type, to: Type, a: Value) {
        match (from, to) {
            (Type::I64 | Type::Ptr, Type::F64) => {
                let (lo, hi) = if from == Type::I64 { self.pair(a) } else { (self.reg(a), zero()) };
                let d = self.reg(v);
                self.f64_from_words(d, lo, hi)
            }
            (Type::F64, Type::I64 | Type::Ptr) => {
                let ra = self.reg(a);
                let (lo, hi) = self.f64_to_words(ra);
                if to == Type::I64 {
                    let (dl, dh) = self.pair(v);
                    self.mov(dl, lo);
                    self.mov(dh, hi);
                } else {
                    let d = self.reg(v);
                    self.mov(d, lo)
                }
            }
            (Type::F32, Type::F32) | (Type::F64, Type::F64) => {
                let (d, ra) = (self.reg(v), self.reg(a));
                self.e(Inst::FMov { dst: d, src: ra })
            }
            (Type::F32, _) => {
                let (d, ra) = (self.reg(v), self.reg(a));
                self.e(Inst::MovFI { double: false, dst: d, src: ra });
                if to == Type::I64 {
                    let (_, dh) = self.pair(v);
                    self.li(dh, 0);
                }
            }
            (_, Type::F32) => {
                let (d, ra) = (self.reg(v), self.reg(a));
                self.e(Inst::MovIF { double: false, dst: d, src: ra })
            }
            (Type::I64, Type::I64) => {
                let ((dl, dh), (al, ah)) = (self.pair(v), self.pair(a));
                self.mov(dl, al);
                self.mov(dh, ah);
            }
            // An address as an `i64`: the upper half clear.
            (_, Type::I64) => {
                let ra = self.reg(a);
                let (dl, dh) = self.pair(v);
                self.mov(dl, ra);
                self.li(dh, 0);
            }
            // `i64` to `ptr`: the low half; the others are of the same
            // width.
            _ => {
                let (d, ra) = (self.reg(v), self.reg(a));
                self.mov(d, ra)
            }
        }
    }

    /// The registers and condition of a branch on `a cond b`.
    fn branch_cond(&mut self, c: ICond, a: Value, b: Value) -> (Cond, Reg, Reg) {
        let t = self.ty(a);
        if t == Type::I64 {
            let r = self.icmp64(c, a, b);
            return (Cond::Ne, r, zero());
        }
        let c = if t == Type::Ptr { unsigned(c) } else { c };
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
        let mut temps = vec![];
        for (phi, src) in moves {
            let t = self.ty(phi);
            if t == Type::I64 {
                let (sl, sh) = self.pair(src);
                let (tl, th) = (self.itmp(), self.itmp());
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
    }

    /// A jump to the block of `table` of the value `x`, or to `default`: the
    /// distance of the value from the start of the table, as an integer
    /// without a sign, is below the length of the table for the values in it
    /// only. For an `i64`, its high half is then 0.
    fn jump_table(&mut self, x: Value, table: &Table, default: Block) {
        let other = self.block_index(default);
        let low = table.low as u32;
        let (r, high) = if self.ty(x) == Type::I64 {
            let (r, high) = self.pair(x);
            (r, Some(high))
        } else {
            (self.reg(x), None)
        };
        let index = if low == 0 {
            r
        } else if let Some(minus) = Some(low.wrapping_neg() as i32).filter(|k| (-2048..2048).contains(k)) {
            self.alu_imm_t(ImmOp::Addi, r, minus)
        } else {
            let k = self.const_reg(low);
            self.alu_t(AluOp::Sub, r, k)
        };
        if let Some(high) = high {
            // The high half less that of the start, and less the borrow of
            // the low half, which is below that of the start then.
            let mut rest = high;
            if table.low >> 32 != 0 {
                let k = self.const_reg((table.low >> 32) as u32);
                rest = self.alu_t(AluOp::Sub, rest, k);
            }
            if low != 0 {
                let k = self.const_reg(low);
                let borrow = self.alu_t(AluOp::Sltu, r, k);
                rest = self.alu_t(AluOp::Sub, rest, borrow);
            }
            self.e(Inst::Branch { cond: Cond::Ne, a: rest, b: zero(), target: other });
        }
        let len = self.const_reg(table.blocks.len() as u32);
        self.e(Inst::Branch { cond: Cond::Geu, a: index, b: len, target: other });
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
                let opnds: Vec<Opnd> = values.iter().map(|&x| self.opnd(x)).collect();
                let types: Vec<Type> = opnds.iter().map(|o| o.ty()).collect();
                let locs = result_locs(&types).expect("results refused before lowering");
                let mut rets = vec![];
                for (o, parts) in opnds.into_iter().zip(locs) {
                    let words = match o {
                        Opnd::F32(r) | Opnd::F64(r) => {
                            let [Part::Fpr(p)] = parts[..] else { unreachable!("the place of a float result") };
                            self.e(Inst::FMov { dst: Reg::phys(p), src: r });
                            rets.push(Reg::phys(p));
                            continue;
                        }
                        Opnd::Word(r) => vec![r],
                        Opnd::Pair(lo, hi) => vec![lo, hi],
                    };
                    for (p, w) in parts.into_iter().zip(words) {
                        match p {
                            Part::Gpr(g) => {
                                self.mov(Reg::phys(g), w);
                                rets.push(Reg::phys(g));
                            }
                            Part::Fpr(p) => {
                                self.e(Inst::MovIF { double: false, dst: Reg::phys(p), src: w });
                                rets.push(Reg::phys(p));
                            }
                            Part::Stack(_) => unreachable!("results are in registers"),
                        }
                    }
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
                    self.code.early.push(self.p.copied(b, to, &[&self.lo, &self.hi]));
                }
                let (cond, x, y) = if self.fused[c.index()] {
                    let I::Icmp(cond, a, b) = f.inst(c).clone() else { unreachable!() };
                    self.branch_cond(cond, a, b)
                } else {
                    let r = self.truth(c);
                    (Cond::Ne, r, zero())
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
                if let Some(table) = self.p.table(&cases, default) {
                    return self.jump_table(x, &table, default);
                }
                for (k, to) in cases {
                    // A case with bits above the type never matches a value.
                    if k & !Lower::mask(t) != 0 {
                        continue;
                    }
                    let target = self.block_index(to);
                    if t == Type::I64 {
                        let (xl, xh) = self.pair(x);
                        let (kl, kh) = (self.const_reg(k as u32), self.const_reg((k >> 32) as u32));
                        let u = self.alu_t(AluOp::Xor, xl, kl);
                        let w = self.alu_t(AluOp::Xor, xh, kh);
                        let any = self.alu_t(AluOp::Or, u, w);
                        self.e(Inst::Branch { cond: Cond::Eq, a: any, b: zero(), target });
                    } else {
                        let r = self.reg(x);
                        let rk = self.const_reg(k as u32);
                        self.e(Inst::Branch { cond: Cond::Eq, a: r, b: rk, target });
                    }
                }
                let target = self.block_index(default);
                self.e(Inst::Jump { target })
            }
            Term::Trap | Term::Unreachable => self.e(Inst::Trap),
            Term::Invoke(..) | Term::Resume(_) => unreachable!("refused before lowering"),
        }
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

/// The operations of a division of 32 bits by a constant (see
/// [`divconst::emit`]).
struct Div<'a, 'b> {
    l: &'a mut Lower<'b>,
}

impl divconst::Emitter for Div<'_, '_> {
    type Reg = Reg;

    fn constant(&mut self, c: u64) -> Reg {
        self.l.const_reg(c as u32)
    }

    fn op(&mut self, op: Op, a: Reg, b: Reg) -> Reg {
        let alu = match op {
            Op::Add => AluOp::Add,
            Op::Sub => AluOp::Sub,
            Op::Mul => AluOp::Mul,
            Op::And => AluOp::And,
        };
        self.l.alu_t(alu, a, b)
    }

    fn shift_right(&mut self, arith: bool, a: Reg, k: u32) -> Reg {
        let dst = self.l.itmp();
        self.l.alu_imm(if arith { ImmOp::Srai } else { ImmOp::Srli }, dst, a, k as i32);
        dst
    }

    fn mul_high(&mut self, signed: bool, a: Reg, b: Reg, k: u32) -> Reg {
        let h = self.l.alu_t(if signed { AluOp::Mulh } else { AluOp::Mulhu }, a, b);
        if k == 0 { h } else { self.shift_right(signed, h, k) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_of_the_convention() {
        use Part::*;
        use Type::*;
        // An i64 in an aligned pair or not: any two registers that follow.
        let (locs, stack) = classify(&[I32, I64, F64, I64, I64, I64, I8]);
        assert_eq!(
            locs,
            [
                vec![Gpr(A0)],
                vec![Gpr(A0 + 1), Gpr(A0 + 2)],
                vec![Fpr(FA0)],
                vec![Gpr(A0 + 3), Gpr(A0 + 4)],
                vec![Gpr(A0 + 5), Gpr(A0 + 6)],
                // Split: the low half in a7, the high one on the stack.
                vec![Gpr(A7), Stack(0)],
                vec![Stack(4)],
            ]
        );
        assert_eq!(stack, 8);
        // Floats beyond fa7 go to the integer registers, then the stack, an
        // f64 aligned to 8 there.
        let mut types = vec![F64; 8];
        types.extend([F64, F32, F64, F64, I32, F64]);
        let (locs, stack) = classify(&types);
        assert_eq!(locs[8], [Gpr(A0), Gpr(A0 + 1)]);
        assert_eq!(locs[9], [Gpr(A0 + 2)]);
        assert_eq!(locs[10], [Gpr(A0 + 3), Gpr(A0 + 4)]);
        assert_eq!(locs[11], [Gpr(A0 + 5), Gpr(A0 + 6)]);
        assert_eq!(locs[12], [Gpr(A7)]);
        assert_eq!(locs[13], [Stack(0), Stack(4)]);
        assert_eq!(stack, 8);
        let (locs, stack) = classify(&[I32, I32, I32, I32, I32, I32, I32, I32, I32, I64]);
        assert_eq!((&locs[8], &locs[9], stack), (&vec![Stack(0)], &vec![Stack(8), Stack(12)], 16));
    }

    #[test]
    fn results_beyond_the_registers() {
        use Part::*;
        use Type::*;
        let locs = result_locs(&[I64, F64, I64, I32, I64, I64, F32, I16]).unwrap();
        assert_eq!(
            locs,
            [
                vec![Gpr(A0), Gpr(A0 + 1)],
                vec![Fpr(FA0)],
                vec![Gpr(A0 + 2), Gpr(A0 + 3)],
                vec![Gpr(A0 + 4)],
                vec![Gpr(A0 + 5), Gpr(A0 + 6)],
                vec![Fpr(FA0 + 1), Fpr(FA0 + 2)],
                vec![Fpr(FA0 + 3)],
                vec![Gpr(A7)],
            ]
        );
        assert!(result_locs(&[I32; 16]).is_some());
        assert!(result_locs(&[I32; 17]).is_none());
        assert!(result_locs(&[F64; 9]).is_none());
        assert!(result_locs(&[I64, I64, I64, I64, I64, I64, I64, I64]).is_some());
        assert!(result_locs(&[I64, I64, I64, I64, I64, I64, I64, I64, F32]).is_none());
    }
}
