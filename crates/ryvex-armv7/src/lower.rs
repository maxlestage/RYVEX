//! Instruction selection: from the IR to ARMv7 instructions on virtual
//! registers.
//!
//! How values live in registers:
//!
//! - `i8` and `i16` are zero-extended in a 32-bit register: operations that
//!   could set the upper bits (add, sub, mul, shl, neg, not, signed
//!   division) clear them after;
//! - `i32` and `ptr` fill a register (a `ptr` is a 32-bit address, never
//!   negative: its signed operations are unsigned ones, and a shift by 32 or
//!   more leaves 0, as the shifts by a register do);
//! - `i64` is a pair of registers, the low half and the high half: carries
//!   by the flags (`adds`/`adc`, `subs`/`sbc`), products by `umull`, shifts
//!   by a variable count without branches (a shift by a register of 32 or
//!   more gives 0). Its divisions and its conversions to and from floats call
//!   functions of [`ryvex_codegen::int64`];
//! - `f32` and `f64` are in `d` registers, an `f32` in the low half.
//!
//! ARMv7-A has no integer division (only some of its processors do): a
//! division of 32 bits divides the two integers converted to `f64`, exactly,
//! and truncates the quotient (an integer of 32 bits over another, the
//! error of the rounding is below the distance to the next integer); the
//! remainder is `a - q * b`. Division by zero and `MIN / -1` trap first.
//!
//! The loads and stores of floats are `vldr` and `vstr` where the IR
//! promises an address aligned to 4 at least ([`Function::trusted_aligned`]:
//! an access that says nothing is aligned on its size, as clang takes those
//! of C); the others (the members of packed structures, the accesses of
//! WebAssembly that only hint their alignment) go through integer
//! registers: `ldr` and `str` take any address, `vldr` and `vstr` a
//! multiple of 4 only.
//!
//! A product of floats that only an addition or a subtraction of the same
//! block reads is accumulated there ([`Lower::fuse_products`]): `vmla`,
//! `vmls` or `vnmls`, which round the product before the sum as `vmul` and
//! `vadd` do, as clang writes them for VFPv3.
//!
//! A comparison that only branches and selects read, in its block or in
//! others, is made again before each of them (`Lower::fuse_comparisons`),
//! as clang does: the flags of a comparison are read in the block that
//! sets them, never kept as a 0 or a 1 compared again with 0. A float
//! constant is `vmov` of 8 bits where VFPv3 holds it, else in A32 `vldr`
//! from the pool after the function ([`Inst::FConst`]); in Thumb-2, whose
//! functions are aligned to 2 bytes only, the others are made of the
//! integers of their bits.
//!
//! The AAPCS-VFP convention: integers in r0 to r3, an `i64` in an even pair
//! (r0:r1 or r2:r3) or on the stack aligned to 8, never split; an `f32` in
//! the first free `s` register of s0 to s15 (filling a hole left by an
//! `f64`), an `f64` in the first free `d` of d0 to d7; once a float does not
//! fit, every other float goes on the stack. A result is in r0 (r0 and r1
//! for an `i64`), s0 or d0. Further results (the IR's `result`), which C
//! does not have, follow in the registers left of r0 to r3 and in d1 to d7
//! (one `d` each, an `f32` in its low half), then on the stack after the
//! arguments, where the caller leaves room for them.
//!
//! The soft-float convention of Android (`armeabi-v7a`, clang's
//! `-mfloat-abi=softfp`: [`lower`] with `soft`) passes and returns each
//! float as the integer of its bits, in the core registers and on the
//! stack: an `f32` as an `i32`, an `f64` as an `i64` (an even pair, or 8
//! bytes of the stack at a multiple of 8), as the base standard of the AAPCS
//! has them ([`in_core_registers`]); the code computes them in the `d`
//! registers all the same.
//!
//! For Thumb-2 ([`lower`] with `thumb`), the constants an instruction holds
//! are those of [`thumb::thumb_imm`] (and the 12 bits of `addw` and `subw`
//! for an addition), the offsets of a load or a store -255 to 4095: the
//! instructions are the same.

use crate::NAMES;
use crate::inst::thumb::thumb_imm;
use crate::inst::*;
use ryvex_codegen::divconst::{self, Op};
use ryvex_codegen::int64::Helper;
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{Access, Class, MachInst, Reg, VBlock, VCode};
use ryvex_codegen::srcmap::Origin;
use ryvex_codegen::switches::Table;
use ryvex_ir::{BinOp, Block, CastOp, FCond, Function, ICond, Inst as I, SysOp, Term, Type, UnOp, Value};

pub struct Lowered {
    pub code: VCode<Inst>,
    /// (size, alignment) of the slots of the IR.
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

/// Where a part of an argument or a result is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// An integer register: the whole value, or one of the words of an
    /// `i64`.
    Gpr(u8),
    /// An `s` register (0 to 15): an `f32`.
    S(u8),
    /// A `d` register (0 to 7): an `f64`.
    D(u8),
    /// The stack, this many bytes above the stack pointer of the call: the
    /// whole value (a float), or a word.
    Stack(u32),
}

/// The AAPCS-VFP convention: where each argument goes (the words of an
/// `i64`, low first), and the bytes they take on the stack.
pub fn classify(types: &[Type]) -> (Vec<Vec<Part>>, u32) {
    let (mut ncrn, mut stack) = (0u8, 0u32);
    // The `s` registers taken; all once a float went to the stack.
    let mut taken = [false; 16];
    let locs = types
        .iter()
        .map(|&t| match t {
            Type::F32 => match taken.iter().position(|&x| !x) {
                Some(s) => {
                    taken[s] = true;
                    vec![Part::S(s as u8)]
                }
                None => {
                    stack += 4;
                    vec![Part::Stack(stack - 4)]
                }
            },
            Type::F64 => match (0..8).find(|&d| !taken[2 * d] && !taken[2 * d + 1]) {
                Some(d) => {
                    taken[2 * d] = true;
                    taken[2 * d + 1] = true;
                    vec![Part::D(d as u8)]
                }
                None => {
                    taken = [true; 16];
                    stack = stack.next_multiple_of(8) + 8;
                    vec![Part::Stack(stack - 8)]
                }
            },
            Type::I64 => {
                ncrn = ncrn.next_multiple_of(2);
                if ncrn <= 2 {
                    ncrn += 2;
                    vec![Part::Gpr(R0 + ncrn - 2), Part::Gpr(R0 + ncrn - 1)]
                } else {
                    ncrn = 4;
                    stack = stack.next_multiple_of(8) + 8;
                    vec![Part::Stack(stack - 8), Part::Stack(stack - 4)]
                }
            }
            _ if ncrn < 4 => {
                ncrn += 1;
                vec![Part::Gpr(R0 + ncrn - 1)]
            }
            _ => {
                stack += 4;
                vec![Part::Stack(stack - 4)]
            }
        })
        .collect();
    (locs, stack)
}

/// The types the calls of the soft-float convention place the values of
/// `types` as: each float as the integer of its size.
pub fn in_core_registers(types: &[Type]) -> Vec<Type> {
    types
        .iter()
        .map(|&t| match t {
            Type::F32 => Type::I32,
            Type::F64 => Type::I64,
            t => t,
        })
        .collect()
}

/// Where the results of a function are: integers in r0 to r3 (an `i64` in
/// two of them), then each float, or each integer left, in the next of d0 to
/// d7 (an `f32` or a word in the low half, an `i64` in the whole register).
/// `None` when they do not fit: such a function is refused, since a caller
/// that reads only the first results could not reserve the place of the
/// others on its stack.
pub fn result_locs(types: &[Type]) -> Option<Vec<Vec<Part>>> {
    let (mut ni, mut nd) = (0u8, 0u8);
    let mut next_d = || {
        nd += 1;
        (nd <= 8).then_some(nd - 1)
    };
    types
        .iter()
        .map(|&t| match t {
            Type::I64 if ni <= 2 => {
                ni += 2;
                Some(vec![Part::Gpr(R0 + ni - 2), Part::Gpr(R0 + ni - 1)])
            }
            Type::I64 | Type::F64 => next_d().map(|d| vec![Part::D(d)]),
            Type::F32 => next_d().map(|d| vec![Part::S(2 * d)]),
            _ if ni < 4 => {
                ni += 1;
                Some(vec![Part::Gpr(R0 + ni - 1)])
            }
            _ => next_d().map(|d| vec![Part::S(2 * d)]),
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

/// The physical `d` register of a part in float registers.
fn dphys(p: Part) -> Reg {
    match p {
        Part::S(s) => Reg::phys(D0 + s / 2),
        Part::D(d) => Reg::phys(D0 + d),
        _ => unreachable!("a part in a float register"),
    }
}

struct Lower<'a> {
    p: &'a Prepared,
    code: VCode<Inst>,
    /// The tables of jumps so far.
    tables: usize,
    lo: Vec<Option<Reg>>,
    hi: Vec<Option<Reg>>,
    slots: Vec<(u32, u32)>,
    slot_values: Vec<(u32, Value)>,
    out: Vec<Inst>,
    outgoing: u32,
    /// Comparisons folded into the branch that reads them, and addresses
    /// folded into the loads and stores that read them ([`Lower::folded`]):
    /// not computed.
    fused: Vec<bool>,
    /// For an address `base + k` that only loads and stores read, `base`
    /// and `k`: each reaches `base` at its offset plus `k`.
    folded: Vec<Option<(Value, i32)>>,
    /// For an addition or a subtraction of floats that reads a product
    /// only it reads ([`Lower::fuse_products`]): the product (not computed
    /// alone), the accumulation, and the other operand.
    products: Vec<Option<(Value, MulAcc, Value)>>,
    /// The soft-float convention: floats cross calls in the core registers
    /// and on the stack ([`in_core_registers`]).
    soft: bool,
    /// The code is Thumb-2: the constants and the offsets its instructions
    /// hold.
    thumb: bool,
    /// The processor has VFP, which divides integers ([`Lower::div32`]).
    vfp: bool,
    /// It has VFPv3 (ARMv7-A with VFP), whose `vmov` holds some float
    /// constants ([`vfp_imm`]).
    vfp3: bool,
    /// The loads and stores of a slot reach it from fp or sp
    /// ([`Lower::frame_slot`]); not in Thumb-2 in a frame of more than
    /// [`NEAR_SLOTS`] bytes of slots, where most of them are beyond the
    /// 4 KiB above sp an instruction reaches: there, the address of a slot
    /// is a value, read back from near sp.
    slot_access: bool,
}

/// See [`Lower::slot_access`].
const NEAR_SLOTS: u64 = 3072;

/// Lowers a function, in the AAPCS-VFP convention, or with `soft` in that
/// of soft float; for Thumb-2 with `thumb`.
pub fn lower(p: &Prepared, soft: bool, thumb: bool) -> Lowered {
    let f = &p.func;
    let mut l = Lower {
        p,
        tables: 0,
        code: VCode { blocks: vec![], classes: vec![], early: vec![] },
        lo: vec![None; f.insts.len()],
        hi: vec![None; f.insts.len()],
        slots: vec![],
        slot_values: vec![],
        out: vec![],
        outgoing: 0,
        fused: vec![false; f.insts.len()],
        folded: vec![None; f.insts.len()],
        products: vec![None; f.insts.len()],
        soft,
        thumb,
        vfp: ryvex_codegen::arm::current().vfp,
        vfp3: ryvex_codegen::arm::current().vfp && ryvex_codegen::arm::current().level.has_v7(),
        slot_access: true,
    };
    if thumb {
        let slots = f.blocks.iter().flat_map(|b| &b.insts).map(|&v| match f.inst(v) {
            I::Slot { size, .. } => u64::from(*size).next_multiple_of(8),
            _ => 0,
        });
        l.slot_access = slots.sum::<u64>() <= NEAR_SLOTS;
    }
    l.fold_addresses();
    l.fuse_comparisons();
    // A truncation stored: the store takes the wider register.
    for x in ryvex_codegen::unaligned::stored_truncations(f, &p.uses, 32) {
        l.fused[x.index()] = true;
    }
    for (bi, &b) in p.order.iter().enumerate() {
        let mut marks = p.marks(b);
        if bi == 0 {
            l.params();
        }
        let data = f.block(b);
        l.fuse_products(&data.insts);
        for &v in &data.insts {
            if !l.fused[v.index()] {
                // A product accumulated has its place where its sum is, a
                // comparison made again where its select is.
                if let Some((m, ..)) = l.products[v.index()] {
                    marks.mark(&l.out, Origin::Inst(m));
                }
                if let I::Select(c, ..) = *f.inst(v)
                    && l.fused[c.index()]
                {
                    marks.mark(&l.out, Origin::Inst(c));
                }
                marks.mark(&l.out, Origin::Inst(v));
                l.inst(v);
            }
        }
        // And where its branch is.
        if let Term::Br(c, ..) = data.term
            && l.fused[c.index()]
        {
            marks.mark(&l.out, Origin::Inst(c));
        }
        marks.mark(&l.out, p.end(b));
        l.term(b);
        p.block_done();
        let succs = data.term.successors().iter().map(|s| p.cfg.order[s.index()]).collect();
        let insts = std::mem::take(&mut l.out);
        l.code.blocks.push(VBlock { insts, succs, marks: marks.0 });
    }
    // The words of the values of the IR stay, read or not: a debugger shows
    // them where the IR has them, as on the other targets.
    let mut kept = vec![false; l.code.classes.len()];
    for r in l.lo.iter().chain(&l.hi).flatten().filter(|r| r.is_virt()) {
        kept[r.vindex()] = true;
    }
    without_dead_code(&mut l.code, &kept);
    Lowered { code: l.code, slots: l.slots, slot_values: l.slot_values, outgoing: l.outgoing, values: l.lo, high: l.hi }
}

/// Whether an instruction only computes the registers it writes: taken out
/// when nobody reads them.
fn pure(inst: &Inst) -> bool {
    matches!(
        inst,
        Inst::Alu { s: false, .. }
            | Inst::Mov { .. }
            | Inst::MovOp { .. }
            | Inst::Bits { .. }
            | Inst::LoadImm { .. }
            | Inst::SetCond { .. }
            | Inst::Mul { .. }
            | Inst::Umull { .. }
            | Inst::Smull { .. }
            | Inst::Ext { .. }
            | Inst::Sat { .. }
            | Inst::ShiftReg { .. }
            | Inst::LeaFrame { .. }
            | Inst::LeaSym { .. }
            | Inst::LoadGot { .. }
            | Inst::FAlu { .. }
            | Inst::FUn { .. }
            | Inst::FMov { .. }
            | Inst::FConst { .. }
            | Inst::CvtFF { .. }
            | Inst::CvtIF { .. }
            | Inst::CvtFI { .. }
            | Inst::MovIF { .. }
            | Inst::MovFI { .. }
            | Inst::MovIF64 { .. }
            | Inst::FExtractHigh { .. }
    )
}

/// Takes out the instructions whose results nobody reads, until there are
/// none, but for the registers that are `kept` (by their index): those of
/// the values of the IR. An operation whose flags nobody reads then stops
/// setting them, and a product whose high half nobody reads (a register of
/// its own) is a `mul`.
fn without_dead_code(code: &mut VCode<Inst>, kept: &[bool]) {
    loop {
        let mut reads = vec![0u32; code.classes.len()];
        for inst in code.blocks.iter_mut().flat_map(|b| b.insts.iter_mut()) {
            inst.regs(&mut |r, a| {
                if r.is_virt() && a != Access::Def {
                    reads[r.vindex()] += 1;
                }
            });
        }
        let unread = |r: &Reg| r.is_virt() && reads[r.vindex()] == 0 && !kept[r.vindex()];
        let mut changed = false;
        for b in &mut code.blocks {
            let live = crate::inst::thumb::flags_live_after(&b.insts);
            for (inst, live) in b.insts.iter_mut().zip(live) {
                match inst {
                    Inst::Alu { s, .. } if *s && !live => {
                        *s = false;
                        changed = true;
                    }
                    Inst::Umull { lo, hi, a, b } | Inst::Smull { lo, hi, a, b } if unread(hi) && !unread(lo) => {
                        *inst = Inst::Mul { dst: *lo, a: *a, b: *b };
                        changed = true;
                    }
                    _ => {}
                }
            }
            let dead = |inst: &Inst| {
                let mut all = pure(inst);
                inst.clone().regs(&mut |r, a| all &= a == Access::Use || unread(r));
                all
            };
            if !b.insts.iter().any(dead) {
                continue;
            }
            changed = true;
            // Where each instruction of before is now: the marks of one taken
            // out go to the next.
            let mut starts = Vec::with_capacity(b.insts.len() + 1);
            let mut kept = Vec::with_capacity(b.insts.len());
            for inst in std::mem::take(&mut b.insts) {
                starts.push(kept.len() as u32);
                if !dead(&inst) {
                    kept.push(inst);
                }
            }
            starts.push(kept.len() as u32);
            for m in &mut b.marks {
                m.0 = starts[(m.0 as usize).min(starts.len() - 1)];
            }
            b.insts = kept;
        }
        if !changed {
            return;
        }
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

    fn itmp(&mut self) -> Reg {
        self.code.new_reg(Class::Int)
    }

    fn ftmp(&mut self) -> Reg {
        self.code.new_reg(Class::Float)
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

    fn li(&mut self, dst: Reg, k: u32) {
        self.e(Inst::LoadImm { dst, imm: k })
    }

    /// Whether an instruction holds the constant `k` as its second operand.
    fn fits(&self, k: u32) -> bool {
        if self.thumb { thumb_imm(k).is_some() } else { imm_fits(k).is_some() }
    }

    /// Whether a load or a store of `op` holds the offset `off`.
    fn mem_fits(&self, op: MemOp, off: i32) -> bool {
        if self.thumb { (-255..=4095).contains(&off) } else { op.fits(off) }
    }

    /// A register holding `k`.
    fn const_reg(&mut self, k: u32) -> Reg {
        let r = self.itmp();
        self.li(r, k);
        r
    }

    /// A second operand of `k`: the constant when an instruction holds it.
    fn op2_const(&mut self, k: u32) -> Op2 {
        if self.fits(k) { Op2::Imm(k) } else { Op2::Reg(self.const_reg(k)) }
    }

    /// The second operand of a value of 32 bits or less.
    fn op2(&mut self, v: Value) -> Op2 {
        match self.konst(v) {
            Some(k) if self.fits(k as u32) => Op2::Imm(k as u32),
            _ => Op2::Reg(self.reg(v)),
        }
    }

    fn alu(&mut self, op: AluOp, dst: Reg, a: Reg, b: Op2) {
        self.e(Inst::Alu { op, s: false, dst, a, b })
    }

    /// `op` into a new register.
    fn alu_t(&mut self, op: AluOp, a: Reg, b: Op2) -> Reg {
        let d = self.itmp();
        self.alu(op, d, a, b);
        d
    }

    fn mov(&mut self, dst: Reg, src: Reg) {
        self.e(Inst::Mov { dst, src })
    }

    fn mov_t(&mut self, t: Type, dst: Reg, src: Reg) {
        if t.is_float() { self.e(Inst::FMov { dst, src }) } else { self.mov(dst, src) }
    }

    /// `dst = src` shifted by a constant (0 is a copy).
    fn shift_imm(&mut self, dst: Reg, src: Reg, sh: Shift, k: u32) {
        if k == 0 {
            self.mov(dst, src)
        } else {
            self.e(Inst::MovOp { not: false, dst, src: Op2::Shifted(src, sh, k as u8) })
        }
    }

    fn shift_imm_t(&mut self, src: Reg, sh: Shift, k: u32) -> Reg {
        let d = self.itmp();
        self.shift_imm(d, src, sh, k);
        d
    }

    fn shift_reg_t(&mut self, op: Shift, src: Reg, amount: Reg) -> Reg {
        let d = self.itmp();
        self.e(Inst::ShiftReg { op, dst: d, src, amount });
        d
    }

    /// Clears the bits of `src` above `bits`, into `dst`.
    fn zext(&mut self, dst: Reg, src: Reg, bits: u32) {
        match bits {
            8 => self.e(Inst::Ext { op: Ext::Uxtb, dst, src }),
            16 => self.e(Inst::Ext { op: Ext::Uxth, dst, src }),
            _ => self.mov(dst, src),
        }
    }

    /// The low `bits` of `src` sign-extended to 32 bits, into `dst`.
    fn sext(&mut self, dst: Reg, src: Reg, bits: u32) {
        match bits {
            8 => self.e(Inst::Ext { op: Ext::Sxtb, dst, src }),
            16 => self.e(Inst::Ext { op: Ext::Sxth, dst, src }),
            _ => self.mov(dst, src),
        }
    }

    fn sext_t(&mut self, src: Reg, bits: u32) -> Reg {
        let d = self.itmp();
        self.sext(d, src, bits);
        d
    }

    /// Clears the bits above an `i8` or an `i16` in `d`.
    fn narrow(&mut self, d: Reg, t: Type) {
        if matches!(t, Type::I8 | Type::I16) {
            self.zext(d, d, t.bits())
        }
    }

    /// `base + off` as a base and an offset that a load or a store of
    /// `op` holds, as for the offsets `off` and `off + extra`.
    fn address(&mut self, base: Reg, off: i32, op: MemOp, extra: i32) -> (Reg, i32) {
        if self.mem_fits(op, off) && self.mem_fits(op, off.wrapping_add(extra)) {
            return (base, off);
        }
        let k = self.op2_add(off as u32);
        let d = self.itmp();
        match k {
            (true, b) => self.alu(AluOp::Sub, d, base, b),
            (false, b) => self.alu(AluOp::Add, d, base, b),
        }
        (d, 0)
    }

    /// The base and the offset of a `vldr` or a `vstr` of `base + off`: the
    /// address computed when the instruction does not hold the offset.
    fn vaddress(&mut self, base: Reg, off: i32) -> (Reg, i32) {
        if vmem_fits(off) {
            return (base, off);
        }
        let k = self.op2_add(off as u32);
        let d = self.itmp();
        match k {
            (true, b) => self.alu(AluOp::Sub, d, base, b),
            (false, b) => self.alu(AluOp::Add, d, base, b),
        }
        (d, 0)
    }

    /// `k` as an operand to add, or (true) to subtract: in Thumb-2, the 12
    /// bits of `addw` and `subw` too.
    fn op2_add(&mut self, k: u32) -> (bool, Op2) {
        // In Thumb-2, a small negative constant subtracted (`subs r0, #1`
        // has 2 bytes, `add.w r0, #-1` 4).
        if self.thumb && (k as i32) < 0 && k.wrapping_neg() < 4096 {
            return (true, Op2::Imm(k.wrapping_neg()));
        }
        if self.fits(k) {
            (false, Op2::Imm(k))
        } else if self.fits(k.wrapping_neg()) {
            (true, Op2::Imm(k.wrapping_neg()))
        } else if self.thumb && k < 4096 {
            (false, Op2::Imm(k))
        } else if self.thumb && k.wrapping_neg() < 4096 {
            (true, Op2::Imm(k.wrapping_neg()))
        } else {
            (false, Op2::Reg(self.const_reg(k)))
        }
    }

    /// The slot of the IR a value is the address of, when the code reaches
    /// it from fp or sp: one aligned to 8 at most (the address of another
    /// is rounded in the frame), already lowered (in the entry block); and
    /// whether it is aligned to 4 at least, as `vldr` and `vstr` want.
    fn frame_slot(&self, a: Value) -> Option<(u32, bool)> {
        let I::Slot { align, .. } = *self.p.func.inst(a) else { return None };
        if align > 8 || !self.slot_access {
            return None;
        }
        self.slot_values.iter().find(|&&(_, v)| v == a).map(|&(k, _)| (k, align >= 4))
    }

    /// Whether the load or the store `v` of a float is a `vldr` or a
    /// `vstr`: the IR promises an address aligned to 4 at least.
    fn vfp_access(&self, v: Value, t: Type) -> bool {
        t.is_float() && self.p.func.trusted_aligned(v, 4)
    }

    /// Whether the load or the store `v` of a value of type `t` holds the
    /// offset `off` (and `off + 4` for the two words of an `i64` or an
    /// `f64` read through integer registers).
    fn access_fits(&self, v: Value, t: Type, off: i32) -> bool {
        let fits = |op, o: i32| self.mem_fits(op, o);
        if self.vfp_access(v, t) {
            return vmem_fits(off);
        }
        match t {
            Type::I64 | Type::F64 => fits(MemOp::Word, off) && off.checked_add(4).is_some_and(|o| fits(MemOp::Word, o)),
            Type::I8 => fits(MemOp::Byte, off),
            Type::I16 => fits(MemOp::Half, off),
            Type::I32 | Type::Ptr | Type::F32 => fits(MemOp::Word, off),
            _ => false,
        }
    }

    /// Whether a load or a store of a value of type `t` at `off` has an
    /// encoding of 2 bytes in Thumb-2 (with low registers): 0 to 31 bytes
    /// for a byte, 62 for a halfword, 124 for a word, aligned.
    fn narrow_offset(t: Type, off: i32) -> bool {
        let words = |o: i32| (0..=124).contains(&o) && o % 4 == 0;
        match t {
            Type::I8 => (0..=31).contains(&off),
            Type::I16 => (0..=62).contains(&off) && off % 2 == 0,
            Type::I64 | Type::F64 => words(off) && words(off + 4),
            _ => words(off),
        }
    }

    /// Folds into the loads and stores the additions of a constant to an
    /// address that only they read, when each holds its offset plus the
    /// constant (`ldr r0, [r1, #8]` for `ldr` from `r1 + 8`): the address
    /// is not computed ([`Lower::fused`]). In Thumb-2, where a far offset
    /// takes an instruction of 4 bytes rather than 2, only for one access,
    /// for the slots of the frame (reached from sp or fp all the same), or
    /// when each offset stays near.
    fn fold_addresses(&mut self) {
        let f = &self.p.func;
        let n = f.insts.len();
        let mut sums: Vec<Option<(Value, i32)>> = vec![None; n];
        for &b in &self.p.order {
            for &v in &f.block(b).insts {
                let I::Bin(BinOp::Add, a, c, _) = *f.inst(v) else { continue };
                if self.ty(v) != Type::Ptr {
                    continue;
                }
                sums[v.index()] = match (self.konst(c), self.konst(a)) {
                    (Some(k), _) if a != v => Some((a, k as u32 as i32)),
                    (None, Some(k)) if c != v => Some((c, k as u32 as i32)),
                    _ => None,
                };
            }
        }
        // The reads of each that hold the offset; those that hold it in an
        // instruction of 2 bytes in Thumb-2.
        let mut held = vec![0u32; n];
        let mut near = vec![0u32; n];
        for &b in &self.p.order {
            for &v in &f.block(b).insts {
                let (a, off, t) = match *f.inst(v) {
                    I::Load(a, off) => (a, off, self.ty(v)),
                    I::Store(x, a, off) if x != a => (a, off, self.ty(x)),
                    _ => continue,
                };
                if let Some((_, k)) = sums[a.index()]
                    && let Some(o) = k.checked_add(off).filter(|&o| self.access_fits(v, t, o))
                {
                    held[a.index()] += 1;
                    // A `vldr` has 4 bytes whatever its offset.
                    let near_enough = self.vfp_access(v, t) || Lower::narrow_offset(t, o);
                    near[a.index()] += u32::from(near_enough);
                }
            }
        }
        for (i, sum) in sums.into_iter().enumerate() {
            let Some((base, _)) = sum else { continue };
            let frame = matches!(*f.inst(base), I::Slot { align, .. } if align <= 8 && self.slot_access);
            let short = !self.thumb || held[i] == 1 || near[i] == held[i] || frame;
            if held[i] > 0 && held[i] == self.p.uses[i] && short {
                self.folded[i] = sum;
                self.fused[i] = true;
            }
        }
    }

    /// The address and the offset a load or a store of `a + off` reaches:
    /// those of the base of a folded address ([`Lower::fold_addresses`]).
    fn reached(&self, a: Value, off: i32) -> (Value, i32) {
        match self.folded[a.index()] {
            Some((base, k)) => (base, k + off),
            None => (a, off),
        }
    }

    fn load(&mut self, op: MemOp, dst: Reg, base: Reg, off: i32) {
        self.e(Inst::Load { op, dst, base, off })
    }

    fn store(&mut self, op: MemOp, src: Reg, base: Reg, off: i32) {
        self.e(Inst::Store { op, src, base, off })
    }

    /// The bits of an `f64`, as two words.
    fn f64_to_words(&mut self, src: Reg) -> (Reg, Reg) {
        let (lo, hi) = (self.itmp(), self.itmp());
        self.e(Inst::MovFI { high: false, dst: lo, src });
        self.e(Inst::MovFI { high: true, dst: hi, src });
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

    /// A float into a part in float registers, where the part is:
    /// the whole `d` register, or its high half.
    fn put_in_float_part(&mut self, p: Part, src: Reg) -> Reg {
        let d = dphys(p);
        match p {
            Part::S(s) if s % 2 == 1 => self.e(Inst::FInsertHigh { dst: d, src }),
            _ => self.e(Inst::FMov { dst: d, src }),
        }
        d
    }

    /// A float from a part in float registers.
    fn take_from_float_part(&mut self, dst: Reg, p: Part) {
        let src = dphys(p);
        match p {
            Part::S(s) if s % 2 == 1 => self.e(Inst::FExtractHigh { dst, src }),
            _ => self.e(Inst::FMov { dst, src }),
        }
    }

    fn params(&mut self) {
        let f = &self.p.func;
        let (locs, _) = classify(&if self.soft { in_core_registers(&f.params) } else { f.params.clone() });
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
            match (t, &parts[..]) {
                (Type::F32 | Type::F64, &[p @ (Part::S(_) | Part::D(_))]) => {
                    let d = self.reg(v);
                    self.take_from_float_part(d, p);
                }
                (Type::F32 | Type::F64, &[Part::Stack(at)]) => {
                    let w = if t == Type::F64 { Width::D } else { Width::S };
                    let d = self.reg(v);
                    self.e(Inst::LoadFrame { w, dst: d, at: FrameRef::InArgAt(at) });
                }
                _ => {
                    let words: Vec<Reg> = parts
                        .iter()
                        .map(|&p| {
                            let w = self.itmp();
                            match p {
                                Part::Gpr(r) => self.mov(w, Reg::phys(r)),
                                Part::Stack(at) => {
                                    self.e(Inst::LoadFrame { w: Width::W, dst: w, at: FrameRef::InArgAt(at) })
                                }
                                _ => unreachable!("a word in a float register"),
                            }
                            w
                        })
                        .collect();
                    if t == Type::F32 {
                        // Soft float: its bits.
                        let d = self.reg(v);
                        self.e(Inst::MovIF { dst: d, src: words[0] });
                    } else if t == Type::F64 {
                        let d = self.reg(v);
                        self.e(Inst::MovIF64 { dst: d, lo: words[0], hi: words[1] });
                    } else if t == Type::I64 {
                        let (lo, hi) = self.pair(v);
                        self.mov(lo, words[0]);
                        self.mov(hi, words[1]);
                    } else {
                        let d = self.reg(v);
                        self.mov(d, words[0]);
                        self.narrow(d, t);
                    }
                }
            }
        }
    }

    /// A float as the integer of its bits, as the soft-float convention
    /// passes it; another value as it is.
    fn as_bits(&mut self, o: Opnd) -> Opnd {
        match o {
            Opnd::F32(r) => {
                let w = self.itmp();
                self.e(Inst::MovFI { high: false, dst: w, src: r });
                Opnd::Word(w)
            }
            Opnd::F64(r) => {
                let (lo, hi) = self.f64_to_words(r);
                Opnd::Pair(lo, hi)
            }
            o => o,
        }
    }

    /// A call: the arguments in their registers and on the stack, then the
    /// results taken from theirs, each with the type of its value. With the
    /// soft-float convention, the floats cross it as the integers of their
    /// bits.
    fn call(&mut self, args: Vec<Opnd>, target: Result<String, Reg>, results: &[(Opnd, Type)]) {
        if !self.soft {
            return self.call_placed(args, target, results);
        }
        let args: Vec<Opnd> = args.into_iter().map(|a| self.as_bits(a)).collect();
        let mut floats = vec![];
        let mut bits: Vec<(Opnd, Type)> = vec![];
        for &(o, t) in results {
            bits.push(match o {
                Opnd::F32(d) => {
                    let w = self.itmp();
                    floats.push((d, Opnd::Word(w)));
                    (Opnd::Word(w), Type::I32)
                }
                Opnd::F64(d) => {
                    let (lo, hi) = (self.itmp(), self.itmp());
                    floats.push((d, Opnd::Pair(lo, hi)));
                    (Opnd::Pair(lo, hi), Type::I64)
                }
                o => (o, t),
            });
        }
        self.call_placed(args, target, &bits);
        for (d, o) in floats {
            match o {
                Opnd::Word(w) => self.e(Inst::MovIF { dst: d, src: w }),
                Opnd::Pair(lo, hi) => self.e(Inst::MovIF64 { dst: d, lo, hi }),
                _ => unreachable!("the bits of a float"),
            }
        }
    }

    /// [`Lower::call`], its values placed by their types.
    fn call_placed(&mut self, args: Vec<Opnd>, target: Result<String, Reg>, results: &[(Opnd, Type)]) {
        let types: Vec<Type> = args.iter().map(|a| a.ty()).collect();
        let (locs, args_bytes) = classify(&types);
        let rtypes: Vec<Type> = results.iter().map(|r| r.0.ty()).collect();
        let rlocs = result_locs(&rtypes).expect("results refused before lowering");
        self.outgoing = self.outgoing.max(args_bytes);
        // The stack first, then the registers: nothing runs between these
        // moves and the call. The `d` registers are written whole before the
        // high halves of some take an `f32`.
        let mut moves: Vec<(Part, Reg)> = vec![];
        for (&a, parts) in args.iter().zip(&locs) {
            match (a, &parts[..]) {
                (Opnd::F32(r) | Opnd::F64(r), &[p]) => moves.push((p, r)),
                (Opnd::Pair(lo, hi), &[p, q]) => moves.extend([(p, lo), (q, hi)]),
                (Opnd::Word(r), &[p]) => moves.push((p, r)),
                _ => unreachable!("the place of an argument"),
            }
        }
        for (&(p, src), a) in moves.iter().zip(args.iter().flat_map(|&a| match a {
            Opnd::Pair(..) => vec![a, a],
            _ => vec![a],
        })) {
            if let Part::Stack(off) = p {
                let w = match a {
                    Opnd::F32(_) => Width::S,
                    Opnd::F64(_) => Width::D,
                    _ => Width::W,
                };
                self.e(Inst::StoreFrame { w, src, at: FrameRef::OutArg(off) });
            }
        }
        let mut arg_regs = vec![];
        let high_halves = |p: &Part| matches!(p, Part::S(s) if s % 2 == 1);
        for &(p, src) in moves.iter().filter(|m| !high_halves(&m.0)).chain(moves.iter().filter(|m| high_halves(&m.0))) {
            let r = match p {
                Part::Gpr(g) => {
                    self.mov(Reg::phys(g), src);
                    Reg::phys(g)
                }
                Part::S(_) | Part::D(_) => self.put_in_float_part(p, src),
                Part::Stack(_) => continue,
            };
            if !arg_regs.contains(&r) {
                arg_regs.push(r);
            }
        }
        let mut rets: Vec<Reg> = vec![];
        for p in rlocs.iter().flatten() {
            let r = match *p {
                Part::Gpr(r) => Reg::phys(r),
                Part::S(_) | Part::D(_) => dphys(*p),
                Part::Stack(_) => unreachable!("results are in registers"),
            };
            if !rets.contains(&r) {
                rets.push(r);
            }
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
        match (o, parts) {
            (Opnd::F32(d) | Opnd::F64(d), &[p @ (Part::S(_) | Part::D(_))]) => self.take_from_float_part(d, p),
            (Opnd::Pair(lo, hi), &[Part::Gpr(a), Part::Gpr(b)]) => {
                self.mov(lo, Reg::phys(a));
                self.mov(hi, Reg::phys(b));
            }
            (Opnd::Pair(lo, hi), &[p @ Part::D(_)]) => {
                self.e(Inst::MovFI { high: false, dst: lo, src: dphys(p) });
                self.e(Inst::MovFI { high: true, dst: hi, src: dphys(p) });
            }
            (Opnd::Word(d), &[p]) => {
                match p {
                    Part::Gpr(r) => self.mov(d, Reg::phys(r)),
                    _ => self.e(Inst::MovFI { high: false, dst: d, src: dphys(p) }),
                }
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
        let inst = match ryvex_codegen::prepare::made(f, v) {
            I::Load(a, off) => {
                let (a, off) = self.reached(a, off);
                I::Load(a, off)
            }
            I::Store(x, a, off) => {
                let (a, off) = self.reached(a, off);
                I::Store(x, a, off)
            }
            inst => inst,
        };
        match inst {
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
            I::CallAs(..) => unreachable!("refused before lowering"),
            // The exception leaves r0, and the selector r1 when it is read.
            I::Alloca(size, align) => {
                // The low half of the size, copied: the instruction rounds
                // it in place.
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
            I::LandingPad { .. } => {
                self.e(Inst::Landing);
                let d = self.reg(v);
                self.mov(d, Reg::phys(R0));
                let selector = f.blocks.iter().flat_map(|b| &b.insts).find(|&&x| *f.inst(x) == I::Result(v, 1));
                if let Some(&x) = selector {
                    let d = self.reg(x);
                    self.mov(d, Reg::phys(R1));
                }
            }
            I::TypeId(sym) => {
                let at = f.catch_types().iter().position(|t| t.as_deref() == Some(&sym)).expect("counted");
                let d = self.reg(v);
                self.li(d, at as u32 + 1)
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
                // `vmov` of 8 bits, or in A32 `vldr` from the pool after
                // the code, as clang has them; in Thumb-2 the others from
                // the integers of their bits.
                let d = self.reg(v);
                let double = t == Some(Type::F64);
                let bits = if double { x.to_bits() } else { u64::from((x as f32).to_bits()) };
                if !self.thumb || (self.vfp3 && vfp_imm(double, bits).is_some()) {
                    self.e(Inst::FConst { double, dst: d, bits })
                } else if double {
                    let lo = self.const_reg(bits as u32);
                    let hi = if bits as u32 == (bits >> 32) as u32 { lo } else { self.const_reg((bits >> 32) as u32) };
                    self.e(Inst::MovIF64 { dst: d, lo, hi })
                } else {
                    let src = self.const_reg(bits as u32);
                    self.e(Inst::MovIF { dst: d, src })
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
            I::Fma(..) => unreachable!("the multiplication-additions are computed before (`ryvex_codegen::fma`)"),
            I::Unary(op, a) => self.unary(v, op, a),
            I::Icmp(c, a, b) => {
                let cond = self.compare(c, a, b);
                let d = self.reg(v);
                self.set_cond(d, cond)
            }
            I::Fcmp(c, a, b) => {
                let cond = self.fcompare(c, a, b);
                let d = self.reg(v);
                self.set_cond(d, cond)
            }
            I::Cast(op, a) => self.cast(v, op, a),
            I::Select(c, a, b) => self.select(v, c, a, b),
            I::Load(a, off) if let Some((k, words)) = self.frame_slot(a) => {
                let t = t.expect("typed");
                let at = |o: i32| FrameRef::SlotAt(k, off + o);
                match t {
                    Type::I64 => {
                        let (lo, hi) = self.pair(v);
                        self.e(Inst::LoadFrame { w: Width::W, dst: lo, at: at(0) });
                        self.e(Inst::LoadFrame { w: Width::W, dst: hi, at: at(4) });
                    }
                    Type::F64 | Type::F32 if words && off % 4 == 0 => {
                        let w = if t == Type::F64 { Width::D } else { Width::S };
                        let d = self.reg(v);
                        self.e(Inst::LoadFrame { w, dst: d, at: at(0) });
                    }
                    Type::F64 => {
                        let (lo, hi) = (self.itmp(), self.itmp());
                        self.e(Inst::LoadFrame { w: Width::W, dst: lo, at: at(0) });
                        self.e(Inst::LoadFrame { w: Width::W, dst: hi, at: at(4) });
                        let d = self.reg(v);
                        self.e(Inst::MovIF64 { dst: d, lo, hi })
                    }
                    Type::F32 => {
                        let w = self.itmp();
                        self.e(Inst::LoadFrame { w: Width::W, dst: w, at: at(0) });
                        let d = self.reg(v);
                        self.e(Inst::MovIF { dst: d, src: w })
                    }
                    _ => {
                        let w = match t {
                            Type::I8 => Width::B,
                            Type::I16 => Width::H,
                            _ => Width::W,
                        };
                        let d = self.reg(v);
                        self.e(Inst::LoadFrame { w, dst: d, at: at(0) })
                    }
                }
            }
            I::Load(a, off) => {
                let t = t.expect("typed");
                let base = self.reg(a);
                match t {
                    Type::F64 | Type::F32 if self.vfp_access(v, t) => {
                        let (base, off) = self.vaddress(base, off);
                        let d = self.reg(v);
                        self.e(Inst::FLoad { double: t == Type::F64, dst: d, base, off })
                    }
                    Type::I64 | Type::F64 => {
                        let (base, off) = self.address(base, off, MemOp::Word, 4);
                        let (lo, hi) = if t == Type::I64 { self.pair(v) } else { (self.itmp(), self.itmp()) };
                        self.load(MemOp::Word, lo, base, off);
                        self.load(MemOp::Word, hi, base, off + 4);
                        if t == Type::F64 {
                            let d = self.reg(v);
                            self.e(Inst::MovIF64 { dst: d, lo, hi })
                        }
                    }
                    Type::F32 => {
                        let (base, off) = self.address(base, off, MemOp::Word, 0);
                        let w = self.itmp();
                        self.load(MemOp::Word, w, base, off);
                        let d = self.reg(v);
                        self.e(Inst::MovIF { dst: d, src: w })
                    }
                    _ => {
                        let op = match t {
                            Type::I8 => MemOp::Byte,
                            Type::I16 => MemOp::Half,
                            _ => MemOp::Word,
                        };
                        let (base, off) = self.address(base, off, op, 0);
                        let d = self.reg(v);
                        self.load(op, d, base, off)
                    }
                }
            }
            I::Store(x, a, off) if let Some((k, words)) = self.frame_slot(a) => {
                let tx = self.ty(x);
                let at = |o: i32| FrameRef::SlotAt(k, off + o);
                match tx {
                    Type::F64 | Type::F32 if words && off % 4 == 0 => {
                        let w = if tx == Type::F64 { Width::D } else { Width::S };
                        let src = self.reg(x);
                        self.e(Inst::StoreFrame { w, src, at: at(0) });
                    }
                    Type::I64 | Type::F64 => {
                        let (lo, hi) = if tx == Type::I64 {
                            self.pair(x)
                        } else {
                            let r = self.reg(x);
                            self.f64_to_words(r)
                        };
                        self.e(Inst::StoreFrame { w: Width::W, src: lo, at: at(0) });
                        self.e(Inst::StoreFrame { w: Width::W, src: hi, at: at(4) });
                    }
                    Type::F32 => {
                        let r = self.reg(x);
                        let w = self.itmp();
                        self.e(Inst::MovFI { high: false, dst: w, src: r });
                        self.e(Inst::StoreFrame { w: Width::W, src: w, at: at(0) });
                    }
                    _ => {
                        let w = match tx {
                            Type::I8 => Width::B,
                            Type::I16 => Width::H,
                            _ => Width::W,
                        };
                        let src = self.reg(ryvex_codegen::unaligned::stored(&self.p.func, x, &self.fused));
                        self.e(Inst::StoreFrame { w, src, at: at(0) })
                    }
                }
            }
            I::Store(x, a, off) => {
                let tx = self.ty(x);
                let base = self.reg(a);
                match tx {
                    Type::F64 | Type::F32 if self.vfp_access(v, tx) => {
                        let src = self.reg(x);
                        let (base, off) = self.vaddress(base, off);
                        self.e(Inst::FStore { double: tx == Type::F64, src, base, off })
                    }
                    Type::I64 | Type::F64 => {
                        let (lo, hi) = if tx == Type::I64 {
                            self.pair(x)
                        } else {
                            let r = self.reg(x);
                            self.f64_to_words(r)
                        };
                        let (base, off) = self.address(base, off, MemOp::Word, 4);
                        self.store(MemOp::Word, lo, base, off);
                        self.store(MemOp::Word, hi, base, off + 4);
                    }
                    Type::F32 => {
                        let r = self.reg(x);
                        let w = self.itmp();
                        self.e(Inst::MovFI { high: false, dst: w, src: r });
                        let (base, off) = self.address(base, off, MemOp::Word, 0);
                        self.store(MemOp::Word, w, base, off)
                    }
                    _ => {
                        let op = match tx {
                            Type::I8 => MemOp::Byte,
                            Type::I16 => MemOp::Half,
                            _ => MemOp::Word,
                        };
                        let src = self.reg(ryvex_codegen::unaligned::stored(&self.p.func, x, &self.fused));
                        let (base, off) = self.address(base, off, op, 0);
                        self.store(op, src, base, off)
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

    /// `d` = 1 when the flags say `cond`, else 0.
    fn set_cond(&mut self, d: Reg, cond: Cond) {
        self.e(Inst::SetCond { cond, dst: d })
    }

    fn sys(&mut self, v: Value, op: SysOp, args: &[Value]) {
        // Linux on ARM (EABI): the number in r7, the arguments from r0 (the
        // low half of an `i64`), the result in r0. The clock and the sleep
        // are those of 64-bit times (`clock_gettime64`,
        // `clock_nanosleep_time64`), whose structure is two `i64`, as the IR
        // has it.
        let regs: Vec<Reg> = args.iter().map(|&a| self.reg(a)).collect();
        let (nr, dests, consts): (u32, &[u8], &[(u8, u32)]) = match op {
            SysOp::Write => (4, &[R0, R1, R2], &[]),
            SysOp::Exit => (248, &[R0], &[]),
            SysOp::Read => (3, &[R0, R1, R2], &[]),
            SysOp::Clock => (403, &[R0, R1], &[]),
            // The monotonic clock, a relative time, no time left asked.
            SysOp::Sleep => (407, &[R2], &[(R0, 1), (R1, 0), (R3, 0)]),
            // getrandom, without flags.
            SysOp::Random => (384, &[R0, R1], &[(R2, 0)]),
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
        self.li(Reg::phys(R7), nr);
        used.push(Reg::phys(R7));
        self.e(Inst::Svc { args: used, rets: vec![Reg::phys(R0)] });
        if op == SysOp::Exit {
            return self.e(Inst::Trap);
        }
        let (lo, hi) = self.pair(v);
        self.mov(lo, Reg::phys(R0));
        self.shift_imm(hi, lo, Shift::Asr, 31);
    }

    /// An operand of a signed comparison: `i8` and `i16` sign-extended first.
    fn signed_operand(&mut self, v: Value) -> Reg {
        let t = self.ty(v);
        let r = self.reg(v);
        if t.bits() >= 32 { r } else { self.sext_t(r, t.bits()) }
    }

    /// Sets the flags for `a c b`; the condition to read them with.
    fn compare(&mut self, c: ICond, a: Value, b: Value) -> Cond {
        let t = self.ty(a);
        if t == Type::I64 {
            return self.compare64(c, a, b);
        }
        // A `ptr` is never negative.
        let c = if t == Type::Ptr { unsigned(c) } else { c };
        let signed = matches!(c, ICond::Slt | ICond::Sle | ICond::Sgt | ICond::Sge);
        let ra = if signed { self.signed_operand(a) } else { self.reg(a) };
        // The constant as the register of `b` holds it, sign-extended for a
        // signed comparison of a narrow type.
        let k = self.konst(b).map(|k| if signed { t.sext(k) as u32 } else { k as u32 });
        let (neg, rb) = match k {
            Some(k) if self.fits(k) => (false, Op2::Imm(k)),
            Some(k) if self.fits(k.wrapping_neg()) => (true, Op2::Imm(k.wrapping_neg())),
            _ => (false, Op2::Reg(if signed { self.signed_operand(b) } else { self.reg(b) })),
        };
        self.e(Inst::Cmp { cond: Cond::Al, neg, a: ra, b: rb });
        match c {
            ICond::Eq => Cond::Eq,
            ICond::Ne => Cond::Ne,
            ICond::Slt => Cond::Lt,
            ICond::Sle => Cond::Le,
            ICond::Sgt => Cond::Gt,
            ICond::Sge => Cond::Ge,
            ICond::Ult => Cond::Lo,
            ICond::Ule => Cond::Ls,
            ICond::Ugt => Cond::Hi,
            ICond::Uge => Cond::Hs,
        }
    }

    /// A comparison of two `i64`: equality by the two halves, the others by
    /// the flags of the subtraction of 64 bits.
    fn compare64(&mut self, c: ICond, a: Value, b: Value) -> Cond {
        let ((al, ah), (bl, bh)) = (self.pair(a), self.pair(b));
        if matches!(c, ICond::Eq | ICond::Ne) {
            self.e(Inst::Cmp { cond: Cond::Al, neg: false, a: al, b: Op2::Reg(bl) });
            self.e(Inst::Cmp { cond: Cond::Eq, neg: false, a: ah, b: Op2::Reg(bh) });
            return if c == ICond::Eq { Cond::Eq } else { Cond::Ne };
        }
        // a < b, b < a, a >= b, b >= a.
        let swap = matches!(c, ICond::Sgt | ICond::Ugt | ICond::Sle | ICond::Ule);
        let ((xl, xh), (yl, yh)) = if swap { ((bl, bh), (al, ah)) } else { ((al, ah), (bl, bh)) };
        self.e(Inst::Cmp { cond: Cond::Al, neg: false, a: xl, b: Op2::Reg(yl) });
        let junk = self.itmp();
        self.e(Inst::Alu { op: AluOp::Sbc, s: true, dst: junk, a: xh, b: Op2::Reg(yh) });
        match c {
            ICond::Slt | ICond::Sgt => Cond::Lt,
            ICond::Sge | ICond::Sle => Cond::Ge,
            ICond::Ult | ICond::Ugt => Cond::Lo,
            _ => Cond::Hs,
        }
    }

    /// The comparisons whose every read is the condition of a branch or of
    /// a select, in their block or another: not computed where they are
    /// ([`Lower::fused`]), but before each instruction that reads them, as
    /// clang compares again in each block that branches on a comparison
    /// (`cmp; blt` where a 0 or a 1 would be made, kept, then compared
    /// with 0). Their operands are values that live on until there.
    fn fuse_comparisons(&mut self) {
        let f = &self.p.func;
        let mut conditions = vec![0u32; f.insts.len()];
        for &b in &self.p.order {
            let data = f.block(b);
            if let Term::Br(c, ..) = data.term {
                conditions[c.index()] += 1;
            }
            for &v in &data.insts {
                if let I::Select(c, a, b) = *f.inst(v)
                    && a != c
                    && b != c
                {
                    conditions[c.index()] += 1;
                }
            }
        }
        for (i, &n) in conditions.iter().enumerate() {
            if n > 0 && n == self.p.uses[i] && matches!(f.insts[i].inst, I::Icmp(..) | I::Fcmp(..)) {
                self.fused[i] = true;
            }
        }
    }

    /// Sets the flags for the condition `c`; the condition to read them
    /// with: those of the comparison itself where it is not computed
    /// ([`Lower::fuse_comparisons`]), else `c != 0`.
    fn condition(&mut self, c: Value) -> Cond {
        if self.fused[c.index()] {
            match self.p.func.inst(c).clone() {
                I::Icmp(cond, a, b) => return self.compare(cond, a, b),
                I::Fcmp(cond, a, b) => return self.fcompare(cond, a, b),
                _ => {}
            }
        }
        self.test(c);
        Cond::Ne
    }

    /// Sets the flags for the comparison of two floats; the condition to
    /// read them with. An unordered comparison sets C and V: false but for
    /// `ne`.
    fn fcompare(&mut self, c: FCond, a: Value, b: Value) -> Cond {
        let double = self.ty(a) == Type::F64;
        let (ra, rb) = (self.reg(a), self.reg(b));
        self.e(Inst::FCmp { double, a: ra, b: rb });
        match c {
            FCond::Eq => Cond::Eq,
            FCond::Ne => Cond::Ne,
            FCond::Lt => Cond::Mi,
            FCond::Le => Cond::Ls,
            FCond::Gt => Cond::Gt,
            FCond::Ge => Cond::Ge,
        }
    }

    /// Sets the flags for `v != 0`: the condition `ne`.
    fn test(&mut self, v: Value) {
        if self.ty(v) == Type::I64 {
            let (lo, hi) = self.pair(v);
            let junk = self.itmp();
            self.e(Inst::Alu { op: AluOp::Orr, s: true, dst: junk, a: lo, b: Op2::Reg(hi) });
        } else {
            let r = self.reg(v);
            self.e(Inst::Cmp { cond: Cond::Al, neg: false, a: r, b: Op2::Imm(0) });
        }
    }

    fn select(&mut self, v: Value, c: Value, a: Value, b: Value) {
        let t = self.ty(v);
        let halves: Vec<(Reg, Reg, Reg)> = if t == Type::I64 {
            let ((dl, dh), (al, ah), (bl, bh)) = (self.pair(v), self.pair(a), self.pair(b));
            vec![(dl, al, bl), (dh, ah, bh)]
        } else {
            let (d, ra, rb) = (self.reg(v), self.reg(a), self.reg(b));
            vec![(d, ra, rb)]
        };
        let cond = self.condition(c);
        for (d, ra, rb) in halves {
            if t.is_float() {
                self.e(Inst::FMov { dst: d, src: rb });
                self.e(Inst::FMovCond { cond, dst: d, src: ra });
            } else {
                self.mov(d, rb);
                self.e(Inst::MovCond { cond, dst: d, src: Op2::Reg(ra) });
            }
        }
    }

    fn unary(&mut self, v: Value, op: UnOp, a: Value) {
        let t = self.ty(v);
        if t == Type::I64 {
            let ((dl, dh), (al, ah)) = (self.pair(v), self.pair(a));
            if op == UnOp::Neg {
                // 0 - a, with the borrow.
                self.e(Inst::Alu { op: AluOp::Rsb, s: true, dst: dl, a: al, b: Op2::Imm(0) });
                self.alu(AluOp::Rsc, dh, ah, Op2::Imm(0));
            } else {
                self.e(Inst::MovOp { not: true, dst: dl, src: Op2::Reg(al) });
                self.e(Inst::MovOp { not: true, dst: dh, src: Op2::Reg(ah) });
            }
            return;
        }
        let (d, ra) = (self.reg(v), self.reg(a));
        let double = t == Type::F64;
        match op {
            UnOp::Neg => {
                self.alu(AluOp::Rsb, d, ra, Op2::Imm(0));
                self.narrow(d, t);
            }
            UnOp::Not => {
                if t == Type::I8 {
                    self.alu(AluOp::Eor, d, ra, Op2::Imm(255))
                } else {
                    self.e(Inst::MovOp { not: true, dst: d, src: Op2::Reg(ra) });
                    self.narrow(d, t);
                }
            }
            // `ctz` is `clz` of the bits in the other order.
            UnOp::Ctz => {
                self.e(Inst::Bits { op: BitOp::Rbit, dst: d, src: ra });
                self.e(Inst::Bits { op: BitOp::Clz, dst: d, src: d })
            }
            UnOp::Clz => self.e(Inst::Bits { op: BitOp::Clz, dst: d, src: ra }),
            UnOp::Bswap => self.e(Inst::Bits { op: BitOp::Rev, dst: d, src: ra }),
            UnOp::FNeg => self.e(Inst::FUn { op: FUnOp::Neg, double, dst: d, src: ra }),
            UnOp::FSqrt => self.e(Inst::FUn { op: FUnOp::Sqrt, double, dst: d, src: ra }),
            _ => unreachable!("the roundings of floats are computed before (`ryvex_codegen::rounding`)"),
        }
    }

    /// The products of floats of the block that only an addition or a
    /// subtraction after them in the block reads: accumulated there
    /// ([`Lower::products`]), not computed alone. `c + a * b` is `vmla`
    /// (exactly `vmul` then `vadd`, the NaN of `c` first), and is preferred
    /// when both operands are such products; `a * b + c` is `vmla` too,
    /// `c - a * b` `vmls`, `a * b - c` `vnmls`, the same numbers (`vmls`
    /// and `vnmls` negate an operand, so the sign of a NaN may differ, as it
    /// does in clang's code). A product read in another block (computed
    /// out of a loop) stays computed once.
    fn fuse_products(&mut self, insts: &[Value]) {
        let f: &Function = &self.p.func;
        // The products of the block before the instruction, read once.
        let mut before = std::collections::HashSet::new();
        let product = |m: Value, fused: &[bool], before: &std::collections::HashSet<Value>| {
            before.contains(&m) && !fused[m.index()]
        };
        for &v in insts {
            let (op, a, b) = match *f.inst(v) {
                I::Bin(BinOp::FMul, ..) if self.p.uses[v.index()] == 1 => {
                    before.insert(v);
                    continue;
                }
                I::Bin(op @ (BinOp::FAdd | BinOp::FSub), a, b, _) if a != b && f.ty(v).is_some_and(Type::is_float) => {
                    (op, a, b)
                }
                _ => continue,
            };
            let fused = if product(b, &self.fused, &before) {
                let acc = if op == BinOp::FAdd { MulAcc::Add } else { MulAcc::Sub };
                Some((b, acc, a))
            } else if product(a, &self.fused, &before) {
                let acc = if op == BinOp::FAdd { MulAcc::Add } else { MulAcc::SubFrom };
                Some((a, acc, b))
            } else {
                None
            };
            if let Some((m, _, _)) = fused {
                self.fused[m.index()] = true;
                self.products[v.index()] = fused;
            }
        }
    }

    fn bin(&mut self, v: Value, op: BinOp, a: Value, b: Value) {
        let t = self.ty(v);
        if t == Type::I64 {
            return self.bin64(v, op, a, b);
        }
        if let Some((m, acc, c)) = self.products[v.index()] {
            let I::Bin(BinOp::FMul, x, y, _) = *self.p.func.inst(m) else { unreachable!("a product") };
            let (d, rc, rx, ry) = (self.reg(v), self.reg(c), self.reg(x), self.reg(y));
            self.e(Inst::FMov { dst: d, src: rc });
            return self.e(Inst::FMulAcc { op: acc, double: t == Type::F64, dst: d, a: rx, b: ry });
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
        let ra = self.reg(a);
        match op {
            BinOp::Add | BinOp::Sub => {
                let k = self.konst(b).map(|k| if op == BinOp::Sub { (k as u32).wrapping_neg() } else { k as u32 });
                match k {
                    Some(k) => {
                        let (sub, kb) = self.op2_add(k);
                        self.alu(if sub { AluOp::Sub } else { AluOp::Add }, d, ra, kb)
                    }
                    None => {
                        let rb = self.reg(b);
                        self.alu(if op == BinOp::Add { AluOp::Add } else { AluOp::Sub }, d, ra, Op2::Reg(rb))
                    }
                }
                self.narrow(d, t);
            }
            BinOp::And | BinOp::Or | BinOp::Xor => {
                let alu = match op {
                    BinOp::And => AluOp::And,
                    BinOp::Or => AluOp::Orr,
                    _ => AluOp::Eor,
                };
                match self.konst(b).map(|k| k as u32) {
                    Some(k) if op == BinOp::And && !self.fits(k) && self.fits(!k) => {
                        self.alu(AluOp::Bic, d, ra, Op2::Imm(!k))
                    }
                    _ => {
                        let rb = self.op2(b);
                        self.alu(alu, d, ra, rb)
                    }
                }
            }
            // By a power of two, a shift: the constant never in a register.
            BinOp::Mul if let Some(k) = self.konst(b).filter(|k| k.is_power_of_two()) => {
                self.shift_imm(d, ra, Shift::Lsl, k.trailing_zeros());
                self.narrow(d, t);
            }
            BinOp::Mul => {
                let rb = self.reg(b);
                self.e(Inst::Mul { dst: d, a: ra, b: rb });
                self.narrow(d, t);
            }
            BinOp::Shl | BinOp::LShr | BinOp::AShr if t == Type::Ptr => self.shift_ptr(d, op, ra, b),
            BinOp::Shl | BinOp::LShr | BinOp::AShr => {
                let sh = match op {
                    BinOp::Shl => Shift::Lsl,
                    BinOp::LShr => Shift::Lsr,
                    _ => Shift::Asr,
                };
                // An `i8` or `i16` to shift right arithmetically: its sign first.
                let src = if op == BinOp::AShr && narrow { self.sext_t(ra, bits) } else { ra };
                match self.konst(b) {
                    Some(k) => self.shift_imm(d, src, sh, (k % bits as u64) as u32),
                    None => {
                        let rb = self.reg(b);
                        let count = self.alu_t(AluOp::And, rb, Op2::Imm(bits - 1));
                        self.e(Inst::ShiftReg { op: sh, dst: d, src, amount: count })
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
                let rem = matches!(op, BinOp::SRem | BinOp::URem);
                let rb = self.reg(b);
                let (xa, xb) = if signed && narrow { (self.sext_t(ra, bits), self.sext_t(rb, bits)) } else { (ra, rb) };
                self.div32(d, signed, rem, xa, xb, bits);
                if signed && narrow {
                    self.narrow(d, t);
                }
            }
            _ => unreachable!("float operations are handled above"),
        }
    }

    /// A division or a remainder of `ra` (of `bits` bits, 32 or fewer) by
    /// the constant `c`, into `d`, by a multiplication (`umull`, `smull`)
    /// and shifts (see [`divconst`]): `i8` and `i16` as divisions of 32
    /// bits. `false`: the divisor is 0, or -1 for a signed division, which
    /// stay divisions.
    fn div_const(&mut self, op: BinOp, t: Type, bits: u32, d: Reg, ra: Reg, c: u64) -> bool {
        let signed = matches!(op, BinOp::SDiv | BinOp::SRem);
        let rem = matches!(op, BinOp::SRem | BinOp::URem);
        let c = if signed { t.sext(c) as u64 } else { c & ((1u64 << bits) - 1) };
        if divconst::plan(c, 32, signed).is_none() {
            return false;
        }
        let x = if signed && bits < 32 { self.sext_t(ra, bits) } else { ra };
        let r = divconst::emit(&mut Div { l: self }, x, c, 32, signed, rem).expect("a plan");
        self.mov(d, r);
        self.narrow(d, t);
        true
    }

    /// A division of 32 bits (or fewer, the operands extended): in `f64`,
    /// truncated; without VFP, by the function [`crate::soft::UDIV32`] or
    /// [`crate::soft::SDIV32`]. Traps on a division by zero, and on `MIN /
    /// -1` when signed.
    fn div32(&mut self, d: Reg, signed: bool, rem: bool, a: Reg, b: Reg, bits: u32) {
        self.e(Inst::Cmp { cond: Cond::Al, neg: false, a: b, b: Op2::Imm(0) });
        self.e(Inst::TrapIf { cond: Cond::Eq });
        if signed {
            // b == -1, then a == MIN: `cmn` with the magnitude of each.
            self.e(Inst::Cmp { cond: Cond::Al, neg: true, a: b, b: Op2::Imm(1) });
            let min = 1u32 << (bits - 1);
            let (neg, k) = if bits == 32 { (false, min) } else { (true, min) };
            self.e(Inst::Cmp { cond: Cond::Eq, neg, a, b: Op2::Imm(k) });
            self.e(Inst::TrapIf { cond: Cond::Eq });
        }
        if !self.vfp {
            let name = if signed { crate::soft::SDIV32 } else { crate::soft::UDIV32 };
            let flag = self.const_reg(rem as u32);
            let args = vec![Opnd::Word(a), Opnd::Word(b), Opnd::Word(flag)];
            return self.call(args, Ok(name.into()), &[(Opnd::Word(d), Type::I32)]);
        }
        let to_f64 = |l: &mut Lower, x: Reg| {
            let bits = l.ftmp();
            l.e(Inst::MovIF { dst: bits, src: x });
            let f = l.ftmp();
            l.e(Inst::CvtIF { double: true, signed, dst: f, src: bits });
            f
        };
        let (fa, fb) = (to_f64(self, a), to_f64(self, b));
        let fq = self.ftmp();
        self.e(Inst::FAlu { op: FOp::Div, double: true, dst: fq, a: fa, b: fb });
        let qbits = self.ftmp();
        self.e(Inst::CvtFI { double: true, signed, dst: qbits, src: fq });
        if !rem {
            return self.e(Inst::MovFI { high: false, dst: d, src: qbits });
        }
        let q = self.itmp();
        self.e(Inst::MovFI { high: false, dst: q, src: qbits });
        let m = self.itmp();
        self.e(Inst::Mul { dst: m, a: q, b });
        self.alu(AluOp::Sub, d, a, Op2::Reg(m))
    }

    /// A shift of a `ptr`: by its count modulo 64, 0 from 32 on (as a shift
    /// by a register does).
    fn shift_ptr(&mut self, d: Reg, op: BinOp, ra: Reg, b: Value) {
        let sh = if op == BinOp::Shl { Shift::Lsl } else { Shift::Lsr };
        match self.konst(b).map(|k| k % 64) {
            Some(k) if k >= 32 => self.li(d, 0),
            Some(k) => self.shift_imm(d, ra, sh, k as u32),
            None => {
                let rb = self.reg(b);
                let count = self.alu_t(AluOp::And, rb, Op2::Imm(63));
                self.e(Inst::ShiftReg { op: sh, dst: d, src: ra, amount: count })
            }
        }
    }

    /// The second operands of the two halves of an `i64`: constants when
    /// the instructions hold them.
    fn pair_op2(&mut self, v: Value) -> (Op2, Op2) {
        match self.konst(v) {
            Some(k) => {
                let (lo, hi) = (k as u32, (k >> 32) as u32);
                if self.fits(lo) && self.fits(hi) {
                    return (Op2::Imm(lo), Op2::Imm(hi));
                }
                let (bl, bh) = self.pair(v);
                (Op2::Reg(bl), Op2::Reg(bh))
            }
            None => {
                let (bl, bh) = self.pair(v);
                (Op2::Reg(bl), Op2::Reg(bh))
            }
        }
    }

    fn bin64(&mut self, v: Value, op: BinOp, a: Value, b: Value) {
        let (dl, dh) = self.pair(v);
        let (al, ah) = self.pair(a);
        match op {
            BinOp::Add | BinOp::Sub => {
                let (bl, bh) = self.pair_op2(b);
                let (low, high) = if op == BinOp::Add { (AluOp::Add, AluOp::Adc) } else { (AluOp::Sub, AluOp::Sbc) };
                self.e(Inst::Alu { op: low, s: true, dst: dl, a: al, b: bl });
                self.alu(high, dh, ah, bh);
            }
            BinOp::And | BinOp::Or | BinOp::Xor => {
                let alu = match op {
                    BinOp::And => AluOp::And,
                    BinOp::Or => AluOp::Orr,
                    _ => AluOp::Eor,
                };
                let (bl, bh) = self.pair_op2(b);
                self.alu(alu, dl, al, bl);
                self.alu(alu, dh, ah, bh);
            }
            BinOp::Mul => {
                // lo(a) * lo(b) on 64 bits, plus the cross products in the
                // high half.
                let (bl, bh) = self.pair(b);
                let (lo, hi) = (self.itmp(), self.itmp());
                self.e(Inst::Umull { lo, hi, a: al, b: bl });
                let (c1, c2) = (self.itmp(), self.itmp());
                self.e(Inst::Mul { dst: c1, a: al, b: bh });
                self.e(Inst::Mul { dst: c2, a: ah, b: bl });
                let s = self.alu_t(AluOp::Add, hi, Op2::Reg(c1));
                self.mov(dl, lo);
                self.alu(AluOp::Add, dh, s, Op2::Reg(c2));
            }
            BinOp::Shl | BinOp::LShr | BinOp::AShr => match self.konst(b).map(|k| (k % 64) as u32) {
                Some(k) => self.shift64_const(op, (dl, dh), (al, ah), k),
                None => {
                    let n = self.reg(b);
                    self.shift64(op, (dl, dh), (al, ah), n)
                }
            },
            BinOp::UDiv | BinOp::SDiv | BinOp::URem
                if let Some(k) = self.konst(b).filter(|&k| k.is_power_of_two() && k > 1 && k < 1 << 63) =>
            {
                // By a power of two: shifts (a difference of pointers over
                // the size of their elements), no call.
                let k = k.trailing_zeros();
                match op {
                    BinOp::UDiv => self.shift64_const(BinOp::LShr, (dl, dh), (al, ah), k),
                    BinOp::URem => {
                        let mask = (1u64 << k) - 1;
                        let (ml, mh) = (self.op2_const(mask as u32), self.op2_const((mask >> 32) as u32));
                        self.alu(AluOp::And, dl, al, ml);
                        self.alu(AluOp::And, dh, ah, mh);
                    }
                    _ => {
                        // Rounded toward zero: 2^k - 1 added to a negative
                        // dividend first, the sign shifted right by 64 - k.
                        let sign = self.shift_imm_t(ah, Shift::Asr, 31);
                        let (bl, bh) = (self.itmp(), self.itmp());
                        self.shift64_const(BinOp::LShr, (bl, bh), (sign, sign), 64 - k);
                        let (sl, sh) = (self.itmp(), self.itmp());
                        self.e(Inst::Alu { op: AluOp::Add, s: true, dst: sl, a: al, b: Op2::Reg(bl) });
                        self.alu(AluOp::Adc, sh, ah, Op2::Reg(bh));
                        self.shift64_const(BinOp::AShr, (dl, dh), (sl, sh), k);
                    }
                }
            }
            BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem => {
                let signed = matches!(op, BinOp::SDiv | BinOp::SRem);
                let rem = matches!(op, BinOp::SRem | BinOp::URem);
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
    fn shift64_const(&mut self, op: BinOp, (dl, dh): (Reg, Reg), (al, ah): (Reg, Reg), k: u32) {
        if k == 0 {
            self.mov(dl, al);
            return self.mov(dh, ah);
        }
        match (op, k < 32) {
            (BinOp::Shl, true) => {
                let x = self.shift_imm_t(ah, Shift::Lsl, k);
                self.alu(AluOp::Orr, dh, x, Op2::Shifted(al, Shift::Lsr, (32 - k) as u8));
                self.shift_imm(dl, al, Shift::Lsl, k);
            }
            (BinOp::Shl, false) => {
                self.shift_imm(dh, al, Shift::Lsl, k - 32);
                self.li(dl, 0);
            }
            (_, true) => {
                let x = self.shift_imm_t(al, Shift::Lsr, k);
                self.alu(AluOp::Orr, dl, x, Op2::Shifted(ah, Shift::Lsl, (32 - k) as u8));
                let sh = if op == BinOp::LShr { Shift::Lsr } else { Shift::Asr };
                self.shift_imm(dh, ah, sh, k);
            }
            (BinOp::LShr, false) => {
                self.shift_imm(dl, ah, Shift::Lsr, k - 32);
                self.li(dh, 0);
            }
            (_, false) => {
                self.shift_imm(dl, ah, Shift::Asr, k - 32);
                self.shift_imm(dh, ah, Shift::Asr, 31);
            }
        }
    }

    /// A shift of an `i64` by the count in `n` (modulo 64), without
    /// branches. A shift by a register reads its low byte, and gives 0 (or
    /// the sign, for `asr`) for 32 or more: `32 - n` and `n - 32` are each
    /// that for the counts where their part of the result is 0 (a count of
    /// 32 gives the same word twice, which `orr` keeps).
    fn shift64(&mut self, op: BinOp, (dl, dh): (Reg, Reg), (al, ah): (Reg, Reg), n: Reg) {
        let n = self.alu_t(AluOp::And, n, Op2::Imm(63));
        let up = self.alu_t(AluOp::Rsb, n, Op2::Imm(32));
        if op == BinOp::Shl {
            let down = self.alu_t(AluOp::Sub, n, Op2::Imm(32));
            let h1 = self.shift_reg_t(Shift::Lsl, ah, n);
            let h2 = self.shift_reg_t(Shift::Lsr, al, up);
            let h3 = self.shift_reg_t(Shift::Lsl, al, down);
            let h = self.alu_t(AluOp::Orr, h1, Op2::Reg(h2));
            self.alu(AluOp::Orr, dh, h, Op2::Reg(h3));
            self.e(Inst::ShiftReg { op: Shift::Lsl, dst: dl, src: al, amount: n });
            return;
        }
        let sh = if op == BinOp::LShr { Shift::Lsr } else { Shift::Asr };
        let down = self.itmp();
        // The flags of `n - 32`: negative below 32.
        self.e(Inst::Alu { op: AluOp::Sub, s: true, dst: down, a: n, b: Op2::Imm(32) });
        let l1 = self.shift_reg_t(Shift::Lsr, al, n);
        let l2 = self.shift_reg_t(Shift::Lsl, ah, up);
        let l3 = self.shift_reg_t(sh, ah, down);
        if sh == Shift::Asr {
            // Below 32, `asr` by a negative count gives the sign, not 0.
            self.e(Inst::MovCond { cond: Cond::Mi, dst: l3, src: Op2::Imm(0) });
        }
        let l = self.alu_t(AluOp::Orr, l1, Op2::Reg(l2));
        self.alu(AluOp::Orr, dl, l, Op2::Reg(l3));
        self.e(Inst::ShiftReg { op: sh, dst: dh, src: ah, amount: n });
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
                    self.shift_imm(dh, dl, Shift::Asr, 31);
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
                let (signed, src) = match from {
                    // An address is never negative.
                    Type::Ptr => (false, ra),
                    Type::I32 => (signed, ra),
                    // A narrow integer is zero-extended: signed, its sign
                    // first; unsigned, it is a positive `i32`.
                    _ if signed => (true, self.sext_t(ra, from.bits())),
                    _ => (true, ra),
                };
                let bits = self.ftmp();
                self.e(Inst::MovIF { dst: bits, src });
                self.e(Inst::CvtIF { double, signed, dst: d, src: bits })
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
                        let x = self.ftmp();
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
                let bits = to.bits();
                // `vcvt` saturates to 32 bits, NaN giving 0; a narrow
                // integer from the signed conversion, clamped by `ssat` or
                // `usat` (which reads a negative number as one).
                let fbits = self.ftmp();
                self.e(Inst::CvtFI { double, signed: signed || bits < 32, dst: fbits, src });
                if bits >= 32 {
                    return self.e(Inst::MovFI { high: false, dst: d, src: fbits });
                }
                let w = self.itmp();
                self.e(Inst::MovFI { high: false, dst: w, src: fbits });
                if signed {
                    let s = self.itmp();
                    self.e(Inst::Sat { signed: true, bits: bits as u8, dst: s, src: w });
                    self.zext(d, s, bits)
                } else {
                    self.e(Inst::Sat { signed: false, bits: bits as u8, dst: d, src: w })
                }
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
                let (lo, hi) = if from == Type::I64 { self.pair(a) } else { (self.reg(a), self.const_reg(0)) };
                let d = self.reg(v);
                self.e(Inst::MovIF64 { dst: d, lo, hi })
            }
            (Type::F64, Type::I64) => {
                let ra = self.reg(a);
                let (dl, dh) = self.pair(v);
                self.e(Inst::MovFI { high: false, dst: dl, src: ra });
                self.e(Inst::MovFI { high: true, dst: dh, src: ra });
            }
            (Type::F64, Type::Ptr) | (Type::F32, _) if !to.is_float() => {
                let (d, ra) = (self.reg(v), self.reg(a));
                self.e(Inst::MovFI { high: false, dst: d, src: ra });
                if to == Type::I64 {
                    let (_, dh) = self.pair(v);
                    self.li(dh, 0);
                }
            }
            (Type::F32, Type::F32) | (Type::F64, Type::F64) => {
                let (d, ra) = (self.reg(v), self.reg(a));
                self.e(Inst::FMov { dst: d, src: ra })
            }
            (_, Type::F32) => {
                let (d, ra) = (self.reg(v), self.reg(a));
                self.e(Inst::MovIF { dst: d, src: ra })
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
                let tmp = self.code.new_reg(class(t));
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
        let long = self.ty(x) == Type::I64;
        let r = self.reg(x);
        let mut high = if long { self.pair(x).1 } else { r };
        let mut index = r;
        if table.low != 0 {
            index = self.itmp();
            let k = self.op2_const(table.low as u32);
            self.e(Inst::Alu { op: AluOp::Sub, s: long, dst: index, a: r, b: k });
            if long {
                let rest = self.itmp();
                let k = self.op2_const((table.low >> 32) as u32);
                self.e(Inst::Alu { op: AluOp::Sbc, s: false, dst: rest, a: high, b: k });
                high = rest;
            }
        }
        let last = self.op2_const(table.blocks.len() as u32 - 1);
        let cond = if long {
            // Above when the high half is not 0, else as the low one says.
            self.e(Inst::Cmp { cond: Cond::Al, neg: false, a: high, b: Op2::Imm(0) });
            Cond::Eq
        } else {
            Cond::Al
        };
        self.e(Inst::Cmp { cond, neg: false, a: index, b: last });
        let target = self.block_index(default);
        self.e(Inst::Branch { cond: Cond::Hi, target });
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
                let mut opnds: Vec<Opnd> = values.iter().map(|&x| self.opnd(x)).collect();
                if self.soft {
                    opnds = opnds.into_iter().map(|o| self.as_bits(o)).collect();
                }
                let types: Vec<Type> = opnds.iter().map(|o| o.ty()).collect();
                let locs = result_locs(&types).expect("results refused before lowering");
                let mut rets = vec![];
                for (o, parts) in opnds.into_iter().zip(locs) {
                    let words = match o {
                        Opnd::F32(r) | Opnd::F64(r) => {
                            match parts[..] {
                                [p @ (Part::S(_) | Part::D(_))] => {
                                    let d = self.put_in_float_part(p, r);
                                    if !rets.contains(&d) {
                                        rets.push(d);
                                    }
                                }
                                _ => unreachable!("the place of a float result"),
                            }
                            continue;
                        }
                        Opnd::Word(r) => vec![r],
                        Opnd::Pair(lo, hi) => vec![lo, hi],
                    };
                    match (&parts[..], &words[..]) {
                        (&[p @ (Part::S(_) | Part::D(_))], &[lo]) => {
                            self.e(Inst::MovIF { dst: dphys(p), src: lo });
                            rets.push(dphys(p));
                        }
                        (&[p @ Part::D(_)], &[lo, hi]) => {
                            self.e(Inst::MovIF64 { dst: dphys(p), lo, hi });
                            rets.push(dphys(p));
                        }
                        _ => {
                            for (p, w) in parts.into_iter().zip(words) {
                                let Part::Gpr(g) = p else { unreachable!("the place of an integer result") };
                                self.mov(Reg::phys(g), w);
                                rets.push(Reg::phys(g));
                            }
                        }
                    }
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
                    self.code.early.push(self.p.copied(b, to, &[&self.lo, &self.hi]));
                }
                let cond = self.condition(c);
                let (ti, ei) = (self.block_index(then), self.block_index(other));
                if next == Some(then) {
                    self.e(Inst::Branch { cond: cond.invert(), target: ei });
                    self.e(Inst::Jump { target: ti })
                } else {
                    self.e(Inst::Branch { cond, target: ti });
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
                        let (kl, kh) = (self.op2_const(k as u32), self.op2_const((k >> 32) as u32));
                        self.e(Inst::Cmp { cond: Cond::Al, neg: false, a: xl, b: kl });
                        self.e(Inst::Cmp { cond: Cond::Eq, neg: false, a: xh, b: kh });
                    } else {
                        let r = self.reg(x);
                        let rk = self.op2_const(k as u32);
                        self.e(Inst::Cmp { cond: Cond::Al, neg: false, a: r, b: rk });
                    }
                    self.e(Inst::Branch { cond: Cond::Eq, target });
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
            // In C++ `__cxa_end_cleanup` takes the exception back from the
            // library (whose personality kept it when the cleanup started)
            // and goes on unwinding, as clang does on ARM; the other
            // languages (Rust, `__attribute__((cleanup))` in C) have no such
            // library, and `_Unwind_Resume` takes the exception. Neither
            // returns.
            Term::Resume(v) => {
                if self.p.func.personality.as_deref() == Some("__gxx_personality_v0") {
                    self.call(vec![], Ok("__cxa_end_cleanup".into()), &[]);
                } else {
                    let exception = Opnd::Word(self.reg(v));
                    self.call(vec![exception], Ok("_Unwind_Resume".into()), &[]);
                }
                self.e(Inst::Trap)
            }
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
            Op::And => AluOp::And,
            Op::Mul => {
                let dst = self.l.itmp();
                self.l.e(Inst::Mul { dst, a, b });
                return dst;
            }
        };
        self.l.alu_t(alu, a, Op2::Reg(b))
    }

    fn shift_right(&mut self, arith: bool, a: Reg, k: u32) -> Reg {
        let dst = self.l.itmp();
        self.l.shift_imm(dst, a, if arith { Shift::Asr } else { Shift::Lsr }, k);
        dst
    }

    fn mul_high(&mut self, signed: bool, a: Reg, b: Reg, k: u32) -> Reg {
        let (lo, hi) = (self.l.itmp(), self.l.itmp());
        if signed {
            self.l.e(Inst::Smull { lo, hi, a, b });
        } else {
            self.l.e(Inst::Umull { lo, hi, a, b });
        }
        if k == 0 { hi } else { self.shift_right(signed, hi, k) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The examples of the AAPCS: an `f32` fills the hole an `f64` leaves,
    /// an `i64` takes an even pair, nothing is split.
    #[test]
    fn arguments_of_the_convention() {
        use Part::*;
        use Type::*;
        let (locs, stack) = classify(&[F32, F64, F32, I32, I64, I32, I64]);
        assert_eq!(
            locs,
            [
                vec![S(0)],
                vec![D(1)],
                vec![S(1)],
                vec![Gpr(R0)],
                vec![Gpr(R2), Gpr(R3)],
                vec![Stack(0)],
                vec![Stack(8), Stack(12)],
            ]
        );
        assert_eq!(stack, 16);
        // Once a float goes to the stack, the others follow it there, even
        // where an `f32` would have fit.
        let mut types = vec![F32];
        types.extend([F64; 7]);
        types.extend([F64, F32]);
        let (locs, stack) = classify(&types);
        assert_eq!(locs[0], [S(0)]);
        assert_eq!(locs[7], [D(7)]);
        assert_eq!(locs[8], [Stack(0)]);
        assert_eq!(locs[9], [Stack(8)]);
        assert_eq!(stack, 12);
        // An i64 is never split between r3 and the stack.
        let (locs, _) = classify(&[I32, I32, I32, I64, I32]);
        assert_eq!((&locs[3], &locs[4]), (&vec![Stack(0), Stack(4)], &vec![Stack(8)]));
    }

    #[test]
    fn results_beyond_the_registers() {
        use Part::*;
        use Type::*;
        let locs = result_locs(&[I64, F64, I64, I32, F32, I64, I8]).expect("they fit");
        assert_eq!(
            locs,
            [
                vec![Gpr(R0), Gpr(R1)],
                vec![D(0)],
                vec![Gpr(R2), Gpr(R3)],
                vec![S(2)],
                vec![S(4)],
                vec![D(3)],
                vec![S(8)],
            ]
        );
        assert_eq!(result_locs(&[F64; 8]).map(|l| l.len()), Some(8));
        assert_eq!(result_locs(&[F64; 9]), None);
        assert_eq!(
            result_locs(&[I32, I32, I32, I32, I64, F32, F32, F32, F32, F32, F32, F32]).map(|l| l.len()),
            Some(12)
        );
        assert_eq!(result_locs(&[I32, I32, I32, I32, I64, F32, F32, F32, F32, F32, F32, F32, F32]), None);
    }
}
