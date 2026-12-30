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
//! - `f32` and `f64` are in XMM registers (SSE2). A load of a float read
//!   once, by an operation of floats after it in its block, is the memory
//!   operand of that operation (`addsd xmm0, [eax + 8]`), as is one of
//!   another block that the operations and comparisons reading it read
//!   again from memory ([`ryvex_codegen::reread`]). Their signs (`fneg`,
//!   and `fabs` and `copysign` as the bits of floats with masks) and their
//!   choices by a comparison of floats stay in the XMM registers: masks
//!   made by `pcmpeqd` and a shift, `andps`, `andnps`, `orps`, the mask of
//!   the comparison (`cmpltsd`), or `minsd` and `maxsd`, as clang computes
//!   them, rather than general registers and jumps.
//!
//! The i386 convention passes every argument on the stack, in 4-byte words
//! (8 bytes for `i64` and `f64`, low half first), and gives results back in
//! eax, edx:eax for an `i64`, st0 for a float. Further results (the IR's
//! `result`) follow in the registers left of eax, edx and ecx for integers,
//! in xmm0, xmm1... for floats. A function that returns its result through
//! an address (`sret`) takes it off the stack itself (`ret 4`).

mod asm;

pub use asm::{AsmRegisters, check as check_asm};

use crate::inst::*;
use ryvex_codegen::cpu::{self, Features};
use ryvex_codegen::divconst::{self, Op};
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{Class, Reg, VBlock, VCode};
use ryvex_codegen::srcmap::{Marks, Origin};
use ryvex_codegen::switches::Table;
use ryvex_ir::{BinOp, Block, Callee, CastOp, Conv, FCond, Function, ICond, Inst as I, SysOp, Term, Type, UnOp, Value};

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

/// The roundings the processor computes: with SSE4.1, `roundsd` and
/// `roundss`, which have no mode for `fround`; none in SSE2 alone.
pub fn native_rounding(op: UnOp, _: Type) -> bool {
    ryvex_codegen::cpu::current().has(Features::SSE4_1) && round_mode(op).is_some()
}

/// Whether the multiplication-additions are instructions: `vfmadd231sd`
/// with FMA.
pub fn native_fma(_: Type) -> bool {
    ryvex_codegen::cpu::current().has(Features::FMA)
}

/// The mode of `roundsd` for a rounding, the exception of an inexact
/// result left out (`frint` in the mode of the processor, as clang
/// computes `nearbyint`).
fn round_mode(op: UnOp) -> Option<u8> {
    Some(match op {
        UnOp::FNearest => 8,
        UnOp::FFloor => 9,
        UnOp::FCeil => 10,
        UnOp::FTrunc => 11,
        UnOp::FRint => 12,
        _ => return None,
    })
}

/// A choice of floats without a jump ([`Lower::float_select`]): an
/// operation of the two (`minsd x, y`: `x < y ? x : y`), or `t` where the
/// condition holds, `f` where not, by its mask (`cmpltsd`), `andps`,
/// `andnps` and `orps`.
enum FloatSelect {
    Op(FOp, Value, Value),
    Mask { cond: Cond, t: Value, f: Value },
}

/// A condition on floats computed as a mask, in place of the value `at`:
/// a comparison (`cmpsd` with its predicate, of `x` and `y`), or two
/// conditions, both holding (`and`) or either (`or`).
enum Cond {
    Cmp { at: Value, pred: u8, x: Value, y: Value },
    Both { at: Value, op: FLogic, a: Box<Cond>, b: Box<Cond> },
}

/// What a float made of the bits of others is ([`Lower::float_bits`]): an
/// and of the bits of a float with every bit but its sign or with the sign
/// alone, or a constant; or two of those or'ed.
#[derive(Clone, Copy)]
enum BitsPart {
    Masked(Value, FMask),
    Const(u64),
}

/// The values whose instructions a pattern stands for, each with the one of
/// them that reads it (`None` for the one the pattern reads).
type Made = Vec<(Value, Option<Value>)>;

impl Cond {
    /// The comparisons, and the `and` and `or` of them, that the mask is
    /// computed in place of, each with the one of them that reads it
    /// (`None` for the condition of the choice).
    fn values(&self, reader: Option<Value>) -> Made {
        match self {
            Cond::Cmp { at, .. } => vec![(*at, reader)],
            Cond::Both { at, a, b, .. } => [vec![(*at, reader)], a.values(Some(*at)), b.values(Some(*at))].concat(),
        }
    }
}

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

/// What sets the flags of `x & y` compared with 0, the `and` not made (see
/// [`Lower::tested`]).
enum Tested {
    /// `test x, y`.
    Regs(Value, Value),
    /// `test x, imm`, and whether the sign is read.
    Imm(Value, u32, bool),
    /// The same of the high half of an `i64`.
    High(Value, u32),
    /// `test r, r`, of a register that is not 0 when the bits are not.
    Truth(Reg),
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

/// Whether a slot is aligned beyond the 16 bytes of the frame: its address
/// is rounded when the program runs (see [`ryvex_codegen::overalign`]).
fn rounded(size: u32, align: u32) -> bool {
    ryvex_codegen::overalign::place(size, align, 16).round != 0
}

/// The bytes of a value on the stack: 8 for `i64` and `f64`, 4 for the
/// others.
fn word_bytes(t: Type) -> u32 {
    if matches!(t, Type::I64 | Type::F64) { 8 } else { 4 }
}

/// The registers of the first words of the arguments with
/// [`Conv::Regparm`].
const ARG_REGS: [u8; 3] = [EAX, EDX, ECX];

/// The registers that a convention has for the arguments.
fn arg_regs(conv: Conv) -> &'static [u8] {
    if let Conv::Regparm(n) = conv { &ARG_REGS[..usize::from(n).min(3)] } else { &[] }
}

/// The registers of an argument, taken from those `left`: none when it goes
/// to the stack.
fn in_registers(t: Type, left: &mut &'static [u8]) -> &'static [u8] {
    let words = match t {
        Type::F32 | Type::F64 => 0,
        Type::I64 => 2,
        _ => 1,
    };
    if words > left.len() {
        // The ones after it go to the stack too.
        *left = &[];
    }
    if left.is_empty() {
        return &[];
    }
    let (its, others) = left.split_at(words);
    *left = others;
    its
}

/// What [`Lower::reads_again`] knows of the function: the block of each
/// instruction, the registers of integers and of floats the allocator
/// has, and, made when first wanted, the blocks where more integers are
/// live at once, and floats no more ([`at_most`]).
struct Seen {
    block: Vec<Option<Block>>,
    integers: usize,
    floats: usize,
    crowded: std::cell::OnceCell<Vec<bool>>,
}

impl Seen {
    /// Whether more integers are live at once in `b` than the allocator
    /// has registers for, while the floats fit in theirs.
    fn crowded(&self, p: &Prepared, b: Block) -> bool {
        self.crowded.get_or_init(|| {
            let (f, cfg) = (&p.func, &p.cfg);
            let live = ryvex_ir::analysis::live_in(f, cfg);
            // One register of integers for an integer or a pointer, two for
            // an `i64`, none for a constant or the address of a symbol or of
            // a slot, which the allocator makes again where it is read (see
            // `MachInst::remat`), if a memory operand does not read it
            // without a register.
            let integers = |v: Value| match (f.inst(v), f.ty(v)) {
                (I::Iconst(_) | I::Addr(_), _) | (_, Some(Type::F32 | Type::F64) | None) => 0,
                (&I::Slot { size, align }, _) if !rounded(size, align) => 0,
                (_, Some(Type::I64)) => 2,
                _ => 1,
            };
            let floats = |v: Value| matches!(f.ty(v), Some(Type::F32 | Type::F64)) as usize;
            (0..f.blocks.len() as u32)
                .map(|i| {
                    at_most(f, cfg, &live, Block(i), &integers) > self.integers
                        && at_most(f, cfg, &live, Block(i), &floats) <= self.floats
                })
                .collect()
        })[b.index()]
    }
}

/// The registers that the values live at once in the block `b` take at
/// their most, `live` the values live on entry of each block, `words` those
/// each value takes.
fn at_most(
    f: &ryvex_ir::Function,
    cfg: &ryvex_ir::analysis::Cfg,
    live: &[Vec<Value>],
    b: Block,
    words: &dyn Fn(Value) -> usize,
) -> usize {
    // The values live, and the registers they take.
    let mut now = (std::collections::HashSet::new(), 0);
    let add = |now: &mut (std::collections::HashSet<Value>, usize), x: Value| {
        if now.0.insert(x) {
            now.1 += words(x);
        }
        now.1
    };
    // Live at the end: what the successors read, their phis along this
    // edge included, and the operand of the terminator.
    let mut most = 0;
    for &s in &cfg.succs[b.index()] {
        for &x in &live[s.index()] {
            most = add(&mut now, x);
        }
        for &v in &f.block(s).insts {
            if let I::Phi(incoming) = f.inst(v) {
                for &(_, x) in incoming.iter().filter(|&&(p, _)| p == b) {
                    most = add(&mut now, x);
                }
            }
        }
    }
    if let Some(x) = f.block(b).term.arg() {
        most = add(&mut now, x);
    }
    // Each instruction, from the last: its value and what is live after
    // it, then its operands in place of its value.
    for &v in f.block(b).insts.iter().rev() {
        most = most.max(add(&mut now, v));
        if now.0.remove(&v) {
            now.1 -= words(v);
        }
        if !matches!(f.inst(v), I::Phi(_)) {
            f.inst(v).for_each_arg(|x| most = most.max(add(&mut now, x)));
        }
    }
    most
}

struct Lower<'a> {
    p: &'a Prepared,
    code: VCode<Inst>,
    /// The tables of jumps so far.
    tables: usize,
    /// The symbol of the function, when its code may hold its address.
    own: Option<&'a str>,
    /// The address the entries of the tables of jumps are counted from
    /// ([`Inst::TableBase`]), when one is read in a loop: computed once, at
    /// the start of the function.
    table_base: Option<Reg>,
    lo: Vec<Option<Reg>>,
    hi: Vec<Option<Reg>>,
    slots: Vec<(u32, u32)>,
    slot_values: Vec<(u32, Value)>,
    out: Vec<Inst>,
    outgoing: u32,
    /// Comparisons folded into the branch that reads them, and loads into
    /// the operations of floats that read them from memory.
    fused: Vec<bool>,
    /// The loads of another block that the operations reading them read
    /// again from memory (see [`ryvex_codegen::reread`]): not made where
    /// they are.
    reread: Vec<bool>,
    /// Whether the address of a symbol is read from the global offset
    /// table.
    through_got: &'a dyn Fn(&str) -> bool,
    /// The registers inline assembly may have.
    assembly: AsmRegisters,
    /// Whether the high half of each value is read ([`highs_read`]).
    high_read: Vec<bool>,
}

/// For each `i64`, whether an instruction reads its high half: not where
/// only truncations and system requests (which pass the low half of their
/// arguments) read it. The high half of a system request's result or of
/// an extension that nothing reads is not computed (`sar eax, 31` after
/// `int 0x80`).
fn highs_read(f: &Function) -> Vec<bool> {
    let mut read = vec![false; f.insts.len()];
    for d in &f.insts {
        if !matches!(d.inst, I::Cast(CastOp::Trunc, _) | I::Sys(..)) {
            d.inst.for_each_arg(|a| read[a.index()] = true);
        }
    }
    for b in &f.blocks {
        if let Some(a) = b.term.arg() {
            read[a.index()] = true;
        }
    }
    read
}

/// `integers` and `floats`: the registers of each the allocator has;
/// `through_got`: whether the address of a symbol is read from the global
/// offset table ([`Inst::LoadGot`]); `own`: the symbol of the function when
/// it is of this module alone and its address is fixed; `assembly`: the
/// registers inline assembly may have.
pub fn lower(
    p: &Prepared,
    (integers, floats): (usize, usize),
    through_got: &dyn Fn(&str) -> bool,
    own: Option<&str>,
    assembly: AsmRegisters,
) -> Lowered {
    let f = &p.func;
    let mut l = Lower {
        through_got,
        assembly,
        p,
        tables: 0,
        own,
        table_base: None,
        code: VCode { blocks: vec![], classes: vec![], early: vec![] },
        lo: vec![None; f.insts.len()],
        hi: vec![None; f.insts.len()],
        slots: vec![],
        slot_values: vec![],
        out: vec![],
        outgoing: 0,
        fused: vec![false; f.insts.len()],
        reread: vec![],
        high_read: highs_read(f),
    };
    // A load of a float of another block, read only by operations of
    // floats and comparisons that may read its bytes again (see
    // [`Lower::reads_again`]), in blocks with few integers live.
    let mut seen = Seen { block: vec![None; f.insts.len()], integers, floats, crowded: std::cell::OnceCell::new() };
    for &b in &p.order {
        for &v in &f.block(b).insts {
            seen.block[v.index()] = Some(b);
        }
    }
    l.reread = ryvex_codegen::reread::loads(f, &p.cfg, &|u, x| l.reads_again(u, x, &seen), &|a| l.known_address(a));
    for (fused, &again) in l.fused.iter_mut().zip(&l.reread) {
        *fused |= again;
    }
    // The bits of a value (`and x, y`) read only by a comparison with 0, a
    // branch or a choice: these test them, `test x, y` as clang writes it,
    // and the `and` is not made, nor the copy of `x` before it.
    for &b in &p.order {
        let bits = |cond: ICond, c: Value| p.uses[c.index()] == 1 && l.tested(cond, c).is_some();
        let mut made: Vec<Value> = vec![];
        for &v in &f.block(b).insts {
            match *f.inst(v) {
                I::Icmp(cond, a, z) if l.konst(z) == Some(0) && bits(cond, a) => made.push(a),
                I::Select(c, ..) if bits(ICond::Ne, c) && l.float_select(v).is_none() => made.push(c),
                _ => {}
            }
        }
        if let Term::Br(c, ..) = f.block(b).term
            && bits(ICond::Ne, c)
        {
            made.push(c);
        }
        made.iter().for_each(|m| l.fused[m.index()] = true);
    }
    for (bi, &b) in p.order.iter().enumerate() {
        let mut marks = p.marks(b);
        if bi == 0 {
            l.params();
            if own.is_none() && p.order.iter().any(|&b| p.table_in_loop(b)) {
                let dst = l.tmp(Class::Int);
                l.e(Inst::TableBase { dst, number: SHARED_BASE });
                l.table_base = Some(dst);
            }
        }
        let data = f.block(b);
        // A comparison read by the branch of its block alone sets the
        // flags of the branch.
        if let Term::Br(c, ..) = data.term
            && matches!(f.inst(c), I::Icmp(..))
            && p.uses[c.index()] == 1
            && data.insts.contains(&c)
        {
            l.fused[c.index()] = true;
        }
        // A word loaded only to be compared with a constant, or combined
        // with one and stored back where it was, is the memory operand of
        // the comparison or of the operation (`cmp dword [mem], imm`, `add
        // dword [mem], imm`), as clang writes them.
        let mut memory: Vec<(Value, Vec<Value>)> = vec![];
        for (k, &v) in data.insts.iter().enumerate() {
            let read = l.memory_operation(v, &data.insts[..k], &data.insts[k + 1..]);
            for x in &read {
                l.fused[x.index()] = true;
            }
            if !read.is_empty() {
                memory.push((v, read));
            }
        }
        // Those have their places where the instruction that reads them is.
        let mark_read = |marks: &mut Marks, out: &[Inst], v: Value| {
            for x in memory.iter().filter(|m| m.0 == v).flat_map(|m| &m.1) {
                marks.mark(out, Origin::Inst(*x));
            }
        };
        // A load of a float read once, by an operation of floats of the
        // block after it, is the memory operand of that operation (`addsd
        // d, [mem]` after the copy of the first operand: the scalar
        // operations of SSE do not want their operand aligned), when
        // nothing between them touches memory.
        for (k, &v) in data.insts.iter().enumerate() {
            if let Some(x) = l.foldable_load(v, &data.insts[..k]) {
                l.fused[x.index()] = true;
            }
        }
        // The integers between the floats and a float made of their bits
        // ([`Lower::float_bits`]), the comparisons of a choice of floats
        // computed as a mask ([`Lower::float_select`]) and the negations
        // the multiplication-additions take ([`Lower::negation`]), left
        // out where nothing else reads them, nor what reads them is made.
        let mut reads: std::collections::HashMap<Value, Vec<Option<Value>>> = std::collections::HashMap::new();
        for &v in &data.insts {
            let made = match (l.float_bits(v), l.float_select(v), f.inst(v)) {
                (Some((_, made)), ..) => made,
                (_, Some(FloatSelect::Mask { cond, .. }), _) => cond.values(None),
                (_, Some(FloatSelect::Op(..)), &I::Select(c, ..)) => vec![(c, None)],
                (.., &I::Fma(_, a, b, c)) => {
                    let negated = |x: &Value| matches!(f.inst(*x), I::Unary(UnOp::FNeg, _));
                    [a, b, c].into_iter().filter(negated).map(|x| (x, None)).collect()
                }
                _ => continue,
            };
            for (m, reader) in made {
                reads.entry(m).or_default().push(reader);
            }
        }
        reads.retain(|m, readers| data.insts.contains(m) && p.uses[m.index()] as usize == readers.len());
        loop {
            let made: std::collections::HashSet<Value> = reads.keys().copied().collect();
            let before = made.len();
            reads.retain(|_, readers| readers.iter().all(|r| r.is_none_or(|r| made.contains(&r))));
            if reads.len() == before {
                break;
            }
        }
        for m in reads.keys() {
            l.fused[m.index()] = true;
        }
        for &v in &data.insts {
            if !l.fused[v.index()] {
                mark_read(&mut marks, &l.out, v);
                marks.mark(&l.out, Origin::Inst(v));
                l.inst(v);
            }
        }
        if let Term::Br(c, ..) = data.term
            && l.fused[c.index()]
        {
            mark_read(&mut marks, &l.out, c);
        }
        marks.mark(&l.out, p.end(b));
        l.term(b);
        p.block_done();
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

    /// For an operation of floats `v` (add, sub, mul, div), the load among
    /// its operands that it can read from memory: of its type, read there
    /// alone, among the instructions `before` it in its block with none
    /// after it that touches memory (a store, a call, another load, which
    /// may be volatile). The second operand, or the first of an operation
    /// whose operands commute, which [`Lower::bin_float`] then swaps.
    fn foldable_load(&self, v: Value, before: &[Value]) -> Option<Value> {
        let f = &self.p.func;
        let t = f.ty(v)?;
        let I::Bin(op @ (BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv), a, b, _) = *f.inst(v) else {
            return None;
        };
        if !t.is_float() {
            return None;
        }
        let foldable = |x: Value| {
            matches!(f.inst(x), I::Load(..))
                && f.ty(x) == Some(t)
                && self.p.uses[x.index()] == 1
                && before.iter().rposition(|&y| y == x).is_some_and(|k| before[k + 1..].iter().all(|&y| self.pure(y)))
        };
        if foldable(b) {
            Some(b)
        } else if op.is_commutative() && foldable(a) {
            Some(a)
        } else {
            None
        }
    }

    /// For a comparison or a store `v` of a word, the values it reads from
    /// memory itself ([`Lower::memory_operand`]): a load of 4 bytes
    /// compared with a constant (`cmp dword [mem], imm`), it alone reading
    /// it; or the load and the operation of a store of the sum, the
    /// difference or the bits of that load and of a constant, to where it
    /// was loaded (`add dword [mem], imm`), each read once. Nothing between
    /// the load and its reader touches memory (`before`, and `after` it
    /// until the branch of the block where that compares); none is a
    /// signed comparison of a narrower type, which compares the sign
    /// extended.
    fn memory_operation(&self, v: Value, before: &[Value], after: &[Value]) -> Vec<Value> {
        let f = &self.p.func;
        let word = |x: Value| matches!(f.ty(x), Some(Type::I32 | Type::Ptr));
        let once = |x: Value| self.p.uses[x.index()] == 1 && !self.fused[x.index()];
        let near = |x: Value| {
            before.iter().rposition(|&y| y == x).is_some_and(|k| before[k + 1..].iter().all(|&y| self.pure(y)))
        };
        match *f.inst(v) {
            I::Icmp(_, a, b) if word(a) => {
                let x = if self.konst(b).is_some() { a } else { b };
                let k = if x == a { b } else { a };
                let branched = self.fused[v.index()];
                let ok = matches!(f.inst(x), I::Load(..))
                    && self.imm(k).is_some()
                    && once(x)
                    && near(x)
                    && (!branched || after.iter().all(|&y| self.pure(y)));
                if ok { vec![x] } else { vec![] }
            }
            I::Store(y, a, off) if word(y) && once(y) && near(y) => {
                let I::Bin(op @ (BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor), p, q, _) = *f.inst(y)
                else {
                    return vec![];
                };
                let (x, k) = if self.imm(q).is_some() { (p, q) } else { (q, p) };
                let loaded = matches!(*f.inst(x), I::Load(b, o) if b == a && o == off);
                let ordered = x == p || op != BinOp::Sub;
                if loaded && ordered && self.imm(k).is_some() && once(x) && near(x) { vec![x, y] } else { vec![] }
            }
            _ => vec![],
        }
    }

    /// The load of the address `base + off` that a comparison or a store
    /// reads from memory ([`Lower::memory_operation`]): its register and
    /// its offset.
    fn memory_operand(&mut self, x: Value) -> Option<(Reg, i32)> {
        match *self.p.func.inst(x) {
            I::Load(a, off) if self.fused[x.index()] && !self.reread[x.index()] => Some((self.reg(a), off)),
            _ => None,
        }
    }

    /// Whether an instruction neither touches memory nor stops the
    /// program: a load may move past it. A load is none (it may be
    /// volatile).
    fn pure(&self, x: Value) -> bool {
        matches!(
            self.p.func.inst(x),
            I::Iconst(_)
                | I::Fconst(_)
                | I::Bin(..)
                | I::Unary(..)
                | I::Icmp(..)
                | I::Fcmp(..)
                | I::Cast(..)
                | I::Select(..)
                | I::Copy(_)
                | I::Addr(_)
                | I::Nop
                | I::Debug(..)
        )
    }

    /// Whether the operation of floats or the comparison `u` reads the
    /// load `x` of another block from memory with no more code than from
    /// its register. The first operand of an operation is copied to the
    /// destination first: a load in its place (`movsd d, [mem]`), or the
    /// second operand read from memory (`subsd d, [mem]`), after a load or
    /// a copy of the first. A comparison (`ucomisd a, [mem]`) reads its
    /// second operand from memory: `b` of `gt` and `ge`, `a` of `lt` and
    /// `le`, which compare the other way, either of `eq` and `ne`; the
    /// other one no load of another block, which could be read again too.
    ///
    /// The address must stay in its register: a block where more integers
    /// are live at once than the allocator has registers for, and the
    /// floats fit in theirs, reads nothing again (the address spilled, each
    /// operation would load it first, where the float stays in its
    /// register), but through an address that the memory operand reads
    /// without a register ([`Lower::known_address`]). Where the floats do
    /// not fit either, a float read again is not one spilled and loaded
    /// again (`movsd xmm6, [esp + 8]`), as in the inner loop of an n-body
    /// simulation.
    fn reads_again(&self, u: Value, x: Value, seen: &Seen) -> bool {
        let f = &self.p.func;
        let t = f.ty(x);
        let Some(home) = seen.block[u.index()] else { return false };
        if !matches!(t, Some(Type::F32 | Type::F64)) {
            return false;
        }
        let reads = match *f.inst(u) {
            I::Bin(BinOp::FAdd | BinOp::FSub | BinOp::FMul | BinOp::FDiv, ..) => f.ty(u) == t,
            I::Fcmp(cond, a, b) if a != b => {
                let (memory, other) = if b == x { (b, a) } else { (a, b) };
                let second = match cond {
                    FCond::Gt | FCond::Ge => b,
                    FCond::Lt | FCond::Le => a,
                    FCond::Eq | FCond::Ne => memory,
                };
                memory == second && !(matches!(f.inst(other), I::Load(..)) && seen.block[other.index()] != Some(home))
            }
            _ => false,
        };
        let I::Load(at, _) = *f.inst(x) else { return false };
        reads && (self.known_address(at) || !seen.crowded(self.p, home))
    }

    /// Whether the memory operands reading at the address `a` need no
    /// register for it (see [`crate::inst::known_operands`]): that of a
    /// symbol not read from the global offset table, or of a slot not
    /// rounded when the program runs.
    fn known_address(&self, a: Value) -> bool {
        match self.p.func.inst(a) {
            I::Addr(sym) => !(self.through_got)(sym),
            &I::Slot { size, align } => !rounded(size, align),
            _ => false,
        }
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

    /// For the bits `a = and x, y` of integers, what sets the flags of a
    /// comparison `cond` of them with 0, if one instruction does: for the
    /// order of a narrow integer, whose sign is not that of its register, or
    /// for bits in both halves of an `i64`, none does.
    fn tested(&self, cond: ICond, a: Value) -> Option<Tested> {
        let I::Bin(BinOp::And, x, y, _) = *self.p.func.inst(a) else { return None };
        let t = self.ty(a);
        let zero = matches!(cond, ICond::Eq | ICond::Ne);
        if !(t.is_int() || t == Type::Ptr) || !zero && !matches!(t, Type::I32 | Type::Ptr) {
            return None;
        }
        let (x, y) = if self.konst(x).is_some() { (y, x) } else { (x, y) };
        match self.konst(y).map(|k| k & t.mask()) {
            Some(k) if t == Type::I64 => match (k as u32, (k >> 32) as u32) {
                (k, 0) => Some(Tested::Imm(x, k, false)),
                (0, k) => Some(Tested::High(x, k)),
                _ => None,
            },
            Some(k) => Some(Tested::Imm(x, k as u32, !zero)),
            None if t == Type::I64 => None,
            None => Some(Tested::Regs(x, y)),
        }
    }

    fn test(&mut self, t: Tested) {
        match t {
            Tested::Regs(x, y) => {
                let (a, b) = (self.reg(x), self.reg(y));
                self.e(Inst::Test { a, b })
            }
            Tested::Imm(x, imm, sign) => {
                let a = self.reg(x);
                self.e(Inst::TestImm { a, imm, sign })
            }
            Tested::Truth(r) => self.e(Inst::Test { a: r, b: r }),
            Tested::High(x, imm) => {
                let (_, a) = self.pair(x);
                self.e(Inst::TestImm { a, imm, sign: false })
            }
        }
    }

    /// What tests the integer `c` against 0 with no code before it, the
    /// flags being set by [`Lower::test`]; else the register that is not 0
    /// when `c` is not ([`Lower::truth`]), computed here.
    fn tested_or_truth(&mut self, c: Value) -> Tested {
        match self.tested(ICond::Ne, c) {
            Some(t) if self.fused[c.index()] => t,
            _ => Tested::Truth(self.truth(c)),
        }
    }

    /// The constant of a value of 32 bits or less, as an immediate.
    fn imm(&self, v: Value) -> Option<i32> {
        self.konst(v).map(|x| x as u32 as i32)
    }

    /// For an operand `x` of a multiplication-addition, the float `x` is
    /// the negation of, when the multiplication-additions of its block
    /// alone read it: the instruction negates it ([`Inst::Fma`]).
    fn negation(&self, x: Value) -> Option<Value> {
        match *self.p.func.inst(x) {
            I::Unary(UnOp::FNeg, y) if self.fused[x.index()] => Some(y),
            _ => None,
        }
    }

    /// A float constant of `bits` in `d`: made from nothing when it is a
    /// mask ([`FMask`]: `+0.0`, `-0.0`), with a `movd` of its high half
    /// shifted when its low half is zero (`1.0`, `0.5`, `2^52`...),
    /// otherwise of its two halves.
    fn fconst(&mut self, double: bool, d: Reg, bits: u64) {
        let sign = if double { 1 << 63 } else { 1 << 31 };
        let mask = match bits {
            0 => Some(FMask::Zero),
            _ if bits == sign => Some(FMask::Sign { double }),
            _ => None,
        };
        if let Some(mask) = mask {
            return self.e(Inst::FMask { mask, dst: d });
        }
        let g = self.tmp(Class::Int);
        if !double || bits as u32 == 0 {
            self.e(Inst::MovImm { dst: g, imm: if double { (bits >> 32) as u32 } else { bits as u32 } });
            self.e(Inst::MovIF { dst: d, src: g });
            if double {
                self.e(Inst::ShiftUp32 { dst: d });
            }
            return;
        }
        let hi = self.tmp(Class::Int);
        self.e(Inst::MovImm { dst: g, imm: bits as u32 });
        self.e(Inst::MovImm { dst: hi, imm: (bits >> 32) as u32 });
        let tmp = self.tmp(Class::Float);
        self.e(Inst::PackF64 { dst: d, lo: g, hi, tmp });
    }

    /// For `v = bitcast w` of a float whose bits `w` are an `and` of the
    /// bits of a float of its type with every bit but the sign (`fabs` as
    /// the front-ends write it) or with the sign alone, or an `or` of two
    /// such (`copysign`), or of one and a constant: the parts, which the
    /// XMM registers put together with masks ([`Lower::bits_of_floats`]),
    /// and the integer instructions between them and `v`, each with the
    /// one of them that reads it (`None` for `w`, which `v` reads).
    fn float_bits(&self, v: Value) -> Option<(Vec<BitsPart>, Made)> {
        let f = &self.p.func;
        let t = f.ty(v)?;
        let I::Cast(CastOp::Bitcast, w) = *f.inst(v) else { return None };
        let it = f.ty(w)?;
        if !matches!(t, Type::F32 | Type::F64) || it.bits() != t.bits() || !it.is_int() {
            return None;
        }
        let double = t == Type::F64;
        let sign = 1u64 << (it.bits() - 1);
        let mut made = vec![];
        let part = |x: Value, reader: Option<Value>, made: &mut Made| -> Option<BitsPart> {
            match *f.inst(x) {
                I::Iconst(k) => Some(BitsPart::Const(k & it.mask())),
                I::Bin(BinOp::And, a, b, _) => {
                    let (y, m) = match (f.inst(a), f.inst(b)) {
                        (_, I::Iconst(m)) => (a, *m & it.mask()),
                        (I::Iconst(m), _) => (b, *m & it.mask()),
                        _ => return None,
                    };
                    let I::Cast(CastOp::Bitcast, y0) = *f.inst(y) else { return None };
                    let mask = match m {
                        _ if m == sign => FMask::Sign { double },
                        _ if m == !sign & it.mask() => FMask::Magnitude { double },
                        _ => return None,
                    };
                    if f.ty(y0) != Some(t) {
                        return None;
                    }
                    made.extend([(x, reader), (y, Some(x))]);
                    Some(BitsPart::Masked(y0, mask))
                }
                _ => None,
            }
        };
        let parts = match *f.inst(w) {
            I::Bin(BinOp::Or, p, q, _) => {
                made.push((w, None));
                let parts = vec![part(p, Some(w), &mut made)?, part(q, Some(w), &mut made)?];
                if parts.iter().all(|x| matches!(x, BitsPart::Const(_))) {
                    return None;
                }
                parts
            }
            I::Bin(BinOp::And, ..) => vec![part(w, None, &mut made)?],
            _ => return None,
        };
        Some((parts, made))
    }

    /// The float `v` of [`Lower::float_bits`]: each part `andps` with its
    /// mask, then `orps`; the magnitude of one and the sign of the other
    /// (`copysign`) with one mask, `andps` and `andnps`.
    fn bits_of_floats(&mut self, v: Value, parts: Vec<BitsPart>) {
        let double = self.ty(v) == Type::F64;
        let d = self.reg(v);
        let mut regs = vec![];
        let mut magnitude = None;
        for part in &parts {
            let r = self.tmp(Class::Float);
            match *part {
                BitsPart::Const(bits) => self.fconst(double, r, bits),
                // The sign of a float after its magnitude: the mask of
                // the magnitude, `andnps`.
                BitsPart::Masked(x, FMask::Sign { .. }) if let Some(m) = magnitude => {
                    let rx = self.reg(x);
                    self.e(Inst::MovF { dst: r, src: m });
                    self.e(Inst::FLogic { op: FLogic::AndNot, dst: r, src: rx });
                }
                BitsPart::Masked(x, mask) => {
                    let (rx, m) = (self.reg(x), self.tmp(Class::Float));
                    self.e(Inst::FMask { mask, dst: m });
                    self.e(Inst::MovF { dst: r, src: rx });
                    self.e(Inst::FLogic { op: FLogic::And, dst: r, src: m });
                    if matches!(mask, FMask::Magnitude { .. }) {
                        magnitude = Some(m);
                    }
                }
            }
            regs.push(r);
        }
        self.e(Inst::MovF { dst: d, src: regs[0] });
        if let Some(&r) = regs.get(1) {
            self.e(Inst::FLogic { op: FLogic::Or, dst: d, src: r });
        }
    }

    /// How a choice of floats `v` is computed without a jump: by `minsd`
    /// or `maxsd` where it chooses the smaller or the greater of the two
    /// operands of its comparison (`x < y ? x : y`), else by the mask of
    /// its condition, when that is a comparison of floats of its type, or
    /// the `and` or the `or` of two. Not when the condition reads a load of
    /// another block that it would read again from memory
    /// ([`ryvex_codegen::reread`]).
    fn float_select(&self, v: Value) -> Option<FloatSelect> {
        let f = &self.p.func;
        let I::Select(c, a, b) = *f.inst(v) else { return None };
        let t = f.ty(v)?;
        if !matches!(t, Type::F32 | Type::F64) {
            return None;
        }
        if let I::Fcmp(cond, x, y) = *f.inst(c)
            && f.ty(x) == Some(t)
            && !self.reread[x.index()]
            && !self.reread[y.index()]
        {
            let op = match cond {
                FCond::Gt if (a, b) == (x, y) => Some(FloatSelect::Op(FOp::Max, x, y)),
                FCond::Gt if (a, b) == (y, x) => Some(FloatSelect::Op(FOp::Min, y, x)),
                FCond::Lt if (a, b) == (x, y) => Some(FloatSelect::Op(FOp::Min, x, y)),
                FCond::Lt if (a, b) == (y, x) => Some(FloatSelect::Op(FOp::Max, y, x)),
                _ => None,
            };
            if op.is_some() {
                return op;
            }
        }
        let cond = self.mask_of(c, t, 2)?;
        Some(FloatSelect::Mask { cond, t: a, f: b })
    }

    /// The condition `c` as a mask of floats of type `t`, as far as `depth`
    /// `and` and `or` show it.
    fn mask_of(&self, c: Value, t: Type, depth: u32) -> Option<Cond> {
        let f = &self.p.func;
        match *f.inst(c) {
            I::Fcmp(cond, x, y) if f.ty(x) == Some(t) && !self.reread[x.index()] && !self.reread[y.index()] => {
                // `gt` and `ge` as `lt` and `le` of the operands swapped.
                let (pred, x, y) = match cond {
                    FCond::Eq => (0, x, y),
                    FCond::Lt => (1, x, y),
                    FCond::Le => (2, x, y),
                    FCond::Ne => (4, x, y),
                    FCond::Gt => (1, y, x),
                    FCond::Ge => (2, y, x),
                };
                Some(Cond::Cmp { at: c, pred, x, y })
            }
            I::Bin(op @ (BinOp::And | BinOp::Or), a, b, _) if depth > 0 && f.ty(c) == Some(Type::I8) => {
                let op = if op == BinOp::And { FLogic::And } else { FLogic::Or };
                let (a, b) = (self.mask_of(a, t, depth - 1)?, self.mask_of(b, t, depth - 1)?);
                Some(Cond::Both { at: c, op, a: Box::new(a), b: Box::new(b) })
            }
            _ => None,
        }
    }

    /// The mask of a condition, in a new register.
    fn mask(&mut self, cond: &Cond, double: bool) -> Reg {
        match *cond {
            Cond::Cmp { pred, x, y, .. } => {
                let (rx, ry, m) = (self.reg(x), self.reg(y), self.tmp(Class::Float));
                self.e(Inst::MovF { dst: m, src: rx });
                self.e(Inst::FCmp { double, pred, dst: m, src: ry });
                m
            }
            Cond::Both { op, ref a, ref b, .. } => {
                let (ma, mb) = (self.mask(a, double), self.mask(b, double));
                self.e(Inst::FLogic { op, dst: ma, src: mb });
                ma
            }
        }
    }

    /// A choice of floats of [`Lower::float_select`]: `d = x; minsd d, y`,
    /// or `d = (m & t) | (!m & f)` of the mask `m` of the condition.
    fn choose_float(&mut self, v: Value, choice: FloatSelect) {
        let double = self.ty(v) == Type::F64;
        match choice {
            FloatSelect::Op(op, x, y) => {
                let (rx, ry, d) = (self.reg(x), self.reg(y), self.reg(v));
                self.e(Inst::MovF { dst: d, src: rx });
                self.e(Inst::FAlu { op, double, dst: d, src: ry })
            }
            FloatSelect::Mask { cond, t, f } => {
                let m = self.mask(&cond, double);
                let (rt, rf, d) = (self.reg(t), self.reg(f), self.reg(v));
                self.e(Inst::MovF { dst: d, src: rt });
                self.e(Inst::FLogic { op: FLogic::And, dst: d, src: m });
                self.e(Inst::FLogic { op: FLogic::AndNot, dst: m, src: rf });
                self.e(Inst::FLogic { op: FLogic::Or, dst: d, src: m })
            }
        }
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
        // Where each parameter is: its registers, or its offset.
        let (mut left, mut off) = (arg_regs(f.conv), 0);
        let places: Vec<(&[u8], u32)> = f
            .params
            .iter()
            .map(|&t| {
                let its = in_registers(t, &mut left);
                let at = off;
                off += if its.is_empty() { word_bytes(t) } else { 0 };
                (its, at)
            })
            .collect();
        let params: Vec<(Value, u32)> = f
            .block(f.entry())
            .insts
            .iter()
            .filter_map(|&v| match f.inst(v) {
                I::Param(i) => Some((v, *i)),
                _ => None,
            })
            .collect();
        // Those of the registers first, which nothing changes before.
        for &(v, i) in &params {
            match *places[i as usize].0 {
                [] => {}
                [lo, hi] => {
                    let (dl, dh) = self.pair(v);
                    self.mov(dl, Reg::phys(lo));
                    self.mov(dh, Reg::phys(hi));
                }
                [r, ..] => {
                    let d = self.reg(v);
                    self.mov(d, Reg::phys(r));
                }
            }
        }
        for (v, i) in params {
            let t = self.ty(v);
            let (registers, at) = places[i as usize];
            if !registers.is_empty() {
                if t != Type::I64 {
                    let d = self.reg(v);
                    self.narrow(d, t);
                }
            } else if t == Type::I64 {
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

    /// A call of the convention of C ([`Lower::call_as`]).
    fn call(&mut self, words: Vec<Word>, sret: bool, target: Result<String, Reg>, results: &[(Value, Type)]) {
        self.call_as(&[], words, if sret { 4 } else { 0 }, target, results);
    }

    /// A call whose arguments are the values `args`, by its convention.
    fn call_values(
        &mut self,
        conv: Conv,
        args: &[Value],
        sret: bool,
        target: Result<String, Reg>,
        results: &[(Value, Type)],
    ) {
        let (mut left, mut in_regs, mut words) = (arg_regs(conv), vec![], vec![]);
        for &a in args {
            let registers = in_registers(self.ty(a), &mut left);
            let its = self.words(a);
            if registers.is_empty() {
                words.extend(its);
            } else {
                in_regs.extend(registers.iter().zip(its).map(|(&r, w)| match w {
                    Word::Int(from) | Word::F32(from) | Word::F64(from) => (r, from),
                }));
            }
        }
        // The callee takes the address of the result off the stack, where
        // it is there.
        let pop = if sret && in_regs.is_empty() { 4 } else { 0 };
        self.call_as(&in_regs, words, pop, target, results);
    }

    /// A call: the arguments stored at the bottom of the frame, then the
    /// results taken from their registers. `results`: the values of the
    /// results, in order, with their types.
    /// `in_regs`: the arguments in registers, and those; `pop`: the bytes
    /// that the callee takes off the stack.
    fn call_as(
        &mut self,
        in_regs: &[(u8, Reg)],
        words: Vec<Word>,
        pop: u32,
        target: Result<String, Reg>,
        results: &[(Value, Type)],
    ) {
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
        for &(r, from) in in_regs {
            self.mov(Reg::phys(r), from);
        }
        let args = in_regs.iter().map(|&(r, _)| Reg::phys(r)).collect();
        match target {
            Ok(sym) => self.e(Inst::CallSym { sym, args, rets, pop, x87 }),
            Err(target) => self.e(Inst::CallReg { target, args, rets, pop, x87 }),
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
                let double = t == Some(Type::F64);
                let bits = if double { x.to_bits() } else { (x as f32).to_bits() as u64 };
                self.fconst(double, d, bits)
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
            // FMA: `vfmadd231sd d, a, b` on a copy of the addend, a negated
            // factor or addend read there alone taken by `vfnmadd231sd`,
            // `vfmsub231sd`; without FMA, a call or two operations
            // (`ryvex_codegen::fma`).
            I::Fma(_, a, b, c) => {
                let [(a, na), (b, nb), (c, sub)] = [a, b, c].map(|x| match self.negation(x) {
                    Some(y) => (y, true),
                    None => (x, false),
                });
                let (ra, rb, rc) = (self.reg(a), self.reg(b), self.reg(c));
                let d = self.reg(v);
                self.e(Inst::MovF { dst: d, src: rc });
                self.e(Inst::Fma { double: t == Some(Type::F64), neg: na != nb, sub, dst: d, a: ra, b: rb })
            }
            I::Unary(op, a) => self.unary(v, op, a),
            I::Icmp(c, a, b) => {
                let cc = self.compare(c, a, b);
                let d = self.reg(v);
                self.e(Inst::Setcc { cc, dst: d })
            }
            I::Fcmp(c, a, b) => {
                let double = self.ty(a) == Type::F64;
                // No register for a load of another block read again.
                let [ra, rb] = [a, b].map(|x| (!self.reread[x.index()]).then(|| self.reg(x)));
                let d = self.reg(v);
                match c {
                    FCond::Gt | FCond::Ge => {
                        self.ucomi(double, ra, b, rb);
                        self.e(Inst::Setcc { cc: if c == FCond::Gt { Cc::A } else { Cc::Ae }, dst: d })
                    }
                    FCond::Lt | FCond::Le => {
                        self.ucomi(double, rb, a, ra);
                        self.e(Inst::Setcc { cc: if c == FCond::Lt { Cc::A } else { Cc::Ae }, dst: d })
                    }
                    FCond::Eq | FCond::Ne => {
                        let t2 = self.tmp(Class::Int);
                        // Either operand second: the one read from memory,
                        // if one is.
                        let (ra, b, rb) = if ra.is_none() { (rb, a, ra) } else { (ra, b, rb) };
                        self.ucomi(double, ra, b, rb);
                        let (c1, c2, op) =
                            if c == FCond::Eq { (Cc::E, Cc::Np, Alu::And) } else { (Cc::Ne, Cc::P, Alu::Or) };
                        self.e(Inst::Setcc { cc: c1, dst: d });
                        self.e(Inst::Setcc { cc: c2, dst: t2 });
                        self.e(Inst::Alu { op, dst: d, src: t2 })
                    }
                }
            }
            I::Cast(op, a) => self.cast(v, op, a),
            I::Select(..) if let Some(choice) = self.float_select(v) => self.choose_float(v, choice),
            I::Select(c, a, b) => {
                let t = t.expect("typed");
                let bits = self.tested_or_truth(c);
                if t == Type::I64 {
                    let ((dl, dh), (al, ah), (bl, bh)) = (self.pair(v), self.pair(a), self.pair(b));
                    self.mov(dl, bl);
                    self.mov(dh, bh);
                    self.test(bits);
                    self.e(Inst::Cmov { cc: Cc::Ne, dst: dl, src: al });
                    self.e(Inst::Cmov { cc: Cc::Ne, dst: dh, src: ah });
                } else {
                    let (ra, rb) = (self.reg(a), self.reg(b));
                    let d = self.reg(v);
                    self.mov_t(t, d, rb);
                    self.test(bits);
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
                // The operation on the word loaded there ([`Lower::memory_operation`]).
                if self.fused[x.index()]
                    && let I::Bin(op, p, q, _) = *self.p.func.inst(x)
                {
                    let k = if self.memory_operand(p).is_some() { q } else { p };
                    let imm = self.imm(k).expect("a constant");
                    let op = match op {
                        BinOp::Add => Alu::Add,
                        BinOp::Sub => Alu::Sub,
                        BinOp::And => Alu::And,
                        BinOp::Or => Alu::Or,
                        _ => Alu::Xor,
                    };
                    return self.e(Inst::AluMemImm { op, base, off, imm });
                }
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
                let slot = self.slots.len() as u32 - 1;
                if rounded(size, align) {
                    self.e(Inst::LeaRounded { dst: d, slot })
                } else {
                    self.e(Inst::LeaFrame { dst: d, at: FrameRef::Slot(slot) })
                }
            }
            I::Addr(sym) => {
                let d = self.reg(v);
                self.e(Inst::LeaSym { dst: d, sym })
            }
            I::Call(callee, args, sret) | I::CallAs(Conv::C, Callee::Symbol(callee), args, sret) => {
                let results = self.call_results(v, t);
                self.call_values(Conv::C, &args, sret, Ok(callee), &results)
            }
            I::CallInd(p, args, sret) => {
                let target = self.reg(p);
                let results = self.call_results(v, t);
                self.call_values(Conv::C, &args, sret, Err(target), &results)
            }
            I::CallAs(conv, callee, args, sret) => {
                let target = match callee {
                    Callee::Symbol(s) => Ok(s),
                    Callee::Value(p) => Err(self.reg(p)),
                };
                let results = self.call_results(v, t);
                self.call_values(conv, &args, sret, target, &results)
            }
            I::Asm(asm) => self.asm(v, &asm),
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
        // ebx last: in position-independent code, it holds the address of
        // the global offset table, which the address of a symbol computed
        // again for another argument reads (see `MachInst::remat`).
        let mut used = vec![];
        for (&r, &p) in regs.iter().zip(dests).rev() {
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
        if self.high_read[v.index()] {
            self.mov(hi, lo);
            self.e(Inst::ShiftImm { op: Shift::Sar, dst: hi, imm: 31 });
        }
    }

    /// Compares `a` and `b` for `c`: the condition of the flags that holds
    /// when `a c b` does.
    fn compare(&mut self, c: ICond, a: Value, b: Value) -> Cc {
        let t = self.ty(a);
        if self.fused[a.index()]
            && self.konst(b) == Some(0)
            && let Some(bits) = self.tested(c, a)
        {
            self.test(bits);
            return icc(if t == Type::Ptr { unsigned(c) } else { c });
        }
        if t == Type::I64 {
            return self.compare64(c, a, b);
        }
        // The constant second, as an immediate.
        if self.konst(a).is_some() && self.konst(b).is_none() {
            return self.compare(c.swap(), b, a);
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
        if let (Some((base, off)), Some(imm)) = (self.memory_operand(a), self.imm(b)) {
            self.e(Inst::AluMemImm { op: Alu::Cmp, base, off, imm });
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
            UnOp::Bswap => {
                self.mov(d, ra);
                self.e(Inst::Bswap { dst: d })
            }
            // The number of the bit, or what the operation gives of 0, for
            // which `bsf` and `bsr` set the flag Z (for `clz`, before the
            // `xor` that counts from the top).
            UnOp::Ctz | UnOp::Clz => {
                let high = op == UnOp::Clz;
                let none = self.tmp(Class::Int);
                self.e(Inst::MovImm { dst: none, imm: if high { 63 } else { 32 } });
                self.e(Inst::BitScan { high, dst: d, src: ra });
                self.e(Inst::Cmov { cc: Cc::E, dst: d, src: none });
                if high {
                    self.e(Inst::AluImm { op: Alu::Xor, dst: d, imm: 31 })
                }
            }
            // `xorps` with the sign bit, made from nothing.
            UnOp::FNeg => {
                self.e(Inst::MovF { dst: d, src: ra });
                let m = self.tmp(Class::Float);
                self.e(Inst::FMask { mask: FMask::Sign { double: t == Type::F64 }, dst: m });
                self.e(Inst::FLogic { op: FLogic::Xor, dst: d, src: m })
            }
            UnOp::FSqrt => {
                self.e(Inst::MovF { dst: d, src: ra });
                self.e(Inst::FAlu { op: FOp::Sqrt, double: t == Type::F64, dst: d, src: d })
            }
            _ => {
                let mode = round_mode(op).filter(|_| native_rounding(op, t));
                let mode = mode.expect("the roundings of floats are computed before (`ryvex_codegen::rounding`)");
                self.e(Inst::Round { double: t == Type::F64, mode, dst: d, src: ra })
            }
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

    /// An operation of floats into `d`: `d` = `a`, then `addsd d, b`. A
    /// load folded into the operation ([`Lower::foldable_load`]) is its
    /// second operand; one of another block read again here
    /// ([`Lower::reads_again`]) too, unless it is the first operand of an
    /// operation whose operands do not commute: loaded into `d` in place of
    /// the copy (`movsd d, [mem]`).
    fn bin_float(&mut self, d: Reg, t: Type, op: BinOp, a: Value, b: Value) {
        let f = &self.p.func;
        let loaded = |x: Value| self.fused[x.index()] && matches!(f.inst(x), I::Load(..));
        let (a, b) = match (loaded(a), loaded(b)) {
            (true, false) if !self.reread[a.index()] || op.is_commutative() => (b, a),
            _ => (a, b),
        };
        let (a_loaded, b_loaded) = (loaded(a), loaded(b));
        let ra = (!a_loaded).then(|| self.reg(a));
        let rb = (!b_loaded).then(|| self.reg(b));
        let double = t == Type::F64;
        let op = match op {
            BinOp::FAdd => FOp::Add,
            BinOp::FSub => FOp::Sub,
            BinOp::FMul => FOp::Mul,
            _ => FOp::Div,
        };
        match ra {
            Some(ra) => self.e(Inst::MovF { dst: d, src: ra }),
            None => {
                let (base, off) = self.memory(a);
                self.e(Inst::LoadF { double, dst: d, base, off })
            }
        }
        match rb {
            Some(rb) => self.e(Inst::FAlu { op, double, dst: d, src: rb }),
            None => {
                let (base, off) = self.memory(b);
                self.e(Inst::FAluMem { op, double, dst: d, base, off })
            }
        }
    }

    /// The register of the address of the load `x`, and its offset.
    fn memory(&mut self, x: Value) -> (Reg, i32) {
        let I::Load(at, off) = *self.p.func.inst(x) else { unreachable!("a load") };
        (self.reg(at), off)
    }

    /// `ucomisd a, b` of the register `a` and the value `b`, in its register
    /// `rb`, or else read again from memory: `ucomisd a, [mem]`.
    fn ucomi(&mut self, double: bool, a: Option<Reg>, b: Value, rb: Option<Reg>) {
        let a = a.expect("the first operand in a register");
        if let Some(b) = rb {
            return self.e(Inst::Ucomi { double, a, b });
        }
        let (base, off) = self.memory(b);
        self.e(Inst::UcomiMem { double, a, base, off })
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
        if t.is_float() {
            return self.bin_float(d, t, op, a, b);
        }
        let ra = self.reg(a);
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
                match self.imm(b) {
                    // imul d, a, imm: no copy.
                    Some(imm) => self.e(Inst::ImulImm { dst: d, src: ra, imm }),
                    None => {
                        let rb = self.reg(b);
                        self.mov(d, ra);
                        self.e(Inst::Imul { dst: d, src: rb })
                    }
                }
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
                    if self.high_read[v.index()] {
                        self.e(Inst::MovImm { dst: dh, imm: 0 });
                    }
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
                    if self.high_read[v.index()] {
                        self.mov(dh, dl);
                        self.e(Inst::ShiftImm { op: Shift::Sar, dst: dh, imm: 31 });
                    }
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
            CastOp::Bitcast if let Some((parts, _)) = self.float_bits(v) => self.bits_of_floats(v, parts),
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

    /// The copies of the phis of `to` on the edge from `b`, which are
    /// parallel: every source is read before any phi is written.
    fn phi_copies(&mut self, b: Block, to: Block) {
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
    }

    /// A jump to the block of `table` of the value `x`, or to `default`: the
    /// distance of the value from the start of the table, as an integer
    /// without a sign, is below the length of the table for the values in it
    /// only. For an `i64`, its high half is then 0.
    fn jump_table(&mut self, x: Value, table: &Table, default: Block) {
        let long = self.ty(x) == Type::I64;
        let (r, index) = (self.reg(x), self.tmp(Class::Int));
        self.mov(index, r);
        let low = table.low as u32 as i32;
        if table.low != 0 {
            self.e(Inst::AluImm { op: Alu::Sub, dst: index, imm: low });
        }
        let len = table.blocks.len() as i32;
        let target = self.block_index(default);
        if long {
            let high = self.tmp(Class::Int);
            let from = self.pair(x).1;
            self.mov(high, from);
            if table.low != 0 {
                self.e(Inst::AluImm { op: Alu::Sbb, dst: high, imm: (table.low >> 32) as u32 as i32 });
            }
            // The 64 bits less the length: a borrow when they are below.
            self.e(Inst::AluImm { op: Alu::Cmp, dst: index, imm: len });
            self.e(Inst::AluImm { op: Alu::Sbb, dst: high, imm: 0 });
            self.e(Inst::Jcc { cc: Cc::Ae, target });
        } else {
            self.e(Inst::AluImm { op: Alu::Cmp, dst: index, imm: len - 1 });
            self.e(Inst::Jcc { cc: Cc::A, target });
        }
        let targets: std::sync::Arc<[usize]> = table.blocks.iter().map(|&b| self.block_index(b)).collect();
        let number = self.tables;
        self.tables += 1;
        let base = match (self.own, self.table_base) {
            (Some(own), _) => Base::Start(own.into()),
            (_, Some(base)) => Base::Reg(base, SHARED_BASE),
            _ => {
                let dst = self.tmp(Class::Int);
                self.e(Inst::TableBase { dst, number });
                Base::Reg(dst, number)
            }
        };
        self.e(Inst::TableEntry { index, base, table: number, targets });
        self.e(Inst::TableJump { to: index });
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
                let pop = if f.sret && f.conv == Conv::C { 4 } else { 0 };
                self.e(Inst::Ret { rets, x87, pop })
            }
            Term::Jump(to) => {
                self.phi_copies(b, to);
                let target = self.block_index(to);
                self.e(Inst::Jmp { target })
            }
            Term::Br(c, then, other) => {
                // The copies of an edge back to the head of a loop, before
                // the branch (see `prepare::latch_copies`).
                if let Some(to) = self.p.latch[b.index()] {
                    self.phi_copies(b, to);
                    self.code.early.push(self.p.copied(b, to, &[&self.lo, &self.hi]));
                }
                let cc = match *f.inst(c) {
                    I::Icmp(cond, a, b) if self.fused[c.index()] => self.compare(cond, a, b),
                    _ => {
                        let bits = self.tested_or_truth(c);
                        self.test(bits);
                        Cc::Ne
                    }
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
                if let Some(table) = self.p.table(&cases, default) {
                    return self.jump_table(x, &table, default);
                }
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
            Term::Trap | Term::Unreachable => self.e(Inst::Ud2),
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
