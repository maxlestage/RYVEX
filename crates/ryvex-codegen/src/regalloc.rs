//! Register allocation, for every backend with registers: by weight, and by
//! linear scan where that costs less.
//!
//! A backend selects instructions on virtual registers, and may name physical
//! registers where the instruction set or the calling convention wants them
//! (arguments, results, `div` on x86-64). The allocator:
//!
//! 1. numbers positions: instruction `i` reads its operands at `2i` and writes
//!    its results at `2i + 1`;
//! 2. computes which virtual registers are live across blocks, and gives each
//!    one interval, from its first position to its last;
//! 3. gives each physical register the ranges where it is taken by the code
//!    itself (written, then read; overwritten by a call);
//! 4. joins the values of copies into webs (a phi, the values it receives
//!    and the temporaries its copies go through) whose ranges do not meet,
//!    or meet only where they hold the same value (a copy and its source,
//!    see [`webs`]);
//! 5. scans the intervals by start, giving each a free register whose ranges do
//!    not meet it, preferably the one of the other side of a move (or of a
//!    move after it, through a register that has none yet; or, for the
//!    copy before an operation whose operands may be swapped, the register
//!    of the operand that dies there, see [`MachInst::commutes`]), else one
//!    free for the rest of its web (the phi of a loop, met first, takes a
//!    register that its next value, live across a call, may keep: the
//!    copies on the edge back come to nothing); when none is free, the
//!    interval that is cheapest to keep in memory goes there: the one with
//!    the fewest reads and writes for its length, each counting as many
//!    times as its block runs (ten turns for a loop, a branch half of the
//!    times on each side, see `frequencies`: a value carried around a loop and
//!    read at each turn stays in a register), a constant of one instruction
//!    counting half as much (computed again where it is read, it takes no
//!    store), one of several as much as any value (two instructions where
//!    it is read, against one reload). A constant of one instruction that is
//!    only copied takes no register: each copy is the constant itself; the
//!    same constant of several instructions computed twice in the first
//!    block (as `i32` and as `i64`) is one value;
//!    The values of a web that go to memory share a slot where they could
//!    share a register, and the copies between them are nothing, for the
//!    backends that ask for it ([`RegInfo::share_web_slots`]);
//! 6. lends to a value in memory, around a loop that reads it, a register
//!    whose own values the loop does not name, or less: these are in a slot
//!    in the loop, written before it and read back after it (see
//!    `around_loops`);
//! 7. gives a value in memory a register in the blocks where one is left
//!    that saves more reads than it costs on the ways into them (the hot
//!    path of a loop whose slow path needs them all): see `in_blocks`; the
//!    blocks were cut around their calls first (see `cut_at_calls`), so that
//!    it may have one between two calls, among those they overwrite;
//! 8. rewrites the code: registers in place of virtual ones, and for those in
//!    memory, a reload into a scratch register before the instruction and a
//!    spill after it, or the instruction that does it in the slot itself
//!    where the backend has one ([`RegInfo::in_slot`]); an argument the
//!    caller gave on the stack stays there ([`RegInfo::own_slot`]), and a
//!    spill written over before it is read is left out; a copy of a constant
//!    is the constant itself, computed in the place of the copy, where it is
//!    then computed nowhere else (see `fold_constants`).
//!
//! Step 5 has another way, tried first: whole webs take registers, the ones
//! with the most reads and writes for their length first (see `by_weight`).
//! Where that leaves values in memory or copies in a short function, the
//! scan is tried as well, and the code that would run the fewest
//! instructions, by how many times each block runs, is the one given.
//!
//! A backend keeps two scratch registers per class out of allocation (an
//! instruction reads all of its operands before it writes its results); a
//! function that has no value in memory has no use for them, and may have
//! them as the others ([`RegInfo::lends`]). An
//! instruction with more values of a class in memory than that, such as a
//! store of x86-64 or AArch64 whose value, base and index all went there,
//! borrows for the others registers it does not name: each is written to a
//! slot of its own before the instruction and read back after it. So may not
//! the instruction that ends a block, after which nothing runs: a backend
//! whose jump could need it makes two instructions of it.

use crate::cut::{Cut, NEVER};
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt::Debug;
use std::mem::{Discriminant, discriminant};

/// A register: physical below [`VIRT`], virtual from it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Reg(pub u32);

pub const VIRT: u32 = 1 << 16;

/// The values of a spill slot compared one by one with another, at most.
const MAX_EQUAL: usize = 64;

impl Reg {
    pub const fn phys(n: u8) -> Reg {
        Reg(n as u32)
    }

    pub const fn virt(n: u32) -> Reg {
        Reg(VIRT + n)
    }

    pub fn is_virt(self) -> bool {
        self.0 >= VIRT
    }

    pub fn vindex(self) -> usize {
        debug_assert!(self.is_virt());
        (self.0 - VIRT) as usize
    }

    /// The number of a physical register.
    pub fn num(self) -> u8 {
        assert!(!self.is_virt(), "virtual register {self:?} after allocation");
        self.0 as u8
    }
}

impl Debug for Reg {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        if self.is_virt() { write!(f, "%{}", self.0 - VIRT) } else { write!(f, "r{}", self.0) }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Class {
    Int,
    Float,
    /// A vector of 16 bytes, in the registers of floats (xmm, v): a backend
    /// may give it fewer of them (AArch64 keeps only the low halves of
    /// v8 to v15 across a call). It takes two spill slots, `k` and `k + 1`
    /// for the slot `k` the backend is given.
    Vector,
    /// A vector of 32 bytes, in the same registers (ymm, whose low halves
    /// are the xmm registers). It takes four spill slots, `k` to `k + 3`,
    /// `k` even.
    Wide,
}

impl Class {
    /// The registers of floats and of vectors are the same: their values
    /// in memory share the scratch registers of floats.
    fn bank(self) -> Class {
        if matches!(self, Class::Vector | Class::Wide) { Class::Float } else { self }
    }

    /// The 8-byte spill slots a value of the class takes.
    fn slots(self) -> u32 {
        match self {
            Class::Vector => 2,
            Class::Wide => 4,
            _ => 1,
        }
    }

    /// The first spill slot a value of the class may take from `next`:
    /// an even one for a vector of 32 bytes, so that its 32 bytes are
    /// aligned to 16 when the slots are.
    fn first_slot(self, next: u32) -> u32 {
        if self == Class::Wide { next.next_multiple_of(2) } else { next }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Access {
    Use,
    Def,
    /// Read, then written: the two-address instructions of x86-64.
    UseDef,
}

/// A machine instruction, as the allocator sees it.
/// Whether a function is one of those that a program built with
/// `-fsanitize=undefined` calls where a test fails.
pub fn says_a_failure(name: &str) -> bool {
    name.starts_with("__ubsan_handle_")
}

pub trait MachInst: Clone + Debug {
    /// Calls `f` on every register operand, read or written.
    fn regs(&mut self, f: &mut dyn FnMut(&mut Reg, Access));
    /// `(destination, source)` for a copy between registers of one class.
    fn as_move(&self) -> Option<(Reg, Reg)> {
        None
    }
    /// The physical registers the instruction overwrites besides its operands
    /// (bit `n` for register `n`): a call.
    fn clobbers(&self) -> u128 {
        0
    }
    /// Whether it is a call, which overwrites most of the registers that a
    /// value may have ([`cut_at_calls`]).
    fn calls(&self) -> bool {
        self.clobbers().count_ones() >= OF_A_CALL
    }

    /// Whether it starts a landing block, which the unwinder goes to from
    /// the last call of a block that has it among its successors. False by
    /// default.
    fn lands(&self) -> bool {
        false
    }

    /// Whether the program comes here only once something went wrong: a
    /// trap, or a call of a function that says what did
    /// ([`says_a_failure`]). The blocks that lead only there count for
    /// almost nothing in the choices of the allocator. False by default.
    fn fails(&self) -> bool {
        false
    }

    /// Physical registers whose values are lost here though the function
    /// writes nothing in them: where it goes on after another one ran in
    /// its place (a catch of Windows). A value that lives across it is in
    /// memory, and the registers it keeps for its caller are not saved for
    /// it.
    fn lost(&self) -> u128 {
        0
    }
    /// For an instruction that writes one register and reads none, and does
    /// nothing else (a constant, an address): the instruction to emit again
    /// wherever the register is read, rather than keeping its value in a
    /// register or in memory (it is emitted right before an instruction
    /// that may read the flags: it must keep them). `None` by default.
    fn remat(&self) -> Option<Self> {
        None
    }
    /// Whether the instruction does nothing but write its register, and goes
    /// when nothing reads it: what [`MachInst::remat`] makes again, and the
    /// constants it may not, which change the flags.
    fn only_writes(&self) -> bool {
        self.remat().is_some()
    }
    /// Whether the instruction [`MachInst::remat`] gives is one machine
    /// instruction, no more than a copy: a copy of its value is then that
    /// instruction itself, writing the destination of the copy (`mov ecx,
    /// 0` rather than `mov edx, 0; mov ecx, edx` for the phi of a loop
    /// that starts at zero), and the register of the value is free. False
    /// by default.
    fn remat_single(&self) -> bool {
        false
    }
    /// How many machine instructions the one [`MachInst::remat`] gives is,
    /// for a backend whose constants take several: a value read often
    /// enough where it has no register is then kept in memory, as any other
    /// ([`kept_in_memory`]). 1 by default: always computed again.
    fn remat_steps(&self) -> u32 {
        1
    }
    /// Whether the instruction is an operation of two addresses whose
    /// operands may be swapped: it reads and writes one register
    /// ([`Access::UseDef`]), reads one other ([`Access::Use`]), and
    /// `d = d op s` is `d = s op d` (`add`, `addsd`, `mulsd`). Right after
    /// the copy of its first operand (`d = a; d = d op b`), the copy may
    /// then read the operand that dies there, whose register `d` takes.
    /// False by default.
    fn commutes(&self) -> bool {
        false
    }
    /// Whether the program may go on elsewhere than at the next instruction
    /// (a jump, taken or not, a return, a trap). It writes no register, and
    /// names no more of them than there are scratch ones: the allocator could
    /// put after it neither the spill of a result nor what gives back a
    /// register it borrowed, which would not run. It refuses to.
    fn leaves(&self) -> bool;
}

/// A move between a register and a spill slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotMove {
    /// Whether it writes the slot.
    pub spill: bool,
    pub reg: u8,
    pub class: Class,
    pub slot: u32,
}

/// What the allocator needs to know of a backend.
pub trait RegInfo {
    type Inst: MachInst;
    /// The registers it may give, in order of preference.
    fn allocatable(&self, class: Class) -> &[u8];
    /// Two registers per class, never given, for values in memory (those
    /// of floats for vectors). The same register twice: there is only
    /// one, and a second value in memory borrows a register as a third
    /// does.
    fn scratch(&self, class: Class) -> [u8; 2];
    /// Whether the scratch registers may be given in a function where no
    /// value goes to memory: nothing but the allocator writes them there,
    /// but for what the instructions name or say they overwrite (not by
    /// default).
    fn lends(&self) -> bool {
        false
    }
    /// Writes a register to a spill slot.
    fn spill(&self, reg: u8, class: Class, slot: u32) -> Self::Inst;
    /// Reads a register from a spill slot.
    fn reload(&self, reg: u8, class: Class, slot: u32) -> Self::Inst;
    /// The registers of those it may give that a function gives back to its
    /// caller as they were: the first value one receives costs a save and
    /// a restore (none by default).
    fn kept(&self) -> u128 {
        0
    }
    /// Whether values in memory whose ranges never meet may share a spill
    /// slot, which makes the frame smaller (none by default: each value
    /// has its own slot).
    fn share_slots(&self) -> bool {
        false
    }
    /// Whether the values of a web in memory (a phi and what it receives,
    /// see [`webs`]) may share a spill slot, as they may a register: the
    /// copies between them are then nothing (none by default). Not in a
    /// function that calls `setjmp`, whose second return reads what was in
    /// the slots at the first. A function where registers are lost has its
    /// own slots all the same: its handlers read the memory.
    fn share_web_slots(&self) -> bool {
        false
    }
    /// What an instruction that [`RegInfo::spill`] or [`RegInfo::reload`]
    /// made moves, for a backend whose webs share their slots (none by
    /// default): the moves of what a register or a slot already holds are
    /// left out.
    fn slot_move(&self, _: &Self::Inst) -> Option<SlotMove> {
        None
    }
    /// The instruction that does what `inst` does with the value of `reg`,
    /// one of the registers it names, in the spill slot that holds it, where
    /// the backend has one (`add eax, [rsp + 24]`): the value goes through no
    /// scratch register. None by default.
    fn in_slot(&self, _inst: &Self::Inst, _reg: Reg, _slot: u32) -> Option<Self::Inst> {
        None
    }
    /// Whether an instruction names a spill slot: one of
    /// [`RegInfo::spill`], [`RegInfo::reload`] or [`RegInfo::in_slot`]
    /// (what [`RegInfo::slot_move`] says by default).
    fn slot_named(&self, inst: &Self::Inst) -> bool {
        self.slot_move(inst).is_some()
    }
    /// The slot that already holds the value `inst` loads, for as long as
    /// the function runs: an argument its caller gave on the stack, which
    /// nothing writes. That value, when it is written nowhere else, takes no
    /// slot of its own in memory, and no store. Its number is far above
    /// those of the spill slots. None by default.
    fn own_slot(&self, _inst: &Self::Inst) -> Option<u32> {
        None
    }
    /// The spill slot an instruction of [`RegInfo::in_slot`] writes.
    fn slot_changed(&self, _: &Self::Inst) -> Option<u32> {
        None
    }
    /// Registers a value in memory may be read into, or written from, at an
    /// instruction where nothing lives in them, before the scratch ones, in
    /// order of preference (those the code writes anyway first): where an
    /// instruction is shorter with some registers than with the scratch
    /// ones (the low registers of Thumb-2). None by default.
    fn reload_regs(&self, _class: Class) -> &[u8] {
        &[]
    }
    /// Writes the value an instruction of [`MachInst::remat`] computes to a
    /// spill slot without a register (`mov dword [esp + 16], 0`), where the
    /// backend can: the phi of a loop kept in memory that starts at a
    /// constant. None by default: the value goes through a scratch register.
    fn spill_remat(&self, _inst: &Self::Inst, _class: Class, _slot: u32) -> Option<Self::Inst> {
        None
    }
}

#[derive(Clone, Debug)]
pub struct VBlock<I> {
    pub insts: Vec<I>,
    /// Indices of the successors in [`VCode::blocks`].
    pub succs: Vec<usize>,
    /// Where the code of each instruction of the IR starts: (index in
    /// `insts`, origin), by index (see [`crate::srcmap`]). The allocator
    /// moves them with the instructions.
    pub marks: Vec<(u32, crate::srcmap::Origin)>,
}

/// A function on virtual registers, its blocks in the order of the code.
#[derive(Clone, Debug)]
pub struct VCode<I> {
    pub blocks: Vec<VBlock<I>>,
    /// The class of each virtual register.
    pub classes: Vec<Class>,
    /// The copies of phis made before the branch of a loop, which
    /// [`allocate`] checks.
    pub early: Vec<EarlyCopies>,
}

/// The function that one jumps to when it has nothing left to do
/// ([`ryvex_ir::siblings`]): by its name, or by its address in a register
/// that the epilogue leaves.
#[derive(Clone, Debug, PartialEq)]
pub enum Sibling {
    Symbol(String),
    Register(Reg),
}

/// Empties the blocks that nothing reaches any more, once a backend wrote
/// the calls that end their predecessors as jumps to other functions
/// ([`ryvex_ir::siblings`]). A block without code keeps its place.
pub fn drop_unreached<I>(blocks: &mut [VBlock<I>]) {
    let mut reached = vec![false; blocks.len()];
    let mut next = vec![0];
    while let Some(b) = next.pop() {
        if !std::mem::replace(&mut reached[b], true) {
            next.extend(&blocks[b].succs);
        }
    }
    for (b, _) in blocks.iter_mut().zip(reached).filter(|(_, reached)| !reached) {
        b.insts.clear();
        b.succs.clear();
        b.marks.clear();
    }
}

/// The copies of the phis of the head of a loop made before the branch that
/// goes back to it, on the way out of the loop too (see
/// [`crate::prepare::latch_copies`]). After them, the registers of these
/// phis hold the values of the next turn: nothing may read them until they
/// are written again, neither the end of the block nor what follows the
/// loop. That is a rule for the code of a backend, not for the IR: a
/// backend that computes a value where it is read (a comparison at its
/// branch, an address in its access), or gives it the register of its
/// operand, reads the phi where the IR reads that value.
#[derive(Clone, Debug)]
#[must_use = "the copies go in `VCode::early`, for `allocate` to check them"]
pub struct EarlyCopies {
    /// The name of the function.
    pub function: String,
    /// The block of the branch, in [`VCode::blocks`], and the one the
    /// branch goes to out of the loop.
    pub block: usize,
    pub exit: usize,
    /// The phis written, each with its register (its two, for a pair).
    pub phis: Vec<(ryvex_ir::Value, Reg)>,
}

/// Checks that nothing reads a phi after the copies of `early` but the head
/// of its loop: `live_in` is what the code reads from the start of each
/// block. No code is better than wrong code.
fn check_early<I: MachInst>(early: &[EarlyCopies], blocks: &mut [VBlock<I>], live_in: &[Vec<u64>]) {
    for e in early {
        let read = |v: ryvex_ir::Value| -> ! { panic!("{}: {v} is read after the copies of its loop", e.function) };
        let mut left = e.phis.clone();
        for &(v, r) in &left {
            let r = r.vindex();
            if live_in[e.exit][r / 64] & (1 << (r % 64)) != 0 {
                read(v);
            }
        }
        // The end of the block, back to the copies.
        for inst in blocks[e.block].insts.iter_mut().rev() {
            if left.is_empty() {
                break;
            }
            let mut written = vec![];
            inst.regs(&mut |r, a| {
                if a == Access::Def {
                    written.push(*r);
                } else if let Some(&(v, _)) = left.iter().find(|x| x.1 == *r) {
                    read(v);
                }
            });
            left.retain(|x| !written.contains(&x.1));
        }
    }
}

impl<I> VCode<I> {
    pub fn new_reg(&mut self, class: Class) -> Reg {
        self.classes.push(class);
        Reg::virt(self.classes.len() as u32 - 1)
    }
}

/// The result of allocation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Allocation {
    /// Physical registers written by the code (bit `n` for register `n`).
    pub written: u128,
    /// 8-byte spill slots used.
    pub spill_slots: u32,
    /// Virtual registers that went to memory.
    pub spilled: u32,
    /// Where each virtual register lives, for a debugger: kept only while
    /// the maps of the code are collected ([`crate::srcmap::active`]).
    pub homes: Option<Homes>,
}

/// Where a virtual register was put.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Location {
    Reg(u8),
    /// A spill slot.
    Slot(u32),
}

/// Where each virtual register lives, and where its value is there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Homes {
    /// The place of each virtual register; none for one never live.
    pub places: Vec<Option<Location>>,
    /// Where its value is in that place: ranges of positions (instruction
    /// `i` of the code before allocation, counted through the blocks in
    /// order, reads at `2i` and writes at `2i + 1`), in order, inclusive.
    pub ranges: Vec<Vec<(u32, u32)>>,
    /// The parts of the blocks, which the rest goes by: the block each is
    /// of, and its first instruction there after allocation (a block is
    /// cut at its calls, see [`cut_at_calls`]).
    pub parts: Vec<(usize, u32)>,
    /// For each part, the index in it after allocation of each of its
    /// instructions of before, and its number of instructions last.
    pub starts: Vec<Vec<u32>>,
    /// For each part, the virtual registers live where it starts and where
    /// it ends (bit `v % 64` of word `v / 64`): a range that ends where a
    /// part starts is the end of the part before, or a read by the first
    /// instruction of the part.
    pub live_in: Vec<Vec<u64>>,
    pub live_out: Vec<Vec<u64>>,
    /// The other place of a virtual register in memory in a part where it
    /// has a register (see [`in_blocks`]), by the two.
    pub moved: HashMap<(usize, usize), Location>,
}

#[derive(Clone, Copy, Debug)]
struct Interval {
    vreg: usize,
    start: u32,
    end: u32,
}

enum Home {
    Unset,
    Reg(u8),
    Slot(u32),
    /// Computed again where it is read (see [`MachInst::remat`]).
    Remat,
}

/// The virtual register an instruction writes, if it writes one and only
/// one register.
fn only_def<I: MachInst>(inst: &I) -> Option<usize> {
    let mut defs = vec![];
    inst.clone().regs(&mut |r, a| {
        if a != Access::Use {
            defs.push(*r)
        }
    });
    match defs[..] {
        [r] if r.is_virt() => Some(r.vindex()),
        _ => None,
    }
}

/// The constants of the code: for each virtual register written once, by
/// an instruction that computes it from nothing ([`MachInst::remat`]), that
/// instruction. Those that nobody reads are taken out of the code.
fn constants<I: MachInst>(code: &mut VCode<I>) -> Vec<Option<I>> {
    let nv = code.classes.len();
    let (mut defs, mut reads) = (vec![0u32; nv], vec![0u32; nv]);
    let mut remat: Vec<Option<I>> = vec![None; nv];
    for inst in code.blocks.iter_mut().flat_map(|b| b.insts.iter_mut()) {
        inst.regs(&mut |r, a| {
            if r.is_virt() {
                if a != Access::Use {
                    defs[r.vindex()] += 1;
                }
                if a != Access::Def {
                    reads[r.vindex()] += 1;
                }
            }
        });
        if let Some(again) = inst.remat()
            && let Some(v) = only_def(inst)
        {
            remat[v] = Some(again);
        }
    }
    for (v, r) in remat.iter_mut().enumerate() {
        if defs[v] != 1 {
            *r = None;
        }
    }
    for b in code.blocks.iter_mut() {
        let dead = |inst: &I| inst.only_writes() && only_def(inst).is_some_and(|v| defs[v] == 1 && reads[v] == 0);
        if !b.insts.iter().any(dead) {
            continue;
        }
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
    remat
}

/// Leaves out of the constants those of several instructions
/// ([`MachInst::remat_steps`]) that a spill slot serves better where they
/// find no register: written once, then one instruction for each read,
/// instead of all of theirs. They are values as the others from then on.
fn kept_in_memory<I: MachInst>(code: &mut VCode<I>, runs: &[f64], remat: &mut [Option<I>]) {
    let steps: Vec<u32> = remat.iter().map(|k| k.as_ref().map_or(1, |k| k.remat_steps())).collect();
    if steps.iter().all(|&n| n < 2) {
        return;
    }
    let (mut written, mut read) = (vec![0f64; steps.len()], vec![0f64; steps.len()]);
    for (b, block) in code.blocks.iter_mut().enumerate() {
        for inst in &mut block.insts {
            inst.regs(&mut |r, a| {
                if r.is_virt() && steps[r.vindex()] > 1 {
                    let all = if a == Access::Def { &mut written } else { &mut read };
                    all[r.vindex()] += runs[b];
                }
            });
        }
    }
    for (v, k) in remat.iter_mut().enumerate() {
        let n = f64::from(steps[v]);
        if n > 1.0 && (n + MEMORY) * written[v] + MEMORY * read[v] < n * read[v] {
            *k = None;
        }
    }
}

/// The functions of so many instructions at most are allocated both ways:
/// the scan of a long one costs more time than it saves instructions.
const BOTH: usize = 200;

/// Gives the registers of the code: by the weight of the webs ([`by_weight`]),
/// and, where that leaves values in memory or copies in a short function, by
/// the scan of the intervals too; what runs the fewest instructions, about,
/// is kept, the first when they are equal. The choice hangs on the code alone.
pub fn allocate<R: RegInfo>(info: &R, code: &mut VCode<R::Inst>) -> Allocation {
    let mut remat = constants(code);
    let parts = cut_at_calls(code);
    let mut out = allocate_parts(info, code, &mut remat, &parts);
    let firsts = join_parts(code, &parts);
    if let Some(homes) = &mut out.homes {
        homes.parts = parts.iter().copied().zip(firsts).collect();
    }
    out
}

/// The parts a function is cut in at most, times its virtual registers: what
/// lives where each starts is kept for all of them.
const MOST_PARTS: usize = 1 << 28;

/// An instruction that overwrites so many registers is a call, unless the
/// backend says otherwise ([`MachInst::calls`]).
const OF_A_CALL: u32 = 6;

/// Cuts the blocks of the code around their calls, each with what puts its
/// arguments in the registers it wants and takes its results from them: what
/// lives between two calls in memory, for the calls overwrite the registers
/// it could have, may then have one there (see [`in_blocks`]), as in a block
/// of its own. A landing block follows the part of the last call too, which
/// the unwinder leaves before anything after it is done. Gives the block
/// each part is of; [`join_parts`] puts them back together.
fn cut_at_calls<I: MachInst>(code: &mut VCode<I>) -> Vec<usize> {
    let whole: Vec<usize> = (0..code.blocks.len()).collect();
    // The handlers of a function where registers are lost read the memory:
    // nothing of it may have a register there.
    let insts = || code.blocks.iter().flat_map(|b| &b.insts);
    if insts().any(|i| i.lost() != 0) {
        return whole;
    }
    let lands: Vec<bool> = code.blocks.iter().map(|b| b.insts.iter().any(|i| i.lands())).collect();
    // Where each block is cut, and its last call.
    let mut cuts: Vec<Vec<usize>> = Vec::with_capacity(code.blocks.len());
    let mut last_call = vec![0; code.blocks.len()];
    for block in &mut code.blocks {
        // Not after a jump: some backends compare the cases of a switch one
        // after the other in one block, which all its parts would leave.
        let end = block.insts.iter().position(|i| i.leaves()).unwrap_or(block.insts.len());
        let calls: Vec<usize> = (0..end).filter(|&i| block.insts[i].calls()).collect();
        let Some(&last) = calls.last() else {
            cuts.push(vec![]);
            continue;
        };
        last_call[cuts.len()] = last;
        // Whether no register the code names holds something before each
        // instruction.
        let mut clear = vec![false; block.insts.len() + 1];
        let mut held = 0u128;
        for (i, inst) in block.insts.iter_mut().enumerate().rev() {
            clear[i + 1] = held == 0;
            let (mut read, mut written) = (0u128, inst.clobbers());
            inst.regs(&mut |r, a| {
                if !r.is_virt() {
                    let bit = 1u128 << r.num();
                    read |= if a == Access::Def { 0 } else { bit };
                    written |= if a == Access::Use { 0 } else { bit };
                }
            });
            held = held & !written | read;
        }
        clear[0] = true;
        let mut at = vec![];
        for c in calls {
            at.extend((1..=c).rev().find(|&i| clear[i]));
            at.extend((c + 1..end).find(|&i| clear[i]));
        }
        at.sort_unstable();
        at.dedup();
        cuts.push(at);
    }
    let more: usize = cuts.iter().map(Vec::len).sum();
    if more == 0 || (whole.len() + more).saturating_mul(code.classes.len()) > MOST_PARTS {
        return whole;
    }
    // The first part of each block, and the last.
    let mut first = Vec::with_capacity(whole.len());
    let mut n = 0;
    for c in &cuts {
        first.push(n);
        n += c.len() + 1;
    }
    for e in &mut code.early {
        e.block = first[e.block] + cuts[e.block].len();
        e.exit = first[e.exit];
    }
    let mut parts = Vec::with_capacity(n);
    let mut blocks: Vec<VBlock<I>> = Vec::with_capacity(n);
    for (b, block) in std::mem::take(&mut code.blocks).into_iter().enumerate() {
        let VBlock { mut insts, succs, marks } = block;
        let mut pieces = vec![];
        for &at in cuts[b].iter().rev() {
            pieces.push((at, insts.split_off(at)));
        }
        pieces.push((0, insts));
        let mut marks = marks.into_iter().peekable();
        while let Some((at, insts)) = pieces.pop() {
            let next = pieces.last().map(|p| p.0 as u32);
            let mut of_it = vec![];
            while let Some((i, origin)) = marks.next_if(|m| next.is_none_or(|n| m.0 < n)) {
                of_it.push((i - at as u32, origin));
            }
            parts.push(b);
            let succs = match next {
                Some(n) if (at..n as usize).contains(&last_call[b]) => {
                    let landing = succs.iter().filter(|&&s| lands[s]).map(|&s| first[s]);
                    [parts.len()].into_iter().chain(landing).collect()
                }
                Some(_) => vec![parts.len()],
                None => succs.iter().map(|&s| first[s]).collect(),
            };
            blocks.push(VBlock { insts, succs, marks: of_it });
        }
    }
    code.blocks = blocks;
    parts
}

/// Puts back together the blocks [`cut_at_calls`] cut. Gives the index of the
/// first instruction of each part in its block.
fn join_parts<I>(code: &mut VCode<I>, parts: &[usize]) -> Vec<u32> {
    let mut firsts = Vec::with_capacity(parts.len());
    if parts.iter().enumerate().all(|(i, &b)| i == b) {
        firsts.resize(parts.len(), 0);
        return firsts;
    }
    // The blocks of before, for the successors of the last parts; the early
    // copies were checked, and are not read any more.
    let blocks = std::mem::take(&mut code.blocks);
    for (part, &b) in blocks.into_iter().zip(parts) {
        if b == code.blocks.len() {
            firsts.push(0);
            code.blocks.push(part);
            continue;
        }
        let whole = &mut code.blocks[b];
        let at = whole.insts.len() as u32;
        firsts.push(at);
        whole.insts.extend(part.insts);
        whole.marks.extend(part.marks.into_iter().map(|(i, origin)| (i + at, origin)));
        whole.succs = part.succs;
    }
    for b in &mut code.blocks {
        b.succs.iter_mut().for_each(|s| *s = parts[*s]);
    }
    for e in &mut code.early {
        (e.block, e.exit) = (parts[e.block], parts[e.exit]);
    }
    firsts
}

/// As [`allocate`], the blocks cut in parts, and the constants known.
fn allocate_parts<R: RegInfo>(
    info: &R,
    code: &mut VCode<R::Inst>,
    remat: &mut [Option<R::Inst>],
    parts: &[usize],
) -> Allocation {
    let flow = Flow::of(code);
    kept_in_memory(code, &flow.runs, remat);
    let short = code.blocks.iter().map(|b| b.insts.len()).sum::<usize>() <= BOTH;
    let mut other = short.then(|| code.clone());
    let (weighed, cost) = allocate_by(info, code, remat, &flow, parts, Way::Weight);
    let Some(other) = other.as_mut().filter(|_| cost.moves > 0.0 || weighed.spilled > 0) else {
        return weighed;
    };
    let (scanned, less) = allocate_by(info, other, remat, &flow, parts, Way::Scan);
    if less.all >= cost.all {
        return weighed;
    }
    std::mem::swap(code, other);
    scanned
}

/// How registers are given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    /// To the intervals in the order of their starts.
    Scan,
    /// To the webs in the order of their weights ([`by_weight`]).
    Weight,
}

/// What the code allocated costs, about: its instructions by how many times
/// each runs ([`frequencies`]), those that read or write a spill slot
/// counted half as much again.
#[derive(Clone, Copy, Debug)]
struct Cost {
    all: f64,
    /// The part of the copies and of the spill slots.
    moves: f64,
}

/// What the code of a function says before registers are given.
struct Flow {
    /// The number of instructions before each block.
    block_start: Vec<u32>,
    /// The virtual registers live where each block starts and where it ends.
    live_in: Vec<Vec<u64>>,
    live_out: Vec<Vec<u64>>,
    /// See [`loop_heads`].
    loops: Vec<Vec<usize>>,
    /// See [`frequencies`].
    runs: Vec<f64>,
}

/// What saving a register for the caller and giving it back costs.
const SAVE: f64 = 2.0;
/// What an instruction that reads or writes a spill slot costs, about,
/// against one on registers.
const MEMORY: f64 = 1.5;
/// What reading a value from its slot to a register costs [`in_blocks`],
/// against what a read of it from memory does.
const LOAD: f64 = 1.25;
/// The same of a read that is part of the instruction
/// ([`RegInfo::in_slot`]).
const PART: f64 = (MEMORY - 1.0) / MEMORY;

/// The ranges a register is taken for, by their starts.
#[derive(Default)]
struct Taken(std::collections::BTreeMap<u32, u32>);

impl Taken {
    /// Whether `mine` (in order, each inclusive) meets them.
    fn meets(&self, mine: &[(u32, u32)]) -> bool {
        mine.iter().any(|&(s, e)| self.0.range(..=e).next_back().is_some_and(|r| *r.1 >= s))
    }

    /// Takes `mine`, which meets none of them.
    fn add(&mut self, mine: &[(u32, u32)]) {
        self.0.extend(mine.iter().copied());
    }
}

impl Flow {
    fn of<I: MachInst>(code: &mut VCode<I>) -> Flow {
        let nv = code.classes.len();
        let words = nv.div_ceil(64).max(1);
        // Positions of the blocks.
        let mut block_start = vec![];
        let mut g = 0u32;
        for b in &code.blocks {
            block_start.push(g);
            g += b.insts.len() as u32;
        }
        // Liveness: gen and kill sets per block, then live-out to a fixed point.
        let nb = code.blocks.len();
        let mut gen_set = vec![vec![0u64; words]; nb];
        let mut kill = vec![vec![0u64; words]; nb];
        for (bi, b) in code.blocks.iter_mut().enumerate() {
            for inst in b.insts.iter_mut() {
                let mut uses = vec![];
                let mut defs = vec![];
                inst.regs(&mut |r, a| {
                    if r.is_virt() {
                        match a {
                            Access::Use => uses.push(r.vindex()),
                            Access::Def => defs.push(r.vindex()),
                            Access::UseDef => {
                                uses.push(r.vindex());
                                defs.push(r.vindex())
                            }
                        }
                    }
                });
                for u in uses {
                    if kill[bi][u / 64] & (1 << (u % 64)) == 0 {
                        gen_set[bi][u / 64] |= 1 << (u % 64);
                    }
                }
                for d in defs {
                    kill[bi][d / 64] |= 1 << (d % 64);
                }
            }
        }
        let mut live_in = vec![vec![0u64; words]; nb];
        let mut live_out = vec![vec![0u64; words]; nb];
        let mut changed = true;
        while changed {
            changed = false;
            for bi in (0..nb).rev() {
                let mut out = vec![0u64; words];
                for &s in &code.blocks[bi].succs {
                    for (o, l) in out.iter_mut().zip(&live_in[s]) {
                        *o |= l;
                    }
                }
                let inn: Vec<u64> = (0..words).map(|w| gen_set[bi][w] | (out[w] & !kill[bi][w])).collect();
                if inn != live_in[bi] || out != live_out[bi] {
                    live_in[bi] = inn;
                    live_out[bi] = out;
                    changed = true;
                }
            }
        }
        // A register read on some path from the entry that wrote nothing in it:
        // a backend left out an instruction that something still reads. No code
        // is better than wrong code.
        if let Some(v) = live_in.first().and_then(|l| (0..nv).find(|&v| l[v / 64] & (1 << (v % 64)) != 0)) {
            panic!("the virtual register {v} is read before anything is written in it");
        }
        check_early(&code.early, &mut code.blocks, &live_in);
        let loops = loop_heads(&code.blocks);
        let runs = frequencies(&code.blocks, &loops);
        Flow { block_start, live_in, live_out, loops, runs }
    }
}

fn allocate_by<R: RegInfo>(
    info: &R,
    code: &mut VCode<R::Inst>,
    remat: &[Option<R::Inst>],
    flow: &Flow,
    parts: &[usize],
    way: Way,
) -> (Allocation, Cost) {
    let nv = code.classes.len();
    let Flow { block_start, live_in, live_out, loops, runs } = flow;
    let mut swaps = commute(code, block_start, live_out);
    if way == Way::Weight {
        // Each lets the web of what dies there have the result as well.
        swaps.iter_mut().filter_map(Option::take).for_each(|s| make_swap(code, &s));
    }
    // How much each virtual register is read and written, by loop depth.
    let mut weight = vec![0f64; nv];
    for (bi, b) in code.blocks.iter_mut().enumerate() {
        let w = runs[bi];
        for inst in b.insts.iter_mut() {
            inst.regs(&mut |r, _| {
                if r.is_virt() {
                    weight[r.vindex()] += w;
                }
            });
        }
    }
    // Ranges of physical registers, hints of copies.
    let mut fixed: Vec<Vec<(u32, u32)>> = vec![vec![]; 128];
    let mut hints: Vec<Vec<usize>> = vec![vec![]; nv];
    let mut phys_hint: Vec<Option<u8>> = vec![None; nv];
    // The copies to and from the registers the code names.
    let mut phys_near: Vec<(usize, u8, f64)> = vec![];
    // The copies between virtual registers, with the weight of their block.
    let mut copies: Vec<VCopy> = vec![];
    // Whether an instruction loses registers on the way to a handler.
    let mut lost = false;
    // Where each virtual register is written.
    let mut written_at: Vec<Vec<u32>> = vec![vec![]; nv];
    // Where the whole block of each part starts and ends.
    let mut whole = vec![(u32::MAX, 0u32); parts.last().map_or(0, |b| b + 1)];
    for ((&b, &start), part) in parts.iter().zip(block_start).zip(&code.blocks) {
        whole[b] = (whole[b].0.min(start), start + part.insts.len() as u32);
    }
    for (bi, b) in code.blocks.iter_mut().enumerate() {
        let (first, end) = whole[parts[bi]];
        for (i, inst) in b.insts.iter_mut().enumerate() {
            let gpos = block_start[bi] + i as u32;
            let (use_pos, def_pos) = (2 * gpos, 2 * gpos + 1);
            inst.regs(&mut |r, a| {
                if r.is_virt() && a != Access::Use {
                    written_at[r.vindex()].push(def_pos);
                }
            });
            if let Some((d, s)) = inst.as_move() {
                match (d.is_virt(), s.is_virt()) {
                    (true, true) => {
                        hints[d.vindex()].push(s.vindex());
                        hints[s.vindex()].push(d.vindex());
                        copies.push(VCopy {
                            weight: runs[bi],
                            d: d.vindex(),
                            s: s.vindex(),
                            at: def_pos,
                            start: 2 * first,
                            end: 2 * end - 1,
                            twin: false,
                        });
                    }
                    (true, false) => {
                        phys_hint[d.vindex()] = Some(s.num());
                        phys_near.push((d.vindex(), s.num(), runs[bi]));
                    }
                    (false, true) => {
                        phys_hint[s.vindex()] = Some(d.num());
                        phys_near.push((s.vindex(), d.num(), runs[bi]));
                    }
                    _ => {}
                }
            }
            let mut phys_uses = vec![];
            let mut written = 0u128;
            inst.regs(&mut |r, a| {
                if !r.is_virt() {
                    let n = r.num() as usize;
                    if a != Access::Def {
                        phys_uses.push(n);
                    }
                    if a != Access::Use {
                        written |= 1 << n;
                    }
                }
            });
            for n in phys_uses {
                match fixed[n].last_mut() {
                    Some(r) => r.1 = r.1.max(use_pos),
                    None => fixed[n].push((0, use_pos)),
                }
            }
            lost |= inst.lost() != 0;
            written |= inst.clobbers() | inst.lost();
            while written != 0 {
                let ranges = &mut fixed[written.trailing_zeros() as usize];
                written &= written - 1;
                match ranges.last_mut() {
                    Some(r) if r.1 >= def_pos.saturating_sub(1) && r.1 >= use_pos => r.1 = r.1.max(def_pos),
                    _ => ranges.push((def_pos, def_pos)),
                }
            }
        }
    }
    // The constants of one instruction that are only copied: each copy is
    // the constant itself, computed where it is (as [`fold_constants`]
    // would), and they take no register meanwhile.
    let mut read_otherwise = vec![false; nv];
    for inst in code.blocks.iter_mut().flat_map(|b| b.insts.iter_mut()) {
        let copied = inst.as_move().map(|(_, s)| s);
        inst.regs(&mut |r, a| {
            if r.is_virt() && a != Access::Def && copied != Some(*r) {
                read_otherwise[r.vindex()] = true;
            }
        });
    }
    let copied_only = |v: usize| !read_otherwise[v] && remat[v].as_ref().is_some_and(|k| k.remat_single());
    let mut ranges = live_ranges(code, block_start, live_out);
    // A constant of several instructions computed twice in the first block
    // (the same number as `i32` and as `i64`): the two hold one value,
    // which one register may hold.
    let mut twin: Vec<Option<usize>> = vec![None; nv];
    {
        let mut seen: HashMap<(String, Class), usize> = HashMap::new();
        let first = parts.partition_point(|&b| b == 0);
        let first_block = || code.blocks[..first].iter().flat_map(|b| &b.insts);
        let first = first_block().count();
        for (i, inst) in first_block().enumerate() {
            let Some(v) = only_def(inst).filter(|&v| remat[v].as_ref().is_some_and(|k| !k.remat_single())) else {
                continue;
            };
            let mut k = remat[v].clone().expect("a constant");
            k.regs(&mut |r, _| *r = Reg::phys(0));
            let at = 2 * i as u32 + 1;
            match seen.entry((format!("{k:?}"), code.classes[v])) {
                Entry::Occupied(s) => {
                    let s = *s.get();
                    twin[v] = Some(s);
                    copies.push(VCopy { weight: 1.0, d: v, s, at, start: 0, end: 2 * first as u32 - 1, twin: true });
                }
                Entry::Vacant(e) => {
                    e.insert(v);
                }
            }
        }
    }
    let near: Vec<(usize, usize, f64)> =
        if way == Way::Scan { vec![] } else { copies.iter().map(|c| (c.d, c.s, c.weight)).collect() };
    let webs = webs(copies, &ranges, &written_at, &code.classes, remat);
    let mut intervals: Vec<Interval> = (0..nv)
        .filter(|&v| !ranges[v].is_empty() && !copied_only(v))
        .map(|v| Interval { vreg: v, start: ranges[v][0].0, end: ranges[v][ranges[v].len() - 1].1 })
        .collect();
    intervals.sort_by_key(|i| (i.start, i.end));

    let meets_fixed = |p: u8, cur: &[(u32, u32)]| -> bool {
        let ranges = &fixed[p as usize];
        cur.iter().any(|&(s, e)| {
            // The first range that ends at or after s.
            let i = ranges.partition_point(|r| r.1 < s);
            ranges.get(i).is_some_and(|r| r.0 <= e)
        })
    };

    let mut home: Vec<Home> =
        (0..nv).map(|v| if !ranges[v].is_empty() && copied_only(v) { Home::Remat } else { Home::Unset }).collect();
    // The intervals each physical register holds that have not ended: they
    // may share it, each in the holes of the others.
    let mut held: Vec<Vec<Interval>> = vec![vec![]; 128];
    let mut slots = 0u32;
    let mut spilled = 0u32;
    // A constant of one instruction costs less in memory: computed again
    // where it is read, it takes no store and no slot. One of several
    // instructions (`mov` and `movk` of AArch64, `lui` and `addiw` of
    // RISC-V) costs as much as any value: those instructions where it is
    // read, against a reload, in the loops of its reads.
    let cost = |i: &Interval| {
        let c = weight[i.vreg] / (i.end - i.start + 1) as f64;
        match &remat[i.vreg] {
            Some(k) if k.remat_single() => c / 2.0,
            _ => c,
        }
    };
    let classes = &code.classes;
    // The spill slots given when the backend shares them: the first of
    // each group, how many it is, and the ranges of the values it keeps,
    // in order.
    let share = info.share_slots();
    let mut groups: Vec<(u32, u32, Ranges)> = vec![];
    // Those of the webs (see [`RegInfo::share_web_slots`]): the slot, all
    // the ranges it is taken for, and the values it keeps.
    let of_webs = !share && info.share_web_slots() && !lost;
    let mut web_slots: HashMap<usize, Vec<(u32, Ranges, Vec<usize>)>> = HashMap::new();
    // The slots of the caller some values are loaded from.
    let mut of_caller: Vec<Option<u32>> = vec![None; nv];
    for inst in code.blocks.first().iter().flat_map(|b| &b.insts) {
        if let Some(k) = info.own_slot(inst).filter(|_| !lost)
            && let Some(v) = only_def(inst).filter(|&v| written_at[v].len() == 1)
        {
            of_caller[v] = Some(k);
        }
    }
    let mut to_memory = |v: usize, ranges: &[Ranges], home: &mut Vec<Home>| {
        if remat[v].is_some() {
            home[v] = Home::Remat;
            return;
        }
        spilled += 1;
        if let Some(k) = of_caller[v] {
            home[v] = Home::Slot(k);
            return;
        }
        let (n, mine) = (classes[v].slots(), &ranges[v]);
        if share && let Some(g) = groups.iter_mut().find(|g| g.1 == n && !meets(&g.2, mine)) {
            home[v] = Home::Slot(g.0);
            g.2 = merged(&g.2, mine);
            return;
        }
        let web = (of_webs && webs.size[webs.root[v]] > 1).then(|| web_slots.entry(webs.root[v]).or_default());
        if let Some(web) = web {
            // They do not meet, or where they hold the same value.
            let fits = |s: &&mut (u32, Ranges, Vec<usize>)| {
                !meets(&s.1, mine)
                    || s.2.len() <= MAX_EQUAL && s.2.iter().all(|&o| !meets(&ranges[o], mine) || webs.equal(o, v))
            };
            if let Some(s) = web.iter_mut().find(fits) {
                home[v] = Home::Slot(s.0);
                s.1 = merged(&s.1, mine);
                s.2.push(v);
                return;
            }
            web.push((classes[v].first_slot(slots), mine.clone(), vec![v]));
        }
        slots = classes[v].first_slot(slots);
        home[v] = Home::Slot(slots);
        if share {
            groups.push((slots, n, mine.clone()));
        }
        slots += n;
    };
    // The swaps made (see [`Swap`]), by the register written.
    let mut swapped: Vec<usize> = vec![];
    // For each web of copies (see [`webs`]), the registers its values took,
    // and the values of it not given a place yet.
    let mut web_regs: Vec<Vec<u8>> = vec![vec![]; nv];
    let mut web_left: Vec<u32> = vec![0; nv];
    for i in &intervals {
        web_left[webs.root[i.vreg]] += 1;
    }
    // The webs of several values that each physical register was given to:
    // the other values of a web want it too, and the values met before them
    // leave it to them where they meet.
    let mut reserved: Vec<Vec<usize>> = vec![vec![]; 128];
    // The registers the code names that the values of each web are copied
    // to or from (an argument, a result): a constant leaves them to the web.
    let mut named: Vec<Vec<usize>> = vec![vec![]; 128];
    for v in 0..nv {
        if let Some(p) = phys_hint[v]
            && !ranges[v].is_empty()
            && !named[p as usize].contains(&webs.root[v])
        {
            named[p as usize].push(webs.root[v]);
        }
    }
    if way == Way::Weight {
        let near = Near { copies: &near, named: &phys_near };
        // A function without loops may run for a few of its instructions:
        // the registers it saves then cost as much as anything.
        let once = loops.iter().all(|l| l.is_empty());
        // With the scratch registers first, if every value then has one.
        let give = |lent: bool, home: &mut [Home]| {
            by_weight(info, &code.classes, &intervals, &webs, &weight, remat, &fixed, near, once, lent, home)
        };
        if !info.lends() || !give(true, &mut home).is_empty() {
            for v in give(false, &mut home) {
                to_memory(v, &ranges, &mut home);
            }
        }
        intervals.clear();
    }
    for cur in intervals {
        for h in held.iter_mut() {
            h.retain(|a| a.end >= cur.start);
        }
        for r in reserved.iter_mut().chain(named.iter_mut()) {
            r.retain(|&w| webs.ranges[w].last().is_some_and(|l| l.1 >= cur.start));
        }
        let web = webs.root[cur.vreg];
        web_left[web] -= 1;
        let class = code.classes[cur.vreg];
        // The register of `b` of a swap, free once `b` dies at the copy.
        let swap = swaps[cur.vreg].and_then(|w| {
            let Home::Reg(p) = home[w.other] else { return None };
            let rest = cut(&ranges[w.other], w.read);
            let mine = &ranges[cur.vreg][..];
            let free = info.allocatable(class).contains(&p)
                && !meets_fixed(p, mine)
                && held[p as usize]
                    .iter()
                    .all(|a| !meets(if a.vreg == w.other { &rest } else { &ranges[a.vreg] }, mine));
            free.then_some((p, w, rest))
        });
        let mine = &ranges[cur.vreg][..];
        let free = |p: u8, held: &[Vec<Interval>]| {
            !meets_fixed(p, mine)
                && held[p as usize].iter().all(|a| !meets(&ranges[a.vreg], mine) || webs.equal(a.vreg, cur.vreg))
        };
        // What of the web is still to come: a register free there lets the
        // copies between its values come to nothing.
        let ahead = if web_left[web] > 0 {
            let all = &webs.ranges[web];
            &all[all.partition_point(|r| r.1 < cur.start)..]
        } else {
            mine
        };
        // Free for the rest of the web, and wanted by no other web there.
        let clear = |p: u8, held: &[Vec<Interval>]| {
            !meets_fixed(p, ahead)
                && held[p as usize].iter().all(|a| webs.root[a.vreg] == web || !meets(&ranges[a.vreg], ahead))
                && reserved[p as usize].iter().all(|&w| w == web || !meets(&webs.ranges[w], ahead))
        };
        let reg = |h: usize| match home[h] {
            // A constant of one instruction is written where it is copied
            // (see [`fold_constants`]): its register does not matter.
            Home::Reg(p) if !remat[h].as_ref().is_some_and(|k| k.remat_single()) => Some(p),
            _ => None,
        };
        let mut wanted: Vec<u8> = hints[cur.vreg].iter().filter_map(|&h| reg(h)).collect();
        wanted.extend(phys_hint[cur.vreg]);
        wanted.extend(web_regs[web].iter().rev());
        // Through a copy that has no register yet: the copies of a phi go
        // through temporaries (`t = x; phi = t`), so that the value of a
        // loop carried to its next turn (`x`, met before the temporary)
        // wants the register of the phi, and the copies come to nothing.
        for &h in &hints[cur.vreg] {
            if matches!(home[h], Home::Unset) {
                wanted.extend(hints[h].iter().filter(|&&g| g != cur.vreg).filter_map(|&g| reg(g)));
            }
        }
        wanted.retain(|p| info.allocatable(class).contains(p));
        let choice = wanted.iter().copied().find(|&p| free(p, &held));
        // The copy before an operation whose operands may be swapped then
        // reads the operand that dies there, in the register it frees.
        if choice.is_none()
            && let Some((p, w, rest)) = swap
        {
            if let Some(a) = held[p as usize].iter_mut().find(|a| a.vreg == w.other) {
                a.end = rest.last().map_or(a.end, |r| r.1);
            }
            ranges[w.other] = rest;
            swapped.push(cur.vreg);
            home[cur.vreg] = Home::Reg(p);
            held[p as usize].push(cur);
            continue;
        }
        let order = info.allocatable(class);
        // A register for the whole web, before one for this value alone; a
        // constant, cheap anywhere, leaves alone those the code names that
        // a web it meets is copied to or from.
        let constant = remat[cur.vreg].is_some();
        let named_here = |p: u8| constant && named[p as usize].iter().any(|&w| meets(&webs.ranges[w], mine));
        let choice = choice
            .or_else(|| order.iter().copied().find(|&p| free(p, &held) && clear(p, &held) && !named_here(p)))
            .or_else(|| order.iter().copied().find(|&p| free(p, &held) && clear(p, &held)))
            .or_else(|| order.iter().copied().find(|&p| free(p, &held)));
        if let Some(p) = choice {
            home[cur.vreg] = Home::Reg(p);
            held[p as usize].push(cur);
            if webs.size[web] > 1 {
                if !web_regs[web].contains(&p) {
                    web_regs[web].push(p);
                }
                if !reserved[p as usize].contains(&web) {
                    reserved[p as usize].push(web);
                }
            }
            continue;
        }
        // Nothing free: the intervals that are cheapest to keep in memory go
        // there, this one or those that meet it in the register it can take
        // (the dearest of them cheaper than this one).
        let victim = info
            .allocatable(class)
            .iter()
            .copied()
            .filter(|&p| !meets_fixed(p, mine))
            .filter_map(|p| {
                let dearest = held[p as usize]
                    .iter()
                    .filter(|a| meets(&ranges[a.vreg], mine) && !webs.equal(a.vreg, cur.vreg))
                    .map(cost)
                    .fold(f64::NEG_INFINITY, f64::max);
                (dearest < cost(&cur)).then_some((p, dearest))
            })
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .map(|(p, _)| p);
        match victim {
            Some(p) => {
                let (out, kept): (Vec<Interval>, Vec<Interval>) = held[p as usize]
                    .drain(..)
                    .partition(|a| meets(&ranges[a.vreg], mine) && !webs.equal(a.vreg, cur.vreg));
                held[p as usize] = kept;
                for a in out {
                    to_memory(a.vreg, &ranges, &mut home);
                }
                home[cur.vreg] = Home::Reg(p);
                held[p as usize].push(cur);
                if webs.size[web] > 1 && !web_regs[web].contains(&p) {
                    web_regs[web].push(p);
                }
            }
            None => to_memory(cur.vreg, &ranges, &mut home),
        }
    }
    for d in swapped {
        make_swap(code, &swaps[d].expect("a swap"));
    }

    let fixed_in = fixed_in(code, block_start, &fixed);
    // What a value in memory finds around a loop is decided one loop at a
    // time, and what it finds in blocks, wherever a register is left: the
    // first may leave too little to the second.
    let none = Around::none(code.blocks.len());
    let held = in_blocks(info, code, &home, &ranges, &fixed_in, &webs, runs, live_in, &none);
    let (mut around, mut held) = (none, held);
    if !lost {
        let mut more = slots;
        let loops = around_loops(info, code, &home, remat, flow, &fixed_in, &mut more);
        if loops.over.iter().any(|o| !o.is_empty()) {
            let with = in_blocks(info, code, &home, &ranges, &fixed_in, &webs, runs, live_in, &loops);
            let without = in_memory(info, code, &home, &around, &held, runs);
            if in_memory(info, code, &home, &loops, &with, runs) <= without {
                (around, held, slots) = (loops, with, more);
            }
        }
    }
    let folds = fold_constants(info, code, &home, &held.over, &around.away, loops);
    let mut homes = crate::srcmap::active().then(|| Homes {
        places: home
            .iter()
            .enumerate()
            .map(|(v, h)| match *h {
                _ if folds.dropped[v] => None,
                Home::Reg(p) => Some(Location::Reg(p)),
                Home::Slot(k) => Some(Location::Slot(k)),
                Home::Unset | Home::Remat => None,
            })
            .collect(),
        ranges: ranges.clone(),
        parts: vec![],
        starts: vec![],
        live_in: live_in.clone(),
        live_out: live_out.clone(),
        moved: held
            .over
            .iter()
            .enumerate()
            .flat_map(|(b, over)| over.iter().map(move |o| ((o.vreg, b), Location::Reg(o.reg))))
            .chain(
                around
                    .away
                    .iter()
                    .enumerate()
                    .flat_map(|(b, away)| away.iter().map(move |&(v, k)| ((v, b), Location::Slot(k)))),
            )
            .collect(),
    });
    // Rewriting.
    let mut written: u128 = 0;
    // A reload: from the spill slot, or the constant computed again.
    let reload = |home: &[Home], v: usize, r: u8| match home[v] {
        Home::Slot(k) => info.reload(r, code.classes[v], k),
        Home::Remat => {
            let mut again = remat[v].clone().expect("a constant");
            again.regs(&mut |x, _| *x = Reg::phys(r));
            again
        }
        _ => unreachable!("not in memory"),
    };
    // Where the registers a value in memory may take ([`RegInfo::reload_regs`])
    // hold something: the ranges of the values given them and those where the
    // code names them, in order. Those the code writes anyway come first.
    let mut reload_at: Vec<(u8, Class, Ranges)> = vec![];
    for class in [Class::Int, Class::Float] {
        let regs = info.reload_regs(class);
        if regs.is_empty() {
            continue;
        }
        let mut taken: Vec<Vec<(u32, u32)>> = regs.iter().map(|&p| fixed[p as usize].clone()).collect();
        for (v, h) in home.iter().enumerate() {
            if let Home::Reg(p) = *h
                && let Some(i) = regs.iter().position(|&q| q == p)
            {
                taken[i].extend_from_slice(&ranges[v]);
            }
        }
        for (b, over) in held.over.iter().enumerate() {
            for o in over {
                if let Some(i) = regs.iter().position(|&q| q == o.reg) {
                    let end = block_start[b] + code.blocks[b].insts.len() as u32;
                    taken[i].push((2 * block_start[b], 2 * end));
                }
            }
            let moved = around.last[b].iter().map(EdgeMove::reg);
            for p in held.after[b].iter().map(|r| r.1).chain(moved) {
                if let Some(i) = regs.iter().position(|&q| q == p) {
                    let insts = &code.blocks[b].insts;
                    let last = insts.iter().rev().take_while(|i| i.leaves()).count() as u32;
                    let end = block_start[b] + insts.len() as u32;
                    taken[i].push((2 * (end - last), 2 * end));
                }
            }
        }
        // All of them at once: one value after the other would copy the
        // ranges of a long function as many times as it has values.
        for t in &mut taken {
            t.sort_unstable();
            *t = joined(t.iter().copied());
        }
        let mut regs: Vec<(u8, Class, Ranges)> = regs.iter().zip(taken).map(|(&p, t)| (p, class, t)).collect();
        regs.sort_by_key(|r| r.2.is_empty());
        reload_at.extend(regs);
    }
    // The spill slots a value borrows a register from start after those of
    // the values in memory, the same ones for each instruction when the
    // slots are shared.
    let spill_top = slots;
    for o in held.over.iter().flatten() {
        written |= 1u128 << o.reg;
    }
    // What the slots and the registers hold where a part goes on.
    let mut same = Held::nothing();
    for (bi, b) in code.blocks.iter_mut().enumerate() {
        let old = std::mem::take(&mut b.insts);
        let mut out = Vec::with_capacity(old.len());
        // Where each instruction of before starts now, reloads included.
        let mut starts = Vec::with_capacity(old.len() + 1);
        // The values in memory with a register in this block (see
        // [`in_blocks`]).
        let edge = |out: &mut Vec<R::Inst>, home: &[Home], reads: &[(usize, u8)]| {
            out.extend(reads.iter().map(|&(v, p)| reload(home, v, p)));
        };
        let moves = |out: &mut Vec<R::Inst>, moves: &[EdgeMove]| {
            out.extend(moves.iter().map(|m| match *m {
                EdgeMove::Store(p, class, k) => info.spill(p, class, k),
                EdgeMove::Load(p, class, k) => info.reload(p, class, k),
                EdgeMove::Again(p, v) => {
                    let mut again = remat[v].clone().expect("a constant");
                    again.regs(&mut |x, _| *x = Reg::phys(p));
                    again
                }
            }));
        };
        moves(&mut out, &around.first[bi]);
        edge(&mut out, &home, &held.before[bi]);
        let b_len = old.len();
        let last = old.iter().rposition(|i| !i.leaves()).map_or(0, |i| i + 1);
        let here = held.over[bi].iter().map(|o| (o.vreg, Home::Reg(o.reg)));
        let here = here.chain(around.away[bi].iter().map(|&(v, k)| (v, Home::Slot(k))));
        let own: Vec<(usize, Home)> = here.map(|(v, h)| (v, std::mem::replace(&mut home[v], h))).collect();
        // The slot written too, of one that something may read there.
        let through = |r: Reg| {
            let written = |o: &&Over| o.through && of_caller[o.vreg].is_none();
            let o = held.over[bi].iter().filter(written).find(|o| r == Reg::virt(o.vreg as u32))?;
            let k = own.iter().find_map(|(v, h)| match h {
                Home::Slot(k) if *v == o.vreg => Some(*k),
                _ => None,
            })?;
            Some(info.spill(o.reg, code.classes[o.vreg], k))
        };
        for (i, mut inst) in old.into_iter().enumerate() {
            let gpos = block_start[bi] + i as u32;
            if i == last {
                moves(&mut out, &around.last[bi]);
                edge(&mut out, &home, &held.after[bi]);
            }
            starts.push(out.len() as u32);
            // A copy of a constant: the constant itself, or nothing (see
            // [`fold_constants`]).
            match &folds.acts[bi][i] {
                Fold::Keep => {}
                Fold::Drop => continue,
                Fold::Write(again) => {
                    let mut again = again.clone();
                    again.regs(&mut |r, a| {
                        if a != Access::Use {
                            written |= 1u128 << r.num();
                        }
                    });
                    out.push(again);
                    out.extend(inst.as_move().and_then(|(d, _)| through(d)));
                    continue;
                }
            }
            // A constant computed where it is read is not computed here,
            // nor one its twin, live there, holds in its register.
            if inst.remat().is_some()
                && only_def(&inst).is_some_and(|v| {
                    matches!(home[v], Home::Remat)
                        || twin[v].is_some_and(|t| {
                            // Its twin is still computed.
                            !folds.dropped[t]
                                && matches!((&home[v], &home[t]), (Home::Reg(p), Home::Reg(q)) if p == q)
                                && holds(&ranges[t], 2 * gpos + 1)
                        })
                })
            {
                continue;
            }
            // An argument that stays where the caller gave it.
            if let Some(k) = info.own_slot(&inst)
                && only_def(&inst).is_some_and(|v| matches!(home[v], Home::Slot(at) if at == k))
            {
                continue;
            }
            // A constant whose register is in memory (a phi): stored there
            // without a register, where the backend can.
            if inst.remat().is_some()
                && let Some(v) = only_def(&inst)
                && let Home::Slot(k) = home[v]
                && let Some(store) = info.spill_remat(&inst, code.classes[v], k)
            {
                out.push(store);
                continue;
            }
            // A copy from or to memory is the reload or the spill itself,
            // not a reload into a scratch register then a copy (or a copy
            // then a spill); a copy of a register to itself is nothing.
            if let Some((d, s)) = inst.as_move() {
                // A register, or a virtual one in memory.
                let place = |r: Reg| -> Option<Result<u8, usize>> {
                    if !r.is_virt() {
                        return Some(Ok(r.num()));
                    }
                    match home[r.vindex()] {
                        Home::Reg(p) => Some(Ok(p)),
                        Home::Slot(_) | Home::Remat => Some(Err(r.vindex())),
                        Home::Unset => None,
                    }
                };
                let class = [d, s].iter().find(|r| r.is_virt()).map(|r| code.classes[r.vindex()]);
                let slot = |v: usize| match home[v] {
                    Home::Slot(k) => Some(k),
                    _ => None,
                };
                if let (Some(to), Some(from), Some(class)) = (place(d), place(s), class) {
                    match (to, from) {
                        (Ok(p), Ok(q)) if p == q => {
                            out.extend(through(d));
                            continue;
                        }
                        (Ok(p), Err(v)) => {
                            written |= 1u128 << p;
                            out.push(reload(&home, v, p));
                            out.extend(through(d));
                            continue;
                        }
                        (Err(v), Ok(q)) if let Some(k) = slot(v) => {
                            out.push(info.spill(q, class, k));
                            continue;
                        }
                        (Err(v), Err(j))
                            if let Some(k) = slot(v)
                                && let Some(again) = remat[j].as_ref().filter(|_| matches!(home[j], Home::Remat))
                                && let Some(store) = info.spill_remat(again, class, k) =>
                        {
                            out.push(store);
                            continue;
                        }
                        // Two values of a web, in its slot.
                        (Err(v), Err(j)) if slot(v).is_some() && slot(v) == slot(j) => continue,
                        (Err(v), Err(j)) if let Some(k) = slot(v) => {
                            let r = info.scratch(class.bank())[0];
                            written |= 1u128 << r;
                            out.push(reload(&home, j, r));
                            out.push(info.spill(r, class, k));
                            continue;
                        }
                        _ => {}
                    }
                }
            }
            // Values in memory read or written by this instruction: (vreg, access).
            let mut mem: Vec<(usize, Access)> = vec![];
            inst.regs(&mut |r, a| {
                if r.is_virt()
                    && let Home::Slot(_) | Home::Remat = home[r.vindex()]
                {
                    match mem.iter_mut().find(|m| m.0 == r.vindex()) {
                        Some(m) if m.1 != a => m.1 = Access::UseDef,
                        Some(_) => {}
                        None => mem.push((r.vindex(), a)),
                    }
                }
            });
            // One of them from its slot, first one it changes there: a read
            // and a write less.
            let changed = mem.iter().position(|m| m.1 == Access::UseDef);
            if let Some((k, there)) = changed.into_iter().chain(0..mem.len()).find_map(|k| match home[mem[k].0] {
                // Not a vector, whose parts are at other addresses than the
                // one of its slot in the frame.
                Home::Slot(at) if code.classes[mem[k].0].slots() == 1 => {
                    Some((k, info.in_slot(&inst, Reg::virt(mem[k].0 as u32), at)?))
                }
                _ => None,
            }) {
                inst = there;
                mem.remove(k);
            }
            let mut scratch_of: Vec<(usize, u8)> = vec![];
            // The registers the instruction names or overwrites, which a value
            // in memory may not borrow; and those borrowed, with the class and
            // the slot that keep what they held.
            let mut taken = inst.clobbers() | inst.lost();
            let single = |class: Class| {
                let pool = info.scratch(class);
                pool[0] == pool[1]
            };
            if mem.len() > 2 || mem.len() == 2 && (single(Class::Int) || single(Class::Float)) || !reload_at.is_empty()
            {
                inst.regs(&mut |r, _| {
                    if !r.is_virt() {
                        taken |= 1u128 << r.num();
                    } else if let Home::Reg(p) = home[r.vindex()] {
                        taken |= 1u128 << p;
                    }
                });
            }
            // A register where nothing lives while the value is in it: the
            // reads of the instruction for a value read, its results for a
            // value written (a register it overwrites is not taken then).
            let mut chosen = 0u128;
            for &(v, a) in &mem {
                let class = code.classes[v].bank();
                let free = reload_at.iter().find(|(p, c, busy)| {
                    let bit = 1u128 << p;
                    *c == class
                        && (taken | chosen) & bit == 0
                        && (a == Access::Def || !holds(busy, 2 * gpos))
                        && (a == Access::Use || !holds(busy, 2 * gpos + 1) && inst.clobbers() & bit == 0)
                });
                if let Some(&(p, ..)) = free {
                    chosen |= 1u128 << p;
                    scratch_of.push((v, p));
                }
            }
            taken |= chosen;
            let mut borrowed: Vec<(u8, Class, u32)> = vec![];
            let mut next_slot = if share { spill_top } else { slots };
            for class in [Class::Int, Class::Float] {
                let pool = info.scratch(class);
                let mem: Vec<(usize, Access)> = mem
                    .iter()
                    .copied()
                    .filter(|m| code.classes[m.0].bank() == class && scratch_of.iter().all(|x| x.0 != m.0))
                    .collect();
                // A single scratch register: the second is never free.
                let mut busy = [false, pool[0] == pool[1]];
                let mut readers = [false; 2];
                // Read values first, then those only written, which may share a
                // register with a value only read.
                for pass in 0..2 {
                    for &(v, a) in &mem {
                        if (a == Access::Def) != (pass == 1) {
                            continue;
                        }
                        let free = if pass == 0 {
                            busy.iter().position(|b| !b)
                        } else {
                            busy.iter().position(|b| !b).or_else(|| readers.iter().position(|&r| r))
                        };
                        let Some(i) = free else {
                            // Both scratch registers are taken: a register of
                            // the class that the instruction does not name,
                            // whatever it holds (a vector, in those of floats,
                            // if the function has any).
                            let r = info
                                .allocatable(class)
                                .iter()
                                .copied()
                                .find(|&p| taken & (1u128 << p) == 0)
                                .expect("a register that the instruction does not name");
                            taken |= 1u128 << r;
                            let kept = if class == Class::Float && code.classes.contains(&Class::Wide) {
                                Class::Wide
                            } else if class == Class::Float && code.classes.contains(&Class::Vector) {
                                Class::Vector
                            } else {
                                class
                            };
                            next_slot = kept.first_slot(next_slot);
                            borrowed.push((r, kept, next_slot));
                            next_slot += kept.slots();
                            scratch_of.push((v, r));
                            continue;
                        };
                        if pass == 0 {
                            readers[i] = a == Access::Use;
                        }
                        busy[i] = true;
                        if pass == 1 {
                            readers[i] = false;
                        }
                        scratch_of.push((v, pool[i]));
                    }
                }
            }
            slots = slots.max(next_slot);
            for &(r, kept, k) in &borrowed {
                written |= 1u128 << r;
                out.push(info.spill(r, kept, k));
            }
            for &(v, a) in &mem {
                if a != Access::Def {
                    let r = scratch_of.iter().find(|x| x.0 == v).expect("given").1;
                    // A reload writes its register, a value only read too:
                    // a function gives back those the convention says it
                    // keeps (esi and edi, the scratch registers of i686).
                    written |= 1u128 << r;
                    out.push(reload(&home, v, r));
                }
            }
            let mut stores = vec![];
            inst.regs(&mut |r, a| {
                if r.is_virt() {
                    let v = r.vindex();
                    if a != Access::Use {
                        stores.extend(through(*r));
                    }
                    *r = match home[v] {
                        Home::Reg(p) => Reg::phys(p),
                        Home::Slot(_) | Home::Remat => {
                            Reg::phys(scratch_of.iter().find(|x| x.0 == v).expect("given").1)
                        }
                        // Never live: a result nobody reads. Any register of the class will do.
                        Home::Unset => Reg::phys(info.scratch(code.classes[v].bank())[0]),
                    };
                }
                if a != Access::Use {
                    written |= 1u128 << r.num();
                }
            });
            written |= inst.clobbers();
            // What comes after an instruction that leaves is never run.
            assert!(
                !inst.leaves() || borrowed.is_empty() && mem.iter().all(|m| m.1 == Access::Use),
                "{inst:?} needs an instruction after it"
            );
            out.push(inst);
            out.append(&mut stores);
            for &(v, a) in &mem {
                if a != Access::Use {
                    let Home::Slot(s) = home[v] else { unreachable!() };
                    let r = scratch_of.iter().find(|x| x.0 == v).expect("given").1;
                    out.push(info.spill(r, code.classes[v], s));
                }
            }
            for &(r, kept, k) in &borrowed {
                out.push(info.reload(r, kept, k));
            }
        }
        if last == b_len {
            moves(&mut out, &around.last[bi]);
            edge(&mut out, &home, &held.after[bi]);
        }
        for (v, h) in own {
            home[v] = h;
        }
        starts.push(out.len() as u32);
        if of_webs {
            if bi == 0 || parts[bi] != parts[bi - 1] {
                same = Held::nothing();
            }
            drop_repeated(info, &mut out, &mut starts, &mut same);
        }
        for m in &mut b.marks {
            m.0 = starts[(m.0 as usize).min(starts.len() - 1)];
        }
        b.insts = out;
        if let Some(h) = homes.as_mut() {
            h.starts.push(starts);
        }
    }
    let mut cost = Cost { all: 2.0 * f64::from((written & info.kept()).count_ones()), moves: 0.0 };
    for (b, runs) in code.blocks.iter().zip(runs) {
        for i in &b.insts {
            let one = match i.as_move() {
                Some((d, s)) if d == s => continue,
                Some(_) => 1.0,
                _ if info.slot_named(i) => MEMORY,
                _ => {
                    cost.all += runs;
                    continue;
                }
            };
            cost.all += one * runs;
            cost.moves += one * runs;
        }
    }
    (Allocation { written, spill_slots: slots, spilled, homes }, cost)
}

/// Makes a [`Swap`].
fn make_swap<I: MachInst>(code: &mut VCode<I>, w: &Swap) {
    let (copy, op) = code.blocks[w.block].insts.split_at_mut(w.at);
    let copy = copy.last_mut().expect("a copy before");
    let (_, a) = copy.as_move().expect("a copy");
    let b = Reg::virt(w.other as u32);
    let replace = |inst: &mut I, from: Reg, to: Reg| {
        inst.regs(&mut |r, acc| {
            if acc == Access::Use && *r == from {
                *r = to
            }
        })
    };
    replace(copy, a, b);
    replace(&mut op[0], b, a);
}

/// The copies of the code: between two virtual registers, and of a virtual
/// register to or from one the code names, each with how many times it runs.
#[derive(Clone, Copy)]
struct Near<'a> {
    copies: &'a [(usize, usize, f64)],
    named: &'a [(usize, u8, f64)],
}

/// Gives registers to whole webs (see [`webs`]), the one with the most reads
/// and writes for the square root of its length first: a web that a loop
/// reads at each turn has one wherever it lives, before those that only
/// live longer or are read once in a short place. A web takes the register
/// that makes the most copies come to nothing among those free wherever it
/// lives, else the first one, a register the function would save for its
/// caller last. The values of those that find none are given back: they are
/// in memory, in one slot for each web where the backend shares them, but
/// where [`around_loops`] and [`in_blocks`] find a register for a part of
/// their lives.
///
/// The scan gives each value its own register or its own slot, and the ways
/// between the blocks of a function with too many of them shuffle those of
/// a web between registers and slots; here a web is in one place. `once`: a
/// web read and written less than what saving a register costs does not
/// take a new one. `lent`: the scratch registers too, after those a call
/// overwrites and before those the function would save; the first web that
/// finds none ends it then.
#[allow(clippy::too_many_arguments)]
fn by_weight<R: RegInfo>(
    info: &R,
    classes: &[Class],
    intervals: &[Interval],
    webs: &Webs,
    weight: &[f64],
    remat: &[Option<R::Inst>],
    fixed: &[Ranges],
    near: Near,
    once: bool,
    lent: bool,
    home: &mut [Home],
) -> Vec<usize> {
    let nv = classes.len();
    let mut taken: Vec<Taken> = (0..128).map(|_| Taken::default()).collect();
    for (t, f) in taken.iter_mut().zip(fixed) {
        t.add(f);
    }
    // What each web would like, by its root.
    let mut hints: Vec<Vec<(usize, f64)>> = vec![vec![]; nv];
    for &(d, s, runs) in near.copies {
        let (d, s) = (webs.root[d], webs.root[s]);
        if d != s {
            hints[d].push((s, runs));
            hints[s].push((d, runs));
        }
    }
    let mut named: Vec<Vec<(u8, f64)>> = vec![vec![]; nv];
    for &(v, p, runs) in near.named {
        named[webs.root[v]].push((p, runs));
    }
    let mut values: Vec<Vec<usize>> = vec![vec![]; nv];
    let mut worth = vec![0f64; nv];
    for i in intervals {
        let web = webs.root[i.vreg];
        values[web].push(i.vreg);
        // A constant of one instruction is computed again rather than read
        // from memory, without a store.
        worth[web] += match &remat[i.vreg] {
            Some(k) if k.remat_single() => weight[i.vreg] / 2.0,
            _ => weight[i.vreg],
        };
    }
    let length = |r: &Ranges| r.iter().map(|r| f64::from(r.1 - r.0 + 1)).sum::<f64>();
    let mut order: Vec<(f64, usize)> =
        (0..nv).filter(|&w| !values[w].is_empty()).map(|w| (worth[w] / length(&webs.ranges[w]).sqrt(), w)).collect();
    order.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut place: Vec<Option<u8>> = vec![None; nv];
    let mut used = 0u128;
    let mut left = vec![];
    for (_, w) in order {
        let mine = &webs.ranges[w];
        let mut score = [0f64; 128];
        for &(p, runs) in &named[w] {
            score[p as usize] += runs;
        }
        for &(o, runs) in &hints[w] {
            if let Some(p) = place[o] {
                score[p as usize] += runs;
            }
        }
        let mut best: Option<(f64, u8)> = None;
        let scratch = info.scratch(classes[w].bank());
        for &p in info.allocatable(classes[w]).iter().chain(if lent { &scratch[..] } else { &[] }) {
            let new = (info.kept() & !used) >> p & 1 == 1;
            let saved = score[p as usize] - if new { SAVE } else { 0.0 };
            if best.is_some_and(|b| b.0 >= saved)
                || once && new && worth[w] + score[p as usize] < SAVE
                || taken[p as usize].meets(mine)
            {
                continue;
            }
            best = Some((saved, p));
        }
        let Some((_, p)) = best else {
            left.extend(&values[w]);
            if lent {
                return left;
            }
            continue;
        };
        used |= 1 << p;
        taken[p as usize].add(mine);
        place[w] = Some(p);
        for &v in &values[w] {
            home[v] = Home::Reg(p);
        }
    }
    left
}

/// What the registers hold at a point of a block.
struct Held<I> {
    /// The registers that hold what a spill slot does.
    slots: Vec<(u8, Class, u32)>,
    /// The pairs of registers that hold the same value, by a copy of this
    /// kind: a copy from one to the other changes nothing.
    pairs: Vec<(u8, u8, Discriminant<I>)>,
}

impl<I> Held<I> {
    fn nothing() -> Held<I> {
        Held { slots: vec![], pairs: vec![] }
    }

    /// The registers of `lost` hold something else.
    fn lose(&mut self, lost: u128) {
        self.slots.retain(|s| lost >> s.0 & 1 == 0);
        self.pairs.retain(|p| (lost >> p.0 | lost >> p.1) & 1 == 0);
    }

    /// `d` becomes a copy of `s`; whether it was one already.
    fn copied(&mut self, d: u8, s: u8, kind: Discriminant<I>) -> bool {
        if self.pairs.iter().any(|p| p.2 == kind && ((p.0, p.1) == (d, s) || (p.1, p.0) == (d, s))) {
            return true;
        }
        self.lose(1 << d);
        // Those `s` is a copy of, or that are copies of it.
        let of = |p: &(u8, u8, Discriminant<I>)| (p.2 == kind && (p.0 == s || p.1 == s)).then_some(p.0 ^ p.1 ^ s);
        let others: Vec<u8> = self.pairs.iter().filter_map(of).collect();
        self.pairs.extend(others.into_iter().chain([s]).map(|x| (d, x, kind)));
        false
    }
}

/// Leaves out of a part of a block the spills of what the slot already holds,
/// those of a slot written again before it is read, the
/// reloads of what the register already holds: a value read from memory at
/// the start of the block and copied to the next of its web, which has the
/// same slot; and the copies to a register that already holds the value (a
/// parameter kept for later, then given to a call where it came). `starts`
/// are positions in `out`, in order; `same`, what the registers hold before
/// it then after it.
fn drop_repeated<R: RegInfo>(info: &R, out: &mut Vec<R::Inst>, starts: &mut [u32], same: &mut Held<R::Inst>) {
    let mut kept = vec![true; out.len()];
    for (i, inst) in out.iter_mut().enumerate() {
        let Some(m) = info.slot_move(inst) else {
            if let Some((d, s)) = inst.as_move() {
                kept[i] = d == s || !same.copied(d.num(), s.num(), discriminant(inst));
                continue;
            }
            if let Some(slot) = info.slot_changed(inst) {
                same.slots.retain(|s| slot < s.2 || s.2 + s.1.slots() <= slot);
            }
            if !(same.slots.is_empty() && same.pairs.is_empty()) {
                let mut lost = inst.clobbers() | inst.lost();
                inst.regs(&mut |r, a| {
                    if a != Access::Use {
                        lost |= 1u128 << r.num();
                    }
                });
                same.lose(lost);
            }
            continue;
        };
        let this = (m.reg, m.class, m.slot);
        if same.slots.contains(&this) {
            kept[i] = false;
            continue;
        }
        let end = m.slot + m.class.slots();
        if m.spill {
            same.slots.retain(|s| s.2 + s.1.slots() <= m.slot || end <= s.2);
        } else {
            same.lose(1 << m.reg);
        }
        same.slots.push(this);
    }
    // The spills whose slot is written again before anything reads it.
    let mut again: Vec<(u32, u32)> = vec![];
    for (i, inst) in out.iter().enumerate().rev().filter(|x| kept[x.0]).collect::<Vec<_>>() {
        match info.slot_move(inst) {
            Some(m) => {
                let end = m.slot + m.class.slots();
                if m.spill && again.iter().any(|a| a.0 <= m.slot && end <= a.1) {
                    kept[i] = false;
                } else if m.spill {
                    again.push((m.slot, end));
                } else {
                    again.retain(|a| a.1 <= m.slot || end <= a.0);
                }
            }
            None if info.slot_named(inst) || inst.leaves() || inst.calls() => again.clear(),
            None => {}
        }
    }
    if kept.iter().all(|&k| k) {
        return;
    }
    // The instructions kept before each position.
    let mut n = 0;
    let mut before = Vec::with_capacity(kept.len() + 1);
    for &k in &kept {
        before.push(n);
        n += k as u32;
    }
    before.push(n);
    starts.iter_mut().for_each(|s| *s = before[*s as usize]);
    let mut each = kept.iter();
    out.retain(|_| *each.next().expect("one for each"));
}

/// A value kept in memory that has a register in a block.
struct Over {
    vreg: usize,
    reg: u8,
    /// Its slot is written with the register: something may read it before
    /// the value is written again.
    through: bool,
}

/// The values of [`in_blocks`], for each block: those with a register
/// there, and the ones read from memory to their register at its start, and
/// before what ends it.
struct InBlocks {
    over: Vec<Vec<Over>>,
    before: Vec<Vec<(usize, u8)>>,
    after: Vec<Vec<(usize, u8)>>,
}

/// A move on the way into a loop or out of it.
#[derive(Clone, Copy, Debug)]
enum EdgeMove {
    Store(u8, Class, u32),
    Load(u8, Class, u32),
    /// The constant of a virtual register, computed again.
    Again(u8, usize),
}

impl EdgeMove {
    fn reg(&self) -> u8 {
        let (EdgeMove::Store(p, ..) | EdgeMove::Load(p, ..) | EdgeMove::Again(p, _)) = *self;
        p
    }
}

/// What [`around_loops`] does.
struct Around {
    /// For each block, the values in memory with a register there.
    over: Vec<Vec<(usize, u8)>>,
    /// What is moved where a block starts, and before what ends it, in
    /// order.
    first: Vec<Vec<EdgeMove>>,
    last: Vec<Vec<EdgeMove>>,
    /// The values whose register another one has, and the slot they are in
    /// then, for each block: those that it names, and for the debug
    /// information those that live through it, in order.
    away: Vec<Vec<(usize, u32)>>,
}

impl Around {
    fn none(nb: usize) -> Around {
        let none = || vec![vec![]; nb];
        Around { over: vec![vec![]; nb], first: none(), last: none(), away: vec![vec![]; nb] }
    }
}

/// The blocks that leave from several places, for one other block as well (the
/// cases of a `switch` compared one after the other): what is put before the
/// last of them does not run for the others.
fn several_exits<I: MachInst>(code: &VCode<I>) -> Vec<bool> {
    let several = |b: &VBlock<I>| {
        let first = b.insts.iter().position(MachInst::leaves);
        first.is_some_and(|i| b.insts[i..].iter().any(|i| !i.leaves()))
    };
    code.blocks.iter().map(several).collect()
}

/// The registers the code itself takes somewhere in each block.
fn fixed_in<I>(code: &VCode<I>, block_start: &[u32], fixed: &[Ranges]) -> Vec<u128> {
    let mut taken = vec![0u128; code.blocks.len()];
    for (p, ranges) in fixed.iter().enumerate() {
        for &(first, last) in ranges {
            // From the first block that ends after its start.
            let from = block_start.partition_point(|&s| 2 * s <= first).saturating_sub(1);
            for b in (from..code.blocks.len()).take_while(|&b| 2 * block_start[b] <= last) {
                taken[b] |= 1 << p;
            }
        }
    }
    taken
}

/// Whether the code of `f`, once registers are given, asks nothing of a
/// frame: no instruction does (`framed`), no value is in memory, and the
/// code keeps no frame pointer ([`crate::frame_pointer`]).
pub fn bare<I>(code: &VCode<I>, f: &ryvex_ir::Function, framed: impl Fn(&I) -> bool) -> bool {
    !crate::frame_pointer::current()
        && !f.uses_dynamic_stack()
        && f.stack_args().is_none()
        && !code.blocks.iter().flat_map(|b| &b.insts).any(framed)
}

/// Once registers are given: a register whose value lives through a loop
/// that does not name it, or less than what it is given for, is given there
/// to a value in memory that the loop reads and writes: the first is written
/// to a slot on the way into the loop and read back on the ways out, the
/// second is read from its slot and written back, if it lives there. A value
/// of a function that many things read holds its register everywhere, also
/// across the hot loops that have too few of them.
///
/// All that the register held in the loop is in one slot then, which stands
/// for it: two values there in turn, or one and its copy, are as they were.
///
/// The values in memory of one slot (those of a web, see
/// [`RegInfo::share_web_slots`]) go together: the copies between them, in
/// the loop, come to nothing.
#[allow(clippy::too_many_arguments)]
fn around_loops<R: RegInfo>(
    info: &R,
    code: &mut VCode<R::Inst>,
    home: &[Home],
    remat: &[Option<R::Inst>],
    flow: &Flow,
    fixed_in: &[u128],
    slots: &mut u32,
) -> Around {
    /// What a move on a way into the loop or out of it costs, more than it
    /// is: many loops, those of an interpreter above all, turn once or twice,
    /// not the ten times [`frequencies`] counts.
    const WAY: f64 = 4.0 * MEMORY;
    /// What a value that lives inside the loop only costs in memory, more
    /// than it does, where the loop jumps by a table: which of its many ways
    /// run is a guess ([`frequencies`]), and what one of them computes with
    /// is read as many times as it runs.
    const GUESS: f64 = 4.0;
    let Flow { loops, runs, live_in, .. } = flow;
    let nb = code.blocks.len();
    let mut out = Around::none(nb);
    let scalar = |v: usize| matches!(code.classes[v], Class::Int | Class::Float);
    if loops.iter().all(|l| l.is_empty()) || !home.iter().any(|h| matches!(h, Home::Slot(_) | Home::Remat)) {
        return out;
    }
    // The banks whose scratch registers hold values, as none was in memory
    // ([`RegInfo::lends`]): none may go there now, with nothing to reload it.
    let lent: Vec<Class> = [Class::Int, Class::Float]
        .into_iter()
        .filter(|&c| {
            let scratch = info.scratch(c);
            (home.iter().zip(&code.classes))
                .any(|(h, of)| matches!(h, Home::Reg(p) if of.bank() == c && scratch.contains(p)))
        })
        .collect();
    let mut preds: Vec<Vec<usize>> = vec![vec![]; nb];
    for (b, block) in code.blocks.iter().enumerate() {
        for &s in &block.succs {
            if !preds[s].contains(&b) {
                preds[s].push(b);
            }
        }
    }
    // The registers each block names, and how much the values in memory
    // cost there: by slot, or by constant.
    #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
    enum Place {
        Slot(u32),
        Again(usize),
    }
    let place = |v: usize| match home[v] {
        Home::Slot(k) if scalar(v) => Some(Place::Slot(k)),
        Home::Remat if scalar(v) => Some(Place::Again(v)),
        _ => None,
    };
    let mut names = fixed_in.to_vec();
    // The registers that values have there, and what each would cost in
    // memory: (value, register, cost).
    let mut named: Vec<Vec<(usize, u8, f64)>> = vec![vec![]; nb];
    // The last block that names each value, and its place among those above.
    let mut seen = vec![(usize::MAX, 0); home.len()];
    // The registers that what ends each block names: the moves at its end
    // come before, and may not change them.
    let mut ends = vec![0u128; nb];
    // The registers written before a block reads any value: the unwinder has
    // written those of a landing block when it starts, where they hold
    // nothing to write to a slot.
    let mut starts = vec![0u128; nb];
    let mut worth: Vec<Vec<(Place, f64)>> = vec![vec![]; nb];
    for (b, block) in code.blocks.iter_mut().enumerate() {
        let mut first = true;
        for inst in &mut block.insts {
            names[b] |= inst.clobbers();
            if first {
                starts[b] |= inst.clobbers();
                inst.regs(&mut |r, _| match r.is_virt() {
                    true => first = false,
                    false => starts[b] |= 1 << r.num(),
                });
            }
            let places = inst.as_move().map(|(d, s)| [d, s].map(|r| r.is_virt().then(|| place(r.vindex())).flatten()));
            // A copy to a register or from one stays an instruction; one
            // between values of a slot is none.
            let one = match places {
                Some([Some(d), Some(s)]) if d == s => 0.0,
                // Written there: no more than the copy.
                Some([None, Some(Place::Again(v))]) if remat[v].as_ref().is_some_and(|k| k.remat_single()) => 0.0,
                Some(_) => MEMORY - 1.0,
                None => MEMORY,
            };
            let whole = inst.clone();
            if inst.leaves() {
                ends[b] |= inst.clobbers();
                inst.regs(&mut |r, _| {
                    if !r.is_virt() {
                        ends[b] |= 1 << r.num();
                    } else if let Home::Reg(p) = home[r.vindex()] {
                        ends[b] |= 1 << p;
                    }
                });
            }
            // The registers of a copy: one between two values of a register
            // is none, in a slot too.
            let ways = whole.as_move().map(|(d, s)| {
                [d, s].map(|r| match r.is_virt().then(|| &home[r.vindex()]) {
                    Some(Home::Reg(p)) => Some(*p),
                    _ => None,
                })
            });
            inst.regs(&mut |r, a| {
                if !r.is_virt() {
                    names[b] |= 1 << r.num();
                } else if let Home::Reg(p) = home[r.vindex()] {
                    let v = r.vindex();
                    let one = match ways {
                        Some([d, s]) if d == s => 0.0,
                        // To or from memory already: through a register.
                        Some([None, _] | [_, None]) if places.is_some_and(|x| x.iter().any(Option::is_some)) => MEMORY,
                        Some(_) => MEMORY - 1.0,
                        None if info.in_slot(&whole, *r, 0).is_some() => MEMORY - 1.0,
                        None if a == Access::UseDef => 2.0 * MEMORY,
                        None => MEMORY,
                    };
                    match seen[v] {
                        (at, n) if at == b => named[b][n].2 += one * runs[b],
                        _ => {
                            seen[v] = (b, named[b].len());
                            named[b].push((v, p, one * runs[b]));
                        }
                    }
                } else if let Some(at) = place(r.vindex()) {
                    // Part of the instruction, it is no more of them.
                    let one = match at {
                        Place::Slot(k) if info.in_slot(&whole, *r, k).is_some() => MEMORY - 1.0,
                        _ => one,
                    };
                    match worth[b].iter_mut().find(|w| w.0 == at) {
                        Some(w) => w.1 += one * runs[b],
                        None => worth[b].push((at, one * runs[b])),
                    }
                }
            });
        }
    }
    let mut of_loop: HashMap<usize, Vec<usize>> = HashMap::new();
    for (b, heads) in loops.iter().enumerate() {
        for &h in heads {
            of_loop.entry(h).or_default().push(b);
        }
    }
    // Every loop with what costs there, the dearest first.
    let mut todo: Vec<(f64, usize, Place)> = vec![];
    for (&h, blocks) in &of_loop {
        let mut all: std::collections::BTreeMap<Place, f64> = Default::default();
        for &(at, w) in blocks.iter().flat_map(|&b| &worth[b]) {
            *all.entry(at).or_default() += w;
        }
        todo.extend(all.into_iter().map(|(at, w)| (w, h, at)));
    }
    todo.sort_by(|a, b| b.0.total_cmp(&a.0).then((a.1, a.2).cmp(&(b.1, b.2))));
    let mut groups: HashMap<u32, Vec<usize>> = HashMap::new();
    for (v, h) in home.iter().enumerate() {
        if let Home::Slot(k) = h {
            groups.entry(*k).or_default().push(v);
        }
    }
    let bits = |live: &[u64]| -> Vec<usize> {
        let mut all = vec![];
        for (w, word) in live.iter().enumerate() {
            let mut word = *word;
            while word != 0 {
                all.push(64 * w + word.trailing_zeros() as usize);
                word &= word - 1;
            }
        }
        all
    };
    let live = |b: usize, v: usize| live_in[b][v / 64] >> (v % 64) & 1 == 1;
    let several = several_exits(code);
    // The slot that stands for a register, by the class of what it keeps.
    let mut slot_of: HashMap<(u8, u32), u32> = HashMap::new();
    // What the values of each register cost in the memory of each loop, and
    // those that cannot go there: one of a vector, one that nothing could
    // reload, or that a jump names.
    let mut costs: HashMap<usize, (Vec<f64>, u128)> = HashMap::new();
    let used = names.iter().zip(&named).fold(0, |a, (n, v)| v.iter().fold(a | n, |a, v| a | 1 << v.1));
    // The registers given around a loop, by block.
    let mut given = vec![0u128; nb];
    let mut inside = vec![false; nb];
    // For each loop, if something may be moved on the ways into it: the
    // blocks that go to it alone, those of its blocks they go to (its start,
    // and the middle of a loop that a `switch` jumps into), and those it goes
    // out to, each with whether the loop alone does, where the moves are at
    // its start.
    type Ways = Option<(Vec<usize>, Vec<usize>, Vec<(usize, bool)>)>;
    let mut ways: HashMap<usize, Ways> = HashMap::new();
    // The registers that hold a value where each loop starts, and where it
    // goes out.
    let mut holders: HashMap<usize, (u128, Vec<u128>)> = HashMap::new();
    for (gain, h, at) in todo {
        let blocks = &of_loop[&h];
        let ways = ways.entry(h).or_insert_with(|| {
            blocks.iter().for_each(|&b| inside[b] = true);
            let found = (|| {
                if h == 0 || inside[0] {
                    return None;
                }
                let mut into: Vec<usize> = vec![];
                let mut entries = vec![h];
                for &b in blocks {
                    let before = into.len();
                    into.extend(preds[b].iter().copied().filter(|&u| !inside[u]));
                    if b != h && into.len() > before {
                        entries.push(b);
                    }
                }
                if into.is_empty() || into.iter().any(|&u| code.blocks[u].succs.len() != 1 || several[u]) {
                    return None;
                }
                // The jumps from each operation of an interpreter to the next
                // make loops of no order, whose frequencies say little.
                if entries.len() > 1 && blocks.iter().any(|&b| code.blocks[b].succs.len() > 4) {
                    return None;
                }
                let mut from: Vec<(usize, bool)> = vec![];
                for &s in blocks.iter().flat_map(|&b| &code.blocks[b].succs) {
                    if !inside[s] && from.iter().all(|w| w.0 != s) {
                        from.push((s, preds[s].iter().all(|&u| inside[u])));
                    }
                }
                Some((into, entries, from))
            })();
            blocks.iter().for_each(|&b| inside[b] = false);
            found
        });
        let Some((into, entries, from)) = ways else { continue };
        let values: Vec<usize> = match at {
            Place::Slot(k) => groups[&k].clone(),
            Place::Again(v) => vec![v],
        };
        let class = code.classes[values[0]];
        if values.iter().any(|&v| code.classes[v] != class) {
            continue;
        }
        // Given a register in a loop of these blocks already.
        if blocks.iter().any(|&b| out.over[b].iter().any(|o| values.contains(&o.0))) {
            continue;
        }
        let mask = blocks.iter().fold(0, |a, &b| a | names[b] | given[b]);
        let (costs, stay) = costs.entry(h).or_insert_with(|| {
            let mut all = vec![0.0; 128];
            let mut stay = 0;
            let many = blocks.iter().any(|&b| code.blocks[b].succs.len() > 4);
            for &b in blocks {
                stay |= ends[b];
                for &(v, p, cost) in &named[b] {
                    all[p as usize] += if entries.iter().any(|&b| live(b, v)) || !many { cost } else { GUESS * cost };
                    if !scalar(v) || lent.contains(&code.classes[v].bank()) {
                        stay |= 1 << p;
                    }
                }
            }
            (all, stay)
        });
        let enters = values.iter().any(|&v| entries.iter().any(|&b| live(b, v)));
        let leaves = |s: usize| matches!(at, Place::Slot(_)) && values.iter().any(|&v| live(s, v));
        if from.iter().any(|&(s, alone)| !alone && leaves(s)) {
            continue;
        }
        let entry: f64 = into.iter().map(|&u| WAY * runs[u]).sum();
        let way = |&(s, _): &(usize, bool)| WAY * runs[s];
        let own = if enters { entry } else { 0.0 } + from.iter().filter(|w| leaves(w.0)).map(way).sum::<f64>();
        if gain <= own {
            continue;
        }
        let (held, out_of) = holders.entry(h).or_insert_with(|| {
            let of = |b: usize| {
                bits(&live_in[b]).into_iter().fold(0, |all, v| match home[v] {
                    Home::Reg(p) => all | 1u128 << p,
                    _ => all,
                })
            };
            (entries.iter().fold(0, |all, &b| all | of(b)), from.iter().map(|w| of(w.0)).collect::<Vec<_>>())
        });
        let mut best: Option<(f64, u8)> = None;
        for &p in info.allocatable(class) {
            if (mask | *stay) & 1 << p != 0 || into.iter().any(|&u| ends[u] & 1 << p != 0) {
                continue;
            }
            if from.iter().any(|w| starts[w.0] & 1 << p != 0 && leaves(w.0)) {
                continue;
            }
            if from.iter().zip(&*out_of).any(|(w, live)| !w.1 && live & 1 << p != 0) {
                continue;
            }
            let mut cost = own + costs[p as usize];
            if *held & 1 << p != 0 {
                cost += entry;
            }
            cost += from.iter().zip(&*out_of).filter(|w| w.1 & 1 << p != 0).map(|w| way(w.0)).sum::<f64>();
            if (used & info.kept()) & 1 << p == 0 && info.kept() & 1 << p != 0 {
                cost += SAVE;
            }
            if cost < gain && best.as_ref().is_none_or(|b| cost < b.0) {
                best = Some((cost, p));
            }
        }
        let Some((_, p)) = best else { continue };
        // What the register holds on the ways, and in the loop: the widest
        // of them is kept.
        let here = |v: usize| matches!(home[v], Home::Reg(q) if q == p);
        let ways = entries.iter().copied().chain(from.iter().map(|w| w.0)).flat_map(|b| bits(&live_in[b]));
        let all = ways.chain(blocks.iter().flat_map(|&b| named[b].iter().map(|n| n.0)));
        let widest = all.filter(|&v| here(v)).map(|v| code.classes[v]).max_by_key(|c| c.slots());
        let kept = widest.map(|class| {
            let k = *slot_of.entry((p, class.slots())).or_insert_with(|| {
                let k = class.first_slot(*slots);
                *slots = k + class.slots();
                k
            });
            (class, k)
        });
        let load = |values: &[usize]| match at {
            Place::Slot(k) => EdgeMove::Load(p, class, k),
            Place::Again(_) => EdgeMove::Again(p, values[0]),
        };
        for &u in into.iter() {
            if let Some((class, k)) = kept
                && *held & 1 << p != 0
            {
                out.last[u].push(EdgeMove::Store(p, class, k));
            }
            if enters {
                out.last[u].push(load(&values));
            }
        }
        for (&(s, _), live) in from.iter().zip(&*out_of).filter(|w| w.0.1) {
            let to = &mut out.first[s];
            if let Place::Slot(k) = at
                && leaves(s)
            {
                to.push(EdgeMove::Store(p, class, k));
            }
            if let Some((class, k)) = kept
                && live & 1 << p != 0
            {
                to.push(EdgeMove::Load(p, class, k));
            }
        }
        for &b in blocks {
            given[b] |= 1 << p;
            out.over[b].extend(values.iter().map(|&v| (v, p)));
            if let Some((_, k)) = kept {
                let mut all: Vec<usize> = named[b].iter().map(|n| n.0).filter(|&v| here(v)).collect();
                if crate::srcmap::active() {
                    all.extend(bits(&live_in[b]).into_iter().filter(|&v| here(v)));
                    all.sort_unstable();
                    all.dedup();
                }
                out.away[b].extend(all.into_iter().map(|v| (v, k)));
            }
        }
    }
    out.away.iter_mut().for_each(|a| a.sort_unstable());
    out
}

/// Once registers are given: a value that went to memory for its whole
/// life, as too many others lived somewhere along it, has a register in the
/// blocks where one is left: the hot path of a loop whose slow path needs
/// them all, the most read values first.
///
/// The value is read from memory (or computed again, a constant) on the ways
/// into these blocks from the others: at the end of a block that goes
/// there alone, else at the start of the one it goes to. Its slot is
/// written each time the value is, where something may still read it, so
/// that nothing is to be done on the ways out. The register is the one
/// that saves the most reads, by how many times each block runs
/// ([`frequencies`]).
///
/// A function where registers are lost ([`MachInst::lost`]) has none of it:
/// its handlers read the memory.
#[allow(clippy::too_many_arguments)]
fn in_blocks<R: RegInfo>(
    info: &R,
    code: &mut VCode<R::Inst>,
    home: &[Home],
    ranges: &[Ranges],
    fixed_in: &[u128],
    webs: &Webs,
    runs: &[f64],
    live_in: &[Vec<u64>],
    around: &Around,
) -> InBlocks {
    let nb = code.blocks.len();
    let mut out = InBlocks {
        over: around
            .over
            .iter()
            .map(|o| o.iter().map(|&(vreg, reg)| Over { vreg, reg, through: false }).collect())
            .collect(),
        before: (0..nb).map(|_| vec![]).collect(),
        after: (0..nb).map(|_| vec![]).collect(),
    };
    let in_memory: Vec<bool> = (0..home.len())
        .map(|v| matches!(code.classes[v], Class::Int | Class::Float) && matches!(home[v], Home::Slot(_) | Home::Remat))
        .collect();
    if nb < 2 || !in_memory.contains(&true) {
        return out;
    }
    // The edges, each once.
    let mut preds: Vec<Vec<usize>> = vec![vec![]; nb];
    let mut succs: Vec<Vec<usize>> = code.blocks.iter().map(|b| b.succs.clone()).collect();
    for (b, succs) in succs.iter_mut().enumerate() {
        succs.sort_unstable();
        succs.dedup();
        succs.iter().for_each(|&s| preds[s].push(b));
    }
    let bit = |v: usize| match home[v] {
        Home::Reg(p) => 1u128 << p,
        _ => 0,
    };
    // For each block, the registers its code names or overwrites and those
    // that hold a value where it starts; those its last instructions name;
    // and what it does with the values in memory: how much their reads are
    // worth, whether it reads one, whether it writes it.
    let mut busy = fixed_in.to_vec();
    let mut at_end = vec![0u128; nb];
    let several = several_exits(code);
    let mut used: Vec<Vec<(usize, f64, bool, bool)>> = vec![vec![]; nb];
    let mut position = 0u32;
    for b in 0..nb {
        for (w, word) in live_in[b].iter().enumerate() {
            let mut word = *word;
            while word != 0 {
                busy[b] |= bit(64 * w + word.trailing_zeros() as usize);
                word &= word - 1;
            }
        }
        let insts = code.blocks[b].insts.len();
        for inst in &mut code.blocks[b].insts {
            if inst.lost() != 0 {
                return out;
            }
            busy[b] |= inst.clobbers();
            let leaves = inst.leaves();
            at_end[b] = if leaves { at_end[b] | inst.clobbers() } else { 0 };
            // A copy is only half saved: it stays one of registers; one of
            // a constant is the constant, as before.
            let from = inst.as_move().map(|(_, s)| s).filter(|s| s.is_virt());
            // One between two values of a slot is nothing in memory, and
            // reads the slot for a value with a register there.
            let slot = |r: Reg| match r.is_virt().then(|| &home[r.vindex()]) {
                Some(Home::Slot(k)) => Some(*k),
                _ => None,
            };
            let shared = inst.as_move().is_some_and(|(d, s)| slot(d).is_some() && slot(d) == slot(s));
            let one = match from.map(|s| &home[s.vindex()]) {
                Some(Home::Remat) => 0.0,
                _ if shared => 0.0,
                _ if inst.as_move().is_some() => 0.5,
                _ => 1.0,
            };
            let whole = inst.clone();
            inst.regs(&mut |r, a| {
                let mask = if r.is_virt() { bit(r.vindex()) } else { 1u128 << r.num() };
                busy[b] |= mask;
                if leaves {
                    at_end[b] |= mask;
                }
                if r.is_virt() && in_memory[r.vindex()] {
                    let (v, read, write) = (r.vindex(), a != Access::Def, a != Access::Use);
                    // Part of the instruction, it is no more of them.
                    let one = match home[v] {
                        Home::Slot(k) if one == 1.0 && info.in_slot(&whole, *r, k).is_some() => PART,
                        _ => one,
                    };
                    let worth = if read {
                        one * runs[b]
                    } else if shared {
                        -runs[b]
                    } else {
                        0.0
                    };
                    match used[b].iter_mut().find(|u| u.0 == v) {
                        // Read after it is written there: from its slot too.
                        Some(u) => *u = (v, u.1 + worth, u.2 || read, u.3 || write),
                        None => used[b].push((v, worth, read, write)),
                    }
                }
            });
        }
        position += insts as u32;
    }
    let mut anywhere = busy.iter().fold(0, |all, n| all | n);
    // Those with a register around a loop: read from memory on the way into
    // it, no more of it is to be done there.
    for (b, over) in around.over.iter().enumerate() {
        busy[b] |= over.iter().fold(0, |all, o| all | 1u128 << o.1);
        for &(v, _) in over {
            used[b].retain(|u| u.0 != v);
            used[b].push((v, 0.0, true, false));
        }
    }
    for (b, moves) in around.last.iter().enumerate() {
        for p in moves.iter().map(EdgeMove::reg) {
            // Not for a value of this block either, which what ends it may
            // read after them.
            at_end[b] |= 1u128 << p;
            busy[b] |= 1u128 << p;
        }
    }
    let live = |b: usize, v: usize| live_in[b][v / 64] >> (v % 64) & 1 == 1;
    // The values in memory, the most read first, with the blocks that name
    // each.
    let mut blocks_of: Vec<Vec<(usize, f64, bool, bool)>> = vec![vec![]; home.len()];
    for (b, used) in used.iter().enumerate() {
        for &(v, worth, read, write) in used {
            blocks_of[v].push((b, worth, read, write));
        }
    }
    // Where each of them lives.
    let mut lives: Vec<Vec<usize>> = vec![vec![]; home.len()];
    let mut words = vec![0u64; home.len().div_ceil(64)];
    for (v, bs) in blocks_of.iter().enumerate() {
        if bs.iter().any(|b| b.1 > 0.0) {
            words[v / 64] |= 1 << (v % 64);
        }
    }
    for (b, live) in live_in.iter().enumerate() {
        for (w, (word, ours)) in live.iter().zip(&words).enumerate() {
            let mut word = word & ours;
            while word != 0 {
                lives[64 * w + word.trailing_zeros() as usize].push(b);
                word &= word - 1;
            }
        }
    }
    let mut order: Vec<(f64, usize)> = blocks_of
        .iter()
        .enumerate()
        .map(|(v, bs)| (bs.iter().map(|b| b.1).sum::<f64>(), v))
        .filter(|x| x.0 > 0.0)
        .collect();
    order.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    // Where the value looked at has the register looked at, by block; how
    // much its reads there are worth.
    let mut inside = vec![false; nb];
    let mut worth = vec![0f64; nb];
    // The number of each block among those that may have it.
    let mut place = vec![0; nb];
    // A long function has many values in memory that live long: the work is
    // bounded by its size, and for the longest ones by about a tenth of a
    // second.
    const MOST_WORK: usize = 100_000_000;
    let mut work = (1_000 * position as usize).min(MOST_WORK) + 100_000;
    for (_, v) in order {
        let class = code.classes[v];
        let named = &blocks_of[v];
        for n in named {
            worth[n.0] = n.1;
        }
        let mut around = std::mem::take(&mut lives[v]);
        around.extend(named.iter().filter(|n| n.1 > 0.0 && !live(n.0, v)).map(|n| n.0));
        // Whether `v` may have `p` in a block: nothing else does, or values
        // of its web that may share it.
        let free = |out: &InBlocks, b: usize, p: u8| {
            busy[b] & 1 << p == 0
                && out.over[b].iter().all(|o| o.vreg != v)
                && out.after[b].iter().all(|r| r.1 != p)
                && out.over[b].iter().all(|o| {
                    o.reg != p
                        || webs.root[o.vreg] == webs.root[v]
                            && (webs.equal(o.vreg, v) || !meets(&ranges[o.vreg], &ranges[v]))
                })
        };
        // Whether the end of `u` may read it to `p`: it goes to `b` alone, from
        // one place,
        // and its last instructions want nothing else there.
        let alone = |out: &InBlocks, u: usize, b: usize, p: u8| {
            succs[u] == [b] && !several[u] && at_end[u] & 1 << p == 0 && out.over[u].iter().all(|o| o.reg != p)
        };
        let mut best: Option<(f64, u8, Vec<usize>)> = None;
        // The registers by the reads they could save at most; the first few
        // are enough.
        let most = |p: u8| named.iter().filter(|n| free(&out, n.0, p)).map(|n| n.1.max(0.0)).sum::<f64>();
        let mut regs: Vec<(f64, u8)> =
            info.allocatable(class).iter().map(|&p| (most(p), p)).filter(|x| x.0 > 0.0).collect();
        regs.sort_by(|a, b| b.0.total_cmp(&a.0));
        for (most, p) in regs.into_iter().take(4) {
            work = work.saturating_sub(4 * around.len());
            if work == 0 || best.as_ref().map_or(0.0, |b| b.0) >= most {
                break;
            }
            let mut blocks: Vec<usize> = around.iter().copied().filter(|&b| free(&out, b, p)).collect();
            blocks.iter().for_each(|&b| inside[b] = true);
            // How much reading `v` on the ways into `b` costs.
            let entry = |inside: &[bool], b: usize| {
                if !live(b, v) || b != 0 && preds[b].iter().all(|&u| inside[u]) {
                    return 0.0;
                }
                if preds[b].iter().all(|&u| inside[u] || alone(&out, u, b, p)) {
                    preds[b].iter().filter(|&&u| !inside[u]).map(|&u| runs[u]).sum()
                } else {
                    runs[b]
                }
            };
            // The blocks that give the most, each load on a way into them
            // taken for a little more than a read: those that carry the
            // value to its readers, if that costs less than to read it there.
            let units = |runs: f64| (runs * 1024.0).min(1e15) as u64;
            let mut cut = Cut::new(blocks.len());
            for (i, &b) in blocks.iter().enumerate() {
                place[b] = i;
            }
            for (i, &b) in blocks.iter().enumerate() {
                if worth[b] > 0.0 {
                    cut.worth(i, units(worth[b]));
                }
                if !live(b, v) {
                    continue;
                }
                cut.start(i, units(LOAD * runs[b]));
                if b == 0 {
                    cut.from(i, None, NEVER);
                }
                for &u in &preds[b] {
                    let load = if alone(&out, u, b, p) { units(LOAD * runs[u]) } else { NEVER };
                    cut.from(i, inside[u].then(|| place[u]), load);
                }
            }
            work = work.saturating_sub(4 * cut.size());
            let chosen = cut.chosen();
            blocks.iter().zip(&chosen).for_each(|(&b, &c)| inside[b] = c);
            blocks.retain(|&b| inside[b]);
            let gain: f64 = blocks.iter().map(|&b| worth[b] - LOAD * entry(&inside, b)).sum();
            for &b in &blocks {
                inside[b] = false;
            }
            // A register the function does not write yet may be one it has
            // to keep for its caller.
            let new = if anywhere & 1 << p == 0 { 2.0 } else { 0.0 };
            if gain - new > best.as_ref().map_or(0.0, |b| b.0) {
                best = Some((gain - new, p, blocks));
            }
        }
        if let Some((_, p, blocks)) = best {
            anywhere |= 1 << p;
            blocks.iter().for_each(|&b| inside[b] = true);
            let mut at_start: Vec<usize> = vec![];
            let mut at_last: Vec<usize> = vec![];
            for &b in blocks.iter().filter(|&&b| live(b, v)) {
                if b != 0 && preds[b].iter().all(|&u| inside[u]) {
                    continue;
                }
                if preds[b].iter().any(|&u| inside[u]) && preds[b].iter().all(|&u| inside[u] || alone(&out, u, b, p)) {
                    at_last.extend(preds[b].iter().copied().filter(|&u| !inside[u]));
                } else {
                    at_start.push(b);
                }
            }
            // The blocks where something may read the slot after them.
            let mut read_in = vec![false; nb];
            let mut read_out = vec![false; nb];
            at_start.iter().for_each(|&b| read_in[b] = true);
            at_last.iter().for_each(|&b| read_out[b] = true);
            let mut writes = vec![false; nb];
            for &(b, _, read, write) in named {
                writes[b] = write;
                read_in[b] |= read && !inside[b] && live(b, v);
            }
            let mut todo: Vec<usize> = around.clone();
            todo.extend(&at_last);
            todo.extend(named.iter().map(|n| n.0));
            while let Some(b) = todo.pop() {
                read_out[b] |= succs[b].iter().any(|&s| read_in[s]);
                if read_out[b] && !writes[b] && !read_in[b] {
                    read_in[b] = true;
                }
                if read_in[b] {
                    todo.extend(preds[b].iter().copied().filter(|&u| !read_out[u]));
                }
            }
            for &b in &at_start {
                out.before[b].push((v, p));
            }
            for &b in &at_last {
                out.after[b].push((v, p));
            }
            for &b in &blocks {
                inside[b] = false;
                out.over[b].push(Over { vreg: v, reg: p, through: writes[b] && read_out[b] });
            }
        }
        for n in named {
            worth[n.0] = 0.0;
        }
        if work == 0 {
            break;
        }
    }
    out
}

/// What the copies and the values in memory cost, about, with the registers
/// those have in the blocks.
fn in_memory<R: RegInfo>(
    info: &R,
    code: &mut VCode<R::Inst>,
    home: &[Home],
    around: &Around,
    held: &InBlocks,
    runs: &[f64],
) -> f64 {
    #[derive(Clone, Copy, PartialEq)]
    enum Place {
        /// Whether what is written there goes to its slot too.
        Reg(u8, bool),
        Slot(u32),
        Again,
    }
    // Where the values are in the block looked at, by its number, where that
    // is not their home.
    let mut there = vec![(usize::MAX, Place::Again); home.len()];
    let mut all = 0.0;
    for (b, block) in code.blocks.iter_mut().enumerate() {
        around.away[b].iter().for_each(|&(v, k)| there[v] = (b, Place::Slot(k)));
        held.over[b].iter().for_each(|o| there[o.vreg] = (b, Place::Reg(o.reg, o.through)));
        let place = |r: Reg| match r.is_virt() {
            false => Place::Reg(r.num(), false),
            true if there[r.vindex()].0 == b => there[r.vindex()].1,
            true => match home[r.vindex()] {
                Home::Reg(p) => Place::Reg(p, false),
                Home::Slot(k) => Place::Slot(k),
                Home::Remat | Home::Unset => Place::Again,
            },
        };
        let moved = held.before[b].len() + held.after[b].len() + around.first[b].len() + around.last[b].len();
        let mut cost = MEMORY * moved as f64;
        for inst in &mut block.insts {
            if let Some((d, s)) = inst.as_move() {
                cost += match (place(d), place(s)) {
                    (Place::Reg(p, through), Place::Reg(q, _)) => {
                        f64::from(p != q) + if through { MEMORY } else { 0.0 }
                    }
                    (Place::Slot(k), Place::Slot(j)) if k == j => 0.0,
                    (Place::Slot(_), Place::Slot(_)) => 2.0 * MEMORY,
                    (Place::Again, _) => 0.0,
                    (_, Place::Again) => 1.0,
                    _ => MEMORY,
                };
                continue;
            }
            let whole = inst.clone();
            inst.regs(&mut |r, a| {
                cost += match place(*r) {
                    Place::Reg(_, true) if a != Access::Use => MEMORY,
                    Place::Reg(..) => 0.0,
                    Place::Slot(k) if info.in_slot(&whole, *r, k).is_some() => MEMORY - 1.0,
                    Place::Slot(_) if a == Access::UseDef => 2.0 * MEMORY,
                    Place::Slot(_) => MEMORY,
                    Place::Again => 1.0,
                };
            });
        }
        all += cost * runs[b];
    }
    all
}

/// What becomes of an instruction once registers are given (see
/// [`fold_constants`]).
enum Fold<I> {
    Keep,
    /// Taken out: the definition of a constant nobody reads any more.
    Drop,
    /// A copy of a constant written as the constant itself, on registers.
    Write(I),
}

struct Folds<I> {
    /// For each instruction of each block.
    acts: Vec<Vec<Fold<I>>>,
    /// The virtual registers whose definition is taken out.
    dropped: Vec<bool>,
}

/// Once registers are given: the copies of constants are the constants
/// themselves, where the constant is then computed nowhere else. A value
/// written once, by an instruction of [`MachInst::remat`] of one machine
/// instruction ([`MachInst::remat_single`]) or by a copy of such a value
/// (the temporary through which the copies of a phi go, `t = k; phi =
/// t`), whose every read is a copy:
///
/// - to a value of the kind taken out as well;
/// - to another place (a register, or a spill slot the backend writes a
///   constant to, [`RegInfo::spill_remat`]): the copy computes the
///   constant there (`mov ecx, 0` rather than `mov edx, 0; mov ecx, edx`;
///   `mov dword [esp + 16], 0` rather than a register stored), as clang
///   writes it;
/// - at most once, to the same register when the code names it (a
///   result, an argument), in no loop the definition is not in (it runs
///   no more often): the constant is computed there, not before (the
///   result of a function on the path that returns it);
///
/// is not computed where it is written. Each copy stays one instruction,
/// and the definitions go: the code never has more instructions, nor runs
/// more, and the registers given do not change.
fn fold_constants<R: RegInfo>(
    info: &R,
    code: &VCode<R::Inst>,
    home: &[Home],
    over: &[Vec<Over>],
    away: &[Vec<(usize, u32)>],
    loops: &[Vec<usize>],
) -> Folds<R::Inst> {
    let nv = code.classes.len();
    // Where each virtual register is written, and where it is read: (block,
    // index), in order.
    let mut defs: Vec<Vec<(usize, usize)>> = vec![vec![]; nv];
    let mut reads: Vec<Vec<(usize, usize)>> = vec![vec![]; nv];
    for (bi, b) in code.blocks.iter().enumerate() {
        for (i, inst) in b.insts.iter().enumerate() {
            inst.clone().regs(&mut |r, a| {
                if r.is_virt() {
                    if a != Access::Use {
                        defs[r.vindex()].push((bi, i));
                    }
                    if a != Access::Def {
                        reads[r.vindex()].push((bi, i));
                    }
                }
            });
        }
    }
    // The constant each value written once holds: the instruction that
    // computes it.
    let mut konst: Vec<Option<R::Inst>> = vec![None; nv];
    loop {
        let mut changed = false;
        for v in 0..nv {
            if konst[v].is_some() || defs[v].len() != 1 {
                continue;
            }
            let (bi, i) = defs[v][0];
            let def = &code.blocks[bi].insts[i];
            konst[v] = match def.as_move() {
                Some((_, s)) if s.is_virt() => konst[s.vindex()].clone(),
                Some(_) => None,
                None => def.remat().filter(|_| only_def(def) == Some(v)),
            };
            changed |= konst[v].is_some();
        }
        if !changed {
            break;
        }
    }
    let mut f = Folder {
        info,
        code,
        home,
        over,
        away,
        loops,
        konst,
        defs,
        reads,
        acts: code.blocks.iter().map(|b| b.insts.iter().map(|_| Fold::Keep).collect()).collect(),
        known: vec![None; nv],
    };
    // The values it is copied to before each: a copy of a copy of a copy may
    // go on as long as the function, longer than the stack.
    let mut left: Vec<usize> = vec![];
    for v in (0..nv).filter(|&v| f.konst[v].is_some()).collect::<Vec<_>>() {
        left.push(v);
        while let Some(&v) = left.last() {
            let before = left.len();
            if f.known[v].is_none() {
                let to = f.reads[v].iter().filter_map(|&(bi, i)| code.blocks[bi].insts[i].as_move());
                let to = to.map(|(d, _)| d).filter(|d| d.is_virt()).map(Reg::vindex);
                left.extend(to.filter(|&d| f.konst[d].is_some() && f.known[d].is_none()));
            }
            if left.len() == before {
                f.fold(v);
                left.pop();
            }
        }
    }
    let dropped = f.known.iter().map(|k| *k == Some(true)).collect();
    Folds { acts: f.acts, dropped }
}

/// What becomes of the reads of a constant whose definition goes: for each
/// (block, index), the constant computed in the place of the copy, or
/// nothing for a copy that goes as well.
type Plan<I> = Vec<(usize, usize, Option<I>)>;

/// The state of [`fold_constants`].
struct Folder<'a, R: RegInfo> {
    info: &'a R,
    code: &'a VCode<R::Inst>,
    home: &'a [Home],
    over: &'a [Vec<Over>],
    away: &'a [Vec<(usize, u32)>],
    loops: &'a [Vec<usize>],
    konst: Vec<Option<R::Inst>>,
    defs: Vec<Vec<(usize, usize)>>,
    reads: Vec<Vec<(usize, usize)>>,
    acts: Vec<Vec<Fold<R::Inst>>>,
    /// Whether the definition of each value goes, once known.
    known: Vec<Option<bool>>,
}

impl<R: RegInfo> Folder<'_, R> {
    /// The register or the spill slot of a register in a block.
    fn place(&self, block: usize, r: Reg) -> Option<Result<u8, u32>> {
        if !r.is_virt() {
            return Some(Ok(r.num()));
        }
        if let Some(o) = self.over[block].iter().find(|o| o.vreg == r.vindex()) {
            return Some(Ok(o.reg));
        }
        if let Ok(at) = self.away[block].binary_search_by_key(&r.vindex(), |a| a.0) {
            return Some(Err(self.away[block][at].1));
        }
        match self.home[r.vindex()] {
            Home::Reg(p) => Some(Ok(p)),
            Home::Slot(k) => Some(Err(k)),
            Home::Remat | Home::Unset => None,
        }
    }

    /// Whether the definition of the constant `v` goes, and then what
    /// becomes of its reads. A value is copied from one written before it:
    /// the copies of constants make no cycle. Those it is copied to are
    /// known already.
    fn fold(&mut self, v: usize) -> bool {
        if let Some(known) = self.known[v] {
            return known;
        }
        self.known[v] = Some(false);
        let Some(plan) = self.plan(v) else { return false };
        for (bi, i, write) in plan {
            if let Some(w) = write {
                self.acts[bi][i] = Fold::Write(w);
            }
        }
        let (bi, i) = self.defs[v][0];
        self.acts[bi][i] = Fold::Drop;
        self.known[v] = Some(true);
        true
    }

    /// For each read of the constant `v`, a copy: the instruction that
    /// computes the constant in its place, or none for the definition of a
    /// constant that goes as well. None if a read needs `v` itself.
    fn plan(&mut self, v: usize) -> Option<Plan<R::Inst>> {
        let k = self.konst[v].clone()?;
        // A value computed again where it is read is already.
        if matches!(self.home[v], Home::Remat) {
            return None;
        }
        let def = self.defs[v][0];
        let root = self.code.blocks[def.0].insts[def.1].as_move().is_none();
        let mut plan = vec![];
        let mut same = false;
        for at in self.reads[v].clone() {
            let (d, s) = self.code.blocks[at.0].insts[at.1].as_move()?;
            if s != Reg::virt(v as u32) || d == s || plan.last().is_some_and(|p: &(usize, usize, _)| (p.0, p.1) == at) {
                return None;
            }
            if d.is_virt() && self.konst[d.vindex()].is_some() && self.fold(d.vindex()) {
                plan.push((at.0, at.1, None));
                continue;
            }
            if !k.remat_single() {
                return None;
            }
            let (to, from) = (self.place(at.0, d)?, self.place(at.0, s));
            let write = match to {
                Ok(p) => {
                    if Some(to) == from {
                        // The same register, one the code names (a result,
                        // an argument): computed there rather than where it
                        // is written, if it runs no more often.
                        let inner = &self.loops[at.0];
                        if same || !root || d.is_virt() || !inner.iter().all(|h| self.loops[def.0].contains(h)) {
                            return None;
                        }
                        same = true;
                    }
                    let mut again = k.clone();
                    again.regs(&mut |x, _| *x = Reg::phys(p));
                    again
                }
                Err(_) if Some(to) == from => return None,
                Err(slot) => {
                    let class = self.code.classes[if d.is_virt() { d.vindex() } else { v }];
                    self.info.spill_remat(&k, class, slot)?
                }
            };
            plan.push((at.0, at.1, Some(write)));
        }
        Some(plan)
    }
}

/// The webs of copies: virtual registers joined by copies between them
/// (a phi, the values it receives and the temporaries its copies go
/// through) whose ranges do not meet, or meet only where a copy holds the
/// same value as what it reads ([`same_value`]: the phi given its next
/// value before the branch of the loop, which reads that value), the
/// copies of the hottest blocks first; and the twins of constants, which
/// hold the same value everywhere. The values of a web may all have one
/// register: the copies between them then come to nothing. The allocator
/// gives the first value of a web a register free where the others live,
/// if there is one (the phi of a loop takes a register its next value,
/// live across a call, may keep), and the others that register (it
/// reserves it for them). A web of one value is its value alone.
struct Webs {
    /// The web of each virtual register: one of its values.
    root: Vec<usize>,
    /// The ranges of the values of each web, by its root.
    ranges: Vec<Ranges>,
    /// The number of values of each web, by its root.
    size: Vec<u32>,
    /// The copies and their sources whose ranges meet where they hold the
    /// same value (see [`same_value`]), by pair `(lower, higher)`: they
    /// may share a register all the same.
    equal: std::collections::HashSet<(usize, usize)>,
}

impl Webs {
    fn equal(&self, a: usize, b: usize) -> bool {
        !self.equal.is_empty() && self.equal.contains(&(a.min(b), a.max(b)))
    }
}

fn webs<I>(
    mut copies: Vec<VCopy>,
    ranges: &[Ranges],
    written_at: &[Vec<u32>],
    classes: &[Class],
    remat: &[Option<I>],
) -> Webs {
    let nv = classes.len();
    let mut parent: Vec<usize> = (0..nv).collect();
    let mut joined: Vec<Ranges> = vec![vec![]; nv];
    let mut size = vec![1u32; nv];
    let mut equal = std::collections::HashSet::new();
    fn find(parent: &mut [usize], mut v: usize) -> usize {
        while parent[v] != v {
            parent[v] = parent[parent[v]];
            v = parent[v];
        }
        v
    }
    // The copy that writes each value written once by a copy: its source,
    // and where.
    let mut copied: Vec<Option<(usize, u32)>> = vec![None; nv];
    for c in &copies {
        if written_at[c.d].len() == 1 {
            copied[c.d] = Some((c.s, c.at));
        }
    }
    let alike = Alike::of(&copied, written_at);
    copies.sort_by(|a, b| b.weight.total_cmp(&a.weight));
    for c in &copies {
        let (d, s) = (c.d, c.s);
        // A constant is written again where it is copied (see
        // [`fold_constants`]), or kept where it is (a register or none): it
        // joins no web, but its twin's.
        if classes[d] != classes[s] || !c.twin && (remat[d].is_some() || remat[s].is_some()) {
            continue;
        }
        if ranges[d].is_empty() || ranges[s].is_empty() {
            continue;
        }
        let (mut a, mut b) = (find(&mut parent, d), find(&mut parent, s));
        if a == b {
            continue;
        }
        if size[a] < size[b] {
            std::mem::swap(&mut a, &mut b);
        }
        let ra = if size[a] > 1 { &joined[a] } else { &ranges[a] };
        let rb = if size[b] > 1 { &joined[b] } else { &ranges[b] };
        let both = common(ra, rb);
        if !both.is_empty() {
            // Where the two webs meet, the copy and what it reads alone, and
            // they hold the same value there: one register holds them.
            let (same, with) = same_value(c, ranges, written_at, &copied);
            if holds_all(&same, &both) {
                for m in with {
                    equal.insert((d.min(m), d.max(m)));
                }
            } else {
                // Or copies of one value, in the two.
                let (mut same, mut pairs) = (vec![], vec![]);
                let all: Vec<(usize, usize)> = alike.those_of(d).iter().map(|&x| (find(&mut parent, x), x)).collect();
                for &(_, x) in all.iter().filter(|x| x.0 == a) {
                    for &(_, y) in all.iter().filter(|y| y.0 == b) {
                        let meet = common(&ranges[x], &ranges[y]);
                        if !meet.is_empty() {
                            same = merged(&same, &meet);
                            pairs.push((x.min(y), x.max(y)));
                        }
                    }
                }
                if !holds_all(&same, &both) {
                    continue;
                }
                equal.extend(pairs);
            }
        }
        joined[a] = merged(ra, rb);
        joined[b] = vec![];
        parent[b] = a;
        size[a] += size[b];
    }
    let root: Vec<usize> = (0..nv).map(|v| find(&mut parent, v)).collect();
    for v in 0..nv {
        if root[v] == v && size[v] == 1 {
            joined[v] = ranges[v].clone();
        }
    }
    let size = (0..nv).map(|v| size[root[v]]).collect();
    Webs { root, ranges: joined, size, equal }
}

/// The values that hold one value wherever two of them live: one written
/// once, the copies of it written once, and theirs. (Each time the first
/// is written again, in a loop, the copies are made again before they are
/// read: none lives there.)
struct Alike {
    /// The first of those of each value.
    first: Vec<usize>,
    /// The values of each first, where there are others.
    of: std::collections::HashMap<usize, Vec<usize>>,
}

impl Alike {
    /// At most this many values are compared two by two.
    const MOST: usize = 16;

    fn of(copied: &[Option<(usize, u32)>], written_at: &[Vec<u32>]) -> Alike {
        let mut first: Vec<usize> = (0..copied.len()).collect();
        let mut of = std::collections::HashMap::<usize, Vec<usize>>::new();
        for (v, to) in first.iter_mut().enumerate() {
            let mut from = v;
            let mut steps = 0;
            while let Some((s, _)) = copied[from]
                && written_at[s].len() == 1
                && steps < Alike::MOST
            {
                from = s;
                steps += 1;
            }
            if from != v {
                *to = from;
                of.entry(from).or_insert_with(|| vec![from]).push(v);
            }
        }
        Alike { first, of }
    }

    /// Those that hold what `v` does, itself among them; none when it is
    /// alone, or when they are many.
    fn those_of(&self, v: usize) -> &[usize] {
        self.of.get(&self.first[v]).filter(|all| all.len() <= Alike::MOST).map_or(&[], |all| all)
    }
}

/// Where a copy holds the same value as its source, or as what its source
/// was copied from (the copies of a phi go through temporaries, `t = x;
/// phi = t`), and they all live: the positions, and the values. The copy is
/// written once, and its source is not written where the copy lives (all
/// that reads a value comes after what writes it, so that each time the
/// source changes, the copy is made again before it is read: a phi and the
/// address made of it); or the positions are after the copy, in its block,
/// where none of them is written again.
fn same_value(
    c: &VCopy,
    ranges: &[Ranges],
    written_at: &[Vec<u32>],
    copied: &[Option<(usize, u32)>],
) -> (Ranges, Vec<usize>) {
    let (d, s) = (c.d, c.s);
    let (mut same, mut with) = (vec![], vec![]);
    let direct = common(&ranges[d], &ranges[s]);
    if !direct.is_empty() && written_at[d].len() == 1 && !written_at[s].iter().any(|&w| holds(&ranges[d], w)) {
        return (direct, vec![s]);
    }
    // The values the copy reads, back through the copies of its block: each
    // with the position where the chain reads it.
    let mut chain = vec![(s, c.at - 1)];
    while let Some(&(m, _)) = chain.last()
        && let Some((from, at)) = copied[m]
        && at >= c.start
        && at < c.at
        && chain.len() < 8
    {
        chain.push((from, at - 1));
    }
    for (k, &(m, read)) in chain.iter().enumerate() {
        let both = common(&ranges[d], &ranges[m]);
        let (Some(first), Some(last)) = (both.first(), both.last()) else { continue };
        let kept = |v: usize, from: u32, own: u32| written_at[v].iter().all(|&w| w == own || w < from || w > last.1);
        if first.0 >= c.at
            && last.1 <= c.end
            && kept(d, c.at, c.at)
            && chain[..=k].iter().all(|&(v, r)| kept(v, r, copied[v].map_or(u32::MAX, |x| x.1)))
            && read >= c.start
        {
            same = merged(&same, &both);
            with.push(m);
        }
    }
    (same, with)
}

/// The positions two lists of ranges (in order, each inclusive) have in
/// common.
fn common(a: &[(u32, u32)], b: &[(u32, u32)]) -> Ranges {
    let (mut i, mut j) = (0, 0);
    let mut out = vec![];
    while i < a.len() && j < b.len() {
        let (s, e) = (a[i].0.max(b[j].0), a[i].1.min(b[j].1));
        if s <= e {
            out.push((s, e));
        }
        if a[i].1 < b[j].1 {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

/// Whether every position of `inner` is one of `outer` (lists of ranges in
/// order, each inclusive).
fn holds_all(outer: &[(u32, u32)], inner: &[(u32, u32)]) -> bool {
    inner.iter().all(|&(s, e)| {
        let i = outer.partition_point(|r| r.1 < s);
        outer.get(i).is_some_and(|r| r.0 <= s && e <= r.1)
    })
}

/// A copy between virtual registers (`d = s`).
struct VCopy {
    /// What it weighs: 10 to the depth of its loops.
    weight: f64,
    d: usize,
    s: usize,
    /// The position where it writes `d`.
    at: u32,
    /// The first and the last position of its block.
    start: u32,
    end: u32,
    /// Not a copy: the second of two constants computed alike in the
    /// first block, `s` the first.
    twin: bool,
}

/// An operation of two addresses whose operands may be swapped
/// ([`MachInst::commutes`]), right after the copy of its first operand:
/// `d = a; d = d op b`, where `a` lives on and `b` dies. If `d` cannot have
/// the register of `a` (which it overlaps), it may have that of `b`, the
/// copy then reading `b` and the operation `a`: `b` then dies at the copy.
#[derive(Clone, Copy)]
struct Swap {
    /// `b`.
    other: usize,
    block: usize,
    /// The index of the operation in its block.
    at: usize,
    /// The position where the operation reads.
    read: u32,
}

/// The operations of two addresses whose operands may be swapped
/// ([`MachInst::commutes`]) right after the copy of their first operand
/// (`d = a; d = d op b`): when `b` is `a`, the operation reads `d` instead
/// (`d = a; d = d op d`), so that `a` may die at the copy; when `a` lives on
/// and `b` dies there, the swap the allocator may make, by `d`. The values
/// live at the start and at the end of each block stay the same.
fn commute<I: MachInst>(code: &mut VCode<I>, block_start: &[u32], live_out: &[Vec<u64>]) -> Vec<Option<Swap>> {
    let bit = |live: &[u64], r: Reg| live[r.vindex() / 64] & (1 << (r.vindex() % 64)) != 0;
    let classes = &code.classes;
    let mut swaps: Vec<Option<Swap>> = vec![None; classes.len()];
    // Registers written by more than one such copy get none.
    let mut twice = vec![false; classes.len()];
    for (bi, b) in code.blocks.iter_mut().enumerate() {
        // The values live after the instruction at hand, from the end.
        let mut live = live_out[bi].clone();
        for i in (0..b.insts.len()).rev() {
            if i > 0
                && b.insts[i].commutes()
                && let Some((d, a)) = b.insts[i - 1].as_move()
                && d.is_virt()
                && a.is_virt()
                && d != a
            {
                let (mut dst, mut src, mut other) = (vec![], vec![], false);
                b.insts[i].clone().regs(&mut |r, acc| match acc {
                    Access::UseDef => dst.push(*r),
                    Access::Use => src.push(*r),
                    Access::Def => other = true,
                });
                if let ([t], [s], false) = (&dst[..], &src[..], other)
                    && *t == d
                    && s.is_virt()
                    && *s != d
                    && classes[s.vindex()].bank() == classes[a.vindex()].bank()
                {
                    if *s == a {
                        b.insts[i].regs(&mut |r, acc| {
                            if acc == Access::Use && *r == a {
                                *r = d
                            }
                        });
                    } else if bit(&live, a) && !bit(&live, *s) {
                        let read = 2 * (block_start[bi] + i as u32);
                        let v = d.vindex();
                        twice[v] |= swaps[v].is_some();
                        swaps[v] = Some(Swap { other: s.vindex(), block: bi, at: i, read });
                    }
                }
            }
            let (mut uses, mut defs) = (vec![], vec![]);
            b.insts[i].regs(&mut |r, acc| {
                if r.is_virt() {
                    if acc != Access::Use {
                        defs.push(r.vindex());
                    }
                    if acc != Access::Def {
                        uses.push(r.vindex());
                    }
                }
            });
            for v in defs {
                live[v / 64] &= !(1 << (v % 64));
            }
            for v in uses {
                live[v / 64] |= 1 << (v % 64);
            }
        }
    }
    for (s, t) in swaps.iter_mut().zip(twice) {
        if t {
            *s = None;
        }
    }
    swaps
}

/// The ranges of `b` of a [`Swap`] once made: it dies at the copy, two
/// positions before the operation it no longer reads.
fn cut(ranges: &[(u32, u32)], read: u32) -> Vec<(u32, u32)> {
    ranges.iter().map(|&(s, e)| if e == read { (s, read - 2) } else { (s, e) }).collect()
}

/// Whether two lists of ranges (in order, each inclusive) have a position
/// in common.
fn meets(a: &[(u32, u32)], b: &[(u32, u32)]) -> bool {
    let (Some(first), Some(last)) = (b.first(), b.last()) else { return false };
    let mut i = a.partition_point(|r| r.1 < first.0);
    let mut j = 0;
    while i < a.len() && j < b.len() && a[i].0 <= last.1 {
        if a[i].1 < b[j].0 {
            i += 1;
        } else if b[j].1 < a[i].0 {
            j += 1;
        } else {
            return true;
        }
    }
    false
}

/// Ranges of positions, in order, inclusive (see [`Homes::ranges`]).
type Ranges = Vec<(u32, u32)>;

/// The positions of two lists of ranges (in order, each inclusive), as one
/// list in order.
fn merged(a: &[(u32, u32)], b: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let (mut a, mut b) = (a.iter().copied().peekable(), b.iter().copied().peekable());
    joined(std::iter::from_fn(|| match (a.peek(), b.peek()) {
        (Some(x), Some(y)) if y < x => b.next(),
        (Some(_), _) => a.next(),
        _ => b.next(),
    }))
}

/// The ranges given by their starts, those that meet or touch as one.
fn joined(all: impl Iterator<Item = (u32, u32)>) -> Vec<(u32, u32)> {
    let mut out: Vec<(u32, u32)> = vec![];
    for r in all {
        match out.last_mut() {
            Some(last) if r.0 <= last.1.saturating_add(1) => last.1 = last.1.max(r.1),
            _ => out.push(r),
        }
    }
    out
}

/// Whether a list of ranges (in order, each inclusive) holds `pos`.
fn holds(ranges: &[(u32, u32)], pos: u32) -> bool {
    let i = ranges.partition_point(|r| r.1 < pos);
    ranges.get(i).is_some_and(|r| r.0 <= pos)
}

/// Where each virtual register is live: its ranges of positions, in order,
/// each inclusive. A register is live from where it is written to where it
/// is last read, through the blocks it is live across; it is not where a
/// value of it is dead before being written again (the variable of a loop,
/// between its last read and the copy that gives it its next value), and
/// another may take its physical register there.
fn live_ranges<I: MachInst>(code: &mut VCode<I>, block_start: &[u32], live_out: &[Vec<u64>]) -> Vec<Vec<(u32, u32)>> {
    let nv = code.classes.len();
    // Built from the end: each list in decreasing order until reversed.
    let mut ranges: Vec<Vec<(u32, u32)>> = vec![vec![]; nv];
    let add = |ranges: &mut Vec<Vec<(u32, u32)>>, v: usize, from: u32, to: u32| {
        let r = &mut ranges[v];
        match r.last_mut() {
            Some(last) if last.0 <= to + 1 => {
                last.0 = last.0.min(from);
                last.1 = last.1.max(to);
            }
            _ => r.push((from, to)),
        }
    };
    let mut live = vec![false; nv];
    for bi in (0..code.blocks.len()).rev() {
        // A value live out of the block is live to the results of its last
        // instruction, not to the reads of the first one of the next block
        // (which may be the last read of a value, whose register it frees).
        let from = block_start[bi] * 2;
        let to = ((block_start[bi] + code.blocks[bi].insts.len() as u32) * 2).saturating_sub(1).max(from);
        live.iter_mut().for_each(|l| *l = false);
        for (w, &bits) in live_out[bi].iter().enumerate() {
            let mut bits = bits;
            while bits != 0 {
                let v = w * 64 + bits.trailing_zeros() as usize;
                bits &= bits - 1;
                add(&mut ranges, v, from, to);
                live[v] = true;
            }
        }
        for (i, inst) in code.blocks[bi].insts.iter_mut().enumerate().rev() {
            let gpos = block_start[bi] + i as u32;
            let (use_pos, def_pos) = (2 * gpos, 2 * gpos + 1);
            let mut uses = vec![];
            let mut defs = vec![];
            inst.regs(&mut |r, a| {
                if r.is_virt() {
                    if a != Access::Use {
                        defs.push(r.vindex());
                    }
                    if a != Access::Def {
                        uses.push(r.vindex());
                    }
                }
            });
            for d in defs {
                if std::mem::replace(&mut live[d], false) {
                    // Live from here on, in this block.
                    let last = ranges[d].last_mut().expect("a live register has a range");
                    last.0 = last.0.max(def_pos);
                } else {
                    add(&mut ranges, d, def_pos, def_pos);
                }
            }
            for u in uses {
                add(&mut ranges, u, from, use_pos);
                live[u] = true;
            }
        }
    }
    for r in ranges.iter_mut() {
        r.reverse();
    }
    ranges
}

/// The number of loops each block is in (see [`loop_heads`]).
#[cfg(test)]
fn loop_depth<I>(blocks: &[VBlock<I>]) -> Vec<u32> {
    loop_heads(blocks).iter().map(|l| l.len() as u32).collect()
}

/// How many times each block runs, about, for each run of the function: a
/// loop turns ten times for each way into it, the ways out of it share what
/// goes in, and a branch goes as often one way as the other, but once in a
/// thousand to what only fails ([`MachInst::fails`]). A loop behind a test
/// then counts less than the code of every turn around it.
fn frequencies<I: MachInst>(blocks: &[VBlock<I>], loops: &[Vec<usize>]) -> Vec<f64> {
    let n = blocks.len();
    // The order in which every block comes after those that go to it, but
    // for the edges back to a header.
    let mut order = vec![];
    let mut seen = vec![false; n];
    if n > 0 {
        let mut stack = vec![(0usize, 0usize)];
        seen[0] = true;
        while let Some(top) = stack.last_mut() {
            let b = top.0;
            if let Some(&s) = blocks[b].succs.get(top.1) {
                top.1 += 1;
                if !std::mem::replace(&mut seen[s], true) {
                    stack.push((s, 0));
                }
            } else {
                order.push(b);
                stack.pop();
            }
        }
        order.reverse();
    }
    let within = |b: usize, of: fn(&I) -> bool| blocks[b].insts.iter().any(of);
    let failed = crate::layout::cold_blocks(
        n,
        |b| blocks[b].succs.clone(),
        |_| false,
        |b| within(b, |i| i.fails() || i.lands()),
    );
    let failed = &failed;
    // The ways of a block the program takes when nothing fails, or all of
    // them where there is no other.
    let hot = |b: usize| {
        let some = blocks[b].succs.iter().any(|&s| !failed[s]);
        blocks[b].succs.iter().copied().filter(move |&s| !some || !failed[s])
    };
    // The ways out of each loop, by its header.
    let mut ways = vec![0u32; n];
    let left = |b: usize, s: usize| loops[b].iter().copied().filter(move |h| !loops[s].contains(h));
    for &b in &order {
        for s in hot(b) {
            left(b, s).for_each(|h| ways[h] += 1);
        }
    }
    let mut into = vec![0f64; n];
    if n > 0 {
        into[0] = 1.0;
    }
    let mut runs = vec![0f64; n];
    // What went into each loop.
    let mut entered = vec![0f64; n];
    for &b in &order {
        entered[b] = into[b];
        let turns = if loops[b].contains(&b) { 10.0 } else { 1.0 };
        runs[b] = (into[b] * turns).clamp(1e-3, 1e6);
        let out = |s: usize| left(b, s).max_by(|&x, &y| loops[y].len().cmp(&loops[x].len()));
        let stay = hot(b).filter(|&s| out(s).is_none()).count();
        let some = hot(b).count() < blocks[b].succs.len();
        for &s in &blocks[b].succs {
            into[s] += match out(s) {
                _ if some && failed[s] => runs[b] * 1e-3,
                Some(h) => entered[h] / f64::from(ways[h]),
                None => runs[b] / stay as f64,
            };
        }
    }
    runs
}

/// The headers of the loops each block is in. A loop is a header and the
/// blocks that reach one of its back edges (found by a depth-first search)
/// without going through the header; the back edges of one header make one
/// loop. A loop may have a second way in, a `switch` that jumps to its
/// middle: only the blocks the search met from the header are of it, not
/// what comes before that other way, up to the start of the function.
fn loop_heads<I>(blocks: &[VBlock<I>]) -> Vec<Vec<usize>> {
    let n = blocks.len();
    let mut preds: Vec<Vec<usize>> = vec![vec![]; n];
    for (b, block) in blocks.iter().enumerate() {
        for &s in &block.succs {
            preds[s].push(b);
        }
    }
    // Depth-first search: an edge to a block still on the stack goes back.
    let mut latches: Vec<Vec<usize>> = vec![vec![]; n];
    let mut state = vec![0u8; n]; // 0: unseen, 1: on the stack, 2: done
    // When the search met each block, and how many it had met when it was
    // done with it: those between the two were met from it.
    let mut met = vec![(0u32, 0u32); n];
    let mut count = 1;
    if n > 0 {
        let mut stack = vec![(0usize, 0usize)];
        state[0] = 1;
        while let Some(top) = stack.last_mut() {
            let b = top.0;
            if let Some(&s) = blocks[b].succs.get(top.1) {
                top.1 += 1;
                match state[s] {
                    0 => {
                        state[s] = 1;
                        met[s].0 = count;
                        count += 1;
                        stack.push((s, 0));
                    }
                    1 => latches[s].push(b),
                    _ => {}
                }
            } else {
                state[b] = 2;
                met[b].1 = count;
                stack.pop();
            }
        }
    }
    let mut heads: Vec<Vec<usize>> = vec![vec![]; n];
    let mut in_loop = vec![usize::MAX; n];
    for (h, ls) in latches.iter().enumerate() {
        if ls.is_empty() {
            continue;
        }
        in_loop[h] = h;
        heads[h].push(h);
        let mut work: Vec<usize> = ls.clone();
        while let Some(b) = work.pop() {
            if in_loop[b] == h {
                continue;
            }
            in_loop[b] = h;
            heads[b].push(h);
            let from_head = |&p: &usize| state[p] != 0 && (met[h].0..met[h].1).contains(&met[p].0);
            work.extend(preds[b].iter().copied().filter(from_head));
        }
    }
    heads
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// A toy machine: `Op(dst, a, b)` with 4 registers, 2 of them scratch.
    #[derive(Clone, Debug, PartialEq)]
    enum T {
        Op(Reg, Reg, Reg),
        /// `Op3(dst, a, b, c)`: three values read, as a store with an index.
        Op3(Reg, Reg, Reg, Reg),
        Def(Reg),
        Use(Reg),
        Mov(Reg, Reg),
        /// `Add(dst, src)`: `dst += src`, of two addresses.
        Add(Reg, Reg),
        Call,
        /// One that reads its argument in a register.
        CallWith(Reg),
        Spill(u8, u32),
        Reload(u8, u32),
        /// A constant: computed again where it is read.
        Const(Reg, u64),
        /// A constant written to a spill slot: `SpillConst(slot, k)`.
        SpillConst(u32, u64),
        /// A constant of two instructions (`movz`, `movk`): computed again
        /// where it is read, but not where it is copied.
        Wide(Reg, u64),
        /// A jump to the address in a register, which it reads, or changes
        /// too.
        Leave(Reg, bool),
        /// `AddSlot(dst, slot)`: `dst += [slot]`; `SlotAdd(slot, src)`:
        /// `[slot] += src`.
        AddSlot(Reg, u32),
        SlotAdd(u32, Reg),
        /// The start of a landing block: the unwinder wrote registers 2
        /// and 3 on the way to it.
        Landing,
    }

    impl MachInst for T {
        fn regs(&mut self, f: &mut dyn FnMut(&mut Reg, Access)) {
            match self {
                T::Op(d, a, b) => {
                    f(a, Access::Use);
                    f(b, Access::Use);
                    f(d, Access::Def)
                }
                T::Op3(d, a, b, c) => {
                    f(a, Access::Use);
                    f(b, Access::Use);
                    f(c, Access::Use);
                    f(d, Access::Def)
                }
                T::Def(d) | T::Const(d, _) | T::Wide(d, _) => f(d, Access::Def),
                T::Use(u) | T::CallWith(u) => f(u, Access::Use),
                T::Leave(u, changed) => f(u, if *changed { Access::UseDef } else { Access::Use }),
                T::Mov(d, s) => {
                    f(s, Access::Use);
                    f(d, Access::Def)
                }
                T::Add(d, s) => {
                    f(s, Access::Use);
                    f(d, Access::UseDef)
                }
                T::AddSlot(d, _) => f(d, Access::UseDef),
                T::SlotAdd(_, s) => f(s, Access::Use),
                T::Landing => {
                    f(&mut Reg::phys(2), Access::Def);
                    f(&mut Reg::phys(3), Access::Def)
                }
                _ => {}
            }
        }
        fn leaves(&self) -> bool {
            matches!(self, T::Leave(..))
        }
        fn commutes(&self) -> bool {
            matches!(self, T::Add(..))
        }
        fn as_move(&self) -> Option<(Reg, Reg)> {
            match self {
                T::Mov(d, s) => Some((*d, *s)),
                _ => None,
            }
        }
        fn clobbers(&self) -> u128 {
            if self.calls() { 0b0011 } else { 0 }
        }
        fn lands(&self) -> bool {
            matches!(self, T::Landing)
        }
        fn calls(&self) -> bool {
            matches!(self, T::Call | T::CallWith(_))
        }
        fn remat(&self) -> Option<T> {
            matches!(self, T::Const(..) | T::Wide(..)).then(|| self.clone())
        }
        fn remat_single(&self) -> bool {
            matches!(self, T::Const(..))
        }
    }

    struct Toy;
    impl RegInfo for Toy {
        type Inst = T;
        fn allocatable(&self, _: Class) -> &[u8] {
            &[0, 1, 2, 3]
        }
        fn scratch(&self, _: Class) -> [u8; 2] {
            [8, 9]
        }
        fn spill(&self, reg: u8, _: Class, slot: u32) -> T {
            T::Spill(reg, slot)
        }
        fn reload(&self, reg: u8, _: Class, slot: u32) -> T {
            T::Reload(reg, slot)
        }
    }

    /// The toy machine whose webs share their slots.
    struct Shared;
    impl RegInfo for Shared {
        type Inst = T;
        fn allocatable(&self, _: Class) -> &[u8] {
            &[0, 1, 2]
        }
        fn scratch(&self, _: Class) -> [u8; 2] {
            [8, 9]
        }
        fn spill(&self, reg: u8, _: Class, slot: u32) -> T {
            T::Spill(reg, slot)
        }
        fn reload(&self, reg: u8, _: Class, slot: u32) -> T {
            T::Reload(reg, slot)
        }
        fn share_web_slots(&self) -> bool {
            true
        }
        fn slot_move(&self, inst: &T) -> Option<SlotMove> {
            let (spill, reg, slot) = match *inst {
                T::Spill(r, k) => (true, r, k),
                T::Reload(r, k) => (false, r, k),
                _ => return None,
            };
            Some(SlotMove { spill, reg, class: Class::Int, slot })
        }
    }

    /// The toy machine of [`Shared`] whose additions read and write spill
    /// slots, which reads values in memory into its other registers where
    /// they are free, and which keeps two of them for its caller.
    struct InSlots;
    impl RegInfo for InSlots {
        type Inst = T;
        fn allocatable(&self, _: Class) -> &[u8] {
            &[0, 1, 2, 3]
        }
        fn scratch(&self, _: Class) -> [u8; 2] {
            [8, 9]
        }
        fn spill(&self, reg: u8, _: Class, slot: u32) -> T {
            T::Spill(reg, slot)
        }
        fn reload(&self, reg: u8, _: Class, slot: u32) -> T {
            T::Reload(reg, slot)
        }
        fn share_web_slots(&self) -> bool {
            true
        }
        fn reload_regs(&self, _: Class) -> &[u8] {
            &[0, 1, 2, 3]
        }
        fn kept(&self) -> u128 {
            0b1100
        }
        fn slot_move(&self, inst: &T) -> Option<SlotMove> {
            Shared.slot_move(inst)
        }
        fn in_slot(&self, inst: &T, reg: Reg, slot: u32) -> Option<T> {
            match *inst {
                T::Add(d, s) if s == reg && d != reg => Some(T::AddSlot(d, slot)),
                T::Add(d, s) if d == reg && s != reg => Some(T::SlotAdd(slot, s)),
                _ => None,
            }
        }
        fn slot_named(&self, inst: &T) -> bool {
            matches!(inst, T::Spill(..) | T::Reload(..) | T::AddSlot(..) | T::SlotAdd(..))
        }
        fn slot_changed(&self, inst: &T) -> Option<u32> {
            match *inst {
                T::SlotAdd(k, _) => Some(k),
                _ => None,
            }
        }
    }

    /// The toy machine with a single scratch register.
    struct OneScratch;
    impl RegInfo for OneScratch {
        type Inst = T;
        fn allocatable(&self, _: Class) -> &[u8] {
            &[0, 1, 2, 3]
        }
        fn scratch(&self, _: Class) -> [u8; 2] {
            [8, 8]
        }
        fn spill(&self, reg: u8, _: Class, slot: u32) -> T {
            T::Spill(reg, slot)
        }
        fn reload(&self, reg: u8, _: Class, slot: u32) -> T {
            T::Reload(reg, slot)
        }
    }

    /// The toy machine that gives its scratch registers too where every
    /// value then has one.
    struct Lends;
    impl RegInfo for Lends {
        type Inst = T;
        fn allocatable(&self, _: Class) -> &[u8] {
            &[0, 1, 2, 3]
        }
        fn scratch(&self, _: Class) -> [u8; 2] {
            [8, 9]
        }
        fn lends(&self) -> bool {
            true
        }
        fn spill(&self, reg: u8, _: Class, slot: u32) -> T {
            T::Spill(reg, slot)
        }
        fn reload(&self, reg: u8, _: Class, slot: u32) -> T {
            T::Reload(reg, slot)
        }
    }

    fn code(insts: Vec<T>, nv: u32) -> VCode<T> {
        VCode {
            blocks: vec![VBlock { insts, succs: vec![], marks: vec![] }],
            classes: vec![Class::Int; nv as usize],
            early: vec![],
        }
    }

    fn blocks(succs: &[&[usize]]) -> Vec<VBlock<T>> {
        succs.iter().map(|s| VBlock { insts: vec![], succs: s.to_vec(), marks: vec![] }).collect()
    }

    /// A `switch` before a loop that also jumps to the middle of it: the
    /// loop is its own blocks, not those before; and they run more often.
    #[test]
    fn a_loop_with_two_ways_in_ends_at_its_header() {
        // 0 goes to 1 and to 3; 2, 3 and 4 turn, 5 follows.
        let b = blocks(&[&[1, 3], &[2], &[3], &[4], &[2, 5], &[]]);
        let heads = loop_heads(&b);
        assert_eq!(heads, [vec![], vec![], vec![2], vec![2], vec![2], vec![]] as [Vec<usize>; 6]);
        let runs = frequencies(&b, &heads);
        assert!(runs[2] > runs[0] && runs[4] > runs[0], "{runs:?}");
        assert!(runs.iter().all(|&r| r >= 0.4), "{runs:?}");
    }

    #[test]
    fn loop_depth_counts_each_loop_once() {
        // 0 -> 1 (outer header) -> 2 (inner header) <-> 3; 2 -> 4 -> 1 and
        // 1 -> 5 -> 1: three back edges, two loops; 6 is after them.
        let b = blocks(&[&[1], &[2, 6], &[3, 4], &[2], &[1, 5], &[1], &[]]);
        assert_eq!(loop_depth(&b), vec![0, 1, 2, 2, 1, 1, 0]);
    }

    #[test]
    #[should_panic(expected = "the virtual register 1 is read before anything is written in it")]
    fn a_register_nothing_wrote_is_refused() {
        let v = Reg::virt;
        allocate(&Toy, &mut code(vec![T::Def(v(0)), T::Add(v(0), v(1))], 2));
    }

    #[test]
    fn values_live_across_a_call_avoid_clobbered_registers() {
        let v = Reg::virt;
        let mut c = code(vec![T::Def(v(0)), T::Call, T::Use(v(0))], 1);
        let a = allocate(&Toy, &mut c);
        assert_eq!(a.spilled, 0);
        let T::Def(r) = c.blocks[0].insts[0] else { panic!() };
        assert!(r.num() >= 2, "{r:?} is clobbered by the call");
    }

    #[test]
    fn spills_when_registers_run_out() {
        let v = Reg::virt;
        let mut insts: Vec<T> = (0..6).map(|i| T::Def(v(i))).collect();
        insts.extend((0..6).map(|i| T::Use(v(i))));
        let mut c = code(insts, 6);
        let a = allocate(&Toy, &mut c);
        assert_eq!(a.spilled, 2);
        assert!(c.blocks[0].insts.iter().filter(|i| matches!(i, T::Spill(..))).count() == 2);
        // At every point, the registers given hold distinct live values.
    }

    /// Six values, the last block ends with a jump through the one of them
    /// that is in memory.
    fn jump_through_memory(changed: bool) -> VCode<T> {
        let v = Reg::virt;
        let mut insts: Vec<T> = (0..6).map(|i| T::Def(v(i))).collect();
        insts.extend((1..6).flat_map(|i| [T::Use(v(i)), T::Use(v(i))]));
        insts.push(T::Leave(v(0), changed));
        code(insts, 6)
    }

    #[test]
    fn nothing_is_written_after_a_jump() {
        let mut c = jump_through_memory(false);
        assert_eq!(allocate(&Toy, &mut c).spilled, 2);
        let insts = &c.blocks[0].insts;
        assert!(matches!(insts[insts.len() - 2..], [T::Reload(r, _), T::Leave(u, _)] if u == Reg::phys(r)), "{c:?}");
    }

    #[test]
    #[should_panic(expected = "needs an instruction after it")]
    fn a_jump_that_changes_a_value_in_memory_is_refused() {
        allocate(&Toy, &mut jump_through_memory(true));
    }

    #[test]
    fn moves_are_coalesced() {
        let v = Reg::virt;
        let mut c = code(vec![T::Def(v(0)), T::Mov(v(1), v(0)), T::Use(v(1))], 2);
        allocate(&Toy, &mut c);
        // The copy of a register to itself is gone.
        let [T::Def(d), T::Use(u)] = c.blocks[0].insts[..] else { panic!("{:?}", c.blocks[0].insts) };
        assert_eq!(d, u);
    }

    #[test]
    fn the_copy_before_a_commutative_operation_reads_the_operand_that_dies() {
        let v = Reg::virt;
        // v0 lives on, v1 dies at the addition: v2 = v1 + v0 instead of
        // v2 = v0 + v1, in the register of v1, without a copy.
        let insts =
            vec![T::Def(v(0)), T::Def(v(1)), T::Mov(v(2), v(0)), T::Add(v(2), v(1)), T::Use(v(2)), T::Use(v(0))];
        let mut c = code(insts, 3);
        let want = run(&c, &[0], true);
        allocate(&Toy, &mut c);
        assert_eq!(run(&c, &[0], false), want);
        let [T::Def(a), T::Def(b), T::Add(d, s), T::Use(_), T::Use(_)] = c.blocks[0].insts[..] else {
            panic!("{:?}", c.blocks[0].insts)
        };
        assert_eq!((d, s), (b, a));
        // Both live on: the copy stays.
        let insts =
            vec![T::Def(v(0)), T::Def(v(1)), T::Mov(v(2), v(0)), T::Add(v(2), v(1)), T::Use(v(1)), T::Use(v(0))];
        let mut c = code(insts, 3);
        allocate(&Toy, &mut c);
        assert!(c.blocks[0].insts.iter().any(|i| matches!(i, T::Mov(..))), "{:?}", c.blocks[0].insts);
    }

    #[test]
    fn a_value_added_to_itself_dies_at_its_copy() {
        let v = Reg::virt;
        let mut c = code(vec![T::Def(v(0)), T::Mov(v(1), v(0)), T::Add(v(1), v(0)), T::Use(v(1))], 2);
        let want = run(&c, &[0], true);
        allocate(&Toy, &mut c);
        assert_eq!(run(&c, &[0], false), want);
        let [T::Def(a), T::Add(d, s), T::Use(_)] = c.blocks[0].insts[..] else { panic!("{:?}", c.blocks[0].insts) };
        assert_eq!((d, s), (a, a));
    }

    #[test]
    fn copies_from_and_to_memory_are_reloads_and_spills() {
        let v = Reg::virt;
        let p = Reg::phys;
        // Six values live at once in four registers: two go to memory, and
        // the copies that read them into r0 and r1 are reloads.
        let mut insts: Vec<T> = (0..6).map(|i| T::Def(v(i))).collect();
        insts.extend((0..6).map(|i| T::Use(v(i))));
        insts.extend([T::Mov(p(0), v(0)), T::Mov(p(1), v(1)), T::Call]);
        let mut c = code(insts, 6);
        let a = allocate(&Toy, &mut c);
        assert_eq!(a.spilled, 2);
        // After the last read, only what gives r0 and r1 their values: a copy
        // of a register to itself is not written.
        let insts = &c.blocks[0].insts;
        let read = insts.iter().rposition(|i| matches!(i, T::Use(_))).expect("read");
        for inst in &insts[read + 1..insts.len() - 1] {
            match inst {
                T::Reload(r, _) => assert!(*r < 2, "{c:?}"),
                T::Mov(d, _) => assert!(d.num() < 2, "{c:?}"),
                other => panic!("{other:?}"),
            }
        }
        assert!(c.blocks[0].insts.iter().all(|i| !matches!(i, T::Mov(d, s) if d == s)));
        // No copy reads a scratch register: the values in memory are reloaded
        // where the copies put them.
        assert!(c.blocks[0].insts.iter().all(|i| !matches!(i, T::Mov(_, s) if *s == p(8) || *s == p(9))));
    }

    /// A loop of one block whose phi is `v0`, given its next value `v1` at
    /// instruction 1 of block 1, before the branch: `end` ends that block,
    /// `exit` is what follows the loop.
    fn early(end: Vec<T>, exit: Vec<T>) -> VCode<T> {
        let v = Reg::virt;
        let mut b = blocks(&[&[1], &[1, 2], &[3], &[]]);
        b[0].insts = vec![T::Def(v(0)), T::Def(v(2))];
        b[1].insts = vec![T::Op(v(1), v(0), v(2)), T::Mov(v(0), v(1))];
        b[1].insts.extend(end);
        // Read in a block further than the first after the loop.
        b[3].insts = exit;
        let phis = vec![(ryvex_ir::Value(7), v(0))];
        let early = vec![EarlyCopies { function: "f".into(), block: 1, exit: 2, phis }];
        VCode { blocks: b, classes: vec![Class::Int; 3], early }
    }

    #[test]
    fn a_phi_copied_early_is_read_by_its_loop_alone() {
        let v = Reg::virt;
        let mut c = early(vec![T::Use(v(1))], vec![T::Use(v(1))]);
        assert_eq!(allocate(&Toy, &mut c).spilled, 0);
        // Written again before it is read, after the loop.
        let mut c = early(vec![], vec![T::Def(v(0)), T::Use(v(0))]);
        allocate(&Toy, &mut c);
    }

    #[test]
    #[should_panic(expected = "f: v7 is read after the copies of its loop")]
    fn a_phi_copied_early_is_not_read_after_the_loop() {
        allocate(&Toy, &mut early(vec![], vec![T::Use(Reg::virt(0))]));
    }

    #[test]
    #[should_panic(expected = "f: v7 is read after the copies of its loop")]
    fn a_phi_copied_early_is_not_read_by_the_branch() {
        allocate(&Toy, &mut early(vec![T::Use(Reg::virt(0))], vec![]));
    }

    #[test]
    fn a_loop_variable_shares_a_register_with_its_next_value() {
        let v = Reg::virt;
        // 0: v0 = ..; v2 = ..   1: v1 = v0 op v2; v0 = v1; -> 1 or 2   2: use v0.
        // v0 is dead between its read and the copy back, where v1 lives.
        let mut c = VCode {
            blocks: vec![
                VBlock { insts: vec![T::Def(v(0)), T::Def(v(2))], succs: vec![1], marks: vec![] },
                VBlock { insts: vec![T::Op(v(1), v(0), v(2)), T::Mov(v(0), v(1))], succs: vec![1, 2], marks: vec![] },
                VBlock { insts: vec![T::Use(v(0))], succs: vec![], marks: vec![] },
            ],
            classes: vec![Class::Int; 3],
            early: vec![],
        };
        let a = allocate(&Toy, &mut c);
        assert_eq!(a.spilled, 0);
        let [T::Op(d, x, y)] = c.blocks[1].insts[..] else { panic!("{:?}", c.blocks[1].insts) };
        assert_eq!(d, x);
        assert_ne!(x, y);
    }

    /// Allocates in one way, whether [`allocate`] keeps it or not.
    fn one_way<R: RegInfo<Inst = T>>(info: &R, c: &mut VCode<T>, way: Way) -> (Allocation, Cost) {
        let remat = constants(c);
        let parts = cut_at_calls(c);
        let flow = Flow::of(c);
        let out = allocate_by(info, c, &remat, &flow, &parts, way);
        join_parts(c, &parts);
        out
    }

    /// A block is cut before what puts the arguments of a call in their
    /// registers and after what takes its result from one, and put back
    /// together.
    #[test]
    fn blocks_are_cut_around_their_calls() {
        let (v, p) = (Reg::virt, Reg::phys);
        let origin = |n| crate::srcmap::Origin::Block(ryvex_ir::Block(n));
        let mut b = blocks(&[&[1], &[1, 2], &[]]);
        b[0].insts = vec![T::Mov(v(0), p(0)), T::Def(v(1))];
        b[1].insts = vec![
            T::Def(v(2)),
            T::Mov(p(0), v(2)),
            T::Use(v(0)),
            T::CallWith(p(0)),
            T::Mov(v(3), p(0)),
            T::Use(v(3)),
            T::Use(v(1)),
            T::Leave(v(1), false),
        ];
        b[1].marks = vec![(0, origin(1)), (4, origin(2)), (5, origin(3)), (8, origin(4))];
        b[2].insts = vec![T::Call, T::Call, T::Use(v(0))];
        let mut c = VCode { blocks: b, classes: vec![Class::Int; 4], early: vec![] };
        let before = format!("{c:?}");
        let parts = cut_at_calls(&mut c);
        assert_eq!(parts, [0, 1, 1, 1, 2, 2, 2]);
        let of = |f: &dyn Fn(&VBlock<T>) -> usize| c.blocks.iter().map(f).collect::<Vec<_>>();
        assert_eq!(of(&|b| b.insts.len()), [2, 1, 4, 3, 1, 1, 1]);
        assert_eq!(of(&|b| b.marks.len()), [0, 1, 1, 2, 0, 0, 0]);
        assert_eq!(c.blocks.iter().map(|b| &b.succs[..]).collect::<Vec<_>>(), {
            let to: [&[usize]; 7] = [&[1], &[2], &[3], &[1, 4], &[5], &[6], &[]];
            to
        });
        assert_eq!(join_parts(&mut c, &parts), [0, 0, 1, 5, 0, 1, 2]);
        assert_eq!(format!("{c:?}"), before);
    }

    /// A block that jumps in its middle too (the cases of a switch, compared
    /// one after the other) is not cut after its first jump: the part before
    /// would not say where it goes.
    #[test]
    fn no_block_is_cut_after_a_jump() {
        let (v, p) = (Reg::virt, Reg::phys);
        let mut b = blocks(&[&[1, 2], &[], &[]]);
        // (The register is held until the jump.)
        b[0].insts = vec![
            T::Def(p(2)),
            T::Call,
            T::Leave(p(2), false),
            T::Def(v(0)),
            T::Call,
            T::Use(v(0)),
            T::Leave(v(0), false),
        ];
        let mut c = VCode { blocks: b, classes: vec![Class::Int], early: vec![] };
        assert_eq!(cut_at_calls(&mut c), [0, 1, 2]);
        c.blocks[0].insts[0] = T::Def(v(0));
        c.blocks[0].insts[2] = T::Leave(v(0), false);
        let parts = cut_at_calls(&mut c);
        assert_eq!(parts, [0, 0, 1, 2]);
        assert_eq!(c.blocks[1].insts.len(), 6);
        assert_eq!(c.blocks[1].succs, [2, 3]);
    }

    /// The unwinder goes to a landing block from the last call, before what
    /// comes after it: the part of that call says so too.
    #[test]
    fn a_landing_block_follows_the_last_call() {
        let v = Reg::virt;
        let mut b = blocks(&[&[1, 2], &[], &[]]);
        b[0].insts = vec![T::Def(v(0)), T::Call, T::Def(v(1)), T::Call, T::Use(v(0)), T::Use(v(1))];
        b[1].insts = vec![T::Use(v(0))];
        b[2].insts = vec![T::Landing, T::Use(v(0))];
        let mut c = VCode { blocks: b, classes: vec![Class::Int; 2], early: vec![] };
        assert_eq!(cut_at_calls(&mut c), [0, 0, 0, 0, 0, 1, 2]);
        let succs: Vec<&[usize]> = c.blocks.iter().map(|b| &b.succs[..]).collect();
        let want: [&[usize]; 7] = [&[1], &[2], &[3], &[4, 6], &[5, 6], &[], &[]];
        assert_eq!(succs, want);
    }

    /// Values read several times between two calls, more than the registers
    /// these keep: each is read from memory once there.
    #[test]
    fn a_value_in_memory_has_a_register_between_two_calls() {
        let v = Reg::virt;
        let mut insts: Vec<T> = (0..3).map(|i| T::Def(v(i))).collect();
        for _ in 0..3 {
            insts.push(T::Call);
            insts.extend((0..3).flat_map(|i| [T::Use(v(i)), T::Use(v(i)), T::Use(v(i))]));
        }
        let mut c = code(insts, 3);
        let want = run(&c, &[0], true);
        let a = allocate(&Toy, &mut c);
        assert_eq!(a.spilled, 1);
        assert_eq!(run(&c, &[0], false), want);
        assert_eq!(c.blocks.len(), 1);
        assert_eq!(c.blocks[0].insts.iter().filter(|i| matches!(i, T::Reload(..))).count(), 3, "{c:?}");
    }

    /// Runs code on a path through its blocks and gives the values each
    /// `Use` reads: virtual registers (in `vregs`) never lose their values,
    /// physical ones lose them at calls.
    fn run(c: &VCode<T>, path: &[usize], vregs: bool) -> Vec<u64> {
        let mut regs: HashMap<(bool, u32), u64> = HashMap::new();
        let mut slots: HashMap<u32, u64> = HashMap::new();
        let key = |r: Reg| if r.is_virt() { (true, r.vindex() as u32) } else { (false, r.num() as u32) };
        let mut seen = vec![];
        let mut fresh = 1u64;
        for (at, &b) in path.iter().enumerate() {
            // One that leaves from several places does from the first of them
            // at times.
            let places = c.blocks[b].insts.iter().filter(|i| matches!(i, T::Leave(..))).count();
            let early = places > 1 && at % 2 == 1;
            if c.blocks[b].insts.contains(&T::Landing) {
                regs.extend([((false, 2), 1002), ((false, 3), 1003)]);
            }
            for inst in &c.blocks[b].insts {
                let get = |regs: &HashMap<(bool, u32), u64>, r: Reg| *regs.get(&key(r)).unwrap_or(&0);
                match *inst {
                    T::Def(d) => {
                        regs.insert(key(d), fresh);
                        fresh += 1;
                    }
                    T::Const(d, k) | T::Wide(d, k) => {
                        regs.insert(key(d), k);
                    }
                    T::Op(d, x, y) => {
                        let r = get(&regs, x).wrapping_mul(31).wrapping_add(get(&regs, y)).rotate_left(7);
                        regs.insert(key(d), r);
                    }
                    T::Op3(d, x, y, z) => {
                        let r = (get(&regs, x).wrapping_mul(31).wrapping_add(get(&regs, y)).rotate_left(7))
                            ^ get(&regs, z).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                        regs.insert(key(d), r);
                    }
                    T::Use(u) | T::Leave(u, _) => seen.push(get(&regs, u)),
                    T::Mov(d, s) => {
                        let x = get(&regs, s);
                        regs.insert(key(d), x);
                    }
                    T::Add(d, s) => {
                        let x = get(&regs, d).wrapping_add(get(&regs, s));
                        regs.insert(key(d), x);
                    }
                    T::Call | T::CallWith(_) if !vregs => {
                        regs.insert((false, 0), u64::MAX);
                        regs.insert((false, 1), u64::MAX);
                    }
                    T::Call | T::CallWith(_) | T::Landing => {}
                    T::Spill(r, k) => {
                        let x = get(&regs, Reg::phys(r));
                        slots.insert(k, x);
                    }
                    T::Reload(r, k) => {
                        regs.insert((false, r as u32), *slots.get(&k).unwrap_or(&0));
                    }
                    T::SpillConst(k, x) => {
                        slots.insert(k, x);
                    }
                    T::AddSlot(d, k) => {
                        let x = get(&regs, d).wrapping_add(*slots.get(&k).unwrap_or(&0));
                        regs.insert(key(d), x);
                    }
                    T::SlotAdd(k, s) => {
                        let x = slots.get(&k).unwrap_or(&0).wrapping_add(get(&regs, s));
                        slots.insert(k, x);
                    }
                }
                if early && matches!(inst, T::Leave(..)) {
                    break;
                }
            }
        }
        seen
    }

    #[test]
    fn a_third_value_in_memory_borrows_a_register() {
        // Four registers hold four values read many times; the three values
        // that the instruction reads are constants, computed again in
        // registers: two in the scratch ones, the third in a register that
        // the instruction does not name, kept in a slot around it.
        let v = Reg::virt;
        let mut insts: Vec<T> = (0..4).map(|i| T::Def(v(i))).collect();
        insts.extend((4..7).map(|i| T::Const(v(i), 100 + i as u64)));
        for _ in 0..4 {
            insts.extend((0..4).map(|i| T::Use(v(i))));
        }
        insts.push(T::Op3(v(7), v(4), v(5), v(6)));
        insts.extend((0..4).chain([7]).map(|i| T::Use(v(i))));
        let mut c = code(insts, 8);
        let want = run(&c, &[0], true);
        let before = c.clone();
        let mut weighed = c.clone();
        one_way(&Toy, &mut weighed, Way::Weight);
        assert_eq!(run(&weighed, &[0], false), want, "{weighed:?}");
        let (a, _) = one_way(&Toy, &mut c, Way::Scan);
        assert_eq!(run(&c, &[0], false), want, "{before:?}\n{c:?}");
        let at = c.blocks[0].insts.iter().position(|i| matches!(i, T::Op3(..))).expect("kept");
        let T::Op3(d, x, y, z) = c.blocks[0].insts[at] else { unreachable!() };
        let mut read = [x.num(), y.num(), z.num()];
        read.sort();
        assert_eq!(read[1..], [8, 9], "{c:?}");
        assert!(read[0] < 4 && read[0] != d.num(), "{c:?}");
        assert_eq!(c.blocks[0].insts[at + 1], T::Reload(read[0], a.spill_slots - 1), "{c:?}");
    }

    /// With a single scratch register, the second value in memory an
    /// instruction reads borrows a register it does not name.
    #[test]
    fn a_second_value_in_memory_borrows_a_register_with_one_scratch() {
        let v = Reg::virt;
        let mut insts: Vec<T> = (0..4).map(|i| T::Def(v(i))).collect();
        insts.extend((4..6).map(|i| T::Const(v(i), 100 + i as u64)));
        for _ in 0..4 {
            insts.extend((0..4).map(|i| T::Use(v(i))));
        }
        insts.push(T::Op(v(6), v(4), v(5)));
        insts.extend((0..4).chain([6]).map(|i| T::Use(v(i))));
        let mut c = code(insts, 7);
        let want = run(&c, &[0], true);
        let mut weighed = c.clone();
        one_way(&OneScratch, &mut weighed, Way::Weight);
        assert_eq!(run(&weighed, &[0], false), want, "{weighed:?}");
        one_way(&OneScratch, &mut c, Way::Scan);
        assert_eq!(run(&c, &[0], false), want, "{c:?}");
        let at = c.blocks[0].insts.iter().position(|i| matches!(i, T::Op(..))).expect("kept");
        let T::Op(_, x, y) = c.blocks[0].insts[at] else { unreachable!() };
        let mut read = [x.num(), y.num()];
        read.sort();
        assert!(read[0] < 4 && read[1] == 8, "{c:?}");
        assert!(matches!(c.blocks[0].insts[at + 1], T::Reload(r, _) if r == read[0]), "{c:?}");
    }

    #[test]
    fn random_code_keeps_its_values() {
        random_code(&Toy, 1000, 9, 6);
    }

    /// Many values in many blocks: most are in memory, with a register in
    /// some of the blocks.
    #[test]
    fn random_code_of_many_blocks_keeps_its_values() {
        random_code(&Toy, 3000, 16, 16);
        random_code(&OneScratch, 1000, 16, 16);
    }

    /// The values of the webs in memory share their slots.
    #[test]
    fn random_code_keeps_its_values_in_shared_slots() {
        random_code(&Shared, 3000, 9, 6);
        random_code(&Shared, 5000, 16, 16);
    }

    /// The same with operations on the slots.
    #[test]
    fn random_code_keeps_its_values_with_operations_on_slots() {
        random_code(&InSlots, 3000, 9, 6);
        random_code(&InSlots, 5000, 16, 16);
    }

    /// A loop that a `switch` jumps into the middle of: a value in memory
    /// borrows a register there too, written on each way in.
    #[test]
    fn a_loop_of_two_ways_in_borrows_a_register() {
        let v = Reg::virt;
        let block = |insts: Vec<T>, succs: &[usize]| VBlock { insts, succs: succs.to_vec(), marks: vec![] };
        // Four values that much reads after the loop, and one of the loop.
        let after = || (0..400u32).map(|i| T::Use(v(i % 4)));
        let mut c = VCode {
            blocks: vec![
                block((0..5).map(|i| T::Def(v(i))).collect(), &[1, 2]),
                block(vec![T::Use(v(4))], &[3]),
                block(vec![T::Use(v(0))], &[4]),
                block(vec![T::Op(v(4), v(4), v(4))], &[4]),
                block(vec![T::Op(v(4), v(4), v(4))], &[3, 5]),
                block(after().chain([T::Use(v(4))]).collect(), &[]),
            ],
            classes: vec![Class::Int; 5],
            early: vec![],
        };
        let paths: [&[usize]; 2] = [&[0, 1, 3, 4, 3, 4, 5], &[0, 2, 4, 3, 4, 5]];
        let want = paths.map(|p| run(&c, p, true));
        allocate(&Shared, &mut c);
        assert_eq!(paths.map(|p| run(&c, p, false)), want, "{c:?}");
        for b in [3, 4] {
            assert!(c.blocks[b].insts.iter().all(|i| matches!(i, T::Op(..))), "{c:?}");
        }
    }

    /// Five values carried around a loop with three registers, as phis
    /// are: copied to temporaries, then back. Those in memory take one slot
    /// each with their next values, and their copies are nothing.
    #[test]
    fn the_values_of_a_loop_in_memory_are_copied_nowhere() {
        let v = Reg::virt;
        let phis = 0..5u32;
        let code = || VCode {
            blocks: vec![
                VBlock { insts: phis.clone().map(|i| T::Def(v(i))).collect(), succs: vec![1], marks: vec![] },
                VBlock {
                    insts: (phis.clone().map(|i| T::Op(v(5 + i), v(i), v(i))))
                        .chain(phis.clone().map(|i| T::Mov(v(10 + i), v(5 + i))))
                        .chain(phis.clone().map(|i| T::Mov(v(i), v(10 + i))))
                        .collect(),
                    succs: vec![1, 2],
                    marks: vec![],
                },
                VBlock { insts: phis.clone().map(|i| T::Use(v(i))).collect(), succs: vec![], marks: vec![] },
            ],
            classes: vec![Class::Int; 15],
            early: vec![],
        };
        let moved = |info: &dyn Fn(&mut VCode<T>) -> Allocation| {
            let mut c = code();
            let want = run(&c, &[0, 1, 1, 1, 2], true);
            let a = info(&mut c);
            assert_eq!(run(&c, &[0, 1, 1, 1, 2], false), want, "{c:?}");
            (c.blocks[1].insts.len(), a.spill_slots)
        };
        let (own, slots) = moved(&|c| allocate(&Toy, c));
        let (shared, fewer) = moved(&|c| allocate(&Shared, c));
        // Each operation, with a read and a write of memory at most.
        assert!(shared <= 15 && shared < own, "{shared} {own}");
        assert!(fewer <= 5 && fewer < slots, "{fewer} {slots}");
    }

    /// A spill and a reload of what is there already are left out, those
    /// after a write of the register, of the slot or a call are not, and the
    /// positions follow.
    #[test]
    fn moves_of_what_is_there_are_left_out() {
        let r = |n: u8| Reg::phys(n);
        let mut out = vec![
            T::Reload(0, 5),
            T::Spill(0, 5),
            T::Use(r(0)),
            T::Reload(0, 5),
            T::Spill(1, 5),
            T::Reload(0, 5),
            T::Def(r(0)),
            T::Spill(0, 5),
            T::Reload(1, 5),
            T::Call,
            T::Reload(0, 5),
        ];
        let mut starts: Vec<u32> = (0..=11).collect();
        drop_repeated(&Shared, &mut out, &mut starts, &mut Held::nothing());
        let left = [
            T::Reload(0, 5),
            T::Use(r(0)),
            T::Spill(1, 5),
            T::Reload(0, 5),
            T::Def(r(0)),
            T::Spill(0, 5),
            T::Reload(1, 5),
            T::Call,
            T::Reload(0, 5),
        ];
        assert_eq!(format!("{out:?}"), format!("{left:?}"));
        assert_eq!(starts, [0, 1, 1, 2, 2, 3, 4, 5, 6, 7, 8, 9]);
    }

    /// The spills whose slot is written again before anything reads it are
    /// left out: not where it is read between the two, nor across a call or
    /// an operation on a slot.
    #[test]
    fn spills_written_again_are_left_out() {
        let r = |n: u8| Reg::phys(n);
        let mut out = vec![
            T::Spill(0, 5),
            T::Def(r(1)),
            T::Spill(1, 5),
            T::Spill(2, 6),
            T::Reload(0, 6),
            T::Spill(3, 6),
            T::AddSlot(r(3), 5),
            T::Spill(3, 5),
            T::Call,
            T::Spill(2, 5),
        ];
        let mut starts: Vec<u32> = (0..=10).collect();
        let left: Vec<T> = out[1..].to_vec();
        drop_repeated(&InSlots, &mut out, &mut starts, &mut Held::nothing());
        assert_eq!(out, left);
        assert_eq!(starts, [0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    }

    /// A copy to a register that already holds the value, by any chain of
    /// copies, is left out; not after a write of one of the two.
    #[test]
    fn copies_of_what_is_there_are_left_out() {
        let r = |n: u8| Reg::phys(n);
        let mut out = vec![
            T::Mov(r(3), r(0)),
            T::Mov(r(0), r(3)),
            T::Mov(r(2), r(3)),
            T::Mov(r(0), r(2)),
            T::Def(r(3)),
            T::Mov(r(2), r(0)),
            T::Mov(r(0), r(3)),
            T::Reload(3, 5),
            T::Mov(r(0), r(3)),
            T::Mov(r(3), r(0)),
        ];
        let mut starts: Vec<u32> = (0..=10).collect();
        drop_repeated(&Shared, &mut out, &mut starts, &mut Held::nothing());
        let left = [
            T::Mov(r(3), r(0)),
            T::Mov(r(2), r(3)),
            T::Def(r(3)),
            T::Mov(r(0), r(3)),
            T::Reload(3, 5),
            T::Mov(r(0), r(3)),
        ];
        assert_eq!(out, left);
        assert_eq!(starts, [0, 1, 1, 2, 2, 3, 3, 4, 5, 6, 6]);
    }

    #[test]
    fn random_code_keeps_its_values_with_one_scratch() {
        random_code(&OneScratch, 1000, 9, 6);
    }

    #[test]
    fn random_code_keeps_its_values_where_the_scratch_registers_are_lent() {
        random_code(&Lends, 4000, 6, 6);
        random_loops(&Lends, 4000, 7);
    }

    #[test]
    fn random_loops_keep_their_values() {
        random_loops(&Toy, 4000, 9);
        random_loops(&InSlots, 2000, 9);
    }

    /// `rounds` functions of up to `values` values and as many constants,
    /// most of them read in one loop, which goes round by several ways.
    fn random_loops(info: &impl RegInfo<Inst = T>, rounds: usize, values: usize) {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        let v = |i: usize| Reg::virt(i as u32);
        for _ in 0..rounds {
            let nv = 3 + next(values - 2);
            let nc = 1 + next(values);
            // The constants read by copies alone, at times.
            let read = nv + if next(2) == 0 { nc } else { 0 };
            let mut entry: Vec<T> = (0..nv).map(|i| T::Def(v(i))).collect();
            entry.extend((nv..nv + nc).map(|i| T::Const(v(i), 1000 + i as u64)));
            let mut block = |most: usize, succs: Vec<usize>| {
                // The first values and the first constants the most.
                let insts = (0..next(most))
                    .map(|_| match next(6) {
                        0 | 1 => T::Op(v(next(nv)), v(next(read)), v(next(read))),
                        2 | 3 => {
                            let (d, k) = (next(nv) + 1, next(nc) + 1);
                            T::Mov(v(next(d)), v(nv + next(k)))
                        }
                        4 => T::Mov(v(next(nv)), v(next(nv + nc))),
                        _ => T::Use(v(next(read))),
                    })
                    .collect();
                VBlock { insts, succs, marks: vec![] }
            };
            // 1 to 4: the loop; 5: a loop around it; 6: after them.
            let mut blocks = vec![VBlock { insts: entry, succs: vec![1], marks: vec![] }];
            for (most, succs) in [(9, vec![2, 3]), (6, vec![4]), (3, vec![4]), (4, vec![1, 5]), (6, vec![1, 6])] {
                blocks.push(block(most, succs));
            }
            blocks.push(block(8, vec![]));
            let c = VCode { blocks, classes: vec![Class::Int; nv + nc], early: vec![] };
            let mut done = c.clone();
            allocate(info, &mut done);
            for path in [&[0, 1, 2, 4, 1, 3, 4, 5, 1, 2, 4, 5, 6][..], &[0, 1, 3, 4, 1, 3, 4, 1, 2, 4, 5, 6]] {
                assert_eq!(run(&c, path, true), run(&done, path, false), "{c:?}\n{done:?}");
            }
        }
    }

    /// `rounds` functions of up to `values` values and `most` blocks.
    fn random_code(info: &impl RegInfo<Inst = T>, rounds: usize, values: usize, most: usize) {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        for _ in 0..rounds {
            let nv = 2 + next(values);
            // Constants after them, written once, read anywhere (some never).
            let nc = next(5);
            let nb = 1 + next(most);
            let v = |i: usize| Reg::virt(i as u32);
            // The entry block gives every register a value; the others read
            // and write them in any order, and jump anywhere.
            let mut entry: Vec<T> = (0..nv).map(|i| T::Def(v(i))).collect();
            // Some of several instructions, the same twice at times.
            entry.extend((nv..nv + nc).map(|i| match next(3) {
                0 => T::Wide(v(i), 7 + next(2) as u64),
                _ => T::Const(v(i), 1000 + i as u64),
            }));
            let mut blocks = vec![VBlock { insts: entry, succs: vec![1 % (nb + 1)], marks: vec![] }];
            for b in 1..=nb {
                let mut insts: Vec<T> = (0..next(8))
                    .flat_map(|_| match next(12) {
                        0..=2 => vec![T::Op(v(next(nv)), v(next(nv + nc)), v(next(nv + nc)))],
                        10 => vec![T::Op3(v(next(nv)), v(next(nv + nc)), v(next(nv + nc)), v(next(nv + nc)))],
                        // A copy then an addition to it, of anything.
                        11 => {
                            let d = v(next(nv));
                            vec![T::Mov(d, v(next(nv + nc))), T::Add(d, v(next(nv + nc)))]
                        }
                        3..=4 => vec![T::Mov(v(next(nv)), v(next(nv + nc)))],
                        5 => vec![T::Def(v(next(nv)))],
                        6 => vec![T::Call],
                        _ => vec![T::Use(v(next(nv + nc)))],
                    })
                    .collect();
                if most > 6 && next(6) == 0 {
                    insts.splice(0..0, [T::Landing, T::Mov(v(next(nv)), Reg::phys(2))]);
                }
                let succs = match next(8) {
                    _ if b == nb => vec![],
                    0 if most > 6 => vec![b + 1],
                    _ => vec![1 + next(nb), b + 1],
                };
                // A jump that reads a register, or a register of the
                // machine written and read.
                match next(12) {
                    0 if most > 6 && b != nb => insts.push(T::Leave(v(next(nv)), false)),
                    1 if most > 6 => {
                        let p = Reg::phys(next(4) as u8);
                        insts.extend([T::Mov(p, v(next(nv))), T::Use(p)]);
                    }
                    2 | 3 if most > 6 && succs.len() == 1 => {
                        let read = [(); 3].map(|()| v(next(nv)));
                        insts.extend([T::Leave(read[0], false), T::Use(read[1]), T::Leave(read[2], false)]);
                    }
                    _ => {}
                }
                blocks.push(VBlock { insts, succs, marks: vec![] });
            }
            // Every register is read at the end, so all are live throughout.
            if next(2) == 0 {
                blocks[nb].insts.extend((0..nv).map(|i| T::Use(v(i))));
            }
            let mut c = VCode { blocks, classes: vec![Class::Int; nv + nc], early: vec![] };
            let mut path = vec![0];
            while path.len() < 60 {
                let succs = &c.blocks[*path.last().unwrap()].succs;
                if succs.is_empty() {
                    break;
                }
                path.push(succs[next(succs.len())]);
            }
            // Some paths turn in the loops: those that go back where they
            // may.
            let mut back = vec![0];
            while back.len() < 60 {
                let b = *back.last().unwrap();
                let Some(&s) = c.blocks[b].succs.iter().min() else { break };
                let last = *c.blocks[b].succs.iter().max().unwrap();
                back.push(if next(4) == 0 { last } else { s });
            }
            let paths = [path, back];
            let want = paths.each_ref().map(|p| run(&c, p, true));
            let before = c.clone();
            allocate(info, &mut c);
            assert_eq!(paths.each_ref().map(|p| run(&c, p, false)), want, "{before:?}\n{c:?}\npaths {paths:?}");
            // Each way of giving registers, whichever is kept.
            for way in [Way::Scan, Way::Weight] {
                let mut c = before.clone();
                one_way(info, &mut c, way);
                assert_eq!(
                    paths.each_ref().map(|p| run(&c, p, false)),
                    want,
                    "{way:?}\n{before:?}\n{c:?}\npaths {paths:?}"
                );
            }
        }
    }

    /// A loop whose slow path reads more values than there are registers:
    /// its hot path reads its own from registers all the same.
    #[test]
    fn the_hot_path_of_a_loop_keeps_its_values_in_registers() {
        let v = Reg::virt;
        let block = |insts, succs| VBlock { insts, succs, marks: vec![] };
        // 0: two values; 1: the hot path reads them; 2: the slow one makes
        // four more and reads these many times; 3: back to 1, or out.
        let mut slow: Vec<T> = (2..6).map(|i| T::Def(v(i))).collect();
        for _ in 0..8 {
            slow.extend((2..6).map(|i| T::Use(v(i))));
        }
        let mut c = VCode {
            blocks: vec![
                block(vec![T::Def(v(0)), T::Def(v(1))], vec![1]),
                block(vec![T::Use(v(0)), T::Use(v(1)), T::Op(v(0), v(0), v(1)), T::Use(v(0))], vec![2, 3]),
                block(slow, vec![3]),
                block(vec![T::Use(v(1))], vec![1, 4]),
                block(vec![T::Use(v(0)), T::Use(v(1))], vec![]),
            ],
            classes: vec![Class::Int; 6],
            early: vec![],
        };
        let paths = [vec![0, 1, 3, 1, 3, 4], vec![0, 1, 2, 3, 1, 3, 1, 2, 3, 4]];
        let want = paths.clone().map(|p| run(&c, &p, true));
        allocate(&Toy, &mut c);
        assert_eq!(paths.map(|p| run(&c, &p, false)), want, "{c:?}");
        // Something went to memory, but the turn of the hot path reads it
        // once at most.
        assert!(c.blocks.iter().flat_map(|b| &b.insts).any(|i| matches!(i, T::Reload(..))), "{c:?}");
        let reads = |b: usize| c.blocks[b].insts.iter().filter(|i| matches!(i, T::Reload(..))).count();
        assert!(reads(1) + reads(3) <= 1, "{c:?}");
    }

    /// Four values that long code reads hold the four registers through a
    /// loop that does not name them: the two of the loop have a register
    /// there all the same, and what was in these is written before the loop
    /// and read back after it.
    #[test]
    fn a_loop_borrows_the_registers_it_does_not_name() {
        let v = Reg::virt;
        let block = |insts, succs| VBlock { insts, succs, marks: vec![] };
        let read = |n: usize| (0..n).flat_map(|_| (0..4).map(|i| T::Use(v(i)))).collect::<Vec<T>>();
        let mut before: Vec<T> = (0..6).map(|i| T::Def(v(i))).collect();
        before.extend(read(40));
        let mut after = vec![T::Use(v(5))];
        after.extend(read(40));
        let mut c = VCode {
            blocks: vec![
                block(before, vec![1]),
                block(vec![T::Op(v(5), v(5), v(4)), T::Op(v(5), v(4), v(5))], vec![1, 2]),
                block(after, vec![]),
            ],
            classes: vec![Class::Int; 6],
            early: vec![],
        };
        let path = [0, 1, 1, 1, 2];
        let want = run(&c, &path, true);
        let a = allocate(&Toy, &mut c);
        assert_eq!(run(&c, &path, false), want, "{c:?}");
        assert!(a.spilled >= 2, "{c:?}");
        assert!(!c.blocks[1].insts.iter().any(|i| matches!(i, T::Spill(..) | T::Reload(..))), "{:?}", c.blocks[1]);
    }

    /// The hot path of a loop reads four values, as many as there are
    /// registers; a fifth, read all around, is changed in the loop where it
    /// seldom goes. There it is in memory, and the four in registers.
    #[test]
    fn a_loop_borrows_the_register_it_names_the_least() {
        let v = Reg::virt;
        let block = |insts, succs| VBlock { insts, succs, marks: vec![] };
        let many = |n: usize, r: std::ops::Range<u32>| -> Vec<T> {
            (0..n).flat_map(|_| r.clone().map(|i| T::Use(v(i)))).collect()
        };
        let mut before: Vec<T> = (0..5).map(|i| T::Def(v(i))).collect();
        before.extend(many(60, 0..4));
        // 1: the hot path, 2 and 3: two ways aside, one in the other.
        let mut c = VCode {
            blocks: vec![
                block(before, vec![1]),
                block(many(3, 1..5), vec![1, 2]),
                block(vec![], vec![1, 3]),
                block(vec![T::Op(v(0), v(0), v(1))], vec![1, 4]),
                block(many(60, 0..4), vec![]),
            ],
            classes: vec![Class::Int; 5],
            early: vec![],
        };
        for path in [&[0, 1, 1, 2, 3, 1, 2, 3, 4][..], &[0, 1, 2, 3, 4]] {
            let mut c = c.clone();
            let want = run(&c, path, true);
            allocate(&Toy, &mut c);
            assert_eq!(run(&c, path, false), want, "{c:?}");
        }
        allocate(&Toy, &mut c);
        let touches = |b: usize| c.blocks[b].insts.iter().any(|i| matches!(i, T::Spill(..) | T::Reload(..)));
        assert!(!touches(1) && touches(3), "{c:?}");
    }

    /// Six values in the four registers and the two scratch ones, and a loop
    /// that copies a constant many times and names one of them once: it stays
    /// in its register, as nothing could reload it.
    #[test]
    fn a_loop_borrows_nothing_where_the_scratch_registers_are_lent() {
        let v = Reg::virt;
        let block = |insts, succs| VBlock { insts, succs, marks: vec![] };
        let mut before: Vec<T> = (0..6).map(|i| T::Def(v(i))).collect();
        before.push(T::Const(v(6), 5));
        before.extend((0..300).map(|_| T::Use(v(1))));
        let mut turn: Vec<T> = (0..12).flat_map(|_| [T::Mov(v(0), v(6)), T::Use(v(0))]).collect();
        turn.extend((0..5).flat_map(|_| (2..6).map(|i| T::Use(v(i)))));
        turn.push(T::Use(v(1)));
        turn.extend((2..6).map(|i| T::Use(v(i))));
        let mut c = VCode {
            blocks: vec![
                block(before, vec![1]),
                block(turn, vec![1, 2]),
                block((0..6).map(|i| T::Use(v(i))).collect(), vec![]),
            ],
            classes: vec![Class::Int; 7],
            early: vec![],
        };
        let path = [0, 1, 1, 2];
        let want = run(&c, &path, true);
        allocate(&Lends, &mut c);
        assert_eq!(run(&c, &path, false), want, "{c:?}");
        let moves = |i: &T| matches!(i, T::Spill(..) | T::Reload(..));
        assert!(!c.blocks.iter().flat_map(|b| &b.insts).any(moves), "{c:?}");
    }

    /// The loop goes out to a landing block, where the unwinder has written
    /// the only register free in the loop: a value the loop changes there
    /// could not go back to its slot.
    #[test]
    fn a_landing_block_finds_the_registers_of_the_unwinder() {
        let v = Reg::virt;
        let block = |insts, succs| VBlock { insts, succs, marks: vec![] };
        let read = |n: usize| (0..n).flat_map(|_| (0..4).map(|i| T::Use(v(i)))).collect::<Vec<T>>();
        let mut before: Vec<T> = (0..6).map(|i| T::Def(v(i))).collect();
        before.extend(read(40));
        let turn = (0..4).flat_map(|_| [T::Op(v(5), v(5), v(4)), T::Op(v(5), v(4), v(5))]);
        let mut landing = vec![T::Landing, T::Mov(v(4), Reg::phys(2)), T::Use(v(4)), T::Use(v(5))];
        landing.extend(read(40));
        let mut c = VCode {
            blocks: vec![
                block(before, vec![1]),
                block([T::Call].into_iter().chain(turn).collect(), vec![1, 2]),
                block(landing, vec![]),
            ],
            classes: vec![Class::Int; 6],
            early: vec![],
        };
        let path = [0, 1, 1, 1, 2];
        let want = run(&c, &path, true);
        allocate(&Toy, &mut c);
        assert_eq!(run(&c, &path, false), want, "{c:?}");
    }

    /// An operation is done in the slot of a value that takes one slot, not
    /// in those of a vector, of which it would read another part.
    #[test]
    fn nothing_is_done_in_the_slots_of_a_vector() {
        let v = Reg::virt;
        let mut insts: Vec<T> = (0..8).map(|i| T::Def(v(i))).collect();
        insts.extend((0..8).flat_map(|i| [T::Add(v(i), v((i + 3) % 8)), T::Use(v(i))]));
        let there = |class: Class| {
            let mut c = code(insts.clone(), 8);
            c.classes.fill(class);
            allocate(&InSlots, &mut c);
            c.blocks[0].insts.iter().filter(|i| matches!(i, T::AddSlot(..) | T::SlotAdd(..))).count()
        };
        assert!(there(Class::Int) > 0);
        assert_eq!((there(Class::Vector), there(Class::Wide)), (0, 0));
    }

    /// Eight values carried around a loop, each read at its place: a web
    /// has a register or a slot, no value of it moves from one to the
    /// other, whatever the order they come in.
    #[test]
    fn a_web_of_a_loop_is_in_one_place() {
        let v = Reg::virt;
        let n = 8u32;
        let mut turn: Vec<T> = vec![];
        for i in 0..n {
            turn.extend((0..=i % 3).map(|_| T::Use(v(i))));
            turn.push(T::Mov(v(n + i), v(i)));
            turn.push(T::Add(v(n + i), v((i + 3) % n)));
        }
        turn.extend((0..n).map(|i| T::Mov(v(2 * n + i), v(n + i))));
        turn.extend((0..n).map(|i| T::Mov(v(i), v(2 * n + i))));
        let mut c = VCode {
            blocks: vec![
                VBlock { insts: (0..n).map(|i| T::Def(v(i))).collect(), succs: vec![1], marks: vec![] },
                VBlock { insts: turn, succs: vec![1, 2], marks: vec![] },
                VBlock { insts: (0..n).map(|i| T::Use(v(i))).collect(), succs: vec![], marks: vec![] },
            ],
            classes: vec![Class::Int; 3 * n as usize],
            early: vec![],
        };
        let path = [0, 1, 1, 1, 2];
        let want = run(&c, &path, true);
        let mut scanned = c.clone();
        one_way(&InSlots, &mut scanned, Way::Scan);
        allocate(&InSlots, &mut c);
        assert_eq!(run(&c, &path, false), want, "{c:?}");
        let turn = |c: &VCode<T>| c.blocks[1].insts.len();
        assert!(turn(&c) < turn(&scanned), "{} {}", turn(&c), turn(&scanned));
    }

    /// The block before a loop, and one of the loop that goes out of it, end
    /// with a jump that reads a value: the moves around the loop, which come
    /// before the first, leave what it reads in its register.
    #[test]
    fn the_moves_around_a_loop_leave_what_the_jump_reads() {
        let v = Reg::virt;
        let read = |n: usize| (0..n).flat_map(|_| (0..4).map(|i| T::Use(v(i)))).collect::<Vec<T>>();
        for info in 0..2 {
            for (before, inside) in [(0, 5), (4, 5), (5, 4), (1, 1), (3, 5)] {
                let mut b = blocks(&[&[1], &[1, 2], &[3], &[]]);
                b[0].insts.extend((0..6).map(|i| T::Def(v(i))));
                b[0].insts.extend(read(40));
                b[0].insts.push(T::Leave(v(before), false));
                b[1].insts = vec![T::Op(v(5), v(5), v(4)), T::Op(v(5), v(4), v(5))];
                b[2].insts = vec![T::Op(v(4), v(5), v(5)), T::Leave(v(inside), false)];
                b[2].succs = vec![1, 3];
                b[3].insts.push(T::Use(v(5)));
                b[3].insts.extend(read(40));
                let mut c = VCode { blocks: b, classes: vec![Class::Int; 6], early: vec![] };
                let path = [0, 1, 1, 2, 1, 1, 2, 3];
                let want = run(&c, &path, true);
                if info == 0 {
                    allocate(&Toy, &mut c)
                } else {
                    allocate(&InSlots, &mut c)
                };
                assert_eq!(run(&c, &path, false), want, "{before} {inside}\n{c:?}");
            }
        }
    }

    #[test]
    fn frequencies_follow_the_ways_of_the_code() {
        // 0 -> 1; 1 -> 2 | 5; 2 -> 3 | 4; 3 -> 3 | 4; 4 -> 1.
        let b = blocks(&[&[1], &[2, 5], &[3, 4], &[3, 4], &[1], &[]]);
        let f = frequencies(&b, &loop_heads(&b));
        // The loop of 3 is behind a test: it is entered every other turn.
        assert_eq!(f, [1.0, 10.0, 10.0, 50.0, 10.0, 1.0]);
    }

    #[test]
    fn constants_are_computed_again_rather_than_spilled() {
        let v = Reg::virt;
        // Six values live at once in four registers, two of them constants:
        // the constants go out, without a slot, and come back where read.
        let mut insts: Vec<T> = (0..4).map(|i| T::Def(v(i))).collect();
        insts.extend([T::Const(v(4), 7), T::Const(v(5), 9)]);
        insts.extend((0..6).map(|i| T::Use(v(i))));
        let mut c = code(insts, 6);
        let a = allocate(&Toy, &mut c);
        assert_eq!((a.spilled, a.spill_slots), (0, 0), "{:?}", c.blocks[0].insts);
        let insts = &c.blocks[0].insts;
        assert!(insts.iter().all(|i| !matches!(i, T::Spill(..) | T::Reload(..))), "{insts:?}");
        assert!(matches!(insts[..], [.., T::Const(r, 7), T::Use(u), T::Const(s, 9), T::Use(w)] if r == u && s == w));
    }

    #[test]
    fn constants_nobody_reads_are_taken_out() {
        let v = Reg::virt;
        let mut c = code(vec![T::Def(v(0)), T::Const(v(1), 5), T::Const(v(2), 6), T::Use(v(0)), T::Use(v(2))], 3);
        c.blocks[0].marks = vec![
            (1, crate::srcmap::Origin::Block(ryvex_ir::Block(1))),
            (3, crate::srcmap::Origin::Block(ryvex_ir::Block(3))),
        ];
        allocate(&Toy, &mut c);
        let [T::Def(_), T::Const(_, 6), T::Use(_), T::Use(_)] = c.blocks[0].insts[..] else {
            panic!("{:?}", c.blocks[0].insts)
        };
        // The mark of the constant taken out is on the next instruction.
        assert_eq!(c.blocks[0].marks.iter().map(|m| m.0).collect::<Vec<_>>(), [1, 2]);
    }

    #[test]
    fn fixed_registers_are_respected() {
        let v = Reg::virt;
        let p = Reg::phys;
        // r0 holds a parameter until it is copied; v0 is live meanwhile.
        let mut c = code(vec![T::Def(v(0)), T::Mov(v(1), p(0)), T::Op(v(2), v(0), v(1)), T::Use(v(2))], 3);
        allocate(&Toy, &mut c);
        let T::Def(r) = c.blocks[0].insts[0] else { panic!() };
        assert_ne!(r, p(0));
    }
    /// The toy machine, which writes constants to spill slots.
    struct Imm;
    impl RegInfo for Imm {
        type Inst = T;
        fn allocatable(&self, _: Class) -> &[u8] {
            &[0, 1, 2, 3]
        }
        fn scratch(&self, _: Class) -> [u8; 2] {
            [8, 9]
        }
        fn spill(&self, reg: u8, _: Class, slot: u32) -> T {
            T::Spill(reg, slot)
        }
        fn reload(&self, reg: u8, _: Class, slot: u32) -> T {
            T::Reload(reg, slot)
        }
        fn spill_remat(&self, inst: &T, _: Class, slot: u32) -> Option<T> {
            let T::Const(_, k) = *inst else { return None };
            Some(T::SpillConst(slot, k))
        }
    }

    #[test]
    fn a_constant_copied_through_a_temporary_is_written_where_it_goes() {
        // `t = k; r2 = t`, r2 taken while k lives: k and t in another
        // register, then the constant itself in r2, and nothing before.
        let (v, p) = (Reg::virt, Reg::phys);
        let insts =
            vec![T::Const(v(0), 9), T::Def(p(2)), T::Use(p(2)), T::Mov(v(1), v(0)), T::Mov(p(2), v(1)), T::Use(p(2))];
        let mut c = code(insts, 2);
        let want = run(&c, &[0], true);
        allocate(&Toy, &mut c);
        assert_eq!(run(&c, &[0], false), want);
        assert_eq!(c.blocks[0].insts, [T::Def(p(2)), T::Use(p(2)), T::Const(p(2), 9), T::Use(p(2))]);
    }

    #[test]
    fn a_constant_returned_is_computed_on_the_path_that_returns_it() {
        // The constant goes to r2 at the end: in r2 from the start, it is
        // written there at the end instead.
        let (v, p) = (Reg::virt, Reg::phys);
        let mut c = code(vec![T::Const(v(0), 9), T::Def(v(1)), T::Use(v(1)), T::Mov(p(2), v(0)), T::Use(p(2))], 2);
        let want = run(&c, &[0], true);
        allocate(&Toy, &mut c);
        assert_eq!(run(&c, &[0], false), want);
        assert!(
            matches!(c.blocks[0].insts[..], [T::Def(_), T::Use(_), T::Const(r, 9), T::Use(_)] if r == p(2)),
            "{c:?}"
        );
    }

    #[test]
    fn a_constant_read_otherwise_is_kept() {
        let (v, p) = (Reg::virt, Reg::phys);
        let insts = vec![T::Const(v(0), 9), T::Def(p(2)), T::Use(p(2)), T::Mov(p(2), v(0)), T::Use(p(2)), T::Use(v(0))];
        let mut c = code(insts, 1);
        let want = run(&c, &[0], true);
        allocate(&Toy, &mut c);
        assert_eq!(run(&c, &[0], false), want);
        let [T::Const(k, 9), T::Def(_), T::Use(_), T::Mov(_, s), T::Use(_), T::Use(u)] = c.blocks[0].insts[..] else {
            panic!("{c:?}")
        };
        assert!(k == s && k == u, "{c:?}");
    }

    #[test]
    fn a_phi_in_memory_takes_a_constant_without_a_register() {
        // Four values read in a loop take the registers; the phi, read
        // once, goes to memory, and its constant is written there.
        let v = Reg::virt;
        let mut b = blocks(&[&[1], &[1, 2], &[]]);
        b[0].insts = (0..4).map(|i| T::Def(v(i))).collect();
        b[0].insts.extend([T::Const(v(4), 7), T::Mov(v(5), v(4)), T::Mov(v(6), v(5))]);
        b[1].insts = (0..64).map(|i| T::Use(v(i % 4))).collect();
        b[1].insts.extend([T::Op(v(7), v(6), v(0)), T::Mov(v(8), v(7)), T::Mov(v(6), v(8))]);
        b[2].insts = vec![T::Use(v(6))];
        let mut c = VCode { blocks: b, classes: vec![Class::Int; 9], early: vec![] };
        let want = run(&c, &[0, 1, 1, 2], true);
        allocate(&Imm, &mut c);
        assert_eq!(run(&c, &[0, 1, 1, 2], false), want, "{c:?}");
        assert!(c.blocks[0].insts.iter().any(|i| matches!(i, T::SpillConst(_, 7))), "{c:?}");
        assert!(!c.blocks[0].insts.iter().any(|i| matches!(i, T::Const(..))), "{c:?}");
    }

    /// The copies of the phi of a loop come to nothing when its next
    /// value, live across a call, takes a register the call keeps: the
    /// phi, met first, takes that one too.
    #[test]
    fn a_phi_takes_the_register_its_next_value_keeps_across_a_call() {
        let v = Reg::virt;
        // 0: v0 = ..; t = v0; v1 = t   1: v2 = v1 op v1; call; use v2;
        // t2 = v2; v1 = t2 -> 1 or 2   2: use v1.
        let mut b = blocks(&[&[1], &[1, 2], &[]]);
        b[0].insts = vec![T::Def(v(0)), T::Mov(v(3), v(0)), T::Mov(v(1), v(3))];
        b[1].insts = vec![T::Op(v(2), v(1), v(1)), T::Call, T::Use(v(2)), T::Mov(v(4), v(2)), T::Mov(v(1), v(4))];
        b[2].insts = vec![T::Use(v(1))];
        let mut c = VCode { blocks: b, classes: vec![Class::Int; 5], early: vec![] };
        let want = run(&c, &[0, 1, 1, 2], true);
        let a = allocate(&Toy, &mut c);
        assert_eq!(run(&c, &[0, 1, 1, 2], false), want, "{c:?}");
        assert_eq!(a.spilled, 0);
        assert!(c.blocks.iter().flat_map(|b| &b.insts).all(|i| !matches!(i, T::Mov(..))), "{c:?}");
        let [T::Op(d, x, _), ..] = c.blocks[1].insts[..] else { panic!("{c:?}") };
        assert!(d == x && d.num() >= 2, "{c:?}");
    }

    /// A copy and its source hold the same value where both live: after the
    /// copy, each written once, or in the block of the copy until either is
    /// written again (the phi of a loop given its next value before the
    /// branch reads that value). They share a register, and the copy goes.
    #[test]
    fn a_copy_shares_the_register_of_its_source_where_they_hold_one_value() {
        let v = Reg::virt;
        let mut c = code(vec![T::Def(v(0)), T::Mov(v(1), v(0)), T::Use(v(0)), T::Use(v(1))], 2);
        let want = run(&c, &[0], true);
        allocate(&Toy, &mut c);
        assert_eq!(run(&c, &[0], false), want, "{c:?}");
        assert_eq!(c.blocks[0].insts.len(), 3, "{c:?}");
        // 0: v0 = ..; v1 = v0   1: v2 = v1 op v0; t = v2; v1 = t; use v2
        // (the branch) -> 1 or 2   2: use v1.
        let mut b = blocks(&[&[1], &[1, 2], &[]]);
        b[0].insts = vec![T::Def(v(0)), T::Mov(v(1), v(0))];
        b[1].insts = vec![T::Op(v(2), v(1), v(0)), T::Mov(v(3), v(2)), T::Mov(v(1), v(3)), T::Use(v(2))];
        b[2].insts = vec![T::Use(v(1))];
        let mut c = VCode { blocks: b, classes: vec![Class::Int; 4], early: vec![] };
        let want = run(&c, &[0, 1, 1, 2], true);
        allocate(&Toy, &mut c);
        assert_eq!(run(&c, &[0, 1, 1, 2], false), want, "{c:?}");
        assert!(c.blocks[1].insts.iter().all(|i| !matches!(i, T::Mov(..))), "{c:?}");
        // Written again after the copy, the source holds another value.
        let mut c = code(vec![T::Def(v(0)), T::Mov(v(1), v(0)), T::Add(v(0), v(0)), T::Use(v(0)), T::Use(v(1))], 2);
        let want = run(&c, &[0], true);
        allocate(&Toy, &mut c);
        assert_eq!(run(&c, &[0], false), want, "{c:?}");
    }

    /// Copies of one value hold what it does: they all share its register,
    /// though two of them live together where it is read no more. In a
    /// loop, a copy lives until the value is written again, no longer.
    #[test]
    fn copies_of_one_value_share_its_register() {
        let v = Reg::virt;
        let moves = |c: &VCode<T>| c.blocks.iter().flat_map(|b| &b.insts).filter(|i| matches!(i, T::Mov(..))).count();
        let straight = vec![T::Def(v(0)), T::Mov(v(1), v(0)), T::Mov(v(2), v(0)), T::Use(v(1)), T::Use(v(2))];
        let chain = vec![T::Def(v(0)), T::Mov(v(1), v(0)), T::Mov(v(2), v(1)), T::Use(v(0)), T::Op(v(3), v(1), v(2))];
        for insts in [straight, chain] {
            let mut c = code(insts, 4);
            let want = run(&c, &[0], true);
            allocate(&Toy, &mut c);
            assert_eq!(run(&c, &[0], false), want, "{c:?}");
            assert_eq!(moves(&c), 0, "{c:?}");
        }
        // 0: v3 = ..   1: v0 = v3 op v3; v1 = v0; v2 = v0; use v1; use v2;
        // v3 = v2 -> 1 or 2   2: use v3.
        let mut b = blocks(&[&[1], &[1, 2], &[]]);
        b[0].insts = vec![T::Def(v(3))];
        b[1].insts = vec![T::Op(v(0), v(3), v(3)), T::Mov(v(1), v(0)), T::Mov(v(2), v(0)), T::Use(v(1)), T::Use(v(2))];
        b[1].insts.push(T::Mov(v(3), v(2)));
        b[2].insts = vec![T::Use(v(3))];
        let mut c = VCode { blocks: b, classes: vec![Class::Int; 4], early: vec![] };
        let path = [0, 1, 1, 1, 2];
        let want = run(&c, &path, true);
        allocate(&Toy, &mut c);
        assert_eq!(run(&c, &path, false), want, "{c:?}");
        assert_eq!(moves(&c), 0, "{c:?}");
    }

    /// A variable of a loop and its copy (the address made of an integer,
    /// read on a side way too) share a register, though the variable is
    /// written twice: at neither place does the copy live. Where it does,
    /// they hold two values.
    #[test]
    fn a_copy_of_a_loop_variable_shares_its_register() {
        let v = Reg::virt;
        // 0: v0 = ..   1: v1 = v0; use v0; -> 2 or 3
        // 2: use v1; v2 = v0 op v0; v0 = v2 -> 1   3: use v1; use v0.
        for late in [false, true] {
            let mut b = blocks(&[&[1], &[2, 3], &[1], &[]]);
            b[0].insts = vec![T::Def(v(0))];
            b[1].insts = vec![T::Mov(v(1), v(0)), T::Use(v(0))];
            b[2].insts = vec![T::Use(v(1)), T::Op(v(2), v(0), v(0)), T::Mov(v(0), v(2))];
            if late {
                b[2].insts.push(T::Use(v(1)));
            }
            b[3].insts = vec![T::Use(v(1)), T::Use(v(0))];
            let mut c = VCode { blocks: b, classes: vec![Class::Int; 3], early: vec![] };
            let path = [0, 1, 2, 1, 2, 1, 3];
            let want = run(&c, &path, true);
            allocate(&Toy, &mut c);
            assert_eq!(run(&c, &path, false), want, "{c:?}");
            let copies = c.blocks.iter().flat_map(|b| &b.insts).filter(|i| matches!(i, T::Mov(..))).count();
            assert_eq!(copies != 0, late, "{c:?}");
        }
    }

    /// A constant of several instructions read in a loop costs as much as a
    /// value reloaded there: a value as long and as read goes to memory
    /// before it. The same constant computed twice is one register.
    #[test]
    fn a_constant_of_several_instructions_stays_in_its_register() {
        let v = Reg::virt;
        // v0 = big constant, v1..v4 values; in the loop each read once; v4
        // read again after it. Five values, four registers.
        let mut b = blocks(&[&[1], &[1, 2], &[]]);
        b[0].insts = vec![T::Wide(v(0), 100_000), T::Wide(v(5), 100_000)];
        b[0].insts.extend((1..5).map(|i| T::Def(v(i))));
        b[1].insts = (0..6).map(|i| T::Use(v(i))).collect();
        b[2].insts = (0..8).map(|_| T::Def(v(6))).chain([T::Use(v(4))]).collect();
        let mut c = VCode { blocks: b, classes: vec![Class::Int; 7], early: vec![] };
        let want = run(&c, &[0, 1, 1, 2], true);
        allocate(&Toy, &mut c);
        assert_eq!(run(&c, &[0, 1, 1, 2], false), want, "{c:?}");
        let wide = |b: usize| c.blocks[b].insts.iter().filter(|i| matches!(i, T::Wide(..))).count();
        assert_eq!((wide(0), wide(1)), (1, 0), "{c:?}");
    }

    /// A constant computed again in the first block shares the register of
    /// its twin, and is not computed again where the twin still holds it;
    /// where the twin is dead, its register may hold another value, and the
    /// constant is computed again.
    #[test]
    fn a_twin_constant_is_computed_again_where_the_first_is_dead() {
        let v = Reg::virt;
        // v0 dies, v1 takes its register and dies, v4 takes it again.
        let insts = vec![T::Wide(v(0), 7), T::Use(v(0)), T::Def(v(1)), T::Use(v(1)), T::Wide(v(4), 7), T::Use(v(4))];
        let mut c = code(insts, 5);
        let want = run(&c, &[0], true);
        allocate(&Toy, &mut c);
        assert_eq!(run(&c, &[0], false), want, "{c:?}");
        // Live from one to the other: computed once.
        let insts = vec![T::Wide(v(0), 7), T::Def(v(1)), T::Wide(v(4), 7), T::Use(v(1)), T::Use(v(4)), T::Use(v(0))];
        let mut c = code(insts, 5);
        let want = run(&c, &[0], true);
        allocate(&Toy, &mut c);
        assert_eq!(run(&c, &[0], false), want, "{c:?}");
        assert_eq!(c.blocks[0].insts.iter().filter(|i| matches!(i, T::Wide(..))).count(), 1, "{c:?}");
    }

    /// A constant that is only copied takes no register: each copy is the
    /// constant itself.
    #[test]
    fn a_constant_only_copied_takes_no_register() {
        let v = Reg::virt;
        // Four values live across the constant and its two copies, which
        // write two more: the constant held in a register would take a
        // fifth.
        let mut insts: Vec<T> = (0..4).map(|i| T::Def(v(i))).collect();
        insts.extend([T::Const(v(4), 7), T::Use(v(0)), T::Mov(v(5), v(4)), T::Use(v(5)), T::Use(v(1))]);
        insts.extend([T::Mov(v(6), v(4)), T::Use(v(6))]);
        insts.extend((1..4).map(|i| T::Use(v(i))));
        let mut c = code(insts, 7);
        let want = run(&c, &[0], true);
        let a = allocate(&Toy, &mut c);
        assert_eq!(run(&c, &[0], false), want, "{c:?}");
        assert_eq!((a.spilled, a.spill_slots), (0, 0), "{c:?}");
        assert_eq!(c.blocks[0].insts.iter().filter(|i| matches!(i, T::Const(_, 7))).count(), 2, "{c:?}");
    }
}
