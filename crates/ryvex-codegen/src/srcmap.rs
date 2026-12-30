//! Where the machine code of a function comes from in the IR: the map a
//! debugger needs to give each address the line of its instruction.
//!
//! Every backend with registers follows the same steps, and each keeps the
//! map on the way:
//!
//! 1. the instruction selection marks, in each [`VBlock`], the machine
//!    instruction where the code of each instruction of the IR starts, and
//!    where the code of the terminator starts ([`VBlock::marks`]); the first
//!    mark of a block is the block itself;
//! 2. the register allocator moves the marks with the instructions when it
//!    adds reloads and spills ([`crate::regalloc::allocate`]);
//! 3. the assembler tells a [`Recorder`] the offset of each machine
//!    instruction of each block; the recorder turns the marks into offsets,
//!    and [`Recorder::report`] gives them to whoever collects them on this
//!    thread ([`collect`]).
//!
//! A backend may also tell where the values of the IR are while the code
//! runs ([`Recorder::values`]): the register or the spill slot the
//! allocator gave each, over the code where the value is there. A value
//! read last by an instruction is there at its start only (in a call, the
//! callee may change its register); one live out of a block, to the end of
//! that block only (the next block of before may be elsewhere in the code,
//! and not hold it).
//!
//! And it tells how the function makes its frame ([`Recorder::frame`]):
//! the rules of call frame information that find the frame of the caller
//! at each instruction (those of [`crate::unwind`]), which a debugger needs
//! to show the backtrace.
//!
//! Nothing is kept when nobody collects: a build without debugging
//! information pays for a few pushes in the selection and nothing more.
//!
//! The blocks are those of the prepared function
//! ([`crate::prepare::Prepared`]): those of the IR, then the blocks of copies
//! it adds on the edges to blocks with phis, numbered after them.

use crate::Arch;
use crate::regalloc::{Allocation, Location, Reg, VBlock};
use crate::unwind::{Cfi, Unwind};
use ryvex_ir::{Block, Value};
use std::cell::RefCell;

/// What the code at an offset is the code of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Origin {
    /// The start of a block: the code that comes before its first
    /// instruction (the arguments, read at the entry).
    Block(Block),
    /// An instruction, with a value or not.
    Inst(Value),
    /// The terminator of a block, with the copies of the phis of its
    /// successors that come before it.
    Term(Block),
}

/// The map of one compiled function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionMap {
    pub name: String,
    /// The size of its code, in bytes.
    pub size: u32,
    /// (offset in its code, origin), by offset; an origin whose code is
    /// empty shares its offset with the next one.
    pub places: Vec<(u32, Origin)>,
    /// Where values of the IR are, over which code; empty when the backend
    /// does not tell.
    pub values: Vec<ValueRange>,
    /// How it makes its frame; none when the backend does not tell.
    pub frame: Option<FrameRules>,
    /// The slots of its frame (the `slot` instructions of the IR) and where
    /// each is over the whole body, after the prologue. Empty when the
    /// backend does not tell.
    pub slots: Vec<Slot>,
}

/// Where a slot of the frame is: at a register plus an offset, or, for a
/// slot aligned beyond what the frame guarantees ([`crate::overalign`]),
/// at that address rounded down to its alignment, as the code computes it
/// when the program runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    /// The value of its `slot` instruction.
    pub value: Value,
    /// The register, in the numbering of DWARF for the target, that does
    /// not change after the prologue.
    pub reg: u16,
    /// What is added to the register: the offset of the slot, and its
    /// bias when its address is rounded.
    pub offset: i32,
    /// 0 when `reg + offset` is its address; otherwise the alignment that
    /// address is rounded down to.
    pub round: u32,
}

impl Slot {
    /// The slot of `value`, whose place in the frame is `place`, at
    /// `offset` from `reg` (where it would be without rounding).
    pub fn new(value: Value, reg: u16, offset: i32, place: &crate::overalign::Place) -> Slot {
        Slot { value, reg, offset: offset.wrapping_add(place.bias as i32), round: place.round }
    }
}

/// The rules of call frame information of a function: each with the
/// offset in its code from which it holds, in order, after the rules of
/// the entry of every function of `arch` ([`crate::unwind::entry`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameRules {
    pub arch: Arch,
    pub rules: Vec<(u32, Cfi)>,
}

/// Where a value is, in the numbering of registers of DWARF for the target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Loc {
    /// In a register.
    Reg(u16),
    /// In memory, at a register plus an offset (a spill slot in the frame).
    Mem(u16, i32),
    /// In two places, each with half of it, in the order of its bytes in
    /// memory: the low half, then the high one, for an `i64` in two
    /// registers of a little-endian 32-bit target; the high word, then the
    /// low one, for an `f64` in two single registers of SPARC64.
    Pair(Word, Word),
}

/// One of the two places of a [`Loc::Pair`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Word {
    Reg(u16),
    Mem(u16, i32),
}

/// A value of the IR, in one place over the code from `from` (included) to
/// `to` (excluded), offsets in the code of its function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValueRange {
    pub value: Value,
    pub from: u32,
    pub to: u32,
    pub loc: Loc,
}

thread_local! {
    static COLLECTED: RefCell<Option<Vec<FunctionMap>>> = const { RefCell::new(None) };
}

/// Whether the maps of the functions compiled on this thread are kept.
pub fn active() -> bool {
    COLLECTED.with(|c| c.borrow().is_some())
}

/// Runs `body`, and returns with what it returned the maps of the functions
/// compiled on this thread meanwhile, in the order they were compiled (a
/// function compiled twice is there twice).
pub fn collect<R>(body: impl FnOnce() -> R) -> (R, Vec<FunctionMap>) {
    struct Restore(Option<Vec<FunctionMap>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let old = self.0.take();
            COLLECTED.with(|c| *c.borrow_mut() = old);
        }
    }
    let old = COLLECTED.with(|c| c.borrow_mut().replace(vec![]));
    let restore = Restore(old);
    let result = body();
    let maps = COLLECTED.with(|c| c.borrow_mut().take()).unwrap_or_default();
    drop(restore);
    (result, maps)
}

/// How many maps are collected on this thread.
pub(crate) fn count() -> usize {
    COLLECTED.with(|c| c.borrow().as_ref().map_or(0, Vec::len))
}

/// Gives `body` the maps collected after the first `n`.
pub(crate) fn since(n: usize, body: impl FnOnce(&[FunctionMap])) {
    COLLECTED.with(|c| body(c.borrow().as_ref().and_then(|maps| maps.get(n..)).unwrap_or_default()));
}

/// Adds the maps of code that was compiled before, if they are collected.
pub(crate) fn add(new: Vec<FunctionMap>) {
    COLLECTED.with(|c| {
        if let Some(maps) = c.borrow_mut().as_mut() {
            maps.extend(new);
        }
    });
}

/// Turns the marks of the blocks into offsets while a function is
/// assembled. Make one per attempt of assembly (a backend that assembles a
/// function again with longer jumps makes a new one each time).
#[derive(Debug)]
pub struct Recorder {
    on: bool,
    places: Vec<(u32, Origin)>,
    /// The offset of each instruction of each block, and of its end, the
    /// blocks in the order they were assembled.
    offsets: Vec<Vec<u32>>,
    /// The place in that order of each block, when it is not theirs
    /// ([`Recorder::order`]).
    placed: Option<Vec<usize>>,
    values: Vec<ValueRange>,
    frame: Option<FrameRules>,
    slots: Vec<Slot>,
}

impl Default for Recorder {
    fn default() -> Recorder {
        Recorder::new()
    }
}

impl Recorder {
    /// A recorder that keeps something only when maps are collected.
    pub fn new() -> Recorder {
        Recorder {
            on: active(),
            places: vec![],
            offsets: vec![],
            placed: None,
            values: vec![],
            frame: None,
            slots: vec![],
        }
    }

    /// The blocks are assembled in the order `order` (their indices), not
    /// in theirs; to be told before the first of them.
    pub fn order(&mut self, order: &[usize]) {
        if !self.on || order.iter().enumerate().all(|(k, &b)| k == b) {
            return;
        }
        let mut placed = vec![usize::MAX; order.len()];
        for (k, &b) in order.iter().enumerate() {
            placed[b] = k;
        }
        self.placed = Some(placed);
    }

    /// Instruction `i` of `block` starts at `offset` in the code; with `i`
    /// the number of its instructions, the block ends there.
    pub fn at<I>(&mut self, block: &VBlock<I>, i: usize, offset: usize) {
        if !self.on {
            return;
        }
        if i == 0 {
            self.offsets.push(vec![]);
        }
        if let Some(o) = self.offsets.last_mut() {
            o.push(offset as u32);
        }
        let from = block.marks.partition_point(|m| (m.0 as usize) < i);
        for &(_, origin) in block.marks[from..].iter().take_while(|m| m.0 as usize == i) {
            self.places.push((offset as u32, origin));
        }
    }

    /// Where the values of the IR are, once the function is assembled:
    /// `vregs` gives the virtual register of each value (by its index),
    /// `alloc` where the allocator put them, `loc` how a debugger names
    /// that place for that value (none: it cannot).
    pub fn values(&mut self, vregs: &[Option<Reg>], alloc: &Allocation, loc: impl Fn(Value, Location) -> Option<Loc>) {
        let out = self.ranges(vregs, alloc, &loc);
        self.add(out);
    }

    /// As [`Recorder::values`], for a target of 32 bits where a value of 64
    /// bits has two registers: `lo` gives the register of each value (the
    /// low half of a value of two), `hi` the register of the high half. A
    /// value of two is there where both halves are; `loc` names the place
    /// of each half ([`Loc::Reg`] or [`Loc::Mem`]).
    pub fn value_pairs(
        &mut self,
        lo: &[Option<Reg>],
        hi: &[Option<Reg>],
        alloc: &Allocation,
        loc: impl Fn(Value, Location) -> Option<Loc>,
    ) {
        let split = |v: usize| hi.get(v).copied().flatten().is_some();
        let singles: Vec<Option<Reg>> = lo.iter().enumerate().map(|(v, r)| r.filter(|_| !split(v))).collect();
        let lows: Vec<Option<Reg>> = lo.iter().enumerate().map(|(v, r)| r.filter(|_| split(v))).collect();
        let mut out = self.ranges(&singles, alloc, &loc);
        let word = |l: Loc| match l {
            Loc::Reg(r) => Some(Word::Reg(r)),
            Loc::Mem(r, off) => Some(Word::Mem(r, off)),
            Loc::Pair(..) => None,
        };
        let low = merged(self.ranges(&lows, alloc, &loc));
        let high = merged(self.ranges(hi, alloc, &loc));
        for a in &low {
            for b in high.iter().filter(|b| b.value == a.value) {
                let (from, to) = (a.from.max(b.from), a.to.min(b.to));
                if let (true, Some(l), Some(h)) = (from < to, word(a.loc), word(b.loc)) {
                    out.push(ValueRange { value: a.value, from, to, loc: Loc::Pair(l, h) });
                }
            }
        }
        self.add(out);
    }

    /// The ranges where the value of each virtual register of `vregs` is,
    /// in no order.
    fn ranges(
        &self,
        vregs: &[Option<Reg>],
        alloc: &Allocation,
        loc: &dyn Fn(Value, Location) -> Option<Loc>,
    ) -> Vec<ValueRange> {
        let Some(homes) = alloc.homes.as_ref().filter(|_| self.on) else { return vec![] };
        // The first position of each part of a block, before allocation.
        let mut block_start = vec![];
        let mut n = 0u32;
        for s in &homes.starts {
            block_start.push(n);
            n += s.len() as u32 - 1;
        }
        // The part of instruction `g` of before, and its index there.
        let place = |g: u32| -> Option<(usize, usize)> {
            let b = block_start.partition_point(|&s| s <= g).checked_sub(1)?;
            Some((b, (g - block_start[b]) as usize))
        };
        // The place of the block of part `b` in the order the blocks were
        // assembled.
        let assembled = |b: usize| {
            let block = homes.parts.get(b)?.0;
            match &self.placed {
                Some(placed) => placed.get(block).copied(),
                None => Some(block),
            }
        };
        // The offsets where instruction `i` of part `b` of before starts
        // and ends: its code, with its reloads and spills.
        let bounds = |b: usize, i: usize| -> Option<(u32, u32)> {
            let (starts, offsets) = (homes.starts.get(b)?, self.offsets.get(assembled(b)?)?);
            let at = |i: usize| offsets.get((homes.parts[b].1 + starts.get(i)?) as usize).copied();
            Some((at(i)?, at(i + 1)?))
        };
        // The code of a whole part: from its first instruction to its end,
        // which is that of its block for the last one.
        let whole = |b: usize| -> Option<(u32, u32)> {
            let offsets = self.offsets.get(assembled(b)?)?;
            let end = match homes.parts.get(b + 1) {
                Some(&(block, at)) if block == homes.parts[b].0 => *offsets.get(at as usize)?,
                _ => *offsets.last()?,
            };
            Some((*offsets.get(homes.parts[b].1 as usize)?, end))
        };
        // The code of each instruction of the IR: its value is not there
        // before its end, even when its register already is (the copy of an
        // operand into it, which the allocator may have removed). A phi gets
        // its value before, at the end of the predecessors.
        let code_end = self.offsets.last().and_then(|o| o.last()).copied().unwrap_or(0);
        let mut code = std::collections::HashMap::new();
        for (j, &(at, origin)) in self.places.iter().enumerate() {
            if let Origin::Inst(v) = origin {
                code.insert(v, (at, self.places.get(j + 1).map_or(code_end, |p| p.0.max(at))));
            }
        }
        let mut out = vec![];
        for (v, r) in vregs.iter().enumerate() {
            let Some(r) = r.filter(|r| r.is_virt()) else { continue };
            let Some(Some(home)) = homes.places.get(r.vindex()) else { continue };
            let value = Value(v as u32);
            // A block may hold it in another place.
            let there = |b: usize| loc(value, *homes.moved.get(&(r.vindex(), b)).unwrap_or(home));
            for &(s, e) in &homes.ranges[r.vindex()] {
                // Live out of a block: to the read of the first instruction
                // of the next one, which may be elsewhere in the code, and
                // need not hold it (not live there): to the end of the
                // block only.
                let live = |sets: &[Vec<u64>], b: usize| {
                    sets.get(b).and_then(|w| w.get(r.vindex() / 64)).is_some_and(|w| w >> (r.vindex() % 64) & 1 == 1)
                };
                let next = (e % 2 == 0 && e > 0)
                    .then(
                        || if e / 2 == n { Some(block_start.len()) } else { block_start.binary_search(&(e / 2)).ok() },
                    )
                    .flatten()
                    .filter(|&b| b > 0);
                let out_of = next.is_some_and(|b| live(&homes.live_out, b - 1) && !live(&homes.live_in, b));
                let e = if out_of { e - 1 } else { e };
                let (Some((sb, si)), Some((eb, mut ei))) = (place(s / 2), place(e / 2)) else { continue };
                // Written at an odd position: there once its instruction
                // (and the spill after it) is done; read at an even one.
                let Some((start, end)) = bounds(sb, si) else { continue };
                let mut from = if s % 2 == 1 { end } else { start };
                if let Some(&(at, done)) = code.get(&value)
                    && (at..done).contains(&from)
                {
                    from = done;
                }
                // Read last by a copy the allocator removed: the register
                // keeps the value until the next instruction with code.
                let Some((mut a, mut to)) = bounds(eb, ei) else { continue };
                while a == to && ei + 2 < homes.starts[eb].len() && !out_of {
                    ei += 1;
                    let Some(next) = bounds(eb, ei) else { break };
                    (a, to) = next;
                }
                // Out of a block: to the end of its code. Read last by an
                // instruction: there at its start only. A debugger looks
                // for the variables of a caller at its return address less
                // one, in its call, where a register the callee may change
                // no longer holds the value.
                if out_of {
                    let Some((_, end)) = whole(eb) else { continue };
                    to = end;
                } else if a < to {
                    to = a + 1;
                }
                // The blocks from `sb` to `eb`, in runs of blocks one after
                // the other in the code too: each run is a range.
                let mut run = sb;
                for b in sb..=eb {
                    let next = |(x, y)| (x == y || x + 1 == y) && there(b) == there(b + 1);
                    if b < eb && assembled(b).zip(assembled(b + 1)).is_some_and(next) {
                        continue;
                    }
                    let start = if run == sb { Some(from) } else { whole(run).map(|w| w.0) };
                    let end = if b == eb { Some(to) } else { whole(b).map(|w| w.1) };
                    if let (Some(start), Some(end), Some(loc)) = (start, end, there(b))
                        && start < end
                    {
                        out.push(ValueRange { value, from: start, to: end, loc });
                    }
                    run = b + 1;
                }
            }
        }
        out
    }

    /// Adds ranges to those of the function.
    fn add(&mut self, out: Vec<ValueRange>) {
        self.values.extend(out);
        self.values = merged(std::mem::take(&mut self.values));
    }

    /// How the function makes its frame: the rules of call frame
    /// information of its code, for `arch` (kept only when maps are
    /// collected).
    pub fn frame(&mut self, arch: Arch, rules: &[(u32, Cfi)]) {
        if self.on {
            self.frame = Some(FrameRules { arch, rules: rules.to_vec() });
        }
    }

    /// Where the slots of the frame are: for each value of a `slot`
    /// instruction of the IR, the place of the memory it names (a register
    /// that does not change after the prologue, plus an offset, rounded
    /// for a slot aligned beyond the frame).
    pub fn slots(&mut self, slots: impl IntoIterator<Item = Slot>) {
        if self.on {
            self.slots.extend(slots);
        }
    }

    /// Gives the map of the function named `name`, of `size` bytes, to
    /// whoever collects them.
    pub fn report(mut self, name: &str, size: usize) {
        if !self.on {
            return;
        }
        // Stable: the marks of one offset stay in the order of the code.
        self.places.sort_by_key(|p| p.0);
        // A `Restore` at the end of the code holds for no instruction.
        let frame = self.frame.take().map(|f| {
            let mut u = Unwind { cfi: f.rules, ..Unwind::default() };
            u.finish(size);
            FrameRules { arch: f.arch, rules: u.cfi }
        });
        let map = FunctionMap {
            name: name.to_string(),
            size: size as u32,
            places: self.places,
            values: self.values,
            frame,
            slots: self.slots,
        };
        COLLECTED.with(|c| {
            if let Some(maps) = c.borrow_mut().as_mut() {
                maps.push(map);
            }
        });
    }
}

/// Ranges in order, the ranges of one place that touch made one.
fn merged(mut ranges: Vec<ValueRange>) -> Vec<ValueRange> {
    ranges.sort_by_key(|r| (r.value, r.from));
    let mut out: Vec<ValueRange> = vec![];
    for r in ranges {
        match out.last_mut() {
            Some(last) if last.value == r.value && last.loc == r.loc && last.to >= r.from => {
                last.to = last.to.max(r.to)
            }
            _ => out.push(r),
        }
    }
    out
}

/// The marks of one block during instruction selection: `out` is the list
/// the selection pushes the machine instructions of the block to.
#[derive(Clone, Debug, Default)]
pub struct Marks(pub Vec<(u32, Origin)>);

impl Marks {
    /// The marks of a block, which starts with the block itself.
    pub fn of(b: Block) -> Marks {
        Marks(vec![(0, Origin::Block(b))])
    }

    /// The code of `origin` starts with the next instruction pushed to `out`.
    pub fn mark<I>(&mut self, out: &[I], origin: Origin) {
        self.0.push((out.len() as u32, origin));
    }
}
