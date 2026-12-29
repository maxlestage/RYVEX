//! The layout of a frame that the stack pointer reaches, for the backends
//! whose processors store a register with an offset and no more: RISC-V,
//! LoongArch64 and MIPS64.
//!
//! From the arguments on the stack down: the place where a function with
//! variable arguments saves the argument registers ([`Frame::home`]), the
//! registers saved, the slots, the spill slots, the outgoing arguments at
//! the bottom.
//!
//! A function that needs none of it has no frame at all. The others move the
//! stack pointer once, at the entry (twice for a frame whose registers a
//! single instruction could not reach), and find their frame from it. The
//! register of the frame pointer, one more for the allocator then, points to
//! the top of the frame only in a function that needs it ([`pointer`]).

use crate::Result;
use crate::overalign::{self, Place};
use crate::regalloc::Allocation;
use crate::unwind::Cfi;
use ryvex_ir::{Function, Inst, Value};

/// Where a value of the frame is: a slot of the IR, or a spill slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameRef {
    Slot(u32),
    Spill(u32),
    /// The n-th 8-byte argument passed on the stack to this function.
    InArg(u32),
    /// The bytes of the arguments passed on the stack to this function,
    /// this many from the first (RISC-V 32, whose words are of 4 bytes).
    InArgAt(u32),
}

/// Whether a function keeps a frame pointer, below which its return address
/// and the frame pointer of its caller are saved: one that takes memory from
/// the stack when it runs, one that asks for the address of its frame or the
/// one it returns to (both found from the first argument on the stack, as a
/// function whose variable arguments start there also does), and each one
/// where the code keeps the frame pointers ([`crate::frame_pointer`]).
pub fn pointer(f: &Function) -> bool {
    crate::frame_pointer::current()
        || f.uses_dynamic_stack()
        || f.blocks.iter().flat_map(|b| &b.insts).any(|&v| matches!(f.inst(v), Inst::StackArgs(0)))
}

/// What a backend says of the frame of its functions.
pub struct Wanted<'a> {
    /// The processor, for the errors.
    pub target: &'a str,
    /// The slots, each with its size and its alignment.
    pub slots: &'a [(u32, u32)],
    /// The index and the value of those of the IR.
    pub values: &'a [(u32, Value)],
    /// The bytes of the outgoing arguments.
    pub outgoing: u32,
    /// The registers saved, from the top, each with its size.
    pub saved: Vec<(u8, u32)>,
    /// The offsets of an instruction are below this, a power of two.
    pub reach: u32,
}

/// The frame, known once registers are allocated. Its places are counted
/// from its top: the stack pointer at the entry, less `home`.
pub struct Frame {
    pub slot_offsets: Vec<i32>,
    /// The place of each slot (see [`crate::overalign`]): one
    /// aligned beyond the 16 bytes of the stack has its address rounded.
    pub slot_places: Vec<Place>,
    pub spill_base: i32,
    /// The registers saved, each with its place.
    pub saved: Vec<(u8, i32)>,
    /// The bytes from the stack pointer to the top.
    pub size: u32,
    /// The bytes of the outgoing arguments, at the bottom of the stack:
    /// memory taken from the stack when the program runs is above them.
    pub outgoing: u32,
    /// The bytes above the top, right below the arguments on the stack,
    /// where a function with variable arguments saves the argument
    /// registers ([`ryvex_ir::Inst::StackArgs`]), a multiple of 16.
    pub home: u32,
    /// The frame pointer is the address of the top.
    pub pointer: bool,
    /// The stack pointer moves in the body: the frame pointer reaches the
    /// frame.
    pub dynamic: bool,
    /// See [`Wanted::reach`].
    pub reach: u32,
}

impl Frame {
    /// The frame of `f`.
    pub fn new(f: &Function, wanted: Wanted, alloc: &Allocation) -> Result<Frame> {
        let Wanted { target, slots, values, outgoing, saved: registers, reach } = wanted;
        // Less than 2 GiB: the arguments on the stack are above.
        let limit = overalign::FRAME_LIMIT - (1 << 20);
        overalign::check_frame(target, &f.name, slots, alloc.spill_slots, outgoing, limit)?;
        let (pointer, dynamic) = (pointer(f), f.uses_dynamic_stack());
        let mut off = 0;
        let mut saved = vec![];
        for (r, bytes) in registers {
            off = (off - bytes as i32) & -(bytes as i32);
            saved.push((r, off));
        }
        // The top is aligned to 16, as the stack pointer: a slot aligned
        // beyond has its address rounded in the bytes it keeps. The copy of
        // the canary of the stack protector is the first below the
        // registers, above the other slots.
        let slot_places: Vec<_> = slots.iter().map(|&(size, align)| overalign::place(size, align, 16)).collect();
        let mut slot_offsets = vec![0; slot_places.len()];
        let mut values = crate::stack_protector::slot_values(values);
        values.resize(slots.len(), Value(u32::MAX));
        for i in crate::stack_protector::slot_order(f, &values, false) {
            let place = &slot_places[i];
            off -= place.bytes as i32;
            off &= !(place.align as i32 - 1);
            slot_offsets[i] = off;
        }
        if alloc.spill_slots != 0 {
            off &= !7;
        }
        let spill_base = off;
        off -= 8 * alloc.spill_slots as i32;
        // Memory taken from the stack is above the outgoing arguments, which
        // keep sp aligned to 16.
        let outgoing = if dynamic { outgoing.next_multiple_of(16) } else { outgoing };
        let size = ((-off) as u32 + outgoing).next_multiple_of(16);
        let home = f.stack_args().unwrap_or(0).next_multiple_of(16);
        Ok(Frame { slot_offsets, slot_places, spill_base, saved, size, outgoing, home, pointer, dynamic, reach })
    }

    /// What reaches the frame in the body, of the stack pointer and the frame
    /// pointer given.
    pub fn base(&self, sp: u8, fp: u8) -> u8 {
        if self.dynamic { fp } else { sp }
    }

    /// A place, from [`Frame::base`].
    pub fn offset(&self, at: FrameRef) -> i32 {
        let from_top = match at {
            FrameRef::Slot(i) => self.slot_offsets[i as usize],
            FrameRef::Spill(i) => self.spill_base - 8 * (i as i32 + 1),
            FrameRef::InArg(i) => self.home as i32 + 8 * i as i32,
            FrameRef::InArgAt(b) => (self.home + b) as i32,
        };
        from_top + if self.dynamic { 0 } else { self.size as i32 }
    }

    /// The bytes the stack pointer moves by first, then after the registers
    /// are saved: these are within the reach of an instruction.
    pub fn steps(&self) -> (u32, u32) {
        let (whole, first) = (self.size + self.home, self.reach - 16);
        if whole < self.reach { (whole, 0) } else { (first, whole - first) }
    }
}

/// What the entry and the returns of a function are made of, on a processor.
pub trait Moves {
    const SP: u8;
    const FP: u8;
    /// `rd = rs + imm`, an offset the instructions reach.
    fn add(&mut self, rd: u8, rs: u8, imm: i32);
    /// The stack pointer goes down by this, up if negative.
    fn sub_sp(&mut self, bytes: i64);
    /// Stores a whole register, integer or float, at `sp + off`.
    fn save(&mut self, r: u8, off: i32);
    /// Loads it back.
    fn restore(&mut self, r: u8, off: i32);
    /// A rule of call frame information that holds from the next instruction.
    fn rule(&mut self, rule: Cfi);

    /// The entry of a function, with the rules of call frame information of
    /// each step: from the instruction after the one it describes.
    fn enter(&mut self, frame: &Frame) {
        let (first, rest) = frame.steps();
        if first == 0 {
            return;
        }
        let home = frame.home as i32;
        // The top, from the stack pointer of the first step.
        let top = first as i32 - home;
        self.add(Self::SP, Self::SP, -(first as i32));
        self.rule(Cfi::DefCfaOffset(first));
        for &(r, off) in &frame.saved {
            self.save(r, top + off);
            self.rule(Cfi::Saved(r, (home - off) as u32));
        }
        if frame.pointer {
            self.add(Self::FP, Self::SP, top);
            self.rule(Cfi::DefCfa(Self::FP, frame.home));
        }
        if rest != 0 {
            self.sub_sp(rest.into());
            if !frame.pointer {
                self.rule(Cfi::DefCfaOffset(first + rest));
            }
        }
    }

    /// The steps of [`Moves::enter`] undone, but the last move of the stack
    /// pointer, of the bytes given to `leave`, which writes the return. The
    /// rules of the unwinder follow each one, and the code after has those
    /// of before.
    fn exit(&mut self, frame: &Frame, leave: impl FnOnce(&mut Self, i32))
    where
        Self: Sized,
    {
        let (first, rest) = frame.steps();
        if first == 0 {
            return leave(self, 0);
        }
        let top = first as i32 - frame.home as i32;
        self.rule(Cfi::Remember);
        if frame.dynamic {
            self.add(Self::SP, Self::FP, -top);
        } else {
            self.sub_sp(-i64::from(rest));
        }
        if frame.pointer {
            self.rule(Cfi::DefCfa(Self::SP, first));
        } else if rest != 0 {
            self.rule(Cfi::DefCfaOffset(first));
        }
        for &(r, off) in &frame.saved {
            self.restore(r, top + off);
            self.rule(Cfi::Restored(r));
        }
        leave(self, first as i32);
        self.rule(Cfi::Restore);
    }
}
