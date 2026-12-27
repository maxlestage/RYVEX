//! What the register allocator may use on RISC-V, 64 and 32 bits.

use crate::inst::*;
use ryvex_codegen::regalloc::{self, Class, RegInfo};

/// Values that live across calls go to s0 to s11 and fs0 to fs11; t5 and
/// t6, ft10 and ft11 are kept for values in memory, t3 and t4 for
/// pseudo-instructions and far addresses.
pub struct Regs {
    /// s0 is the frame pointer ([`crate::frame::pointer`]).
    pub pointer: bool,
    /// The function calls one that may return twice: the second return reads
    /// what its slots had at the first, so each value has its own.
    pub twice: bool,
}

impl Regs {
    pub fn of(f: &ryvex_ir::Function) -> Regs {
        Regs { pointer: crate::frame::pointer(f), twice: f.calls_returns_twice() }
    }
}

/// Those a call overwrites first; before the others of each kind, a0 to a5,
/// s0 and s1, which the instructions of 16 bits can name. s0 is where
/// [`S0_AT`] says.
const INTS: [u8; 23] = [A0, 11, 12, 13, 14, 15, 16, 17, T0, T1, T2, S0, S1, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27];
const S0_AT: usize = 11;
const _: () = assert!(INTS[S0_AT] == S0);

/// Those without s0, the frame pointer.
const INTS_BUT_S0: [u8; 22] = {
    let mut r = [0; 22];
    let mut i = 0;
    while i < 22 {
        r[i] = INTS[if i < S0_AT { i } else { i + 1 }];
        i += 1;
    }
    r
};

/// fa0 to fa7, ft0 to ft9, then fs0 to fs11, in the same order.
const FLOATS: [u8; 30] = {
    let numbers = [
        10u8, 11, 12, 13, 14, 15, 16, 17, 0, 1, 2, 3, 4, 5, 6, 7, 28, 29, 8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    ];
    let mut r = [F0; 30];
    let mut i = 0;
    while i < 30 {
        r[i] += numbers[i];
        i += 1;
    }
    r
};

impl RegInfo for Regs {
    type Inst = Inst;

    fn allocatable(&self, class: Class) -> &[u8] {
        match class {
            Class::Int if self.pointer => &INTS_BUT_S0,
            Class::Int => &INTS,
            Class::Float | Class::Vector | Class::Wide => &FLOATS,
        }
    }

    fn scratch(&self, class: Class) -> [u8; 2] {
        match class {
            Class::Int => [T5, T6],
            Class::Float | Class::Vector | Class::Wide => [F0 + 30, F0 + 31],
        }
    }

    // A smaller frame is one that the instructions of 16 bits reach.
    fn share_slots(&self) -> bool {
        !self.twice
    }

    fn share_web_slots(&self) -> bool {
        !self.twice
    }

    fn slot_move(&self, inst: &Inst) -> Option<regalloc::SlotMove> {
        let (spill, reg, at) = match *inst {
            Inst::StoreFrame { src, at, .. } => (true, src, at),
            Inst::LoadFrame { dst, at, .. } => (false, dst, at),
            _ => return None,
        };
        let FrameRef::Spill(slot) = at else { return None };
        let class = if reg.num() < F0 { Class::Int } else { Class::Float };
        Some(regalloc::SlotMove { spill, reg: reg.num(), class, slot })
    }

    fn spill(&self, reg: u8, class: Class, slot: u32) -> Inst {
        let w = if class == Class::Float { Width::D } else { Width::X };
        Inst::StoreFrame { w, src: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }

    fn reload(&self, reg: u8, class: Class, slot: u32) -> Inst {
        let w = if class == Class::Float { Width::D } else { Width::X };
        Inst::LoadFrame { w, dst: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }
}
