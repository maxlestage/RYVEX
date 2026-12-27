//! What the register allocator may use on RISC-V, 64 and 32 bits.

use crate::inst::*;
use ryvex_codegen::regalloc::{self, Class, RegInfo};

/// Values that live across calls go to s0 to s11 and fs0 to fs11; t5 and
/// t6, ft10 and ft11 are kept for values in memory, t3 and t4 for
/// pseudo-instructions and far addresses.
pub struct Regs {
    /// s0 is the frame pointer ([`crate::frame::pointer`]).
    pub pointer: bool,
}

/// Those a call overwrites first, s0 last.
const INTS: [u8; 23] = [T0, T1, T2, A0, 11, 12, 13, 14, 15, 16, 17, S1, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, S0];

/// ft0 to ft7, ft8, ft9, fa0 to fa7, then fs0 to fs11: the saved ones last.
const FLOATS: [u8; 30] = {
    let numbers = [
        0u8, 1, 2, 3, 4, 5, 6, 7, 28, 29, 10, 11, 12, 13, 14, 15, 16, 17, 8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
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
            Class::Int if self.pointer => &INTS[..INTS.len() - 1],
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

    fn spill(&self, reg: u8, class: Class, slot: u32) -> Inst {
        let w = if class == Class::Float { Width::D } else { Width::X };
        Inst::StoreFrame { w, src: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }

    fn reload(&self, reg: u8, class: Class, slot: u32) -> Inst {
        let w = if class == Class::Float { Width::D } else { Width::X };
        Inst::LoadFrame { w, dst: regalloc::Reg::phys(reg), at: FrameRef::Spill(slot) }
    }
}
