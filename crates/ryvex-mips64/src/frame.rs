//! The frame of a function of MIPS64 ([`ryvex_codegen::frame`]): its entry
//! and its returns. $fp is the frame pointer, in the functions that need one.

use crate::inst::*;
use ryvex_codegen::frame::Wanted;
pub use ryvex_codegen::frame::{Frame, Moves, pointer};
use ryvex_codegen::regalloc::Allocation;
use ryvex_codegen::unwind::Cfi;
use ryvex_ir::{Function, Value};

/// The frame of `f`, whose slots have these sizes and alignments
/// (`values`: the index and the value of those of the IR). `gp`: the
/// function sets $gp; `links`: it writes $ra on its own.
pub fn of(
    f: &Function,
    slots: &[(u32, u32)],
    values: &[(u32, Value)],
    outgoing: u32,
    alloc: &Allocation,
    gp: bool,
    links: bool,
) -> ryvex_codegen::Result<Frame> {
    // A call writes $ra.
    let pointer = pointer(f);
    let kept =
        |r: u8| alloc.written & (1 << r) != 0 || pointer && matches!(r, RA | FP) || gp && r == GP || links && r == RA;
    let slots: Vec<_> = slots.iter().map(|&(size, align)| (size, slot_align(size, align))).collect();
    let wanted = Wanted {
        target: "MIPS64",
        slots: &slots,
        values,
        outgoing,
        saved: [RA, FP, GP].into_iter().chain(CALLEE_SAVED).filter(|&r| kept(r)).map(|r| (r, 8)).collect(),
        reach: 32768,
    };
    Frame::new(f, wanted, alloc)
}

impl Moves for Asm {
    const SP: u8 = SP;
    const FP: u8 = FP;

    fn add(&mut self, rd: u8, rs: u8, imm: i32) {
        self.addi(rd, rs, imm)
    }

    fn sub_sp(&mut self, bytes: i64) {
        Asm::sub_sp(self, bytes)
    }

    fn save(&mut self, r: u8, off: i32) {
        self.store_w(if r >= F0 { Width::D } else { Width::X }, r, SP, off)
    }

    fn restore(&mut self, r: u8, off: i32) {
        self.load_w(if r >= F0 { Width::D } else { Width::X }, r, SP, off)
    }

    fn rule(&mut self, rule: Cfi) {
        Asm::rule(self, rule)
    }
}

impl Asm {
    /// The return: the steps of [`Moves::enter`] undone, the stack pointer
    /// in the delay slot of the jump.
    pub fn epilogue(&mut self, frame: &Frame) {
        self.exit(frame, |asm, bytes| {
            if bytes == 0 {
                asm.ret()
            } else {
                asm.word(enc_r(JR, RA, 0, 0, 0));
                asm.addi(SP, SP, bytes)
            }
        })
    }
}
