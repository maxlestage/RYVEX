//! The frame of a function of LoongArch64 ([`ryvex_codegen::frame`]): its entry
//! and its returns. $fp is the frame pointer, in the functions that need one.

use crate::inst::*;
use ryvex_codegen::frame::Wanted;
pub use ryvex_codegen::frame::{Frame, Moves, pointer};
use ryvex_codegen::regalloc::{Allocation, Sibling};
use ryvex_codegen::unwind::Cfi;
use ryvex_codegen::{CodeReloc, RelocKind};
use ryvex_ir::{Function, Value};

/// The frame of `f`, whose slots have these sizes and alignments
/// (`values`: the index and the value of those of the IR).
pub fn of(
    f: &Function,
    slots: &[(u32, u32)],
    values: &[(u32, Value)],
    outgoing: u32,
    alloc: &Allocation,
) -> ryvex_codegen::Result<Frame> {
    // A call writes $ra.
    let pointer = pointer(f);
    let kept = |r: u8| alloc.written & (1 << r) != 0 || pointer && matches!(r, RA | FP);
    let slots: Vec<_> = slots.iter().map(|&(size, align)| (size, slot_align(size, align))).collect();
    let wanted = Wanted {
        target: "LoongArch64",
        slots: &slots,
        values,
        outgoing,
        saved: [RA, FP].into_iter().chain(CALLEE_SAVED).filter(|&r| kept(r)).map(|r| (r, 8)).collect(),
        reach: 2048,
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
    /// The return, or the jump that takes its place: the steps of
    /// [`Moves::enter`] undone.
    pub fn epilogue(&mut self, frame: &Frame, to: Option<&Sibling>) {
        self.exit(frame, |asm, bytes| {
            if bytes != 0 {
                asm.addi(SP, SP, bytes);
                asm.rule(Cfi::DefCfaOffset(0));
            }
            match to {
                None => asm.ret(),
                Some(Sibling::Symbol(sym)) => {
                    let (offset, symbol) = (asm.code.len() as u32, sym.clone());
                    asm.relocs.push(CodeReloc { offset, kind: RelocKind::LaB26, symbol, addend: 0 });
                    asm.word(B)
                }
                Some(Sibling::Register(r)) => asm.word(enc_b16(JIRL, r.num(), ZERO, 0)),
            }
        })
    }
}
