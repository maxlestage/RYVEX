//! Unwinding (`-C panic=unwind`): calls that may unwind, the landing blocks
//! of the cleanup code, and `catch_unwind`.
//!
//! A MIR terminator says what happens when the call it makes unwinds
//! (`UnwindAction`). When there is something to do, the call ends its RYVEX
//! block with `invoke`, and the exception arrives in a landing block:
//!
//! - `Cleanup(bb)`: one landing block per MIR cleanup block, `landingpad
//!   cleanup`, which keeps the exception in a frame slot of the function and
//!   jumps to the code of `bb`. Cleanup blocks are lowered like the others;
//!   they read the locals from their frame slots, as all code does, so a
//!   landing block needs no phi. `UnwindResume` reads the slot back and
//!   leaves with `resume`.
//! - `Terminate(reason)`: one landing block per reason, `landingpad filter
//!   []` (no exception passes), which calls `panic_cannot_unwind` or
//!   `panic_in_cleanup`; they abort. This is what the calls of an
//!   `extern "C"` or `#[rustc_nounwind]` function get, and the calls made
//!   while unwinding (a destructor that panics).
//! - `Continue` and `Unreachable`: a plain call; the unwinder goes through
//!   the frame with the call frame information every function has.
//!
//! The personality routine is the one of the standard library
//! (`rust_eh_personality`, the `eh_personality` lang item).
//!
//! Every RYVEX backend of the targets of this crate writes the unwinding
//! tables: x86-64, AArch64, RISC-V, LoongArch and PowerPC.

use rustc_middle::mir::{self, BasicBlock, UnwindAction, UnwindTerminateReason};
use rustc_middle::ty::Instance;
use rustc_target::spec::Arch;
use ryvex_ir::{Block, Clause, Inst, Term, Type, Value};

use crate::context::ModuleCx;
use crate::function::FnCx;
use crate::operand::{OpRef, OpVal};
use crate::place::PlaceRef;

/// Whether RYVEX compiles unwinding for an architecture: its backend writes
/// `.eh_frame` and `.gcc_except_table`.
pub fn arch_unwinds(arch: &Arch) -> bool {
    matches!(arch, Arch::X86_64 | Arch::AArch64 | Arch::RiscV64 | Arch::LoongArch64 | Arch::PowerPC64)
}

impl<'tcx> ModuleCx<'tcx> {
    /// The symbol of the personality routine of Rust.
    fn personality(&self) -> String {
        match self.tcx.lang_items().eh_personality() {
            Some(def_id) => self.symbol(Instance::mono(self.tcx, def_id)),
            // A `no_core` crate without the lang item: the name the standard
            // library gives it.
            None => "rust_eh_personality".to_string(),
        }
    }
}

impl<'a, 'tcx> FnCx<'a, 'tcx> {
    /// The landing block of a call of the current function with this unwind
    /// action, if the call is to be an `invoke`. `can_unwind`: what the ABI
    /// of the callee says.
    pub fn unwind_block(&mut self, action: UnwindAction, can_unwind: bool) -> Option<Block> {
        if !self.unwinds || !can_unwind {
            return None;
        }
        match action {
            UnwindAction::Cleanup(bb) => Some(self.landing_block(bb)),
            UnwindAction::Terminate(reason) => Some(self.terminate_block(reason)),
            UnwindAction::Continue | UnwindAction::Unreachable => None,
        }
    }

    /// After a call: if it may unwind to `landing`, ends the block with
    /// `invoke` and continues in the block where the call has returned.
    pub fn invoke(&mut self, landing: Option<Block>) {
        if let Some(landing) = landing {
            let next = self.new_block();
            self.term(Term::Invoke(next, landing));
            self.switch_to(next);
        }
    }

    /// The frame slot that holds the exception while cleanup code runs.
    fn exception_slot(&mut self) -> Value {
        match self.exception {
            Some(slot) => slot,
            None => {
                let slot = self.alloca(8, 8);
                // (Not of the terminator alone.)
                self.temps.retain(|&t| t != slot);
                self.exception = Some(slot);
                slot
            }
        }
    }

    /// Starts a landing block in the current block: the personality of the
    /// function, and the landing pad, whose value is the exception.
    fn landing_pad(&mut self, cleanup: bool, clauses: Vec<Clause>) -> Value {
        if self.func.personality.is_none() {
            self.func.personality = Some(self.cx.personality());
        }
        self.push(Inst::LandingPad { cleanup, clauses }, Some(Type::Ptr))
    }

    /// The landing block in front of a MIR cleanup block.
    fn landing_block(&mut self, bb: BasicBlock) -> Block {
        if let Some(b) = self.landings[bb] {
            return b;
        }
        let target = self.block(bb);
        let slot = self.exception_slot();
        let from = self.cur;
        let b = self.new_block();
        self.switch_to(b);
        let exception = self.landing_pad(true, vec![]);
        self.store(exception, slot, 0);
        self.jump(target);
        self.switch_to(from);
        self.landings[bb] = Some(b);
        b
    }

    /// The landing block that stops the program when an exception reaches
    /// it.
    fn terminate_block(&mut self, reason: UnwindTerminateReason) -> Block {
        let index = match reason {
            UnwindTerminateReason::Abi => 0,
            UnwindTerminateReason::InCleanup => 1,
        };
        if let Some(b) = self.terminates[index] {
            return b;
        }
        let from = self.cur;
        let b = self.new_block();
        self.switch_to(b);
        self.landing_pad(false, vec![Clause::Filter(vec![])]);
        self.call_lang_item(reason.lang_item(), vec![], None, None);
        self.switch_to(from);
        self.terminates[index] = Some(b);
        b
    }

    /// `UnwindResume`: goes on unwinding in the caller.
    pub fn lower_resume(&mut self) {
        if !self.unwinds {
            self.term(Term::Trap);
            return;
        }
        let slot = self.exception_slot();
        let exception = self.load(Type::Ptr, slot, 0);
        self.term(Term::Resume(exception));
    }

    /// `UnwindTerminate`: cleanup code that gives up.
    pub fn lower_terminate(&mut self, reason: UnwindTerminateReason) {
        if !self.unwinds {
            self.term(Term::Trap);
            return;
        }
        self.call_lang_item(reason.lang_item(), vec![], None, None);
    }

    /// `catch_unwind(try_fn, data, catch_fn) -> i32`: calls `try_fn(data)`;
    /// 0 if it returns, and if it unwinds, `catch_fn(data, exception)` then
    /// 1. The landing pad stops every exception.
    pub fn codegen_catch_unwind(&mut self, ops: &[OpRef<'tcx>], dest: PlaceRef<'tcx>) {
        let try_fn = self.imm(ops[0]);
        let data = self.imm(ops[1]);
        let result = |fx: &mut Self, x: i64| {
            let v = fx.iconst(Type::I32, x);
            fx.store_to(OpRef { val: OpVal::Imm(v), layout: dest.layout }, dest);
        };
        if !self.unwinds {
            // Nothing unwinds: the function runs and 0 is returned.
            self.push(Inst::CallInd(try_fn, vec![data], false), None);
            result(self, 0);
            return;
        }
        let catch_fn = self.imm(ops[2]);
        let (returned, caught, done) = (self.new_block(), self.new_block(), self.new_block());
        self.push(Inst::CallInd(try_fn, vec![data], false), None);
        self.term(Term::Invoke(returned, caught));
        self.switch_to(returned);
        result(self, 0);
        self.jump(done);
        self.switch_to(caught);
        let exception = self.landing_pad(false, vec![Clause::Catch(None)]);
        self.push(Inst::CallInd(catch_fn, vec![data, exception], false), None);
        result(self, 1);
        self.jump(done);
        self.switch_to(done);
    }

    /// Whether a MIR block is lowered: cleanup blocks only when the crate
    /// unwinds.
    pub fn lowers(&self, data: &mir::BasicBlockData<'tcx>) -> bool {
        !data.is_cleanup || self.unwinds
    }
}
