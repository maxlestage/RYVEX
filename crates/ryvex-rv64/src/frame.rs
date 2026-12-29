//! The frame of a function of RISC-V, 64 and 32 bits.
//!
//! From the arguments on the stack down: the place where a function with
//! variable arguments saves the argument registers ([`Frame::home`]), the
//! registers saved, the slots, the spill slots, the outgoing arguments at
//! the bottom.
//!
//! A function that needs none of it has no frame at all. The others move the
//! stack pointer once, at the entry (twice for a frame of more than 2 KiB,
//! whose registers a single instruction could not reach), and find their
//! frame from it. s0, one more register for the allocator then, points to
//! the top of the frame only in a function that needs it ([`pointer`]).

use crate::inst::*;
use ryvex_codegen::overalign::{self, Place};
use ryvex_codegen::regalloc::{Allocation, Sibling};
use ryvex_codegen::unwind::Cfi;
use ryvex_codegen::{CodeReloc, RelocKind};
use ryvex_ir::{Function, Inst as I, Value};

/// Whether s0 is the frame pointer of the function, below which ra and the
/// s0 of its caller are saved: one that takes memory from the stack when it
/// runs, one that asks for the address of its frame or the one it returns
/// to (both found from the first argument on the stack, as a function whose
/// variable arguments start there also does), and each one where the code
/// keeps the frame pointers ([`ryvex_codegen::frame_pointer`]).
pub fn pointer(f: &Function) -> bool {
    ryvex_codegen::frame_pointer::current()
        || f.uses_dynamic_stack()
        || f.blocks.iter().flat_map(|b| &b.insts).any(|&v| matches!(f.inst(v), I::StackArgs(0)))
}

/// The frame, known once registers are allocated. Its places are counted
/// from its top: the stack pointer at the entry, less `home`.
pub struct Frame {
    pub slot_offsets: Vec<i32>,
    /// The place of each slot (see [`ryvex_codegen::overalign`]): one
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
    /// s0 is the address of the top.
    pub pointer: bool,
    /// The stack pointer moves in the body: s0 reaches the frame.
    pub dynamic: bool,
}

impl Frame {
    /// The frame of `f`, whose slots have these sizes and alignments
    /// (`values`: the index and the value of those of the IR).
    pub fn new(
        f: &Function,
        target: &str,
        slots: &[(u32, u32)],
        values: &[(u32, Value)],
        outgoing: u32,
        alloc: &Allocation,
        rv32: bool,
    ) -> ryvex_codegen::Result<Frame> {
        // Less than 2 GiB: the arguments on the stack are above.
        let limit = overalign::FRAME_LIMIT - (1 << 20);
        overalign::check_frame(target, &f.name, slots, alloc.spill_slots, outgoing, limit)?;
        let (pointer, dynamic) = (pointer(f), f.uses_dynamic_stack());
        // A call writes ra.
        let kept = |r: u8| alloc.written & (1 << r) != 0 || pointer && matches!(r, RA | S0);
        let mut off = 0;
        let mut saved = vec![];
        for r in [RA, S0].into_iter().chain(CALLEE_SAVED).filter(|&r| kept(r)) {
            if rv32 && r < F0 {
                off -= 4;
            } else {
                off = (off - 8) & !7;
            }
            saved.push((r, off));
        }
        // The top is aligned to 16, as the stack pointer: a slot aligned
        // beyond has its address rounded in the bytes it keeps. The copy of
        // the canary of the stack protector is the first below the
        // registers, above the other slots.
        let slot_places: Vec<_> = slots.iter().map(|&(size, align)| overalign::place(size, align, 16)).collect();
        let mut slot_offsets = vec![0; slot_places.len()];
        let mut values = ryvex_codegen::stack_protector::slot_values(values);
        values.resize(slots.len(), Value(u32::MAX));
        for i in ryvex_codegen::stack_protector::slot_order(f, &values, false) {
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
        Ok(Frame { slot_offsets, slot_places, spill_base, saved, size, outgoing, home, pointer, dynamic })
    }

    /// The register that reaches the frame in the body.
    pub fn base(&self) -> u8 {
        if self.dynamic { S0 } else { SP }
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
    /// are saved: these are at offsets of 12 bits.
    fn steps(&self) -> (u32, u32) {
        let whole = self.size + self.home;
        if whole < 2048 { (whole, 0) } else { (2032, whole - 2032) }
    }
}

impl Asm {
    /// The entry of a function, with the rules of call frame information of
    /// each step: from the instruction after the one it describes.
    pub fn prologue(&mut self, frame: &Frame) {
        let (first, rest) = frame.steps();
        if first == 0 {
            return;
        }
        let home = frame.home as i32;
        // The top, from the stack pointer of the first step.
        let top = first as i32 - home;
        self.addi(SP, SP, -(first as i32));
        self.rule(Cfi::DefCfaOffset(first));
        for &(r, off) in &frame.saved {
            self.store_w(if r >= F0 { Width::D } else { Width::X }, r, SP, top + off);
            self.rule(Cfi::Saved(r, (home - off) as u32));
        }
        if frame.pointer {
            self.addi(S0, SP, top);
            self.rule(Cfi::DefCfa(S0, frame.home));
        }
        if rest != 0 {
            self.sub_sp(rest.into());
            if !frame.pointer {
                self.rule(Cfi::DefCfaOffset(first + rest));
            }
        }
    }

    /// The return: the steps of [`Asm::prologue`] undone. The rules of the
    /// unwinder follow each one, and the code after has those of before.
    pub fn epilogue(&mut self, frame: &Frame, to: Option<&Sibling>) {
        let (first, rest) = frame.steps();
        if first == 0 {
            return self.leave(to);
        }
        let top = first as i32 - frame.home as i32;
        self.rule(Cfi::Remember);
        if frame.dynamic {
            self.addi(SP, S0, -top);
        } else {
            self.sub_sp(-i64::from(rest));
        }
        if frame.pointer {
            self.rule(Cfi::DefCfa(SP, first));
        } else if rest != 0 {
            self.rule(Cfi::DefCfaOffset(first));
        }
        for &(r, off) in &frame.saved {
            self.load_w(if r >= F0 { Width::D } else { Width::X }, r, SP, top + off);
            self.rule(Cfi::Restored(r));
        }
        self.addi(SP, SP, first as i32);
        self.rule(Cfi::DefCfaOffset(0));
        self.leave(to);
        self.rule(Cfi::Restore);
    }

    /// `ret`, or the jump that takes its place, `jr t1`: the address of a
    /// function of a name put there first, as `tail` does.
    fn leave(&mut self, to: Option<&Sibling>) {
        match to {
            None => self.word(enc_i(0x67, ZERO, 0, RA, 0)),
            Some(Sibling::Symbol(sym)) => {
                let (offset, symbol) = (self.code.len() as u32, sym.clone());
                self.relocs.push(CodeReloc { offset, kind: RelocKind::RvCall, symbol, addend: 0 });
                self.far(ZERO, T1);
            }
            Some(Sibling::Register(r)) => self.word(enc_i(0x67, ZERO, 0, r.num(), 0)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_codegen::cpu::Features;

    /// Where the frame of the caller is after the code so far: what each
    /// register holds, as a distance from the stack pointer of the entry,
    /// and which registers have the values of the caller.
    struct Machine {
        sp: Option<i64>,
        s0: Option<i64>,
        at: i64,
        /// The registers that have their value of the entry.
        kept: u128,
        /// The register whose value of the entry each place holds.
        memory: std::collections::HashMap<i64, u8>,
    }

    impl Machine {
        /// Runs an instruction of an entry or of a return.
        fn step(&mut self, w: u32) {
            let (rd, rs1, rs2) = ((w >> 7 & 31) as u8, (w >> 15 & 31) as u8, (w >> 20 & 31) as u8);
            let imm = i64::from(w as i32 >> 20);
            let place = |m: &Machine, imm: i64| {
                assert_eq!(rs1, SP, "{w:#010x}");
                m.sp.expect("a known sp") + imm
            };
            match w & 0x7f {
                0x13 => {
                    let from = if rs1 == ZERO {
                        0
                    } else if rs1 == AT {
                        self.at
                    } else {
                        self.address(rs1)
                    };
                    self.set(rd, from + imm);
                }
                0x1b => self.set(rd, self.at + imm),
                0x37 => self.set(rd, i64::from((w & 0xffff_f000) as i32)),
                0x33 => {
                    assert_eq!((rd, rs1, rs2), (SP, SP, AT), "{w:#010x}");
                    let by = if w >> 30 == 1 { -self.at } else { self.at };
                    self.set(SP, self.address(SP) + by);
                }
                0x23 | 0x27 => {
                    let r = rs2 + if w & 4 != 0 { F0 } else { 0 };
                    let at = place(self, i64::from((w as i32 >> 25) << 5 | (w >> 7 & 31) as i32));
                    assert!(self.kept & 1 << r != 0);
                    self.memory.insert(at, r);
                }
                0x03 | 0x07 => {
                    let r = rd + if w & 4 != 0 { F0 } else { 0 };
                    assert_eq!(self.memory.get(&place(self, imm)), Some(&r));
                    self.kept |= 1 << r;
                }
                _ => panic!("{w:#010x}"),
            }
        }

        fn address(&self, r: u8) -> i64 {
            if r == SP { self.sp } else { self.s0.filter(|_| r == S0) }.expect("a known address")
        }

        fn set(&mut self, r: u8, x: i64) {
            match r {
                SP => self.sp = Some(x),
                S0 => {
                    self.s0 = Some(x);
                    self.kept &= !(1 << S0);
                }
                AT => self.at = x,
                _ => panic!("x{r}"),
            }
        }
    }

    /// The code of the entry and of a return of `f`, whose body writes the
    /// registers `written`, checked at each instruction against the rules
    /// told to the unwinder.
    fn check(f: &str, slots: &[(u32, u32)], outgoing: u32, written: u128, rv32: bool) -> (Frame, Vec<u8>) {
        let f = ryvex_ir::parse::function(f).unwrap();
        let alloc = Allocation { written, spill_slots: 3 * (slots.len() as u32 / 2), spilled: 0, homes: None };
        let frame = Frame::new(&f, "RISC-V", slots, &[], outgoing, &alloc, rv32).unwrap();
        let both = |cpu: Features| {
            ryvex_codegen::cpu::with(cpu, || {
                let mut asm = if rv32 { Asm::rv32(0, vec![]) } else { Asm::new(0, vec![]) };
                asm.prologue(&frame);
                let body = asm.code.len();
                asm.epilogue(&frame, None);
                (asm, body)
            })
        };
        let (asm, body) = both(Features::NO_C);
        // The instructions of 16 bits: the same rules after each one.
        let (short, short_body) = both(Features::BASELINE);
        let mut places = vec![0];
        while *places.last().unwrap() < short.code.len() {
            let at = *places.last().unwrap();
            places.push(at + if short.code[at] & 3 == 3 { 4 } else { 2 });
        }
        assert_eq!((places.len() - 1, places[body / 4]), (asm.code.len() / 4, short_body));
        let moved: Vec<_> = asm.unwind.cfi.iter().map(|(at, rule)| (places[*at as usize / 4] as u32, rule)).collect();
        assert_eq!(moved, short.unwind.cfi.iter().map(|(at, rule)| (*at, rule)).collect::<Vec<_>>());
        let entry = Machine { sp: Some(0), s0: None, at: 0, kept: !0, memory: Default::default() };
        let mut m = entry;
        let mut rules = asm.unwind.cfi.iter().peekable();
        // The address of the frame of the caller, and the places of its
        // registers from there.
        let mut cfa = (SP, 0u32);
        let mut saved: Vec<(u8, u32)> = vec![];
        for at in (0..asm.code.len()).step_by(4) {
            if at == body {
                // The body: everything it writes is lost, sp moves.
                let lost = CALLEE_SAVED.iter().chain(&[RA, S0]).fold(0, |m, &r| m | 1 << r);
                m.kept &= !(written & lost);
                if frame.dynamic {
                    m.sp = Some(-123_456);
                } else {
                    assert_eq!(m.sp, Some(-i64::from(frame.size + frame.home)));
                }
            }
            while let Some((_, rule)) = rules.next_if(|r| r.0 as usize <= at) {
                match *rule {
                    Cfi::DefCfa(r, off) => cfa = (r, off),
                    Cfi::DefCfaOffset(off) => cfa.1 = off,
                    Cfi::Saved(r, below) => saved.push((r, below)),
                    Cfi::Restored(r) => saved.retain(|s| s.0 != r),
                    Cfi::Remember => {}
                    _ => panic!("{rule:?}"),
                }
            }
            assert_eq!(m.address(cfa.0) + i64::from(cfa.1), 0, "at {at}: {:?}", asm.unwind.cfi);
            for r in [RA, S0].into_iter().chain(CALLEE_SAVED) {
                match saved.iter().find(|s| s.0 == r) {
                    Some(&(_, below)) => assert_eq!(m.memory.get(&-i64::from(below)), Some(&r), "x{r} at {at}"),
                    None => assert!(m.kept & 1 << r != 0, "x{r} at {at}"),
                }
            }
            if at + 4 < asm.code.len() {
                m.step(u32::from_le_bytes(asm.code[at..at + 4].try_into().unwrap()));
            }
        }
        // `ret`, the stack pointer and every register as at the entry.
        assert_eq!(asm.code[asm.code.len() - 4..], 0x0000_8067u32.to_le_bytes());
        assert_eq!((m.sp, m.kept), (Some(0), !0));
        // Each thing in its place, none over another.
        let mut places: Vec<(i32, i32)> = vec![(-(frame.size as i32), outgoing as i32)];
        places.extend(frame.saved.iter().map(|&(r, at)| (at, if rv32 && r < F0 { 4 } else { 8 })));
        places.extend(slots.iter().zip(&frame.slot_offsets).map(|(s, &at)| (at, s.0 as i32)));
        places.extend((0..alloc.spill_slots).map(|i| (frame.spill_base - 8 * (i as i32 + 1), 8)));
        places.sort_unstable();
        places.push((0, 0));
        assert!(places.windows(2).all(|p| p[0].0 + p[0].1 <= p[1].0), "{places:?}");
        for (at, &(_, align)) in frame.slot_offsets.iter().zip(slots) {
            assert_eq!(at % align.min(16) as i32, 0);
        }
        (frame, asm.code)
    }

    #[test]
    fn the_rules_follow_each_step() {
        let plain = "fn @f() {\nb0:\n  ret\n}";
        let variadic = "fn @f() {\nb0:\n  v0:ptr = stackargs 56\n  ret\n}";
        let address = "fn @f() {\nb0:\n  v0:ptr = stackargs 0\n  ret\n}";
        let dynamic = "fn @f(i64) {\nb0:\n  v0:i64 = param 0\n  v1:ptr = alloca v0, 16\n  ret\n}";
        let calls = CALLER_SAVED;
        let some = 1 << S0 | 1 << S1 | 1 << 20 | 1 << (F0 + 8) | 1 << (F0 + 27);
        for rv32 in [false, true] {
            for f in [plain, variadic, address, dynamic] {
                for slots in [&[][..], &[(8, 8)], &[(1, 1), (24, 16), (3000, 8)], &[(70_000, 4), (4, 4)]] {
                    for outgoing in [0, 8, 40] {
                        for written in [0, calls, some, calls | some] {
                            let (frame, code) = check(f, slots, outgoing, written, rv32);
                            let pointer = f == address || f == dynamic;
                            assert_eq!((frame.pointer, frame.dynamic), (pointer, f == dynamic));
                            // Nothing at all but `ret` for a function that
                            // needs no frame.
                            let bare = f == plain && slots.is_empty() && outgoing == 0 && written & !calls == 0;
                            assert_eq!(code.len() == 4, bare && written == 0);
                            // ra is saved where a call writes it.
                            let ra = frame.saved.iter().any(|s| s.0 == RA);
                            assert_eq!(ra, pointer || written & 1 << RA != 0);
                        }
                    }
                }
            }
        }
        // A frame pointer in every function: the return address, then the
        // pointer of the caller, right below what it points to.
        ryvex_codegen::frame_pointer::with(true, || {
            assert_eq!(check(plain, &[], 0, 0, false).0.saved, [(RA, -8), (S0, -16)]);
            assert_eq!(check(plain, &[], 0, some, true).0.saved[..2], [(RA, -4), (S0, -8)]);
        });
    }
}
