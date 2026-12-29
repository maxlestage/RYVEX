//! The frame of a function of RISC-V, 64 and 32 bits
//! ([`ryvex_codegen::frame`]): its entry and its returns. s0 is the frame
//! pointer, in the functions that need one.

use crate::inst::*;
pub use ryvex_codegen::frame::{Frame, pointer};
use ryvex_codegen::frame::{Moves, Wanted};
use ryvex_codegen::regalloc::{Allocation, Sibling};
use ryvex_codegen::unwind::Cfi;
use ryvex_codegen::{CodeReloc, RelocKind};
use ryvex_ir::{Function, Value};

/// The frame of `f`, whose slots have these sizes and alignments
/// (`values`: the index and the value of those of the IR).
pub fn of(
    f: &Function,
    target: &str,
    slots: &[(u32, u32)],
    values: &[(u32, Value)],
    outgoing: u32,
    alloc: &Allocation,
    rv32: bool,
) -> ryvex_codegen::Result<Frame> {
    // A call writes ra.
    let pointer = pointer(f);
    let kept = |r: u8| alloc.written & (1 << r) != 0 || pointer && matches!(r, RA | S0);
    let saved = [RA, S0].into_iter().chain(CALLEE_SAVED).filter(|&r| kept(r));
    let saved = saved.map(|r| (r, if rv32 && r < F0 { 4 } else { 8 })).collect();
    Frame::new(f, Wanted { target, slots, values, outgoing, saved, reach: 2048 }, alloc)
}

impl Moves for Asm {
    const SP: u8 = SP;
    const FP: u8 = S0;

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
    /// The return: the steps of [`Moves::enter`] undone.
    pub fn epilogue(&mut self, frame: &Frame, to: Option<&Sibling>) {
        self.exit(frame, |asm, bytes| {
            if bytes != 0 {
                asm.addi(SP, SP, bytes);
                asm.rule(Cfi::DefCfaOffset(0));
            }
            asm.leave(to)
        })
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
        let frame = of(&f, "RISC-V", slots, &[], outgoing, &alloc, rv32).unwrap();
        let both = |cpu: Features| {
            ryvex_codegen::cpu::with(cpu, || {
                let mut asm = if rv32 { Asm::rv32(0, vec![]) } else { Asm::new(0, vec![]) };
                asm.enter(&frame);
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
