//! Inline assembly: its operands go to the registers chosen for them before
//! the statement, and leave them after, as those of a call.

use super::*;
use ryvex_asm::Machine;
use ryvex_asm::assign::{Pool, Reg as Named};
use ryvex_asm::statement::{Target, prepare};

/// The registers a statement may be given. esi and edi, which hold for an
/// instruction the values that are in memory, come after the others.
const INTS: [u8; 6] = [EAX, ECX, EDX, EBX, ESI, EDI];
/// Without ebx, for the global offset table.
const INTS_GOT: [u8; 5] = [EAX, ECX, EDX, ESI, EDI];
/// Without esi either, the base of the frame.
const INTS_BASE: [u8; 5] = [EAX, ECX, EDX, EBX, EDI];
const INTS_GOT_BASE: [u8; 4] = [EAX, ECX, EDX, EDI];

/// What the function keeps in registers.
#[derive(Clone, Copy, Debug)]
pub struct AsmRegisters {
    /// Position-independent code: ebx may hold the address of the global
    /// offset table.
    pub pic: bool,
    /// ebp is the frame pointer.
    pub pointer: bool,
    /// esi is the base of the frame.
    pub base: bool,
}

fn target(AsmRegisters { pic, pointer, base }: AsmRegisters) -> Target<'static> {
    let ints: &[u8] = match (pic, base) {
        (false, false) => &INTS,
        (true, false) => &INTS_GOT,
        (false, true) => &INTS_BASE,
        (true, true) => &INTS_GOT_BASE,
    };
    let reserved: &[u8] = match (pointer, base) {
        (_, true) => &[EBP, ESI],
        (true, _) => &[EBP],
        _ => &[],
    };
    let pool = Pool { ints, vectors: &[0, 1, 2, 3, 4, 5, 6, 7] };
    // An address of 16 bits is no relocation of a function: in the mode of
    // 16 bits, those of symbols are in registers.
    let by_name = !pic && !cpu::current().has(cpu::Features::HALF);
    Target { machine: Machine::I686, pool, reserved, frame: true, symbols: true, by_name }
}

/// Refuses the inline assembly of `f` that cannot be encoded.
pub fn check(f: &Function, registers: AsmRegisters) -> ryvex_codegen::Result<()> {
    ryvex_asm::statement::check(&target(registers), f).map_err(ryvex_codegen::Error)
}

fn physical(r: Named) -> Reg {
    match r {
        Named::Int(n) => Reg::phys(n),
        Named::Vector(n) => Reg::phys(XMM0 + n),
    }
}

/// The scratch registers, in the order the allocator takes them (edi alone
/// where esi is the base of the frame); 0 for the others.
fn scratch(r: Reg) -> u8 {
    match r.num() {
        ESI => 1,
        EDI => 2,
        n if n == XMM0 + 6 => 1,
        n if n == XMM0 + 7 => 2,
        _ => 0,
    }
}

impl Lower<'_> {
    pub(super) fn asm(&mut self, v: Value, asm: &ryvex_ir::Asm) {
        // What is left of an empty statement: the order of the instructions
        // is already given.
        if ryvex_codegen::asm::is_barrier(asm) {
            return;
        }
        let statement =
            prepare(&target(self.assembly), &self.p.func, asm).expect("a statement checked before lowering");
        let mut inputs: Vec<(Type, Reg, Reg)> = vec![];
        for &(x, r) in &statement.inputs {
            let src = self.reg(x);
            inputs.push((self.ty(x), physical(r), src));
        }
        // The scratch registers last: the copies before may use them. ebx
        // after all the others: in position-independent code, it holds the
        // address of the global offset table, from which the allocator may
        // compute one of them.
        inputs.sort_by_key(|i| (i.1.num() == EBX, scratch(i.1)));
        for &(t, dst, src) in &inputs {
            self.mov_t(t, dst, src);
        }
        let slots = statement
            .slots()
            .map(|s| (s, self.slot_values.iter().find(|x| x.1 == s).expect("a slot lowered before").0))
            .collect();
        let defs: Vec<Reg> = statement.outputs.iter().map(|&(_, r)| physical(r)).collect();
        let clobbers = statement.clobbers.iter().fold(0, |m, &r| m | 1u128 << physical(r).num());
        let outputs = statement.outputs.clone();
        let mut uses: Vec<Reg> = inputs.iter().map(|i| i.1).collect();
        uses.dedup();
        let wrote = clobbers & 1 << EBX != 0 || uses.iter().chain(&defs).any(|r| r.num() == EBX);
        self.e(Inst::Asm(Box::new(Inline { statement, slots, uses, defs, clobbers })));
        // The values: the statement is the first output, each of the others
        // is read by a `result`.
        let f = &self.p.func;
        let mut values: Vec<(Value, Type, Reg)> = vec![];
        for &x in f.blocks.iter().flat_map(|b| &b.insts) {
            let n = match f.inst(x) {
                _ if x == v => 0,
                I::Result(c, n) if *c == v => *n,
                _ => continue,
            };
            if let Some(&(t, r)) = outputs.get(n as usize) {
                values.push((x, t, physical(r)));
            }
        }
        // The scratch registers first: a copy after may use them.
        values.sort_by_key(|x| match scratch(x.2) {
            0 => 3,
            n => n,
        });
        for &(x, t, src) in &values {
            let d = self.reg(x);
            self.mov_t(t, d, src);
        }
        for &(x, t, _) in &values {
            let d = self.reg(x);
            self.narrow(d, t);
        }
        if self.assembly.pic && wrote {
            self.e(Inst::GotAgain);
        }
    }
}
