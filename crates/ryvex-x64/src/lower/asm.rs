//! Inline assembly: its operands go to the registers chosen for them before
//! the statement, and leave them after, as those of a call.

use super::*;
use ryvex_asm::Machine;
use ryvex_asm::assign::Pool;
use ryvex_asm::statement::{Target, prepare};

/// The registers a statement may be given: those a call overwrites first.
/// r10, r11, xmm14 and xmm15 (r10, r11, xmm4 and xmm5 for Windows), which
/// hold for an instruction the values that are in memory, come last: they
/// are written last before the statement, and read first after it.
const SYSV: Pool<'static> = Pool {
    ints: &[RAX, RCX, RDX, RSI, RDI, R8, R9, RBX, R12, R13, R14, R15, R10, R11],
    vectors: &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
};
const WIN64: Pool<'static> = Pool {
    ints: &[RAX, RCX, RDX, R8, R9, RBX, RSI, RDI, R12, R13, R14, R15, R10, R11],
    vectors: &[0, 1, 2, 3, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 4, 5],
};

/// `reserved`: the registers a statement may not change.
fn target(conv: Conv, reserved: &'static [u8], symbols: bool) -> Target<'static> {
    let pool = if conv == Conv::Win64 { WIN64 } else { SYSV };
    Target { machine: Machine::X86_64, pool, reserved, frame: true, symbols }
}

/// Refuses the inline assembly of `f` that cannot be encoded: `pointer`,
/// rbp is its frame pointer; `symbols`, its text may name symbols.
pub fn check(f: &ryvex_ir::Function, conv: Conv, pointer: bool, symbols: bool) -> ryvex_codegen::Result<()> {
    let target = target(conv, if pointer { &[RBP] } else { &[] }, symbols);
    ryvex_asm::statement::check(&target, f).map_err(ryvex_codegen::Error)
}

impl Lower<'_> {
    pub(super) fn asm(&mut self, v: Value, asm: &ryvex_ir::Asm) {
        // What is left of an empty statement: the order of the instructions
        // is already given.
        if ryvex_codegen::asm::is_barrier(asm) {
            return;
        }
        let statement =
            prepare(&target(self.conv, &[], true), &self.p.func, asm).expect("a statement checked before lowering");
        // The scratch registers last: the copies before may use them.
        let scratch = |r: Reg| match r.num() {
            R10 | 20 | 30 => 1,
            R11 | 21 | 31 => 2,
            _ => 0,
        };
        let mut inputs: Vec<(Type, Reg, Reg)> = vec![];
        for &(x, r) in &statement.inputs {
            let src = self.reg(x);
            inputs.push((self.ty(x), asm_reg(r), src));
        }
        inputs.sort_by_key(|i| scratch(i.1));
        for &(t, dst, src) in &inputs {
            self.mov(t, dst, src);
        }
        let slots = statement
            .slots()
            .map(|s| (s, self.slot_values.iter().position(|&x| x == s).expect("a slot lowered before") as u32))
            .collect();
        let defs: Vec<Reg> = statement.outputs.iter().map(|&(_, r)| asm_reg(r)).collect();
        let wide = asm.operands.iter().any(|o| match o {
            ryvex_ir::AsmOperand::Out { ty, .. } => ty.is_wide(),
            ryvex_ir::AsmOperand::In { value, .. } | ryvex_ir::AsmOperand::Tied { value, .. } => {
                self.ty(*value).is_wide()
            }
            ryvex_ir::AsmOperand::Mem { .. } => false,
        });
        let clobbers = statement.clobbers.iter().fold(0, |m, &r| m | 1u128 << asm_reg(r).num());
        let outputs = statement.outputs.clone();
        let mut uses: Vec<Reg> = inputs.iter().map(|i| i.1).collect();
        uses.dedup();
        self.e(Inst::Asm(Box::new(Inline { statement, slots, uses, defs, clobbers, wide })));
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
                values.push((x, t, asm_reg(r)));
            }
        }
        // The scratch registers first: a copy after may use them.
        values.sort_by_key(|x| match scratch(x.2) {
            0 => 3,
            n => n,
        });
        for &(x, t, src) in &values {
            let d = self.reg(x);
            self.mov(t, d, src);
        }
        for &(x, t, _) in &values {
            if matches!(t, Type::I8 | Type::I16 | Type::I32) {
                let d = self.reg(x);
                match t {
                    Type::I32 => self.e(Inst::Mov { s: Size::D, dst: d, src: d }),
                    _ => self.narrow(d, t),
                }
            }
        }
    }
}
