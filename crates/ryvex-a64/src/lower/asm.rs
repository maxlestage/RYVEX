//! Inline assembly: its operands go to the registers chosen for them before
//! the statement, and leave them after, as those of a call.

use super::*;
use ryvex_asm::Machine;
use ryvex_asm::assign::{Pool, Reg as Named};
use ryvex_asm::statement::{Target, prepare};

/// The registers a statement may be given: those a call overwrites first.
/// x16, x17, v30 and v31, which hold for an instruction the values that are
/// in memory, are only taken by their names, as x15 and x18 are.
const POOL: Pool<'static> = Pool {
    ints: &[9, 10, 11, 12, 13, 14, 0, 1, 2, 3, 4, 5, 6, 7, 8, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28],
    vectors: &[
        0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 8, 9, 10, 11, 12, 13, 14, 15,
    ],
};

fn target(symbols: bool) -> Target<'static> {
    // The place of a slot of the frame may be too far for the instruction:
    // its address goes to a register.
    Target { machine: Machine::Aarch64, pool: POOL, reserved: &[FP], frame: false, symbols }
}

/// Refuses the inline assembly of `f` that cannot be encoded; `symbols`: its
/// text may name symbols.
pub fn check(f: &ryvex_ir::Function, symbols: bool) -> ryvex_codegen::Result<()> {
    ryvex_asm::statement::check(&target(symbols), f).map_err(ryvex_codegen::Error)
}

fn physical(r: Named) -> Reg {
    match r {
        Named::Int(n) => Reg::phys(n),
        Named::Vector(n) => Reg::phys(V0 + n),
    }
}

/// The scratch registers, in the order the allocator takes them, then the
/// one of the assembler, which a load or a store far in the frame takes, that
/// of a scratch register included; 0 for the others.
fn scratch(r: Reg) -> u8 {
    match r.num() {
        IP0 => 1,
        IP1 => 2,
        n if n == V0 + 30 => 1,
        n if n == V0 + 31 => 2,
        AT => 3,
        _ => 0,
    }
}

impl Lower<'_> {
    pub(super) fn asm(&mut self, v: Value, asm: &ryvex_ir::Asm) {
        // What is left of an empty statement keeps the loads and the stores
        // around it in their order.
        if ryvex_codegen::asm::is_barrier(asm) {
            let empty = Inline { statement: None, uses: vec![], defs: vec![], clobbers: 0 };
            return self.e(Inst::Asm(Box::new(empty)));
        }
        let statement = prepare(&target(true), &self.p.func, asm).expect("a statement checked before lowering");
        let mut inputs: Vec<(Type, Reg, Reg)> = vec![];
        for &(x, r) in &statement.inputs {
            let src = self.reg(x);
            inputs.push((self.ty(x), physical(r), src));
        }
        // The scratch registers last: the copies before may use them.
        inputs.sort_by_key(|i| scratch(i.1));
        for &(t, dst, src) in &inputs {
            self.mov(t, dst, src);
        }
        let defs: Vec<Reg> = statement.outputs.iter().map(|&(_, r)| physical(r)).collect();
        // sp is no register of the allocator, nor xzr: 31 is none here.
        let clobbers = statement.clobbers.iter().fold(0, |m, &r| m | 1u128 << physical(r).num());
        let outputs = statement.outputs.clone();
        let mut uses: Vec<Reg> = inputs.iter().map(|i| i.1).collect();
        uses.dedup();
        self.e(Inst::Asm(Box::new(Inline { statement: Some(statement), uses, defs, clobbers })));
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
        // The scratch registers first: a copy after may use them, and that of
        // the assembler before them all.
        values.sort_by_key(|x| match scratch(x.2) {
            0 => 3,
            3 => 0,
            n => n,
        });
        for &(x, t, src) in &values {
            let d = self.reg(x);
            if src.num() == SP {
                self.e(Inst::ReadSp { dst: d });
            } else {
                self.mov(t, d, src);
            }
        }
        for &(x, t, _) in &values {
            let d = self.reg(x);
            self.canonical(d, t);
        }
    }
}
