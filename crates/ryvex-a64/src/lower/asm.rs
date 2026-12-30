//! Inline assembly: its operands go to the registers chosen for them before
//! the statement, and leave them after, as those of a call. Those of a
//! statement of one instruction are in the registers the allocator gives
//! them ([`is_free`]), as those of the instructions of the backend: the
//! functions of `<arm_neon.h>` are such statements.

use super::*;
use ryvex_asm::Machine;
use ryvex_asm::assign::{Pool, Reg as Named};
use ryvex_asm::gotos::Goto;
use ryvex_asm::statement::{Statement, Target, is_free, keeps_leaf, prepare};
use ryvex_codegen::regalloc::Access;
use ryvex_ir::{AsmOperand, AsmPlace};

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
    Target { machine: Machine::Aarch64, pool: POOL, reserved: &[FP], frame: false, symbols, by_name: false }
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
            let empty = Inline {
                statement: None,
                uses: vec![],
                defs: vec![],
                free: vec![],
                computation: false,
                calm: true,
                clobbers: 0,
                labels: vec![],
            };
            return self.e(Inst::Asm(Box::new(empty)));
        }
        let statement = prepare(&target(true), &self.p.func, asm).expect("a statement checked before lowering");
        if is_free(Machine::Aarch64, asm) {
            return self.free_asm(v, asm, statement);
        }
        let uses = self.asm_inputs(&statement);
        let defs: Vec<Reg> = statement.outputs.iter().map(|&(_, r)| physical(r)).collect();
        // sp is no register of the allocator, nor xzr: 31 is none here.
        let clobbers = statement.clobbers.iter().fold(0, |m, &r| m | 1u128 << physical(r).num());
        let outputs = statement.outputs.clone();
        self.e(Inst::Asm(Box::new(Inline {
            statement: Some(statement),
            uses,
            defs,
            free: vec![],
            computation: false,
            calm: keeps_leaf(asm),
            clobbers,
            labels: vec![],
        })));
        let values = self.asm_values(v, outputs.len()).into_iter();
        let mut values: Vec<(Value, Type, Reg)> =
            values.map(|(x, n)| (x, outputs[n].0, physical(outputs[n].1))).collect();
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

    /// The statement that ends a block, which jumps to others.
    pub(super) fn goto(&mut self, g: &Goto) {
        let (machine, asm) = (Machine::Aarch64, &g.asm);
        let statement = g.prepare(&target(true), &self.p.func).expect("a statement checked before lowering");
        let labels = g.labels.iter().map(|&b| self.block_index(b)).collect();
        let (mut uses, mut free) = (vec![], vec![]);
        // The allocator has two registers for those that are in memory.
        if is_free(machine, asm) && statement.inputs.len() <= 2 {
            for (i, o) in asm.operands.iter().enumerate() {
                if let AsmOperand::In { value, .. } | AsmOperand::Mem { addr: value, .. } = o
                    && statement.register(i).is_some()
                {
                    free.push((i, self.reg(*value), Access::Use));
                }
            }
        } else {
            uses = self.asm_inputs(&statement);
        }
        let clobbers = statement.clobbers.iter().fold(0, |m, &r| m | 1u128 << physical(r).num());
        self.e(Inst::Asm(Box::new(Inline {
            statement: Some(statement),
            uses,
            defs: vec![],
            free,
            computation: false,
            calm: false,
            clobbers,
            labels,
        })));
        let target = self.block_index(g.next);
        self.e(Inst::B { target })
    }

    /// Puts what a statement reads in the registers it wants, and gives them.
    fn asm_inputs(&mut self, statement: &Statement) -> Vec<Reg> {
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
        let mut uses: Vec<Reg> = inputs.iter().map(|i| i.1).collect();
        uses.dedup();
        uses
    }

    /// The values of a statement of `outputs` outputs that something may
    /// read, with the number of the output of each: the statement itself is
    /// the first, each of the others is read by a `result`.
    fn asm_values(&self, v: Value, outputs: usize) -> Vec<(Value, usize)> {
        let mut values: Vec<(Value, usize)> = (outputs > 0).then_some((v, 0)).into_iter().collect();
        if outputs > 1 {
            let f = &self.p.func;
            for &x in f.blocks.iter().flat_map(|b| &b.insts) {
                if let I::Result(c, n) = f.inst(x)
                    && *c == v
                    && (*n as usize) < outputs
                {
                    values.push((x, *n as usize));
                }
            }
        }
        values
    }

    /// A statement whose operands may be in any registers of their classes.
    fn free_asm(&mut self, v: Value, asm: &ryvex_ir::Asm, statement: Statement) {
        let mut results: Vec<Option<Reg>> = vec![None; statement.outputs.len()];
        let values = self.asm_values(v, results.len());
        for &(x, n) in &values {
            // (Two `result`s of one output: copies after.)
            if results[n].is_none() {
                results[n] = Some(self.reg(x));
            }
        }
        let mut free: Vec<(usize, Reg, Access)> = vec![];
        let mut output = 0;
        for (i, o) in asm.operands.iter().enumerate() {
            match o {
                AsmOperand::Out { ty, .. } => {
                    let d = results[output].unwrap_or_else(|| self.tmp(class(*ty)));
                    results[output] = Some(d);
                    output += 1;
                    free.push((i, d, Access::Def));
                }
                AsmOperand::In { place: AsmPlace::Constant(_), .. } => {}
                AsmOperand::In { value, .. } | AsmOperand::Mem { addr: value, .. } => {
                    if statement.register(i).is_some() {
                        let r = self.reg(*value);
                        free.push((i, r, Access::Use));
                    }
                }
                AsmOperand::Tied { value, to } => {
                    let src = self.reg(*value);
                    let (_, d, access) =
                        free.iter_mut().find(|x| x.0 == *to as usize).expect("an output before what is tied to it");
                    *access = Access::UseDef;
                    let d = *d;
                    self.mov(self.ty(*value), d, src);
                }
            }
        }
        let types: Vec<Type> = statement.outputs.iter().map(|o| o.0).collect();
        let (uses, defs, computation, calm) = (vec![], vec![], asm.is_computation(), keeps_leaf(asm));
        let inline =
            Inline { statement: Some(statement), uses, defs, free, computation, calm, clobbers: 0, labels: vec![] };
        self.e(Inst::Asm(Box::new(inline)));
        for &(x, n) in &values {
            let (d, src) = (self.reg(x), results[n].expect("a register for each output"));
            if d != src {
                self.mov(types[n], d, src);
            }
        }
        for &(x, n) in &values {
            let d = self.reg(x);
            self.canonical(d, types[n]);
        }
    }
}
