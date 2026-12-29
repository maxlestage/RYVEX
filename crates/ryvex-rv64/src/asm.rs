//! Inline assembly, for RISC-V 64 and 32: its operands go to the registers
//! chosen for them before the statement, and leave them after, as those of a
//! call. Those of a statement of one instruction are in the registers the
//! allocator gives them ([`is_free`]).

use crate::inst::*;
use ryvex_asm::Machine;
use ryvex_asm::assign::{Pool, Reg as Named};
use ryvex_asm::gotos::Goto;
use ryvex_asm::statement::{Statement, Target, is_free, prepare};
use ryvex_codegen::prepare::Prepared;
use ryvex_codegen::regalloc::{Access, Class, Reg};
use ryvex_ir::{Asm, AsmOperand, AsmPlace, Block, Function, Inst as I, Type, Value};

/// The registers a statement may be given: those a call overwrites first,
/// from the last of its arguments. t3 to t6, ft10 and ft11, which hold for an
/// instruction the values that are in memory and the far addresses, are only
/// taken by their names.
const POOL: Pool<'static> = Pool {
    ints: &[T0, T1, T2, 17, 16, 15, 14, 13, 12, 11, 10, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27],
    vectors: &[
        0, 1, 2, 3, 4, 5, 6, 7, 28, 29, 17, 16, 15, 14, 13, 12, 11, 10, 8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    ],
};

/// The backend for a machine of 64 bits, or of 32, and a function whose
/// frame pointer is s0 (`pointer`), or not.
fn target(rv32: bool, pointer: bool) -> Target<'static> {
    Target {
        machine: if rv32 { Machine::Riscv32 } else { Machine::Riscv64 },
        pool: POOL,
        // The zeros, the pointers of the data and of the thread, that of the
        // frame.
        reserved: if pointer { &[ZERO, 3, 4, S0] } else { &[ZERO, 3, 4] },
        // The place of a slot of the frame may be too far for the
        // instruction: its address goes to a register.
        frame: false,
        symbols: true,
        by_name: false,
    }
}

/// Refuses the inline assembly of `f` that cannot be encoded.
pub fn check(f: &Function, rv32: bool) -> ryvex_codegen::Result<()> {
    ryvex_asm::statement::check(&target(rv32, crate::frame::pointer(f)), f).map_err(ryvex_codegen::Error)
}

fn physical(r: Named) -> Reg {
    match r {
        Named::Int(n) => Reg::phys(n),
        Named::Vector(n) => Reg::phys(F0 + n),
    }
}

/// The scratch registers, in the order the allocator takes them, then the
/// one of far addresses, which a load or a store far in the frame takes, that
/// of a scratch register included; 0 for the others.
fn scratch(r: Reg) -> u8 {
    match r.num() {
        T5 => 1,
        T6 => 2,
        n if n == F0 + 30 => 1,
        n if n == F0 + 31 => 2,
        AT => 3,
        _ => 0,
    }
}

/// What the instruction selection of a machine does for a statement.
pub trait Selection {
    fn function(&self) -> &Function;
    /// The register of a value.
    fn register(&mut self, v: Value) -> Reg;
    fn temporary(&mut self, class: Class) -> Reg;
    fn emit(&mut self, inst: Inst);
    /// Brings a value just written to the form of its type.
    fn canonical(&mut self, d: Reg, t: Type);
}

fn class(t: Type) -> Class {
    if t.is_float() { Class::Float } else { Class::Int }
}

fn copy(t: Type, dst: Reg, src: Reg) -> Inst {
    if t.is_float() { Inst::FMov { dst, src } } else { Inst::Mov { dst, src } }
}

/// The instructions of the statement `v`, checked before.
pub fn lower(l: &mut impl Selection, v: Value, asm: &Asm, rv32: bool) {
    // What is left of an empty statement: nothing moves over it here.
    if ryvex_codegen::asm::is_barrier(asm) {
        return;
    }
    let target = target(rv32, crate::frame::pointer(l.function()));
    let statement = prepare(&target, l.function(), asm).expect("a statement checked before lowering");
    if is_free(target.machine, asm) {
        return free(l, v, asm, statement);
    }
    let uses = inputs(l, &statement);
    let defs: Vec<Reg> = statement.outputs.iter().map(|&(_, r)| physical(r)).collect();
    let clobbers = statement.clobbers.iter().fold(0, |m, &r| m | 1u128 << physical(r).num());
    let outputs = statement.outputs.clone();
    l.emit(Inst::Asm(Box::new(Inline { statement, uses, defs, free: vec![], clobbers, labels: vec![] })));
    let mut values: Vec<(Value, Type, Reg)> = values(l.function(), v, outputs.len())
        .into_iter()
        .map(|(x, n)| (x, outputs[n].0, physical(outputs[n].1)))
        .collect();
    // The scratch registers first: a copy after may use them, and that of
    // the far addresses before them all.
    values.sort_by_key(|x| match scratch(x.2) {
        0 => 3,
        3 => 0,
        n => n,
    });
    for &(x, t, src) in &values {
        let dst = l.register(x);
        l.emit(if src.num() == SP { Inst::ReadSp { dst } } else { copy(t, dst, src) });
    }
    for &(x, t, _) in &values {
        let d = l.register(x);
        l.canonical(d, t);
    }
}

/// The end of the block `b` of `p`, if it is a statement that jumps to
/// blocks itself.
pub fn at_end(p: &Prepared, b: Block, rv32: bool) -> Option<Goto> {
    let machine = if rv32 { Machine::Riscv32 } else { Machine::Riscv64 };
    ryvex_asm::gotos::at_end(machine, &p.func, b, &p.uses).filter(|_| p.latch[b.index()].is_none())
}

/// The statement that ends a block, whose labels are the blocks `labels`.
pub fn goto(l: &mut impl Selection, g: &Goto, labels: Vec<usize>, rv32: bool) {
    let (target, asm) = (target(rv32, crate::frame::pointer(l.function())), &g.asm);
    let statement = g.prepare(&target, l.function()).expect("a statement checked before lowering");
    let (mut uses, mut free) = (vec![], vec![]);
    // The allocator has two registers for those that are in memory.
    if is_free(target.machine, asm) && statement.inputs.len() <= 2 {
        for (i, o) in asm.operands.iter().enumerate() {
            if let AsmOperand::In { value, .. } | AsmOperand::Mem { addr: value, .. } = o
                && statement.register(i).is_some()
            {
                free.push((i, l.register(*value), Access::Use));
            }
        }
    } else {
        uses = inputs(l, &statement);
    }
    let clobbers = statement.clobbers.iter().fold(0, |m, &r| m | 1u128 << physical(r).num());
    l.emit(Inst::Asm(Box::new(Inline { statement, uses, defs: vec![], free, clobbers, labels })));
}

/// Puts what a statement reads in the registers it wants, and gives them.
fn inputs(l: &mut impl Selection, statement: &Statement) -> Vec<Reg> {
    let mut inputs: Vec<(Type, Reg, Reg)> = vec![];
    for &(x, r) in &statement.inputs {
        let src = l.register(x);
        inputs.push((l.function().value_type(x), physical(r), src));
    }
    // The scratch registers last: the copies before may use them.
    inputs.sort_by_key(|i| scratch(i.1));
    for &(t, dst, src) in &inputs {
        l.emit(copy(t, dst, src));
    }
    let mut uses: Vec<Reg> = inputs.iter().map(|i| i.1).collect();
    uses.dedup();
    uses
}

/// The values of a statement of `outputs` outputs that something may read,
/// with the number of the output of each: the statement itself is the first,
/// each of the others is read by a `result`.
fn values(f: &Function, v: Value, outputs: usize) -> Vec<(Value, usize)> {
    let mut values: Vec<(Value, usize)> = (outputs > 0).then_some((v, 0)).into_iter().collect();
    if outputs > 1 {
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
fn free(l: &mut impl Selection, v: Value, asm: &Asm, statement: Statement) {
    let mut results: Vec<Option<Reg>> = vec![None; statement.outputs.len()];
    let values = values(l.function(), v, results.len());
    for &(x, n) in &values {
        // (Two `result`s of one output: copies after.)
        if results[n].is_none() {
            results[n] = Some(l.register(x));
        }
    }
    let mut free: Vec<(usize, Reg, Access)> = vec![];
    let mut output = 0;
    for (i, o) in asm.operands.iter().enumerate() {
        match o {
            AsmOperand::Out { ty, .. } => {
                let d = results[output].unwrap_or_else(|| l.temporary(class(*ty)));
                results[output] = Some(d);
                output += 1;
                free.push((i, d, Access::Def));
            }
            AsmOperand::In { place: AsmPlace::Constant(_), .. } => {}
            AsmOperand::In { value, .. } | AsmOperand::Mem { addr: value, .. } => {
                if statement.register(i).is_some() {
                    let r = l.register(*value);
                    free.push((i, r, Access::Use));
                }
            }
            AsmOperand::Tied { value, to } => {
                let src = l.register(*value);
                let (_, d, access) =
                    free.iter_mut().find(|x| x.0 == *to as usize).expect("an output before what is tied to it");
                *access = Access::UseDef;
                let d = *d;
                l.emit(copy(l.function().value_type(*value), d, src));
            }
        }
    }
    let types: Vec<Type> = statement.outputs.iter().map(|o| o.0).collect();
    l.emit(Inst::Asm(Box::new(Inline { statement, uses: vec![], defs: vec![], free, clobbers: 0, labels: vec![] })));
    for &(x, n) in &values {
        let (d, src) = (l.register(x), results[n].expect("a register for each output"));
        if d != src {
            l.emit(copy(types[n], d, src));
        }
    }
    for &(x, n) in &values {
        let d = l.register(x);
        l.canonical(d, types[n]);
    }
}
