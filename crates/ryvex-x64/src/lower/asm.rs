//! Inline assembly: its operands go to the registers chosen for them before
//! the statement, and leave them after, as those of a call.

use super::*;
use ryvex_asm::Machine;
use ryvex_asm::assign::Pool;
use ryvex_asm::gotos::Goto;
use ryvex_asm::statement::{Statement, Target, is_free, keeps_leaf, prepare};
use ryvex_codegen::regalloc::Access;
use ryvex_ir::AsmOperand;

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

/// `conv`: that of the scratch registers the function has; `reserved`: the
/// registers a statement may not change.
fn target(conv: Conv, reserved: &'static [u8], symbols: bool) -> Target<'static> {
    let pool = if conv == Conv::Win64 { WIN64 } else { SYSV };
    Target { machine: Machine::X86_64, pool, reserved, frame: true, symbols, by_name: symbols }
}

/// Refuses the inline assembly of `f` that cannot be encoded: `pointer`,
/// rbp is its frame pointer; `symbols`, its text may name symbols.
pub fn check(f: &ryvex_ir::Function, conv: Conv, pointer: bool, symbols: bool) -> ryvex_codegen::Result<()> {
    let target = target(conv, if pointer { &[RBP] } else { &[] }, symbols);
    ryvex_asm::statement::check(&target, f).map_err(ryvex_codegen::Error)
}

/// Whether the text is an instruction known to write a register of 32 bits,
/// which clears the 32 above, in every case: those whose results a program
/// reads from the registers of vectors, and those of the bits.
fn writes_whole(template: &str) -> bool {
    const NAMES: [&str; 18] = [
        "pmovmskb",
        "movmsk",
        "movd",
        "pextr",
        "extractps",
        "cvt",
        "pcmpistri",
        "pcmpestri",
        "crc32",
        "popcnt",
        "tzcnt",
        "lzcnt",
        "pext",
        "pdep",
        "bzhi",
        "bextr",
        "andn",
        "bls",
    ];
    let name = template.trim_start();
    let name = name.strip_prefix('v').unwrap_or(name);
    !template.contains("%w0") && !template.contains("%b0") && NAMES.iter().any(|n| name.starts_with(n))
}

/// The scratch registers, in the order the allocator takes them; 0 for the
/// others.
fn scratch(r: Reg) -> u8 {
    match r.num() {
        R10 | 20 | 30 => 1,
        R11 | 21 | 31 => 2,
        _ => 0,
    }
}

impl Lower<'_> {
    fn asm_target(&self) -> Target<'static> {
        let by_name = self.by_name;
        Target { by_name, ..target(scratch_convention(&self.p.func, self.system), &[], true) }
    }

    pub(super) fn asm(&mut self, v: Value, asm: &ryvex_ir::Asm) {
        // What is left of an empty statement: the order of the instructions
        // is already given.
        if ryvex_codegen::asm::is_barrier(asm) {
            return;
        }
        let statement = prepare(&self.asm_target(), &self.p.func, asm).expect("a statement checked before lowering");
        if is_free(Machine::X86_64, asm) {
            return self.free_asm(v, asm, statement);
        }
        let uses = self.asm_inputs(&statement);
        let slots = self.asm_slots(&statement);
        let defs: Vec<Reg> = statement.outputs.iter().map(|&(_, r)| asm_reg(r)).collect();
        let wide = self.asm_wide(asm);
        let clobbers = statement.clobbers.iter().fold(0, |m, &r| m | 1u128 << asm_reg(r).num());
        let outputs = statement.outputs.clone();
        let labels = vec![];
        self.e(Inst::Asm(Box::new(Inline {
            statement,
            slots,
            uses,
            defs,
            free: None,
            calm: keeps_leaf(asm),
            clobbers,
            wide,
            labels,
        })));
        let mut values: Vec<(Value, Type, Reg)> = vec![];
        for (x, n) in self.asm_values(v, outputs.len()) {
            let (t, r) = outputs[n];
            values.push((x, t, asm_reg(r)));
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
            let d = self.reg(x);
            self.asm_narrow(d, t);
        }
    }

    /// Puts what a statement reads in the registers it wants, and gives them.
    fn asm_inputs(&mut self, statement: &Statement) -> Vec<Reg> {
        let mut inputs: Vec<(Type, Reg, Reg)> = vec![];
        for &(x, r) in &statement.inputs {
            let src = self.reg(x);
            inputs.push((self.ty(x), asm_reg(r), src));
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

    /// The statement that ends a block, which jumps to others.
    pub(super) fn goto(&mut self, g: &Goto) {
        let asm = &g.asm;
        let statement = g.prepare(&self.asm_target(), &self.p.func).expect("a statement checked before lowering");
        let labels = g.labels.iter().map(|&b| self.block_index(b)).collect();
        // The allocator has two registers for those that are in memory.
        let free = is_free(Machine::X86_64, asm) && statement.inputs.len() <= 2;
        let (mut uses, mut operands) = (vec![], vec![]);
        if free {
            for (i, o) in asm.operands.iter().enumerate() {
                if let AsmOperand::In { value, .. } | AsmOperand::Mem { addr: value, .. } = o
                    && statement.register(i).is_some()
                {
                    operands.push((i, self.reg(*value), Access::Use));
                }
            }
        } else {
            uses = self.asm_inputs(&statement);
        }
        let (slots, wide) = (self.asm_slots(&statement), self.asm_wide(asm));
        let clobbers = statement.clobbers.iter().fold(0, |m, &r| m | 1u128 << asm_reg(r).num());
        let free = free.then_some(operands);
        self.e(Inst::Asm(Box::new(Inline {
            statement,
            slots,
            uses,
            defs: vec![],
            free,
            calm: false,
            clobbers,
            wide,
            labels,
        })));
        let target = self.block_index(g.next);
        self.e(Inst::Jmp { target })
    }

    /// The numbers of the slots of the frame the text of a statement
    /// reaches.
    fn asm_slots(&self, statement: &Statement) -> Vec<(Value, u32)> {
        let number = |s| self.slot_values.iter().position(|&x| x == s).expect("a slot lowered before") as u32;
        statement.slots().map(|s| (s, number(s))).collect()
    }

    /// Whether a statement has a vector of 32 bytes.
    fn asm_wide(&self, asm: &ryvex_ir::Asm) -> bool {
        asm.operands.iter().any(|o| match o {
            AsmOperand::Out { ty, .. } => ty.is_wide(),
            AsmOperand::In { value, .. } | AsmOperand::Tied { value, .. } => self.ty(*value).is_wide(),
            AsmOperand::Mem { .. } => false,
        })
    }

    /// The values of a statement of `outputs` outputs that something may
    /// read, with the number of the output of each: the statement itself is
    /// the first, each of the others is read by a `result`.
    fn asm_values(&self, v: Value, outputs: usize) -> Vec<(Value, usize)> {
        let mut values = vec![];
        if outputs > 0 {
            values.push((v, 0));
        }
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

    /// The bits above those of an integer that a statement wrote, which it
    /// may leave as they were, made zero.
    fn asm_narrow(&mut self, d: Reg, t: Type) {
        match t {
            Type::I32 => self.e(Inst::Mov { s: Size::D, dst: d, src: d }),
            Type::I8 | Type::I16 => self.clear_above(d, t),
            _ => {}
        }
    }

    /// A statement of one instruction whose operands may be in any
    /// registers of their classes: the allocator gives them, as it does for
    /// the instructions of the backend.
    fn free_asm(&mut self, v: Value, asm: &ryvex_ir::Asm, statement: Statement) {
        let mut results: Vec<Option<Reg>> = vec![None; statement.outputs.len()];
        let values = self.asm_values(v, results.len());
        for &(x, n) in &values {
            // (Two `result`s of one output: copies after.)
            if results[n].is_none() {
                results[n] = Some(self.reg(x));
            }
        }
        let mut operands: Vec<(usize, Reg, Access)> = vec![];
        let mut output = 0;
        for (i, o) in asm.operands.iter().enumerate() {
            match o {
                AsmOperand::Out { ty, .. } => {
                    let d = results[output].unwrap_or_else(|| self.tmp(class(*ty)));
                    results[output] = Some(d);
                    output += 1;
                    operands.push((i, d, Access::Def));
                }
                AsmOperand::In { place: ryvex_ir::AsmPlace::Constant(_), .. } => {}
                AsmOperand::In { value, .. } | AsmOperand::Mem { addr: value, .. } => {
                    // (Memory of the frame has no register.)
                    if statement.register(i).is_some() {
                        let r = self.reg(*value);
                        operands.push((i, r, Access::Use));
                    }
                }
                AsmOperand::Tied { value, to } => {
                    let src = self.reg(*value);
                    let (_, d, access) =
                        operands.iter_mut().find(|x| x.0 == *to as usize).expect("an output before what is tied to it");
                    *access = Access::UseDef;
                    let d = *d;
                    self.mov(self.ty(*value), d, src);
                }
            }
        }
        let slots = self.asm_slots(&statement);
        let wide = self.asm_wide(asm);
        let types: Vec<Type> = statement.outputs.iter().map(|o| o.0).collect();
        let free = Some(operands);
        let inline = Inline {
            statement,
            slots,
            uses: vec![],
            defs: vec![],
            free,
            calm: true,
            clobbers: 0,
            wide,
            labels: vec![],
        };
        self.e(Inst::Asm(Box::new(inline)));
        for &(x, n) in &values {
            let (d, src) = (self.reg(x), results[n].expect("a register for each output"));
            if d != src {
                self.mov(types[n], d, src);
            }
        }
        for &(x, n) in &values {
            let d = self.reg(x);
            if !(types[n] == Type::I32 && writes_whole(&asm.template)) {
                self.asm_narrow(d, types[n]);
            }
        }
    }
}
