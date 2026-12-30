//! A statement of the IR made ready for a backend: its registers, the
//! operands as the text has them, and its bytes once the frame is known.

use crate::assign::{Assigned, Pool, Reg, assign, register, stack};
use crate::constraints;
use crate::riscv::names;
use crate::template::{Operand, expand, goto_label};
use crate::{Code, Machine, apart, assemble_with};
use ryvex_ir::{Asm, AsmClass, AsmConstant, AsmOperand, AsmPlace, BinOp, CastOp, Function, Inst, Type, Value};

/// What a backend says of itself.
#[derive(Clone, Copy, Debug)]
pub struct Target<'a> {
    pub machine: Machine,
    pub pool: Pool<'a>,
    /// Registers a statement may read but not change: the frame pointer,
    /// where the function has one.
    pub reserved: &'a [u8],
    /// Memory of the frame is reached from its base, without a register.
    pub frame: bool,
    /// The text may name symbols (an object of ELF).
    pub symbols: bool,
    /// Memory at a symbol is written with its name, where the code reaches
    /// it so ([`ryvex_codegen::pic::Position::by_name`]), without a register.
    pub by_name: bool,
}

/// An operand as the text will have it.
#[derive(Clone, Debug, PartialEq)]
enum Place {
    Known(Operand),
    /// The memory of a slot of the frame plus an offset.
    Slot(Value, i64),
    /// A tied operand: that of the output.
    Same(usize),
}

/// A statement with its registers.
#[derive(Clone, Debug, PartialEq)]
pub struct Statement {
    machine: Machine,
    intel: bool,
    template: String,
    places: Vec<Place>,
    /// What to put in registers before: the value and its register.
    pub inputs: Vec<(Value, Reg)>,
    /// The registers of the outputs, in their order, and their types.
    pub outputs: Vec<(Type, Reg)>,
    /// The other registers it overwrites.
    pub clobbers: Vec<Reg>,
}

/// The constant a value is, if it is one: a number, plus the address of a
/// symbol.
pub(crate) fn constant(f: &Function, v: Value) -> Option<(i64, Option<String>)> {
    match f.inst(v) {
        Inst::Iconst(x) => {
            // As a signed number of its type.
            let bits = f.value_type(v).bits();
            Some((((*x as i64) << (64 - bits)) >> (64 - bits), None))
        }
        Inst::Addr(name) => Some((0, Some(name.clone()))),
        Inst::Copy(x) => constant(f, *x),
        Inst::Cast(CastOp::Bitcast, x) if f.value_type(*x).is_int() => constant(f, *x),
        Inst::Cast(op @ (CastOp::Trunc | CastOp::Zext | CastOp::Sext), x) => {
            let (n, symbol) = constant(f, *x)?;
            let (from, to) = (f.value_type(*x).bits(), f.value_type(v).bits());
            if symbol.is_some() {
                // The whole address, on a target of 32 bits.
                return (from.min(to) >= 32).then_some((n, symbol));
            }
            let n = match op {
                CastOp::Zext if from < 64 => n & ((1 << from) - 1),
                _ => n,
            };
            Some(((n << (64 - to)) >> (64 - to), None))
        }
        Inst::Bin(op @ (BinOp::Add | BinOp::Sub), a, b, _) => {
            let ((x, s), (y, t)) = (constant(f, *a)?, constant(f, *b)?);
            match (op, s, t) {
                (BinOp::Add, s, None) => Some((x.wrapping_add(y), s)),
                (BinOp::Add, None, t) => Some((x.wrapping_add(y), t)),
                (_, s, None) => Some((x.wrapping_sub(y), s)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The slot an address is in, with the offset from it.
fn slot(f: &Function, mut v: Value) -> Option<(Value, i64)> {
    let mut offset = 0i64;
    for _ in 0..16 {
        match f.inst(v) {
            Inst::Slot { align, .. } => return (*align <= 16).then_some((v, offset)),
            Inst::Copy(x) => v = *x,
            Inst::Bin(BinOp::Add, a, b, _) => {
                let (n, None) = constant(f, *b)? else { return None };
                offset = offset.checked_add(n)?;
                v = *a;
            }
            _ => return None,
        }
    }
    None
}

/// Whether a value is the stack pointer, read by an empty statement.
fn is_stack_pointer(machine: Machine, f: &Function, v: Value) -> bool {
    match f.inst(v) {
        Inst::Copy(x) | Inst::Cast(CastOp::Bitcast, x) => is_stack_pointer(machine, f, *x),
        Inst::Asm(asm) if asm.is_empty() => match &asm.operands[..] {
            [AsmOperand::Out { place: AsmPlace::Fixed(name), .. }] => register(machine, name) == Some(stack(machine)),
            _ => false,
        },
        _ => false,
    }
}

/// Reads a statement of `f` for a backend, and checks that its text can be
/// encoded.
pub fn prepare(target: &Target, f: &Function, asm: &Asm) -> Result<Statement, String> {
    let machine = target.machine;
    let out = read(target, f, asm)?;
    // The text, with the longest displacements the frame may give.
    let code = out.encode(0, &|_| (if machine.is_x86() { 4 } else { 31 }, 0x1000))?;
    if machine.is_riscv() && !code.bytes.len().is_multiple_of(2) {
        return Err("the bytes of the assembly are no whole number of instructions".into());
    }
    if !target.symbols && !code.relocs.is_empty() {
        return Err("a symbol named in inline assembly is not supported there".into());
    }
    Ok(out)
}

/// [`prepare`], without a look at what the text says.
pub(crate) fn read(target: &Target, f: &Function, asm: &Asm) -> Result<Statement, String> {
    let machine = target.machine;
    let ty = |v: Value| f.value_type(v);
    let in_frame = |i: usize| match &asm.operands[i] {
        AsmOperand::Mem { addr, offset } if target.frame => {
            slot(f, *addr).map(|(v, n)| (v, n + i64::from(*offset))).filter(|(_, n)| i32::try_from(*n).is_ok())
        }
        _ => None,
    };
    let position = ryvex_codegen::pic::current();
    let at_symbol = |i: usize| match &asm.operands[i] {
        AsmOperand::Mem { addr, offset } if target.by_name => match constant(f, *addr)? {
            (n, Some(name)) if position.by_name(&name) => {
                let offset = n + i64::from(*offset);
                i32::try_from(offset).is_ok().then_some(Operand::Symbol { name, offset })
            }
            _ => None,
        },
        _ => None,
    };
    let needs = |i: usize| in_frame(i).is_none() && at_symbol(i).is_none();
    // A stack pointer that is read and written says only that the statement
    // calls something: it is not one of the operands to move.
    let sp = stack(machine);
    let Assigned { regs, clobbers } = assign(machine, asm, &ty, &needs, &target.pool)?;
    let empty = asm.is_empty();
    let mut out = Statement {
        machine,
        intel: asm.intel,
        template: asm.template.clone(),
        places: vec![],
        inputs: vec![],
        outputs: vec![],
        // No value is ever in xmm16 to xmm31.
        clobbers: clobbers
            .into_iter()
            .filter(|r| *r != sp && !(machine.is_x86() && matches!(r, Reg::Vector(16..))))
            .collect(),
    };
    let word = machine.word() as u8;
    let size = |t: Type| if t == Type::Ptr { word } else { t.bytes() as u8 };
    let operand = |r: Reg, t: Type| match r {
        Reg::Int(n) => Operand::Int { n, size: size(t) },
        Reg::Vector(n) => Operand::Vector { n, size: size(t) },
    };
    let reserved = |r: Reg| matches!(r, Reg::Int(n) if target.reserved.contains(&n));
    let kept = |r: Reg| {
        Err(format!("inline assembly that changes the register {}, which the function needs", name(machine, r)))
    };
    if let Some(&r) = out.clobbers.iter().find(|r| reserved(**r)) {
        return kept(r);
    }
    for (i, op) in asm.operands.iter().enumerate() {
        let reg = || match regs[i] {
            Some(Reg::Vector(16..)) if machine.is_x86() => Err("the registers xmm16 to xmm31 are not supported"),
            r => r.ok_or("an operand of the assembly has no register"),
        };
        out.places.push(match op {
            AsmOperand::Out { ty, .. } => {
                let r = reg()?;
                let read = asm.tied_to(i as u32).is_some_and(|v| r == sp && is_stack_pointer(machine, f, v));
                if (r == sp && !read || reserved(r)) && !empty {
                    return kept(r);
                }
                out.outputs.push((*ty, r));
                Place::Known(operand(r, *ty))
            }
            AsmOperand::In { place: AsmPlace::Constant(takes), value } => {
                let (number, symbol) = constant(f, *value)
                    .ok_or("an operand of the assembly must be a constant, and is not one after the optimizations")?;
                let number = match &symbol {
                    Some(_) if takes.contains(&AsmConstant::Symbol) => number,
                    Some(s) => {
                        return Err(format!("the address of {s} is not one of the constants its constraint takes"));
                    }
                    None => {
                        let bits = ty(*value).bits();
                        takes.iter().find_map(|c| constraints::takes(c, number, bits)).ok_or_else(|| {
                            format!("the number {number} is not one of the constants its constraint takes")
                        })?
                    }
                };
                if symbol.is_some() && !target.symbols {
                    return Err("the address of a symbol in inline assembly is not supported there".into());
                }
                Place::Known(Operand::Const { number, symbol })
            }
            AsmOperand::In { value, .. } => {
                let r = reg()?;
                if r == sp && is_stack_pointer(machine, f, *value) {
                    out.places.push(Place::Known(operand(r, ty(*value))));
                    continue;
                }
                if r == sp || reserved(r) {
                    return kept(r);
                }
                // The same value may be asked for twice in one register.
                out.inputs.push((*value, r));
                Place::Known(operand(r, ty(*value)))
            }
            AsmOperand::Tied { value, to } => {
                let r = reg()?;
                if r == sp {
                    if !is_stack_pointer(machine, f, *value) {
                        return kept(r);
                    }
                } else if reserved(r) {
                    return kept(r);
                } else {
                    let AsmOperand::Out { ty: out_ty, .. } = &asm.operands[*to as usize] else {
                        return Err("an operand tied to no output".into());
                    };
                    let from = ty(*value);
                    if size(from).max(size(*out_ty)) > word && matches!(r, Reg::Int(_)) {
                        return Err(format!("a value of type {from} is not one for the register the assembly wants"));
                    }
                    out.inputs.push((*value, r));
                }
                // The text has the register by the size of the type of the
                // value; both are the same register.
                if matches!(r, Reg::Vector(_)) {
                    Place::Same(*to as usize)
                } else {
                    Place::Known(operand(r, ty(*value)))
                }
            }
            AsmOperand::Mem { addr, offset } => match (in_frame(i), at_symbol(i)) {
                (Some((slot, offset)), _) => Place::Slot(slot, offset),
                (None, Some(symbol)) => Place::Known(symbol),
                (None, None) => {
                    let Reg::Int(base) = reg()? else { return Err("an address in a vector register".into()) };
                    out.inputs.push((*addr, Reg::Int(base)));
                    Place::Known(Operand::Mem { base, offset: i64::from(*offset) })
                }
            },
        });
    }
    Ok(out)
}

/// The name of a register for a message.
fn name(machine: Machine, r: Reg) -> String {
    const LOW: [&str; 8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
    match (machine, r) {
        (Machine::Aarch64, Reg::Int(31)) => "sp".into(),
        (Machine::Aarch64, Reg::Int(n)) => format!("x{n}"),
        (Machine::Aarch64, Reg::Vector(n)) => format!("v{n}"),
        (Machine::Riscv64 | Machine::Riscv32, Reg::Int(n)) => names::INTEGERS[n as usize].into(),
        (Machine::Riscv64 | Machine::Riscv32, Reg::Vector(n)) => names::of_float(n),
        (_, Reg::Vector(n)) => format!("xmm{n}"),
        (Machine::I686, Reg::Int(n @ 0..8)) => format!("e{}", LOW[n as usize]),
        (_, Reg::Int(n @ 0..8)) => format!("r{}", LOW[n as usize]),
        (_, Reg::Int(n)) => format!("r{n}"),
    }
}

impl Statement {
    /// The slots of the frame its text reaches.
    pub fn slots(&self) -> impl Iterator<Item = Value> {
        self.places.iter().filter_map(|p| match p {
            Place::Slot(v, _) => Some(*v),
            _ => None,
        })
    }

    /// The register of an operand, or that of its address, if it has one of
    /// its own (not a tied operand).
    pub fn register(&self, operand: usize) -> Option<Reg> {
        match self.places.get(operand)? {
            Place::Known(Operand::Int { n, .. } | Operand::Mem { base: n, .. }) => Some(Reg::Int(*n)),
            Place::Known(Operand::Vector { n, .. }) => Some(Reg::Vector(*n)),
            _ => None,
        }
    }

    /// Gives another register, of the same kind, to an operand of a
    /// statement that lets the backend choose ([`is_free`]).
    pub fn set_register(&mut self, operand: usize, number: u8) {
        if let Place::Known(Operand::Int { n, .. } | Operand::Mem { base: n, .. } | Operand::Vector { n, .. }) =
            &mut self.places[operand]
        {
            *n = number;
        }
    }

    /// Whether nothing is written for it.
    pub fn is_empty(&self) -> bool {
        self.template.trim().is_empty()
    }

    /// The bytes, at the offset `base` of the function; `slot` gives the
    /// base register of a slot of the frame and its offset from it.
    pub fn encode(&self, base: u32, slot: &dyn Fn(Value) -> (u8, i64)) -> Result<Code, String> {
        self.with_end(base, slot, "")
    }

    /// The same with another text and no result.
    pub(crate) fn leaving(mut self, template: &str) -> Statement {
        self.template = template.into();
        self.outputs.clear();
        self
    }

    /// The bytes of a statement that may jump ([`crate::gotos`]) to places at
    /// these distances from its start; `far`: by jumps at its end.
    pub(crate) fn encode_to(
        &self,
        base: u32,
        slot: &dyn Fn(Value) -> (u8, i64),
        labels: &[i64],
        far: bool,
    ) -> Result<Code, String> {
        let jump = match self.machine {
            Machine::X86_64 | Machine::I686 => "jmp",
            Machine::Aarch64 => "b",
            Machine::Riscv64 | Machine::Riscv32 => "j",
        };
        let mut end = String::new();
        if far {
            end += &format!("\n\t{jump} .Lryvex_end");
        }
        for (n, distance) in labels.iter().enumerate() {
            let label = goto_label(n);
            if far {
                end += &format!("\n{label}:\n\t{jump} .Lryvex_to{n}\n\t.set .Lryvex_to{n}, .Lryvex_start + {distance}");
            } else {
                end += &format!("\n\t.set {label}, .Lryvex_start + {distance}");
            }
        }
        if far {
            end += "\n.Lryvex_end:";
        }
        self.with_end(base, slot, &end)
    }

    /// Makes the bytes of a statement at least `size` with instructions that
    /// do nothing.
    pub(crate) fn fill(&self, bytes: &mut Vec<u8>, size: usize) {
        while bytes.len() < size {
            match self.machine {
                Machine::X86_64 | Machine::I686 => bytes.push(0x90),
                Machine::Aarch64 => bytes.extend(0xd503_201f_u32.to_le_bytes()),
                Machine::Riscv64 | Machine::Riscv32 if (size - bytes.len()) % 4 == 2 => bytes.extend([1, 0]),
                Machine::Riscv64 | Machine::Riscv32 => bytes.extend(0x13_u32.to_le_bytes()),
            }
        }
    }

    /// The bytes of its text, with what `end` adds to it, where
    /// `.Lryvex_start` is its start.
    fn with_end(&self, base: u32, slot: &dyn Fn(Value) -> (u8, i64), end: &str) -> Result<Code, String> {
        let operands = self.operands(slot);
        let mut text = expand(self.machine, self.intel, &self.template, &operands)?;
        if !end.is_empty() {
            text = format!(".Lryvex_start:\n{text}{end}");
        }
        let named = |o: &Operand| match o {
            Operand::Const { symbol, .. } => symbol.clone(),
            Operand::Symbol { name, .. } => Some(name.clone()),
            _ => None,
        };
        let known = operands.iter().filter_map(named).collect();
        let mut code = assemble_with(self.machine, self.intel, &text, base, &known)?;
        // A symbol of the object, where the statement has it.
        if !code.labels.is_empty() {
            code = apart::inside(self.machine, self.intel, &text, base, &known)?;
        }
        // Where what follows is written with instructions of 32 bits, at
        // their places: a short one that does nothing after those of 16.
        if self.machine.is_riscv() && code.bytes.len() % 4 == 2 && !ryvex_codegen::cpu::compressed() {
            code.bytes.extend([1, 0]);
        }
        Ok(code)
    }

    /// The text with its operands in it.
    pub(crate) fn text(&self, slot: &dyn Fn(Value) -> (u8, i64)) -> Result<String, String> {
        expand(self.machine, self.intel, &self.template, &self.operands(slot))
    }

    pub(crate) fn set_operand(&mut self, n: usize, operand: Operand) {
        self.places[n] = Place::Known(operand);
    }

    fn operands(&self, slot: &dyn Fn(Value) -> (u8, i64)) -> Vec<Operand> {
        let mut operands: Vec<Operand> = Vec::with_capacity(self.places.len());
        for p in &self.places {
            operands.push(match p {
                Place::Known(o) => o.clone(),
                Place::Slot(v, offset) => {
                    let (base, at) = slot(*v);
                    Operand::Mem { base, offset: at + offset }
                }
                Place::Same(n) => operands[*n].clone(),
            });
        }
        operands
    }
}

/// Whether the registers of the operands may be any of their classes, which
/// the allocator of a backend then chooses as for an instruction of its own:
/// the statement is one instruction (which reads its operands before it
/// writes its results: a text of several may write one too early, and programs
/// forget to say it), or several whose results are in general registers when
/// all they read is in those of vectors; it names no register, overwrites
/// none, leaves the stack where it is, and wants none of the narrower classes.
/// On AArch64 it writes no list of several registers, which must follow each
/// other, and is of no instruction that takes some of the registers only: by
/// one lane of 16 bits (`mul v0.8h, v1.8h, v2.h[0]`, from `v0` to `v15`), or
/// a store that says whether it was done (`stxr`, in a register of its own).
/// On RISC-V it is none that such a store is (`sc.w`), nor one of 16 bits,
/// which may take the registers from x8 to x15 only, nor an `amocas`, whose
/// registers may go by two; the address of the stack is in no text there.
pub fn is_free(machine: Machine, asm: &Asm) -> bool {
    let class = |o: &AsmOperand| match o {
        AsmOperand::Out { place: AsmPlace::Class(c), .. } => Some((true, *c)),
        AsmOperand::In { place: AsmPlace::Class(c), .. } => Some((false, *c)),
        AsmOperand::In { place: AsmPlace::Constant(_), .. } => None,
        _ => Some((false, AsmClass::Int)),
    };
    let apart =
        |o: &AsmOperand| class(o).is_none_or(|c| matches!(c, (true, AsmClass::Int) | (false, AsmClass::Vector)));
    let one = !asm.template.trim().contains(['\n', ';']);
    let any = |p: &AsmPlace| matches!(p, AsmPlace::Class(AsmClass::Int | AsmClass::Vector));
    let t = &asm.template;
    let some = |line: &str| {
        let name = line.split_whitespace().next().unwrap_or("");
        let lanes = matches!(name, "ins" | "mov" | "umov" | "smov" | "dup");
        let stores = |word: &str| word.starts_with("stx") || word.starts_with("stlx");
        line.contains(".h[") && !lanes || line.split_whitespace().any(stores)
    };
    let special = if machine == Machine::Aarch64 {
        t.split(['\n', ';']).any(some)
            || t.split('{')
                .skip(1)
                .any(|l| l.split('}').next().is_some_and(|l| !l.contains('%') || l.contains([',', '-'])))
    } else if machine.is_riscv() {
        t.split(['\n', ';']).any(|l| {
            let name = l.split_whitespace().next().unwrap_or("");
            ["sc.", "c.", "amocas", "."].iter().any(|n| name.starts_with(n)) || name.ends_with(':')
        })
    } else {
        // Two dialects, or the second byte of a register, which few of them
        // have.
        t.contains('{') || t.contains("%h")
    };
    asm.clobbers.is_empty()
        && !asm.is_empty()
        && (one || asm.operands.iter().all(apart))
        && !special
        && !moves_stack(t)
        && asm.operands.iter().all(|o| match o {
            AsmOperand::Out { place, early, .. } => !early && any(place),
            AsmOperand::In { place, .. } => matches!(place, AsmPlace::Constant(_)) || any(place),
            AsmOperand::Tied { .. } | AsmOperand::Mem { .. } => true,
        })
}

/// Whether a line of the text moves the address of the stack.
fn moves_stack(text: &str) -> bool {
    let stack = |line: &str| ["call", "push", "pop", "enter", "leave"].iter().any(|n| line.trim().starts_with(n));
    text.split(['\n', ';']).any(stack)
}

/// Whether a function whose statements are all so needs no more frame than
/// without them: RYVEX wrote it for an operation of the program
/// ([`Asm::anywhere`]), and it calls nothing. What a program writes itself
/// may use the stack in ways its text does not show.
pub fn keeps_leaf(asm: &Asm) -> bool {
    asm.anywhere && !moves_stack(&asm.template)
}

/// Refuses the first statement of a function that [`prepare`] does.
pub fn check(target: &Target, f: &Function) -> Result<(), String> {
    for &v in f.blocks.iter().flat_map(|b| &b.insts) {
        if let Inst::Asm(asm) = f.inst(v)
            && !ryvex_codegen::asm::is_barrier(asm)
        {
            prepare(target, f, asm).map_err(|e| format!("@{}: inline assembly: {e}", f.name))?;
        }
    }
    Ok(())
}
