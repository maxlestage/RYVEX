//! Inline assembly.
//!
//! - An empty statement is a barrier for the compiler, on every target. An
//!   output tied to an input is the value of the input (`asm("" :
//!   "+r"(x))` keeps the optimizer from knowing `x`), written to its place
//!   when the output is in memory (`"+rm"`), and `memory` among what it
//!   changes is a call that no optimization looks into. An output in a
//!   register it names, tied to nothing, reads that register (`rsp`, the
//!   thread pointer): only the targets below do it. A statement of comments
//!   alone is empty, and so is, on RISC-V, the hint `pause` of a loop that
//!   waits.
//! - On x86-64, i686, AArch64 and RISC-V, any other statement is one of the IR
//!   ([`ryvex_ir::Asm`]), which the assembler of RYVEX (`ryvex-asm`)
//!   encodes: the constraints of LLVM say where its operands are, and its
//!   text is written as that of GNU C ([`gnu_text`]). `asm!` of Rust comes
//!   as such a statement too, in the syntax of Intel on x86.
//! - Windows on ARM64: the `brk 0xF003` of `__fastfail`, as the standard
//!   library of Rust writes it, is the call the backend has for it.
//!
//! Anything else is refused, with its text.

use crate::Error;
use crate::abi::{self, Abi};
use crate::llvm::{Arg, Const, InlineAsm, Operand, Ty, Typed};
use crate::memory::Access;
use crate::translate::{Fx, err};
use ryvex_asm::Machine;
use ryvex_asm::assign::{self, Clobber};
use ryvex_asm::constraints::{Choice, Constraint, takes};
use ryvex_asm::template;
use ryvex_codegen::Arch;
use ryvex_ir::{Asm, AsmClass, AsmConstant, AsmOperand, AsmPlace, CastOp, Inst, Lane, Type, Value};

/// The two kinds of registers.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Bank {
    Int,
    Vector,
}

fn bank(machine: Machine, place: &AsmPlace) -> Bank {
    match place {
        AsmPlace::Class(AsmClass::Vector | AsmClass::VectorLow | AsmClass::VectorFirst) => Bank::Vector,
        AsmPlace::Fixed(n) if matches!(assign::register(machine, n), Some(assign::Reg::Vector(_))) => Bank::Vector,
        _ => Bank::Int,
    }
}

/// Whether a register, in braces or not, is the stack pointer.
fn is_stack(machine: Machine, name: &str) -> bool {
    let name = name.trim_start_matches('{').trim_end_matches('}');
    assign::register(machine, name) == Some(assign::stack(machine))
}

/// A number of an integer type by its sign, as a constraint reads it.
fn signed(ty: &Ty, x: i128) -> i64 {
    match ty {
        Ty::Int(bits @ 2..64) => ((x << (128 - bits)) >> (128 - bits)) as i64,
        _ => x as i64,
    }
}

/// The constraints of a statement, apart: a register in braces may have a
/// comma in no name.
fn split(constraints: &str) -> impl Iterator<Item = &str> {
    constraints.split(',').filter(|c| !c.is_empty())
}

/// The operands of a statement: what the constraints of LLVM say, in their
/// order.
#[derive(Default)]
struct Operands<'a> {
    /// The constraint of each output that is a part of the result.
    outputs: Vec<&'a str>,
    /// Whether each output of all is in memory, at the address an argument
    /// gives.
    outputs_in_memory: Vec<bool>,
    /// The arguments: those of the outputs in memory, then the inputs.
    inputs: Vec<&'a str>,
    memory: bool,
}

impl<'a> Operands<'a> {
    fn read(constraints: &'a str) -> Operands<'a> {
        let mut o = Operands::default();
        for c in split(constraints).filter(|c| !c.starts_with('!')) {
            if let Some(changed) = c.strip_prefix('~') {
                o.memory |= changed == "{memory}";
            } else if let Some(out) = c.strip_prefix('=') {
                let out = out.trim_start_matches(['&', '%']);
                o.outputs_in_memory.push(out.starts_with('*'));
                match out.strip_prefix('*') {
                    Some(m) => o.inputs.push(m),
                    None => o.outputs.push(out),
                }
            } else {
                o.inputs.push(c.trim_start_matches(['%', '&']));
            }
        }
        o
    }

    /// The argument whose value the output `at` of all has before the
    /// statement: the one tied to it by its number, or in the same register.
    fn tied(&self, at: usize) -> Option<usize> {
        // The outputs in memory are arguments without a tie.
        let first = self.outputs_in_memory.iter().filter(|m| **m).count();
        let register = (!self.outputs_in_memory[at])
            .then(|| self.outputs[(0..at).filter(|&i| !self.outputs_in_memory[i]).count()])
            .filter(|c| c.starts_with('{'));
        (first..self.inputs.len()).find(|&i| {
            let c = self.inputs[i];
            // One number for each choice of constraints (`0|0` of `"+r,m"`).
            c.split('|').any(|c| c.parse() == Ok(at)) || register == Some(c)
        })
    }
}

/// A text in the syntax of Intel without the dollars before its numbers,
/// which LLVM reads there as if they were not (`int $$0x29`, as the standard
/// library of Rust stops a program of Windows).
fn without_dollars(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        let (before, dollars) = rest.split_at(at);
        out.push_str(before);
        rest = dollars.trim_start_matches('$');
        let in_word = out.ends_with(|c: char| c.is_ascii_alphanumeric() || "_.$@".contains(c));
        if in_word || !rest.starts_with(|c: char| c.is_ascii_digit()) {
            out.push_str(&dollars[..dollars.len() - rest.len()]);
        }
    }
    out + rest
}

/// A text of LLVM as the assembler of RYVEX reads it: `${0:w}` is `%w0`,
/// `$$` a dollar, `$(` a brace, and a percent sign is written twice. The
/// labels it may jump to come after the `count` operands.
fn gnu_text(text: &str, count: usize) -> Option<String> {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '%' => out.push_str("%%"),
            '{' | '|' | '}' => out.extend(['%', c]),
            '$' => match chars.next()? {
                '$' => out.push('$'),
                '(' => out.push('{'),
                '|' => out.push('|'),
                ')' => out.push('}'),
                '{' => {
                    let mut inside = String::new();
                    loop {
                        match chars.next()? {
                            '}' => break,
                            c => inside.push(c),
                        }
                    }
                    let (number, modifier) = inside.split_once(':').unwrap_or((&inside, ""));
                    if inside == ":uid" {
                        out.push_str("%=");
                        continue;
                    }
                    let n: usize = number.parse().ok()?;
                    if n >= count {
                        out.push_str(&template::goto_label(n - count));
                        continue;
                    }
                    let modifier = match modifier {
                        // A vector of AArch64 as `asm!` of Rust names it,
                        // which is how one is written without a letter.
                        "" | "v" => "",
                        m if m.len() == 1 && m.as_bytes()[0].is_ascii_alphabetic() => m,
                        _ => return None,
                    };
                    out.push('%');
                    out.push_str(modifier);
                    out.push_str(number);
                }
                d if d.is_ascii_digit() => {
                    out.extend(['%', d]);
                    while let Some(d) = chars.next_if(char::is_ascii_digit) {
                        out.push(d);
                    }
                }
                _ => return None,
            },
            c => out.push(c),
        }
    }
    Some(out)
}

/// Where an operand of the assembler of RYVEX is.
#[derive(Clone, Debug, PartialEq)]
enum At {
    Register(AsmPlace),
    Memory,
    /// One of these constants.
    Constant(Vec<AsmConstant>),
    Tied(usize),
    Flag(String),
    /// Two registers of x86, eax and edx.
    Pair,
}

/// An operand of a statement, in the order of the constraints.
struct AsmArg<'a> {
    constraint: Constraint,
    /// An input, or the address of an output.
    arg: Option<&'a Arg>,
    /// The type of the value: that of the memory for one given by its
    /// address.
    ty: Ty,
}

/// Whether a text holds comments alone, which RISC-V and the targets without
/// an assembler of RYVEX take as an empty statement: `asm!("/* {} */", in(reg) p)` of Rust keeps the optimizer
/// from knowing what is at `p`. All of them take `#` at the start of a line.
fn only_comments(mut text: &str) -> bool {
    loop {
        text = text.trim_start();
        text = if let Some(rest) = text.strip_prefix("/*") {
            let Some((_, rest)) = rest.split_once("*/") else { return false };
            rest
        } else if text.starts_with('#') {
            text.split_once('\n').map_or("", |t| t.1)
        } else {
            return text.is_empty();
        }
    }
}

/// `pause` of RISC-V, a hint that changes nothing, as
/// `std::hint::spin_loop` writes it.
fn is_pause(arch: Arch, text: &str) -> bool {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with(".option "));
    matches!(arch, Arch::Riscv64 | Arch::Riscv32) && lines.next() == Some("pause") && lines.next().is_none()
}

/// `__fastfail` for Windows on ARM64: `brk 0xF003` (or `brk #0xF003`), its
/// code given in w0 or x0 and nothing else (`"brk 0xF003",
/// "{w0},~{cc},~{memory}"`).
fn is_fastfail(instruction: &str, constraints: &str, args: &[Arg]) -> bool {
    let Some(imm) = instruction.strip_prefix("brk ") else { return false };
    let imm = imm.trim_start_matches('#');
    let value = match imm.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => imm.parse().ok(),
    };
    let mut parts = constraints.split(',');
    let input = parts.next().unwrap_or("");
    value == Some(0xf003)
        && matches!(input, "{w0}" | "{x0}")
        && parts.all(|c| c.starts_with("~{"))
        && args.len() == 1
        && matches!(args[0].ty, Ty::Int(32 | 64))
}

impl Fx<'_, '_> {
    pub(crate) fn inline_asm(&mut self, ret: &Ty, asm: &InlineAsm, args: &[Arg]) -> Result<Vec<Value>, Error> {
        let refused = || err(format!("inline assembly is not supported: {:?}", asm.text));
        let operands = Operands::read(&asm.constraints);
        if operands.inputs.len() != args.len() || asm.unwind {
            return refused();
        }
        let machine = Machine::of(self.cx.target.arch);
        let mut text = asm.text.trim();
        if machine.is_none_or(Machine::is_riscv) && only_comments(text) || is_pause(self.cx.target.arch, text) {
            text = "";
        }
        // An empty statement is its values, for every target; one that
        // reads a register as it is needs to be one of the backend.
        let reads = |at: usize| {
            let n = operands.outputs_in_memory[..at].iter().filter(|m| !**m).count();
            !operands.outputs_in_memory[at]
                && operands.outputs[n].starts_with('{')
                && (operands.tied(at).is_none() || machine.is_some_and(|m| is_stack(m, operands.outputs[n])))
        };
        if text.is_empty()
            && asm.labels == 0
            && (machine.is_none() || !(0..operands.outputs_in_memory.len()).any(reads))
        {
            return self.asm_barrier(ret, &operands, args);
        }
        if self.cx.abi == Abi::WinA64
            && *ret == Ty::Void
            && is_fastfail(&text.to_ascii_lowercase(), &asm.constraints, args)
        {
            // The backend writes the `brk #0xF003` of the call it becomes.
            let code = self.operand(&args[0].ty, &args[0].value)?[0];
            self.push(Inst::Call(ryvex_codegen::windows::FASTFAIL.into(), vec![code], false), None);
            return Ok(vec![]);
        }
        match machine {
            Some(m) => self.asm_statement(m, ret, asm, args),
            None => refused(),
        }
    }

    /// A statement for the assembler of RYVEX, whose operands LLVM has
    /// written as constraints.
    fn asm_statement(
        &mut self,
        machine: Machine,
        ret: &Ty,
        asm: &InlineAsm,
        args: &[Arg],
    ) -> Result<Vec<Value>, Error> {
        let (operands, clobbers, memory, outputs) = self.asm_operands(machine, ret, asm, args)?;
        let Some(mut text) = gnu_text(&asm.text, operands.len()) else {
            return err(format!("inline assembly whose text is not known: {:?}", asm.text));
        };
        if machine.is_x86() {
            text = template::dialect(&text, asm.intel).map_err(|e| Error::new(0, e))?;
            if asm.intel {
                text = without_dollars(&text);
            }
        }
        let places = self.asm_places(&operands, outputs)?;
        let (mut list, mut hidden): (Vec<AsmOperand>, Vec<AsmOperand>) = (vec![], vec![]);
        let fixed = |n: &str| AsmPlace::Fixed(n.into());
        let count = operands.len();
        let word = self.lay().ptr_bytes;
        let half = if word == 4 { Type::I32 } else { Type::I64 };
        // The outputs: the operand, its second register, and the place in
        // memory of one that LLVM gives by its address.
        let mut results: Vec<(usize, Option<usize>, Option<Value>)> = vec![];
        let mut flags = String::new();
        for (i, (op, at)) in operands.iter().zip(&places).enumerate() {
            // The memory of an operand given by its address.
            let address = match op.arg {
                Some(a) if op.constraint.indirect => Some(self.arg1(a)?),
                _ => None,
            };
            let output = i < outputs;
            let early = op.constraint.early;
            match at {
                At::Memory => {
                    let addr = match (address, op.arg) {
                        (Some(p), _) => p,
                        (None, Some(a)) => {
                            let v = self.operand(&a.ty, &a.value)?;
                            self.asm_spill(&op.ty, v)?
                        }
                        (None, None) => {
                            // An output that is a value of the result.
                            let (size, align) = (self.lay().size(&op.ty)?, self.lay().align(&op.ty)?);
                            let slot = self.slot(size, align)?;
                            results.push((i, None, Some(slot)));
                            slot
                        }
                    };
                    list.push(AsmOperand::Mem { addr, offset: 0 });
                }
                At::Register(place) if output => {
                    let ty = self.asm_type(&op.ty, bank(machine, place))?.expect("checked");
                    list.push(AsmOperand::Out { ty, place: place.clone(), early });
                    results.push((i, None, address));
                }
                At::Pair if output => {
                    list.push(AsmOperand::Out { ty: half, place: fixed("eax"), early });
                    results.push((i, Some(count + hidden.len()), address));
                    hidden.push(AsmOperand::Out { ty: half, place: fixed("edx"), early });
                }
                At::Flag(cc) if output => {
                    if !ryvex_asm::is_condition(machine, cc) {
                        return err(format!(
                            "inline assembly with the condition {cc:?} of the flags, which is not known"
                        ));
                    }
                    let (ty, class) =
                        if machine.is_x86() { (Type::I8, AsmClass::Byte) } else { (Type::I32, AsmClass::Int) };
                    list.push(AsmOperand::Out { ty, place: AsmPlace::Class(class), early: false });
                    results.push((i, None, address));
                    flags += &template::flag(machine, cc, i);
                }
                At::Constant(takes) if !output => {
                    let value = self.asm_input(op, address)?;
                    let [value] = value[..] else { return err("inline assembly with a constant that is no scalar") };
                    list.push(AsmOperand::In { value, place: AsmPlace::Constant(takes.clone()) });
                }
                At::Register(place) => {
                    let ty = self.asm_type(&op.ty, bank(machine, place))?.expect("checked");
                    let value = match place {
                        // The stack pointer is given as it is: a program
                        // names it in a variable that it gives no value
                        // (`register long sp asm("rsp")`).
                        AsmPlace::Fixed(name) if is_stack(machine, name) => self.asm_stack(name, ty),
                        _ => {
                            let v = self.asm_input(op, address)?;
                            self.asm_to(&op.ty, v, ty)?
                        }
                    };
                    list.push(AsmOperand::In { value, place: place.clone() });
                }
                At::Pair => {
                    let (lo, hi) = self.asm_halves(op, address, half)?;
                    list.push(AsmOperand::In { value: lo, place: fixed("eax") });
                    hidden.push(AsmOperand::In { value: hi, place: fixed("edx") });
                }
                At::Tied(n) => {
                    let to = &operands[*n];
                    match &places[*n] {
                        At::Memory => {
                            let AsmOperand::Mem { addr, offset } = list[*n] else { unreachable!("in memory") };
                            if self.lay().size(&op.ty)? != self.lay().size(&to.ty)? {
                                return err("inline assembly with an input tied to an output of another size");
                            }
                            let v = self.asm_input(op, address)?;
                            self.store_value(&op.ty, v, addr)?;
                            list.push(AsmOperand::Mem { addr, offset });
                        }
                        At::Register(place) => {
                            let bank = bank(machine, place);
                            let Some(own) = self.asm_type(&op.ty, bank)? else {
                                return err("inline assembly with an input that does not fit the output it is tied to");
                            };
                            let mut value = match place {
                                AsmPlace::Fixed(name) if is_stack(machine, name) => self.asm_stack(name, own),
                                _ => {
                                    let v = self.asm_input(op, address)?;
                                    self.asm_to(&op.ty, v, own)?
                                }
                            };
                            let out = self.asm_type(&to.ty, bank)?.expect("checked");
                            if own.is_int() && out.is_int() && own.bytes() < out.bytes() {
                                value = self.resize(value, out);
                            }
                            list.push(AsmOperand::Tied { value, to: *n as u32 });
                        }
                        At::Pair => {
                            let second = results.iter().find(|r| r.0 == *n).and_then(|r| r.1).expect("a pair");
                            let (lo, hi) = self.asm_halves(op, address, half)?;
                            list.push(AsmOperand::Tied { value: lo, to: *n as u32 });
                            hidden.push(AsmOperand::Tied { value: hi, to: second as u32 });
                        }
                        _ => return err("inline assembly with an input tied to an output that is not a place"),
                    }
                }
                At::Flag(_) => return err("inline assembly with the flags as an input"),
                At::Constant(_) => return err("inline assembly with a constant as an output"),
            }
        }
        list.append(&mut hidden);
        text += &flags;
        if asm.labels > 0 {
            // A register says where the statement went.
            let selector = list.len();
            text += &template::goto_end(machine, asm.intel, selector, asm.labels);
            list.push(AsmOperand::Out { ty: Type::I32, place: AsmPlace::Class(AsmClass::Int), early: false });
        }
        // One without an output is there for what it does.
        let volatile = asm.volatile || !list.iter().any(|o| matches!(o, AsmOperand::Out { .. }));
        let whole =
            Asm { template: text, intel: asm.intel, volatile, memory, anywhere: false, operands: list, clobbers };
        self.asm_push(whole, &operands, results, asm.labels > 0)
    }

    /// The stack pointer, as an empty statement reads it.
    fn asm_stack(&mut self, name: &str, ty: Type) -> Value {
        let out = AsmOperand::Out { ty, place: AsmPlace::Fixed(name.into()), early: false };
        let asm = Asm {
            template: String::new(),
            intel: false,
            volatile: false,
            memory: false,
            anywhere: false,
            operands: vec![out],
            clobbers: vec![],
        };
        self.push(Inst::Asm(Box::new(asm)), Some(ty))
    }

    /// Writes the statement, and gives the outputs that are parts of its
    /// result, in their order.
    fn asm_push(
        &mut self,
        asm: Asm,
        operands: &[AsmArg],
        results: Vec<(usize, Option<usize>, Option<Value>)>,
        jumps: bool,
    ) -> Result<Vec<Value>, Error> {
        let types: Vec<Type> = asm.outputs().collect();
        let outputs: Vec<usize> =
            (0..asm.operands.len()).filter(|&i| matches!(asm.operands[i], AsmOperand::Out { .. })).collect();
        let whole = self.push(Inst::Asm(Box::new(asm)), types.first().copied());
        // The results follow the statement, before what reads them.
        let values: Vec<Value> = (0..types.len())
            .map(|n| if n == 0 { whole } else { self.push(Inst::Result(whole, n as u32), Some(types[n])) })
            .collect();
        let value = |i: usize| outputs.iter().position(|&o| o == i).map(|n| values[n]);
        if jumps {
            // The last output, which the terminator of the block reads.
            self.asm_went = values.last().copied();
        }
        let mut out = vec![];
        for (i, second, address) in results {
            let op = &operands[i];
            let parts = match (value(i), second) {
                (Some(lo), Some(second)) => {
                    let hi = value(second).expect("a register");
                    let slot = self.slot(2 * u64::from(self.ty(lo).bytes()), 8)?;
                    self.store(lo, slot, 0);
                    self.store(hi, slot, self.ty(lo).bytes().into());
                    self.load_value(&op.ty, slot)?
                }
                (Some(v), None) => self.asm_from(&op.ty, v)?,
                // One in memory: its value is there now.
                (None, _) => {
                    let slot = address.expect("a slot");
                    out.extend(self.load_value(&op.ty, slot)?);
                    continue;
                }
            };
            match address {
                Some(p) => self.store_value(&op.ty, parts, p)?,
                None => out.extend(parts),
            }
        }
        Ok(out)
    }

    /// The operands of a statement, its clobbers, whether it clobbers the
    /// memory, and how many of the operands are outputs.
    #[allow(clippy::type_complexity)]
    fn asm_operands<'a>(
        &mut self,
        machine: Machine,
        ret: &Ty,
        asm: &InlineAsm,
        args: &'a [Arg],
    ) -> Result<(Vec<AsmArg<'a>>, Vec<String>, bool, usize), Error> {
        let mut parts = self.asm_results(ret, &Operands::read(&asm.constraints))?.into_iter();
        let mut args = args.iter();
        let (mut operands, mut clobbers, mut memory, mut outputs) = (vec![], vec![], false, 0);
        // The labels it may jump to come after all the operands.
        for c in split(&asm.constraints).filter(|c| !c.starts_with('!')) {
            if let Some(name) = c.strip_prefix('~') {
                let name = name.trim_start_matches('{').trim_end_matches('}');
                match assign::clobber(machine, name) {
                    Some(Clobber::Memory) => memory = true,
                    Some(Clobber::Nothing) => {}
                    Some(Clobber::Reg(_)) => clobbers.push(name.to_string()),
                    None => return err(format!("inline assembly clobbers {name:?}, which is no known register")),
                }
                continue;
            }
            let constraint = ryvex_asm::constraints::llvm(machine, c).map_err(|e| Error::new(0, e))?;
            let arg = if constraint.output && !constraint.indirect { None } else { args.next() };
            let ty = match arg {
                None => parts.next(),
                Some(a) if constraint.indirect => a.attrs.elementtype.clone(),
                Some(a) => Some(a.ty.clone()),
            };
            let Some(ty) = ty else { return err("inline assembly with an operand of no type") };
            outputs += constraint.output as usize;
            operands.push(AsmArg { constraint, arg, ty });
        }
        // An output written early starts with the value of the input in the
        // same register, as if they were tied; so does the stack pointer,
        // which no statement may change.
        for i in outputs..operands.len() {
            let named = |c: &Constraint| match &c.choices[..] {
                [c] => match &c.register {
                    Some(AsmPlace::Fixed(n)) => assign::register(machine, n),
                    _ => None,
                },
                _ => None,
            };
            let tied = |n: usize| operands.iter().any(|o| o.constraint.choices[0].tied == Some(n as u32));
            if let Some(r) = named(&operands[i].constraint)
                && let Some(n) = (0..outputs).find(|&n| {
                    let c = &operands[n].constraint;
                    (c.early || r == assign::stack(machine)) && named(c) == Some(r) && !tied(n)
                })
            {
                operands[i].constraint.choices = vec![Choice { tied: Some(n as u32), ..Choice::default() }];
            }
        }
        Ok((operands, clobbers, memory, outputs))
    }

    /// Where the operands are: the first alternative that all may take.
    fn asm_places(&self, operands: &[AsmArg], outputs: usize) -> Result<Vec<At>, Error> {
        let most = operands.iter().map(|o| o.constraint.choices.len()).max().unwrap_or(1);
        for n in 0..most {
            let mut places = vec![];
            for (i, op) in operands.iter().enumerate() {
                let choices = &op.constraint.choices;
                let Some(c) = (if choices.len() == 1 { choices.first() } else { choices.get(n) }) else { break };
                match self.asm_place(op, c, i < outputs, outputs)? {
                    Some(at) => places.push(at),
                    None => break,
                }
            }
            if places.len() == operands.len() {
                return Ok(places);
            }
        }
        err("inline assembly with an operand whose type is not one of its constraint")
    }

    fn asm_place(&self, op: &AsmArg, c: &Choice, output: bool, outputs: usize) -> Result<Option<At>, Error> {
        if let Some(cc) = &c.flag {
            return Ok(Some(At::Flag(cc.clone())));
        }
        if let Some(n) = c.tied {
            return Ok((!output && (n as usize) < outputs).then_some(At::Tied(n as usize)));
        }
        let constant = match op.arg {
            // One in a register or in memory of LLVM may be a constant too.
            Some(a) if !output && !op.constraint.indirect && !c.constants.is_empty() => {
                let ty = self.lay().resolve(&a.ty)?;
                let bits = if let Ty::Int(bits @ 2..64) = ty { *bits } else { 64 };
                match (&a.value, self.const_int(&Typed { ty: a.ty.clone(), value: a.value.clone() })) {
                    (_, Some(x)) => c.constants.iter().any(|r| takes(r, signed(ty, x), bits).is_some()),
                    (Operand::Const(Const::Undef | Const::Poison), _) => false,
                    (Operand::Const(_), None) => *ty == Ty::Ptr && c.constants.contains(&AsmConstant::Symbol),
                    _ => false,
                }
            }
            _ => false,
        };
        if constant {
            return Ok(Some(At::Constant(c.constants.clone())));
        }
        let size = self.lay().size(&op.ty)?;
        let machine = Machine::of(self.cx.target.arch).expect("one with an assembler");
        if c.pair && size == 2 * self.lay().ptr_bytes && matches!(self.lay().resolve(&op.ty)?, Ty::Int(_)) {
            return Ok(Some(At::Pair));
        }
        let place = if c.pair { Some(AsmPlace::Fixed("eax".into())) } else { c.register.clone() };
        if let Some(place) = place
            && self.asm_type(&op.ty, bank(machine, &place))?.is_some()
        {
            return Ok(Some(At::Register(place)));
        }
        Ok(c.memory.then_some(At::Memory))
    }

    /// The value of an input, that of the memory for one given by its
    /// address.
    fn asm_input(&mut self, op: &AsmArg, address: Option<Value>) -> Result<Vec<Value>, Error> {
        match (address, op.arg) {
            (Some(p), _) => self.load_value(&op.ty, p),
            (None, Some(a)) => self.operand(&a.ty, &a.value),
            (None, None) => err("inline assembly with an input without a value"),
        }
    }

    /// The type of the IR for a value of type `ty` in a register, none when
    /// it does not fit.
    fn asm_type(&self, ty: &Ty, bank: Bank) -> Result<Option<Type>, Error> {
        let size = self.lay().size(ty)?;
        let scalar = match &self.leaves(ty)?[..] {
            [one] if !matches!(self.lay().resolve(ty)?, Ty::Vector(..) | Ty::X86Fp80) => Some(one.ty),
            _ => None,
        };
        Ok(match (bank, scalar) {
            (Bank::Int, Some(Type::Ptr)) => Some(Type::Ptr),
            (Bank::Int, _) if size > self.lay().ptr_bytes => None,
            (Bank::Int, Some(t)) if t.is_float() => Some(if t == Type::F32 { Type::I32 } else { Type::I64 }),
            (Bank::Int, t) => t,
            (Bank::Vector, Some(t)) if t.is_float() => Some(t),
            (Bank::Vector, _) => match size {
                1..=4 => Some(Type::F32),
                8 => Some(Type::F64),
                16 => Some(abi::vector16(self.lay(), ty).unwrap_or(Type::Vector(Lane::I64))),
                32 => Some(abi::vector32(self.lay(), ty).unwrap_or(Type::Wide(Lane::I64))),
                _ => None,
            },
        })
    }

    /// The parts `v` of a value of type `ty` as the type `t` of a register
    /// ([`Fx::asm_type`]).
    fn asm_to(&mut self, ty: &Ty, v: Vec<Value>, t: Type) -> Result<Value, Error> {
        if let [x] = v[..]
            && !t.is_vector()
        {
            let from = self.ty(x);
            return Ok(match (from.is_float(), t.is_float()) {
                _ if from == t => x,
                (true, false) => self.cast(CastOp::Bitcast, x, t),
                (false, true) => {
                    let int = if t == Type::F32 { Type::I32 } else { Type::I64 };
                    let x = self.resize(x, int);
                    self.cast(CastOp::Bitcast, x, t)
                }
                _ => self.resize(x, t),
            });
        }
        if t.is_vector() && self.vector_lanes(ty) == Some((t, v.len())) {
            return Ok(self.pack(t, &v));
        }
        let slot = self.asm_spill(ty, v)?;
        Ok(self.load(t, slot, 0))
    }

    /// The parts of a value of type `ty` that a statement left in a
    /// register as `v`.
    fn asm_from(&mut self, ty: &Ty, v: Value) -> Result<Vec<Value>, Error> {
        let t = self.ty(v);
        let leaves = self.leaves(ty)?;
        if let [leaf] = &leaves[..]
            && !t.is_vector()
        {
            let (to, bits) = (leaf.ty, leaf.bits);
            let x = match (t.is_float(), to.is_float()) {
                _ if t == to => v,
                (false, true) => {
                    let v = self.resize(v, if to == Type::F32 { Type::I32 } else { Type::I64 });
                    self.cast(CastOp::Bitcast, v, to)
                }
                (true, false) => {
                    let v = self.cast(CastOp::Bitcast, v, if t == Type::F32 { Type::I32 } else { Type::I64 });
                    self.resize(v, to)
                }
                _ => self.resize(v, to),
            };
            // The statement may leave anything above the bits of the type.
            let whole = !to.is_int() || to == Type::Ptr;
            return Ok(vec![if whole { x } else { self.canon(x, bits) }]);
        }
        if t.is_vector() && self.vector_lanes(ty) == Some((t, leaves.len())) {
            return Ok(self.unpack(v));
        }
        let size = u64::from(t.bytes()).max(self.lay().size(ty)?);
        let slot = self.slot(size, size.next_power_of_two().min(32))?;
        self.store(v, slot, 0);
        self.load_value(ty, slot)
    }

    /// A value in memory of its own, whole for the widest register it may
    /// be read into.
    fn asm_spill(&mut self, ty: &Ty, v: Vec<Value>) -> Result<Value, Error> {
        let size = self.lay().size(ty)?.max(1).next_power_of_two();
        let slot = self.slot(size.max(8), size.clamp(8, 32))?;
        self.store_value(ty, v, slot)?;
        Ok(slot)
    }

    fn asm_halves(&mut self, op: &AsmArg, address: Option<Value>, half: Type) -> Result<(Value, Value), Error> {
        let v = self.asm_input(op, address)?;
        let slot = self.asm_spill(&op.ty, v)?;
        Ok((self.load(half, slot, 0), self.load(half, slot, half.bytes().into())))
    }

    /// A statement that does nothing: its outputs.
    fn asm_barrier(&mut self, ret: &Ty, o: &Operands, args: &[Arg]) -> Result<Vec<Value>, Error> {
        let parts = self.asm_results(ret, o)?;
        // The values of the inputs, before any output is written.
        let mut given = vec![];
        for at in 0..o.outputs_in_memory.len() {
            given.push(match o.tied(at) {
                Some(i) => Some((args[i].ty.clone(), self.operand(&args[i].ty, &args[i].value)?)),
                None => None,
            });
        }
        let (mut out, mut in_memory) = (vec![], 0);
        for (at, given) in given.into_iter().enumerate() {
            if o.outputs_in_memory[at] {
                if let Some((from, v)) = given {
                    let place = &args[in_memory];
                    let Some(ty) = &place.attrs.elementtype else {
                        return err("inline assembly with an output in memory of no type");
                    };
                    let p = self.arg1(place)?;
                    // A structure is given as an integer of its size.
                    if self.lay().size(&from)? == self.lay().size(ty)? {
                        self.store_value(&from, v, p)?;
                    } else {
                        let v = self.asm_tied(&from, v, ty)?;
                        self.store_value(ty, v, p)?;
                    }
                }
                in_memory += 1;
                continue;
            }
            let n = at - in_memory;
            let ty = &parts[n];
            match given {
                Some((from, v)) => out.extend(self.asm_tied(&from, v, ty)?),
                None if o.outputs[n].starts_with('{') => {
                    return err(format!(
                        "inline assembly that reads the register {} as it is is not supported",
                        o.outputs[n]
                    ));
                }
                None => out.extend(self.constant(ty, &Const::Undef)?),
            }
        }
        if o.memory {
            self.access(Access::Barrier, vec![], None);
        }
        Ok(out)
    }

    /// The value of an input as the output in the same register has it: the
    /// low bits of an integer, whose others are not known when the output is
    /// wider.
    fn asm_tied(&mut self, from: &Ty, v: Vec<Value>, to: &Ty) -> Result<Vec<Value>, Error> {
        let (a, b) = (self.lay().resolve(from)?.clone(), self.lay().resolve(to)?.clone());
        match (&a, &b) {
            _ if a == b => Ok(v),
            (Ty::Int(m), Ty::Int(n)) if *m <= 64 && *n <= 64 => {
                self.convert(if m < n { "zext" } else { "trunc" }, from, v, to)
            }
            (Ty::Ptr, Ty::Int(..=64)) => self.convert("ptrtoint", from, v, to),
            _ => err("inline assembly whose output is tied to an input of another type is not supported"),
        }
    }

    /// The type of each output that is a part of the result.
    fn asm_results(&self, ret: &Ty, o: &Operands) -> Result<Vec<Ty>, Error> {
        let parts = match (self.lay().resolve(ret)?, o.outputs.len()) {
            (Ty::Void, 0) => vec![],
            (_, 1) => vec![ret.clone()],
            (Ty::Struct(fields, _), n) if fields.len() == n => fields.clone(),
            _ => return err("inline assembly whose outputs are not those of its type"),
        };
        Ok(parts)
    }
}

#[cfg(test)]
mod tests {
    use super::{gnu_text, without_dollars};

    #[test]
    fn a_number_of_intel_has_no_dollar() {
        assert_eq!(without_dollars("int $$0x29\nmov eax, $5"), "int 0x29\nmov eax, 5");
        for same in ["call a$1", "mov eax, $x", "nop", "$"] {
            assert_eq!(without_dollars(same), same);
        }
    }

    #[test]
    fn a_text_of_llvm_is_one_of_gnu_c() {
        for (text, count, wanted) in [
            ("addl $1, ${0:k}\n", 2, Some("addl %1, %k0\n")),
            ("movl $$5, %eax", 0, Some("movl $5, %%eax")),
            ("$(a$|b$) {c|d}", 0, Some("{a|b} %{c%|d%}")),
            ("fmov ${0:v}.2d, $12", 13, Some("fmov %0.2d, %12")),
            ("jmp ${1:l}; x${:uid}", 1, Some("jmp .Lryvex_goto0; x%=")),
            ("$", 0, None),
            ("${0:xy}", 1, None),
            ("${0", 1, None),
            ("$a", 1, None),
        ] {
            assert_eq!(gnu_text(text, count).as_deref(), wanted, "{text}");
        }
    }
}
