//! The functions that are assembly alone (`__attribute__((naked))` of C and
//! C++, `naked` of LLVM IR): a front end makes them as the others, and their
//! statements become a part of a file of assembly ([`crate::file`]), whose
//! object is joined to that of the module.

use crate::statement;
use crate::template::Operand;
use crate::{Machine, assign::Pool};
use ryvex_ir::{Asm, AsmConstant, AsmOperand, AsmPlace, Function, Inst, Linkage, Module, Term, Used};
use std::collections::HashSet;
use std::fmt::Write;

/// Takes the function `name` out of `module`, with its other names, and
/// gives its text. `visibility` is what an object says of the symbol
/// (`hidden`, `protected`). What the text names in the module is kept there.
/// Only the statements count: the front end has checked that there is
/// nothing else, but for the trap of a function whose end is reached
/// (`trap`).
pub fn take(
    machine: Machine,
    module: &mut Module,
    name: &str,
    visibility: Option<&str>,
    trap: bool,
) -> Result<String, String> {
    let at = module.functions.iter().position(|f| f.name == name).expect("a function of the module");
    let f = module.functions.remove(at);
    let mut code = statements(machine, &f)?;
    if trap {
        code += match machine {
            Machine::X86_64 | Machine::I686 => "\tud2\n",
            Machine::Aarch64 => "\tbrk #1\n",
            Machine::Riscv64 | Machine::Riscv32 => "\tunimp\n",
        };
    }
    let words: HashSet<&str> = code.split(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '$' | '.'))).collect();
    let kept: Vec<String> =
        module.definitions().map(|d| d.0).filter(|d| words.contains(d) && *d != name).map(String::from).collect();
    for symbol in kept {
        if !module.used.iter().any(|u| u.symbol == symbol) {
            module.used.push(Used { symbol, retain: false });
        }
    }
    let once = f.linkage == Linkage::Once;
    let section = match &f.section {
        Some(s) => s.clone(),
        None if once => format!(".text.{name}"),
        None => ".text".into(),
    };
    let align = f.code_align.max(if machine.is_x86() { 16 } else { 4 });
    let mut out = format!("\t.pushsection {section},");
    out += &if once { format!("\"axG\",@progbits,{name},comdat\n") } else { "\"ax\",@progbits\n".into() };
    _ = writeln!(out, "\t.balign {align}");
    let said = |out: &mut String, name: &str, linkage: Linkage| {
        match linkage {
            Linkage::Local => {}
            Linkage::Export => _ = writeln!(out, "\t.globl {name}"),
            Linkage::Weak | Linkage::Once => _ = writeln!(out, "\t.weak {name}"),
        }
        _ = writeln!(out, "\t.type {name}, @function");
    };
    said(&mut out, name, f.linkage);
    if let Some(v) = visibility.filter(|_| f.linkage != Linkage::Local) {
        _ = writeln!(out, "\t.{v} {name}");
    }
    let (others, rest) = std::mem::take(&mut module.aliases).into_iter().partition(|a| a.target == name);
    module.aliases = rest;
    let others: Vec<ryvex_ir::Alias> = others;
    for a in &others {
        said(&mut out, &a.name, a.linkage);
    }
    _ = write!(out, "{name}:\n\t.cfi_startproc\n{code}\t.cfi_endproc\n\t.size {name}, .-{name}\n");
    for a in &others {
        _ = writeln!(out, "\t.set {}, {name}", a.name);
    }
    module.used.retain(|u| u.symbol != name && !others.iter().any(|a| a.name == u.symbol));
    out += "\t.popsection\n";
    Ok(out)
}

/// The text of the statements of a function, one after the other.
fn statements(machine: Machine, f: &Function) -> Result<String, String> {
    let mut out = String::new();
    let mut count = 0;
    for b in &f.blocks {
        if matches!(b.term, Term::Br(..) | Term::Switch(..)) {
            return Err("a naked function whose assembly goes to its labels is not supported".into());
        }
        for &v in &b.insts {
            let Inst::Asm(asm) = f.inst(v) else { continue };
            count += 1;
            let text = text(machine, f, asm, count)?;
            if asm.intel {
                _ = write!(out, "\t.intel_syntax noprefix\n\t{text}\n\t.att_syntax prefix\n");
            } else {
                _ = writeln!(out, "\t{text}");
            }
        }
    }
    Ok(out)
}

fn text(machine: Machine, f: &Function, asm: &Asm, count: usize) -> Result<String, String> {
    let mut asm = asm.clone();
    // The labels of one file: `%=` is of this statement alone.
    let mut template = String::new();
    let mut chars = asm.template.chars();
    while let Some(c) = chars.next() {
        match (c, if c == '%' { chars.next() } else { None }) {
            (_, Some('=')) => _ = write!(template, "_{}_{count}", f.name),
            (c, next) => template.extend([c].into_iter().chain(next)),
        }
    }
    asm.template = template;
    // The memory at a symbol is reached by its name: there is no register
    // to put its address in.
    let mut memory = vec![];
    for (i, op) in asm.operands.iter_mut().enumerate() {
        if let AsmOperand::Mem { addr, offset } = *op
            && let Some((number, Some(name))) = statement::constant(f, addr)
        {
            memory.push((i, Operand::Symbol { name, offset: number + i64::from(offset) }));
            *op = AsmOperand::In { value: addr, place: AsmPlace::Constant(vec![AsmConstant::Symbol]) };
        }
    }
    let target = statement::Target {
        machine,
        pool: Pool { ints: &[], vectors: &[] },
        reserved: &[],
        frame: false,
        symbols: true,
    };
    let constants = |o: &AsmOperand| matches!(o, AsmOperand::In { place: AsmPlace::Constant(_), .. });
    if !asm.operands.iter().all(constants) {
        return Err("an operand of the assembly of a naked function is not a constant".into());
    }
    let mut read = statement::read(&target, f, &asm)?;
    for (i, operand) in memory {
        read.set_operand(i, operand);
    }
    read.text(&|_| unreachable!("no slot"))
}
