//! The functions that the processor calls (`__attribute__((interrupt))` of C
//! and C++, `x86_intrcc` and `"interrupt"` of LLVM IR, `extern
//! "x86-interrupt"` of Rust): the program they stop finds every register as
//! it was, and they end by the instruction that goes back to it.
//!
//! A front end makes such a function as the others, with the C convention:
//! its parameters are the address of what the processor pushed, then the
//! error code. [`enter`] gives it another name and writes in assembly the
//! one that the processor calls, which saves the registers that a function
//! of C may change, calls it, and goes back.

use crate::Machine;
use crate::naked::{Entry, define};
use ryvex_codegen::cpu::{self, Features};
use ryvex_ir::{Function, Inst, Linkage, Module, Used};
use std::fmt::Write;

/// How a function is called, and goes back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// x86-64: by a gate of the table of the interruptions, whose exception
    /// pushes an error code or not; `iretq`.
    X86 { code: bool },
    /// RISC-V: by the address in `mtvec`; `mret`.
    Machine,
    /// RISC-V: by the address in `stvec`; `sret`.
    Supervisor,
}

/// The name of the function that the one the processor calls calls.
pub const SUFFIX: &str = ".handler";

/// Makes the function `name` of `module` one that the processor calls: gives
/// the text of its entry (see [`crate::naked::take`] for `visibility`).
pub fn enter(
    machine: Machine,
    module: &mut Module,
    name: &str,
    visibility: Option<&str>,
    kind: Kind,
) -> Result<String, String> {
    let at = module.functions.iter().position(|f| f.name == name).expect("a function of the module");
    let inner = format!("{name}{SUFFIX}");
    let f = &module.functions[at];
    let code = match (machine, kind) {
        (Machine::X86_64, Kind::X86 { code }) => {
            let own = f.cpu.as_deref().and_then(Features::parse_names).unwrap_or_else(cpu::current);
            if !own.has(Features::NO_SSE) {
                return Err("a function that the processor calls would change the registers of SSE of the program \
                            it stops: it is compiled without them (-mgeneral-regs-only, \
                            target(\"general-regs-only\"), the target x86_64-unknown-none of Rust)"
                    .into());
            }
            x86(&inner, code)
        }
        (Machine::Riscv64 | Machine::Riscv32, Kind::Machine | Kind::Supervisor) => {
            riscv(&inner, machine == Machine::Riscv64, changes_floats(f), kind == Kind::Supervisor)
        }
        _ => return Err("a function that the processor calls is not supported on this target".into()),
    };
    let entry = Entry { name, linkage: f.linkage, section: f.section.clone(), align: f.code_align };
    let f = &mut module.functions[at];
    f.name.clone_from(&inner);
    f.linkage = Linkage::Local;
    let text = define(machine, module, &entry, visibility, &code);
    module.used.push(Used { symbol: inner, retain: false });
    Ok(text)
}

/// The processor aligns the stack on 16 bytes, then pushes ss, rsp, rflags,
/// cs, rip and the error code, if there is one.
fn x86(inner: &str, code: bool) -> String {
    let saved = ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"];
    let word = 8 * i64::from(code);
    let mut out = String::from("\t.cfi_signal_frame\n");
    // What is above: where the program was, and its stack.
    _ = writeln!(out, "\t.cfi_def_cfa %rsp, {}", 40 + word);
    out += "\t.cfi_offset %rip, -40\n\t.cfi_offset %rsp, -16\n";
    for (i, r) in saved.iter().enumerate() {
        let at = 40 + word + 8 * (i as i64 + 1);
        _ = writeln!(out, "\tpushq %{r}\n\t.cfi_adjust_cfa_offset 8\n\t.cfi_offset %{r}, -{at}");
    }
    let depth = 8 * saved.len() as i64 + word;
    if code {
        out += "\tsubq $8, %rsp\n\t.cfi_adjust_cfa_offset 8\n";
        _ = writeln!(out, "\tmovq {depth}(%rsp), %rsi");
    }
    _ = writeln!(out, "\tleaq {}(%rsp), %rdi\n\tcld\n\tcall {}", depth + word, crate::naked::quoted(inner));
    if code {
        out += "\taddq $8, %rsp\n\t.cfi_adjust_cfa_offset -8\n";
    }
    for r in saved.iter().rev() {
        _ = writeln!(out, "\tpopq %{r}\n\t.cfi_adjust_cfa_offset -8\n\t.cfi_restore %{r}");
    }
    if code {
        out += "\taddq $8, %rsp\n\t.cfi_adjust_cfa_offset -8\n";
    }
    out + "\tiretq\n"
}

/// Whether a function may change a float register: it computes a float, or
/// calls another, or a statement of assembly that says so. The others work
/// where the float unit is off too.
fn changes_floats(f: &Function) -> bool {
    f.blocks.iter().flat_map(|b| &b.insts).any(|&v| {
        f.ty(v).is_some_and(|t| t.is_float() || t.is_vector())
            || match f.inst(v) {
                Inst::Call(..) | Inst::CallInd(..) | Inst::CallAs(..) => true,
                Inst::Asm(a) => a.clobbers.iter().any(|c| c.starts_with('f')),
                _ => false,
            }
    })
}

fn riscv(inner: &str, wide: bool, floats: bool, supervisor: bool) -> String {
    let word = if wide { 8 } else { 4 };
    let named = |name: &str, n: usize| (0..n).map(|i| format!("{name}{i}")).collect::<Vec<_>>();
    let ints = [vec!["ra".to_string()], named("t", 7), named("a", 8)].concat();
    let vectors = if floats { [named("ft", 12), named("fa", 8)].concat() } else { vec![] };
    let (store, load) = if wide { ("sd", "ld") } else { ("sw", "lw") };
    let state = word * ints.len();
    let first = (state + word).next_multiple_of(8);
    let size = if floats { first + 8 * vectors.len() } else { state }.next_multiple_of(16);
    let mut out = format!("\taddi sp, sp, -{size}\n\t.cfi_def_cfa_offset {size}\n");
    for (i, r) in ints.iter().enumerate() {
        _ = writeln!(out, "\t{store} {r}, {}(sp)\n\t.cfi_offset {r}, {}", word * i, (word * i) as i64 - size as i64);
    }
    if floats {
        // The flags of the floats, and how they are rounded.
        _ = writeln!(out, "\tfrcsr t0\n\t{store} t0, {state}(sp)");
    }
    for (i, r) in vectors.iter().enumerate() {
        _ = writeln!(out, "\tfsd {r}, {}(sp)", first + 8 * i);
    }
    _ = writeln!(out, "\tcall {}", crate::naked::quoted(inner));
    for (i, r) in vectors.iter().enumerate() {
        _ = writeln!(out, "\tfld {r}, {}(sp)", first + 8 * i);
    }
    if floats {
        _ = writeln!(out, "\t{load} t0, {state}(sp)\n\tfscsr t0");
    }
    for (i, r) in ints.iter().enumerate() {
        _ = writeln!(out, "\t{load} {r}, {}(sp)\n\t.cfi_restore {r}", word * i);
    }
    _ = writeln!(out, "\taddi sp, sp, {size}\n\t.cfi_def_cfa_offset 0");
    out + if supervisor { "\tsret\n" } else { "\tmret\n" }
}
