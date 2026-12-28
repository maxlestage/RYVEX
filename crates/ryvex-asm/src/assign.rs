//! The registers of the operands of a statement, chosen before the
//! allocator of the backend runs: it moves the values there and back, as
//! for the arguments and the results of a call.

use crate::Machine;
use crate::riscv::names;
use ryvex_ir::{Asm, AsmClass, AsmOperand, AsmPlace, Type, Value};
use std::collections::HashMap;

/// A register by its number in the encodings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reg {
    Int(u8),
    Vector(u8),
}

impl Reg {
    fn bit(self) -> u64 {
        match self {
            Reg::Int(n) => 1 << n,
            Reg::Vector(n) => 1 << (32 + n),
        }
    }
}

/// The register of a name, whatever the part of it the name says (`al` is
/// `rax`).
pub fn register(machine: Machine, name: &str) -> Option<Reg> {
    let name = name.trim_start_matches('%').to_ascii_lowercase();
    if machine.is_riscv() {
        let int = names::integer(&name).map(|n| Reg::Int(n as u8));
        return int.or_else(|| names::float(&name).map(|n| Reg::Vector(n as u8)));
    }
    let digits = |prefix: &str| name.strip_prefix(prefix).and_then(|d| d.parse::<u8>().ok());
    if machine == Machine::Aarch64 {
        return match name.as_str() {
            "sp" | "wsp" => Some(Reg::Int(31)),
            "lr" => Some(Reg::Int(30)),
            "fp" => Some(Reg::Int(29)),
            _ => match digits("x").or(digits("w")).or(digits("r")) {
                Some(n) => (n < 31).then_some(Reg::Int(n)),
                None => {
                    ["v", "q", "d", "s", "h", "b"].iter().find_map(|p| digits(p)).filter(|n| *n < 32).map(Reg::Vector)
                }
            },
        };
    }
    let count = if machine == Machine::X86_64 { 16 } else { 8 };
    if let Some(n) = digits("xmm").or(digits("ymm")) {
        return (n < count).then_some(Reg::Vector(n));
    }
    if let Some(rest) = name.strip_prefix('r') {
        let number = rest.trim_end_matches(['d', 'w', 'b']);
        if let Ok(n) = number.parse::<u8>() {
            return (rest.len() - number.len() < 2 && (8..count).contains(&n)).then_some(Reg::Int(n));
        }
    }
    const LOW: [&str; 8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
    let n = LOW.iter().position(|r| {
        name.strip_prefix(['e', 'r']).unwrap_or(&name) == *r
            // `al`, `ah`, `sil`.
            || name.len() == 2 && r.ends_with('x') && r[..1] == name[..1] && matches!(&name[1..], "l" | "h")
            || name.strip_suffix('l') == Some(r)
    })?;
    if name.starts_with('r') && machine == Machine::I686 {
        return None;
    }
    Some(Reg::Int(n as u8))
}

/// The stack pointer.
pub fn stack(machine: Machine) -> Reg {
    Reg::Int(match machine {
        Machine::X86_64 | Machine::I686 => 4,
        Machine::Aarch64 => 31,
        Machine::Riscv64 | Machine::Riscv32 => 2,
    })
}

/// What a clobber means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clobber {
    Memory,
    Reg(Reg),
    /// Flags, and registers no code of RYVEX keeps a value in across a
    /// statement: those of the x87, the masks of AVX-512, the vectors of
    /// RISC-V.
    Nothing,
}

pub fn clobber(machine: Machine, name: &str) -> Option<Clobber> {
    let name = name.trim_start_matches('%').to_ascii_lowercase();
    if name == "memory" {
        return Some(Clobber::Memory);
    }
    // On i686 the names of the whole registers of x86-64 (`rax`) are those
    // of their lower halves, as GCC reads them there.
    let own = match machine {
        Machine::I686 => {
            register(Machine::X86_64, &name).filter(|r| matches!(r, Reg::Int(n) | Reg::Vector(n) if *n < 8))
        }
        _ => register(machine, &name),
    };
    if let Some(r) = own {
        return Some(Clobber::Reg(r));
    }
    let numbered = |prefix: &str, count: u8| {
        name.strip_prefix(prefix)
            .and_then(|d| d.trim_start_matches('(').trim_end_matches(')').parse::<u8>().ok())
            .is_some_and(|n| n < count)
    };
    let nothing = if machine.is_riscv() {
        matches!(name.as_str(), "cc" | "fflags" | "frm" | "fcsr" | "vl" | "vtype" | "vxsat" | "vxrm")
            || numbered("v", 32)
    } else if machine == Machine::Aarch64 {
        matches!(name.as_str(), "cc" | "nzcv" | "fpsr" | "fpcr" | "ffr" | "vg" | "za") || numbered("p", 16)
    } else {
        // The high halves of the vectors are never kept across a statement
        // but in a whole register, whose name is that of `xmm`.
        matches!(
            name.as_str(),
            "cc" | "flags" | "dirflag" | "fpsr" | "fpcr" | "st" | "redzone" | "mxcsr" | "eflags" | "rflags"
        ) || numbered("st", 8)
            || numbered("mm", 8)
            || numbered("k", 8)
            || numbered("tmm", 8)
            || numbered("xmm", 32)
            || numbered("ymm", 32)
    };
    if nothing {
        return Some(Clobber::Nothing);
    }
    if machine.is_riscv() {
        return None;
    }
    // The registers of AVX-512, and those of SVE, whose low parts are kept.
    let low = name.strip_prefix(if machine == Machine::Aarch64 { "z" } else { "zmm" })?.parse::<u8>().ok()?;
    let own = if machine == Machine::I686 {
        8
    } else if machine.is_x86() {
        16
    } else {
        32
    };
    if low < own { Some(Clobber::Reg(Reg::Vector(low))) } else { (low < 32).then_some(Clobber::Nothing) }
}

/// The registers a statement may be given, the preferred ones first.
#[derive(Clone, Copy, Debug)]
pub struct Pool<'a> {
    pub ints: &'a [u8],
    pub vectors: &'a [u8],
}

/// The registers of a statement.
#[derive(Clone, Debug, PartialEq)]
pub struct Assigned {
    /// Of each operand, but the constants and the memory that needs none.
    pub regs: Vec<Option<Reg>>,
    /// Overwritten, outputs left out.
    pub clobbers: Vec<Reg>,
}

/// Gives a register to each operand of a statement. `ty` is the type of a
/// value, `needs` whether an operand in memory takes a register for its
/// address. No output shares the register of such an address if there are
/// enough of them: it may where it is not written early, but the operand
/// may well be none in another compiler (`global(%rip)`), so that programs
/// forget to say it.
pub fn assign(
    machine: Machine,
    asm: &Asm,
    ty: &dyn Fn(Value) -> Type,
    needs: &dyn Fn(usize) -> bool,
    pool: &Pool,
) -> Result<Assigned, String> {
    let with = |apart| assign_with(machine, asm, ty, needs, pool, apart);
    with(true).or_else(|_| with(false))
}

/// `apart`: the registers of addresses are of no output.
fn assign_with(
    machine: Machine,
    asm: &Asm,
    ty: &dyn Fn(Value) -> Type,
    needs: &dyn Fn(usize) -> bool,
    pool: &Pool,
    apart: bool,
) -> Result<Assigned, String> {
    let mut clobbers = vec![];
    for c in &asm.clobbers {
        match clobber(machine, c) {
            Some(Clobber::Reg(r)) if !clobbers.contains(&r) => clobbers.push(r),
            Some(_) => {}
            None => return Err(format!("the register {c:?} that the assembly clobbers is not known")),
        }
    }
    let gone: u64 = clobbers.iter().fold(0, |m, r| m | r.bit());
    // What is taken while the operands are read, and when the outputs are
    // written. An output that is written early is in both.
    let (mut read, mut written) = (0u64, 0u64);
    let mut regs: Vec<Option<Reg>> = vec![None; asm.operands.len()];
    let tied = |n: usize| asm.operands.iter().any(|o| matches!(o, AsmOperand::Tied { to, .. } if *to as usize == n));
    let word = machine.word();
    // What the named registers start with.
    let mut held: HashMap<Reg, Value> = HashMap::new();
    // The named registers first, then the narrow classes, then the others.
    for pass in 0..3 {
        for (i, op) in asm.operands.iter().enumerate() {
            let (place, own, output, early) = match op {
                AsmOperand::Out { ty, place, early } => (place, *ty, true, *early),
                AsmOperand::In { value, place } => (place, ty(*value), false, false),
                AsmOperand::Mem { .. } if needs(i) => (&AsmPlace::Class(AsmClass::Int), Type::Ptr, false, false),
                _ => continue,
            };
            let turn = match place {
                AsmPlace::Constant(_) => continue,
                AsmPlace::Fixed(_) => 0,
                AsmPlace::Class(AsmClass::Int | AsmClass::Vector) => 2,
                AsmPlace::Class(_) => 1,
            };
            if turn != pass {
                continue;
            }
            let int = own.is_int();
            let size = if own == Type::Ptr { word } else { own.bytes() };
            let address = matches!(op, AsmOperand::Mem { .. });
            let (is_read, is_written) = (!output || early || tied(i), output || address && apart);
            let free = |r: Reg| !(is_read && read & r.bit() != 0 || is_written && written & r.bit() != 0);
            let reg = match place {
                AsmPlace::Fixed(name) => {
                    let r = register(machine, name).ok_or_else(|| format!("the register {name:?} is not known"))?;
                    // The same value for two operands: once in its register.
                    let same = matches!(op, AsmOperand::In { value, .. } if held.get(&r) == Some(value));
                    if !free(r) && !same {
                        return Err(format!("two operands of the assembly in the register {name}"));
                    }
                    if output && gone & r.bit() != 0 {
                        return Err(format!("the assembly clobbers the register {name} of an output"));
                    }
                    let value = match op {
                        AsmOperand::In { value, .. } => Some(*value),
                        _ => asm.tied_to(i as u32),
                    };
                    held.extend(value.map(|v| (r, v)));
                    r
                }
                AsmPlace::Class(class) => {
                    let (list, of): (&[u8], fn(u8) -> Reg) = match class {
                        AsmClass::Int | AsmClass::Byte | AsmClass::Legacy => (pool.ints, Reg::Int),
                        _ => (pool.vectors, Reg::Vector),
                    };
                    // The registers that three bits name.
                    let low = machine.is_riscv() && matches!(class, AsmClass::Byte | AsmClass::VectorFirst);
                    let max = match class {
                        _ if low => 16,
                        // The byte of a register of i686 has a name in the
                        // first four alone.
                        AsmClass::Int if machine == Machine::I686 && size == 1 => 4,
                        AsmClass::Byte if machine.is_x86() => 4,
                        AsmClass::Legacy | AsmClass::VectorFirst => 8,
                        AsmClass::VectorLow => 16,
                        _ => 32,
                    };
                    let found = list
                        .iter()
                        .map(|&n| (n, of(n)))
                        .find(|&(n, r)| n < max && (!low || n >= 8) && gone & r.bit() == 0 && free(r));
                    found.ok_or("the assembly has more operands than there are registers for them")?.1
                }
                AsmPlace::Constant(_) => unreachable!("skipped"),
            };
            if int != matches!(reg, Reg::Int(_)) || int && size > word {
                return Err(format!("a value of type {own} is not one for the register the assembly wants"));
            }
            if is_read {
                read |= reg.bit();
            }
            if is_written {
                written |= reg.bit();
            }
            regs[i] = Some(reg);
        }
    }
    for (i, op) in asm.operands.iter().enumerate() {
        if let AsmOperand::Tied { to, .. } = op {
            regs[i] = regs[*to as usize];
        }
    }
    Ok(Assigned { regs, clobbers })
}
