//! Inline assembly. RYVEX has no assembler for the statements of a program:
//! those read here are the few that real programs have in their headers and
//! that need none.
//!
//! - An empty statement, a barrier for the compiler. An output tied to an
//!   input is the value of the input (`asm("" : "+r"(x))` keeps the
//!   optimizer from knowing `x`), written to its place when the output is
//!   in memory (`"+rm"`), and `memory` among what it changes is a call that
//!   no optimization looks into. An output in a register it names, tied to
//!   nothing, reads that register (`rsp`, the thread pointer): refused.
//! - The hint of a loop that waits (`pause`, `yield`), as an empty one, and
//!   the fence of the memory (`mfence`, `dmb ish`).
//! - On x86-64 and i686: `int3`, and `cpuid`, `xgetbv`, `rdtsc` and `rdtscp`
//!   with their operands in their own registers
//!   ([`ryvex_codegen::x86_insts`]).
//! - Windows on ARM64: the `brk 0xF003` of `__fastfail`, as the standard
//!   library of Rust writes it.
//!
//! Anything else is refused, with its text.

use crate::Error;
use crate::abi::Abi;
use crate::llvm::{Arg, Const, Ty};
use crate::memory::Access;
use crate::translate::{Fx, err};
use ryvex_codegen::{Arch, x86_insts};
use ryvex_ir::{Inst, Type, Value};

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
        for c in constraints.split(',').filter(|c| !c.is_empty()) {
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

/// The text of a statement in the syntax of AT&T: the first of the two of
/// each `$(...$|...$)`, which headers for both syntaxes have.
fn at_and_t(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        let (before, mark) = rest.split_at(at);
        out.push_str(before);
        rest = match mark.as_bytes().get(1) {
            Some(b'(' | b')') => &mark[2..],
            Some(b'|') => mark.find("$)").map_or("", |end| &mark[end..]),
            // A dollar itself.
            Some(b'$') => {
                out.push('$');
                &mark[2..]
            }
            _ => {
                out.push('$');
                &mark[1..]
            }
        };
    }
    out + rest
}

/// The instructions of a statement, each with one space between its words.
fn instructions(text: &str) -> Vec<String> {
    at_and_t(text)
        .split(['\n', ';'])
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" ").to_ascii_lowercase())
        .filter(|line| !line.is_empty())
        .collect()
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
    pub(crate) fn inline_asm(
        &mut self,
        ret: &Ty,
        text: &str,
        constraints: &str,
        args: &[Arg],
    ) -> Result<Vec<Value>, Error> {
        let refused = || err(format!("inline assembly is not supported: {text:?}"));
        let operands = Operands::read(constraints);
        if operands.inputs.len() != args.len() {
            return refused();
        }
        let instructions = instructions(text);
        let words: Vec<&str> = instructions.iter().map(|i| i.as_str()).collect();
        let arch = self.cx.target.arch;
        let x86 = matches!(arch, Arch::X86_64 | Arch::I686);
        match words[..] {
            [] => return self.asm_barrier(ret, &operands, args),
            ["pause"] | ["rep nop"] | ["rep", "nop"] if x86 && *ret == Ty::Void => {
                return self.asm_barrier(ret, &operands, args);
            }
            ["yield"] if arch == Arch::Aarch64 && *ret == Ty::Void => {
                return self.asm_barrier(ret, &operands, args);
            }
            ["mfence"] if x86 && *ret == Ty::Void => {
                self.atomic_fence()?;
                return self.asm_barrier(ret, &operands, args);
            }
            ["dmb ish" | "dmb ishld" | "dmb ishst"] if arch == Arch::Aarch64 && *ret == Ty::Void => {
                self.atomic_fence()?;
                return self.asm_barrier(ret, &operands, args);
            }
            ["int3" | "int $3" | "int 3"] if self.cx.x86_insts && *ret == Ty::Void => {
                self.breakpoint();
                return Ok(vec![]);
            }
            [brk] if self.cx.abi == Abi::WinA64 && *ret == Ty::Void && is_fastfail(brk, constraints, args) => {
                // The backend writes the `brk #0xF003` of the call it
                // becomes.
                let code = self.operand(&args[0].ty, &args[0].value)?[0];
                self.push(Inst::Call(ryvex_codegen::windows::FASTFAIL.into(), vec![code], false), None);
                return Ok(vec![]);
            }
            _ => {}
        }
        if self.cx.x86_insts {
            // clang keeps the rbx of the function around `cpuid` in the
            // register of the second output, which has its result then.
            let (name, ebx) = match words[..] {
                ["xchgq %rbx,${1:q}" | "xchgq %rbx, ${1:q}", cpuid, "xchgq %rbx,${1:q}" | "xchgq %rbx, ${1:q}"]
                    if operands.outputs_in_memory.first() == Some(&false) =>
                {
                    (cpuid, Some(1))
                }
                [one] => (one, None),
                _ => return refused(),
            };
            let special = x86_insts::Special::ALL.into_iter().find(|s| s.mnemonic() == name);
            if let Some(special) = special
                && let Some(values) = self.asm_special(ret, &operands, args, special, ebx)?
            {
                return Ok(values);
            }
        }
        refused()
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

    /// One of the instructions with registers of their own; nothing if its
    /// operands are not in those. `ebx`: the output that has the ebx of
    /// `cpuid`, whatever its register.
    fn asm_special(
        &mut self,
        ret: &Ty,
        o: &Operands,
        args: &[Arg],
        special: x86_insts::Special,
        ebx: Option<usize>,
    ) -> Result<Option<Vec<Value>>, Error> {
        let register = |c: &str| {
            let name = c.strip_prefix('{')?.strip_suffix('}')?;
            ["a", "b", "c", "d"].iter().position(|r| {
                let r = |s: &str| name == format!("{s}{r}x");
                r("") || r("e") || r("r")
            })
        };
        let word = |fx: &Self, ty: &Ty| matches!(fx.lay().resolve(ty), Ok(Ty::Int(32 | 64)));
        let parts = self.asm_results(ret, o)?;
        // An output in memory has no register.
        if o.outputs_in_memory.contains(&true) || !parts.iter().all(|t| word(self, t)) {
            return Ok(None);
        }
        let mut places = vec![];
        for (n, c) in o.outputs.iter().enumerate() {
            let place = if ebx == Some(n) { Some(1) } else { register(c) };
            match place {
                Some(r) if special.uses()[r].1 || special.uses()[r].0 => places.push(r),
                _ => return Ok(None),
            }
        }
        let mut given = [None; 4];
        for (c, a) in o.inputs.iter().zip(args) {
            let r = match c.parse::<usize>() {
                Ok(n) => places.get(n).copied(),
                Err(_) => register(c),
            };
            match r {
                Some(r) if given[r].is_none() && word(self, &a.ty) => {
                    let v = self.operand(&a.ty, &a.value)?[0];
                    given[r] = Some(self.resize(v, Type::I32));
                }
                _ => return Ok(None),
            }
        }
        // A `cpuid` whose ecx is not given takes any: 0 here.
        let slot = self.slot(16, 8)?;
        for (r, v) in given.into_iter().enumerate() {
            let v = v.unwrap_or_else(|| self.iconst(Type::I32, 0));
            self.store(v, slot, 4 * r as i64);
        }
        self.push(Inst::Call(special.function().into(), vec![slot], false), None);
        if o.memory {
            self.access(Access::Barrier, vec![], None);
        }
        let mut out = vec![];
        for (ty, r) in parts.iter().zip(places) {
            let v = self.load(Type::I32, slot, 4 * r as i64);
            let to = self.scalar(ty)?.ty();
            out.push(self.resize(v, to));
        }
        Ok(Some(out))
    }
}
