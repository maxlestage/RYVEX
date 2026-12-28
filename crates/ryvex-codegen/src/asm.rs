//! The empty statements of inline assembly, which every target compiles.
//!
//! `asm volatile("" : : : "memory")` and `asm("" : "+r"(x))` hold no
//! instruction: they keep the optimizer from moving what reads and writes
//! memory, or from knowing `x`. Once it has run, all that is left of one is
//! its values: each output is the value tied to it. A statement with
//! instructions needs the assembler of its machine (`ryvex-asm`), which the
//! backends of x86-64, i686, AArch64 and RISC-V have; the others refuse it
//! here.

use crate::{Error, Result};
use ryvex_ir::{Asm, AsmOperand, AsmPlace, CastOp, Function, Inst, Type, Value};
use std::borrow::Cow;

/// Clobbers that say nothing of a register the code of an empty statement
/// would have to save.
fn harmless(name: &str) -> bool {
    ["cc", "memory", "flags", "dirflag", "fpsr", "$1", "icc", "xcc", "fsr", "xer", "ctr", "lr"].contains(&name)
}

/// What an output of an empty statement is.
fn plain(asm: &Asm, assembler: bool) -> std::result::Result<bool, String> {
    if !asm.is_empty() {
        return if assembler {
            Ok(false)
        } else {
            Err(format!("inline assembly is not supported there but for an empty text: {:?}", asm.template))
        };
    }
    if let Some(c) = asm.clobbers.iter().find(|c| !harmless(c)) {
        // The register must be saved, which only the statement as it is
        // asks for.
        return if assembler {
            Ok(false)
        } else {
            Err(format!("inline assembly that clobbers {c:?} is not supported there"))
        };
    }
    for (i, o) in asm.operands.iter().enumerate() {
        if let AsmOperand::Out { place: AsmPlace::Fixed(r), .. } = o
            && asm.tied_to(i as u32).is_none()
        {
            // It reads the register as it is.
            return if assembler {
                Ok(false)
            } else {
                Err(format!("inline assembly that reads the register {r} is not supported there"))
            };
        }
    }
    Ok(true)
}

/// The hint that the memory at `addr` is wanted soon, on AArch64 (`arm`) or
/// on x86: to be written, or only read, kept in every cache at the `level`
/// 3, in none but what the loads fill at 0. The baseline of x86 has no
/// instruction for a write: the memory is brought as for a read.
pub fn prefetch(arm: bool, addr: Value, write: bool, level: u8) -> Asm {
    let level = usize::from(level.min(3));
    let template = if arm {
        let what = if write { "pst" } else { "pld" };
        format!("prfm {what}{}, %0", ["l1strm", "l3keep", "l2keep", "l1keep"][level])
    } else {
        format!("prefetch{} %0", ["nta", "t2", "t1", "t0"][level])
    };
    Asm {
        template,
        intel: false,
        volatile: true,
        memory: false,
        anywhere: true,
        operands: vec![AsmOperand::Mem { addr, offset: 0 }],
        clobbers: vec![],
    }
}

/// The address `signed` that a function returns to, read from its frame on
/// AArch64, without the signature that `paciasp` put in its high bits
/// ([`crate::branch_protection`]): the address itself where it is not
/// signed, and on the processors that do not sign.
pub fn return_address(signed: Value) -> Asm {
    let out = AsmOperand::Out { ty: ryvex_ir::Type::Ptr, place: AsmPlace::Fixed("x30".into()), early: false };
    Asm {
        template: "xpaclri".into(),
        intel: false,
        volatile: false,
        memory: false,
        anywhere: true,
        operands: vec![out, AsmOperand::Tied { value: signed, to: 0 }],
        clobbers: vec![],
    }
}

/// The hint of a [`prefetch`] of x86, its address and its offset: a
/// statement that a backend has an instruction for, whose address is then
/// made in its operand.
pub fn prefetched(asm: &Asm) -> Option<(Hint, Value, i32)> {
    let [AsmOperand::Mem { addr, offset }] = asm.operands[..] else { return None };
    let hint = match asm.template.strip_suffix(" %0").or(asm.template.strip_suffix(" %a0"))?.trim() {
        "prefetchnta" => Hint::Nta,
        "prefetcht0" => Hint::T0,
        "prefetcht1" => Hint::T1,
        "prefetcht2" => Hint::T2,
        "prefetchw" => Hint::W,
        _ => return None,
    };
    (!asm.memory && asm.clobbers.is_empty()).then_some((hint, addr, offset))
}

/// The hints of [`prefetched`]: how near the processor to keep the memory,
/// or that it is to be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hint {
    Nta,
    T0,
    T1,
    T2,
    W,
}

/// The function with its empty statements replaced by their values. What is
/// left of one that has effects is an [`Inst::Asm`] without operands
/// ([`is_barrier`]), which a backend writes nothing for, but does not
/// reorder what it reads and writes around. Another statement is refused,
/// but for a backend with an `assembler`.
///
/// Every backend passes here first: a function with funclets
/// ([`ryvex_ir::funclets`]), whose tables only that of Windows on x86-64
/// writes, is refused by the others.
pub fn barriers<'a>(f: &'a Function, target: &str, assembler: bool) -> Result<Cow<'a, Function>> {
    if (f.funclets.is_some() || f.funclet.is_some()) && target != "x86-64 Windows" {
        return Err(Error(format!("@{}: funclets are compiled for x86-64 Windows only, not for {target}", f.name)));
    }
    let mut todo = vec![];
    for (b, block) in f.blocks.iter().enumerate() {
        for &v in &block.insts {
            if let Inst::Asm(asm) = f.inst(v)
                && !is_barrier(asm)
                && plain(asm, assembler).map_err(|e| Error(format!("@{}: {target}: {e}", f.name)))?
            {
                todo.push((b, v));
            }
        }
    }
    if todo.is_empty() {
        return Ok(Cow::Borrowed(f));
    }
    let mut g = f.clone();
    for (b, v) in todo {
        let Inst::Asm(asm) = g.inst(v).clone() else { unreachable!("found above") };
        let at = g.blocks[b].insts.iter().position(|&x| x == v).expect("placed");
        let mut new = vec![];
        if asm.has_effects() {
            let barrier = Asm {
                template: String::new(),
                intel: false,
                volatile: true,
                memory: true,
                anywhere: false,
                operands: vec![],
                clobbers: vec![],
            };
            new.push(g.add_inst(Inst::Asm(Box::new(barrier)), None));
        }
        let mut number = 0;
        for (i, o) in asm.operands.iter().enumerate() {
            let AsmOperand::Out { ty, .. } = *o else { continue };
            // The value of the statement, or the `result` that reads the
            // output, if there is one.
            let place = match number {
                0 => Some(v),
                n => g.blocks[b].insts[at + 1..].iter().copied().find(|&x| *g.inst(x) == Inst::Result(v, n)),
            };
            number += 1;
            let Some(place) = place else { continue };
            let inst = match asm.tied_to(i as u32) {
                None if ty.is_vector() => Inst::VConst([0; 32]),
                None if ty.is_float() => Inst::Fconst(0.0),
                None => Inst::Iconst(0),
                Some(x) => same_bits(&mut g, &mut new, x, ty).ok_or_else(|| {
                    Error(format!(
                        "@{}: {target}: inline assembly with an output tied to a value of another kind",
                        f.name
                    ))
                })?,
            };
            *g.inst_mut(place) = inst;
        }
        if number == 0 {
            // No value: only the barrier is left.
            g.blocks[b].insts.remove(at);
        }
        g.blocks[b].insts.splice(at..at, new);
    }
    Ok(Cow::Owned(g))
}

/// Whether a statement is what [`barriers`] leaves of an empty one.
pub fn is_barrier(asm: &Asm) -> bool {
    asm.operands.is_empty() && asm.clobbers.iter().all(|c| harmless(c)) && asm.is_empty()
}

/// The instruction that gives the value `x` as the type `to` of an output in
/// the same register: its low bits.
fn same_bits(g: &mut Function, new: &mut Vec<Value>, x: Value, to: Type) -> Option<Inst> {
    let from = g.value_type(x);
    if from == to {
        return Some(Inst::Copy(x));
    }
    if !(from.is_int() && to.is_int()) {
        return None;
    }
    // An address is an `i64` on the way.
    let mut cast = |g: &mut Function, op, x, t| {
        let v = g.add_inst(Inst::Cast(op, x), Some(t));
        new.push(v);
        v
    };
    if from == Type::Ptr {
        if to == Type::I64 {
            return Some(Inst::Cast(CastOp::Bitcast, x));
        }
        let wide = cast(g, CastOp::Bitcast, x, Type::I64);
        return Some(Inst::Cast(CastOp::Trunc, wide));
    }
    if to == Type::Ptr {
        let wide = if from == Type::I64 { x } else { cast(g, CastOp::Zext, x, Type::I64) };
        return Some(Inst::Cast(CastOp::Bitcast, wide));
    }
    Some(Inst::Cast(if from.bytes() < to.bytes() { CastOp::Zext } else { CastOp::Trunc }, x))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryvex_ir::parse;

    fn function(text: &str) -> Function {
        let m = parse::module(text).unwrap();
        ryvex_ir::verify::module(&m).unwrap();
        m.functions[0].clone()
    }

    const TIED: &str = "fn @f(i32, i64) -> i64 {
b0:
  v0:i32 = param 0
  v1:i64 = param 1
  v2:i64 = asm memory \" \\n\" [out i64 r, out i32 r, tied 0 v0, tied 1 v1]
  v3:i32 = result v2, 1
  v4:i64 = zext v3
  v5:i64 = add v2, v4
  ret v5
}
";

    #[test]
    fn an_empty_statement_is_its_values() {
        let f = function(TIED);
        for assembler in [false, true] {
            let g = barriers(&f, "T", assembler).unwrap().into_owned();
            ryvex_ir::verify::function(&g).unwrap();
            let text = g.to_string();
            assert!(text.contains("v2:i64 = zext v0") && text.contains("v3:i32 = trunc v1"), "{text}");
            assert!(text.contains("asm volatile memory \"\" []"), "{text}");
            assert!(matches!(barriers(&g, "T", false).unwrap(), Cow::Borrowed(_)));
        }
    }

    #[test]
    fn others_are_refused_without_an_assembler() {
        for asm in
            ["asm volatile \"nop\" []", "asm volatile \"\" [] clobber [\"r5\"]", "v0:i64 = asm \"\" [out i64 \"sp\"]"]
        {
            let f = function(&format!("fn @f() {{\nb0:\n  {asm}\n  ret\n}}\n"));
            assert!(barriers(&f, "T", false).is_err(), "{asm}");
            assert!(matches!(barriers(&f, "T", true).unwrap(), Cow::Borrowed(_)), "{asm}");
        }
    }
}
