//! The C calling conventions of the targets, on top of the calling
//! convention of the IR.
//!
//! The IR passes scalars only: each backend puts integers and floats in the
//! registers of the target's C convention, in order, then on the stack, 8
//! bytes each, and returns up to two values (the call's own and one extra
//! result) in the result registers. A C signature maps onto it as follows:
//!
//! - integers narrower than `int` travel as `i32`, extended as their type
//!   says (what the SysV x86-64 convention expects of a caller);
//! - a structure or union of at most 16 bytes travels in pieces of at most
//!   8 bytes, each an `i64` or a float, as the target classifies it: SysV
//!   eightbytes on x86-64, homogeneous float aggregates and the rest on
//!   AArch64, the floating-point convention of LP64D on RISC-V;
//! - a larger structure goes by address of a copy, as AArch64 and RISC-V
//!   want, and is returned through a hidden pointer given as the first
//!   argument, marked `sret` in the IR: AArch64 passes it in x8, the others
//!   as the first argument.
//!
//! Where the IR cannot say what the C convention wants, the mapping is still
//! consistent between functions compiled by RYVEX, and [`Sig::c_abi`] says
//! why it does not match the C convention: the compiler then refuses calls
//! to functions of other modules with that signature. Those cases are: on
//! x86-64, structures larger than 16 bytes passed by value (they go on the
//! stack in the C convention); on AArch64, packed structures of at most 16
//! bytes and structures of 3 or 4 floats returned by value; and a structure
//! of two pieces that would find only one register left (the C convention
//! then puts it whole on the stack).
//!
//! Functions with variable arguments defined in C are given a signature that
//! receives every argument register and the first [`VA_STACK_WORDS`] words of
//! the stack, so that `va_start` can save them: they follow the C convention
//! for their callers, whoever they are.

use crate::types::{IntKind, Type, Types};
use ryvex_codegen::Arch;
use ryvex_ir::Type as T;

/// Words of the stack a function with variable arguments may read.
pub const VA_STACK_WORDS: usize = 16;

/// How one C argument or result crosses a call.
#[derive(Clone, Debug, PartialEq)]
pub enum Class {
    /// Nothing (an empty structure, or `void`).
    Ignore,
    /// A scalar, in one value of the IR.
    Scalar(T),
    /// An aggregate in pieces: the type of each and its byte offset.
    Pieces(Vec<(T, u32)>),
    /// An aggregate by the address of a copy.
    Indirect,
}

/// A C signature mapped onto the IR.
#[derive(Clone, Debug)]
pub struct Sig {
    pub params: Vec<Class>,
    pub ret: Class,
    /// The result is written through a hidden pointer, the first parameter,
    /// and that pointer is returned. The function and its calls carry the
    /// `sret` flag of the IR.
    pub sret: bool,
    pub ir_params: Vec<T>,
    pub ir_ret: Option<T>,
    pub extra_rets: Vec<T>,
    /// `None` when the mapping is the C convention of the target, else why
    /// it is not.
    pub c_abi: Option<String>,
}

/// The type in registers of a scalar C type, for a call.
pub fn scalar(t: &Type) -> T {
    match t {
        Type::Int(k, _) => match k {
            IntKind::Long | IntKind::LongLong => T::I64,
            _ => T::I32,
        },
        Type::Float => T::F32,
        Type::Double(_) => T::F64,
        _ => T::Ptr,
    }
}

/// The type in memory (and in values of the IR) of a scalar C type.
pub fn mem_type(t: &Type) -> T {
    match t {
        Type::Int(k, _) => match k {
            IntKind::Bool | IntKind::Char => T::I8,
            IntKind::Short => T::I16,
            IntKind::Int => T::I32,
            IntKind::Long | IntKind::LongLong => T::I64,
        },
        Type::Float => T::F32,
        Type::Double(_) => T::F64,
        _ => T::Ptr,
    }
}

/// The scalars of an aggregate, with their offsets, in order; `None` if a
/// member is not aligned as its type wants (a packed structure).
fn leaves(t: &Type, off: u64, types: &Types, out: &mut Vec<(Type, u64)>) -> Option<()> {
    match t {
        Type::Record(id) => {
            let r = types.record(*id);
            for f in &r.fields {
                if f.bits.is_some() {
                    // Bit-fields are integers in their unit.
                    out.push((f.ty.clone(), off + f.offset));
                    continue;
                }
                if !(off + f.offset).is_multiple_of(types.align(&f.ty)) {
                    return None;
                }
                leaves(&f.ty, off + f.offset, types, out)?;
            }
            Some(())
        }
        Type::Array(e, n) => {
            let size = types.size(e);
            for i in 0..n.unwrap_or(0) {
                leaves(e, off + i * size, types, out)?;
            }
            Some(())
        }
        t => {
            out.push((t.clone(), off));
            Some(())
        }
    }
}

/// Registers of each kind an argument list has, for each target.
fn arg_regs(arch: Arch) -> (usize, usize) {
    match arch {
        Arch::X86_64 => (6, 8),
        _ => (8, 8),
    }
}

/// The class of an aggregate argument or result on a target, and whether
/// it fits the C convention when passed (`None`: it does).
fn aggregate(t: &Type, arch: Arch, types: &Types, ret: bool) -> (Class, Option<String>) {
    let size = types.size(t);
    if size == 0 {
        return (Class::Ignore, None);
    }
    let mut ls = vec![];
    let packed = leaves(t, 0, types, &mut ls).is_none();
    let eightbytes = size.div_ceil(8) as u32;
    let int_pieces = || Class::Pieces((0..eightbytes).map(|i| (T::I64, i * 8)).collect());
    match arch {
        Arch::X86_64 => {
            if size > 16 || packed {
                return if ret {
                    (Class::Indirect, None)
                } else {
                    (Class::Indirect, Some("a structure larger than 16 bytes passed by value on x86-64".into()))
                };
            }
            let pieces = (0..eightbytes)
                .map(|i| {
                    let lo = i as u64 * 8;
                    let sse = ls.iter().filter(|(_, o)| *o >= lo && *o < lo + 8).all(|(t, _)| t.is_float());
                    (if sse { T::F64 } else { T::I64 }, i * 8)
                })
                .collect();
            (Class::Pieces(pieces), None)
        }
        Arch::Aarch64 => {
            // A homogeneous floating-point aggregate: 1 to 4 members of one
            // float type.
            let hfa = !packed
                && !ls.is_empty()
                && ls.len() <= 4
                && ls.iter().all(|(t, _)| t.is_float())
                && ls.iter().all(|(t, _)| mem_type(t) == mem_type(&ls[0].0));
            if hfa {
                return (Class::Pieces(ls.iter().map(|(t, o)| (mem_type(t), *o as u32)).collect()), None);
            }
            // Larger structures are returned through x8 (`sret`).
            if size > 16 {
                return (Class::Indirect, None);
            }
            if packed {
                return if ret {
                    (Class::Indirect, Some("a packed structure returned by value on AArch64".into()))
                } else {
                    (Class::Indirect, None)
                };
            }
            (int_pieces(), None)
        }
        _ => {
            if size > 16 || packed {
                return (Class::Indirect, None);
            }
            // LP64D: one float, two floats, or a float and an integer go in
            // the registers of their kinds.
            let floats = ls.iter().filter(|(t, _)| t.is_float()).count();
            if floats > 0 && ls.len() <= 2 && ls.iter().all(|(t, _)| types.size(t) <= 8) {
                let pieces = ls
                    .iter()
                    .map(|(t, o)| (if t.is_float() { mem_type(t) } else { mem_int(t, types) }, *o as u32))
                    .collect();
                return (Class::Pieces(pieces), None);
            }
            (int_pieces(), None)
        }
    }
}

/// The integer piece of a RISC-V float-and-integer aggregate.
fn mem_int(t: &Type, types: &Types) -> T {
    if types.size(t) == 8 { T::I64 } else { T::I32 }
}

/// The class of one argument or result.
pub fn classify(t: &Type, arch: Arch, types: &Types, ret: bool) -> (Class, Option<String>) {
    match t {
        Type::Void => (Class::Ignore, None),
        Type::Record(_) | Type::Array(..) => aggregate(t, arch, types, ret),
        t => (Class::Scalar(scalar(t)), None),
    }
}

/// Maps a C signature (the types of the arguments actually passed, for
/// variable arguments) onto the IR.
pub fn signature(params: &[Type], ret: &Type, arch: Arch, types: &Types) -> Sig {
    let mut why = None;
    let (rc, rwhy) = classify(ret, arch, types, true);
    if rwhy.is_some() {
        why = rwhy;
    }
    let mut ir_params = vec![];
    let (mut ret_class, sret) = match rc {
        Class::Indirect => {
            ir_params.push(T::Ptr);
            (Class::Indirect, true)
        }
        c => (c, false),
    };
    let (ir_ret, extra_rets) = match &ret_class {
        Class::Ignore => (None, vec![]),
        Class::Scalar(t) => (Some(*t), vec![]),
        Class::Pieces(p) => {
            if p.len() > 2 {
                // An AArch64 HFA of 3 or 4 members: v0 to v3 are not all
                // results of the IR; returned through memory instead.
                why = Some("a structure of 3 or 4 floats returned by value on AArch64".into());
                ret_class = Class::Indirect;
                ir_params.insert(0, T::Ptr);
                (Some(T::Ptr), vec![])
            } else {
                (Some(p[0].0), p[1..].iter().map(|x| x.0).collect())
            }
        }
        Class::Indirect => (Some(T::Ptr), vec![]),
    };
    let sret = sret || ret_class == Class::Indirect;
    let (gprs, fprs) = arg_regs(arch);
    // The hidden pointer takes the first integer register, but x8 on AArch64.
    let (mut ni, mut nf) = (usize::from(sret && arch != Arch::Aarch64), 0usize);
    let mut classes = vec![];
    for p in params {
        let (c, w) = classify(p, arch, types, false);
        if w.is_some() && why.is_none() {
            why = w;
        }
        match &c {
            Class::Ignore => {}
            Class::Scalar(t) => {
                ir_params.push(*t);
                if t.is_float() && nf < fprs {
                    nf += 1;
                } else if !t.is_float() && ni < gprs || arch == Arch::Riscv64 && ni < gprs {
                    ni += 1;
                }
            }
            Class::Pieces(pieces) => {
                let need_f = pieces.iter().filter(|p| p.0.is_float()).count();
                let need_i = pieces.len() - need_f;
                let fits = ni + need_i <= gprs && nf + need_f <= fprs;
                let none_left = (need_i == 0 || ni >= gprs) && (need_f == 0 || nf >= fprs);
                if !fits && !none_left && why.is_none() {
                    why = Some("a structure split between registers and the stack".into());
                }
                for (t, _) in pieces {
                    ir_params.push(*t);
                    if t.is_float() {
                        nf += 1;
                    } else {
                        ni += 1;
                    }
                }
            }
            Class::Indirect => {
                ir_params.push(T::Ptr);
                ni += 1;
            }
        }
        classes.push(c);
    }
    Sig { params: classes, ret: ret_class, sret, ir_params, ir_ret, extra_rets, c_abi: why }
}

/// Where the arguments of a call land in the C convention: for each scalar
/// value of the IR, the register of its kind (`Gpr(i)`, `Fpr(i)`) or the
/// word of the stack. `variadic` gives, for each value, whether it is a
/// variable argument (RISC-V passes those floats in integer registers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    Gpr(usize),
    Fpr(usize),
    Stack(usize),
}

pub fn assign_slots(values: &[(T, bool)], arch: Arch) -> Vec<Slot> {
    let (gprs, fprs) = arg_regs(arch);
    let (mut ni, mut nf, mut ns) = (0, 0, 0);
    values
        .iter()
        .map(|&(t, variadic)| {
            let float = t.is_float() && !(arch == Arch::Riscv64 && variadic);
            if float && nf < fprs {
                nf += 1;
                Slot::Fpr(nf - 1)
            } else if (!float || arch == Arch::Riscv64) && ni < gprs {
                ni += 1;
                Slot::Gpr(ni - 1)
            } else {
                ns += 1;
                Slot::Stack(ns - 1)
            }
        })
        .collect()
}

/// The signature of the IR of a function with variable arguments: every
/// integer register, every float register, then the words of the stack.
pub fn variadic_params(arch: Arch) -> Vec<T> {
    let (gprs, fprs) = arg_regs(arch);
    let mut v = vec![T::I64; gprs];
    v.extend(std::iter::repeat_n(T::F64, fprs));
    v.extend(std::iter::repeat_n(T::I64, VA_STACK_WORDS));
    v
}

/// The index, in [`variadic_params`], of a slot.
pub fn variadic_index(slot: Slot, arch: Arch) -> usize {
    let (gprs, fprs) = arg_regs(arch);
    match slot {
        Slot::Gpr(i) => i,
        Slot::Fpr(i) => gprs + i,
        Slot::Stack(i) => gprs + fprs + i,
    }
}

pub fn gpr_count(arch: Arch) -> usize {
    arg_regs(arch).0
}

pub fn fpr_count(arch: Arch) -> usize {
    arg_regs(arch).1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{DOUBLE, INT, LONG, Record};

    fn rec(types: &mut Types, members: Vec<Type>) -> Type {
        let id = types.records.len() as u32;
        types.records.push(Record { tag: None, union: false, fields: vec![], size: 0, align: 1, complete: false });
        types.layout(id, members.into_iter().map(|t| (Some("m".into()), t, None, 1)).collect(), false, 1);
        Type::Record(id)
    }

    #[test]
    fn x86_64_eightbytes() {
        let mut t = Types::default();
        let s = rec(&mut t, vec![INT, Type::Float, DOUBLE]);
        let (c, w) = classify(&s, Arch::X86_64, &t, false);
        assert_eq!(c, Class::Pieces(vec![(T::I64, 0), (T::F64, 8)]));
        assert!(w.is_none());
        let big = rec(&mut t, vec![LONG, LONG, LONG]);
        let sig = signature(std::slice::from_ref(&big), &big, Arch::X86_64, &t);
        assert!(sig.sret);
        assert_eq!(sig.ir_params, [T::Ptr, T::Ptr]);
        assert!(sig.c_abi.is_some());
        let sig = signature(&[], &big, Arch::X86_64, &t);
        assert!(sig.c_abi.is_none());
    }

    #[test]
    fn aarch64_and_riscv() {
        let mut t = Types::default();
        let hfa = rec(&mut t, vec![Type::Float, Type::Float, Type::Float]);
        let (c, _) = classify(&hfa, Arch::Aarch64, &t, false);
        assert_eq!(c, Class::Pieces(vec![(T::F32, 0), (T::F32, 4), (T::F32, 8)]));
        let mixed = rec(&mut t, vec![DOUBLE, INT]);
        let (c, _) = classify(&mixed, Arch::Riscv64, &t, false);
        assert_eq!(c, Class::Pieces(vec![(T::F64, 0), (T::I32, 8)]));
        let big = rec(&mut t, vec![LONG, LONG, LONG]);
        let sig = signature(std::slice::from_ref(&big), &INT, Arch::Aarch64, &t);
        assert_eq!((sig.ir_params, sig.c_abi), (vec![T::Ptr], None));
        // Returned through x8: the eight argument registers stay free.
        let sig = signature(&[LONG, LONG, LONG, LONG, LONG, LONG, mixed.clone()], &big, Arch::Aarch64, &t);
        assert!(sig.sret);
        assert_eq!(sig.ir_params.len(), 9);
        assert!(sig.c_abi.is_none(), "{:?}", sig.c_abi);
        let sig = signature(&[], &hfa, Arch::Aarch64, &t);
        assert!(sig.c_abi.is_some());
    }

    #[test]
    fn slots_of_variable_arguments() {
        let v = [(T::Ptr, false), (T::F64, true), (T::I64, true)];
        assert_eq!(assign_slots(&v, Arch::X86_64), [Slot::Gpr(0), Slot::Fpr(0), Slot::Gpr(1)]);
        assert_eq!(assign_slots(&v, Arch::Riscv64), [Slot::Gpr(0), Slot::Gpr(1), Slot::Gpr(2)]);
    }
}
