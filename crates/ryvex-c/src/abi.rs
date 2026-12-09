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
//!
//! # Windows on x86-64
//!
//! The Microsoft convention gives each argument one position, whatever its
//! type: the first four in rcx, rdx, r8, r9 or xmm0 to xmm3, the others in
//! 8 bytes of stack each. The backend places the values of the IR that way,
//! so each C argument is exactly one value:
//!
//! - a structure or union of 1, 2, 4 or 8 bytes travels as an `i64` that
//!   holds its bytes (whatever its members: one `double` goes in an integer
//!   register), and is returned so in rax;
//! - any other structure goes by the address of a copy the caller makes,
//!   and is returned through a hidden pointer, the first argument (`sret`);
//! - a function with variable arguments reads them all from the integer
//!   registers and the stack: the backend copies the floats of a call to a
//!   function of another module, or through a pointer, to the integer
//!   register of their position. `va_list` is a pointer that walks 8-byte
//!   words; a structure of another size than 1, 2, 4 or 8 bytes is read
//!   through the address its word holds.
//!
//! Every signature maps onto the convention: [`Sig::c_abi`] is always `None`.
//!
//! # macOS on Apple Silicon
//!
//! AAPCS64 with the changes Apple documents:
//!
//! - an argument on the stack takes its own size, aligned to it: the backend
//!   does so with the type of each value, so a `char` on the stack is an
//!   `i8` and a `short` an `i16` there, where one in a register is an `i32`
//!   the caller extended;
//! - a structure that finds too few registers left of its kind goes whole to
//!   the stack and no later argument takes those registers: values that fill
//!   them come first ([`Sig::pads`]);
//! - variable arguments all go on the stack, 8 bytes each. For a call by
//!   name to a function of another module, the backend is told the number of
//!   named values (see [`Sig::named_values`] and
//!   `ryvex_a64::darwin::Variadic`); a call through a pointer fills the
//!   registers left first. `va_list` is a pointer that walks 8-byte words; a
//!   structure larger than 16 bytes that is not a homogeneous float
//!   aggregate is read through the address its word holds;
//! - a homogeneous aggregate of 3 or 4 floats is returned in v0 to v3: the
//!   IR has that many results on AArch64.

use crate::types::{IntKind, Type, Types};
use ryvex_codegen::{Arch, Os, Target};
use ryvex_ir::Type as T;

/// The C calling convention of a target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Conv {
    /// System V on x86-64: Linux and macOS.
    SysV,
    /// AAPCS64, as Linux follows it.
    Aapcs64,
    /// RISC-V LP64D.
    Lp64d,
    /// The Microsoft convention of x86-64.
    Win64,
    /// AAPCS64 as macOS changes it.
    Apple64,
}

impl Conv {
    /// The convention of a target; `None` when the front-end has none for it.
    pub fn of(target: Target) -> Option<Conv> {
        match (target.arch, target.os) {
            (Arch::X86_64, Os::Linux | Os::Macos) => Some(Conv::SysV),
            (Arch::X86_64, Os::Windows) => Some(Conv::Win64),
            (Arch::Aarch64, Os::Linux) => Some(Conv::Aapcs64),
            (Arch::Aarch64, Os::Macos) => Some(Conv::Apple64),
            (Arch::Riscv64, Os::Linux) => Some(Conv::Lp64d),
            _ => None,
        }
    }

    /// Whether `va_list` is a pointer to 8-byte words, the variable
    /// arguments in order (Windows, macOS on Apple Silicon).
    pub fn va_list_is_pointer(self) -> bool {
        matches!(self, Conv::Win64 | Conv::Apple64)
    }
}

/// What a value crosses a call as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pass {
    /// The result of a function.
    Result,
    /// An argument for a named parameter.
    Named,
    /// An argument after the named parameters of a function with variable
    /// arguments.
    Variable,
}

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
    /// For each parameter, the values passed before its own that only fill
    /// argument registers the convention leaves unused (see the module).
    /// Zeros in a call, ignored by the function.
    pub pads: Vec<Vec<T>>,
    /// The number of values of the IR that are named parameters, the hidden
    /// pointer of `sret` not counted: what the Apple Silicon backend must
    /// know of a function with variable arguments.
    pub named_values: usize,
    /// The integer and float argument registers the named parameters take.
    pub regs_used: (usize, usize),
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
            IntKind::Int | IntKind::Long32 => T::I32,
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

/// Registers of each kind an argument list has, for each target. The four
/// of Windows are positions, each an integer or a float register.
fn arg_regs(conv: Conv) -> (usize, usize) {
    match conv {
        Conv::SysV => (6, 8),
        Conv::Win64 => (4, 4),
        _ => (8, 8),
    }
}

/// Whether the leaves of an aggregate make a homogeneous floating-point
/// aggregate: 1 to 4 members of one float type.
fn is_hfa(ls: &[(Type, u64)]) -> bool {
    !ls.is_empty()
        && ls.len() <= 4
        && ls.iter().all(|(t, _)| t.is_float())
        && ls.iter().all(|(t, _)| mem_type(t) == mem_type(&ls[0].0))
}

/// Whether a structure read with `va_arg` is found through the address its
/// word holds, on the targets whose `va_list` is a pointer.
pub fn va_arg_indirect(t: &Type, conv: Conv, types: &Types) -> bool {
    matches!(classify(t, conv, types, Pass::Variable).0, Class::Indirect)
}

/// The class of an aggregate argument or result on a target, and whether
/// it fits the C convention when passed (`None`: it does).
fn aggregate(t: &Type, conv: Conv, types: &Types, pass: Pass) -> (Class, Option<String>) {
    let ret = pass == Pass::Result;
    let size = types.size(t);
    if size == 0 {
        return (Class::Ignore, None);
    }
    let mut ls = vec![];
    let packed = leaves(t, 0, types, &mut ls).is_none();
    let eightbytes = size.div_ceil(8) as u32;
    let int_pieces = || Class::Pieces((0..eightbytes).map(|i| (T::I64, i * 8)).collect());
    match conv {
        Conv::Win64 => {
            // The sizes of the integer registers, whatever the members.
            if matches!(size, 1 | 2 | 4 | 8) { (int_pieces(), None) } else { (Class::Indirect, None) }
        }
        Conv::Apple64 => {
            if !packed && is_hfa(&ls) {
                // On the stack of variable arguments each value takes 8
                // bytes: floats of 4 bytes travel packed in integers.
                if pass == Pass::Variable && ls[0].0 == Type::Float {
                    return (int_pieces(), None);
                }
                return (Class::Pieces(ls.iter().map(|(t, o)| (mem_type(t), *o as u32)).collect()), None);
            }
            if size > 16 { (Class::Indirect, None) } else { (int_pieces(), None) }
        }
        Conv::SysV => {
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
        Conv::Aapcs64 => {
            // A homogeneous floating-point aggregate: 1 to 4 members of one
            // float type.
            let hfa = !packed && is_hfa(&ls);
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
        Conv::Lp64d => {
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
pub fn classify(t: &Type, conv: Conv, types: &Types, pass: Pass) -> (Class, Option<String>) {
    match t {
        Type::Void => (Class::Ignore, None),
        Type::Record(_) | Type::Array(..) => aggregate(t, conv, types, pass),
        t => (Class::Scalar(scalar(t)), None),
    }
}

/// Maps a C signature onto the IR: the types of the arguments actually
/// passed and of the result. `named` is the number of them that are named
/// parameters when the function takes variable arguments, `None` when it
/// takes none. `fill` says that the backend will not be told which
/// arguments are variable (a call through a pointer): where they must all
/// go on the stack, the registers left are filled first.
pub fn signature(params: &[Type], ret: &Type, conv: Conv, types: &Types, named: Option<usize>, fill: bool) -> Sig {
    match conv {
        Conv::Win64 => return signature_win64(params, ret, types),
        Conv::Apple64 => return signature_apple64(params, ret, types, named, fill),
        _ => {}
    }
    let mut why = None;
    let (rc, rwhy) = classify(ret, conv, types, Pass::Result);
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
    let (gprs, fprs) = arg_regs(conv);
    // The hidden pointer takes the first integer register, but x8 on AArch64.
    let (mut ni, mut nf) = (usize::from(sret && conv != Conv::Aapcs64), 0usize);
    let mut classes = vec![];
    for p in params {
        let (c, w) = classify(p, conv, types, Pass::Named);
        if w.is_some() && why.is_none() {
            why = w;
        }
        match &c {
            Class::Ignore => {}
            Class::Scalar(t) => {
                ir_params.push(*t);
                if t.is_float() && nf < fprs {
                    nf += 1;
                } else if !t.is_float() && ni < gprs || conv == Conv::Lp64d && ni < gprs {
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
    let named_values = ir_params.len() - usize::from(sret);
    Sig {
        pads: vec![vec![]; classes.len()],
        params: classes,
        ret: ret_class,
        sret,
        ir_params,
        ir_ret,
        extra_rets,
        c_abi: why,
        named_values,
        regs_used: (ni, nf),
    }
}

/// The result of a function in the conventions that return every
/// aggregate the IR has results for: its class, and the results of the IR.
fn result(ret: &Type, conv: Conv, types: &Types) -> (Class, Option<T>, Vec<T>) {
    match classify(ret, conv, types, Pass::Result).0 {
        Class::Ignore => (Class::Ignore, None, vec![]),
        Class::Scalar(t) => (Class::Scalar(t), Some(t), vec![]),
        Class::Pieces(p) => {
            let (first, rest) = (p[0].0, p[1..].iter().map(|x| x.0).collect());
            (Class::Pieces(p), Some(first), rest)
        }
        Class::Indirect => (Class::Indirect, Some(T::Ptr), vec![]),
    }
}

/// The Microsoft convention: one value for each argument.
fn signature_win64(params: &[Type], ret: &Type, types: &Types) -> Sig {
    let (ret_class, ir_ret, extra_rets) = result(ret, Conv::Win64, types);
    let sret = ret_class == Class::Indirect;
    let mut ir_params = if sret { vec![T::Ptr] } else { vec![] };
    let mut classes = vec![];
    for p in params {
        let c = classify(p, Conv::Win64, types, Pass::Named).0;
        match &c {
            Class::Ignore => {}
            Class::Scalar(t) => ir_params.push(*t),
            Class::Pieces(_) => ir_params.push(T::I64),
            Class::Indirect => ir_params.push(T::Ptr),
        }
        classes.push(c);
    }
    let named_values = ir_params.len() - usize::from(sret);
    Sig {
        pads: vec![vec![]; classes.len()],
        params: classes,
        ret: ret_class,
        sret,
        regs_used: (0, 0),
        ir_params,
        ir_ret,
        extra_rets,
        c_abi: None,
        named_values,
    }
}

/// The convention of macOS on Apple Silicon.
fn signature_apple64(params: &[Type], ret: &Type, types: &Types, named: Option<usize>, fill: bool) -> Sig {
    let conv = Conv::Apple64;
    let (ret_class, ir_ret, extra_rets) = result(ret, conv, types);
    // The address of the result travels in x8, not with the arguments.
    let sret = ret_class == Class::Indirect;
    let mut ir_params = if sret { vec![T::Ptr] } else { vec![] };
    let (mut ni, mut nf) = (0usize, 0usize);
    let (mut classes, mut pads) = (vec![], vec![]);
    let mut named_values = 0;
    let mut regs_used = (0, 0);
    for (i, p) in params.iter().enumerate() {
        let mut pad = vec![];
        if named == Some(i) {
            named_values = ir_params.len() - usize::from(sret);
            regs_used = (ni, nf);
            if fill {
                pad.extend(std::iter::repeat_n(T::I64, 8 - ni));
                pad.extend(std::iter::repeat_n(T::F64, 8 - nf));
            }
        }
        let variable = named.is_some_and(|n| i >= n);
        let mut c = classify(p, conv, types, if variable { Pass::Variable } else { Pass::Named }).0;
        match &mut c {
            Class::Ignore => {}
            // A variable argument: 8 bytes of stack.
            Class::Scalar(t) if variable => {
                if !t.is_float() && *t != T::Ptr {
                    *t = T::I64;
                }
            }
            _ if variable => {}
            Class::Scalar(t) if t.is_float() => nf = (nf + 1).min(8),
            Class::Scalar(t) => {
                if ni < 8 {
                    ni += 1;
                } else {
                    // On the stack: its own size.
                    *t = mem_type(p);
                }
            }
            Class::Pieces(pieces) => {
                let float = pieces[0].0.is_float();
                let n = if float { &mut nf } else { &mut ni };
                if *n + pieces.len() <= 8 {
                    *n += pieces.len();
                } else {
                    // Whole on the stack, and its registers stay unused.
                    pad.extend(std::iter::repeat_n(if float { T::F64 } else { T::I64 }, 8 - *n));
                    *n = 8;
                }
            }
            Class::Indirect => ni = (ni + 1).min(8),
        }
        ir_params.extend(&pad);
        match &c {
            Class::Ignore => {}
            Class::Scalar(t) => ir_params.push(*t),
            Class::Pieces(pieces) => ir_params.extend(pieces.iter().map(|x| x.0)),
            Class::Indirect => ir_params.push(T::Ptr),
        }
        classes.push(c);
        pads.push(pad);
    }
    if named.is_none_or(|n| n >= params.len()) {
        named_values = ir_params.len() - usize::from(sret);
        regs_used = (ni, nf);
    }
    Sig {
        params: classes,
        ret: ret_class,
        sret,
        ir_params,
        ir_ret,
        extra_rets,
        c_abi: None,
        pads,
        named_values,
        regs_used,
    }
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

pub fn assign_slots(values: &[(T, bool)], conv: Conv) -> Vec<Slot> {
    let (gprs, fprs) = arg_regs(conv);
    let (mut ni, mut nf, mut ns) = (0, 0, 0);
    values
        .iter()
        .map(|&(t, variadic)| {
            let float = t.is_float() && !(conv == Conv::Lp64d && variadic);
            if float && nf < fprs {
                nf += 1;
                Slot::Fpr(nf - 1)
            } else if (!float || conv == Conv::Lp64d) && ni < gprs {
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
/// Not for the targets whose `va_list` is a pointer, see [`variadic_words`].
pub fn variadic_params(conv: Conv) -> Vec<T> {
    let (gprs, fprs) = arg_regs(conv);
    let mut v = vec![T::I64; gprs];
    v.extend(std::iter::repeat_n(T::F64, fprs));
    v.extend(std::iter::repeat_n(T::I64, VA_STACK_WORDS));
    v
}

/// The index, in [`variadic_params`], of a slot.
pub fn variadic_index(slot: Slot, conv: Conv) -> usize {
    let (gprs, fprs) = arg_regs(conv);
    match slot {
        Slot::Gpr(i) => i,
        Slot::Fpr(i) => gprs + i,
        Slot::Stack(i) => gprs + fprs + i,
    }
}

pub fn gpr_count(conv: Conv) -> usize {
    arg_regs(conv).0
}

pub fn fpr_count(conv: Conv) -> usize {
    arg_regs(conv).1
}

/// The signature of the IR of a function with variable arguments on the
/// targets whose `va_list` is a pointer: the values of its named parameters
/// (`named` maps them alone), then the variable arguments as 8-byte words,
/// in order. Gives the parameters and the index of the first word.
///
/// Windows: the words follow the named values, position after position, at
/// least [`VA_STACK_WORDS`] of them on the stack. Apple Silicon: values
/// fill the argument registers left, which hold no variable argument; the
/// words are the next [`VA_STACK_WORDS`] of the stack.
pub fn variadic_words(conv: Conv, named: &Sig) -> (Vec<T>, usize) {
    let mut v = named.ir_params.clone();
    if conv == Conv::Apple64 {
        v.extend(std::iter::repeat_n(T::I64, 8 - named.regs_used.0));
        v.extend(std::iter::repeat_n(T::F64, 8 - named.regs_used.1));
    }
    let first = v.len();
    let words = if conv == Conv::Win64 { VA_STACK_WORDS + 4usize.saturating_sub(first) } else { VA_STACK_WORDS };
    v.extend(std::iter::repeat_n(T::I64, words));
    (v, first)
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
        let (c, w) = classify(&s, Conv::SysV, &t, Pass::Named);
        assert_eq!(c, Class::Pieces(vec![(T::I64, 0), (T::F64, 8)]));
        assert!(w.is_none());
        let big = rec(&mut t, vec![LONG, LONG, LONG]);
        let sig = signature(std::slice::from_ref(&big), &big, Conv::SysV, &t, None, false);
        assert!(sig.sret);
        assert_eq!(sig.ir_params, [T::Ptr, T::Ptr]);
        assert!(sig.c_abi.is_some());
        let sig = signature(&[], &big, Conv::SysV, &t, None, false);
        assert!(sig.c_abi.is_none());
    }

    #[test]
    fn aarch64_and_riscv() {
        let mut t = Types::default();
        let hfa = rec(&mut t, vec![Type::Float, Type::Float, Type::Float]);
        let (c, _) = classify(&hfa, Conv::Aapcs64, &t, Pass::Named);
        assert_eq!(c, Class::Pieces(vec![(T::F32, 0), (T::F32, 4), (T::F32, 8)]));
        let mixed = rec(&mut t, vec![DOUBLE, INT]);
        let (c, _) = classify(&mixed, Conv::Lp64d, &t, Pass::Named);
        assert_eq!(c, Class::Pieces(vec![(T::F64, 0), (T::I32, 8)]));
        let big = rec(&mut t, vec![LONG, LONG, LONG]);
        let sig = signature(std::slice::from_ref(&big), &INT, Conv::Aapcs64, &t, None, false);
        assert_eq!((sig.ir_params, sig.c_abi), (vec![T::Ptr], None));
        // Returned through x8: the eight argument registers stay free.
        let sig = signature(&[LONG, LONG, LONG, LONG, LONG, LONG, mixed.clone()], &big, Conv::Aapcs64, &t, None, false);
        assert!(sig.sret);
        assert_eq!(sig.ir_params.len(), 9);
        assert!(sig.c_abi.is_none(), "{:?}", sig.c_abi);
        let sig = signature(&[], &hfa, Conv::Aapcs64, &t, None, false);
        assert!(sig.c_abi.is_some());
    }

    #[test]
    fn windows_passes_by_size() {
        let mut t = Types::default();
        let chars = |n: u64| Type::Array(std::rc::Rc::new(Type::char_type(true)), Some(n));
        // 1, 2, 4 and 8 bytes travel in an integer register, floats or not;
        // every other size through an address.
        for size in 1..=17 {
            let s = rec(&mut t, vec![chars(size)]);
            let (c, w) = classify(&s, Conv::Win64, &t, Pass::Named);
            let wanted = if matches!(size, 1 | 2 | 4 | 8) { Class::Pieces(vec![(T::I64, 0)]) } else { Class::Indirect };
            assert_eq!((c, w), (wanted, None), "{size} bytes");
        }
        let floats = rec(&mut t, vec![Type::Float, Type::Float]);
        assert_eq!(classify(&floats, Conv::Win64, &t, Pass::Named).0, Class::Pieces(vec![(T::I64, 0)]));
        let pair = rec(&mut t, vec![DOUBLE, DOUBLE]);
        assert_eq!(classify(&pair, Conv::Win64, &t, Pass::Variable).0, Class::Indirect);
        assert!(va_arg_indirect(&pair, Conv::Win64, &t) && !va_arg_indirect(&floats, Conv::Win64, &t));
        // One value of the IR for each parameter, whatever it is: the
        // registers go by position. The address of a result comes first.
        let sig =
            signature(&[INT, pair.clone(), DOUBLE, floats.clone(), pair.clone()], &pair, Conv::Win64, &t, None, false);
        assert!(sig.sret && sig.c_abi.is_none());
        assert_eq!(sig.ir_params, [T::Ptr, T::I32, T::Ptr, T::F64, T::I64, T::Ptr]);
        let sig = signature(&[], &floats, Conv::Win64, &t, None, false);
        assert_eq!((sig.sret, sig.ir_ret), (false, Some(T::I64)));
        assert!(Conv::Win64.va_list_is_pointer() && !Conv::SysV.va_list_is_pointer());
    }

    #[test]
    fn apple_silicon() {
        let mut t = Types::default();
        let conv = Conv::Apple64;
        let pair = rec(&mut t, vec![LONG, LONG]);
        let doubles = rec(&mut t, vec![DOUBLE, DOUBLE, DOUBLE]);
        let floats = rec(&mut t, vec![Type::Float, Type::Float]);
        let big = rec(&mut t, vec![LONG, LONG, LONG]);
        let short = Type::Int(crate::types::IntKind::Short, true);
        // Nine integers: the ninth is on the stack, with its own size.
        let mut params = vec![LONG; 8];
        params.extend([short.clone(), INT, short.clone()]);
        let sig = signature(&params, &INT, conv, &t, None, false);
        assert_eq!(sig.ir_params[8..], [T::I16, T::I32, T::I16]);
        assert_eq!(sig.regs_used, (8, 0));
        // In a register, a narrow integer is extended by its caller.
        let sig = signature(std::slice::from_ref(&short), &INT, conv, &t, None, false);
        assert_eq!(sig.ir_params, [T::I32]);
        // A structure of two registers when one is left goes whole to the
        // stack, and nothing after it takes that register: a value that
        // means nothing fills it.
        let mut params = vec![LONG; 7];
        params.extend([pair.clone(), LONG]);
        let sig = signature(&params, &INT, conv, &t, None, false);
        assert_eq!(sig.pads[7], [T::I64]);
        assert_eq!(sig.ir_params.len(), 7 + 1 + 2 + 1);
        // The same for floats: three doubles when two registers are left.
        let mut params = vec![DOUBLE; 6];
        params.extend([doubles.clone(), DOUBLE]);
        let sig = signature(&params, &INT, conv, &t, None, false);
        assert_eq!(sig.pads[6], [T::F64, T::F64]);
        assert_eq!(sig.ir_params.len(), 6 + 2 + 3 + 1);
        // A result in memory has its address in x8, flagged in the IR.
        let sig = signature(&[], &big, conv, &t, None, false);
        assert!(sig.sret && sig.c_abi.is_none());
        let sig = signature(&[], &doubles, conv, &t, None, false);
        assert!(!sig.sret && sig.c_abi.is_none());
        assert_eq!((sig.ir_ret, sig.extra_rets.len()), (Some(T::F64), 2));
        // Variable arguments: 8 bytes each on the stack, a structure of
        // more than 16 bytes through an address, floats of 4 bytes packed.
        let sig = signature(&[LONG, INT, DOUBLE, floats.clone(), big.clone()], &INT, conv, &t, Some(1), false);
        assert_eq!(sig.named_values, 1);
        assert_eq!(sig.ir_params, [T::I64, T::I64, T::F64, T::I64, T::Ptr]);
        assert!(va_arg_indirect(&big, conv, &t) && !va_arg_indirect(&doubles, conv, &t));
        // Through an address of a function, values that mean nothing take
        // the registers the named arguments leave, so the others reach the
        // stack.
        let sig = signature(&[LONG, DOUBLE, INT], &INT, conv, &t, Some(2), true);
        assert_eq!((sig.pads[2].len(), sig.named_values), (7 + 7, 2));
    }

    #[test]
    fn slots_of_variable_arguments() {
        let v = [(T::Ptr, false), (T::F64, true), (T::I64, true)];
        assert_eq!(assign_slots(&v, Conv::SysV), [Slot::Gpr(0), Slot::Fpr(0), Slot::Gpr(1)]);
        assert_eq!(assign_slots(&v, Conv::Lp64d), [Slot::Gpr(0), Slot::Gpr(1), Slot::Gpr(2)]);
    }
}
