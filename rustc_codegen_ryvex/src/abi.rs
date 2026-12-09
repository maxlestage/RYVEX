//! Types and calling convention: how Rust values map to RYVEX values, and how
//! rustc's `FnAbi` (the System V convention on x86-64, AAPCS64 on AArch64,
//! LP64D on RISC-V and LoongArch, ELFv2 on PowerPC) maps to the parameters
//! and results of RYVEX functions.
//!
//! rustc says how each argument is passed: a scalar, two, a structure cast
//! to registers of given classes, a pointer to a copy. A RYVEX function
//! takes scalars only, which the backend of the target puts in the argument
//! registers of their class, in order, then on the stack; [`Registers`]
//! covers what the conventions want beyond that.

use rustc_abi::{BackendRepr, Float, HasDataLayout, Integer, Primitive, Reg, RegKind, Scalar, Size};
use rustc_middle::ty::layout::TyAndLayout;
use rustc_middle::ty::{Ty, TyCtxt};
use rustc_target::callconv::{ArgAbi, CastTarget, FnAbi, IndirectMode, PassMode};
use ryvex_codegen::Arch;
use ryvex_ir::{Type, Value};

use crate::context::target_arch;

/// The RYVEX type of a scalar, if RYVEX has one (no 128-bit integers, no
/// half or quadruple floats).
pub fn scalar_type(s: Scalar) -> Option<Type> {
    primitive_type(s.primitive())
}

pub fn primitive_type(p: Primitive) -> Option<Type> {
    Some(match p {
        Primitive::Bool => Type::I8,
        Primitive::Int(i, _) => match i {
            Integer::I8 => Type::I8,
            Integer::I16 => Type::I16,
            Integer::I32 => Type::I32,
            Integer::I64 => Type::I64,
            Integer::I128 => return None,
        },
        Primitive::Float(f) => match f {
            Float::F32 => Type::F32,
            Float::F64 => Type::F64,
            _ => return None,
        },
        Primitive::Pointer(_) => Type::Ptr,
    })
}

/// How a value of a type is held when it is not in memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Repr {
    /// No bytes at all.
    Zst,
    /// One RYVEX value.
    Scalar(Type),
    /// Two RYVEX values, the second at the given offset.
    Pair(Type, Type, u32),
    /// Only in memory.
    Mem,
}

pub fn repr(layout: TyAndLayout<'_>) -> Repr {
    if layout.is_sized() && layout.size.bytes() == 0 {
        return Repr::Zst;
    }
    match layout.backend_repr {
        BackendRepr::Scalar(s) => match scalar_type(s) {
            Some(t) => Repr::Scalar(t),
            None => Repr::Mem,
        },
        BackendRepr::ScalarPair { a, b, b_offset } => match (scalar_type(a), scalar_type(b)) {
            (Some(ta), Some(tb)) => Repr::Pair(ta, tb, b_offset.bytes() as u32),
            _ => Repr::Mem,
        },
        _ => Repr::Mem,
    }
}

/// How the values of an argument are changed on their way to the registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conv {
    /// As they are.
    None,
    /// An integer narrower than a register extended with its sign to an
    /// `i64`: RISC-V and LoongArch want the whole register to hold an `i8`
    /// or an `i16`, PowerPC any integer.
    Sext,
    /// The same with zeros, on PowerPC: unsigned integers, and those the
    /// convention says nothing of. The callee reads the low bits only, as
    /// the code LLVM compiles may leave anything above them.
    Zext,
    /// Floats as the integers of their bits: the variable arguments of a
    /// RISC-V, LoongArch or PowerPC call go in the integer registers.
    FloatBits,
}

impl Conv {
    /// Whether narrow integers travel as an `i64`.
    pub fn widens(self) -> bool {
        matches!(self, Conv::Sext | Conv::Zext)
    }
}

/// An integer type narrower than a register.
fn is_narrow(t: Type) -> bool {
    matches!(t, Type::I8 | Type::I16 | Type::I32)
}

/// How one argument (or the result) crosses a call.
#[derive(Clone, Debug)]
pub enum ArgPass {
    /// Nothing is passed.
    Ignore,
    /// Values read from the bytes of the value: (type, offset). `cast` marks
    /// a `PassMode::Cast`, whose parts may reach past the size of the value.
    /// `pad` are values without meaning passed before them, to fill the
    /// registers the convention of the target leaves unused (see
    /// [`Registers`]).
    Parts { parts: Vec<(Type, u32)>, cast: bool, pad: Vec<Type>, conv: Conv },
    /// A pointer to the value.
    Indirect,
    /// A mode RYVEX does not implement (values on the stack, unsized values,
    /// vectors), with a description.
    Unsupported(String),
}

/// The type a part of type `t` has in the signature.
pub fn passed_type(t: Type, conv: Conv) -> Type {
    match conv {
        Conv::None => t,
        Conv::Sext | Conv::Zext if is_narrow(t) => Type::I64,
        Conv::Sext | Conv::Zext => t,
        Conv::FloatBits => match t {
            Type::F32 => Type::I32,
            Type::F64 => Type::I64,
            t => t,
        },
    }
}

impl ArgPass {
    fn parts(parts: Vec<(Type, u32)>, cast: bool) -> ArgPass {
        ArgPass::Parts { parts, cast, pad: vec![], conv: Conv::None }
    }

    pub fn types(&self) -> Vec<Type> {
        match self {
            ArgPass::Ignore | ArgPass::Unsupported(_) => vec![],
            ArgPass::Parts { parts, pad, conv, .. } => {
                pad.iter().copied().chain(parts.iter().map(|p| passed_type(p.0, *conv))).collect()
            }
            ArgPass::Indirect => vec![Type::Ptr],
        }
    }
}

/// The types of a register of a `PassMode::Cast`, in RYVEX values: one, or
/// two for 16 bytes of integers.
fn reg_types(reg: Reg) -> Option<Vec<Type>> {
    let size = reg.size.bytes();
    Some(match reg.kind {
        RegKind::Integer => match size {
            1 => vec![Type::I8],
            2 => vec![Type::I16],
            3..=4 => vec![Type::I32],
            5..=8 => vec![Type::I64],
            9..=16 => vec![Type::I64, Type::I64],
            _ => return None,
        },
        RegKind::Float => match size {
            4 => vec![Type::F32],
            8 => vec![Type::F64],
            _ => return None,
        },
        // A small vector in the low bytes of an SSE register.
        RegKind::Vector { .. } => match size {
            4 => vec![Type::F32],
            8 => vec![Type::F64],
            _ => return None,
        },
        _ => return None,
    })
}

/// The parts of a `PassMode::Cast`: registers laid out like a `repr(C)`
/// struct, then the "rest" registers.
fn cast_parts(cast: &CastTarget, dl: &impl HasDataLayout) -> Option<Vec<(Type, u32)>> {
    let mut parts = vec![];
    let mut push = |reg: Reg, at: Size| -> Option<()> {
        let mut at = at.bytes() as u32;
        for t in reg_types(reg)? {
            parts.push((t, at));
            at += t.bytes();
        }
        Some(())
    };
    let mut off = Size::ZERO;
    for reg in &cast.prefix {
        off = off.align_to(reg.scratch_align(dl));
        push(*reg, off)?;
        off += reg.size;
    }
    let unit = cast.rest.unit;
    let mut at = match cast.rest_offset {
        Some(o) => o,
        None => off.align_to(unit.scratch_align(dl)),
    };
    let count = cast.rest.total.bytes().div_ceil(unit.size.bytes().max(1));
    for _ in 0..count {
        push(unit, at)?;
        at += unit.size;
    }
    Some(parts)
}

/// How an argument or result described by rustc crosses a call.
pub fn arg_pass<'tcx>(arg: &ArgAbi<'tcx, Ty<'tcx>>, dl: &impl HasDataLayout) -> ArgPass {
    match &arg.mode {
        PassMode::Ignore => ArgPass::Ignore,
        PassMode::Direct(_) => match arg.layout.backend_repr {
            BackendRepr::Scalar(s) => match scalar_type(s) {
                Some(t) => ArgPass::parts(vec![(t, 0)], false),
                // 128-bit integers go in two 64-bit registers.
                None if matches!(s.primitive(), Primitive::Int(Integer::I128, _)) => {
                    ArgPass::parts(vec![(Type::I64, 0), (Type::I64, 8)], false)
                }
                None => ArgPass::Unsupported(format!("passing `{}` directly", arg.layout.ty)),
            },
            // RYVEX has no vector registers: SIMD vectors go by reference.
            // This only matches the convention of other RYVEX code, which
            // is enough for the vectors inside the standard library's
            // inlined code (an `extern "C"` function taking `__m128` is
            // not supported).
            BackendRepr::SimdVector { .. } => ArgPass::Indirect,
            _ => ArgPass::Unsupported(format!("passing `{}` directly", arg.layout.ty)),
        },
        PassMode::Pair(..) => match arg.layout.backend_repr {
            BackendRepr::ScalarPair { a, b, b_offset } => match (scalar_type(a), scalar_type(b)) {
                (Some(ta), Some(tb)) => ArgPass::parts(vec![(ta, 0), (tb, b_offset.bytes() as u32)], false),
                _ => ArgPass::Unsupported(format!("passing the pair `{}`", arg.layout.ty)),
            },
            _ => ArgPass::Unsupported(format!("passing the pair `{}`", arg.layout.ty)),
        },
        PassMode::Cast { cast, .. } => match cast_parts(cast, dl) {
            Some(parts) => ArgPass::parts(parts, true),
            None => ArgPass::Unsupported(format!("passing `{}` cast to {cast:?}", arg.layout.ty)),
        },
        PassMode::Indirect { mode: IndirectMode::Pointer, .. } => ArgPass::Indirect,
        PassMode::Indirect { .. } => ArgPass::Unsupported(format!("passing `{}` by value on the stack", arg.layout.ty)),
        PassMode::IndirectUnsized { .. } => {
            ArgPass::Unsupported(format!("passing the unsized `{}` by value", arg.layout.ty))
        }
    }
}

/// The argument registers of AArch64, RISC-V, LoongArch or PowerPC a
/// signature has used so far, counted as the RYVEX backend of the target
/// gives them: each value takes the next register of its class, then 8 bytes
/// of the stack (on PowerPC, each value has a doubleword of the parameter
/// area, and the integer register of that doubleword or the next float
/// register).
///
/// The conventions of these targets ask for more in a few cases, where a
/// value must not start in the next free register or be cut between the
/// registers and the stack. Values without meaning (`pad`) are then passed
/// first, to move the argument where the convention wants it:
///
/// - AArch64: a 128-bit integer starts in a register of even number, or at
///   16 bytes on the stack; a structure in registers (two integers, or up
///   to four floats of a homogeneous aggregate) is whole in registers or
///   whole on the stack, and no later argument uses the registers it left;
/// - RISC-V and LoongArch (the same convention): a 128-bit integer whole on
///   the stack is at 16 bytes there, and among variable arguments it starts
///   in a register of even number;
/// - PowerPC: a structure aligned to 16 bytes starts at a doubleword of even
///   number. A structure of several `f32` takes 4 bytes for each in the
///   parameter area where RYVEX counts a doubleword: the parameters of such
///   a signature change places (`Signature::order`), so that each one the
///   convention finds by its doubleword has the right one, and the floats
///   keep their order.
struct Registers {
    arch: Arch,
    /// On PowerPC, the doublewords of the parameter area the convention
    /// has used.
    ints: u32,
    floats: u32,
    /// 8-byte words of the stack.
    stack: u32,
    /// PowerPC: a structure of several `f32` was passed.
    packed_floats: bool,
    /// PowerPC: for each parameter so far, its doubleword of the parameter
    /// area, or none for a float in a float register.
    slots: Vec<Option<u32>>,
}

/// The float argument registers of PowerPC, f1 to f13.
const PPC_FLOAT_ARGS: u32 = 13;

impl Registers {
    fn take(&mut self, t: Type) {
        if self.arch == Arch::Ppc64le {
            if t.is_float() && self.floats < PPC_FLOAT_ARGS {
                self.floats += 1;
                self.slots.push(None);
            } else {
                self.slots.push(Some(self.ints));
            }
            self.ints += 1;
            return;
        }
        let riscv = matches!(self.arch, Arch::Riscv64 | Arch::Loongarch64);
        if t.is_float() && self.floats < 8 {
            self.floats += 1;
        } else if (!t.is_float() || riscv) && self.ints < 8 {
            // RISC-V and LoongArch pass the floats their float registers
            // cannot take in the integer registers left.
            self.ints += 1;
        } else {
            self.stack += 1;
        }
    }

    fn pad(&mut self, t: Type, pad: &mut Vec<Type>) {
        self.take(t);
        pad.push(t);
    }

    /// Places the parts of one argument; `wide` when it is aligned to 16
    /// bytes (a 128-bit integer), `variadic` for a variable argument.
    fn place(&mut self, pass: &mut ArgPass, wide: bool, variadic: bool) {
        let ArgPass::Parts { parts, cast, pad, conv } = pass else {
            if matches!(pass, ArgPass::Indirect) {
                self.take(Type::Ptr);
            }
            return;
        };
        let n = parts.len() as u32;
        let float = parts[0].0.is_float();
        // PowerPC: the doublewords counted for the floats of a structure
        // that the convention does not use.
        let mut packed = 0;
        match self.arch {
            Arch::Aarch64 => {
                if wide && self.ints < 8 && self.ints % 2 == 1 {
                    self.pad(Type::I64, pad);
                }
                // Parts that are not one structure are arguments of their
                // own: a slice, the two halves of a pair.
                let block = (*cast || wide) && n > 1;
                if block && !float && self.ints + n > 8 {
                    while self.ints < 8 {
                        self.pad(Type::I64, pad);
                    }
                }
                if block && float && self.floats + n > 8 {
                    while self.floats < 8 {
                        self.pad(Type::F64, pad);
                    }
                    if parts[0].0 == Type::F32 {
                        // On the stack its floats are 4 bytes apart, not 8.
                        let what = "passing a structure of several `f32` on the stack";
                        *pass = ArgPass::Unsupported(what.into());
                        return;
                    }
                }
                if wide && self.ints == 8 && self.stack % 2 == 1 {
                    self.pad(Type::I64, pad);
                }
            }
            Arch::Ppc64le => {
                if variadic && float {
                    // `va_arg` reads the doubleword, not the float register.
                    *conv = Conv::FloatBits;
                }
                if wide && *cast && self.ints % 2 == 1 {
                    self.pad(Type::I64, pad);
                }
                let in_float_registers = float && !variadic && self.floats + n <= PPC_FLOAT_ARGS;
                if *cast && n > 1 && parts[0].0 == Type::F32 {
                    if !in_float_registers {
                        let what = "passing a structure of several `f32` on the stack";
                        *pass = ArgPass::Unsupported(what.into());
                        return;
                    }
                    // Two of its floats to a doubleword.
                    self.packed_floats = true;
                    packed = n / 2;
                } else if self.packed_floats && float && !variadic && !in_float_registers {
                    // It may be in an integer register, which only an
                    // integer reaches.
                    let what = "passing a float out of the float registers after a structure of several `f32`";
                    *pass = ArgPass::Unsupported(what.into());
                    return;
                }
            }
            Arch::Riscv64 | Arch::Loongarch64 => {
                if variadic {
                    if float {
                        *conv = Conv::FloatBits;
                    }
                    if wide && self.ints < 8 && self.ints % 2 == 1 {
                        self.pad(Type::I64, pad);
                    }
                }
                if wide && self.ints == 8 && self.stack % 2 == 1 {
                    self.pad(Type::I64, pad);
                }
            }
            _ => {}
        }
        for &(t, _) in parts.iter() {
            self.take(passed_type(t, *conv));
        }
        self.ints -= packed;
    }

    /// PowerPC, after a structure of several `f32`: the order of the
    /// parameters that gives each one with a doubleword that doubleword as
    /// the RYVEX backend counts them, one a parameter. The floats of the
    /// float registers fill the places between, in their order, and those
    /// left come last: their place does not matter. None if no order does.
    fn order(&self) -> Option<Vec<usize>> {
        let mut floats = (0..self.slots.len()).filter(|&i| self.slots[i].is_none());
        let mut order = vec![];
        for (i, slot) in self.slots.iter().enumerate() {
            let Some(doubleword) = *slot else { continue };
            while (order.len() as u32) < doubleword {
                order.push(floats.next()?);
            }
            order.push(i);
        }
        order.extend(floats);
        Some(order)
    }
}

/// Whether a value is aligned to 16 bytes where it is passed: a 128-bit
/// integer, or a structure cast to one.
fn is_wide<'tcx>(arg: &ArgAbi<'tcx, Ty<'tcx>>) -> bool {
    match &arg.mode {
        PassMode::Direct(_) => {
            matches!(arg.layout.backend_repr, BackendRepr::Scalar(s) if matches!(s.primitive(), Primitive::Int(Integer::I128, _)))
        }
        PassMode::Cast { cast, .. } => cast.prefix.is_empty() && cast.rest.unit.size.bytes() == 16,
        _ => false,
    }
}

/// RISC-V and LoongArch: whether an `i8` or `i16` travels with its sign
/// extended to the whole register, as the callee is told it does.
fn sign_extended<'tcx>(arg: &ArgAbi<'tcx, Ty<'tcx>>, pass: &ArgPass) -> bool {
    let PassMode::Direct(attrs) = &arg.mode else { return false };
    let narrow = matches!(pass, ArgPass::Parts { parts, .. } if matches!(parts[..], [(Type::I8 | Type::I16, 0)]));
    narrow && attrs.arg_ext.is_some_and(|e| e.is_signed)
}

/// How the integers of an argument or result narrower than a register
/// travel on an architecture, if not as they are.
fn widening<'tcx>(arch: Arch, arg: &ArgAbi<'tcx, Ty<'tcx>>, pass: &ArgPass) -> Option<Conv> {
    match arch {
        Arch::Riscv64 | Arch::Loongarch64 => sign_extended(arg, pass).then_some(Conv::Sext),
        Arch::Ppc64le => {
            let ArgPass::Parts { parts, .. } = pass else { return None };
            if !parts.iter().any(|p| is_narrow(p.0)) {
                return None;
            }
            let signed = matches!(&arg.mode, PassMode::Direct(attrs) if attrs.arg_ext.is_some_and(|e| e.is_signed));
            Some(if signed { Conv::Sext } else { Conv::Zext })
        }
        _ => None,
    }
}

/// The RYVEX signature of a function with this ABI.
pub struct Signature {
    pub ret: ArgPass,
    pub args: Vec<ArgPass>,
    pub params: Vec<Type>,
    pub ret_type: Option<Type>,
    pub extra_rets: Vec<Type>,
    /// The result is written through a pointer, the first parameter, which
    /// has a register of its own on AArch64 (the `sret` flag of the IR).
    pub sret: bool,
    /// If not empty, the parameters are not in the order of the arguments:
    /// parameter `k` is number `order[k]` of that order. Only on PowerPC,
    /// for a structure of several `f32` (see `Registers`).
    pub order: Vec<usize>,
}

impl Signature {
    pub fn new<'tcx>(fn_abi: &FnAbi<'tcx, Ty<'tcx>>, tcx: TyCtxt<'tcx>) -> Signature {
        let arch = target_arch(tcx);
        let mut ret = arg_pass(&fn_abi.ret, &tcx);
        let mut args: Vec<ArgPass> = fn_abi.args.iter().map(|a| arg_pass(a, &tcx)).collect();
        let indirect = matches!(ret, ArgPass::Indirect);
        let mut order = vec![];
        // x86-64 is left as it always was: every value in the next register.
        if arch != Arch::X86_64 {
            if let Some(wider) = widening(arch, &fn_abi.ret, &ret) {
                let ArgPass::Parts { conv, .. } = &mut ret else { unreachable!() };
                *conv = wider;
            }
            let mut regs = Registers { arch, ints: 0, floats: 0, stack: 0, packed_floats: false, slots: vec![] };
            if indirect && arch != Arch::Aarch64 {
                regs.take(Type::Ptr);
            }
            for (i, (pass, abi)) in args.iter_mut().zip(&fn_abi.args).enumerate() {
                if let Some(wider) = widening(arch, abi, pass) {
                    let ArgPass::Parts { conv, .. } = pass else { unreachable!() };
                    *conv = wider;
                }
                let variadic = fn_abi.c_variadic && i >= fn_abi.fixed_count as usize;
                regs.place(pass, is_wide(abi), variadic);
            }
            let supported = !args.iter().any(|a| matches!(a, ArgPass::Unsupported(_)));
            if regs.packed_floats && supported {
                match regs.order() {
                    Some(o) if o.iter().enumerate().all(|(k, &i)| k == i) => {}
                    Some(o) => order = o,
                    None => args[0] = ArgPass::Unsupported("these arguments after a structure of several `f32`".into()),
                }
            }
        }
        let mut params = vec![];
        if indirect {
            params.push(Type::Ptr);
        }
        for a in &args {
            params.extend(a.types());
        }
        if !order.is_empty() {
            params = order.iter().map(|&i| params[i]).collect();
        }
        let (ret_type, extra_rets) = match &ret {
            ArgPass::Parts { .. } => {
                let types = ret.types();
                (Some(types[0]), types[1..].to_vec())
            }
            _ => (None, vec![]),
        };
        Signature { ret, args, params, ret_type, extra_rets, sret: indirect && arch != Arch::X86_64, order }
    }

    /// The values of a call, given in the order of the arguments, in the
    /// order of the parameters.
    pub fn ordered(&self, values: Vec<Value>) -> Vec<Value> {
        if self.order.is_empty() {
            return values;
        }
        self.order.iter().map(|&i| values[i]).collect()
    }

    /// The parameters of a function in the order of the arguments.
    pub fn arguments(&self, params: Vec<Value>) -> Vec<Value> {
        let mut values = params.clone();
        for (&i, p) in self.order.iter().zip(params) {
            values[i] = p;
        }
        values
    }

    /// The first unsupported mode of the signature, if any.
    pub fn unsupported(&self) -> Option<&str> {
        std::iter::once(&self.ret).chain(&self.args).find_map(|a| match a {
            ArgPass::Unsupported(s) => Some(s.as_str()),
            _ => None,
        })
    }
}

/// The bytes a `PassMode::Cast` reads or writes: at least the size of the
/// value, rounded to 8.
pub fn scratch_size(layout_size: u64, parts: &[(Type, u32)]) -> u64 {
    let end = parts.iter().map(|&(t, o)| o as u64 + t.bytes() as u64).max().unwrap_or(0);
    end.max(layout_size).next_multiple_of(8).max(8)
}
