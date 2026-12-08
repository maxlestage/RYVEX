//! Types and calling convention: how Rust values map to RYVEX values, and how
//! rustc's `FnAbi` (the System V convention on x86-64) maps to the parameters
//! and results of RYVEX functions.

use rustc_abi::{BackendRepr, Float, HasDataLayout, Integer, Primitive, Reg, RegKind, Scalar, Size};
use rustc_middle::ty::Ty;
use rustc_middle::ty::layout::TyAndLayout;
use rustc_target::callconv::{ArgAbi, CastTarget, FnAbi, IndirectMode, PassMode};
use ryvex_ir::Type;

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

/// How one argument (or the result) crosses a call.
#[derive(Clone, Debug)]
pub enum ArgPass {
    /// Nothing is passed.
    Ignore,
    /// Values read from the bytes of the value: (type, offset). `cast` marks
    /// a `PassMode::Cast`, whose parts may reach past the size of the value.
    Parts { parts: Vec<(Type, u32)>, cast: bool },
    /// A pointer to the value.
    Indirect,
    /// A mode RYVEX does not implement (values on the stack, unsized values,
    /// vectors), with a description.
    Unsupported(String),
}

impl ArgPass {
    pub fn types(&self) -> Vec<Type> {
        match self {
            ArgPass::Ignore | ArgPass::Unsupported(_) => vec![],
            ArgPass::Parts { parts, .. } => parts.iter().map(|p| p.0).collect(),
            ArgPass::Indirect => vec![Type::Ptr],
        }
    }
}

fn reg_type(reg: Reg) -> Option<Type> {
    let size = reg.size.bytes();
    Some(match reg.kind {
        RegKind::Integer => match size {
            1 => Type::I8,
            2 => Type::I16,
            3..=4 => Type::I32,
            5..=8 => Type::I64,
            _ => return None,
        },
        RegKind::Float => match size {
            4 => Type::F32,
            8 => Type::F64,
            _ => return None,
        },
        // A small vector in the low bytes of an SSE register.
        RegKind::Vector { .. } => match size {
            4 => Type::F32,
            8 => Type::F64,
            _ => return None,
        },
        _ => return None,
    })
}

/// The parts of a `PassMode::Cast`: registers laid out like a `repr(C)`
/// struct, then the "rest" registers.
fn cast_parts(cast: &CastTarget, dl: &impl HasDataLayout) -> Option<Vec<(Type, u32)>> {
    let mut parts = vec![];
    let mut off = Size::ZERO;
    for reg in &cast.prefix {
        let t = reg_type(*reg)?;
        off = off.align_to(reg.scratch_align(dl));
        parts.push((t, off.bytes() as u32));
        off += reg.size;
    }
    let unit = cast.rest.unit;
    let t = reg_type(unit)?;
    let mut at = match cast.rest_offset {
        Some(o) => o,
        None => off.align_to(unit.scratch_align(dl)),
    };
    let count = cast.rest.total.bytes().div_ceil(unit.size.bytes().max(1));
    for _ in 0..count {
        parts.push((t, at.bytes() as u32));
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
                Some(t) => ArgPass::Parts { parts: vec![(t, 0)], cast: false },
                // 128-bit integers go in two 64-bit registers.
                None if matches!(s.primitive(), Primitive::Int(Integer::I128, _)) => {
                    ArgPass::Parts { parts: vec![(Type::I64, 0), (Type::I64, 8)], cast: false }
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
                (Some(ta), Some(tb)) => {
                    ArgPass::Parts { parts: vec![(ta, 0), (tb, b_offset.bytes() as u32)], cast: false }
                }
                _ => ArgPass::Unsupported(format!("passing the pair `{}`", arg.layout.ty)),
            },
            _ => ArgPass::Unsupported(format!("passing the pair `{}`", arg.layout.ty)),
        },
        PassMode::Cast { cast, .. } => match cast_parts(cast, dl) {
            Some(parts) => ArgPass::Parts { parts, cast: true },
            None => ArgPass::Unsupported(format!("passing `{}` cast to {cast:?}", arg.layout.ty)),
        },
        PassMode::Indirect { mode: IndirectMode::Pointer, .. } => ArgPass::Indirect,
        PassMode::Indirect { .. } => ArgPass::Unsupported(format!("passing `{}` by value on the stack", arg.layout.ty)),
        PassMode::IndirectUnsized { .. } => {
            ArgPass::Unsupported(format!("passing the unsized `{}` by value", arg.layout.ty))
        }
    }
}

/// The RYVEX signature of a function with this ABI.
pub struct Signature {
    pub ret: ArgPass,
    pub args: Vec<ArgPass>,
    pub params: Vec<Type>,
    pub ret_type: Option<Type>,
    pub extra_rets: Vec<Type>,
}

impl Signature {
    pub fn new<'tcx>(fn_abi: &FnAbi<'tcx, Ty<'tcx>>, dl: &impl HasDataLayout) -> Signature {
        let ret = arg_pass(&fn_abi.ret, dl);
        let args: Vec<ArgPass> = fn_abi.args.iter().map(|a| arg_pass(a, dl)).collect();
        let mut params = vec![];
        if matches!(ret, ArgPass::Indirect) {
            params.push(Type::Ptr);
        }
        for a in &args {
            params.extend(a.types());
        }
        let (ret_type, extra_rets) = match &ret {
            ArgPass::Parts { parts, .. } => (Some(parts[0].0), parts[1..].iter().map(|p| p.0).collect()),
            _ => (None, vec![]),
        };
        Signature { ret, args, params, ret_type, extra_rets }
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
