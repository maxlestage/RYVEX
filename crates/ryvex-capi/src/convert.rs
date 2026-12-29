//! The enums of the header, by value. C passes them as 32-bit integers; each
//! is checked before it becomes a Rust value, since a Rust enum must never
//! hold a value it does not list.

use crate::status::{Res, invalid};
use ryvex_sdk::codegen::{Abi, Arch, Os, Target};
use ryvex_sdk::ir::{BinOp, CastOp, FCond, FmaOp, ICond, Linkage, SysOp, Type, UnOp};
use ryvex_sdk::opt::Level;

/// `ryvex_type_t`, from `RYVEX_TYPE_VOID` (0) on.
pub(crate) const TYPES: [Option<Type>; 8] = [
    None,
    Some(Type::I8),
    Some(Type::I16),
    Some(Type::I32),
    Some(Type::I64),
    Some(Type::F32),
    Some(Type::F64),
    Some(Type::Ptr),
];

/// `ryvex_binop_t`.
pub(crate) const BINOPS: [BinOp; 19] = [
    BinOp::Add,
    BinOp::Sub,
    BinOp::Mul,
    BinOp::SDiv,
    BinOp::UDiv,
    BinOp::SRem,
    BinOp::URem,
    BinOp::And,
    BinOp::Or,
    BinOp::Xor,
    BinOp::Shl,
    BinOp::LShr,
    BinOp::AShr,
    BinOp::FAdd,
    BinOp::FSub,
    BinOp::FMul,
    BinOp::FDiv,
    BinOp::UMulH,
    BinOp::SMulH,
];

/// `ryvex_unop_t`.
pub(crate) const UNOPS: [UnOp; 13] = [
    UnOp::Neg,
    UnOp::Not,
    UnOp::FNeg,
    UnOp::FSqrt,
    UnOp::FFloor,
    UnOp::FCeil,
    UnOp::FTrunc,
    UnOp::FNearest,
    UnOp::FRound,
    UnOp::FRint,
    UnOp::Ctz,
    UnOp::Clz,
    UnOp::Bswap,
];

/// `ryvex_fma_t`.
pub(crate) const FMAS: [FmaOp; 2] = [FmaOp::Fused, FmaOp::MulAdd];

/// `ryvex_icond_t`.
pub(crate) const ICONDS: [ICond; 10] = [
    ICond::Eq,
    ICond::Ne,
    ICond::Slt,
    ICond::Sle,
    ICond::Sgt,
    ICond::Sge,
    ICond::Ult,
    ICond::Ule,
    ICond::Ugt,
    ICond::Uge,
];

/// `ryvex_fcond_t`.
pub(crate) const FCONDS: [FCond; 6] = [FCond::Eq, FCond::Ne, FCond::Lt, FCond::Le, FCond::Gt, FCond::Ge];

/// `ryvex_cast_t`.
pub(crate) const CASTS: [CastOp; 10] = [
    CastOp::Zext,
    CastOp::Sext,
    CastOp::Trunc,
    CastOp::Bitcast,
    CastOp::FToSI,
    CastOp::FToUI,
    CastOp::SIToF,
    CastOp::UIToF,
    CastOp::FExt,
    CastOp::FTrunc,
];

/// `ryvex_sysop_t`.
pub(crate) const SYSOPS: [SysOp; 6] =
    [SysOp::Write, SysOp::Exit, SysOp::Read, SysOp::Clock, SysOp::Sleep, SysOp::Random];

/// `ryvex_linkage_t`.
pub(crate) const LINKAGES: [Linkage; 4] = [Linkage::Export, Linkage::Local, Linkage::Weak, Linkage::Once];

/// `ryvex_arch_t`: the architectures in their Linux convention, then
/// big-endian PowerPC64 in the ELFv1 of glibc.
pub(crate) const ARCHS: [Target; 15] = [
    Target::new(Arch::X86_64, Os::Linux),
    Target::new(Arch::Aarch64, Os::Linux),
    Target::new(Arch::Riscv64, Os::Linux),
    Target::new(Arch::Wasm32, Os::Linux),
    Target::new(Arch::Loongarch64, Os::Linux),
    Target::new(Arch::Ppc64le, Os::Linux),
    Target::new(Arch::Mips64el, Os::Linux),
    Target::new(Arch::S390x, Os::Linux),
    Target::new(Arch::Mips64, Os::Linux),
    Target::new(Arch::Ppc64, Os::Linux),
    Target::new(Arch::Sparc64, Os::Linux),
    Target::new(Arch::I686, Os::Linux),
    Target::new(Arch::Riscv32, Os::Linux),
    Target::new(Arch::Armv7, Os::Linux),
    Target::PPC64_ELFV1,
];

/// `ryvex_opt_level_t`.
pub(crate) const LEVELS: [Level; 3] = [Level::O0, Level::O1, Level::O2];

/// The element `code` of a table.
pub(crate) fn pick<T: Copy>(table: &[T], code: u32, what: &str) -> Res<T> {
    match table.get(code as usize) {
        Some(&x) => Ok(x),
        None => invalid(format!("{code} is not a {what}")),
    }
}

/// A type that is not `RYVEX_TYPE_VOID`.
pub(crate) fn value_type(code: u32) -> Res<Type> {
    match pick(&TYPES, code, "ryvex_type_t")? {
        Some(t) => Ok(t),
        None => invalid("RYVEX_TYPE_VOID is not allowed here"),
    }
}

/// A type, or none for `RYVEX_TYPE_VOID`.
pub(crate) fn maybe_type(code: u32) -> Res<Option<Type>> {
    pick(&TYPES, code, "ryvex_type_t")
}

/// The code of a type, `RYVEX_TYPE_VOID` for none.
pub(crate) fn type_code(t: Option<Type>) -> u32 {
    TYPES.iter().position(|&x| x == t).unwrap_or(0) as u32
}

/// The code of an architecture.
pub(crate) fn arch_code(a: Arch) -> u32 {
    ARCHS.iter().position(|x| x.arch == a && x.abi == Abi::Standard).unwrap_or(0) as u32
}
