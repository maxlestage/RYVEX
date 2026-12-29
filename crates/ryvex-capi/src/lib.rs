//! The C API of RYVEX: `libryvex_capi.so` and `libryvex_capi.a`, described by
//! `include/ryvex.h`.
//!
//! Every function of the header is an `extern "C"` function of this crate.
//! The header is the reference for their contracts: which pointers may be
//! null, who frees what, what each status means. In short:
//!
//! - every entry point returns a status (`RYVEX_OK`, or an error whose message
//!   [`ryvex_last_error`] gives, per thread), and runs under `catch_unwind`:
//!   no panic crosses the boundary, it becomes `RYVEX_ERR_PANIC`;
//! - handles (modules, builders, JITs) are boxes given to C as raw pointers; a
//!   null handle is an error, never undefined behavior;
//! - functions, data objects, blocks and values are plain numbers, checked
//!   against the module at each call;
//! - enums arrive as `u32` and are checked against their tables before they
//!   become Rust values.
//!
//! The library is named after the package, `ryvex_capi`, rather than `ryvex`:
//! the `ryvex` binary of `ryvex-cli` shares the target directory, and both
//! would write `doc/ryvex/` (and `ryvex.pdb` on Windows); `ryvex_c` is the
//! library of `ryvex-c`, the C front-end.

// The contract of each `unsafe` function (which pointers may be null, what
// they must point to) is written once, in include/ryvex.h, for C callers.
#![allow(clippy::missing_safety_doc)]

mod builder;
mod convert;
mod module;
mod run;
mod status;

pub use builder::*;
pub use module::*;
pub use run::*;
pub use status::{
    RYVEX_ERR_CODEGEN, RYVEX_ERR_INTERP, RYVEX_ERR_INVALID, RYVEX_ERR_JIT, RYVEX_ERR_NOT_FOUND, RYVEX_ERR_NULL,
    RYVEX_ERR_PANIC, RYVEX_ERR_PARSE, RYVEX_ERR_UNSUPPORTED, RYVEX_ERR_VERIFY, RYVEX_OK, Status,
};

/// The values of the enums of the header, for Rust callers and tests.
pub mod consts {
    // ryvex_type_t
    pub const RYVEX_TYPE_VOID: u32 = 0;
    pub const RYVEX_TYPE_I8: u32 = 1;
    pub const RYVEX_TYPE_I16: u32 = 2;
    pub const RYVEX_TYPE_I32: u32 = 3;
    pub const RYVEX_TYPE_I64: u32 = 4;
    pub const RYVEX_TYPE_F32: u32 = 5;
    pub const RYVEX_TYPE_F64: u32 = 6;
    pub const RYVEX_TYPE_PTR: u32 = 7;
    // ryvex_binop_t
    pub const RYVEX_BINOP_ADD: u32 = 0;
    pub const RYVEX_BINOP_SUB: u32 = 1;
    pub const RYVEX_BINOP_MUL: u32 = 2;
    pub const RYVEX_BINOP_SDIV: u32 = 3;
    pub const RYVEX_BINOP_UDIV: u32 = 4;
    pub const RYVEX_BINOP_SREM: u32 = 5;
    pub const RYVEX_BINOP_UREM: u32 = 6;
    pub const RYVEX_BINOP_AND: u32 = 7;
    pub const RYVEX_BINOP_OR: u32 = 8;
    pub const RYVEX_BINOP_XOR: u32 = 9;
    pub const RYVEX_BINOP_SHL: u32 = 10;
    pub const RYVEX_BINOP_LSHR: u32 = 11;
    pub const RYVEX_BINOP_ASHR: u32 = 12;
    pub const RYVEX_BINOP_FADD: u32 = 13;
    pub const RYVEX_BINOP_FSUB: u32 = 14;
    pub const RYVEX_BINOP_FMUL: u32 = 15;
    pub const RYVEX_BINOP_FDIV: u32 = 16;
    pub const RYVEX_BINOP_UMULH: u32 = 17;
    pub const RYVEX_BINOP_SMULH: u32 = 18;
    // the flags of ryvex_build_bin_wrap
    pub const RYVEX_WRAP_NSW: u32 = 1;
    pub const RYVEX_WRAP_NUW: u32 = 2;
    // ryvex_unop_t
    pub const RYVEX_UNOP_NEG: u32 = 0;
    pub const RYVEX_UNOP_NOT: u32 = 1;
    pub const RYVEX_UNOP_FNEG: u32 = 2;
    pub const RYVEX_UNOP_FSQRT: u32 = 3;
    pub const RYVEX_UNOP_FFLOOR: u32 = 4;
    pub const RYVEX_UNOP_FCEIL: u32 = 5;
    pub const RYVEX_UNOP_FTRUNC: u32 = 6;
    pub const RYVEX_UNOP_FNEAREST: u32 = 7;
    pub const RYVEX_UNOP_FROUND: u32 = 8;
    pub const RYVEX_UNOP_FRINT: u32 = 9;
    pub const RYVEX_UNOP_CTZ: u32 = 10;
    pub const RYVEX_UNOP_CLZ: u32 = 11;
    pub const RYVEX_UNOP_BSWAP: u32 = 12;
    // ryvex_fma_t
    pub const RYVEX_FMA_FMA: u32 = 0;
    pub const RYVEX_FMA_FMULADD: u32 = 1;
    // ryvex_icond_t
    pub const RYVEX_ICMP_EQ: u32 = 0;
    pub const RYVEX_ICMP_NE: u32 = 1;
    pub const RYVEX_ICMP_SLT: u32 = 2;
    pub const RYVEX_ICMP_SLE: u32 = 3;
    pub const RYVEX_ICMP_SGT: u32 = 4;
    pub const RYVEX_ICMP_SGE: u32 = 5;
    pub const RYVEX_ICMP_ULT: u32 = 6;
    pub const RYVEX_ICMP_ULE: u32 = 7;
    pub const RYVEX_ICMP_UGT: u32 = 8;
    pub const RYVEX_ICMP_UGE: u32 = 9;
    // ryvex_fcond_t
    pub const RYVEX_FCMP_OEQ: u32 = 0;
    pub const RYVEX_FCMP_UNE: u32 = 1;
    pub const RYVEX_FCMP_OLT: u32 = 2;
    pub const RYVEX_FCMP_OLE: u32 = 3;
    pub const RYVEX_FCMP_OGT: u32 = 4;
    pub const RYVEX_FCMP_OGE: u32 = 5;
    // ryvex_cast_t
    pub const RYVEX_CAST_ZEXT: u32 = 0;
    pub const RYVEX_CAST_SEXT: u32 = 1;
    pub const RYVEX_CAST_TRUNC: u32 = 2;
    pub const RYVEX_CAST_BITCAST: u32 = 3;
    pub const RYVEX_CAST_FPTOSI: u32 = 4;
    pub const RYVEX_CAST_FPTOUI: u32 = 5;
    pub const RYVEX_CAST_SITOFP: u32 = 6;
    pub const RYVEX_CAST_UITOFP: u32 = 7;
    pub const RYVEX_CAST_FPEXT: u32 = 8;
    pub const RYVEX_CAST_FPTRUNC: u32 = 9;
    // ryvex_sysop_t
    pub const RYVEX_SYS_WRITE: u32 = 0;
    pub const RYVEX_SYS_EXIT: u32 = 1;
    pub const RYVEX_SYS_READ: u32 = 2;
    pub const RYVEX_SYS_CLOCK: u32 = 3;
    pub const RYVEX_SYS_SLEEP: u32 = 4;
    pub const RYVEX_SYS_RANDOM: u32 = 5;
    // ryvex_linkage_t
    pub const RYVEX_LINKAGE_EXPORT: u32 = 0;
    pub const RYVEX_LINKAGE_LOCAL: u32 = 1;
    pub const RYVEX_LINKAGE_WEAK: u32 = 2;
    pub const RYVEX_LINKAGE_ONCE: u32 = 3;
    // ryvex_arch_t
    pub const RYVEX_ARCH_X86_64: u32 = 0;
    pub const RYVEX_ARCH_AARCH64: u32 = 1;
    pub const RYVEX_ARCH_RISCV64: u32 = 2;
    pub const RYVEX_ARCH_WASM32: u32 = 3;
    pub const RYVEX_ARCH_LOONGARCH64: u32 = 4;
    pub const RYVEX_ARCH_PPC64LE: u32 = 5;
    pub const RYVEX_ARCH_MIPS64EL: u32 = 6;
    pub const RYVEX_ARCH_S390X: u32 = 7;
    pub const RYVEX_ARCH_MIPS64: u32 = 8;
    pub const RYVEX_ARCH_PPC64: u32 = 9;
    pub const RYVEX_ARCH_SPARC64: u32 = 10;
    pub const RYVEX_ARCH_I686: u32 = 11;
    pub const RYVEX_ARCH_RISCV32: u32 = 12;
    pub const RYVEX_ARCH_ARMV7: u32 = 13;
    pub const RYVEX_ARCH_PPC64_ELFV1: u32 = 14;
    // ryvex_opt_level_t
    pub const RYVEX_O0: u32 = 0;
    pub const RYVEX_O1: u32 = 1;
    pub const RYVEX_O2: u32 = 2;
    // ryvex_output_t
    pub const RYVEX_OUTPUT_EXECUTABLE: u32 = 0;
    pub const RYVEX_OUTPUT_OBJECT: u32 = 1;
}

#[cfg(test)]
mod header {
    //! Checks that include/ryvex.h and the library agree.

    use crate::convert::*;
    use std::collections::BTreeSet;

    const HEADER: &str = include_str!("../include/ryvex.h");

    /// The constants `RYVEX_<prefix>_<NAME> = <value>` of the header.
    fn constants(prefix: &str) -> Vec<(String, u32)> {
        let mut found = vec![];
        for line in HEADER.lines() {
            let line = line.trim().trim_end_matches(',');
            let Some((name, value)) = line.split_once(" = ") else { continue };
            if let Some(rest) = name.strip_prefix(prefix)
                && let Ok(v) = value.parse()
                // RYVEX_O0 to RYVEX_O2, not RYVEX_OK or RYVEX_OUTPUT_*.
                && (prefix != "RYVEX_O" || rest.bytes().all(|c| c.is_ascii_digit()))
            {
                found.push((rest.to_ascii_lowercase(), v));
            }
        }
        assert!(!found.is_empty(), "no constant {prefix}*");
        found
    }

    /// Each constant names, in the IR, the item its value stands for.
    fn check<T: Copy + PartialEq + std::fmt::Debug>(prefix: &str, table: &[T], name: impl Fn(T) -> String) {
        let found = constants(prefix);
        assert_eq!(found.len(), table.len(), "{prefix}*: the header and the library list different values");
        for (n, v) in found {
            assert_eq!(name(table[v as usize]), n, "{prefix}{} = {v}", n.to_ascii_uppercase());
        }
    }

    #[test]
    fn enums_match_the_ir() {
        check("RYVEX_TYPE_", &TYPES, |t| t.map_or("void".into(), |t| t.name().into()));
        check("RYVEX_BINOP_", &BINOPS, |x| x.name().into());
        check("RYVEX_UNOP_", &UNOPS, |x| x.name().into());
        check("RYVEX_ICMP_", &ICONDS, |x| x.name().into());
        check("RYVEX_FCMP_", &FCONDS, |x| x.name().into());
        check("RYVEX_CAST_", &CASTS, |x| x.name().into());
        check("RYVEX_SYS_", &SYSOPS, |x| x.name().into());
        check("RYVEX_ARCH_", &ARCHS, |x| match x.abi {
            ryvex_sdk::codegen::Abi::Elfv1 => format!("{}_elfv1", x.arch.name()),
            _ => x.arch.name().into(),
        });
        check("RYVEX_LINKAGE_", &LINKAGES, |x| format!("{x:?}").to_ascii_lowercase());
        check("RYVEX_O", &LEVELS, |x| format!("{x:?}")[1..].to_string());
    }

    #[test]
    fn statuses_match() {
        for (n, v) in constants("RYVEX_") {
            if n == "ok" || n.starts_with("err_") {
                let name = crate::status::STATUS_NAMES[v as usize].to_str().unwrap();
                assert_eq!(name, format!("RYVEX_{}", n.to_ascii_uppercase()));
            }
        }
    }

    /// The functions the header declares are the ones the library exports.
    #[test]
    fn functions_match() {
        // Every `ryvex_name(` of the header, declarations and mentions alike.
        let declared: BTreeSet<&str> = HEADER
            .match_indices("ryvex_")
            .filter(|&(i, _)| i == 0 || !HEADER.as_bytes()[i - 1].is_ascii_alphanumeric())
            .filter_map(|(i, _)| {
                let rest = &HEADER[i..];
                let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))?;
                rest[end..].starts_with('(').then(|| &rest[..end])
            })
            .collect();
        let sources =
            [include_str!("builder.rs"), include_str!("module.rs"), include_str!("run.rs"), include_str!("status.rs")];
        let exported: BTreeSet<&str> = sources
            .iter()
            .flat_map(|s| s.split("extern \"C\" fn ").skip(1))
            .filter_map(|s| s.split('(').next())
            .collect();
        assert_eq!(declared, exported);
    }
}
