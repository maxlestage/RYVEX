//! `rustc_codegen_ryvex`: a rustc codegen backend that compiles Rust through
//! RYVEX instead of LLVM.
//!
//! rustc loads it with `-Zcodegen-backend=path/to/librustc_codegen_ryvex.so`.
//! For each crate, the backend asks rustc for the monomorphized items, lowers
//! the MIR of every function to the RYVEX IR, turns statics and constants into
//! RYVEX data objects, compiles the module with the RYVEX backend of the
//! target architecture (x86-64, AArch64, RISC-V 64, LoongArch 64 or
//! little-endian PowerPC 64) and writes an ELF object that rustc then links,
//! next to the standard library compiled by LLVM. The code follows the
//! calling convention of the target (System V, AAPCS64, LP64D, ELFv2) as
//! rustc's `FnAbi` describes it, so both sides call each other freely.
//!
//! Layout of the crate:
//! - [`driver`]: from the mono items to object files;
//! - [`cache`]: the work of earlier builds, function by function (RYVEX
//!   Build Predictor and RYVEX Cache Intelligence, `RYVEX_CACHE`,
//!   `RYVEX_EXPLAIN`);
//! - [`context`]: the module being built, layouts, symbols, data objects;
//! - [`abi`]: how values cross calls (`PassMode` to RYVEX parameters);
//! - [`function`]: the lowering of one MIR body, with [`place`], [`operand`],
//!   [`rvalue`], [`terminator`] and [`intrinsics`];
//! - [`unwind`]: panics that unwind (landing blocks, `catch_unwind`);
//! - [`constants`]: constant values and allocations;
//! - [`shims`]: the allocator shim and the C `main` entry wrapper;
//! - [`atomics`]: small machine-code helpers for atomic operations (written
//!   here for x86-64, taken from the `helpers` module of the RYVEX backend of
//!   the target otherwise);
//! - [`wide`]: 128-bit integers, kept in memory as two halves;
//! - [`simd`]: SIMD intrinsics, one lane at a time;
//! - [`tls`]: thread-local statics (an emulation over `pthread` keys on
//!   x86-64, the local-exec model otherwise).
//!
//! Set `RYVEX_DUMP_IR=1` (or `RYVEX_DUMP_IR=<part of a symbol name>`) to print
//! the generated IR on standard error, and `RYVEX_DUMP_BAD=1` to print the
//! functions the IR verifier rejects.
//!
//! Panics unwind on every target (x86-64, AArch64, RISC-V, LoongArch and
//! PowerPC) with `-C panic=unwind`, the default of rustc.
//!
//! Not supported (a warning is emitted and the construct traps if reached):
//! inline and global assembly, unsized arguments, `f16`/`f128`, SIMD vectors
//! across `extern "C"` calls, definitions of variadic functions. On
//! PowerPC, after a structure of several `f32` with floats in the float
//! registers, an argument whose floats are partly in the last float
//! registers and partly not.
//! Outside x86-64, thread-locals use the local-exec model, which is right for
//! executables only.

#![feature(rustc_private)]
#![allow(clippy::too_many_arguments)]
#![allow(rustdoc::private_intra_doc_links)]

extern crate rustc_abi;
extern crate rustc_ast;
extern crate rustc_attr_ir;
extern crate rustc_codegen_ssa;
extern crate rustc_data_structures;
extern crate rustc_driver;
extern crate rustc_hir;
extern crate rustc_index;
extern crate rustc_metadata;
extern crate rustc_middle;
extern crate rustc_session;
extern crate rustc_span;
extern crate rustc_structures;
extern crate rustc_symbol_mangling;
extern crate rustc_target;

mod abi;
mod asm;
mod atomics;
mod cache;
mod constants;
mod context;
mod driver;
mod function;
mod intrinsics;
mod operand;
mod place;
mod rvalue;
mod shims;
mod simd;
mod terminator;
mod tls;
mod unwind;
mod wide;

use std::any::Any;

use rustc_codegen_ssa::back::archive::ArArchiveBuilderBuilder;
use rustc_codegen_ssa::back::link::link_binary;
use rustc_codegen_ssa::traits::CodegenBackend;
use rustc_codegen_ssa::{CompiledModules, CrateInfo, TargetConfig};
use rustc_metadata::EncodedMetadata;
use rustc_middle::dep_graph::IncrCompSession;
use rustc_middle::ty::TyCtxt;
use rustc_session::config::{Lto, OutputFilenames};
use rustc_session::{CodegenBackendInit, EarlySession, Session};
use rustc_structures::CrateType;
use rustc_target::spec::Arch;
use ryvex_codegen::cpu::Features;

/// The backend object rustc talks to.
pub struct RyvexBackend;

impl CodegenBackend for RyvexBackend {
    fn name(&self) -> &'static str {
        "ryvex"
    }

    fn init(&mut self, sess: &EarlySession) -> (CodegenBackendInit, TargetConfig) {
        // The baseline of each architecture: what every x86-64 processor
        // has; Advanced SIMD and floats on AArch64; RV64GC on RISC-V. It is
        // what the standard library of these targets is compiled for, and
        // what the code RYVEX writes relies on (it uses less of it).
        let features = rustc_codegen_ssa::target_features::rust_target_features::<1>(
            sess,
            |f| std::iter::once(f).collect(),
            |f| match sess.target.arch {
                Arch::AArch64 => matches!(f, "neon" | "fp-armv8"),
                Arch::RiscV64 => matches!(f, "m" | "a" | "f" | "d" | "c" | "zicsr" | "zifencei"),
                Arch::LoongArch64 => matches!(f, "f" | "d"),
                // AltiVec is part of the convention of the target, though
                // RYVEX passes no vector.
                Arch::PowerPC64 => matches!(f, "hard-float" | "altivec"),
                // On x86-64, with what the processor of `-C target-cpu`
                // adds (rustc then applies `-C target-feature`).
                // The targets of the kernels, `x86_64-unknown-none`, have no
                // register of SSE.
                _ if matches!(f, "x87" | "sse" | "sse2") => !x86_cpu(sess).has(Features::NO_SSE),
                _ if f == "soft-float" => x86_cpu(sess).has(Features::NO_SSE),
                _ => f == "fxsr" || Features::named(f).is_some_and(|x| x86_cpu(sess).has(x)),
            },
        );
        // A backend that would write no unwinding tables.
        if sess.opts.cg.panic.unwrap_or(sess.target.panic_strategy).unwinds()
            && !unwind::arch_unwinds(&sess.target.arch)
        {
            sess.dcx().fatal(format!(
                "RYVEX: unwinding is not supported for {}: build with `-C panic=abort` \
                 (panics unwind on x86_64, aarch64, riscv64, loongarch64 and powerpc64le)",
                sess.target.arch
            ));
        }
        let config = TargetConfig {
            rust_target_features: features,
            has_reliable_f16: false,
            has_reliable_f16_math: false,
            has_reliable_f16b: false,
            has_reliable_f128: false,
            has_reliable_f128_math: false,
        };
        (CodegenBackendInit::default(), config)
    }

    fn target_cpu(&self, sess: &Session) -> String {
        if sess.target.arch == Arch::X86_64
            && let Some(cpu) = &sess.opts.cg.target_cpu
        {
            return cpu.clone();
        }
        match sess.target.arch {
            Arch::AArch64 => "generic",
            Arch::RiscV64 => "generic-rv64",
            Arch::LoongArch64 => "generic-la64",
            Arch::PowerPC64 => "ppc64le",
            _ => "x86-64",
        }
        .to_string()
    }

    fn codegen_crate<'tcx>(&self, tcx: TyCtxt<'tcx>) -> Box<dyn Any> {
        Box::new(driver::codegen_crate(tcx))
    }

    // `codegen_crate` returns the finished `CompiledModules`, so rustc skips
    // these two steps.
    fn join_codegen(
        &self,
        ongoing_codegen: Box<dyn Any>,
        _sess: &Session,
        _incr_comp_session: Option<&mut IncrCompSession>,
    ) -> Box<dyn Any> {
        ongoing_codegen
    }

    fn perform_lto(
        &self,
        pending_lto: Box<dyn Any>,
        _sess: &Session,
        _incr_comp_session: Option<&mut IncrCompSession>,
        _crate_info: &CrateInfo,
    ) -> CompiledModules {
        *pending_lto.downcast::<CompiledModules>().expect("RYVEX returns compiled modules")
    }

    /// Links the crate. With `-C lto`, rustc takes the objects of the other
    /// crates for part of what the backend wrote; RYVEX optimizes each crate
    /// alone, so theirs are linked as without it.
    fn link(
        &self,
        sess: &Session,
        compiled_modules: CompiledModules,
        mut crate_info: CrateInfo,
        metadata: EncodedMetadata,
        outputs: &OutputFilenames,
    ) {
        if matches!(sess.lto(), Lto::Fat | Lto::Thin) {
            if !sess.target.requires_lto && !crate_info.crate_types.iter().all(|t| *t == CrateType::Rlib) {
                sess.dcx().note("RYVEX optimizes each crate alone: `-C lto` is without effect");
            }
            // The crates that rustc knows to be out of LTO.
            crate_info.is_no_builtins.extend(crate_info.used_crates.iter().copied());
        }
        link_binary(sess, &ArArchiveBuilderBuilder, compiled_modules, crate_info, metadata, outputs, self.name());
    }

    fn print_version(&self) {
        println!("RYVEX codegen backend {}", env!("CARGO_PKG_VERSION"));
    }

    fn post_codegen_metrics(&self, _sess: &Session, _outputs: &OutputFilenames) {}
}

/// The processor of `-C target-cpu` on x86-64 (that of the target unless
/// given, `x86-64` for the targets of Linux; `native` is the one of this
/// machine), with the extensions of the target's own features: what RYVEX
/// uses of it, the baseline for a processor it does not know.
fn x86_cpu(sess: &EarlySession) -> Features {
    if sess.target.arch != Arch::X86_64 {
        return Features::BASELINE;
    }
    let cpu = sess.opts.cg.target_cpu.as_deref().unwrap_or(sess.target.cpu.as_ref());
    let base = match cpu {
        "native" => Features::native(),
        _ => Features::of_cpu(cpu),
    };
    base.unwrap_or(Features::BASELINE).apply_llvm(&sess.target.features)
}

/// The extensions of x86-64 the code of the crate may use, as `ryvex cc`
/// reads `-march=` then `-mfma`, `-mavx2`...: those of the processor
/// ([`x86_cpu`]), then `-C target-feature` in its order (`+fma,-avx2`; the
/// names RYVEX does not use are passed over). With FMA, `mul_add` is a
/// `vfmadd231sd`; with AVX, the code is in the encodings of VEX. The
/// baseline (SSE2) without these options, and on the other architectures.
pub(crate) fn x86_features(sess: &EarlySession) -> Features {
    if sess.target.arch != Arch::X86_64 {
        return Features::BASELINE;
    }
    x86_cpu(sess).apply_llvm(&sess.opts.cg.target_feature)
}

/// The entry point rustc looks for in a codegen backend library.
#[unsafe(no_mangle)]
pub fn __rustc_codegen_backend() -> Box<dyn CodegenBackend> {
    Box::new(RyvexBackend)
}
