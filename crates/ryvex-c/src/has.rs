//! What `__has_attribute` and `__has_builtin` answer: 1 for what the
//! [parser](crate::parse) follows, or what asks for nothing RYVEX does (a
//! warning, a hint), 0 for every other name, so that a program which asks
//! takes what it wrote for a compiler without it.
//!
//! The lists name the builtins and the attributes where the parser reads
//! them; the tests give each name of theirs, and the ones GCC and clang have
//! besides, to the parser.

use crate::parse::{HALF_NAMES, library_name};
use crate::types::has_half;
use ryvex_codegen::{Arch, Os, Target};

/// The attributes of every target.
const ATTRIBUTES: &str = "access aligned alloc_align alloc_size always_inline artificial assume_aligned cleanup cold const \
     constructor deprecated destructor enable_if ext_vector_type fallthrough flatten format format_arg gnu_inline hot \
     leaf malloc may_alias mode no_instrument_function no_sanitize no_sanitize_address no_sanitize_thread \
     no_sanitize_undefined noinline nonnull nonstring noreturn nothrow overloadable packed pass_dynamic_object_size \
     pass_object_size pure retain returns_nonnull section sentinel transparent_union unavailable uninitialized unused used vector_size visibility \
     warn_unused_result weak weakref";

/// Whether `__attribute__((name))` does on `target` what it asks for.
pub fn attribute(name: &str, target: Target) -> bool {
    let name = name.strip_prefix("__").and_then(|n| n.strip_suffix("__")).unwrap_or(name);
    match name {
        "alias" => target.os != Os::Macos,
        "ifunc" => has_ifuncs(target),
        "naked" => target.os.elf() && ryvex_asm::Machine::of(target.arch).is_some(),
        "interrupt" => {
            let has = matches!(target.arch, Arch::X86_64 | Arch::Riscv64 | Arch::Riscv32);
            has && target.os.elf()
        }
        "patchable_function_entry" => has_entries(target),
        "target" => matches!(target.arch, Arch::X86_64 | Arch::I686 | Arch::Aarch64),
        "ms_abi" | "sysv_abi" => target.arch == Arch::X86_64 && target.os != Os::Macos,
        _ => ATTRIBUTES.split_ascii_whitespace().any(|a| a == name),
    }
}

/// Whether instructions can be left at the start of the functions, for a
/// tracer (`-fpatchable-function-entry=`, and the attribute).
pub fn has_entries(target: Target) -> bool {
    matches!(target.arch, Arch::X86_64 | Arch::Aarch64) && target.os.elf()
}

/// Whether `target` has the functions the loader chooses
/// (`__attribute__((ifunc("resolver")))`).
pub fn has_ifuncs(target: Target) -> bool {
    target.os == Os::Linux && ryvex_codegen::elf::has_ifuncs(target.arch)
}

/// The builtins of every target, without `__builtin_` in front.
const BUILTINS: &str = "FILE LINE abort abs add_overflow addc addcb addcl addcll addcs align_down align_up alloca \
     alloca_uninitialized alloca_with_align alloca_with_align_uninitialized assume assume_aligned bitreverse16 \
     bitreverse32 bitreverse64 bitreverse8 bswap16 bswap32 bswap64 choose_expr cimag cimagf cimagl classify_type clrsb clrsbl clrsbll clz \
     clzg clzl clzll clzs complex conj conjf conjl constant_p convertvector creal crealf creall ctz ctzg ctzl ctzll ctzs dynamic_object_size exit expect \
     expect_with_probability fabs fabsf fabsl ffs ffsl ffsll fpclassify frame_address huge_val huge_valf huge_vall inf \
     inff infl is_aligned isfinite isgreater isgreaterequal isinf isinf_sign isless islessequal islessgreater isnan \
     isnormal issubnormal isunordered iszero labs llabs mul_overflow nan nanf nanl nans nansf nansl object_size offsetof \
     parity parityl parityll popcount popcountg popcountl popcountll powi powif powil prefetch return_address \
     rotateleft16 rotateleft32 rotateleft64 rotateleft8 rotateright16 rotateright32 rotateright64 rotateright8 \
     sadd_overflow saddl_overflow saddll_overflow shufflevector signbit signbitf signbitl smul_overflow smull_overflow \
     smulll_overflow ssub_overflow ssubl_overflow ssubll_overflow strlen sub_overflow subc subcb subcl subcll subcs \
     trap types_compatible_p uadd_overflow uaddl_overflow uaddll_overflow umul_overflow umull_overflow umulll_overflow \
     unreachable usub_overflow usubl_overflow usubll_overflow va_arg va_arg_pack va_arg_pack_len va_copy va_end \
     va_start";

/// Those on `_Float16` besides the functions of `<math.h>`
/// ([`HALF_NAMES`]), without `f16` at the end.
const HALF: &str = "fabs huge_val inf nan";

/// Those on `_Float128`, without `f128` at the end.
const FLOAT128: &str = "fabs huge_val inf nan nans";

/// Those of `_FORTIFY_SOURCE`, between `__builtin___` and `_chk`.
const CHECKED: &str = "fprintf memccpy memcpy memmove mempcpy memset printf snprintf sprintf stpcpy stpncpy strcat \
     strcpy strlcat strlcpy strncat strncpy vfprintf vprintf vsnprintf vsprintf";

/// The atomic ones, after `__atomic_`, but for the operations
/// ([`UPDATES`]).
const ATOMIC: &str = "always_lock_free clear compare_exchange compare_exchange_n exchange exchange_n is_lock_free \
     load load_n signal_fence store store_n test_and_set thread_fence";

/// Those of clang for the `_Atomic` types, after `__c11_atomic_`.
const C11_ATOMIC: &str = "compare_exchange_strong compare_exchange_weak exchange init is_lock_free load signal_fence \
     store thread_fence";

/// The oldest, after `__sync_`.
const SYNC: &str = "bool_compare_and_swap lock_release lock_test_and_set swap synchronize val_compare_and_swap";

/// The operations of `__atomic_fetch_OP` and of the like.
const UPDATES: &str = "add and max min nand or sub xor";

/// The builtins of GCC on the `__float128` of x86, under their older names:
/// `__builtin_infq` is `__builtin_inff128`.
pub(crate) fn is_quad_builtin(name: &str, target: Target) -> bool {
    let of = "__builtin_fabsq __builtin_copysignq __builtin_infq __builtin_huge_valq __builtin_nanq __builtin_nansq";
    target.arch == Arch::X86_64 && crate::abi::has_float128(target) && of.split(' ').any(|n| n == name)
}

/// Whether the builtin `name` is one of RYVEX on `target`.
pub fn builtin(name: &str, target: Target) -> bool {
    let of = |list: &str, name: &str| list.split_ascii_whitespace().any(|n| n == name);
    let half = |name: &str| name.strip_suffix("f16").is_some_and(|n| of(HALF, n) || of(HALF_NAMES, n));
    if let Some(base) = name.strip_prefix("__builtin_") {
        if let Some(checked) = base.strip_prefix("__").and_then(|b| b.strip_suffix("_chk")) {
            return of(CHECKED, checked);
        }
        return match base {
            "setjmp" | "longjmp" => matches!(target.arch, Arch::X86_64 | Arch::Aarch64),
            "cpu_init" | "cpu_is" | "cpu_supports" | "ia32_pause" | "ia32_sfence" | "ia32_lfence" | "ia32_mfence" => {
                matches!(target.arch, Arch::X86_64 | Arch::I686)
            }
            "ms_va_start" | "ms_va_end" | "ms_va_copy" => target.arch == Arch::X86_64 && target.os != Os::Macos,
            "sysv_va_start" | "sysv_va_end" | "sysv_va_copy" => {
                target.arch == Arch::X86_64 && !matches!(target.os, Os::Macos | Os::Windows)
            }
            _ => {
                let quad = |n: &str| crate::parse::is_quad_function(n) || of(FLOAT128, n);
                of(BUILTINS, base)
                    || library_name(base)
                    || crate::parse::is_gnu_builtin(base, target)
                    || has_half(target.arch) && half(base)
                    || crate::abi::has_float128(target) && base.strip_suffix("f128").is_some_and(quad)
                    || is_quad_builtin(name, target)
            }
        };
    }
    let update = |op: Option<&str>| op.is_some_and(|op| of(UPDATES, op));
    if let Some(base) = name.strip_prefix("__c11_atomic_") {
        return of(C11_ATOMIC, base) || update(base.strip_prefix("fetch_"));
    }
    if let Some(base) = name.strip_prefix("__atomic_") {
        return of(ATOMIC, base) || update(base.strip_prefix("fetch_")) || update(base.strip_suffix("_fetch"));
    }
    let Some(base) = name.strip_prefix("__sync_") else { return false };
    // With the size of the object, or without.
    let base = match base.rsplit_once('_') {
        Some((b, "1" | "2" | "4" | "8")) => b,
        _ => base,
    };
    of(SYNC, base) || update(base.strip_prefix("fetch_and_")) || update(base.strip_suffix("_and_fetch"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Level, Options, compile_str};

    /// Names of GCC and clang that RYVEX does not have, and what looks like
    /// one of its own.
    const OTHERS: &str = "__builtin_cpu_count __builtin_nansf16 __builtin_cbrtf16 \
         __builtin_apply __builtin_debugtrap __builtin_bswap8 __builtin_clzb \
         __builtin_popcounts __builtin_rotateleft __builtin_rotateleft128 __builtin_saddb_overflow \
         __builtin_tgmath __builtin_bit_cast __builtin_memcpy_inline \
         __builtin_eh_return __builtin_has_attribute \
         __builtin_stack_save __builtin_unwind_init __builtin_nothing __builtin___memchr_chk __builtin___chk \
         __builtin_reduce_add __builtin_elementwise_abs __atomic_fetch_mul __atomic_init __atomic_fetch __c11_atomic_clear \
         __c11_atomic_add_fetch __sync_fetch_and_mul __sync_lock_release_3 __sync_add __scoped_atomic_load __builtin_";

    #[test]
    fn builtins_are_those_the_parser_has() {
        let words = |list: &str, before: &str, after: &str| -> Vec<String> {
            list.split_ascii_whitespace().map(|n| format!("{before}{n}{after}")).collect()
        };
        let mut names = words(BUILTINS, "__builtin_", "");
        names.extend(words(
            "setjmp longjmp memcpy printf puts strchr wcslen sqrt sqrtf sqrtl floorf fmal",
            "__builtin_",
            "",
        ));
        names.extend(words("cexp __clear_cache sincos", "__builtin_", ""));
        names.extend(words("cpu_init cpu_is cpu_supports", "__builtin_", ""));
        names.extend(words(HALF, "__builtin_", "f16"));
        names.extend(words(HALF_NAMES, "__builtin_", "f16"));
        names.extend(words(CHECKED, "__builtin___", "_chk"));
        names.extend(words(ATOMIC, "__atomic_", ""));
        names.extend(words(C11_ATOMIC, "__c11_atomic_", ""));
        names.extend(words(SYNC, "__sync_", ""));
        names.extend(words(SYNC, "__sync_", "_4"));
        for (before, after) in [("__atomic_fetch_", ""), ("__atomic_", "_fetch"), ("__c11_atomic_fetch_", "")] {
            names.extend(words(UPDATES, before, after));
        }
        for (before, after) in [("__sync_fetch_and_", ""), ("__sync_", "_and_fetch"), ("__sync_fetch_and_", "_8")] {
            names.extend(words(UPDATES, before, after));
        }
        names.extend(words(OTHERS, "", ""));
        let more = "__builtin_bswap128 __builtin_FILE __builtin_LINE __builtin_speculation_safe_value __builtin_fabsf128 \
                    __builtin_infq __builtin_copysignq __builtin_ffsg __builtin_shuffle __builtin_add_overflow_p";
        names.extend(words(more, "", ""));
        for arch in [Arch::X86_64, Arch::Aarch64, Arch::Riscv64, Arch::I686] {
            let mut options = Options::new(arch, Level::O0);
            options.system_include_dirs = Some(vec![]);
            let mut none = 0;
            for name in &names {
                // Called with nothing, a builtin is wrong in another way.
                let said = match compile_str("t.c", &format!("void f(void) {{ {name}(); }}\n"), &options) {
                    Ok(_) => true,
                    Err(e) => {
                        let e = e.to_string();
                        !["undeclared", "is not supported", "is there on x86 only"].iter().any(|none| e.contains(none))
                    }
                };
                assert_eq!(builtin(name, options.target()), said, "{name} on {}", arch.name());
                none += !said as usize;
            }
            assert!(none >= OTHERS.split_ascii_whitespace().count());
        }
    }

    #[test]
    fn a_program_that_asks_has_true_answers() {
        let source = "#if !__has_builtin(__builtin_ctz) || !__has_builtin(__builtin_expect) || __has_builtin(__builtin_x)\n\
             #error builtins\n#endif\n\
             #if !__has_attribute(always_inline) || !__has_attribute(__noinline__) || !__has_attribute(cleanup)\n\
             #error attributes\n#endif\n\
             #if !__has_attribute(transparent_union) || !__has_attribute(naked) || __has_attribute(regparm)\n\
             #error attributes that are not followed\n#endif\n\
             #if __has_feature(modules) || __has_extension(blocks) || !defined __has_builtin\n\
             #error features\n#endif\n\
             int f(unsigned x) { return __builtin_ctz(x); }\n";
        for arch in [Arch::X86_64, Arch::Aarch64, Arch::Riscv64] {
            let mut options = Options::new(arch, Level::O1);
            options.system_include_dirs = Some(vec![]);
            compile_str("t.c", source, &options).unwrap_or_else(|e| panic!("{e}"));
        }
        assert!(attribute("target", Options::new(Arch::X86_64, Level::O0).target()));
        assert!(!attribute("target", Options::new(Arch::Riscv64, Level::O0).target()));
        for (target, has) in [
            ("x86_64-linux", true),
            ("aarch64-linux", true),
            ("x86_64-windows", false),
            ("aarch64-macos", false),
            ("mips64el-linux", false),
        ] {
            assert_eq!(attribute("ifunc", Target::parse(target).unwrap()), has, "{target}");
        }
    }
}
