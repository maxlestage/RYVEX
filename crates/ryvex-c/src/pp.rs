//! The preprocessor: `#include`, macros, conditional inclusion.
//!
//! Files are split into tokens by [`crate::lex`]; the tokens to read are kept
//! on a stack, the next one on top, so that the expansion of a macro is pushed
//! back in front of what follows it and read again. Each token carries the
//! set of macros that produced it (its hide set), which must not expand in it
//! again: the algorithm of Dave Prosser, which the C standard describes.
//!
//! The end of each file is marked by a token of kind [`Kind::Eof`], so that
//! the conditionals of a file must close in it.

use crate::conversions::{Asked, Conversions};
use crate::diag::{Error, Loc, Result, SourceMap};
use crate::lex::{HideSet, Kind, Syntax, Token, source_text, tokenize};
use crate::parse::{MAX_NESTING, TargetPragma, WeakPragma};
use crate::{FpContract, Options, has};
use ryvex_codegen::cpu::{self, Features};
use ryvex_codegen::pic::Model;
use ryvex_codegen::{Abi, Arch, Os, Target};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// The file number of the marker that ends the expansion of a macro argument.
const SENTINEL: u32 = u32::MAX;

/// The headers RYVEX provides itself, found before those of the system.
pub const BUILTIN_HEADERS: &[(&str, &str)] = &[
    ("stddef.h", include_str!("../include/stddef.h")),
    ("stdint.h", include_str!("../include/stdint.h")),
    ("stdbool.h", include_str!("../include/stdbool.h")),
    ("stdarg.h", include_str!("../include/stdarg.h")),
    ("limits.h", include_str!("../include/limits.h")),
    ("float.h", include_str!("../include/float.h")),
    ("stdalign.h", include_str!("../include/stdalign.h")),
    ("stdnoreturn.h", include_str!("../include/stdnoreturn.h")),
    ("iso646.h", include_str!("../include/iso646.h")),
    ("stdatomic.h", include_str!("../include/stdatomic.h")),
    ("stdckdint.h", include_str!("../include/stdckdint.h")),
    ("tgmath.h", include_str!("../include/tgmath.h")),
];

/// The headers of the vectors and of the instructions of x86, for its
/// targets: they declare the types and the macros, the compiler knows the
/// functions ([`crate::simd`]). `<intrin.h>` is for Windows alone.
const X86_HEADERS: &[(&str, &str)] = &[
    ("mmintrin.h", include_str!("../include/x86/mmintrin.h")),
    ("xmmintrin.h", include_str!("../include/x86/xmmintrin.h")),
    ("emmintrin.h", include_str!("../include/x86/emmintrin.h")),
    ("pmmintrin.h", include_str!("../include/x86/pmmintrin.h")),
    ("tmmintrin.h", include_str!("../include/x86/tmmintrin.h")),
    ("smmintrin.h", include_str!("../include/x86/smmintrin.h")),
    ("nmmintrin.h", include_str!("../include/x86/nmmintrin.h")),
    ("wmmintrin.h", include_str!("../include/x86/wmmintrin.h")),
    ("immintrin.h", include_str!("../include/x86/immintrin.h")),
    ("x86intrin.h", include_str!("../include/x86/x86intrin.h")),
    ("x86gprintrin.h", include_str!("../include/x86/x86gprintrin.h")),
    ("mm_malloc.h", include_str!("../include/x86/mm_malloc.h")),
    ("cpuid.h", include_str!("../include/x86/cpuid.h")),
    ("intrin.h", include_str!("../include/x86/intrin.h")),
];

/// The headers of NEON and of the C extensions of Arm for AArch64, as those
/// of x86 above. `<arm64_neon.h>` is for Windows alone.
const AARCH64_HEADERS: &[(&str, &str)] = &[
    ("arm_fp16.h", include_str!("../include/aarch64/arm_fp16.h")),
    ("arm_neon.h", include_str!("../include/aarch64/arm_neon.h")),
    ("arm_acle.h", include_str!("../include/aarch64/arm_acle.h")),
    ("arm64_neon.h", include_str!("../include/aarch64/arm64_neon.h")),
];

/// The headers RYVEX puts in front of those of the system, whatever its C
/// library is: `<complex.h>`, whose imaginary unit and `CMPLX` some
/// libraries give GCC or clang alone.
const FRONT_HEADERS: &[(&str, &str)] = &[("complex.h", include_str!("../include/system/complex.h"))];

/// The headers of the C library of Windows on x86-64 and ARM64, written for RYVEX
/// against `msvcrt.dll`: the functions of C17 the library exports are
/// declared, those it lacks and that C can express are defined in the
/// headers as `static` functions, the others are left out.
const WINDOWS_HEADERS: &[(&str, &str)] = &[
    ("assert.h", include_str!("../include/windows/assert.h")),
    ("complex.h", include_str!("../include/windows/complex.h")),
    ("ctype.h", include_str!("../include/windows/ctype.h")),
    ("errno.h", include_str!("../include/windows/errno.h")),
    ("fenv.h", include_str!("../include/windows/fenv.h")),
    ("inttypes.h", include_str!("../include/windows/inttypes.h")),
    ("locale.h", include_str!("../include/windows/locale.h")),
    ("math.h", include_str!("../include/windows/math.h")),
    ("setjmp.h", include_str!("../include/windows/setjmp.h")),
    ("signal.h", include_str!("../include/windows/signal.h")),
    ("stdio.h", include_str!("../include/windows/stdio.h")),
    ("stdlib.h", include_str!("../include/windows/stdlib.h")),
    ("string.h", include_str!("../include/windows/string.h")),
    ("strings.h", include_str!("../include/windows/strings.h")),
    ("time.h", include_str!("../include/windows/time.h")),
    ("wchar.h", include_str!("../include/windows/wchar.h")),
    ("wctype.h", include_str!("../include/windows/wctype.h")),
];

/// The headers of the C library of macOS, written for RYVEX against
/// libSystem, for x86-64 and Apple Silicon.
const MACOS_HEADERS: &[(&str, &str)] = &[
    ("assert.h", include_str!("../include/macos/assert.h")),
    ("complex.h", include_str!("../include/macos/complex.h")),
    ("ctype.h", include_str!("../include/macos/ctype.h")),
    ("errno.h", include_str!("../include/macos/errno.h")),
    ("fenv.h", include_str!("../include/macos/fenv.h")),
    ("inttypes.h", include_str!("../include/macos/inttypes.h")),
    ("locale.h", include_str!("../include/macos/locale.h")),
    ("math.h", include_str!("../include/macos/math.h")),
    ("setjmp.h", include_str!("../include/macos/setjmp.h")),
    ("signal.h", include_str!("../include/macos/signal.h")),
    ("stdio.h", include_str!("../include/macos/stdio.h")),
    ("stdlib.h", include_str!("../include/macos/stdlib.h")),
    ("string.h", include_str!("../include/macos/string.h")),
    ("strings.h", include_str!("../include/macos/strings.h")),
    ("time.h", include_str!("../include/macos/time.h")),
    ("wchar.h", include_str!("../include/macos/wchar.h")),
    ("wctype.h", include_str!("../include/macos/wctype.h")),
];

/// The headers RYVEX puts in front of those of the base system of FreeBSD:
/// one of them names a type that its others define only for GCC, and
/// `<math.h>` has comparisons that read their operands once only for it.
const FREEBSD_HEADERS: &[(&str, &str)] = &[
    ("math.h", include_str!("../include/freebsd/math.h")),
    ("xlocale/_ctype.h", include_str!("../include/freebsd/xlocale/_ctype.h")),
];

/// The headers of the C library RYVEX has for a system, by name: those of
/// C17 for Windows (`msvcrt.dll`) and macOS (libSystem). None for Linux,
/// whose headers are read where the system has them, and for FreeBSD one
/// in front of those of its base system ([`FREEBSD_HEADERS`]).
pub fn libc_headers(os: Os) -> &'static [(&'static str, &'static str)] {
    match os {
        Os::Linux => &[],
        Os::Freebsd(_) => FREEBSD_HEADERS,
        Os::Macos => MACOS_HEADERS,
        Os::Windows => WINDOWS_HEADERS,
    }
}

/// Every header RYVEX has for a system, by name: [`BUILTIN_HEADERS`], then
/// those of its C library ([`libc_headers`]). Their texts written to files
/// of these names in one directory are headers another compiler can read.
pub fn builtin_headers(os: Os) -> impl Iterator<Item = (&'static str, &'static str)> {
    BUILTIN_HEADERS.iter().chain(libc_headers(os)).copied()
}

/// Headers that replace those of the C library which depend on the
/// architecture, when the headers of the host stand in for the target's.
const COMPAT_HEADERS: &[(&str, &str)] = &[
    ("bits/endianness.h", include_str!("../include/compat/endianness.h")),
    ("bits/wordsize.h", include_str!("../include/compat/wordsize.h")),
    ("gnu/stubs.h", include_str!("../include/compat/stubs.h")),
];

/// The headers RYVEX puts in front of those of the GNU C library, for
/// what they only give GCC and clang: the checks of `_FORTIFY_SOURCE`
/// (see `include/glibc/cdefs.h`), the macros of `<math.h>` that tell the
/// class of a float, `register_t`, `strdupa`. With `__GNUC__`
/// ([`Options::gnuc_version`]) of an old GCC too, which they know as too old
/// for a part of these, where they know clang by its own name.
const GLIBC_HEADERS: &[(&str, &str)] = &[
    ("sys/cdefs.h", include_str!("../include/glibc/cdefs.h")),
    ("math.h", include_str!("../include/glibc/math.h")),
    ("sys/types.h", include_str!("../include/glibc/types.h")),
    ("string.h", include_str!("../include/glibc/string.h")),
    ("strings.h", include_str!("../include/glibc/strings.h")),
    ("sys/select.h", include_str!("../include/glibc/select.h")),
    ("fcntl.h", include_str!("../include/glibc/fcntl.h")),
    ("mqueue.h", include_str!("../include/glibc/mqueue.h")),
];

#[derive(Clone)]
enum Macro {
    Object(Rc<Vec<Token>>),
    Function(Rc<FuncMacro>),
    File,
    Line,
    Counter,
    IncludeLevel,
    /// The last part of the name of the file.
    FileName,
    /// The name of the main file.
    BaseFile,
    /// `__has_include` and `__has_include_next`.
    HasInclude(bool),
    /// `__has_attribute` ([`has::attribute`]).
    HasAttribute,
    /// `__has_builtin` ([`has::builtin`]).
    HasBuiltin,
    /// `__has_feature`, `__has_extension`...: always 0.
    HasNothing,
    /// `__has_c_attribute`: the attributes of C23 RYVEX reads
    /// ([`c_attribute`]).
    HasCAttribute,
    /// `__has_embed`: whether `#embed` would find the resource, and give
    /// something (C23).
    HasEmbed,
}

struct FuncMacro {
    params: Vec<Rc<str>>,
    /// The last parameter takes the remaining arguments.
    variadic: bool,
    body: Vec<Token>,
}

/// Where `#include <...>` looks.
#[derive(Clone, Debug, PartialEq)]
enum SearchDir {
    Path(PathBuf),
    Builtin,
    /// The [`X86_HEADERS`], or the [`AARCH64_HEADERS`], those of Windows
    /// too.
    Processor {
        x86: bool,
        windows: bool,
    },
    /// The [`COMPAT_HEADERS`].
    Compat,
    /// The headers of the C library RYVEX has for the system
    /// ([`libc_headers`]).
    Libc,
    /// The [`GLIBC_HEADERS`].
    Glibc,
    /// The [`FRONT_HEADERS`].
    Front,
}

/// A file being read.
struct OpenFile {
    file: u32,
    /// The conditionals open when it started.
    conds: usize,
    /// The index of the search directory it was found in, for
    /// `#include_next`.
    dir: Option<usize>,
}

struct Cond {
    loc: Loc,
    /// A branch was taken already.
    taken: bool,
    /// `#else` was seen.
    in_else: bool,
}

/// A file read and split into tokens once, kept for later inclusions.
struct Cached {
    file: u32,
    tokens: Rc<Vec<Token>>,
    /// The macro that guards the whole file (`#ifndef X #define X ... #endif`).
    guard: Option<Rc<str>>,
}

pub struct Preprocessor {
    pub map: SourceMap,
    /// What the unit is compiled for.
    target: Target,
    /// How the lexer reads the files ([`Options::syntax`]).
    syntax: Syntax,
    macros: HashMap<Rc<str>, Macro>,
    names: HashMap<Rc<str>, u32>,
    input: Vec<Token>,
    /// How many arguments of macros it is in ([`MAX_MACROS`]).
    nesting: u32,
    conds: Vec<Cond>,
    files: Vec<OpenFile>,
    /// The main file of the unit.
    main: u32,
    once: HashSet<PathBuf>,
    cache: HashMap<PathBuf, Cached>,
    search: Vec<SearchDir>,
    /// The first directory of `search` that is of the system.
    first_system: usize,
    /// Where `#include "..."` looks after the directory of the file that
    /// includes, before [`Preprocessor::search`] (`-iquote`).
    quote: Vec<PathBuf>,
    /// The headers of [`SearchDir::Libc`].
    libc: &'static [(&'static str, &'static str)],
    /// Where the headers that depend on the architecture are, when those
    /// searched are the host's, standing in for a target that has none.
    foreign: Option<PathBuf>,
    /// The first of them that was read.
    pub foreign_header: Option<PathBuf>,
    /// Why the system has no headers here (Android without its NDK): what
    /// a header not found is told.
    missing_system: Option<String>,
    counter: u64,
    /// A constant of one character is not negative in `#if`: where `char`
    /// is unsigned, as in the expressions of the language.
    chars_unsigned: bool,
    /// The packing `#pragma pack` set (0 for none), and those `push` saved.
    pack: u64,
    /// With the name a `push` gave it.
    pack_stack: Vec<(Option<Rc<str>>, u64)>,
    /// What `#pragma GCC visibility push` says, those inside others after
    /// them: whether the symbols are hidden.
    visibility_stack: Vec<bool>,
    /// Where that changes: the index of the first token given to the parser
    /// after the pragma, what is in force from there (`None` outside of
    /// all), and the text of the pragma.
    pub visibilities: Vec<(usize, Option<bool>, String)>,
    /// The definitions `#pragma push_macro` keeps, the last one at the end.
    pushed_macros: HashMap<Rc<str>, Vec<Option<Macro>>>,
    /// The number of tokens given to the parser so far.
    emitted: usize,
    /// Where `#pragma pack` changes the packing: the index of the first
    /// token given to the parser after the pragma, and the new packing.
    pub packs: Vec<(usize, u64)>,
    /// Where `#pragma STDC FP_CONTRACT` (or `#pragma clang fp contract`)
    /// is: the index of the first token given to the parser after it, what
    /// it says (`None` for `DEFAULT`) and the place of the pragma.
    pub contracts: Vec<(usize, Option<FpContract>, Loc)>,
    /// Where `#pragma STDC FENV_ACCESS` is: the index of the first token
    /// given to the parser after it, whether it says `ON` (`OFF` and
    /// `DEFAULT` say the same) and the place of the pragma.
    pub fenv: Vec<(usize, bool, Loc)>,
    /// The symbols `#pragma weak` names, wherever it is: it says it of every
    /// declaration of the name.
    pub weaks: Vec<WeakPragma>,
    /// The pragmas that say which extensions of the processor the functions
    /// after them may use.
    pub targets: Vec<TargetPragma>,
    /// `#pragma GCC diagnostic` (or `clang diagnostic`) about what
    /// [`crate::conversions`] says.
    pub diagnostics: DiagnosticPragmas,
    /// What `#pragma GCC push_options` saved, and `#pragma clang attribute
    /// push`.
    saved_targets: [Vec<Features>; 2],
    /// What the target is, for those extensions.
    machine: Target,
    /// The unit is read as C23: `true` and `false` are 1 and 0 in `#if`.
    c23: bool,
}

/// The directories of the C library's headers for a Linux target: those of
/// the target under the root `$RYVEX_CROSS_ROOT` names, where the linker
/// finds its libraries, if it has them all, else those of a cross toolchain
/// if one is installed, else those of the host.
pub fn system_include_dirs(target: Target) -> Vec<PathBuf> {
    system_dirs(target).0
}

/// The system directories, and whether they are those of the host standing
/// in for a target that has none.
fn system_dirs(target: Target) -> (Vec<PathBuf>, bool) {
    let arch = target.arch;
    let triple = multiarch_name(arch);
    // The GNU C library of big-endian PowerPC64 has the headers of ELFv1
    // only: a program of ELFv2 does not compile with them.
    let ours = Arch::host() != Some(arch) && (arch != Arch::Ppc64 || target.abi == Abi::Elfv1);
    // The headers of the kernel are a package of their own, which a root
    // made for its libraries may lack: those of the C library read them.
    let whole = |d: &Path| d.join("linux/limits.h").is_file();
    let root = std::env::var_os("RYVEX_CROSS_ROOT").filter(|r| !r.is_empty() && ours);
    if let Some(root) = root {
        let usr = PathBuf::from(root).join("usr");
        let multiarch = usr.join("include").join(triple);
        if multiarch.join("bits").is_dir() && whole(&usr.join("include")) {
            return (vec![multiarch, usr.join("include")], false);
        }
        // Debian's cross packages of i686 have the name of its toolchain.
        let names = [triple, if arch == Arch::I686 { "i686-linux-gnu" } else { triple }];
        if let Some(cross) = names.iter().map(|t| usr.join(t).join("include")).find(|d| whole(d)) {
            return (vec![cross], false);
        }
    }
    let mut dirs = vec![PathBuf::from("/usr/local/include")];
    let cross = PathBuf::from(format!("/usr/{triple}/include"));
    let multiarch = PathBuf::from(format!("/usr/include/{triple}"));
    if multiarch.is_dir() {
        dirs.push(multiarch);
    } else if cross.is_dir() {
        dirs.push(cross);
    } else if let Some(host) = Arch::host().filter(|&h| h != arch) {
        // No headers for the target: those of the host stand in for the
        // parts of the C library that depend on the architecture.
        return (system_dirs(Target::new(host, target.os)).0, true);
    }
    dirs.push(PathBuf::from("/usr/include"));
    (dirs, false)
}

/// The name Debian gives the files of an architecture under `/usr/lib` and
/// `/usr/include`.
fn multiarch_name(arch: Arch) -> &'static str {
    match arch {
        Arch::X86_64 => "x86_64-linux-gnu",
        Arch::Aarch64 => "aarch64-linux-gnu",
        Arch::Riscv64 => "riscv64-linux-gnu",
        Arch::Loongarch64 => "loongarch64-linux-gnu",
        Arch::Ppc64le => "powerpc64le-linux-gnu",
        Arch::Mips64el => "mips64el-linux-gnuabi64",
        Arch::Mips64 => "mips64-linux-gnuabi64",
        Arch::S390x => "s390x-linux-gnu",
        Arch::Ppc64 => "powerpc64-linux-gnu",
        Arch::Sparc64 => "sparc64-linux-gnu",
        Arch::I686 => "i386-linux-gnu",
        Arch::Riscv32 => "riscv32-linux-gnu",
        // The soft-float convention (`ryvex_codegen::arm`): Debian's armel.
        Arch::Armv7 if !ryvex_codegen::arm::current().hard_float => "arm-linux-gnueabi",
        Arch::Armv7 => "arm-linux-gnueabihf",
        Arch::Wasm32 => "wasm32",
    }
}

/// The macros of a `long double` that is the binary128 of IEEE 754, with
/// the values clang gives.
const QUAD_MACROS: [(&str, &str); 13] = [
    ("__SIZEOF_LONG_DOUBLE__", "16"),
    ("__LDBL_MANT_DIG__", "113"),
    ("__LDBL_DIG__", "33"),
    ("__LDBL_DECIMAL_DIG__", "36"),
    ("__LDBL_MIN_EXP__", "(-16381)"),
    ("__LDBL_MAX_EXP__", "16384"),
    ("__LDBL_MIN_10_EXP__", "(-4931)"),
    ("__LDBL_MAX_10_EXP__", "4932"),
    ("__LDBL_MAX__", "1.18973149535723176508575932662800702e+4932L"),
    ("__LDBL_MIN__", "3.36210314311209350626267781732175260e-4932L"),
    ("__LDBL_EPSILON__", "1.92592994438723585305597794258492732e-34L"),
    ("__LDBL_DENORM_MIN__", "6.47517511943802511092443895822764655e-4966L"),
    ("__DECIMAL_DIG__", "36"),
];

/// The macros of `_Float16`, where the target has it, with the values clang
/// gives.
const HALF_MACROS: [(&str, &str); 15] = [
    ("__FLT16_MANT_DIG__", "11"),
    ("__FLT16_DIG__", "3"),
    ("__FLT16_DECIMAL_DIG__", "5"),
    ("__FLT16_MIN_EXP__", "(-13)"),
    ("__FLT16_MAX_EXP__", "16"),
    ("__FLT16_MIN_10_EXP__", "(-4)"),
    ("__FLT16_MAX_10_EXP__", "4"),
    ("__FLT16_MAX__", "6.5504e+4F16"),
    ("__FLT16_NORM_MAX__", "6.5504e+4F16"),
    ("__FLT16_MIN__", "6.103515625e-5F16"),
    ("__FLT16_EPSILON__", "9.765625e-4F16"),
    ("__FLT16_DENORM_MIN__", "5.9604644775390625e-8F16"),
    ("__FLT16_HAS_DENORM__", "1"),
    ("__FLT16_HAS_INFINITY__", "1"),
    ("__FLT16_HAS_QUIET_NAN__", "1"),
];

/// The macros of the position of the code, as clang has them: Android loads
/// no other executables than those of position, and all the code of Windows
/// and macOS is of position.
fn position_macros(target: Target, model: Model) -> &'static str {
    match model {
        Model::Static if matches!(target.os, Os::Windows | Os::Macos) => "#define __pic__ 2\n#define __PIC__ 2\n",
        Model::Static if !target.is_android() => "",
        Model::Pic => "#define __pic__ 2\n#define __PIC__ 2\n",
        _ => "#define __pic__ 2\n#define __PIC__ 2\n#define __pie__ 2\n#define __PIE__ 2\n",
    }
}

/// The macros of the instructions of 16 bits of RISC-V, where the code has
/// them ([`ryvex_codegen::cpu::compressed`]).
fn compressed_macros(s: &mut String, rv32: bool) {
    if ryvex_codegen::cpu::compressed() {
        s.push_str("#define __riscv_compressed 1\n#define __riscv_c 2000000\n");
        s.push_str("#define __riscv_zca 1000000\n#define __riscv_zcd 1000000\n");
        if rv32 {
            s.push_str("#define __riscv_zcf 1000000\n");
        }
    }
}

/// What `-fshort-wchar` says otherwise of `wchar_t`.
const SHORT_WCHAR: [(&str, &str); 6] = [
    ("__SIZEOF_WCHAR_T__", "2"),
    ("__WCHAR_TYPE__", "unsigned short"),
    ("__WCHAR_MAX__", "65535"),
    ("__WCHAR_MIN__", "0"),
    ("__WCHAR_WIDTH__", "16"),
    ("__WCHAR_UNSIGNED__", "1"),
];

/// The macros defined before any file, for a target, and on x86-64 and
/// i686 for the processor of the thread ([`ryvex_codegen::cpu`]).
pub fn predefined(target: Target) -> String {
    let (arch, os) = (target.arch, target.os);
    // The Microsoft compiler only defines `__STDC__` when it refuses its
    // own extensions, and the headers of Windows then leave much out.
    let mut s = String::from(if os == Os::Windows { "" } else { "#define __STDC__ 1\n" });
    s.push_str(
        "#define __STDC_HOSTED__ 1
#define __STDC_UTF_16__ 1
#define __STDC_UTF_32__ 1
#define __STDC_NO_THREADS__ 1
#define __RYVEX__ 1
#define __ryvex_c__ 1
#define __CHAR_BIT__ 8
#define __SIZEOF_SHORT__ 2
#define __SIZEOF_INT__ 4
#define __SIZEOF_LONG_LONG__ 8
#define __SIZEOF_POINTER__ 8
#define __SIZEOF_FLOAT__ 4
#define __SIZEOF_DOUBLE__ 8
#define __SIZEOF_LONG_DOUBLE__ 8
#define __SIZEOF_SIZE_T__ 8
#define __SIZEOF_PTRDIFF_T__ 8
#define __SCHAR_MAX__ 0x7f
#define __SHRT_MAX__ 0x7fff
#define __INT_MAX__ 0x7fffffff
#define __LONG_LONG_MAX__ 0x7fffffffffffffffLL
#define __CHAR16_TYPE__ short unsigned int
#define __CHAR32_TYPE__ unsigned int
#define __INT8_TYPE__ signed char
#define __INT16_TYPE__ short int
#define __INT32_TYPE__ int
#define __UINT8_TYPE__ unsigned char
#define __UINT16_TYPE__ short unsigned int
#define __UINT32_TYPE__ unsigned int
#define __INT8_MAX__ 0x7f
#define __INT16_MAX__ 0x7fff
#define __INT32_MAX__ 0x7fffffff
#define __UINT8_MAX__ 0xff
#define __UINT16_MAX__ 0xffff
#define __UINT32_MAX__ 0xffffffffU
#define __INT8_C(c) c
#define __INT16_C(c) c
#define __INT32_C(c) c
#define __UINT8_C(c) c
#define __UINT16_C(c) c
#define __UINT32_C(c) c##U
#define __INT_LEAST8_TYPE__ signed char
#define __INT_LEAST16_TYPE__ short int
#define __INT_LEAST32_TYPE__ int
#define __INT_LEAST64_TYPE__ __INT64_TYPE__
#define __UINT_LEAST8_TYPE__ unsigned char
#define __UINT_LEAST16_TYPE__ short unsigned int
#define __UINT_LEAST32_TYPE__ unsigned int
#define __UINT_LEAST64_TYPE__ __UINT64_TYPE__
#define __INT_LEAST8_MAX__ 0x7f
#define __INT_LEAST16_MAX__ 0x7fff
#define __INT_LEAST32_MAX__ 0x7fffffff
#define __INT_LEAST64_MAX__ __INT64_MAX__
#define __UINT_LEAST8_MAX__ 0xff
#define __UINT_LEAST16_MAX__ 0xffff
#define __UINT_LEAST32_MAX__ 0xffffffffU
#define __UINT_LEAST64_MAX__ __UINT64_MAX__
#define __INT_FAST8_TYPE__ signed char
#define __UINT_FAST8_TYPE__ unsigned char
#define __UINT_FAST64_TYPE__ __UINT64_TYPE__
#define __INT_FAST8_MAX__ 0x7f
#define __UINT_FAST8_MAX__ 0xff
#define __INT_FAST64_MAX__ __INT64_MAX__
#define __UINT_FAST64_MAX__ __UINT64_MAX__
#define __SIG_ATOMIC_TYPE__ int
#define __SIG_ATOMIC_MAX__ 0x7fffffff
#define __SIG_ATOMIC_MIN__ (-__SIG_ATOMIC_MAX__ - 1)
#define __BOOL_WIDTH__ 1
#define __SCHAR_WIDTH__ 8
#define __SHRT_WIDTH__ 16
#define __INT_WIDTH__ 32
#define __LONG_LONG_WIDTH__ 64
#define __LLONG_WIDTH__ 64
#define __POINTER_WIDTH__ 64
#define __SIZE_WIDTH__ 64
#define __PTRDIFF_WIDTH__ 64
#define __INTPTR_WIDTH__ 64
#define __UINTPTR_WIDTH__ 64
#define __INTMAX_WIDTH__ 64
#define __UINTMAX_WIDTH__ 64
#define __SIG_ATOMIC_WIDTH__ 32
#define __INT_LEAST8_WIDTH__ 8
#define __INT_LEAST16_WIDTH__ 16
#define __INT_LEAST32_WIDTH__ 32
#define __INT_LEAST64_WIDTH__ 64
#define __INT_FAST8_WIDTH__ 8
#define __INT_FAST64_WIDTH__ 64
#define __FLT_RADIX__ 2
#define __FLT_MANT_DIG__ 24
#define __FLT_DIG__ 6
#define __FLT_DECIMAL_DIG__ 9
#define __FLT_MIN_EXP__ (-125)
#define __FLT_MAX_EXP__ 128
#define __FLT_MIN_10_EXP__ (-37)
#define __FLT_MAX_10_EXP__ 38
#define __FLT_MAX__ 3.40282347e+38F
#define __FLT_MIN__ 1.17549435e-38F
#define __FLT_EPSILON__ 1.19209290e-7F
#define __FLT_DENORM_MIN__ 1.40129846e-45F
#define __FLT_HAS_DENORM__ 1
#define __FLT_HAS_INFINITY__ 1
#define __FLT_HAS_QUIET_NAN__ 1
#define __DBL_MANT_DIG__ 53
#define __DBL_DIG__ 15
#define __DBL_DECIMAL_DIG__ 17
#define __DBL_MIN_EXP__ (-1021)
#define __DBL_MAX_EXP__ 1024
#define __DBL_MIN_10_EXP__ (-307)
#define __DBL_MAX_10_EXP__ 308
#define __DBL_MAX__ 1.7976931348623157e+308
#define __DBL_MIN__ 2.2250738585072014e-308
#define __DBL_EPSILON__ 2.2204460492503131e-16
#define __DBL_DENORM_MIN__ 4.9406564584124654e-324
#define __DBL_HAS_DENORM__ 1
#define __DBL_HAS_INFINITY__ 1
#define __DBL_HAS_QUIET_NAN__ 1
#define __LDBL_MANT_DIG__ 53
#define __LDBL_DIG__ 15
#define __LDBL_DECIMAL_DIG__ 17
#define __LDBL_MIN_EXP__ (-1021)
#define __LDBL_MAX_EXP__ 1024
#define __LDBL_MIN_10_EXP__ (-307)
#define __LDBL_MAX_10_EXP__ 308
#define __LDBL_MAX__ 1.7976931348623157e+308L
#define __LDBL_MIN__ 2.2250738585072014e-308L
#define __LDBL_EPSILON__ 2.2204460492503131e-16L
#define __LDBL_DENORM_MIN__ 4.9406564584124654e-324L
#define __LDBL_HAS_DENORM__ 1
#define __LDBL_HAS_INFINITY__ 1
#define __LDBL_HAS_QUIET_NAN__ 1
#define __DECIMAL_DIG__ 17
#define __ORDER_LITTLE_ENDIAN__ 1234
#define __ORDER_BIG_ENDIAN__ 4321
#define __ORDER_PDP_ENDIAN__ 3412
#define __BYTE_ORDER__ __ORDER_LITTLE_ENDIAN__
#define __FLOAT_WORD_ORDER__ __ORDER_LITTLE_ENDIAN__
#define __FLT_EVAL_METHOD__ 0
#define __REGISTER_PREFIX__
#define __STDC_EMBED_NOT_FOUND__ 0
#define __STDC_EMBED_FOUND__ 1
#define __STDC_EMBED_EMPTY__ 2
#define __DATE__ \"Jan  1 2000\"
#define __TIME__ \"00:00:00\"
#define __TIMESTAMP__ \"Sat Jan  1 00:00:00 2000\"
",
    );
    // The atomic operations: the orders of the builtins, and up to which
    // size the target has them, as GCC and clang say it (1 for a type
    // whose operations are not single instructions, which RYVEX refuses).
    let widest = ryvex_codegen::threads::atomic_bytes(target);
    if widest == 0 {
        s.push_str("#define __STDC_NO_ATOMICS__ 1\n");
    }
    for (order, value) in
        [("RELAXED", 0), ("CONSUME", 1), ("ACQUIRE", 2), ("RELEASE", 3), ("ACQ_REL", 4), ("SEQ_CST", 5)]
    {
        s.push_str(&format!("#define __ATOMIC_{order} {value}\n"));
    }
    s.push_str("#define __GCC_ATOMIC_TEST_AND_SET_TRUEVAL 1\n");
    for size in [1, 2, 4, 8].into_iter().filter(|&n| n <= widest) {
        s.push_str(&format!("#define __GCC_HAVE_SYNC_COMPARE_AND_SWAP_{size} 1\n"));
    }
    for name in ["BOOL", "CHAR", "CHAR16_T", "CHAR32_T", "WCHAR_T", "SHORT", "INT", "LONG", "LLONG", "POINTER"] {
        // Only `long long`, and where they have 64 bits `long` and the
        // pointers, are wider than 4 bytes.
        let free = if widest >= if name == "LLONG" { 8 } else { 4 } { 2 } else { 1 };
        for prefix in ["GCC", "CLANG"] {
            s.push_str(&format!("#define __{prefix}_ATOMIC_{name}_LOCK_FREE {free}\n"));
        }
    }
    // The system: what names it, and how it names symbols. Android is a
    // Linux without the GNU C library, as clang has it: `__ANDROID__`, the
    // API level of the triple when it says one (bionic's headers then
    // declare only what that level has). `__BIONIC__` is
    // defined by the headers of bionic. Those headers are written for clang:
    // its words of nullability, which say nothing to RYVEX, are read as
    // nothing.
    if target.is_android() {
        s.push_str(
            "#define __ELF__ 1
#define __linux__ 1
#define __linux 1
#define __unix__ 1
#define __unix 1
#define __ANDROID__ 1
#define __USER_LABEL_PREFIX__
#define _Nonnull
#define _Nullable
#define _Null_unspecified
#define _Nullable_result
",
        );
        if let Some(api) = target.android_api() {
            s.push_str(&format!(
                "#define __ANDROID_MIN_SDK_VERSION__ {api}\n#define __ANDROID_API__ __ANDROID_MIN_SDK_VERSION__\n"
            ));
        }
    }
    // FreeBSD, as clang has it: the major version of the release (8 when
    // the triple names none), no Linux, and the `printf` of its kernel
    // known to the attribute `format`. Its headers define `<stdint.h>`.
    if let Os::Freebsd(_) = os {
        let version = ryvex_codegen::freebsd::version(target);
        s.push_str(&format!(
            "#define __ELF__ 1
#define __unix__ 1
#define __unix 1
#define __FreeBSD__ {version}
#define __FreeBSD_cc_version {}
#define __KPRINTF_ATTRIBUTE__ 1
#define __STDC_MB_MIGHT_NEQ_WC__ 1
#define __NO_MATH_ERRNO__ 1
#define __USER_LABEL_PREFIX__
",
            u32::from(version) * 100_000 + 1
        ));
    }
    s.push_str(match os {
        Os::Linux if target.is_android() => "",
        Os::Freebsd(_) => "",
        // The GNU C library renames functions with labels of asm through
        // `__REDIRECT`, which it defines for GCC and clang only: some of its
        // headers use it with no other way (`<glob.h>` with
        // `_FILE_OFFSET_BITS=64`), the others then do as for GCC.
        Os::Linux => {
            "#define __ELF__ 1
#define __linux__ 1
#define __linux 1
#define __gnu_linux__ 1
#define __unix__ 1
#define __unix 1
#define __USER_LABEL_PREFIX__
#define __REDIRECT(name, proto, alias) name proto __asm__(__ASMNAME(#alias))
#define __REDIRECT_NTH(name, proto, alias) name proto __asm__(__ASMNAME(#alias)) __THROW
#define __REDIRECT_NTHNL(name, proto, alias) name proto __asm__(__ASMNAME(#alias)) __THROWNL
#define __ASMNAME(cname) __ASMNAME2(__USER_LABEL_PREFIX__, cname)
#define __ASMNAME2(prefix, cname) __STRING(prefix) cname
"
        }
        Os::Macos => {
            "#define __APPLE__ 1
#define __MACH__ 1
#define __DYNAMIC__ 1
#define __LITTLE_ENDIAN__ 1
#define __ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__ 110000
#define __USER_LABEL_PREFIX__ _
"
        }
        // The words of the Microsoft compiler the headers and programs of
        // Windows use: the calling conventions are one on x86-64, the sized
        // integers are those of C, and `__declspec` is read as an attribute.
        // `_MSC_VER` is not defined: its headers would then use what only
        // that compiler has.
        Os::Windows => {
            "#define _WIN32 1
#define _WIN64 1
#define _INTEGRAL_MAX_BITS 64
#define __LITTLE_ENDIAN__ 1
#define __USER_LABEL_PREFIX__
#define __cdecl
#define __stdcall
#define __fastcall
#define _cdecl
#define _stdcall
#define __int8 char
#define __int16 short
#define __int32 int
#define __int64 long long
#define __declspec(a) __attribute__((a))
#define __forceinline inline
#define __w64
#define __ptr64
#define __unaligned
"
        }
    });
    // The data model: LP64, with the 64-bit types of each system, LLP64, or
    // ILP32 for the 32-bit Linux targets, whose fast types are those of the
    // GNU C library there.
    let ilp32 = matches!(arch, Arch::I686 | Arch::Riscv32 | Arch::Armv7);
    // `long double` is the binary128 of IEEE 754, or the extended type of
    // x87, where the C convention has it and RYVEX follows it, with the
    // values clang gives.
    let x87 = [
        ("__SIZEOF_LONG_DOUBLE__", if arch == Arch::I686 { "12" } else { "16" }),
        ("__LDBL_MANT_DIG__", "64"),
        ("__LDBL_DIG__", "18"),
        ("__LDBL_DECIMAL_DIG__", "21"),
        ("__LDBL_MIN_EXP__", "(-16381)"),
        ("__LDBL_MAX_EXP__", "16384"),
        ("__LDBL_MIN_10_EXP__", "(-4931)"),
        ("__LDBL_MAX_10_EXP__", "4932"),
        ("__LDBL_MAX__", "1.18973149535723176502126385303097021e+4932L"),
        ("__LDBL_MIN__", "3.36210314311209350626267781732175260e-4932L"),
        ("__LDBL_EPSILON__", "1.08420217248550443400745280086994171e-19L"),
        ("__LDBL_DENORM_MIN__", "3.64519953188247460252840593361941982e-4951L"),
        ("__DECIMAL_DIG__", "21"),
    ];
    let wide = if crate::abi::x87_long_double(target) {
        Some(&x87[..])
    } else if crate::abi::binary128_long_double(target) {
        Some(&QUAD_MACROS[..])
    } else {
        None
    };
    if let Some(quad) = wide {
        let mut out = String::new();
        for line in s.lines() {
            let name = line.strip_prefix("#define ").and_then(|l| l.split(' ').next());
            match quad.iter().find(|(n, _)| Some(*n) == name) {
                Some((n, v)) => out += &format!("#define {n} {v}\n"),
                None => out += &format!("{line}\n"),
            }
        }
        s = out;
    }
    // `__int128` is there on the 64-bit targets, and `_BitInt` as wide.
    if !ilp32 {
        s.push_str("#define __SIZEOF_INT128__ 16\n");
    }
    s.push_str("#define __builtin_FILE() __FILE__\n#define __builtin_LINE() __LINE__\n");
    if crate::abi::has_float128_word(target) {
        s.push_str("#define __FLOAT128__ 1\n#define __SIZEOF_FLOAT128__ 16\n");
    }
    if crate::types::has_half(arch) {
        for (name, value) in HALF_MACROS {
            s.push_str(&format!("#define {name} {value}\n"));
        }
    }
    let widest = if ilp32 { crate::types::BITINT_MAXWIDTH_ILP32 } else { crate::types::BITINT_MAXWIDTH };
    s.push_str(&format!("#define __BITINT_MAXWIDTH__ {widest}\n"));
    if ilp32 {
        for (from, to) in [
            ("__SIZEOF_POINTER__ 8", "__SIZEOF_POINTER__ 4"),
            ("__SIZEOF_SIZE_T__ 8", "__SIZEOF_SIZE_T__ 4"),
            ("__SIZEOF_PTRDIFF_T__ 8", "__SIZEOF_PTRDIFF_T__ 4"),
            ("__POINTER_WIDTH__ 64", "__POINTER_WIDTH__ 32"),
            ("__SIZE_WIDTH__ 64", "__SIZE_WIDTH__ 32"),
            ("__PTRDIFF_WIDTH__ 64", "__PTRDIFF_WIDTH__ 32"),
            ("__INTPTR_WIDTH__ 64", "__INTPTR_WIDTH__ 32"),
            ("__UINTPTR_WIDTH__ 64", "__UINTPTR_WIDTH__ 32"),
        ] {
            s = s.replace(&format!("#define {from}\n"), &format!("#define {to}\n"));
        }
        s.push_str(
            "#define _ILP32 1
#define __ILP32__ 1
#define __SIZEOF_LONG__ 4
#define __LONG_MAX__ 0x7fffffffL
#define __SIZE_MAX__ 0xffffffffU
#define __PTRDIFF_MAX__ 0x7fffffff
#define __INTMAX_MAX__ 0x7fffffffffffffffLL
#define __UINTMAX_MAX__ 0xffffffffffffffffULL
#define __INTPTR_MAX__ 0x7fffffff
#define __UINTPTR_MAX__ 0xffffffffU
#define __SIZE_TYPE__ unsigned int
#define __PTRDIFF_TYPE__ int
#define __INTMAX_TYPE__ long long int
#define __UINTMAX_TYPE__ long long unsigned int
#define __INTPTR_TYPE__ int
#define __UINTPTR_TYPE__ unsigned int
#define __INTMAX_C(c) c##LL
#define __UINTMAX_C(c) c##ULL
#define __LONG_WIDTH__ 32
#define __INT64_TYPE__ long long int
#define __UINT64_TYPE__ long long unsigned int
#define __INT_FAST16_TYPE__ int
#define __INT_FAST32_TYPE__ int
#define __INT_FAST64_TYPE__ long long int
#define __UINT_FAST16_TYPE__ unsigned int
#define __UINT_FAST32_TYPE__ unsigned int
#define __INT_FAST16_MAX__ 0x7fffffff
#define __INT_FAST32_MAX__ 0x7fffffff
#define __UINT_FAST16_MAX__ 0xffffffffU
#define __UINT_FAST32_MAX__ 0xffffffffU
#define __INT_FAST16_WIDTH__ 32
#define __INT_FAST32_WIDTH__ 32
#define __INT64_MAX__ 0x7fffffffffffffffLL
#define __UINT64_MAX__ 0xffffffffffffffffULL
#define __INT64_C(c) c##LL
#define __UINT64_C(c) c##ULL
",
        );
    }
    s.push_str(match os {
        _ if ilp32 => "",
        Os::Windows => {
            "#define __SIZEOF_LONG__ 4
#define __LONG_MAX__ 0x7fffffffL
#define __SIZE_MAX__ 0xffffffffffffffffULL
#define __PTRDIFF_MAX__ 0x7fffffffffffffffLL
#define __INTMAX_MAX__ 0x7fffffffffffffffLL
#define __UINTMAX_MAX__ 0xffffffffffffffffULL
#define __INTPTR_MAX__ 0x7fffffffffffffffLL
#define __UINTPTR_MAX__ 0xffffffffffffffffULL
#define __SIZE_TYPE__ long long unsigned int
#define __PTRDIFF_TYPE__ long long int
#define __INTMAX_TYPE__ long long int
#define __UINTMAX_TYPE__ long long unsigned int
#define __INT64_TYPE__ long long int
#define __UINT64_TYPE__ long long unsigned int
#define __INTPTR_TYPE__ long long int
#define __UINTPTR_TYPE__ long long unsigned int
#define __INT_FAST16_TYPE__ int
#define __INT_FAST32_TYPE__ int
#define __INT_FAST64_TYPE__ long long int
#define __UINT_FAST16_TYPE__ unsigned int
#define __UINT_FAST32_TYPE__ unsigned int
#define __INT_FAST16_MAX__ 0x7fffffff
#define __INT_FAST32_MAX__ 0x7fffffff
#define __UINT_FAST16_MAX__ 0xffffffffU
#define __UINT_FAST32_MAX__ 0xffffffffU
#define __INT_FAST16_WIDTH__ 32
#define __INT_FAST32_WIDTH__ 32
#define __INT64_MAX__ 0x7fffffffffffffffLL
#define __UINT64_MAX__ 0xffffffffffffffffULL
#define __INT64_C(c) c##LL
#define __UINT64_C(c) c##ULL
#define __INTMAX_C(c) c##LL
#define __UINTMAX_C(c) c##ULL
#define __LONG_WIDTH__ 32
"
        }
        Os::Linux | Os::Macos | Os::Freebsd(_) => {
            "#define __LP64__ 1
#define _LP64 1
#define __SIZEOF_LONG__ 8
#define __LONG_MAX__ 0x7fffffffffffffffL
#define __SIZE_MAX__ 0xffffffffffffffffUL
#define __PTRDIFF_MAX__ 0x7fffffffffffffffL
#define __INTMAX_MAX__ 0x7fffffffffffffffL
#define __UINTMAX_MAX__ 0xffffffffffffffffUL
#define __INTPTR_MAX__ 0x7fffffffffffffffL
#define __UINTPTR_MAX__ 0xffffffffffffffffUL
#define __SIZE_TYPE__ long unsigned int
#define __PTRDIFF_TYPE__ long int
#define __INTMAX_TYPE__ long int
#define __UINTMAX_TYPE__ long unsigned int
#define __INTPTR_TYPE__ long int
#define __UINTPTR_TYPE__ long unsigned int
#define __INTMAX_C(c) c##L
#define __UINTMAX_C(c) c##UL
#define __LONG_WIDTH__ 64
"
        }
    });
    s.push_str(match os {
        _ if ilp32 => "",
        // The 64-bit types of macOS are `long long`, its fast types exact.
        Os::Macos => {
            "#define __INT64_TYPE__ long long int
#define __UINT64_TYPE__ long long unsigned int
#define __INT_FAST16_TYPE__ short int
#define __INT_FAST32_TYPE__ int
#define __INT_FAST64_TYPE__ long long int
#define __UINT_FAST16_TYPE__ short unsigned int
#define __UINT_FAST32_TYPE__ unsigned int
#define __INT_FAST16_MAX__ 0x7fff
#define __INT_FAST32_MAX__ 0x7fffffff
#define __UINT_FAST16_MAX__ 0xffff
#define __UINT_FAST32_MAX__ 0xffffffffU
#define __INT_FAST16_WIDTH__ 16
#define __INT_FAST32_WIDTH__ 32
#define __INT64_MAX__ 0x7fffffffffffffffLL
#define __UINT64_MAX__ 0xffffffffffffffffULL
#define __INT64_C(c) c##LL
#define __UINT64_C(c) c##ULL
"
        }
        Os::Linux => {
            "#define __INT64_TYPE__ long int
#define __UINT64_TYPE__ long unsigned int
#define __INT_FAST16_TYPE__ long int
#define __INT_FAST32_TYPE__ long int
#define __INT_FAST64_TYPE__ long int
#define __UINT_FAST16_TYPE__ long unsigned int
#define __UINT_FAST32_TYPE__ long unsigned int
#define __INT_FAST16_MAX__ 0x7fffffffffffffffL
#define __INT_FAST32_MAX__ 0x7fffffffffffffffL
#define __UINT_FAST16_MAX__ 0xffffffffffffffffUL
#define __UINT_FAST32_MAX__ 0xffffffffffffffffUL
#define __INT_FAST16_WIDTH__ 64
#define __INT_FAST32_WIDTH__ 64
#define __INT64_MAX__ 0x7fffffffffffffffL
#define __UINT64_MAX__ 0xffffffffffffffffUL
#define __INT64_C(c) c##L
#define __UINT64_C(c) c##UL
"
        }
        // Those of clang for FreeBSD (its headers have their own).
        Os::Freebsd(_) => {
            "#define __INT64_TYPE__ long int
#define __UINT64_TYPE__ long unsigned int
#define __INT_FAST16_TYPE__ short
#define __INT_FAST32_TYPE__ int
#define __INT_FAST64_TYPE__ long int
#define __UINT_FAST16_TYPE__ unsigned short
#define __UINT_FAST32_TYPE__ unsigned int
#define __INT_FAST16_MAX__ 32767
#define __INT_FAST32_MAX__ 2147483647
#define __UINT_FAST16_MAX__ 65535
#define __UINT_FAST32_MAX__ 4294967295U
#define __INT_FAST16_WIDTH__ 16
#define __INT_FAST32_WIDTH__ 32
#define __INT64_MAX__ 0x7fffffffffffffffL
#define __UINT64_MAX__ 0xffffffffffffffffUL
#define __INT64_C(c) c##L
#define __UINT64_C(c) c##UL
"
        }
        Os::Windows => "",
    });
    // `wchar_t` and `wint_t`: 16 bits of UTF-16 on Windows, a signed int on
    // macOS; on Linux, an int that AArch64 and ARMv7 make unsigned. FreeBSD
    // has an `int` for `wint_t` but on RISC-V 64, as clang has them.
    s.push_str(match (os, arch) {
        (Os::Windows, _) => {
            "#define __SIZEOF_WCHAR_T__ 2
#define __SIZEOF_WINT_T__ 2
#define __WCHAR_TYPE__ short unsigned int
#define __WCHAR_MAX__ 0xffff
#define __WCHAR_MIN__ 0
#define __WCHAR_UNSIGNED__ 1
#define __WINT_TYPE__ short unsigned int
#define __WINT_MAX__ 0xffff
#define __WINT_MIN__ 0
#define __WINT_UNSIGNED__ 1
#define __WCHAR_WIDTH__ 16
#define __WINT_WIDTH__ 16
"
        }
        (Os::Macos, _) => {
            "#define __SIZEOF_WCHAR_T__ 4
#define __SIZEOF_WINT_T__ 4
#define __WCHAR_TYPE__ int
#define __WCHAR_MAX__ 0x7fffffff
#define __WCHAR_MIN__ (-__WCHAR_MAX__ - 1)
#define __WINT_TYPE__ int
#define __WINT_MAX__ 0x7fffffff
#define __WINT_MIN__ (-__WINT_MAX__ - 1)
#define __WCHAR_WIDTH__ 32
#define __WINT_WIDTH__ 32
"
        }
        (Os::Freebsd(_), Arch::Aarch64) => {
            "#define __SIZEOF_WCHAR_T__ 4
#define __SIZEOF_WINT_T__ 4
#define __WCHAR_TYPE__ unsigned int
#define __WCHAR_MAX__ 0xffffffffU
#define __WCHAR_MIN__ 0U
#define __WCHAR_UNSIGNED__ 1
#define __WINT_TYPE__ int
#define __WINT_MAX__ 0x7fffffff
#define __WINT_MIN__ (-__WINT_MAX__ - 1)
#define __WCHAR_WIDTH__ 32
#define __WINT_WIDTH__ 32
"
        }
        (Os::Freebsd(_), Arch::X86_64) => {
            "#define __SIZEOF_WCHAR_T__ 4
#define __SIZEOF_WINT_T__ 4
#define __WCHAR_TYPE__ int
#define __WCHAR_MAX__ 0x7fffffff
#define __WCHAR_MIN__ (-__WCHAR_MAX__ - 1)
#define __WINT_TYPE__ int
#define __WINT_MAX__ 0x7fffffff
#define __WINT_MIN__ (-__WINT_MAX__ - 1)
#define __WCHAR_WIDTH__ 32
#define __WINT_WIDTH__ 32
"
        }
        (Os::Linux, Arch::Aarch64 | Arch::Armv7) => {
            "#define __SIZEOF_WCHAR_T__ 4
#define __SIZEOF_WINT_T__ 4
#define __WCHAR_TYPE__ unsigned int
#define __WCHAR_MAX__ 0xffffffffU
#define __WCHAR_MIN__ 0U
#define __WCHAR_UNSIGNED__ 1
#define __WINT_TYPE__ unsigned int
#define __WINT_MAX__ 0xffffffffU
#define __WINT_MIN__ 0U
#define __WINT_UNSIGNED__ 1
#define __WCHAR_WIDTH__ 32
#define __WINT_WIDTH__ 32
"
        }
        (Os::Linux | Os::Freebsd(_), _) => {
            "#define __SIZEOF_WCHAR_T__ 4
#define __SIZEOF_WINT_T__ 4
#define __WCHAR_TYPE__ int
#define __WCHAR_MAX__ 0x7fffffff
#define __WCHAR_MIN__ (-__WCHAR_MAX__ - 1)
#define __WINT_TYPE__ unsigned int
#define __WINT_MAX__ 0xffffffffU
#define __WINT_MIN__ 0U
#define __WINT_UNSIGNED__ 1
#define __WCHAR_WIDTH__ 32
#define __WINT_WIDTH__ 32
"
        }
    });
    // Plain `char` is unsigned on Linux for AArch64, ARMv7, RISC-V, PowerPC
    // and s390x (signed on SPARC); macOS and Windows have it signed on every
    // architecture.
    if !crate::parse::char_is_signed(target) {
        s.push_str("#define __CHAR_UNSIGNED__ 1\n");
    }
    match arch {
        Arch::X86_64 => {
            s.push_str(
                "#define __x86_64__ 1
#define __x86_64 1
#define __amd64__ 1
#define __amd64 1
",
            );
            if !cpu::current().has(cpu::Features::NO_SSE) {
                s.push_str(
                    "#define __SSE__ 1
#define __SSE2__ 1
#define __SSE_MATH__ 1
#define __SSE2_MATH__ 1
",
                );
            }
            // Those of the extensions the code is for (`-msse4.1`, `-mavx`,
            // `-march=`: [`ryvex_codegen::cpu::current`]), as clang has them:
            // `__SSE3__`, `__SSE4_1__`, `__AVX__`, `__AVX2__`...
            for m in ryvex_codegen::cpu::current().macros() {
                s.push_str(&format!("#define {m} 1\n"));
            }
            if os == Os::Windows {
                s.push_str("#define _M_X64 100\n#define _M_AMD64 100\n");
            }
        }
        Arch::Aarch64 => {
            s.push_str(
                "#define __aarch64__ 1
#define __AARCH64EL__ 1
#define __ARM_64BIT_STATE 1
#define __ARM_ARCH_ISA_A64 1
#define __ARM_ARCH_PROFILE 'A'
#define __ARM_PCS_AAPCS64 1
#define __ARM_NEON 1
#define __ARM_NEON_FP 0xE
#define __ARM_FP 0xE
#define __ARM_FP16_ARGS 1
#define __ARM_FP16_FORMAT_IEEE 1
#define __ARM_FEATURE_CLZ 1
#define __ARM_FEATURE_DIRECTED_ROUNDING 1
#define __ARM_FEATURE_DIV 1
#define __ARM_FEATURE_FMA 1
#define __ARM_FEATURE_IDIV 1
#define __ARM_FEATURE_LDREX 0xF
#define __ARM_FEATURE_NUMERIC_MAXMIN 1
#define __ARM_FEATURE_UNALIGNED 1
#define __ARM_ALIGN_MAX_STACK_PWR 4
#define __ARM_SIZEOF_MINIMAL_ENUM 4
",
            );
            // Those of the extensions the program may use the functions of
            // (`-march=armv8-a+crc`): `__ARM_FEATURE_CRC32`... What has no
            // function in RYVEX (SVE) has no macro.
            let cpu = ryvex_codegen::cpu::current();
            s.push_str(&format!("#define __ARM_ARCH {}\n", cpu.version_aarch64()));
            s.push_str(&format!("#define __ARM_SIZEOF_WCHAR_T {}\n", if os == Os::Windows { 2 } else { 4 }));
            for m in cpu.macros_aarch64() {
                s.push_str(&format!("#define {m} 1\n"));
            }
            if os == Os::Macos {
                s.push_str("#define __arm64__ 1\n#define __arm64 1\n#define __ARM_NEON__ 1\n");
            }
            if os == Os::Windows {
                s.push_str("#define _M_ARM64 1\n");
            }
        }
        // The P6 generation with SSE2, which the backend computes floats
        // with, and the extensions the code is for, as on x86-64.
        Arch::I686 => {
            s.push_str(
                "#define __i386__ 1
#define __i386 1
#define __i686__ 1
#define __i686 1
#define __SSE__ 1
#define __SSE2__ 1
#define __SSE_MATH__ 1
#define __SSE2_MATH__ 1
",
            );
            for m in ryvex_codegen::cpu::current().macros() {
                s.push_str(&format!("#define {m} 1\n"));
            }
        }
        Arch::Riscv32 => {
            s.push_str(
                "#define __riscv 1
#define __riscv_xlen 32
#define __riscv_flen 64
#define __riscv_float_abi_double 1
#define __riscv_mul 1
#define __riscv_div 1
#define __riscv_muldiv 1
#define __riscv_fdiv 1
#define __riscv_fsqrt 1
#define __riscv_atomic 1
#define __riscv_arch_test 1
#define __riscv_i 2001000
#define __riscv_m 2000000
#define __riscv_a 2001000
#define __riscv_f 2002000
#define __riscv_d 2002000
#define __riscv_zicsr 2000000
",
            );
            compressed_macros(&mut s, true);
        }
        // ARMv7-A in the A32 instruction set, with VFPv3-D16 and the
        // hard-float EABI, which the backend compiles for; Android passes
        // floats as soft float does (`armeabi-v7a`): no `__ARM_PCS_VFP`
        // there, as with clang. The older versions (`ryvex_codegen::arm`)
        // have the macros clang defines for theirs: the version, VFPv2
        // (`__ARM_FP`) where they have it, `__SOFTFP__` where they do not.
        Arch::Armv7 => {
            let profile = ryvex_codegen::arm::current();
            let level = profile.level;
            s.push_str("#define __arm__ 1\n#define __arm 1\n#define __ARMEL__ 1\n");
            s.push_str(&format!("#define __ARM_ARCH {}\n#define {} 1\n", level.number(), level.macro_name()));
            if level.has_v7() {
                s.push_str("#define __ARM_ARCH_PROFILE 'A'\n");
            }
            s.push_str(
                "#define __ARM_ARCH_ISA_ARM 1
#define __ARM_32BIT_STATE 1
#define __ARM_EABI__ 1
#define __APCS_32__ 1
#define __ARM_PCS 1
#define __ARM_FP16_ARGS 1
#define __ARM_FP16_FORMAT_IEEE 1
",
            );
            if !target.softfp() {
                s.push_str("#define __ARM_PCS_VFP 1\n");
            }
            s.push_str("#define __VFP_FP__ 1\n");
            if !profile.vfp {
                s.push_str("#define __SOFTFP__ 1\n");
            } else {
                s.push_str("#define __ARM_VFPV2__ 1\n");
                if level.has_v7() {
                    s.push_str("#define __ARM_VFPV3__ 1\n");
                }
                s.push_str("#define __ARM_FP 0xc\n");
            }
            s.push_str("#define __ARM_SIZEOF_MINIMAL_ENUM 4\n#define __ARM_SIZEOF_WCHAR_T 4\n");
        }
        Arch::Riscv64 | Arch::Wasm32 => {
            s.push_str(
                "#define __riscv 1
#define __riscv_xlen 64
#define __riscv_flen 64
#define __riscv_float_abi_double 1
#define __riscv_mul 1
#define __riscv_div 1
#define __riscv_muldiv 1
#define __riscv_fdiv 1
#define __riscv_fsqrt 1
#define __riscv_atomic 1
#define __riscv_arch_test 1
#define __riscv_i 2001000
#define __riscv_m 2000000
#define __riscv_a 2001000
#define __riscv_f 2002000
#define __riscv_d 2002000
#define __riscv_zicsr 2000000
",
            );
            compressed_macros(&mut s, false);
        }
        Arch::Loongarch64 => s.push_str(
            "#define __loongarch__ 1
#define __loongarch64 1
#define __loongarch_grlen 64
#define __loongarch_frlen 64
#define __loongarch_lp64 1
#define __loongarch_hard_float 1
#define __loongarch_double_float 1
",
        ),
        Arch::Ppc64le => s.push_str(
            "#define __powerpc__ 1
#define __powerpc64__ 1
#define __PPC__ 1
#define __PPC64__ 1
#define _ARCH_PPC 1
#define _ARCH_PPC64 1
#define _LITTLE_ENDIAN 1
#define __LITTLE_ENDIAN__ 1
#define _CALL_ELF 2
",
        ),
        Arch::Mips64el | Arch::Mips64 => {
            s.push_str(
                "#define __mips__ 1
#define __mips 64
#define __mips64 1
#define __mips64__ 1
#define __mips_isa_rev 2
#define __mips_n64 1
#define __mips_abicalls 1
#define _mips 1
#define _MIPS_ARCH \"mips64r2\"
#define _MIPS_ARCH_MIPS64R2 1
#define _MIPS_ISA _MIPS_ISA_MIPS64
#define _MIPS_FPSET 32
#define _MIPS_SPFPSET 32
#define _MIPS_SZINT 32
#define __mips_hard_float 1
#define __mips_fpr 64
#define _ABIO32 1
#define _ABIN32 2
#define _ABI64 3
#define _MIPS_SIM _ABI64
#define _MIPS_SZLONG 64
#define _MIPS_SZPTR 64
",
            );
            s.push_str(if arch == Arch::Mips64el {
                "#define _MIPSEL 1\n#define __MIPSEL 1\n#define __MIPSEL__ 1\n"
            } else {
                "#define _MIPSEB 1\n#define __MIPSEB 1\n#define __MIPSEB__ 1\n"
            });
            s.push_str(
                "#define __WCHAR_TYPE__ int
#define __WCHAR_MAX__ 0x7fffffff
#define __WCHAR_MIN__ (-__WCHAR_MAX__ - 1)
",
            )
        }
        Arch::Ppc64 => {
            s.push_str(
                "#define __powerpc__ 1
#define __powerpc64__ 1
#define __PPC__ 1
#define __PPC64__ 1
#define _ARCH_PPC 1
#define _ARCH_PPC64 1
#define _BIG_ENDIAN 1
",
            );
            // The version of the ELF convention: 1 for glibc's.
            s.push_str(if target.abi == Abi::Elfv1 {
                "#define _CALL_ELF 1
"
            } else {
                "#define _CALL_ELF 2
"
            })
        }
        Arch::Sparc64 => s.push_str(
            "#define __sparc__ 1
#define __sparc 1
#define __sparc64__ 1
#define __sparc_v9__ 1
#define __sparcv9 1
#define __sparcv9__ 1
#define __arch64__ 1
",
        ),
        // `long double` is the binary128 of IEEE 754, which the headers of
        // glibc see in `__LONG_DOUBLE_128__` (without it, they take the
        // type for a `double`, as with GCC's `-mlong-double-64`).
        Arch::S390x => s.push_str(
            "#define __s390__ 1
#define __s390x__ 1
#define __zarch__ 1
#define __LONG_DOUBLE_128__ 1
#define __WCHAR_TYPE__ int
#define __WCHAR_MAX__ 0x7fffffff
#define __WCHAR_MIN__ (-__WCHAR_MAX__ - 1)
",
        ),
    }
    if arch.byte_order() == ryvex_ir::ByteOrder::Big {
        // The common part above is that of the little-endian targets.
        for name in ["__BYTE_ORDER__", "__FLOAT_WORD_ORDER__"] {
            s = s.replace(
                &format!("#define {name} __ORDER_LITTLE_ENDIAN__\n"),
                &format!("#define {name} __ORDER_BIG_ENDIAN__\n"),
            );
        }
        s.push_str("#define __BIG_ENDIAN__ 1\n");
    }
    s
}

fn err<T>(loc: Loc, msg: impl Into<String>) -> Result<T> {
    Err(Error::new(loc, msg))
}

/// How many calls of macros may be one in the arguments of the other: each
/// reads all the tokens of those in it.
const MAX_MACROS: u32 = 1000;

fn union(a: &HideSet, b: &HideSet) -> HideSet {
    match (a, b) {
        (None, x) | (x, None) => x.clone(),
        // The same names over and over, in macros called in the arguments of
        // others.
        (Some(x), Some(y)) if y.iter().all(|n| x.contains(n)) => a.clone(),
        (Some(a), Some(b)) => {
            let mut v: Vec<u32> = a.iter().chain(b.iter()).copied().collect();
            v.sort_unstable();
            v.dedup();
            Some(Rc::new(v))
        }
    }
}

fn intersect(a: &HideSet, b: &HideSet) -> HideSet {
    match (a, b) {
        (Some(a), Some(b)) => {
            let v: Vec<u32> = a.iter().copied().filter(|x| b.contains(x)).collect();
            if v.is_empty() { None } else { Some(Rc::new(v)) }
        }
        _ => None,
    }
}

/// The body of a variadic macro with each `__VA_OPT__(...)` (C23)
/// replaced: by what its parentheses hold when the variable arguments are
/// some tokens (`present`), by nothing otherwise, with a `##` next to it.
/// `#__VA_OPT__(...)` is a string: the text `spelled` gives of what the
/// parentheses hold, empty without variable arguments.
fn va_opt(body: &[Token], present: bool, mut spelled: impl FnMut(&[Token]) -> Result<String>) -> Result<Vec<Token>> {
    let mut out: Vec<Token> = vec![];
    let mut i = 0;
    while i < body.len() {
        let t = &body[i];
        if !(t.kind == Kind::Ident && &*t.text == "__VA_OPT__") {
            out.push(t.clone());
            i += 1;
            continue;
        }
        if !body.get(i + 1).is_some_and(|p| p.is("(")) {
            return err(t.loc, "__VA_OPT__ needs parentheses");
        }
        let mut depth = 0;
        let mut end = i + 1;
        loop {
            let Some(u) = body.get(end) else { return err(t.loc, "unterminated __VA_OPT__") };
            if u.is("(") {
                depth += 1;
            } else if u.is(")") {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            end += 1;
        }
        if let Some(hash) = out.pop_if(|l| l.is_hash()) {
            let inner = &body[i + 2..end];
            let text = if present { spelled(inner)? } else { String::new() };
            out.push(Token { space: hash.space, ..string_token(&text, hash.loc) });
            i = end + 1;
            continue;
        }
        // With nothing between its parentheses it is the empty sequence
        // whether there are arguments or not: `x ## __VA_OPT__() ## y`
        // pastes `x` and `y`.
        if present && end > i + 2 {
            let inner = &body[i + 2..end];
            let start = out.len();
            out.extend(inner.iter().cloned());
            if let Some(first) = out.get_mut(start) {
                first.space = t.space;
            }
        } else if out.last().is_some_and(|l| l.is_paste()) {
            out.pop();
        } else if body.get(end + 1).is_some_and(|n| n.is_paste()) {
            end += 1;
        }
        i = end + 1;
    }
    Ok(out)
}

/// A resource of `#embed`: its bytes (as far as its parameters ask) and
/// the tokens of its parameters `prefix`, `suffix` and `if_empty`.
struct Embedded {
    bytes: Vec<u8>,
    prefix: Vec<Token>,
    suffix: Vec<Token>,
    if_empty: Vec<Token>,
}

/// What `__has_c_attribute` gives for the tokens of its parentheses: the
/// version of C23 of each of its attributes, 1 for those of GNU that RYVEX
/// follows or that change nothing it does, 0 for the others.
fn c_attribute(args: &[Token], target: Target) -> u32 {
    let words: Vec<&str> = args.iter().map(|t| t.text.trim_matches('_')).collect();
    match words.as_slice() {
        ["deprecated"] | ["maybe_unused"] => 201904,
        ["fallthrough"] => 201910,
        ["nodiscard"] => 202003,
        ["noreturn"] | ["Noreturn"] => 202202,
        ["unsequenced"] | ["reproducible"] => 202207,
        ["gnu", ":", ":", name] => has::attribute(name, target) as u32,
        _ => 0,
    }
}

/// What the pragmas `GCC diagnostic` say of the conversions of pointers
/// ([`crate::conversions`]); those about other warnings are left.
#[derive(Default)]
pub struct DiagnosticPragmas {
    /// What is said now, and whether the edition is one before C99.
    asked: Asked,
    c89: bool,
    /// What `push` saved, and where each was, until one after it matters.
    saved: Vec<(Asked, Option<usize>)>,
    /// Those that matter: the index of the first token given to the parser
    /// after each, what is said from there on, and its text.
    pub said: Vec<(usize, Conversions, String)>,
}

impl DiagnosticPragmas {
    /// The pragma `what` (`push`, `pop`, `ignored`, `warning`, `error`), with
    /// its option, before the token `at`.
    fn pragma(&mut self, at: usize, what: &str, option: Option<&str>) {
        let mut asked = self.asked;
        match (what, option.and_then(|o| o.strip_prefix("-W"))) {
            ("push", None) => return self.saved.push((asked, Some(at))),
            ("pop", None) => {
                let Some((before, push)) = self.saved.pop() else { return };
                self.asked = before;
                if push.is_none() {
                    self.said.push((at, before.conversions(self.c89), "GCC diagnostic pop".into()));
                }
                return;
            }
            ("ignored", Some(name)) => asked.flag(&format!("-Wno-{name}")),
            ("warning", Some(name)) => {
                asked.flag(&format!("-W{name}"));
                asked.flag(&format!("-Wno-error={name}"));
            }
            ("error", Some(name)) => asked.flag(&format!("-Werror={name}")),
            _ => return,
        }
        if asked == self.asked {
            return;
        }
        // The `push` that are to be undone.
        for (before, push) in &mut self.saved {
            if let Some(at) = push.take() {
                self.said.push((at, before.conversions(self.c89), "GCC diagnostic push".into()));
            }
        }
        self.asked = asked;
        let text = format!("GCC diagnostic {what} \"{}\"", option.unwrap_or_default());
        self.said.push((at, asked.conversions(self.c89), text));
    }
}

fn contains(h: &HideSet, id: u32) -> bool {
    h.as_ref().is_some_and(|v| v.binary_search(&id).is_ok())
}

fn number(text: String, loc: Loc) -> Token {
    Token { kind: Kind::Number, text: text.into(), loc, bol: false, space: true, hide: None }
}

fn string_token(s: &str, loc: Loc) -> Token {
    let mut text = String::from("\"");
    for c in s.chars() {
        if c == '"' || c == '\\' {
            text.push('\\');
        }
        text.push(c);
    }
    text.push('"');
    Token { kind: Kind::Str, text: text.into(), loc, bol: false, space: true, hide: None }
}

/// The string that `#` makes of an argument: only what is in the literals
/// of it has its quotes and its backslashes escaped.
fn stringized(tokens: &[Token]) -> String {
    let mut s = String::from("\"");
    for (i, t) in tokens.iter().enumerate() {
        if i > 0 && (t.space || t.bol) {
            s.push(' ');
        }
        let literal = matches!(t.kind, Kind::Str | Kind::Char);
        for c in t.text.chars() {
            if c == '"' || c == '\\' && literal {
                s.push('\\');
            }
            s.push(c);
        }
    }
    s.push('"');
    s
}

/// The text of tokens, with a space where there was white space.
fn spell(tokens: &[Token]) -> String {
    let mut s = String::new();
    for (i, t) in tokens.iter().enumerate() {
        if i > 0 && (t.space || t.bol) {
            s.push(' ');
        }
        s.push_str(&t.text);
    }
    s
}

impl Preprocessor {
    pub fn new(opts: &Options) -> Preprocessor {
        let mut search: Vec<SearchDir> = opts.include_dirs.iter().cloned().map(SearchDir::Path).collect();
        let first_system = search.len();
        search.extend(opts.isystem_dirs.iter().cloned().map(SearchDir::Path));
        search.push(SearchDir::Builtin);
        if let arch @ (Arch::X86_64 | Arch::I686 | Arch::Aarch64) = opts.target().arch {
            search.push(SearchDir::Processor { x86: arch != Arch::Aarch64, windows: opts.os == Os::Windows });
        }
        let mut missing_system = None;
        // FreeBSD: the header of RYVEX in front of those of its base system
        // (wherever they are), unless there are none (`-nostdinc`).
        if opts.target().is_freebsd() && opts.system_include_dirs.as_ref().is_none_or(|d| !d.is_empty()) {
            search.push(SearchDir::Libc);
        }
        let (system, foreign) = match &opts.system_include_dirs {
            Some(dirs) => (dirs.clone(), false),
            // FreeBSD: those of its base system.
            None if opts.target().is_freebsd() => match ryvex_codegen::freebsd::sysroot(opts.target()) {
                Ok(root) => (ryvex_codegen::freebsd::include_dirs(&root), false),
                Err(why) => {
                    missing_system = Some(why);
                    (vec![], false)
                }
            },
            // The headers on this machine are those of Linux: another system
            // has the headers RYVEX wrote for its C library.
            None if opts.os != Os::Linux => {
                search.push(SearchDir::Libc);
                (vec![], false)
            }
            // Android: those of bionic, in the NDK.
            None if opts.target().is_android() => match ryvex_codegen::android::Ndk::find(opts.target()) {
                Ok(ndk) => (ndk.include_dirs(), false),
                Err(why) => {
                    missing_system = Some(why);
                    (vec![], false)
                }
            },
            None => system_dirs(opts.target()),
        };
        if foreign {
            search.push(SearchDir::Compat);
        }
        // Linux but Android: the C library is glibc (or another, which the
        // headers of RYVEX leave alone).
        if opts.os == Os::Linux && !opts.target().is_android() && !system.is_empty() {
            search.push(SearchDir::Glibc);
        }
        if !system.is_empty() {
            search.push(SearchDir::Front);
        }
        search.extend(system.into_iter().map(SearchDir::Path));
        search.extend(opts.after_dirs.iter().cloned().map(SearchDir::Path));
        // Those of x86-64 are those of i686 too, by `__x86_64__`.
        let host = Arch::host().filter(|&h| (h, opts.arch) != (Arch::X86_64, Arch::I686));
        let host = host.map(|h| Path::new("/usr/include").join(multiarch_name(h)));
        let mut pp = Preprocessor {
            foreign: host.filter(|_| foreign),
            foreign_header: None,
            map: SourceMap::default(),
            target: opts.target(),
            syntax: opts.syntax(),
            macros: HashMap::new(),
            names: HashMap::new(),
            input: vec![],
            nesting: 0,
            conds: vec![],
            files: vec![],
            main: 0,
            once: HashSet::new(),
            cache: HashMap::new(),
            search,
            first_system,
            quote: opts.quote_dirs.clone(),
            libc: libc_headers(opts.os),
            missing_system,
            counter: 0,
            chars_unsigned: !opts.char_signed.unwrap_or(crate::parse::char_is_signed(opts.target())),
            pack: 0,
            pack_stack: vec![],
            visibility_stack: vec![],
            visibilities: vec![],
            pushed_macros: HashMap::new(),
            emitted: 0,
            packs: vec![],
            contracts: vec![],
            fenv: vec![],
            weaks: vec![],
            targets: vec![],
            diagnostics: DiagnosticPragmas {
                asked: opts.conversions,
                c89: opts.standard < crate::Standard::C99,
                ..DiagnosticPragmas::default()
            },
            saved_targets: Default::default(),
            machine: opts.target(),
            c23: opts.standard == crate::Standard::C23,
        };
        for (name, m) in [
            ("__FILE__", Macro::File),
            ("__FILE_NAME__", Macro::FileName),
            ("__BASE_FILE__", Macro::BaseFile),
            ("__LINE__", Macro::Line),
            ("__COUNTER__", Macro::Counter),
            ("__INCLUDE_LEVEL__", Macro::IncludeLevel),
            ("__has_include", Macro::HasInclude(false)),
            ("__has_include_next", Macro::HasInclude(true)),
            ("__has_attribute", Macro::HasAttribute),
            ("__has_builtin", Macro::HasBuiltin),
            ("__has_feature", Macro::HasNothing),
            ("__has_extension", Macro::HasNothing),
            ("__has_c_attribute", Macro::HasCAttribute),
            ("__has_embed", Macro::HasEmbed),
            ("__has_cpp_attribute", Macro::HasNothing),
            ("__has_declspec_attribute", Macro::HasNothing),
        ] {
            pp.macros.insert(name.into(), m);
        }
        pp
    }

    /// Preprocesses a file given by its text: the predefined macros, those of
    /// the options, then the file. Gives the tokens for the parser.
    /// The macros defined (after [`Preprocessor::run`]), as `cc -dM -E`
    /// writes them: a `#define` line each, sorted by name. The macros
    /// computed where they are used (`__FILE__`, `__LINE__`...) are left
    /// out, as GCC does.
    pub fn definitions(&self) -> String {
        let text = |body: &[Token]| {
            let mut out = String::new();
            for (i, t) in body.iter().enumerate() {
                if i > 0 && t.space {
                    out.push(' ');
                }
                out.push_str(&t.text);
            }
            out
        };
        let mut lines = vec![];
        for (name, m) in &self.macros {
            let line = match m {
                // Builtins, for GCC.
                _ if name.starts_with("__builtin_") => continue,
                Macro::Object(body) if body.is_empty() => format!("#define {name}"),
                Macro::Object(body) => format!("#define {name} {}", text(body)),
                Macro::Function(f) => {
                    let mut params: Vec<String> = f.params.iter().map(|p| p.to_string()).collect();
                    if f.variadic
                        && let Some(last) = params.last_mut()
                    {
                        *last = if last == "__VA_ARGS__" { "...".into() } else { format!("{last}...") };
                    }
                    format!("#define {name}({}) {}", params.join(", "), text(&f.body)).trim_end().to_string()
                }
                _ => continue,
            };
            lines.push((name.clone(), line));
        }
        lines.sort();
        lines.into_iter().map(|(_, l)| l + "\n").collect()
    }

    /// Preprocesses a unit, on a stack deep enough for macros called in the
    /// arguments of others.
    pub fn run(&mut self, name: &str, path: Option<PathBuf>, text: Rc<str>, opts: &Options) -> Result<Vec<Token>> {
        crate::stack::on_large_stack(|| self.run_here(name, path, text, opts))
    }

    fn run_here(&mut self, name: &str, path: Option<PathBuf>, text: Rc<str>, opts: &Options) -> Result<Vec<Token>> {
        let main = self.map.add(name.to_string(), path, text.clone());
        self.main = main;
        let mut builtin = predefined(opts.target());
        builtin.push_str(position_macros(opts.target(), opts.position));
        if opts.assembler {
            builtin.push_str("#define __ASSEMBLER__ 1\n#undef __STDC_UTF_16__\n#undef __STDC_UTF_32__\n");
        } else if let Some(version) = opts.standard.version() {
            builtin.push_str(&format!("#define __STDC_VERSION__ {version}\n"));
        }
        if let Some([major, minor, patch]) = opts.gnuc_version {
            let inline = if opts.dialect().gnu_inline { "GNU" } else { "STDC" };
            builtin.push_str(&format!(
                "#define __GNUC__ {major}\n#define __GNUC_MINOR__ {minor}\n#define __GNUC_PATCHLEVEL__ {patch}\n\
                 #define __GNUC_{inline}_INLINE__ 1\n"
            ));
            if opts.opt == ryvex_opt::Level::O0 {
                builtin.push_str("#define __NO_INLINE__ 1\n");
            }
            // What programs use where `__GNUC__` is defined, without another
            // test: the text of the compiler for a message, the ABI of C++
            // GCC and clang have had since GCC 3.4, the alignment of
            // `malloc`, and the conditions as outputs of inline assembly,
            // where there is one.
            let align = match opts.arch {
                Arch::Armv7 | Arch::S390x => 8,
                Arch::Aarch64 if opts.os == Os::Macos => 8,
                _ => 16,
            };
            builtin.push_str(&format!(
                "#define __VERSION__ \"{major}.{minor}.{patch} Compatible RYVEX {}\"\n\
                 #define __GXX_ABI_VERSION 1002\n#define __BIGGEST_ALIGNMENT__ {align}\n",
                env!("CARGO_PKG_VERSION")
            ));
            if matches!(opts.arch, Arch::X86_64 | Arch::I686 | Arch::Aarch64) {
                builtin.push_str("#define __GCC_ASM_FLAG_OUTPUTS__ 1\n");
            }
        }
        // The `char8_t` of C23, atomic as another character.
        if opts.standard == crate::Standard::C23 {
            let free = if ryvex_codegen::threads::atomic_bytes(opts.target()) >= 4 { 2 } else { 1 };
            builtin.push_str("#define __CHAR8_TYPE__ unsigned char\n");
            for prefix in ["GCC", "CLANG"] {
                builtin.push_str(&format!("#define __{prefix}_ATOMIC_CHAR8_T_LOCK_FREE {free}\n"));
            }
        }
        // As clang has it, from -O1 on: the headers of glibc check
        // `_FORTIFY_SOURCE` only then, those of RYVEX for macOS turn it on.
        if opts.opt != ryvex_opt::Level::O0 {
            builtin.push_str("#define __OPTIMIZE__ 1\n");
        }
        match opts.char_signed {
            Some(true) => builtin.push_str("#undef __CHAR_UNSIGNED__\n"),
            Some(false) => builtin.push_str("#undef __CHAR_UNSIGNED__\n#define __CHAR_UNSIGNED__ 1\n"),
            None => {}
        }
        if opts.short_wchar {
            for (k, v) in SHORT_WCHAR {
                builtin.push_str(&format!("#undef {k}\n#define {k} {v}\n"));
            }
            builtin.push_str("#ifdef __ARM_SIZEOF_WCHAR_T\n#undef __ARM_SIZEOF_WCHAR_T\n");
            builtin.push_str("#define __ARM_SIZEOF_WCHAR_T 2\n#endif\n");
        }
        for (k, v) in &opts.defines {
            builtin.push_str(&format!("#define {k} {}\n", v.as_deref().unwrap_or("1")));
        }
        for k in &opts.undefines {
            builtin.push_str(&format!("#undef {k}\n"));
        }
        // `-include FILE`: as `#include "FILE"` in a file of the current
        // directory finds it.
        let include = |file: &PathBuf, option: &str| {
            let name = file.display().to_string();
            if name.contains(['"', '\n']) {
                return err(Loc { file: main, line: 1, col: 1 }, format!("{option} {name}: not a name of a file"));
            }
            Ok(format!("#include \"{name}\"\n"))
        };
        if !opts.macros.is_empty() {
            for file in &opts.macros {
                builtin.push_str(&include(file, "-imacros")?);
            }
            // Only what they define stays.
            let text = std::mem::take(&mut builtin);
            let first = self.map.add("<macros>".into(), Some(PathBuf::from("<macros>")), text.clone().into());
            self.push_file(first, Rc::new(tokenize(&text, first, Syntax::default())), None);
            while self.next()?.kind != Kind::Eof {}
        }
        for file in &opts.includes {
            builtin.push_str(&include(file, "-include")?);
        }
        // In the current directory, for the `#include "..."` of `-include`.
        let pre = self.map.add("<built-in>".into(), Some(PathBuf::from("<built-in>")), builtin.clone().into());
        // The main file first on the stack, so that it is read second.
        self.push_file(main, Rc::new(tokenize(&text, main, self.syntax)), None);
        self.push_file(pre, Rc::new(tokenize(&builtin, pre, Syntax::default())), None);
        let mut out = vec![];
        loop {
            self.emitted = out.len();
            let t = self.next()?;
            if t.kind == Kind::Eof {
                return Ok(out);
            }
            out.push(t);
        }
    }

    fn push_file(&mut self, file: u32, tokens: Rc<Vec<Token>>, dir: Option<usize>) {
        let end = tokens.last().map_or(Loc { file, line: 1, col: 1 }, |t| Loc { file, line: t.loc.line + 1, col: 1 });
        self.input.push(Token::eof(end));
        self.input.extend(tokens.iter().rev().cloned());
        self.files.push(OpenFile { file, conds: self.conds.len(), dir });
    }

    /// How the lexer reads a text made of tokens, whose trigraphs are
    /// replaced already.
    fn joined(&self) -> Syntax {
        Syntax { trigraphs: false, ..self.syntax }
    }

    fn name_id(&mut self, name: &Rc<str>) -> u32 {
        let n = self.names.len() as u32;
        *self.names.entry(name.clone()).or_insert(n)
    }

    /// Whether the next token is `s`, past the comments before it.
    fn peek_is(&mut self, s: &str) -> bool {
        let kept = self.input.iter().rposition(|t| t.kind != Kind::Comment).map_or(0, |at| at + 1);
        let is = kept > 0 && self.input[kept - 1].is(s);
        if is {
            self.input.truncate(kept);
        }
        is
    }

    /// The next token after macro expansion and directives.
    fn next(&mut self) -> Result<Token> {
        loop {
            let Some(tok) = self.input.pop() else {
                return Ok(Token::eof(Loc::default()));
            };
            if tok.kind == Kind::Eof {
                if tok.loc.file == SENTINEL {
                    return Ok(tok);
                }
                let f = self.files.pop().expect("a file is open");
                if self.conds.len() > f.conds {
                    let c = self.conds.pop().expect("checked");
                    return err(c.loc, "unterminated conditional directive");
                }
                if self.files.is_empty() {
                    return Ok(tok);
                }
                continue;
            }
            if tok.bol && tok.is_hash() {
                self.directive(tok)?;
                continue;
            }
            if tok.kind == Kind::Ident {
                // Among the tokens expanded alone (the arguments of a macro),
                // a `_Pragma` waits: it acts where the replacement of the
                // macro is read again, between the tokens around it.
                let alone = self.input.first().is_some_and(|t| t.kind == Kind::Eof && t.loc.file == SENTINEL);
                if &*tok.text == "_Pragma" && self.peek_is("(") && !alone {
                    self.input.pop();
                    // The macros between the parentheses are expanded, as
                    // GCC and clang do.
                    let text = self.next()?;
                    if text.kind != Kind::Str || !self.next()?.is(")") {
                        return err(tok.loc, "_Pragma takes a string literal");
                    }
                    let inner = text.text.trim_start_matches('L').trim_matches('"');
                    let inner = String::from_utf8_lossy(&unescape(inner.as_bytes())).into_owned();
                    self.pragma(&tokenize(&inner, tok.loc.file, self.joined()), tok.loc)?;
                    continue;
                }
                if self.expand(&tok)? {
                    continue;
                }
            }
            return Ok(tok);
        }
    }

    /// The rest of the line of a directive.
    fn read_line(&mut self) -> Vec<Token> {
        let mut line = vec![];
        while let Some(t) = self.input.last() {
            if t.bol || t.kind == Kind::Eof {
                break;
            }
            line.push(self.input.pop().expect("checked"));
        }
        line.retain(|t| t.kind != Kind::Comment);
        line
    }

    fn current_file(&self) -> u32 {
        self.files.last().map_or(0, |f| f.file)
    }

    fn directive(&mut self, hash: Token) -> Result<()> {
        let line = self.read_line();
        let Some(name) = line.first() else { return Ok(()) };
        let loc = name.loc;
        if name.kind == Kind::Number {
            // A line marker, `# 12 "file"`: anything else is left.
            return self.line_directive(line.clone(), loc, true);
        }
        match &*name.text {
            "include" | "include_next" => self.include(&line, name.text.as_ref() == "include_next"),
            "define" => self.define(&line),
            "undef" => {
                let Some(n) = line.get(1).filter(|t| t.kind == Kind::Ident) else {
                    return err(loc, "#undef needs the name of a macro");
                };
                self.macros.remove(&n.text);
                Ok(())
            }
            "if" | "ifdef" | "ifndef" => {
                let cond = match &*name.text {
                    "if" => self.eval_if(&line[1..], loc)?,
                    _ => {
                        let Some(n) = line.get(1).filter(|t| t.kind == Kind::Ident) else {
                            return err(loc, format!("#{} needs the name of a macro", name.text));
                        };
                        self.macros.contains_key(&n.text) == (&*name.text == "ifdef")
                    }
                };
                self.conds.push(Cond { loc: hash.loc, taken: cond, in_else: false });
                if !cond {
                    self.skip()?;
                }
                Ok(())
            }
            "elif" | "elifdef" | "elifndef" => {
                let file_conds = self.files.last().map_or(0, |f| f.conds);
                let open = self.conds.len() > file_conds;
                let Some(c) = self.conds.last_mut().filter(|_| open) else {
                    return err(loc, format!("#{} without #if", name.text));
                };
                if c.in_else {
                    return err(loc, format!("#{} after #else", name.text));
                }
                if c.taken {
                    return self.skip();
                }
                // `#elifdef` and `#elifndef` (C23): `#elif defined`.
                let cond = if &*name.text == "elif" {
                    self.eval_if(&line[1..], loc)?
                } else {
                    let Some(n) = line.get(1).filter(|t| t.kind == Kind::Ident) else {
                        return err(loc, format!("#{} needs the name of a macro", name.text));
                    };
                    self.macros.contains_key(&n.text) == (&*name.text == "elifdef")
                };
                if cond {
                    self.conds.last_mut().expect("checked").taken = true;
                    Ok(())
                } else {
                    self.skip()
                }
            }
            "else" => {
                let file_conds = self.files.last().map_or(0, |f| f.conds);
                let open = self.conds.len() > file_conds;
                let Some(c) = self.conds.last_mut().filter(|_| open) else {
                    return err(loc, "#else without #if");
                };
                if c.in_else {
                    return err(loc, "#else after #else");
                }
                c.in_else = true;
                if c.taken {
                    return self.skip();
                }
                c.taken = true;
                Ok(())
            }
            "endif" => {
                let file_conds = self.files.last().map_or(0, |f| f.conds);
                if self.conds.len() <= file_conds {
                    return err(loc, "#endif without #if");
                }
                self.conds.pop();
                Ok(())
            }
            "error" => err(loc, format!("#error {}", spell(&line[1..]))),
            "embed" => self.embed(&line, loc),
            "line" => self.line_directive(line[1..].to_vec(), loc, false),
            "warning" | "ident" | "sccs" | "assert" | "unassert" => Ok(()),
            "pragma" => self.pragma(&line[1..], loc),
            // A comment of the assembler.
            _ if self.syntax.assembler => Ok(()),
            _ => err(loc, format!("invalid preprocessing directive #{}", name.text)),
        }
    }

    /// `#line 12 "file"`, or the marker `# 12 "file" 1 3` that a
    /// preprocessor writes (3: a header of the system): the lines after it
    /// are those of the file it names, from 12 on.
    fn line_directive(&mut self, args: Vec<Token>, loc: Loc, marker: bool) -> Result<()> {
        // The line after the directive, which may be on several.
        let next = Loc { line: args.last().map_or(loc.line, |t| t.loc.line) + 1, ..loc };
        let args = if marker { args } else { self.expand_alone(args, false)? };
        let digits = |t: &&Token| t.kind == Kind::Number && t.text.bytes().all(|c| c.is_ascii_digit());
        let line =
            args.first().filter(digits).and_then(|t| t.text.parse::<u32>().ok()).filter(|n| *n <= i32::MAX as u32);
        let name = args.get(1).map(|t| t.kind == Kind::Str && t.text.starts_with('"'));
        let (Some(line), true) = (line, name != Some(false)) else {
            return match (marker, line) {
                (true, _) => Ok(()),
                (false, None) => err(loc, "#line directive requires a positive integer argument"),
                (false, _) => err(args[1].loc, "invalid filename for #line directive"),
            };
        };
        let before = self.map.lines.place(loc).file;
        let file = match args.get(1) {
            Some(name) => {
                let system = match marker {
                    true => args[2..].iter().any(|flag| flag.is("3")),
                    false => self.map.files[before as usize].system,
                };
                let name = unescape(&name.text.as_bytes()[1..name.text.len() - 1]);
                self.map.said(String::from_utf8_lossy(&name).into_owned(), system, loc.file)
            }
            None => before,
        };
        self.map.lines.say(next, file, line);
        Ok(())
    }

    /// The name of the file read, or that `#line` gives, where `tok` is.
    fn file_name(&self, tok: &Token) -> String {
        self.map.place(Loc { file: self.current_file(), ..tok.loc }).0.to_string()
    }

    /// A pragma, by its tokens, at `loc`: `once`, `pack`, `push_macro`,
    /// `pop_macro`, `STDC FP_CONTRACT`, `STDC FENV_ACCESS`, `clang fp
    /// contract`, `weak`, `GCC visibility`, and those of the extensions of the processor
    /// ([`Preprocessor::target_pragma`]) are followed, the others left.
    fn pragma(&mut self, line: &[Token], loc: Loc) -> Result<()> {
        let Some(name) = line.first() else { return Ok(()) };
        if name.is("once") {
            if let Some(p) = &self.map.files[self.current_file() as usize].path {
                self.once.insert(p.clone());
            }
        } else if name.is("pack") {
            self.pragma_pack(&line[1..]);
        } else if name.is("push_macro") || name.is("pop_macro") {
            self.pragma_macro(name.is("push_macro"), &line[1..]);
        } else if name.is("weak") {
            self.pragma_weak(&line[1..], loc);
        } else if let Some(mode) = contract_pragma(line) {
            self.contracts.push((self.emitted, mode, loc));
        } else if let [stdc, access, on] = line
            && stdc.is("STDC")
            && access.is("FENV_ACCESS")
            && ["ON", "OFF", "DEFAULT"].iter().any(|w| on.is(w))
        {
            self.fenv.push((self.emitted, on.is("ON"), loc));
        } else if name.is("GCC") || name.is("clang") {
            match line {
                [_, header] if header.is("system_header") => {
                    // The file of the unit itself is no header, as in GCC.
                    if self.files.len() > 1 {
                        let file = self.current_file();
                        self.map.files[file as usize].system = true;
                    }
                    return Ok(());
                }
                [_, visibility, args @ ..] if visibility.is("visibility") => {
                    return self.visibility_pragma(args, loc);
                }
                [_, diagnostic, what] if diagnostic.is("diagnostic") => {
                    self.diagnostics.pragma(self.emitted, &what.text, None);
                    return Ok(());
                }
                [_, diagnostic, what, option] if diagnostic.is("diagnostic") => {
                    self.diagnostics.pragma(self.emitted, &what.text, Some(option.text.trim_matches('"')));
                    return Ok(());
                }
                _ => {}
            }
            return self.target_pragma(line, loc);
        }
        Ok(())
    }

    /// `#pragma GCC target("avx2", "fma")` (or `"avx2"` without the
    /// parentheses): the functions after it may use these extensions, as
    /// with the attribute `target`, besides those of before, and their
    /// macros are defined, as GCC does. `push_options` saves what they may
    /// use, `pop_options` gives back the last saved, `reset_options` what
    /// the command line says. `#pragma clang attribute
    /// push(__attribute__((target("avx2"))), apply_to = function)` and `pop`
    /// do the same without the macros, as clang does; another attribute
    /// there changes nothing. One that is not written so is left, as GCC
    /// leaves it with a warning; an extension that RYVEX does not know is an
    /// error.
    fn target_pragma(&mut self, line: &[Token], loc: Loc) -> Result<()> {
        if !matches!(self.machine.arch, Arch::X86_64 | Arch::I686 | Arch::Aarch64) {
            return Ok(());
        }
        let words: Vec<&str> = line.iter().map(|t| &*t.text).collect();
        let now = self.targets.last().map_or_else(cpu::current, |t| t.cpu);
        // The texts of the strings between commas.
        let strings = |tokens: &[Token]| -> Option<Vec<String>> {
            let text = |t: &Token| {
                let inside = t.text.strip_prefix('"')?.strip_suffix('"')?;
                (t.kind == Kind::Str && !inside.is_empty()).then(|| inside.to_string())
            };
            let parts = tokens.split(|t| t.is(","));
            parts.map(|p| if let [t] = p { text(t) } else { None }).collect()
        };
        let (texts, clang) = match words[..] {
            ["GCC", "push_options"] => {
                self.saved_targets[0].push(now);
                (vec![], false)
            }
            ["GCC", "pop_options"] => {
                let Some(before) = self.saved_targets[0].pop() else { return Ok(()) };
                return self.set_target(line, before, false, loc);
            }
            ["GCC", "reset_options"] => return self.set_target(line, cpu::current(), false, loc),
            ["GCC", "target", "(", .., ")"] => match strings(&line[3..line.len() - 1]) {
                Some(texts) => (texts, false),
                None => return Ok(()),
            },
            ["GCC", "target", _] => match strings(&line[2..]) {
                Some(texts) => (texts, false),
                None => return Ok(()),
            },
            ["clang", "attribute", "push", ..] => {
                self.saved_targets[1].push(now);
                let ["(", "__attribute__", "(", "(", "target", "(", _, ")", ")", ")", ",", "apply_to", "=", on @ ..] =
                    &words[3..]
                else {
                    return self.set_target(line, now, true, loc);
                };
                match strings(&line[9..10]) {
                    Some(texts) if on.contains(&"function") => (texts, true),
                    _ => (vec![], true),
                }
            }
            ["clang", "attribute", "pop"] => {
                let Some(before) = self.saved_targets[1].pop() else { return Ok(()) };
                return self.set_target(line, before, true, loc);
            }
            _ => return Ok(()),
        };
        let mut cpu = now;
        for text in texts {
            let with = match self.machine.arch {
                Arch::Aarch64 => cpu.attribute_aarch64(&text, self.machine.os),
                _ => cpu.attribute(&text),
            };
            cpu = with.or_else(|e| err(loc, format!("'#pragma {} {}': {e}", words[0], words[1])))?;
        }
        self.set_target(line, cpu, clang, loc)
    }

    /// The functions from here on may use the extensions `cpu`.
    fn set_target(&mut self, line: &[Token], cpu: Features, clang: bool, loc: Loc) -> Result<()> {
        if !clang {
            // The macros of GCC are those in force: a pragma of clang
            // changed none.
            let macros = |f: Features| match self.machine.arch {
                Arch::Aarch64 => {
                    let version = ("__ARM_ARCH", f.version_aarch64().to_string());
                    let others = f.macros_aarch64().into_iter().map(|m| (m, "1".to_string()));
                    others.chain([version]).collect::<Vec<_>>()
                }
                _ => f.macros().into_iter().map(|m| (m, "1".to_string())).collect(),
            };
            let old = self.targets.iter().rev().find(|t| !t.clang).map_or_else(cpu::current, |t| t.cpu);
            let (old, new) = (macros(old), macros(cpu));
            for (name, _) in old.iter().filter(|m| !new.contains(m)) {
                self.macros.remove(*name);
            }
            for (name, value) in new.iter().filter(|m| !old.contains(m)) {
                let mut value = tokenize(value, loc.file, Syntax::default());
                value.retain(|t| t.kind != Kind::Eof);
                self.macros.insert((*name).into(), Macro::Object(Rc::new(value)));
            }
        }
        self.targets.push(TargetPragma { at: self.emitted, cpu, clang, text: spell(line), loc });
        Ok(())
    }

    /// `#pragma weak name`, or `#pragma weak name = target`, the macros of
    /// the names replaced as clang does; one with anything else is left, as
    /// GCC and clang leave it with a warning.
    fn pragma_weak(&mut self, args: &[Token], loc: Loc) {
        let Ok(args) = self.expand_all(args.to_vec()) else { return };
        let (name, target) = match args.as_slice() {
            [name] => (name, None),
            [name, equal, target] if equal.is("=") => (name, Some(target)),
            _ => return,
        };
        if [Some(name), target].into_iter().flatten().all(|t| t.kind == Kind::Ident) {
            self.weaks.push(WeakPragma { name: name.text.clone(), target: target.map(|t| t.text.clone()), loc });
        }
    }

    /// `#pragma push_macro("name")` keeps the definition of a macro, or that
    /// it has none; `#pragma pop_macro("name")` gives back the last one kept
    /// (nothing when there is none, as with clang).
    fn pragma_macro(&mut self, push: bool, args: &[Token]) {
        let [open, name, close] = args else { return };
        let Some(name) = name.text.strip_prefix('"').and_then(|n| n.strip_suffix('"')) else { return };
        if !open.is("(") || !close.is(")") {
            return;
        }
        let name: Rc<str> = name.into();
        if push {
            let had = self.macros.get(&name).cloned();
            self.pushed_macros.entry(name).or_default().push(had);
        } else if let Some(had) = self.pushed_macros.get_mut(&name).and_then(Vec::pop) {
            match had {
                Some(m) => self.macros.insert(name, m),
                None => self.macros.remove(&name),
            };
        }
    }

    /// `#pragma GCC visibility push(hidden)`: the visibility of the symbols
    /// declared from there to the `pop` that ends it, unless their own
    /// attribute says another.
    fn visibility_pragma(&mut self, args: &[Token], loc: Loc) -> Result<()> {
        let text = match args {
            [pop] if pop.is("pop") => {
                if self.visibility_stack.pop().is_none() {
                    return err(loc, "#pragma GCC visibility pop, with no push before it");
                }
                "pop".to_string()
            }
            [push, open, what, close] if push.is("push") && open.is("(") && close.is(")") => {
                let hidden = match &*what.text {
                    "hidden" | "internal" => true,
                    "default" | "protected" => false,
                    _ => return err(loc, "the visibility is default, hidden, internal or protected"),
                };
                self.visibility_stack.push(hidden);
                format!("push({})", what.text)
            }
            _ => return err(loc, "#pragma GCC visibility is followed by push(hidden), push(default) or pop"),
        };
        self.visibilities.push((self.emitted, self.visibility_stack.last().copied(), text));
        Ok(())
    }

    /// `#pragma pack`, whose macros are expanded, as clang reads it: `(n)`
    /// sets the packing and `()` ends it; `(push)` saves the one in force,
    /// with a name in `(push, name)`; `(pop)` takes the last one saved back,
    /// `(pop, name)` the last one of that name, with all those saved since
    /// (nothing when there is none). `(push, n)`, `(push, name, n)`, `(pop,
    /// n)` and `(pop, name, n)` then set another. Anything else changes
    /// nothing, a number that is neither 0 nor a power of two up to 16 with
    /// it.
    fn pragma_pack(&mut self, args: &[Token]) {
        let Ok(args) = self.expand_all(args.to_vec()) else { return };
        let [open, args @ .., close] = &args[..] else { return };
        if !open.is("(") || !close.is(")") {
            return;
        }
        let number = |t: &Token| match parse_int(&t.text) {
            Some((n, ..)) if t.kind == Kind::Number && (n == 0 || n <= 16 && n.is_power_of_two()) => Some(n),
            _ => None,
        };
        let mut pack = self.pack;
        match args {
            [] => pack = 0,
            [n] if n.kind == Kind::Number => match number(n) {
                Some(n) => pack = n,
                None => return,
            },
            [action, rest @ ..] if action.is("push") || action.is("pop") => {
                let (name, rest) = match rest {
                    [comma, name, rest @ ..] if comma.is(",") && name.kind == Kind::Ident => {
                        (Some(name.text.clone()), rest)
                    }
                    _ => (None, rest),
                };
                let set = match rest {
                    [] => None,
                    [comma, n] if comma.is(",") => match number(n) {
                        Some(n) => Some(n),
                        None => return,
                    },
                    _ => return,
                };
                let stack = &mut self.pack_stack;
                if action.is("push") {
                    stack.push((name, pack));
                } else {
                    let at = match name {
                        Some(_) => stack.iter().rposition(|(n, _)| *n == name),
                        None => stack.len().checked_sub(1),
                    };
                    if let Some(at) = at {
                        pack = stack[at].1;
                        stack.truncate(at);
                    }
                }
                pack = set.unwrap_or(pack);
            }
            _ => return,
        }
        if pack != self.pack {
            self.pack = pack;
            self.packs.push((self.emitted, pack));
        }
    }

    /// Skips the lines of a conditional branch not taken, up to the `#elif`,
    /// `#else` or `#endif` that ends it, which is left to read.
    fn skip(&mut self) -> Result<()> {
        let mut depth = 0;
        while let Some(t) = self.input.pop() {
            if t.kind == Kind::Eof {
                self.input.push(t);
                return Ok(());
            }
            if !(t.bol && t.is_hash()) {
                continue;
            }
            let Some(name) = self.input.last().filter(|n| !n.bol) else { continue };
            match &*name.text {
                "if" | "ifdef" | "ifndef" => depth += 1,
                "elif" | "elifdef" | "elifndef" | "else" if depth == 0 => {
                    self.input.push(t);
                    return Ok(());
                }
                "endif" => {
                    if depth == 0 {
                        self.input.push(t);
                        return Ok(());
                    }
                    depth -= 1;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn define(&mut self, line: &[Token]) -> Result<()> {
        let Some(name) = line.get(1).filter(|t| t.kind == Kind::Ident) else {
            return err(line[0].loc, "#define needs the name of a macro");
        };
        if &*name.text == "defined" {
            return err(name.loc, "'defined' cannot be a macro");
        }
        let m = if line.get(2).is_some_and(|t| t.is("(") && !t.space) {
            let mut params = vec![];
            let mut variadic = false;
            let mut i = 3;
            loop {
                let Some(t) = line.get(i) else { return err(name.loc, "missing ')' in the parameters of the macro") };
                if t.is(")") && params.is_empty() && !variadic {
                    i += 1;
                    break;
                }
                if t.is("...") {
                    params.push("__VA_ARGS__".into());
                    variadic = true;
                } else if t.kind == Kind::Ident {
                    params.push(t.text.clone());
                    if line.get(i + 1).is_some_and(|t| t.is("...")) {
                        variadic = true;
                        i += 1;
                    }
                } else {
                    return err(t.loc, "expected the name of a parameter");
                }
                i += 1;
                match line.get(i) {
                    Some(t) if t.is(")") => {
                        i += 1;
                        break;
                    }
                    Some(t) if t.is(",") && !variadic => i += 1,
                    _ => return err(t.loc, "expected ',' or ')' in the parameters of the macro"),
                }
            }
            let body = line[i..].to_vec();
            Macro::Function(Rc::new(FuncMacro { params, variadic, body }))
        } else {
            Macro::Object(Rc::new(line[2..].to_vec()))
        };
        // The headers of the GNU C library define `__attribute__(x)` as
        // nothing for a compiler that is not GCC, and every attribute after
        // them would be lost: those that pack or align a structure with
        // them. The parser reads attributes, so they stay.
        if matches!(&*name.text, "__attribute__" | "__attribute")
            && matches!(&m, Macro::Function(f) if f.body.is_empty())
        {
            return Ok(());
        }
        self.macros.insert(name.text.clone(), m);
        Ok(())
    }

    /// Expands a macro if `tok` names one that may expand here; its expansion
    /// is then on top of the input.
    fn expand(&mut self, tok: &Token) -> Result<bool> {
        let Some(m) = self.macros.get(&tok.text).cloned() else { return Ok(false) };
        let id = self.name_id(&tok.text);
        if contains(&tok.hide, id) {
            return Ok(false);
        }
        let own: HideSet = Some(Rc::new(vec![id]));
        let result = match m {
            Macro::Object(body) => {
                let hs = union(&tok.hide, &own);
                body.iter().map(|b| Token { hide: union(&b.hide, &hs), ..b.clone() }).collect()
            }
            Macro::Function(fm) => {
                if !self.peek_is("(") {
                    return Ok(false);
                }
                let (args, rparen) = self.collect_args(&fm, tok)?;
                let hs = union(&intersect(&tok.hide, &rparen.hide), &own);
                let body = self.subst(&fm, &args)?;
                body.into_iter().map(|b| Token { hide: union(&b.hide, &hs), ..b }).collect()
            }
            Macro::File => {
                let name = self.file_name(tok);
                vec![string_token(&name, tok.loc)]
            }
            Macro::FileName => {
                let name = self.file_name(tok);
                vec![string_token(name.rsplit('/').next().unwrap_or(&name), tok.loc)]
            }
            Macro::BaseFile => vec![string_token(&self.map.files[self.main as usize].name, tok.loc)],
            Macro::Line => {
                let line = self.map.place(Loc { file: self.current_file(), ..tok.loc }).1;
                vec![number(line.to_string(), tok.loc)]
            }
            Macro::Counter => {
                self.counter += 1;
                vec![number((self.counter - 1).to_string(), tok.loc)]
            }
            Macro::IncludeLevel => {
                // The main file waits under that of the options.
                let options = self.files.iter().any(|f| self.map.files[f.file as usize].name == "<built-in>");
                let level = self.files.len().saturating_sub(1 + usize::from(options));
                vec![number(level.to_string(), tok.loc)]
            }
            Macro::HasInclude(next) => {
                let args = self.raw_parens(tok)?;
                let (name, quoted) = self.header_name(&args, tok.loc)?;
                let found = self.find_include(&name, quoted, next).is_some();
                vec![number((found as u32).to_string(), tok.loc)]
            }
            Macro::HasNothing => {
                if !self.peek_is("(") {
                    return Ok(false);
                }
                self.raw_parens(tok)?;
                vec![number("0".into(), tok.loc)]
            }
            Macro::HasAttribute | Macro::HasBuiltin => {
                if !self.peek_is("(") {
                    return Ok(false);
                }
                let args = self.raw_parens(tok)?;
                let has = match &args[..] {
                    [name] if matches!(m, Macro::HasBuiltin) => has::builtin(&name.text, self.target),
                    [name] => has::attribute(&name.text, self.target),
                    _ => false,
                };
                vec![number((has as u32).to_string(), tok.loc)]
            }
            Macro::HasCAttribute => {
                let args = self.raw_parens(tok)?;
                vec![number(c_attribute(&args, self.target).to_string(), tok.loc)]
            }
            Macro::HasEmbed => {
                let args = self.raw_parens(tok)?;
                let v = match self.embedded(&args, tok.loc) {
                    Ok(Some(e)) if e.bytes.is_empty() => 2,
                    Ok(Some(_)) => 1,
                    Ok(None) | Err(_) => 0,
                };
                vec![number(v.to_string(), tok.loc)]
            }
        };
        let mut result: Vec<Token> = result;
        for (i, t) in result.iter_mut().enumerate() {
            t.loc = tok.loc;
            t.bol = false;
            if i == 0 {
                t.space = tok.space || tok.bol;
            }
        }
        self.input.extend(result.into_iter().rev());
        Ok(true)
    }

    /// The tokens between parentheses after a builtin macro, unexpanded.
    fn raw_parens(&mut self, tok: &Token) -> Result<Vec<Token>> {
        if !self.peek_is("(") {
            return err(tok.loc, format!("expected '(' after {}", tok.text));
        }
        self.input.pop();
        let mut depth = 0;
        let mut out = vec![];
        loop {
            let Some(t) = self.input.pop().filter(|t| t.kind != Kind::Eof) else {
                return err(tok.loc, format!("unterminated {}", tok.text));
            };
            if t.kind == Kind::Comment {
                continue;
            }
            if t.is(")") {
                if depth == 0 {
                    return Ok(out);
                }
                depth -= 1;
            } else if t.is("(") {
                depth += 1;
            }
            out.push(t);
        }
    }

    /// The arguments of a function-like macro, those of variable number
    /// left out when nothing gives them; the input is at its `(`.
    fn collect_args(&mut self, fm: &FuncMacro, tok: &Token) -> Result<(Vec<Vec<Token>>, Token)> {
        self.input.pop();
        let mut args = vec![];
        let mut cur = vec![];
        let mut depth = 0;
        let rparen = loop {
            let Some(mut t) = self.input.pop() else { return err(tok.loc, "unterminated call of a macro") };
            if t.kind == Kind::Eof {
                return err(tok.loc, format!("unterminated call of the macro {}", tok.text));
            }
            if t.kind == Kind::Comment {
                continue;
            }
            if t.bol && t.is_hash() {
                // These act on the tokens after them, which the macro places.
                if let [.., next, what, pragma] = &self.input[..]
                    && pragma.is("pragma")
                    && !what.bol
                    && (what.is("pack") || what.is("STDC") || what.is("clang") && next.is("fp"))
                {
                    let text = format!("#pragma {} among the arguments of a macro (_Pragma can be there)", what.text);
                    return err(t.loc, text);
                }
                self.directive(t)?;
                continue;
            }
            if depth == 0 && t.is(")") {
                args.push(std::mem::take(&mut cur));
                break t;
            }
            if depth == 0 && t.is(",") && !(fm.variadic && args.len() + 1 == fm.params.len()) {
                args.push(std::mem::take(&mut cur));
                continue;
            }
            if t.is("(") {
                depth += 1;
            } else if t.is(")") {
                depth -= 1;
            }
            if t.bol {
                t.space = true;
                t.bol = false;
            }
            cur.push(t);
        };
        if fm.params.is_empty() && args.len() == 1 && args[0].is_empty() {
            args.clear();
        }
        // `f()` of a macro with no other parameter gives none, but for ISO C.
        if fm.variadic && args.len() == 1 && args[0].is_empty() && fm.params.len() == 1 {
            let strict = self.macros.contains_key("__STRICT_ANSI__");
            args.truncate(strict as usize);
        }
        if args.len() != fm.params.len() && !(fm.variadic && args.len() + 1 == fm.params.len()) {
            return err(
                tok.loc,
                format!("the macro {} takes {} arguments, given {}", tok.text, fm.params.len(), args.len()),
            );
        }
        Ok((args, rparen))
    }

    /// Fully expands a list of tokens, alone.
    fn expand_all(&mut self, tokens: Vec<Token>) -> Result<Vec<Token>> {
        self.expand_alone(tokens, false)
    }

    /// The same, in the condition of an `#if` when `condition`: the name that
    /// a `defined` a macro gives asks for is not expanded, as with GCC and
    /// clang (C17 6.10.1p4 leaves it undefined; the headers of MinGW-w64
    /// count on it).
    fn expand_alone(&mut self, tokens: Vec<Token>, condition: bool) -> Result<Vec<Token>> {
        if self.nesting >= MAX_MACROS {
            let loc = tokens.first().map_or(Loc { file: 0, line: 0, col: 0 }, |t| t.loc);
            return err(loc, "macros are nested too deeply here");
        }
        self.nesting += 1;
        let saved = std::mem::take(&mut self.input);
        self.input.push(Token::eof(Loc { file: SENTINEL, line: 0, col: 0 }));
        self.input.extend(tokens.into_iter().rev());
        let mut out = vec![];
        let r = loop {
            match self.next() {
                Ok(t) if t.kind == Kind::Eof => break Ok(()),
                Ok(t) => {
                    let defined = condition && t.kind == Kind::Ident && &*t.text == "defined";
                    out.push(t);
                    if defined {
                        out.extend(self.input.pop_if(|t| t.is("(")));
                        out.extend(self.input.pop_if(|t| t.kind == Kind::Ident));
                    }
                }
                Err(e) => break Err(e),
            }
        };
        self.input = saved;
        self.nesting -= 1;
        r.map(|_| out)
    }

    /// The two tokens around `##` as one. In assembly, those that make no
    /// token stay two.
    fn paste(&self, a: &Token, b: &Token) -> Result<Vec<Token>> {
        let text = format!("{}{}", a.text, b.text);
        let toks = tokenize(&text, a.loc.file, self.joined());
        if toks.len() != 1 {
            if self.syntax.assembler {
                return Ok(vec![a.clone(), b.clone()]);
            }
            return err(a.loc, format!("pasting \"{}\" and \"{}\" does not give a valid token", a.text, b.text));
        }
        Ok(vec![Token { kind: toks[0].kind, text: toks[0].text.clone(), ..a.clone() }])
    }

    /// The body of a function-like macro with its arguments in place.
    fn subst(&mut self, fm: &FuncMacro, args: &[Vec<Token>]) -> Result<Vec<Token>> {
        // The variable arguments that nothing gives, not even empty ones.
        let absent = args.len() < fm.params.len();
        let completed;
        let args = if absent {
            completed = [args, &[vec![]]].concat();
            &completed
        } else {
            args
        };
        let param = |t: &Token| -> Option<usize> {
            if t.kind != Kind::Ident {
                return None;
            }
            fm.params.iter().position(|p| *p == t.text)
        };
        let mut expanded: Vec<Option<Vec<Token>>> = vec![None; args.len()];
        let with_opt;
        let mut body = &fm.body;
        if fm.variadic && body.iter().any(|t| t.kind == Kind::Ident && &*t.text == "__VA_OPT__") {
            let last = args.len() - 1;
            let e = self.expand_all(args[last].clone())?;
            // `#__VA_OPT__(...)` spells what is between the parentheses with
            // the arguments in place.
            with_opt = va_opt(body, !e.is_empty(), |inner| {
                let inner = FuncMacro { params: fm.params.clone(), variadic: true, body: inner.to_vec() };
                Ok(spell(&self.subst(&inner, args)?))
            })?;
            expanded[last] = Some(e);
            body = &with_opt;
        }
        let mut out: Vec<Token> = vec![];
        let mut emptied = false;
        let mut i = 0;
        while i < body.len() {
            let t = &body[i];
            if t.is_hash()
                && let Some(p) = body.get(i + 1).and_then(param)
            {
                let mut s = string_token("", t.loc);
                s.text = stringized(&args[p]).into();
                s.space = t.space;
                out.push(s);
                i += 2;
                continue;
            }
            // GNU: `, ## __VA_ARGS__` drops the comma when there are no
            // variable arguments; an empty one keeps it.
            if t.is(",")
                && body.get(i + 1).is_some_and(|n| n.is_paste())
                && let Some(p) = body.get(i + 2).and_then(param)
                && fm.variadic
                && p + 1 == fm.params.len()
            {
                if !absent {
                    out.push(Token { space: std::mem::take(&mut emptied) || t.space, ..t.clone() });
                    if body.get(i + 3).is_some_and(|n| n.is_paste()) {
                        i += 2;
                        continue;
                    }
                    // As beside any `##`, their macros are not expanded
                    // yet: the macro they go to may paste them.
                    let start = out.len();
                    out.extend(args[p].iter().cloned());
                    if let Some(first) = out.get_mut(start) {
                        first.space = false;
                    }
                }
                i += 3;
                continue;
            }
            if t.is_paste() {
                let Some(rhs) = body.get(i + 1) else { return err(t.loc, "'##' cannot end a macro") };
                if out.is_empty() {
                    return err(t.loc, "'##' cannot start a macro");
                }
                if let Some(p) = param(rhs) {
                    if let Some((first, rest)) = args[p].split_first() {
                        let last = out.pop().expect("checked");
                        out.extend(self.paste(&last, &Token { space: false, ..first.clone() })?);
                        out.extend(rest.iter().cloned());
                    }
                } else {
                    let last = out.pop().expect("checked");
                    out.extend(self.paste(&last, rhs)?);
                }
                i += 2;
                continue;
            }
            if let Some(p) = param(t) {
                if body.get(i + 1).is_some_and(|n| n.is_paste()) {
                    if args[p].is_empty() {
                        // An empty argument before `##`: the right side stays.
                        let start = out.len();
                        match body.get(i + 2) {
                            Some(rhs) => match param(rhs) {
                                Some(q) => out.extend(args[q].iter().cloned()),
                                None => out.push(rhs.clone()),
                            },
                            None => return err(t.loc, "'##' cannot end a macro"),
                        }
                        if let Some(first) = out.get_mut(start) {
                            first.space = t.space;
                        }
                        i += 3;
                    } else {
                        let start = out.len();
                        out.extend(args[p].iter().cloned());
                        out[start].space = t.space;
                        i += 1;
                    }
                    continue;
                }
                if expanded[p].is_none() {
                    expanded[p] = Some(self.expand_all(args[p].clone())?);
                }
                let e = expanded[p].as_ref().expect("set");
                let start = out.len();
                out.extend(e.iter().cloned());
                match out.get_mut(start) {
                    Some(first) => first.space = std::mem::take(&mut emptied) || t.space,
                    None => emptied |= t.space,
                }
                i += 1;
                continue;
            }
            // The space before an argument of no tokens is still there.
            out.push(Token { space: std::mem::take(&mut emptied) || t.space, ..t.clone() });
            i += 1;
        }
        Ok(out)
    }

    /// The name of a header and whether it was quoted, from the tokens after
    /// `#include` (or in `__has_include`).
    fn header_name(&mut self, toks: &[Token], loc: Loc) -> Result<(String, bool)> {
        let Some(first) = toks.first() else { return err(loc, "expected the name of a header") };
        if first.kind == Kind::Str && !first.text.starts_with(['L', 'u', 'U']) {
            return Ok((first.text[1..first.text.len() - 1].to_string(), true));
        }
        if first.is("<") {
            let Some(end) = toks.iter().position(|t| t.is(">")) else {
                return err(first.loc, "expected '>' after the name of a header");
            };
            return Ok((spell(&toks[1..end]), false));
        }
        let expanded = self.expand_all(toks.to_vec())?;
        if expanded.first().is_some_and(|t| t.kind == Kind::Str || t.is("<")) {
            return self.header_name(&expanded, loc);
        }
        err(first.loc, "expected \"file\" or <file> after #include")
    }

    /// Finds a header: the path and the index of the search directory.
    fn find_include(&self, name: &str, quoted: bool, next: bool) -> Option<(Option<PathBuf>, Option<usize>, String)> {
        if Path::new(name).is_absolute() {
            let p = PathBuf::from(name);
            return p.is_file().then(|| (Some(p), None, name.to_string()));
        }
        let cur = self.files.last();
        if quoted && !next {
            let dir = cur.and_then(|f| self.map.files[f.file as usize].path.as_ref()).and_then(|p| p.parent());
            if let Some(dir) = dir {
                let p = dir.join(name);
                if p.is_file() {
                    let shown = p.display().to_string();
                    return Some((Some(p), cur.and_then(|f| f.dir), shown));
                }
            }
            for dir in &self.quote {
                let p = dir.join(name);
                if p.is_file() {
                    let shown = p.display().to_string();
                    return Some((Some(p), None, shown));
                }
            }
        }
        let start = if next { cur.and_then(|f| f.dir).map_or(0, |d| d + 1) } else { 0 };
        for (i, dir) in self.search.iter().enumerate().skip(start) {
            match dir {
                SearchDir::Builtin => {
                    if BUILTIN_HEADERS.iter().any(|h| h.0 == name) {
                        return Some((None, Some(i), format!("<ryvex>/{name}")));
                    }
                }
                SearchDir::Processor { x86, windows } => {
                    let (table, dir) = if *x86 { (X86_HEADERS, "x86") } else { (AARCH64_HEADERS, "aarch64") };
                    let own = matches!(name, "intrin.h" | "arm64_neon.h");
                    if table.iter().any(|h| h.0 == name) && (*windows || !own) {
                        return Some((None, Some(i), format!("<ryvex-{dir}>/{name}")));
                    }
                }
                SearchDir::Compat => {
                    if COMPAT_HEADERS.iter().any(|h| h.0 == name) {
                        return Some((None, Some(i), format!("<ryvex-compat>/{name}")));
                    }
                }
                SearchDir::Libc => {
                    if self.libc.iter().any(|h| h.0 == name) {
                        return Some((None, Some(i), format!("<ryvex-libc>/{name}")));
                    }
                }
                SearchDir::Glibc => {
                    if GLIBC_HEADERS.iter().any(|h| h.0 == name) {
                        return Some((None, Some(i), format!("<ryvex-glibc>/{name}")));
                    }
                }
                SearchDir::Front => {
                    if FRONT_HEADERS.iter().any(|h| h.0 == name) {
                        return Some((None, Some(i), format!("<ryvex-front>/{name}")));
                    }
                }
                SearchDir::Path(d) => {
                    let p = d.join(name);
                    if p.is_file() {
                        return Some((Some(p.clone()), Some(i), p.display().to_string()));
                    }
                }
            }
        }
        None
    }

    /// Whether a directory of `search` is one of the system: after those of
    /// `-I`, or one of them that is there too, which GCC and clang leave out.
    fn is_system(&self, dir: usize) -> bool {
        let same = |a: &SearchDir, b: &SearchDir| matches!((a, b), (SearchDir::Path(a), SearchDir::Path(b)) if a == b);
        dir >= self.first_system || self.search[self.first_system..].iter().any(|d| same(d, &self.search[dir]))
    }

    fn include(&mut self, line: &[Token], next: bool) -> Result<()> {
        let loc = line[0].loc;
        let (name, quoted) = self.header_name(&line[1..], loc)?;
        let Some((path, dir, shown)) = self.find_include(&name, quoted, next) else {
            return match (&self.missing_system, quoted) {
                (Some(why), false) => err(line[1].loc, format!("'{name}' file not found ({why})")),
                _ => err(line[1].loc, format!("'{name}' file not found")),
            };
        };
        if self.files.len() > 200 {
            return err(loc, "#include nested too deeply");
        }
        let key = path.clone().unwrap_or_else(|| PathBuf::from(&shown));
        if self.once.contains(&key) {
            return Ok(());
        }
        // What a header of the system includes is of the system too, wherever
        // it is, as with GCC and clang.
        let system = self.map.files.get(self.current_file() as usize).is_some_and(|f| f.system)
            || dir.is_some_and(|d| self.is_system(d));
        if let Some(c) = self.cache.get(&key) {
            if c.guard.as_ref().is_some_and(|g| self.macros.contains_key(g)) {
                return Ok(());
            }
            let (file, tokens) = (c.file, c.tokens.clone());
            // Read by the program too, it is of the program.
            self.map.files[file as usize].system &= system;
            self.push_file(file, tokens, dir);
            return Ok(());
        }
        let text: Rc<str> = match &path {
            Some(p) => match std::fs::read(p) {
                Ok(bytes) => source_text(&bytes).into(),
                Err(e) => return err(line[1].loc, format!("cannot read {}: {e}", p.display())),
            },
            None => {
                let table = match dir.map(|i| &self.search[i]) {
                    Some(SearchDir::Processor { x86: true, .. }) => X86_HEADERS,
                    Some(SearchDir::Processor { .. }) => AARCH64_HEADERS,
                    Some(SearchDir::Compat) => COMPAT_HEADERS,
                    Some(SearchDir::Libc) => self.libc,
                    Some(SearchDir::Glibc) => GLIBC_HEADERS,
                    Some(SearchDir::Front) => FRONT_HEADERS,
                    _ => BUILTIN_HEADERS,
                };
                table.iter().find(|h| h.0 == name).expect("found").1.into()
            }
        };
        if self.foreign_header.is_none() {
            let inside = |p: &&PathBuf| self.foreign.as_ref().is_some_and(|dir| p.starts_with(dir));
            self.foreign_header = path.as_ref().filter(inside).cloned();
        }
        let file = self.map.add(shown, path, text.clone());
        self.map.files[file as usize].system = system;
        let tokens = Rc::new(tokenize(&text, file, self.syntax));
        let guard = include_guard(&tokens);
        self.cache.insert(key, Cached { file, tokens: tokens.clone(), guard });
        self.push_file(file, tokens, dir);
        Ok(())
    }

    /// `#embed` (C23): the bytes of a resource, found as `#include` finds a
    /// header, as integer constants separated by commas, with what its
    /// parameters say (`limit`, `prefix`, `suffix`, `if_empty`, and the
    /// `offset` of GNU and clang).
    fn embed(&mut self, line: &[Token], loc: Loc) -> Result<()> {
        let Some(e) = self.embedded(&line[1..], loc)? else {
            let shown = line.get(1).map_or(String::new(), |t| t.text.to_string());
            return err(line.get(1).map_or(loc, |t| t.loc), format!("'{shown}' resource not found"));
        };
        let mut out: Vec<Token> = vec![];
        if e.bytes.is_empty() {
            out.extend(e.if_empty);
        } else {
            out.extend(e.prefix);
            for (i, b) in e.bytes.iter().enumerate() {
                if i > 0 {
                    out.push(Token { kind: Kind::Punct, text: ",".into(), loc, bol: false, space: false, hide: None });
                }
                out.push(number(b.to_string(), loc));
            }
            out.extend(e.suffix);
        }
        if let Some(first) = out.first_mut() {
            first.space = true;
        }
        for t in &mut out {
            t.bol = false;
        }
        self.input.extend(out.into_iter().rev());
        Ok(())
    }

    /// The resource of `#embed` or `__has_embed` and its parameters, from
    /// the tokens after the directive; none when it is not found.
    fn embedded(&mut self, toks: &[Token], loc: Loc) -> Result<Option<Embedded>> {
        let (name, quoted) = self.header_name(toks, loc)?;
        let mut rest = match toks.first() {
            Some(t) if t.is("<") => &toks[toks.iter().position(|t| t.is(">")).map_or(toks.len(), |i| i + 1)..],
            Some(t) if t.kind == Kind::Str => &toks[1..],
            _ => &[][..],
        };
        let mut e = Embedded { bytes: vec![], prefix: vec![], suffix: vec![], if_empty: vec![] };
        let (mut limit, mut offset) = (None, 0usize);
        while let Some(t) = rest.first() {
            let (vendor, pname, after) =
                if rest.get(1).is_some_and(|c| c.is(":")) && rest.get(2).is_some_and(|c| c.is(":")) {
                    (Some(t.text.trim_matches('_')), rest.get(3), 4)
                } else {
                    (None, Some(t), 1)
                };
            let Some(pname) = pname.filter(|p| p.kind == Kind::Ident) else {
                return err(t.loc, format!("expected a parameter of #embed before '{}'", t.text));
            };
            rest = &rest[after..];
            // The tokens of its parentheses.
            let mut args = vec![];
            if rest.first().is_some_and(|t| t.is("(")) {
                let mut depth = 0;
                let mut i = 0;
                loop {
                    let Some(t) = rest.get(i) else { return err(pname.loc, "unbalanced parentheses in #embed") };
                    if t.is("(") {
                        depth += 1;
                    } else if t.is(")") {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    if i > 0 {
                        args.push(t.clone());
                    }
                    i += 1;
                }
                rest = &rest[i + 1..];
            }
            let count = |pp: &mut Preprocessor, args: &[Token]| -> Result<usize> {
                let toks = pp.expand_all(args.to_vec())?;
                let mut x =
                    IfExpr { toks: &toks, pos: 0, loc: pname.loc, chars_unsigned: pp.chars_unsigned, nesting: 0 };
                let v = x.expr()?;
                if x.pos < toks.len() || v.0 < 0 {
                    return err(pname.loc, format!("the parameter {} of #embed is a count", pname.text));
                }
                Ok(v.0 as usize)
            };
            match (vendor, pname.text.trim_matches('_')) {
                (None, "limit") => limit = Some(count(self, &args)?),
                (None, "prefix") => e.prefix = args,
                (None, "suffix") => e.suffix = args,
                (None, "if_empty") => e.if_empty = args,
                (Some("gnu" | "clang"), "offset") => offset = count(self, &args)?,
                _ => return err(pname.loc, format!("unknown parameter '{}' of #embed", pname.text)),
            }
        }
        let Some((path, _, shown)) = self.find_include(&name, quoted, false) else { return Ok(None) };
        let Some(path) = path else { return Ok(None) };
        let bytes =
            std::fs::read(&path).map_err(|why| Error::new(loc, format!("cannot read {}: {why}", path.display())))?;
        let end = limit.map_or(bytes.len(), |l| offset.saturating_add(l).min(bytes.len()));
        e.bytes = bytes.get(offset.min(end)..end).unwrap_or_default().to_vec();
        // A file of the unit, for the rules of make.
        if !self.map.files.iter().any(|f| f.path.as_deref() == Some(path.as_path())) {
            self.map.add(shown, Some(path), Rc::from(""));
        }
        Ok(Some(e))
    }

    fn eval_if(&mut self, line: &[Token], loc: Loc) -> Result<bool> {
        if line.is_empty() {
            return err(loc, "#if with no expression");
        }
        let toks = self.replace_defined(line)?;
        let toks = self.expand_alone(toks, true)?;
        let mut toks = self.replace_defined(&toks)?;
        // C23: `true` and `false` are words of the language, 1 and 0 here.
        if self.c23 {
            for t in &mut toks {
                if t.kind == Kind::Ident && matches!(&*t.text, "true" | "false") {
                    *t = number(((&*t.text == "true") as u32).to_string(), t.loc);
                }
            }
        }
        let mut e = IfExpr { toks: &toks, pos: 0, loc, chars_unsigned: self.chars_unsigned, nesting: 0 };
        let v = e.expr()?;
        if e.pos < toks.len() {
            return err(toks[e.pos].loc, format!("unexpected '{}' in #if", toks[e.pos].text));
        }
        Ok(v.0 != 0)
    }

    /// Replaces `defined X` and `defined(X)` by 1 or 0.
    fn replace_defined(&self, line: &[Token]) -> Result<Vec<Token>> {
        let mut out = vec![];
        let mut i = 0;
        while i < line.len() {
            let t = &line[i];
            if t.kind == Kind::Ident && &*t.text == "defined" {
                let (name, len) = if line.get(i + 1).is_some_and(|t| t.is("(")) {
                    match (line.get(i + 2), line.get(i + 3)) {
                        (Some(n), Some(c)) if n.kind == Kind::Ident && c.is(")") => (n, 4),
                        _ => return err(t.loc, "expected 'defined(NAME)'"),
                    }
                } else {
                    match line.get(i + 1) {
                        Some(n) if n.kind == Kind::Ident => (n, 2),
                        _ => return err(t.loc, "expected a name after 'defined'"),
                    }
                };
                let v = self.macros.contains_key(&name.text) as u32;
                out.push(number(v.to_string(), t.loc));
                i += len;
                continue;
            }
            out.push(t.clone());
            i += 1;
        }
        Ok(out)
    }
}

/// What a pragma of the contraction of products says: `STDC FP_CONTRACT
/// ON`, `OFF` or `DEFAULT` (`None`), or `clang fp contract(on|off|fast)`
/// (`fast` being `fast-honor-pragmas`, which a pragma may change) among
/// the other clauses of `clang fp`.
/// `None` for another pragma, or a value clang ignores.
fn contract_pragma(line: &[Token]) -> Option<Option<FpContract>> {
    let words: Vec<&str> = line.iter().map(|t| &*t.text).collect();
    match words.as_slice() {
        ["STDC", "FP_CONTRACT", "ON"] => Some(Some(FpContract::On)),
        ["STDC", "FP_CONTRACT", "OFF"] => Some(Some(FpContract::Off)),
        ["STDC", "FP_CONTRACT", "DEFAULT"] => Some(None),
        ["clang", "fp", clauses @ ..] => {
            let at = clauses.windows(2).position(|w| w == ["contract", "("])? + 2;
            let end = at + clauses[at..].iter().position(|w| *w == ")")?;
            match clauses[at..end].concat().as_str() {
                "on" => Some(Some(FpContract::On)),
                "off" => Some(Some(FpContract::Off)),
                "fast" | "fast-honor-pragmas" => Some(Some(FpContract::FastHonorPragmas)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The macro that guards a whole file, if it has the usual shape.
fn include_guard(tokens: &[Token]) -> Option<Rc<str>> {
    let dir = |i: usize, name: &str| tokens.get(i).is_some_and(|t| t.bol && t.is_hash()) && tokens[i + 1].is(name);
    if !dir(0, "ifndef") || tokens.len() < 6 {
        return None;
    }
    let guard = tokens[2].text.clone();
    if !(dir(3, "define") && tokens[5].text == guard) {
        return None;
    }
    let mut depth = 0;
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i].bol && tokens[i].is_hash() && i + 1 < tokens.len() {
            match &*tokens[i + 1].text {
                "if" | "ifdef" | "ifndef" => depth += 1,
                "endif" => {
                    depth -= 1;
                    if depth == 0 {
                        // Only the end of the file may follow.
                        let rest = &tokens[i + 2..];
                        return rest.iter().all(|t| !t.bol).then_some(guard);
                    }
                }
                "else" | "elif" if depth == 1 => return None,
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// Parses an integer constant of the preprocessor or the parser: its value
/// and whether it is unsigned. `None` if it is not an integer.
pub fn parse_int(text: &str) -> Option<(u64, bool, usize)> {
    let (value, unsigned, longs) = parse_wide_int(text)?;
    Some((u64::try_from(value).ok()?, unsigned, longs))
}

/// [`parse_int`] of a constant of up to 128 bits, as those of `_BitInt`.
pub fn parse_wide_int(text: &str) -> Option<(u128, bool, usize)> {
    // The separators of digits of C23 (`1'000`) say nothing of the value.
    let lower = text.to_ascii_lowercase().replace('\'', "");
    let (digits, radix) = if let Some(h) = lower.strip_prefix("0x") {
        (h, 16)
    } else if let Some(b) = lower.strip_prefix("0b") {
        (b, 2)
    } else if lower.len() > 1 && lower.starts_with('0') {
        (&lower[1..], 8)
    } else {
        (&lower[..], 10)
    };
    let end = digits.find(|c: char| !c.is_digit(radix)).unwrap_or(digits.len());
    let (num, suffix) = digits.split_at(end);
    if num.is_empty() && radix != 8 {
        return None;
    }
    let value = if num.is_empty() { 0 } else { u128::from_str_radix(num, radix).ok()? };
    let (unsigned, longs) = match suffix {
        "" => (false, 0),
        "u" => (true, 0),
        "l" => (false, 1),
        "ul" | "lu" => (true, 1),
        "ll" => (false, 2),
        "ull" | "llu" => (true, 2),
        _ => return None,
    };
    Some((value, unsigned || radix != 10 && value > i64::MAX as u128, longs))
}

/// The value of a character constant. A wide one is one code unit, which an
/// escape gives as a number: `L'\xffff'` is not a character of UTF-8.
pub fn char_value(text: &str) -> Option<i64> {
    let (prefix, body) = text.split_once('\'')?;
    let body = body.strip_suffix('\'')?;
    if !prefix.is_empty() && prefix != "u8" {
        return Some(unescape_wide(body, 4).first().map_or(0, |&u| u as i64));
    }
    let bytes = unescape(body.as_bytes());
    if prefix.is_empty() {
        // Multi-character constants as GCC computes them.
        let mut v: i64 = 0;
        for &b in &bytes {
            v = (v << 8) | b as i64;
        }
        if bytes.len() == 1 {
            v = bytes[0] as i8 as i64;
        }
        return Some(v as i32 as i64);
    }
    let s = String::from_utf8_lossy(&bytes);
    Some(s.chars().next().map_or(0, |c| c as i64))
}

/// Decodes the escape sequences of the inside of a literal, as bytes.
pub fn unescape(s: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'\\' || i + 1 == s.len() {
            out.push(s[i]);
            i += 1;
            continue;
        }
        i += 1;
        let c = s[i];
        i += 1;
        let v: u32 = match c {
            b'n' => 10,
            b't' => 9,
            b'r' => 13,
            b'a' => 7,
            b'b' => 8,
            b'f' => 12,
            b'v' => 11,
            b'e' | b'E' => 27,
            b'0'..=b'7' => {
                let mut v = (c - b'0') as u32;
                let mut n = 1;
                while n < 3 && i < s.len() && (b'0'..=b'7').contains(&s[i]) {
                    v = v * 8 + (s[i] - b'0') as u32;
                    i += 1;
                    n += 1;
                }
                v
            }
            b'x' => {
                let mut v = 0u32;
                while i < s.len() && s[i].is_ascii_hexdigit() {
                    v = v.wrapping_mul(16) + (s[i] as char).to_digit(16).expect("hex");
                    i += 1;
                }
                v
            }
            b'u' | b'U' => {
                let n = if c == b'u' { 4 } else { 8 };
                let mut v = 0u32;
                for _ in 0..n {
                    if i < s.len() && s[i].is_ascii_hexdigit() {
                        v = v * 16 + (s[i] as char).to_digit(16).expect("hex");
                        i += 1;
                    }
                }
                let mut buf = [0u8; 4];
                out.extend_from_slice(char::from_u32(v).unwrap_or('?').encode_utf8(&mut buf).as_bytes());
                continue;
            }
            other => other as u32,
        };
        out.push(v as u8);
    }
    out
}

/// Decodes the inside of a wide literal into code units.
pub fn unescape_wide(s: &str, elem: u32) -> Vec<u32> {
    let mut out = vec![];
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            let c = b[i + 1];
            i += 2;
            let v = match c {
                b'x' => {
                    let mut v = 0u32;
                    while i < b.len() && b[i].is_ascii_hexdigit() {
                        v = v.wrapping_mul(16) + (b[i] as char).to_digit(16).expect("hex");
                        i += 1;
                    }
                    v
                }
                b'0'..=b'7' => {
                    let mut v = (c - b'0') as u32;
                    let mut n = 1;
                    while n < 3 && i < b.len() && (b'0'..=b'7').contains(&b[i]) {
                        v = v * 8 + (b[i] - b'0') as u32;
                        i += 1;
                        n += 1;
                    }
                    v
                }
                b'u' | b'U' => {
                    let n = if c == b'u' { 4 } else { 8 };
                    let mut v = 0u32;
                    for _ in 0..n {
                        if i < b.len() && b[i].is_ascii_hexdigit() {
                            v = v * 16 + (b[i] as char).to_digit(16).expect("hex");
                            i += 1;
                        }
                    }
                    v
                }
                _ => unescape(&[b'\\', c])[0] as u32,
            };
            push_unit(&mut out, v, elem);
            continue;
        }
        let ch = s[i..].chars().next().expect("char");
        i += ch.len_utf8();
        push_unit(&mut out, ch as u32, elem);
    }
    out
}

fn push_unit(out: &mut Vec<u32>, v: u32, elem: u32) {
    if elem == 2 && v > 0xffff {
        let v = v - 0x10000;
        out.push(0xd800 + (v >> 10));
        out.push(0xdc00 + (v & 0x3ff));
    } else {
        out.push(v);
    }
}

/// The expression of `#if`, over 64-bit integers, signed or unsigned.
struct IfExpr<'a> {
    toks: &'a [Token],
    pos: usize,
    loc: Loc,
    chars_unsigned: bool,
    /// How many operators and parentheses it is in ([`MAX_NESTING`]).
    nesting: u32,
}

type IfVal = (i64, bool);

impl IfExpr<'_> {
    fn peek(&self) -> Option<&Token> {
        self.toks.get(self.pos)
    }

    fn eat(&mut self, s: &str) -> bool {
        if self.peek().is_some_and(|t| t.kind == Kind::Punct && &*t.text == s) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn here(&self) -> Loc {
        self.peek().map_or(self.loc, |t| t.loc)
    }

    fn expr(&mut self) -> Result<IfVal> {
        let mut v = self.cond()?;
        while self.eat(",") {
            v = self.cond()?;
        }
        Ok(v)
    }

    fn nested(&mut self, piece: impl FnOnce(&mut Self) -> Result<IfVal>) -> Result<IfVal> {
        if self.nesting >= MAX_NESTING {
            return err(self.here(), "the expression of #if is nested too deeply here");
        }
        self.nesting += 1;
        let r = piece(self);
        self.nesting -= 1;
        r
    }

    fn cond(&mut self) -> Result<IfVal> {
        let c = self.binary(1)?;
        if !self.eat("?") {
            return Ok(c);
        }
        let a = self.expr()?;
        if !self.eat(":") {
            return err(self.here(), "expected ':' in #if");
        }
        let b = self.nested(Self::cond)?;
        let u = a.1 || b.1;
        Ok((if c.0 != 0 { a.0 } else { b.0 }, u))
    }

    fn binary(&mut self, min: u8) -> Result<IfVal> {
        let mut lhs = self.unary()?;
        loop {
            let Some(t) = self.peek().filter(|t| t.kind == Kind::Punct) else { return Ok(lhs) };
            let prec = match &*t.text {
                "||" => 1,
                "&&" => 2,
                "|" => 3,
                "^" => 4,
                "&" => 5,
                "==" | "!=" => 6,
                "<" | ">" | "<=" | ">=" => 7,
                "<<" | ">>" => 8,
                "+" | "-" => 9,
                "*" | "/" | "%" => 10,
                _ => return Ok(lhs),
            };
            if prec < min {
                return Ok(lhs);
            }
            let op = t.text.clone();
            let loc = t.loc;
            self.pos += 1;
            let rhs = self.binary(prec + 1)?;
            let (a, b) = (lhs.0, rhs.0);
            let u = lhs.1 || rhs.1;
            lhs = match &*op {
                "||" => ((a != 0 || b != 0) as i64, false),
                "&&" => ((a != 0 && b != 0) as i64, false),
                "|" => (a | b, u),
                "^" => (a ^ b, u),
                "&" => (a & b, u),
                "==" => ((a == b) as i64, false),
                "!=" => ((a != b) as i64, false),
                "<" | ">" | "<=" | ">=" => {
                    let ord = if u { (a as u64).cmp(&(b as u64)) } else { a.cmp(&b) };
                    let r = match &*op {
                        "<" => ord.is_lt(),
                        ">" => ord.is_gt(),
                        "<=" => ord.is_le(),
                        _ => ord.is_ge(),
                    };
                    (r as i64, false)
                }
                "<<" => (a.wrapping_shl(b as u32), lhs.1),
                ">>" => (if lhs.1 { ((a as u64) >> (b as u32 & 63)) as i64 } else { a >> (b as u32 & 63) }, lhs.1),
                "+" => (a.wrapping_add(b), u),
                "-" => (a.wrapping_sub(b), u),
                "*" => (a.wrapping_mul(b), u),
                "/" | "%" => {
                    if b == 0 {
                        return err(loc, "division by zero in #if");
                    }
                    let r = if u {
                        let (a, b) = (a as u64, b as u64);
                        (if &*op == "/" { a / b } else { a % b }) as i64
                    } else if &*op == "/" {
                        a.wrapping_div(b)
                    } else {
                        a.wrapping_rem(b)
                    };
                    (r, u)
                }
                _ => unreachable!(),
            };
        }
    }

    fn unary(&mut self) -> Result<IfVal> {
        self.nested(Self::unary_within)
    }

    fn unary_within(&mut self) -> Result<IfVal> {
        let Some(t) = self.peek().cloned() else { return err(self.loc, "#if expression ends too soon") };
        self.pos += 1;
        match t.kind {
            Kind::Punct => match &*t.text {
                "(" => {
                    let v = self.expr()?;
                    if !self.eat(")") {
                        return err(self.here(), "expected ')' in #if");
                    }
                    Ok(v)
                }
                "+" => self.unary(),
                "-" => self.unary().map(|v| (v.0.wrapping_neg(), v.1)),
                "~" => self.unary().map(|v| (!v.0, v.1)),
                "!" => self.unary().map(|v| ((v.0 == 0) as i64, false)),
                _ => err(t.loc, format!("unexpected '{}' in #if", t.text)),
            },
            Kind::Number => match parse_int(&t.text) {
                Some((v, u, _)) => Ok((v as i64, u)),
                None => err(t.loc, format!("invalid integer '{}' in #if", t.text)),
            },
            Kind::Char => match char_value(&t.text) {
                // A negative value is that of one plain character.
                Some(v) if self.chars_unsigned && t.text.starts_with('\'') && (-128..0).contains(&v) => {
                    Ok((v & 0xff, false))
                }
                Some(v) => Ok((v, false)),
                None => err(t.loc, "invalid character constant"),
            },
            // A name that is not a macro is 0.
            Kind::Ident => Ok((0, false)),
            _ => err(t.loc, format!("unexpected '{}' in #if", t.text)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pp(src: &str) -> std::result::Result<String, String> {
        let opts = Options::default();
        let mut p = Preprocessor::new(&opts);
        match p.run("t.c", None, src.into(), &opts) {
            Ok(toks) => Ok(spell(&toks)),
            Err(e) => Err(e.message),
        }
    }

    #[test]
    fn object_and_function_macros() {
        assert_eq!(
            pp("#define N 10\n#define SQ(x) ((x)*(x))\nint a = SQ(N + 1);").unwrap(),
            "int a = ((10 + 1)*(10 + 1));"
        );
        assert_eq!(pp("#define f(a, b) a b\nf(,2) f((1,2),3)").unwrap(), "2 (1,2) 3");
    }

    #[test]
    fn stringize_and_paste() {
        assert_eq!(pp("#define S(x) #x\nS(a \"b\" c)").unwrap(), "\"a \\\"b\\\" c\"");
        assert_eq!(pp("#define C(a, b) a ## b\nC(x, 1) C(, y) C(z,)").unwrap(), "x1 y z");
        assert_eq!(pp("#define XS(x) S(x)\n#define S(x) #x\n#define N 42\nXS(N) S(N)").unwrap(), "\"42\" \"N\"");
    }

    #[test]
    fn variadic_macros() {
        assert_eq!(pp("#define P(f, ...) g(f, __VA_ARGS__)\nP(1, 2, 3)").unwrap(), "g(1, 2, 3)");
        assert_eq!(pp("#define P(f, ...) g(f , ## __VA_ARGS__)\nP(1) P(1, 2)").unwrap(), "g(1) g(1 ,2)");
        // What GCC and clang give for one with nothing in it, which ISO C
        // counts as an argument of a macro without another.
        let src = "#define P(f, r...) g(f, ##r)\n#define Q(...) h(f, ##__VA_ARGS__)\nP(1,) P(1) Q() Q(,)";
        assert_eq!(pp(src).unwrap(), "g(1,) g(1) h(f) h(f,,)");
        let strict = format!("#define __STRICT_ANSI__ 1\n{src}");
        assert_eq!(pp(&strict).unwrap(), "g(1,) g(1) h(f,) h(f,,)");
        assert_eq!(pp("#define F(a,b,c) f(a b c)\nF(1,,3) F(1,2,) F(,,3)").unwrap(), "f(1 3) f(1 2 ) f( 3)");
        assert_eq!(pp("#define P(f, args...) g(f, args)\nP(1, 2, 3)").unwrap(), "g(1, 2, 3)");
        // What goes after the comma is not expanded there: another macro
        // may paste it.
        let paste = "#define T (1)\n#define P2(x, a) a##_##x\n#define P(a, r...) P2(a, ##r)\nP(f, T) P(f, g)";
        assert_eq!(pp(paste).unwrap(), "T_f g_f");
    }

    #[test]
    fn recursion_stops() {
        assert_eq!(pp("#define foo foo bar\nfoo").unwrap(), "foo bar");
        assert_eq!(pp("#define f(x) x g\n#define g f\nf(1)(2)").unwrap(), "1 f(2)");
        // The example of the C standard, 6.10.3.5.
        let src = "#define x 3\n#define f(a) f(x * (a))\n#undef x\n#define x 2\n#define g f\n#define z z[0]\n\
                   #define h g(~\n#define m(a) a(w)\n#define w 0,1\n\
                   f(y+1) + f(f(z)) % t(t(g)(0) + t)(1);";
        assert_eq!(pp(src).unwrap(), "f(2 * (y+1)) + f(2 * (f(2 * (z[0])))) % t(t(f)(0) + t)(1);");
    }

    #[test]
    fn conditionals() {
        let src = "#define A 2\n#if A > 1 && defined(A) && !defined B\nyes\n#elif 1\nno\n#else\nno\n#endif\n\
                   #ifdef B\nno\n#else\nelse\n#endif\n#if 0\n#if 1\nno\n#endif\n#elif (1 ? 2 : 3) == 2\nelif\n#endif";
        assert_eq!(pp(src).unwrap(), "yes else elif");
        assert_eq!(pp("#if -1 < 0u\nno\n#else\nunsigned\n#endif").unwrap(), "unsigned");
        assert!(pp("#if 1\n").unwrap_err().contains("unterminated"));
        assert!(pp("#error stop here").unwrap_err().contains("stop here"));
    }

    #[test]
    fn builtin_macros_and_headers() {
        assert_eq!(pp("__LINE__\n__LINE__ __FILE__").unwrap(), "1 2 \"t.c\"");
        assert_eq!(pp("#include <stdbool.h>\nbool b = true;").unwrap(), "_Bool b = 1;");
        assert_eq!(pp("#if __has_include(<stddef.h>) && !__has_include(\"nope.h\")\nok\n#endif").unwrap(), "ok");
        assert_eq!(pp("__STDC_VERSION__ __x86_64__ __LP64__").unwrap(), "201710L 1 1");
    }

    /// `#line` and the markers that a preprocessor writes: the lines, the
    /// names, those of the messages and of `-E`, as GCC and Clang have them.
    #[test]
    fn lines_that_the_source_says() {
        let src = "#define HERE __LINE__ __FILE__\n#define N 30\nHERE\n#line 7 \"dir/a.y\"\nHERE __FILE_NAME__\n\
                   HERE\n#line N\nHERE __BASE_FILE__\n#if 0\n#line 1 \"no\"\n#endif\n#line 5 \\\n \"q\\\"\"\n\
                   HERE\n# 9 \"m\" 3\nHERE\n# 0 \"t.c\"\n__INCLUDE_LEVEL__\n#ident \"x\"\n__LINE__";
        let want = "3 \"t.c\" 7 \"dir/a.y\" \"a.y\" 8 \"dir/a.y\" 30 \"dir/a.y\" \"t.c\" 5 \"q\\\"\" 9 \"m\" 0 2";
        assert_eq!(pp(src).unwrap(), want);
        for wrong in ["", " x", " -1", " 0x10", " 2147483648", " 1 x", " 1 L\"a\""] {
            assert!(pp(&format!("#line{wrong}\n")).unwrap_err().contains("#line directive"), "{wrong}");
        }
        let error = crate::preprocess_unit_str("t.c", "#line 12 \"a.y\"\nx\n#error here\n", &Options::default());
        assert!(error.err().unwrap().to_string().starts_with("a.y:13:"));
        let unit = |src: &str| crate::preprocess_unit_str("t.c", src, &Options::default()).unwrap();
        let p = unit("int a;\n#line 40 \"b.y\"\nint b;\nint c;\n#line 3 \"t.c\"\nint d;\n");
        let text = p.text(true);
        assert_eq!(text, "# 1 \"t.c\"\nint a;\n# 40 \"b.y\"\nint b;\nint c;\n# 3 \"t.c\"\nint d;\n");
        assert_eq!(unit(&text).text(true), text);
        // The names it gives are no files that were read.
        assert_eq!(p.sources().filter(|(name, _)| !name.starts_with('<')).count(), 1);
    }

    /// A `defined` that a macro gives asks for the name it has, not for what
    /// this name expands to: `<windows.h>` of MinGW-w64 counts on it.
    #[test]
    fn a_defined_of_a_macro() {
        let macros = "#define ASKED(name) !defined(HAS_ ## name) && (!defined (ONLY) || defined ONLY)\n\
                      #define HAS_a\n#define HAS_b HAS_c\n#define HAS_d 1\n";
        for (name, want) in [("a", ""), ("b", ""), ("d", ""), ("e", "yes")] {
            assert_eq!(pp(&format!("{macros}#if ASKED({name})\nyes\n#endif")).unwrap(), want, "{name}");
        }
        assert_eq!(pp("#define D defined\n#define X Y Z\n#if D X && D(X)\nyes\n#endif").unwrap(), "yes");
        assert!(pp("#define D defined\n#if D(1)\n#endif").unwrap_err().contains("defined(NAME)"));
    }

    /// `__PIC__` and `__PIE__` say what the code is, as with clang.
    #[test]
    fn the_macros_of_the_position() {
        let with = |target: Target, position: Model| {
            let opts = Options { position, ..Options::for_target(target, ryvex_opt::Level::O2) };
            let mut p = Preprocessor::new(&opts);
            spell(
                &p.run("t.c", None, "__pic__ __PIC__ __pie__ __PIE__".into(), &opts)
                    .unwrap_or_else(|e| panic!("{}", e.message)),
            )
        };
        let (none, pic, pie) = ("__pic__ __PIC__ __pie__ __PIE__", "2 2 __pie__ __PIE__", "2 2 2 2");
        let linux = Target::new(Arch::X86_64, Os::Linux);
        assert_eq!([Model::Static, Model::Pic, Model::Pie].map(|m| with(linux, m)), [none, pic, pie]);
        let android = Target::android(Arch::Aarch64, 35);
        assert_eq!([Model::Static, Model::Pic, Model::Pie].map(|m| with(android, m)), [pie, pic, pie]);
        for os in [Os::Windows, Os::Macos] {
            assert_eq!(with(Target::new(Arch::Aarch64, os), Model::Static), pic);
        }
        // Arrays of variable length are there.
        assert_eq!(pp("__STDC_NO_VLA__ __STDC_NO_THREADS__").unwrap(), "__STDC_NO_VLA__ 1");
    }

    /// The macros of GNU C with [`Options::gnuc_version`], and none of them
    /// without.
    #[test]
    fn the_macros_of_gnu_c() {
        let names = "__GNUC__ __GNUC_MINOR__ __GNUC_PATCHLEVEL__ __GNUC_STDC_INLINE__ __GXX_ABI_VERSION \
                     __GCC_ASM_FLAG_OUTPUTS__";
        assert_eq!(pp(names).unwrap(), names);
        let with = |target: Target, src: &str| {
            let opts = Options { gnuc_version: Some([4, 2, 1]), ..Options::for_target(target, ryvex_opt::Level::O2) };
            let mut p = Preprocessor::new(&opts);
            spell(&p.run("t.c", None, src.into(), &opts).unwrap_or_else(|e| panic!("{}", e.message)))
        };
        let linux = |arch| Target::new(arch, Os::Linux);
        assert_eq!(with(linux(Arch::X86_64), names), "4 2 1 1 1002 1");
        assert_eq!(with(linux(Arch::Riscv64), "__GCC_ASM_FLAG_OUTPUTS__"), "__GCC_ASM_FLAG_OUTPUTS__");
        for (arch, align) in [(Arch::X86_64, "16"), (Arch::I686, "16"), (Arch::Armv7, "8"), (Arch::S390x, "8")] {
            assert_eq!(with(linux(arch), "__BIGGEST_ALIGNMENT__"), align);
        }
        assert!(with(linux(Arch::X86_64), "__VERSION__").starts_with("\"4.2.1 Compatible RYVEX "));
    }

    fn pp23(src: &str) -> std::result::Result<String, String> {
        let opts = Options { standard: crate::Standard::C23, ..Options::default() };
        let mut p = Preprocessor::new(&opts);
        match p.run("t.c", None, src.into(), &opts) {
            Ok(toks) => Ok(spell(&toks)),
            Err(e) => Err(e.message),
        }
    }

    /// What C23 adds: its version, `#elifdef`, `#elifndef`, `true` and
    /// `false` in `#if`, `__has_c_attribute`, `bool` a word of the
    /// language and not a macro of `<stdbool.h>`.
    #[test]
    fn the_preprocessor_of_c23() {
        assert_eq!(pp23("__STDC_VERSION__").unwrap(), "202311L");
        let c89 = Options { standard: crate::Standard::C89, ..Options::default() };
        let mut p = Preprocessor::new(&c89);
        assert_eq!(spell(&p.run("t.c", None, "__STDC_VERSION__".into(), &c89).unwrap()), "__STDC_VERSION__");
        let branches = "#define A\n#ifdef B\n1\n#elifndef A\n2\n#elifdef A\n3\n#else\n4\n#endif";
        assert_eq!(pp23(branches).unwrap(), "3");
        assert_eq!(pp(branches).unwrap(), "3");
        assert_eq!(pp("#if 0\n#elifdef X\n#if 1\n#endif\n#elifndef X\nyes\n#endif").unwrap(), "yes");
        assert_eq!(pp23("#if true && !false\nyes\n#endif").unwrap(), "yes");
        assert_eq!(pp("#if true\nyes\n#else\nno\n#endif").unwrap(), "no");
        assert_eq!(
            pp23("__has_c_attribute(nodiscard) __has_c_attribute(gnu::packed) __has_c_attribute(xyz)").unwrap(),
            "202003 1 0"
        );
        assert_eq!(pp23("#include <stdbool.h>\nbool b = true;").unwrap(), "bool b = true;");
        assert_eq!(pp23("__GCC_ATOMIC_CHAR8_T_LOCK_FREE __CHAR8_TYPE__").unwrap(), "2 unsigned char");
        assert_eq!(pp("__GCC_ATOMIC_CHAR8_T_LOCK_FREE").unwrap(), "__GCC_ATOMIC_CHAR8_T_LOCK_FREE");
        assert!(pp23("#elifdef A\n").unwrap_err().contains("without #if"));
        let opt = "#define F(a, ...) f(a __VA_OPT__(,) __VA_ARGS__)\n#define E\nF(1) F(1, 2, 3) F(1, E)";
        assert_eq!(pp(opt).unwrap(), "f(1 ) f(1 , 2, 3) f(1 )");
        assert_eq!(pp("#define G(x, ...) x ## __VA_OPT__(_more)\nG(a) G(a, b)").unwrap(), "a a_more");
    }

    /// `#embed`: the bytes of a file as constants, with its parameters, and
    /// `__has_embed`.
    #[test]
    fn embed() {
        let dir = std::env::temp_dir().join(format!("ryvex-c-embed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("data.bin");
        std::fs::write(&file, [1u8, 2, 255]).unwrap();
        let name = file.display().to_string();
        let run = |src: String| pp23(&src).map(|t| t.replace(' ', ""));
        assert_eq!(run(format!("#embed \"{name}\"")).unwrap(), "1,2,255");
        assert_eq!(run(format!("#embed \"{name}\" limit(2) prefix(0,) suffix(,9)")).unwrap(), "0,1,2,9");
        assert_eq!(run(format!("#embed \"{name}\" limit(0) if_empty(-1)")).unwrap(), "-1");
        assert_eq!(run(format!("#embed \"{name}\" clang::offset(1)")).unwrap(), "2,255");
        let has = format!("__has_embed(\"{name}\") __has_embed(\"{name}\" limit(0)) __has_embed(\"nope.bin\")");
        assert_eq!(run(has).unwrap(), "120");
        assert!(run(format!("#embed \"{name}\" color(red)")).unwrap_err().contains("unknown parameter"));
        assert!(run("#embed \"nope.bin\"".into()).unwrap_err().contains("not found"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The byte order a program asks for is that of the target.
    #[test]
    fn byte_order_of_the_target() {
        let order = |arch: Arch| {
            let text = predefined(Target::new(arch, Os::Linux));
            let of = |name: &str| {
                let lines: Vec<&str> = text.lines().filter(|l| l.starts_with(&format!("#define {name} "))).collect();
                assert_eq!(lines.len(), 1, "{name} on {}", arch.name());
                lines[0].rsplit(' ').next().unwrap().to_string()
            };
            assert_eq!(of("__BYTE_ORDER__"), of("__FLOAT_WORD_ORDER__"));
            (of("__BYTE_ORDER__"), text.contains("#define __BIG_ENDIAN__ 1\n"))
        };
        for arch in Arch::ALL {
            let big = arch.byte_order() == ryvex_ir::ByteOrder::Big;
            let name = if big { "__ORDER_BIG_ENDIAN__" } else { "__ORDER_LITTLE_ENDIAN__" };
            assert_eq!(order(arch), (name.to_string(), big), "{}", arch.name());
        }
        assert_eq!(order(Arch::S390x).0, "__ORDER_BIG_ENDIAN__");
        assert_eq!(order(Arch::X86_64).0, "__ORDER_LITTLE_ENDIAN__");
    }

    /// Android: Linux without glibc, as clang has it; the API level when
    /// the target says one; the binary128 `long double` on x86-64 too.
    #[test]
    fn the_macros_of_android() {
        let value = |target: Target, name: &str| {
            let text = predefined(target);
            text.lines().find_map(|l| l.strip_prefix(&format!("#define {name} ")).map(str::to_string))
        };
        let x64 = Target::android(Arch::X86_64, 21);
        assert_eq!(value(x64, "__ANDROID__").as_deref(), Some("1"));
        assert_eq!(value(x64, "__ANDROID_MIN_SDK_VERSION__").as_deref(), Some("21"));
        assert_eq!(value(x64, "__ANDROID_API__").as_deref(), Some("__ANDROID_MIN_SDK_VERSION__"));
        assert_eq!(value(x64, "__linux__").as_deref(), Some("1"));
        assert_eq!(value(x64, "__gnu_linux__"), None);
        assert_eq!(value(x64, "__LDBL_MANT_DIG__").as_deref(), Some("113"));
        assert_eq!(value(x64, "__SIZEOF_LONG_DOUBLE__").as_deref(), Some("16"));
        assert!(predefined(x64).lines().any(|l| l == "#define _Nonnull"));
        let a64 = Target::android(Arch::Aarch64, 0);
        assert_eq!(value(a64, "__ANDROID_API__"), None);
        assert_eq!(value(a64, "__LDBL_MANT_DIG__").as_deref(), Some("113"));
        assert_eq!(value(Target::new(Arch::X86_64, Os::Linux), "__LDBL_MANT_DIG__").as_deref(), Some("64"));
        assert_eq!(value(Target::new(Arch::X86_64, Os::Linux), "__ANDROID__"), None);
    }

    /// FreeBSD: its version, not Linux, as clang has it; the `long double`
    /// of x87 on x86-64 and binary128 on AArch64.
    #[test]
    fn the_macros_of_freebsd() {
        let value = |target: Target, name: &str| {
            let text = predefined(target);
            text.lines().find_map(|l| l.strip_prefix(&format!("#define {name} ")).map(str::to_string))
        };
        let x64 = Target::freebsd(Arch::X86_64, 15);
        assert_eq!(value(x64, "__FreeBSD__").as_deref(), Some("15"));
        assert_eq!(value(x64, "__FreeBSD_cc_version").as_deref(), Some("1500001"));
        assert_eq!(value(x64, "__ELF__").as_deref(), Some("1"));
        for linux in ["__linux__", "__linux", "linux", "__gnu_linux__", "__ANDROID__"] {
            assert_eq!(value(x64, linux), None, "{linux}");
        }
        assert_eq!(value(x64, "__LDBL_MANT_DIG__").as_deref(), Some("64"));
        assert_eq!(value(x64, "__WCHAR_TYPE__").as_deref(), Some("int"));
        assert_eq!(value(Target::freebsd(Arch::X86_64, 0), "__FreeBSD__").as_deref(), Some("8"));
        let a64 = Target::freebsd(Arch::Aarch64, 15);
        assert_eq!(value(a64, "__LDBL_MANT_DIG__").as_deref(), Some("113"));
        assert_eq!(value(a64, "__WCHAR_TYPE__").as_deref(), Some("unsigned int"));
        assert_eq!(value(a64, "__CHAR_UNSIGNED__").as_deref(), Some("1"));
        assert!(libc_headers(Os::Freebsd(15)).iter().any(|h| h.0 == "xlocale/_ctype.h"));
    }

    /// Big-endian PowerPC64 says which ELF convention it follows, as clang
    /// does: 1 for glibc's, 2 otherwise.
    #[test]
    fn the_elf_convention_of_powerpc64() {
        let call_elf = |target: Target| {
            predefined(target).lines().find_map(|l| l.strip_prefix("#define _CALL_ELF ")).map(str::to_string)
        };
        assert_eq!(call_elf(Target::new(Arch::Ppc64, Os::Linux)).as_deref(), Some("2"));
        assert_eq!(call_elf(Target::new(Arch::Ppc64le, Os::Linux)).as_deref(), Some("2"));
        assert_eq!(call_elf(Target::PPC64_ELFV1).as_deref(), Some("1"));
    }

    #[test]
    fn integers() {
        assert_eq!(parse_int("0x1fUL"), Some((31, true, 1)));
        assert_eq!(parse_int("010"), Some((8, false, 0)));
        assert_eq!(parse_int("0"), Some((0, false, 0)));
        assert_eq!(parse_int("1.5"), None);
        assert_eq!(char_value("'\\n'"), Some(10));
        assert_eq!(char_value("'\\377'"), Some(-1));
    }

    #[test]
    fn the_definitions_as_gcc_lists_them() {
        let opts = Options::default();
        let mut p = Preprocessor::new(&opts);
        let src = "#define EMPTY\n#define N (1 +  2)\n#define F(a,b) a##b\n#define V(x, ...) g(x, __VA_ARGS__)\n\
                   #define W(args...) h(args)\n#define G()\n#define GONE 1\n#undef GONE\n";
        p.run("t.c", None, src.into(), &opts).unwrap();
        let text = p.definitions();
        let lines: Vec<&str> = text.lines().collect();
        for line in [
            "#define EMPTY",
            "#define N (1 + 2)",
            "#define F(a, b) a##b",
            "#define V(x, ...) g(x, __VA_ARGS__)",
            "#define W(args...) h(args)",
            "#define G()",
            "#define __STDC__ 1",
        ] {
            assert!(lines.contains(&line), "{line}: {text}");
        }
        assert!(!text.contains("GONE") && !text.contains("__FILE__") && !text.contains("__LINE__"), "{text}");
        let mut sorted = lines.clone();
        sorted.sort();
        assert_eq!(lines, sorted);
        assert!(text.ends_with('\n'));
    }
}
