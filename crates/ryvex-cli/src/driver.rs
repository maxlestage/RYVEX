//! The command line of GCC and clang, as `ryvex cc` reads it: what the
//! Makefiles and configure scripts of C projects pass to `$CC`, so that
//! `make CC="ryvex cc"` builds them, or `CC=cc` where `cc` is a link to the
//! `ryvex` executable (named `cc`, `gcc`, `clang` or `ryvex-cc`, it is
//! `ryvex cc`; named as a cross compiler, `TRIPLE-clang`, `TRIPLE-gcc` or
//! `TRIPLE-cc`, it is `ryvex cc --target=TRIPLE`, as clang reads its name:
//! the NDK's `armv7a-linux-androideabi21-clang`...).
//!
//! Every option is honoured, or accepted where it changes nothing RYVEX
//! does (the warnings, `-march=`...), or refused with its name: none is
//! dropped in a way that would change the program. What the C library and
//! the other objects need at link time is the business of the system C
//! compiler, which links (RYVEX writes alone the executables of a single C
//! file that use nothing from the C library). `-fPIC` and `-fPIE` make
//! position-independent code on the Linux of x86-64, AArch64, RISC-V 64,
//! LoongArch64, PowerPC64 LE and s390x ([`ryvex_codegen::pic`]), which
//! `-shared` and `-pie` link into a shared library and an executable of
//! position.
//!
//! RYVEX defines `__GNUC__`, as clang does (`-fgnuc-version=`), and not
//! `__clang__`: GCC 14.2 on the Linux of the GNU C library, whose headers and
//! programs ask for no less before they take the fast path, else the GCC 4.2.1
//! that clang says ([`gnuc_of`]). Many programs only then ask for the hints and the
//! builtins that make them fast (`__builtin_expect`, `__builtin_ctz`,
//! `__builtin_prefetch`, computed `goto`), and some refuse a compiler
//! without it. CMake then takes RYVEX for GCC 14.2: `C_STANDARD`,
//! `target_compile_features`, its checks and its precompiled headers work, the
//! last without gain (each header is read where it is included).
//! `-fgnuc-version=0` leaves it out: the headers of the C
//! library and of projects then keep to the path of standard C they have
//! for the other compilers. What GNU C has and RYVEX lacks (nested
//! functions, `naked`...) is refused, by its name. For Windows it is only
//! defined with MinGW-w64, with `__MINGW32__`, `__MINGW64__` and the names
//! of Windows of GCC: the Microsoft compiler does not. The checks of an
//! autoconf `configure` see a compiler of GNU C.
//!
//! `__OPTIMIZE__` is defined from `-O1` on, as clang defines it: with
//! `-D_FORTIFY_SOURCE=N` the headers of glibc then have their checks, as
//! those of bionic have theirs at every level (clang's overloads,
//! `pass_object_size`...), and those of RYVEX for macOS turn them on by
//! default (see `ryvex_c::fortify`).

use ryvex_c::FpContract;
use ryvex_c::sanitize::Checks;
use ryvex_codegen::arm::Profile;
use ryvex_codegen::cpu::Features;
use ryvex_codegen::pic::Model;
use ryvex_codegen::{Abi, Arch, Os, Target};
use std::path::{Path, PathBuf};

/// Set in the environment of the system C compiler RYVEX links with: a
/// `ryvex cc` that finds it there was started by itself (a `cc` of the path
/// that is RYVEX), and stops.
pub const LINKING: &str = "RYVEX_CC_LINKING";

pub const HELP: &str = "\
The command line of GCC and clang (make CC=\"ryvex cc\", or a link named cc,
gcc, clang or ryvex-cc to the ryvex executable; a link named TRIPLE-clang,
TRIPLE-gcc or TRIPLE-cc, as the NDK's armv7a-linux-androideabi21-clang, is
ryvex cc --target=TRIPLE, as clang reads its name):

  -E, -c, -fsyntax-only   preprocess (to -o or the standard output), compile to an
                   object, check only; with none, link
  -S               the assembly of each file, to FILE.s (or -o, - for the standard
                   output): for Linux, FreeBSD and Android, the object -c writes, in
                   the directives of the GNU assembler, which clang -c assembles into
                   the same object (as too, on x86-64); for macOS, Windows and MIPS64, and with
                   -emit-ir, the module of RYVEX's IR, optimized (ryvex ir check, run
                   and build read it)
  -x c-header, FILE.h   checks the header and writes FILE.h.gch, as builds with precompiled
                   headers ask: a mark, the header itself being read where it is included
  -o FILE, -x c, -x none, - (the standard input), @FILE (more arguments, from FILE)
  -I DIR, -iquote DIR, -isystem DIR, -idirafter DIR, -include FILE, -imacros FILE, -nostdinc,
  -D NAME[=VALUE], -U NAME, -P, -C, -Wp,OPTIONS, -dM (with -E: the macros defined)
  -M, -MM, -MD, -MMD, -MF FILE, -MT TARGET, -MQ TARGET, -MP
                   the rules of make (-MG is refused)
  -std=c89|c90|c99|c11|c17|c18|c23|c2x|gnu89...gnu23, -ansi
                   __STDC_VERSION__ and __STRICT_ANSI__ as GCC sets them; gnu17 by
                   default, as with clang 21. C23 (202311L): bool, true, false,
                   nullptr, constexpr, static_assert, typeof_unqual, auto, enums of a
                   fixed type, int f() a prototype, no definitions of the old style
  -trigraphs, -fno-trigraphs   ??= for # and the like; else the editions of ISO
                   before C23 have them (-std=c17), as with clang
  -O0, -O1, -O, -Og    RYVEX's -O1;   -O2, -O3, -Ofast   its -O2;   -Os, -Oz   its -O2 for
                   code that is small: a function called from several places is inlined
                   only where that takes no more, no loop is unrolled nor its test copied,
                   no space is left before a function or a loop on i686
                   (-Ofast without fast math: the results are those of -O2)
  -g, -g1...-g3, -ggdb, -gdwarf-N...
                   DWARF in the objects for Linux: the lines of the statements, the
                   parameters and variables of each function, in its frame without
                   the optimizer, wherever they are with it, and the calls inlined;
                   -g0 none; accepted with no effect on the other targets
  -w, -W..., -pedantic...  accepted: RYVEX gives errors, and warns of the
                   conversions of pointers without a cast alone: to a pointer to a
                   type that is not compatible, or that lacks a qualifier; to a
                   pointer to another type of function, and between pointers and
                   integers, they are errors, as with GCC 14 and clang 21
  -W[no-][error=]incompatible-pointer-types, int-conversion,
  discarded-qualifiers, -Werror, -fpermissive, -pedantic-errors, -std=gnu89
                   what is said of these, as with GCC (the names of clang too, and
                   the pragma GCC diagnostic)
  -pipe, -Qunused-arguments, -no-integrated-as, -no-canonical-prefixes   accepted: no effect
  -fPIC, -fpic     position-independent code for a shared library (Linux on
                   x86-64, AArch64, RISC-V 64, LoongArch64, PowerPC64 LE and
                   s390x): what another module may define is reached through the
                   GOT, calls through the PLT, no relocation of text
  -fPIE, -fpie     position-independent code for an executable of position (-pie)
  -fno-pic, -fno-PIE...   code of a fixed address (the default; without effect on
                   MIPS64, whose n64 ABI has position-independent code only, as with
                   clang)
  -fvisibility=hidden|default   the symbols a unit defines are hidden (STV_HIDDEN)
                   unless __attribute__((visibility(\"default\"))) says otherwise
                   (the other attributes of symbols are followed too: weak, weakref,
                   alias, section, used, retain, and #pragma weak; ifunc on Linux
                   for x86-64, AArch64, ARMv7, RISC-V 64 and s390x; ifunc
                   elsewhere, and alias for macOS, are refused)
  -ftls-model=MODEL   the model of the thread-local variables of ELF, where the one
                   RYVEX would choose is not better: global-dynamic,
                   local-dynamic, initial-exec or local-exec (no effect elsewhere)
  -fcommon         the variables defined without a value are common symbols, of
                   which the linker makes one for the objects that define the same
                   (ELF only; refused for Windows and macOS); -fno-common, the
                   default: each is a definition of its own
  -ffunction-sections, -fdata-sections,
  -fno-plt, -flto, -funwind-tables,
  -fdiagnostics-..., -f...-prefix-map=...
                   accepted with no effect (no LTO)
  -fcf-protection=full|branch|return|none   x86-64 and i686, on Linux and FreeBSD (CET): the
                   places a jump or a call by a register may go to start with endbr64 (branch),
                   and the object says that its returns go by pairs with its calls (return)
  -mbranch-protection=standard|none, or bti, pac-ret[+leaf] and gcs joined by +   AArch64, on
                   Linux and FreeBSD: these places start with bti (bti), and the address a
                   function returns to is signed in memory, with the key A (pac-ret)
  -mindirect-branch=thunk|thunk-inline|thunk-extern|keep, -mfunction-return=...   x86-64 and
                   i686: a call by a register, a return, by a small function that the
                   processor does not guess the end of (Spectre), of each object, in place,
                   or of the program (__x86_indirect_thunk_rax..., __x86_return_thunk);
                   -mindirect-branch-cs-prefix, -mindirect-branch-register
  -mharden-sls=all|return|indirect-jmp|none   x86-64 and i686: int3 after them
  -mstack-protector-guard=, -mstack-protector-guard-reg=, -offset=, -symbol=   x86, AArch64
                   and RISC-V: where the value of the stack protector is, for a kernel
  -fno-jump-tables   no table of jumps for a switch: comparisons only
  -fschedule-insns2, -fno-gcse, -ftree-..., -fipa-..., -falign-loops=N...
                   the passes of the optimizer of GCC: accepted with no effect, RYVEX
                   has its own (-O0 to -O3, -Os, -Oz)
  -mpc64, -mpc32   x86: the precision of long double, given to the linking, whose
                   start-up code sets it
  -fexceptions     the functions of the attribute cleanup are called when an
                   exception of C++ or the end of a thread passes too (refused
                   on macOS); nothing else
  -fno-omit-frame-pointer, -fomit-frame-pointer   x86-64 and RISC-V: rbp (s0) kept
                   as the frame pointer of every function, or not, as clang: kept at
                   -O0 on Linux and FreeBSD, left out otherwise (one more register), always
                   kept on macOS and in a function that moves its stack pointer
                   (alloca, arrays of variable length). AArch64: x29 always kept, but
                   in the functions that call nothing (next option). No effect on the
                   other targets
  -mno-omit-leaf-frame-pointer, -momit-leaf-frame-pointer   AArch64: x29 kept in the
                   functions that call nothing too (unless -fomit-frame-pointer), or
                   not, the default as with clang; accepted on the other targets,
                   where these functions are as the others
  -fstack-clash-protection   x86-64: a frame of a page or more, and alloca, touch each
                   page of the stack in turn, so that none goes past the guard page
                   (Windows: always so; no effect on the other architectures)
  -mno-sse, -mgeneral-regs-only, -msoft-float   x86-64 and i686: the registers of SSE and of
                   the x87 are left alone, as a kernel needs: a function that computes a
                   float is an error (AArch64: -mgeneral-regs-only, the vector registers)
  -mstrict-align, -mno-strict-align   AArch64: each access aligned on its size, for a
                   memory not yet set up
  -mcheck-zero-division, -mno-check-zero-division   whether a division by 0, or that
                   overflows, stops the program where the processor goes on (as GCC: yes on
                   LoongArch and MIPS, no on AArch64, RISC-V and POWER; it always stops on
                   the others)
  -mcmodel=small, -mcmodel=kernel   x86-64: programs in the first or the last 2 GiB of
                   the addresses, the same code (no other model)
  -mno-red-zone    x86-64: the code never writes below rsp, as a kernel needs, whose
                   interruptions use the same stack
  -fno-math-errno, -ffast-math   the functions of mathematics set no errno (the
                   default for Android, macOS and FreeBSD, as with clang): on x86-64
                   from -O1 on, sqrt and sqrtf are the instruction (sqrtsd, vsqrtsd)
                   alone; -fmath-errno (the default elsewhere): the instruction where
                   the operand is not below zero, the call of the C library for the
                   others; clang's other uses of these options are not made
  -fno-builtin, -fno-builtin-sqrt, -fno-builtin-floor...   the calls to sqrt,
                   floor, ceil, trunc, rint, nearbyint, round, roundeven, fabs,
                   copysign, fmin, fmax and fma stay calls (also with -ffreestanding);
                   fma is otherwise the fused instruction where the target has one
                   (x86-64 with -mfma or -march=haswell, AArch64, RISC-V, POWER,
                   s390x, LoongArch), a call elsewhere
  -ffp-contract=on (the default, as with clang), off   a product of floats (or
                   its negation) that is an operand of a sum or a difference (a * b
                   + c, c - a * b, -(a * b) + c, s += a * b) is one multiplication-
                   addition, fused where the target has the instruction (as above);
                   #pragma STDC FP_CONTRACT ON|OFF|DEFAULT at file scope or at the
                   start of a compound statement changes it there, as with clang
  -ffp-contract=fast, -ffast-math   from -O1 on, every product whose only use is
                   a sum or a difference of the same block, through variables too
                   (double t = a * b; return t + c;), whatever the pragmas say;
                   none at -O0, as with clang on x86-64 and AArch64;
                   fast-honor-pragmas: the same where no pragma says otherwise
  -frounding-math  the program may change the rounding mode of floats: as if the
                   unit began with #pragma STDC FENV_ACCESS ON, the compiler folds
                   and moves no operation on floats, but in the initializers of
                   static objects, until a pragma says otherwise, as with clang;
                   -fno-rounding-math (the default), -ffast-math: it folds them,
                   rounded to nearest
  -fshort-wchar    wchar_t of 16 bits, as in the programs of EFI
  -ftrivial-auto-var-init=zero   the variables of the functions declared without an
                   initializer, and the memory of alloca, are made zero, but those with the
                   attribute uninitialized; =pattern: their bytes are 0xfe, as with GCC;
                   =uninitialized (the default): left as they are
  -fzero-call-used-regs=used-gpr|used-gpr-arg|all-gpr|all-gpr-arg|skip   x86-64, i686 and
                   AArch64: the general registers a function used (or all), or those of the
                   arguments among them, and that its caller does not expect back, are made
                   0 before it returns
  -fsanitize=undefined   the program looks for what C leaves undefined where it runs,
                   says the place and the values, and goes on: overflows of signed
                   integers, divisions by zero, shifts, indices out of an array, null
                   and misaligned pointers, floats out of an integer, lengths of
                   arrays... or some of them by name (-fsanitize=null,shift,
                   -fno-sanitize=alignment); -fno-sanitize-recover=NAMES stops the
                   program there, -fsanitize-trap=NAMES without a word nor a function
  -finstrument-functions   each function calls __cyg_profile_func_enter first and
                   __cyg_profile_func_exit last, with its address and the one it returns
                   to, but for those with the attribute no_instrument_function
  -fpatchable-function-entry=N[,M]   N instructions that do nothing at the start of each
                   function, M of them before it, and the list of their addresses in the
                   section __patchable_function_entries (x86-64 and AArch64, ELF)
  -pg -mfentry     each function calls __fentry__ first (x86-64, with -c), but for those
                   with the attribute no_instrument_function
  -fhardened       what GCC means by it: _FORTIFY_SOURCE=3 (from -O1 on),
                   _GLIBCXX_ASSERTIONS, -ftrivial-auto-var-init=zero, -fPIE -pie,
                   -fstack-protector-strong, -fstack-clash-protection, -z relro -z now
  -specs=redhat-hardened-cc1, -specs=redhat-hardened-ld, -specs=redhat-annobin-cc1
                   as the packages of Fedora are built: -fPIE and -pie -z now unless
                   the command says otherwise, and nothing; no other file of options
  -save-temps, -save-temps=obj   FILE.i, FILE.s and FILE.o are kept in the directory of the
                   command, or in that of its output
  -fcx-limited-range, -ffast-math   the products and the quotients of _Complex
                   numbers are the plain formulas; -fno-cx-limited-range (the
                   default): those of Annex G of C, by the functions of libgcc or
                   compiler-rt where the plain product gives two NaNs and for the
                   quotients (on Windows, functions RYVEX adds to the object)
  -fno-inline      no function is inlined, but those of the attribute always_inline
  -fno-asynchronous-unwind-tables   no .eh_frame in a unit that throws nothing (the
                   debuggers have .debug_frame with -g)
  -fwrapv, -fno-strict-overflow   signed arithmetic wraps: the optimizer decides
                   nothing from an overflow that C leaves undefined (the default,
                   as with GCC and clang: it does not happen, x + 1 > x holds)
  -fno-vectorize, -fno-tree-vectorize   the loops are computed one turn after the
                   other: at -O2 and above, for x86-64 and AArch64, those over the
                   elements of arrays compute several at once with SSE2 or NEON
                   (-fvectorize: at -Os and -Oz too, which do not)
  -fno-ipa-icf     two functions with the same code stay two: at -O2 and above,
                   those whose address nothing takes are one
  -fgnu89-inline   inline as in GNU C89 (as -std=c89 and gnu89 have it): an inline
                   definition is an external one, an extern inline one is only
                   there to be inlined
  -Wno-implicit-function-declaration, -Wno-implicit-int (or -Wno-error=...)
                   functions called without a declaration and declarations
                   without a type from C99 on too; else only -std=c89 and gnu89
                   have them, as with clang
  -fno-strict-aliasing   the optimizer takes any load and store for one that may
                   reach any object; -fstrict-aliasing (the default, as with clang):
                   from -O1 on, an access of a type changes no object of another
                   type (char types, unions, memcpy and _Atomic excepted), and the
                   members of a structure at other bytes are other objects
  -fstack-protector, -fstack-protector-strong, -fstack-protector-all
                   a canary in the frame of the functions with arrays (of char of 8
                   bytes or more; -strong: any array, or a local whose address is
                   taken; -all: every function), checked before they return,
                   __stack_chk_fail called if it changed, as clang does, on Linux and
                   Android for x86_64, i686, aarch64, riscv64 and armv7 (accepted with
                   no effect elsewhere); -fno-stack-protector (the default, for
                   Android too), -fstack-protector-explicit: none
  -ffreestanding   __STDC_HOSTED__ is 0
  -fsigned-char, -funsigned-char   whether plain char is signed
  -fms-extensions  a structure with a tag, or a name of one, without a name after it is
                   an anonymous member of the structure it is in
  -march=CPU, -msse3, -mssse3, -msse4.1, -msse4.2, -msse4, -mpopcnt, -mavx, -mavx2, -mno-...
                   x86-64: the extensions the vectors of 16 bytes may use, and the macros
                   of clang for them (__SSE4_1__, __AVX__...): SSSE3, SSE4.1 and SSE4.2
                   (pmulld, pshufb, pblendw, pextrd, pcmpgtq...), AVX (the encodings of
                   VEX, of three operands; no register of 32 bytes), AVX2 (broadcasts);
                   CPU is x86-64 (the baseline, SSE2: the default, as with clang),
                   x86-64-v2, x86-64-v3 (x86-64-v4: the same), a processor of Intel or AMD
                   (nehalem, sandybridge, haswell, znver4...), or native: that of this
                   machine, read by cpuid; another CPU is the baseline. For i686: the
                   roundings and the multiplication-additions of floats, the macros and
                   the functions below. No effect on the other architectures but AArch64,
                   32-bit ARM and RISC-V
  -march=rv64gc, -march=rv64g...
                   RISC-V: with c, or without -march=, the code has instructions of 16
                   bits (and __riscv_compressed is defined), as with clang; without c
                   (rv64g, rv32imafd...), none. The other extensions change nothing. An
                   architecture without the general set (g, or imafd) is refused
  -mfma, -mf16c, -maes, -mpclmul, -msha, -mbmi, -mbmi2, -mlzcnt, -mabm, -mmovbe, -mcrc32,
  -mrdrnd, -mrdseed, -madx, -mfsgsbase, -mxsave, -mno-...
                   x86-64 and i686: the same, for the functions of <xmmintrin.h>,
                   <emmintrin.h>, <pmmintrin.h>, <tmmintrin.h>, <smmintrin.h>,
                   <nmmintrin.h>, <wmmintrin.h>, <immintrin.h>, <x86intrin.h> and, for
                   Windows, <intrin.h>. A function that needs an extension is refused in
                   code that may not use it, unless the function of the program has
                   __attribute__((target(\"avx2,fma\"))) (or no-avx2, arch=haswell...) or
                   follows #pragma GCC target(\"avx2,fma\") (with push_options, pop_options
                   and reset_options, as gcc reads them). Not there: the functions of MMX
                   registers, of AVX-512 and of AMD alone
  -mstackrealign   i686: every function aligns the stack to 16 bytes itself (push ebp;
                   mov ebp, esp; and esp, -16, as clang does), for code called with a
                   stack aligned to 4 only (old i386 code, callbacks of Android); its
                   arguments are read from ebp, esi is the base of a frame that a
                   variable length array moves. -mno-stackrealign (the default): none.
                   Accepted with no effect on the other targets
  -mpreferred-stack-boundary=3, -mstack-alignment=8
                   x86-64, with -mno-sse: the stack is aligned to 8 bytes only at a call,
                   as in Linux
  -mthumb, -marm   armv7: the code in Thumb-2 (instructions of 2 and 4 bytes, IT blocks;
                   __thumb__, __thumb2__ and __THUMBEL__ defined, as with clang) or in A32
                   (the default, as clang's driver has it, Android included); the last one
                   counts. A thumbv7 triple (--target=thumbv7a-linux-gnueabihf) is armv7,
                   in A32 without -mthumb, as clang's driver reads it. The build systems of
                   the NDK pass -mthumb (CMake's ANDROID_ARM_MODE and ndk-build's
                   LOCAL_ARM_MODE are thumb by default) and nothing for arm, which is then
                   the A32 of the triple. Objects of both kinds, and of clang, link
                   together (blx). Accepted with no effect on the other targets
  -march=armv8-a+crc..., -mcpu=cortex-a72...
                   AArch64: the functions of <arm_neon.h> and <arm_acle.h> the program may
                   use beyond those of ARMv8.0, and their macros (__ARM_FEATURE_CRC32...);
                   the instructions RYVEX chooses by itself stay those of ARMv8.0.
                   -march=armv8-a (the default) to armv9.6-a, with +crc, +aes, +sha2,
                   +crypto, +sha3, +rdm, +dotprod, +fp16, +fcma, +i8mm, +frintts, +jscvt,
                   +lse (or +nocrc...); -mcpu= a processor of Arm or Apple (cortex-a53,
                   neoverse-n1, apple-m1: the default for macOS...), with the same after it; another is
                   ARMv8.0, native too (on macOS the M1). A function that needs an
                   extension is refused in code that may not use it, unless the function of
                   the program has __attribute__((target(\"+crc\"))) or follows
                   #pragma GCC target(\"+crc\"). Not there: the functions of BF16, FP16FML,
                   SM3, SM4 and SVE
  -mabi=lp64d, ilp32d, aapcs, n64, elfv2...
                   the convention of the target, which is the one RYVEX has: another
                   is refused
  -march=, -mcpu=, -mfpu=, -mfloat-abi=
                   32-bit ARM: the version and the floats, as clang reads them after the
                   triple. clang reads arm-linux-gnueabi and arm-linux-androideabi as
                   ARMv4T without VFP, arm-linux-gnueabihf as ARMv6KZ with VFPv2,
                   armv5te-... as ARMv5TE, armv6-... as ARMv6 with VFPv2, and so does
                   RYVEX: A32 without what each version lacks (movw, blx, uxtb...), and
                   without VFP the floats computed by the functions of the run-time ABI
                   of ARM (__aeabi_dadd..., of libgcc or compiler-rt). -march=armv4t,
                   armv5te, armv6, armv6k, armv6kz, armv7-a (and later, which run its
                   code); -mcpu=arm7tdmi, arm926ej-s, arm1136jf-s, arm1176jzf-s, cortex-a...;
                   -mfpu=none or a unit of VFP (from ARMv6 on); -mfloat-abi=soft, softfp
                   (floats in the core registers, as gnueabi and Android have them) or
                   hard (gnueabihf). Thumb is Thumb-2: -mthumb is refused before ARMv7
  -mtune=          accepted: no effect; -mcpu= too for the other architectures
  -m64, -m32       the 64-bit target, i686 for -m32 on x86-64
  -m16             as -m32, with code that runs in the 16-bit modes of the processor (the
                   start of a system): instructions of 32 bits with their prefixes;
                   addresses are below 64 KiB
  -mregparm=1, 2, 3   i686: the first integers and pointers of a call are in eax, edx
                   and ecx, as with __attribute__((regparm(3))), as 32-bit Linux is built;
                   what has a variable number of arguments has them on the stack
  --target=TRIPLE, -target TRIPLE, --sysroot=DIR
                   x86_64-linux-gnu, aarch64-linux-gnu, aarch64-linux-android21,
                   x86_64-pc-windows-msvc, x86_64-w64-mingw32, aarch64-apple-darwin...
                   (ryvex cc --help lists the targets); for Android the sysroot is that of the NDK
                   (DIR/usr/include/TRIPLE and DIR/usr/include)
  -l LIB, -L DIR, -Wl,..., -Xlinker OPT, -static, -rdynamic, -pthread, -s, -u SYM,
  -static-libgcc, -static-libstdc++ (C links no C++ library: ignored where RYVEX links),
  -T SCRIPT, -nostdlib, -nostartfiles, -nodefaultlibs, objects, archives
                   to the system C compiler, which links (CC unless it is RYVEX,
                   else cc, gcc or clang of the path; RYVEX_SYSTEM_CC chooses)
  -shared, -pie    a shared library, an executable of position: linked by the system
                   C compiler, the C files of the command compiled as with -fPIC
                   (-fPIE for -pie); -no-pie (the default) an executable of fixed
                   address; -static-pie is refused
  --version, -v, -dumpmachine, -dumpversion
  -print-...       asked of the system C compiler (the files of the link are its own)

  -fgnuc-version=V defines __GNUC__ and the like as that version of GCC has them:
                   14.2.0 by default on Linux with the GNU C library, 4.2.1
                   elsewhere and on i686, as clang, but for Windows without
                   MinGW-w64, where it is 0, none of them. Many programs then
                   use the builtins and the hints that make them faster

Any other option is refused with its name.

Inline assembly (asm, asm goto) is encoded by the assembler of RYVEX on x86-64,
i686, AArch64 and RISC-V (64 and 32 bits). Refused: the instructions it does not
know, the registers of x87, MMX and AVX-512, the vectors of RISC-V, .section and
the like; on the other architectures, any statement but an empty one, a barrier.
Files in the syntax of GNU as (FILE.s, FILE.S which the preprocessor reads,
-x assembler, -x assembler-with-cpp) and asm outside of the functions are
assembled by RYVEX too, for the ELF targets of these architectures.
-Wa, takes -I, --defsym, --noexecstack and the options that change nothing
there. An instruction, a directive or an option it does not know is refused by
its name. On the other targets only .symver and .ident are read there.";

/// A C translation unit to compile, or a file of assembly.
#[derive(Clone, Debug)]
pub enum Source {
    File(PathBuf),
    /// `-`: the text read on the standard input.
    Stdin(String),
    /// Assembly: `FILE.S`, which the preprocessor reads first, or `FILE.s`.
    Assembly {
        text: Box<Source>,
        preprocessed: bool,
    },
    /// What the tests of `-fsanitize=` call ([`ryvex_c::sanitize::RUNTIME`]),
    /// linked with the program.
    Tests,
}

impl Source {
    /// The name diagnostics show.
    pub fn name(&self) -> String {
        match self {
            Source::File(p) => p.display().to_string(),
            Source::Stdin(_) => "<stdin>".into(),
            Source::Tests => "<tests>".into(),
            Source::Assembly { text, .. } => text.name(),
        }
    }

    /// The name of its object, without the extension (`-` for the standard
    /// input, as GCC has it).
    pub fn stem(&self) -> String {
        match self {
            Source::File(p) => p.file_stem().and_then(|s| s.to_str()).unwrap_or("a").to_string(),
            Source::Stdin(_) => "-".into(),
            Source::Tests => "ubsan".into(),
            Source::Assembly { text, .. } => text.stem(),
        }
    }
}

/// An input of the command, in the order of the command line.
#[derive(Clone, Debug)]
pub enum Input {
    C(Source),
    /// What goes to the system linker at that place: an object, an archive,
    /// `-lm`, `-L dir`, `-Wl,...`, `-static`...
    Link(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    Preprocess,
    Syntax,
    /// `-S`: the listing of the unit, the assembly of its object for the
    /// targets of ELF, the text of its module of the IR for the others.
    Assembly,
    Object,
    Link,
}

/// The rules of make (`-M`, `-MD`...).
#[derive(Clone, Debug, Default)]
pub struct Deps {
    /// `-M`, `-MM`: the rule instead of the output.
    pub only: bool,
    /// `-M`, `-MD`: the headers of the system too (not `-MM`, `-MMD`).
    pub system: bool,
    pub file: Option<PathBuf>,
    /// `-MT`, `-MQ` (quoted for make already).
    pub targets: Vec<String>,
    /// `-MP`: an empty rule for each header.
    pub phony: bool,
}

/// What is asked instead of a compilation.
#[derive(Clone, Debug, PartialEq)]
pub enum Query {
    Version,
    DumpMachine,
    DumpVersion,
    /// `-print-...`: asked of the system C compiler.
    System(String),
}

/// The command line, read.
#[derive(Debug)]
pub struct Line {
    pub opts: ryvex_c::Options,
    pub inputs: Vec<Input>,
    pub stage: Stage,
    /// The C files are headers to precompile (`-x c-header`, `FILE.h`): they
    /// are checked, and the output is a mark.
    pub precompiles: bool,
    pub out: Option<PathBuf>,
    pub deps: Option<Deps>,
    pub imports: Vec<(String, Vec<String>)>,
    pub headers: Option<PathBuf>,
    pub query: Option<Query>,
    pub verbose: bool,
    /// Line markers in the output of `-E` (not with `-P`).
    pub markers: bool,
    pub help: bool,
    /// `-g`: debugging information in the objects (not with `-g0`).
    pub debug: bool,
    /// `-dM` (with `-E`): the macros defined at the end, instead of the
    /// text.
    pub dump_macros: bool,
    /// `-fPIC`, `-fpic`: code for a shared library; `-fPIE`, `-fpie`: for an
    /// executable of position; the last one counts, `-fno-pic`... undo it.
    pub model: Model,
    /// `-fvisibility=hidden`: the symbols a unit defines are hidden unless
    /// it says otherwise.
    pub hidden_by_default: bool,
    /// `-ftls-model=` ([`ryvex_codegen::pic::Position::tls`]).
    pub tls: Option<ryvex_codegen::tls::Model>,
    /// `-emit-ir` with `-S`: the module of the IR in place of the assembly,
    /// as `-S -emit-llvm` gives that of LLVM with clang.
    pub emit_ir: bool,
    /// What the link makes: `-shared`, `-pie`, or an executable of fixed
    /// address (the default, and `-no-pie`).
    pub output: Output,
    /// `--sysroot`: the root of the system of the target, whose headers are
    /// read; FreeBSD's programs are linked with its libraries too.
    pub sysroot: Option<PathBuf>,
    /// The extensions of x86-64 the code may use: `-msse4.1`, `-mavx`,
    /// `-march=x86-64-v2`... (the baseline unless said).
    pub cpu: Features,
    /// `-mstackrealign`: every function of i686 realigns the stack
    /// ([`ryvex_codegen::realign`]); false for the other targets.
    pub stack_realign: bool,
    /// `-fno-omit-frame-pointer` (`Some(true)`), `-fomit-frame-pointer`
    /// (`Some(false)`): rbp kept as the frame pointer of every function of
    /// x86-64, s0 on RISC-V ([`ryvex_codegen::frame_pointer`]), or not; as
    /// clang without either (see [`Line::keeps_frame_pointer`]).
    pub frame_pointer: Option<bool>,
    /// `-mno-omit-leaf-frame-pointer`: x29 kept by the functions of AArch64
    /// that call nothing too.
    pub leaf_frame_pointer: bool,
    /// Whether the code of x86-64 may use the bytes below rsp
    /// ([`ryvex_codegen::red_zone`]): not with `-mno-red-zone`.
    pub red_zone: bool,
    /// The alignment of the stack of x86-64
    /// ([`ryvex_codegen::overalign::stack`]): 8 with
    /// `-mpreferred-stack-boundary=3`.
    pub stack_align: u32,
    /// Whether each page of a large frame is touched
    /// ([`ryvex_codegen::stack_probes`]): `-fstack-clash-protection`.
    pub stack_probes: bool,
    /// The registers made 0 before a return
    /// ([`ryvex_codegen::zero_regs`]): `-fzero-call-used-regs=`.
    pub zero_regs: Option<ryvex_codegen::zero_regs::Which>,
    /// What the processor checks of the jumps by a register and of the
    /// returns: `-fcf-protection=` of x86, `-mbranch-protection=` of AArch64.
    pub protection: ryvex_codegen::branch_protection::Protection,
    /// The calls by a register and the returns that a processor of x86 does
    /// not guess: `-mindirect-branch=`, `-mfunction-return=`,
    /// `-mharden-sls=`.
    pub speculation: ryvex_codegen::speculation::Barriers,
    /// Not with `-fno-asynchronous-unwind-tables`: what the unwinder finds
    /// each function with (`.eh_frame`).
    pub no_async_tables: bool,
    /// `-funwind-tables`: the same tables, asked by another name.
    pub unwind_tables: bool,
    /// Tables of jumps for the switches: not with `-fno-jump-tables`.
    pub jump_tables: bool,
    /// `-mcmodel=kernel`: a program that no shared library is linked with.
    pub kernel: bool,
    /// `-mthumb` (and not `-marm` after it): the code of ARMv7 is Thumb-2
    /// ([`ryvex_codegen::thumb`]); false for the other targets. A triple
    /// `thumbv7...` does not ask for it, as clang's driver has it.
    pub thumb: bool,
    /// The version of 32-bit ARM, its unit of floats and their convention
    /// ([`ryvex_codegen::arm`]), as clang reads them from the triple
    /// (`arm-linux-gnueabi` is ARMv4T without VFP, `arm-linux-gnueabihf`
    /// ARMv6KZ with VFPv2), then from `-mcpu=`, `-march=`, `-mfpu=` and
    /// `-mfloat-abi=`; the default for the other targets.
    pub arm: ryvex_codegen::arm::Profile,
    /// What the option `-O...` (the last one) says the build optimizes for,
    /// as clang records it in the build attributes of ARMv7
    /// ([`ryvex_codegen::opt_goal`]): the best debugging without one.
    pub opt_goal: ryvex_codegen::opt_goal::Goal,
    /// Windows with the conventions of MinGW-w64 (`--target
    /// x86_64-w64-mingw32`, `x86_64-pc-windows-gnu`, or `--mingw`): the
    /// programs are linked with its run-time.
    pub mingw: bool,
    /// `--mingw ROOT`: the root of the toolchain of MinGW-w64.
    pub mingw_root: Option<PathBuf>,
    /// `-Wa,...`: what the assembler is told.
    pub assembler: ryvex_asm::file::Options,
}

/// What a link makes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Output {
    /// An executable of fixed address (`-no-pie`).
    #[default]
    Executable,
    /// An executable of position (`-pie`), loaded at a random address.
    Pie,
    /// A shared library (`-shared`).
    Shared,
}

impl Output {
    /// The option of the system C compiler that links it.
    pub fn flag(self) -> &'static str {
        match self {
            Output::Executable => "-no-pie",
            Output::Pie => "-pie",
            Output::Shared => "-shared",
        }
    }
}

/// Whether the backend of `arch` keeps a frame pointer where it is asked
/// ([`ryvex_codegen::frame_pointer`]).
pub fn frame_pointer_kept(arch: Arch) -> bool {
    matches!(
        arch,
        Arch::X86_64
            | Arch::Aarch64
            | Arch::Riscv64
            | Arch::Riscv32
            | Arch::Loongarch64
            | Arch::Mips64
            | Arch::Mips64el
            | Arch::Ppc64
            | Arch::Ppc64le
            | Arch::S390x
            | Arch::Sparc64
    )
}

impl Line {
    /// Whether rbp is the frame pointer of every function of x86-64, s0 of
    /// those of RISC-V: as `-fno-omit-frame-pointer` and
    /// `-fomit-frame-pointer` say, the last one counting; without them as
    /// clang, at `-O0` on Linux and FreeBSD (`"frame-pointer"="all"` in its
    /// IR), not on Windows nor from `-O1` on, but for Android on RISC-V
    /// (`"non-leaf"` at every level). On AArch64, where the others have it
    /// always, whether x29 is kept in the functions that call nothing: as
    /// `-mno-omit-leaf-frame-pointer` asks.
    pub fn keeps_frame_pointer(&self) -> bool {
        let target = self.opts.target();
        if target.arch == Arch::Aarch64 {
            return self.leaf_frame_pointer && self.frame_pointer != Some(false);
        }
        let android = target.is_android() && target.arch == Arch::Riscv64;
        self.frame_pointer.unwrap_or(self.opts.opt == ryvex_opt::Level::O0 && target.os != Os::Windows || android)
    }

    /// Whether every function has its entry in the tables of the unwinder,
    /// as GCC and clang have it by default.
    pub fn unwinds(&self) -> bool {
        !self.no_async_tables || self.unwind_tables || self.opts.exceptions
    }

    pub fn sources(&self) -> impl Iterator<Item = &Source> {
        self.inputs.iter().filter_map(|i| match i {
            Input::C(s) => Some(s),
            Input::Link(_) => None,
        })
    }

    /// What goes to the linker besides the objects of the C files.
    pub fn link_args(&self) -> impl Iterator<Item = &str> {
        self.inputs.iter().filter_map(|i| match i {
            Input::Link(a) => Some(a.as_str()),
            Input::C(_) => None,
        })
    }

    /// The directories of the headers of the system: their headers are not
    /// in the rules of `-MM` and `-MMD`.
    pub fn system_dirs(&self) -> Vec<PathBuf> {
        let o = &self.opts;
        let mut dirs = match &o.system_include_dirs {
            Some(d) => d.clone(),
            None if o.os == Os::Linux => ryvex_c::pp::system_include_dirs(o.target()),
            None if o.target().is_freebsd() => ryvex_codegen::freebsd::sysroot(o.target())
                .map(|r| ryvex_codegen::freebsd::include_dirs(&r))
                .unwrap_or_default(),
            None => vec![],
        };
        dirs.extend(o.isystem_dirs.iter().cloned());
        dirs.extend(o.after_dirs.iter().cloned());
        dirs
    }
}

/// The name the program was started under, without its directory and
/// `.exe`.
fn program_name(argv0: &str) -> &str {
    let name = Path::new(argv0).file_name().and_then(|n| n.to_str()).unwrap_or("");
    name.strip_suffix(".exe").unwrap_or(name)
}

/// Whether the program was started under the name of a C compiler (`cc`,
/// `gcc`, `clang`, `ryvex-cc`, or one of those after a target,
/// [`target_of_name`]): it is then `ryvex cc`.
pub fn invoked_as_cc(argv0: &str) -> bool {
    let name = program_name(argv0);
    matches!(name, "cc" | "gcc" | "clang" | "ryvex-cc") || !name.ends_with("++") && target_of_name(argv0).is_some()
}

/// Whether the program was started under the name of a C++ compiler (`c++`,
/// `g++`, `clang++`, `ryvex-c++`, or one of those after a target): it is then
/// `ryvex c++`.
pub fn invoked_as_cxx(argv0: &str) -> bool {
    let name = program_name(argv0);
    matches!(name, "c++" | "g++" | "clang++" | "ryvex-c++") || name.ends_with("++") && target_of_name(argv0).is_some()
}

/// Whether the program was started under the name of the Swift compiler: it
/// is then `ryvex swiftc`.
pub fn invoked_as_swiftc(argv0: &str) -> bool {
    matches!(program_name(argv0), "swiftc" | "ryvex-swiftc")
}

/// The target a name of a cross compiler says, as clang and GCC read their
/// own: what comes before `-clang`, `-gcc` or `-cc`, or `-clang++`, `-g++`
/// or `-c++`
/// (`armv7a-linux-androideabi21-clang`, the names of the compilers of the
/// NDK, which build systems and the NDK's guide for them use as the C
/// compiler; `aarch64-linux-gnu-gcc`). The program is then `ryvex cc
/// --target=TRIPLE`, which a `--target` of the command overrides. None for
/// the other names (`ryvex-cc` included).
pub fn target_of_name(argv0: &str) -> Option<&str> {
    let name = program_name(argv0);
    if matches!(name, "ryvex-cc" | "ryvex-c++") {
        return None;
    }
    ["-clang", "-gcc", "-cc", "-clang++", "-g++", "-c++"]
        .iter()
        .find_map(|s| name.strip_suffix(s))
        .filter(|t| !t.is_empty())
}

/// Replaces each `@FILE` by the arguments written in FILE (separated by
/// white space, quoted with `'` or `"`, `\` escaping the next character), as
/// GCC and clang read them; a file may name others.
pub fn expand_response_files(args: Vec<String>) -> Result<Vec<String>, String> {
    fn expand(args: Vec<String>, depth: usize, out: &mut Vec<String>) -> Result<(), String> {
        for a in args {
            let Some(name) = a.strip_prefix('@').filter(|n| !n.is_empty()) else {
                out.push(a);
                continue;
            };
            if depth > 16 {
                return Err(format!("@{name}: response files nested too deeply"));
            }
            let text =
                std::fs::read_to_string(name).map_err(|e| format!("cannot read the response file {name}: {e}"))?;
            expand(split_response(&text), depth + 1, out)?;
        }
        Ok(())
    }
    let mut out = vec![];
    expand(args, 0, &mut out)?;
    Ok(out)
}

pub fn split_response(text: &str) -> Vec<String> {
    let mut words = vec![];
    let mut word = String::new();
    let mut in_word = false;
    let mut quote = None;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match (c, quote) {
            ('\\', _) => {
                if let Some(n) = chars.next() {
                    word.push(n);
                }
                in_word = true;
            }
            (q, None) if q == '\'' || q == '"' => {
                quote = Some(q);
                in_word = true;
            }
            (q, Some(open)) if q == open => quote = None,
            (c, None) if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            (c, _) => {
                word.push(c);
                in_word = true;
            }
        }
    }
    if in_word {
        words.push(word);
    }
    words
}

/// The GNU name of a target (`-dumpmachine`): `x86_64-linux-gnu`...
pub fn triple(target: Target) -> String {
    match target.os {
        Os::Linux if target.is_android() => {
            let api = target.android_api().map(|a| a.to_string()).unwrap_or_default();
            format!("{}{api}", ryvex_codegen::android::triple(target.arch))
        }
        Os::Linux => {
            let t = match target.arch {
                Arch::X86_64 => "x86_64-linux-gnu",
                Arch::Aarch64 => "aarch64-linux-gnu",
                Arch::Riscv64 => "riscv64-linux-gnu",
                Arch::Loongarch64 => "loongarch64-linux-gnu",
                Arch::Ppc64le => "powerpc64le-linux-gnu",
                // The ELFv2 of big-endian PowerPC64 written so that it reads
                // back as ELFv2: clang's powerpc64-linux-gnu is ELFv1.
                Arch::Ppc64 if target.abi == Abi::Elfv1 => "powerpc64-linux-gnu",
                Arch::Ppc64 => "powerpc64-linux-gnuabielfv2",
                Arch::Mips64el => "mips64el-linux-gnuabi64",
                Arch::Mips64 => "mips64-linux-gnuabi64",
                Arch::S390x => "s390x-linux-gnu",
                Arch::Sparc64 => "sparc64-linux-gnu",
                Arch::I686 => "i686-linux-gnu",
                Arch::Riscv32 => "riscv32-linux-gnu",
                // The soft-float convention ([`ryvex_codegen::arm`]).
                Arch::Armv7 if target.softfp() => "arm-linux-gnueabi",
                Arch::Armv7 => "arm-linux-gnueabihf",
                Arch::Wasm32 => "wasm32",
            };
            t.to_string()
        }
        Os::Macos => format!("{}-apple-darwin", if target.arch == Arch::Aarch64 { "arm64" } else { "x86_64" }),
        Os::Windows => format!("{}-pc-windows-msvc", target.arch.name()),
        Os::Freebsd(_) => ryvex_codegen::freebsd::triple(target),
    }
}

/// The version of GCC the program sees without `-fgnuc-version`. On Linux
/// with the GNU C library, 14.2: clang says 4.2.1 there, but it is known by its
/// own name, and zstd, the headers of glibc, the kernel of Linux... take RYVEX
/// for a GCC of 2007 without the instructions and the builtins it has. Not on
/// i686, where glibc then wants a `_Float128` that is not there, nor for the
/// other systems, whose headers are written for clang: the version of clang,
/// everywhere but for Windows without MinGW-w64.
///
/// CMake compiles a source to know the compiler, and finds GCC 14.2, whose
/// options for the standards of C and for the features RYVEX has too. Where
/// it would find GCC 4.2.1, which has no C11, and refuse a project with
/// `C_STANDARD 11` and `C_STANDARD_REQUIRED`, that source has none: it goes
/// on asking what an unknown compiler has.
fn gnuc_of(line: &Line, target: Target) -> Option<[u32; 3]> {
    let cmake = |s: &Source| matches!(s, Source::File(p) if p.file_name().is_some_and(|n| n == "CMakeCCompilerId.c"));
    if target.os == Os::Linux && !target.is_android() && target.arch != Arch::I686 {
        return Some([14, 2, 0]);
    }
    let none = target.os == Os::Windows && !line.mingw || line.sources().any(cmake);
    (!none).then_some([4, 2, 1])
}

/// Whether a target is named by a triple of MinGW-w64 (`x86_64-w64-mingw32`,
/// `x86_64-pc-windows-gnu`, `aarch64-pc-windows-gnullvm`).
fn mingw_triple(name: &str) -> bool {
    ryvex_codegen::mingw::sysroot::is_mingw_triple(name)
}

/// A target named as RYVEX names it (`x86_64`, `aarch64-macos`) or by a
/// triple of GCC or clang (`x86_64-pc-linux-gnu`, `aarch64-apple-darwin`).
/// Big-endian PowerPC64 with the GNU C library is ELFv1, as clang reads
/// `powerpc64-linux-gnu`, unless the name says `elfv2`; without `gnu` it is
/// the ELFv2 of RYVEX (`ppc64`), unless the name says `elfv1`. Android is
/// named as clang names it, with its API level or without:
/// `aarch64-linux-android21`, `x86_64-linux-android`; FreeBSD too, with the
/// version of its release or without: `x86_64-unknown-freebsd15.1`,
/// `aarch64-freebsd`.
pub fn parse_target(name: &str) -> Result<Target, String> {
    let unknown = || format!("unknown target {name}");
    let mut parts = name.split('-');
    let arch_name = parts.next().unwrap_or("");
    // Every version of 32-bit ARM is the architecture of the backend of
    // ARM, whose profile ([`arm_profile`]) says the version.
    let arm = ryvex_codegen::arm::Level::of_triple(arch_name, false);
    if let Some(Err(why)) = arm {
        return Err(why);
    }
    let arch_name = match arch_name {
        "powerpc64le" => "ppc64le",
        _ if arm.is_some() => "armv7",
        other => other,
    };
    Arch::from_name(arch_name).ok_or_else(unknown)?;
    let mut os = None;
    let mut gnu = false;
    let mut abi = None;
    let mut android = None;
    let mut freebsd = None;
    for part in parts {
        match part {
            "elfv1" | "gnuabielfv1" => {
                abi = Some(Abi::Elfv1);
                continue;
            }
            "elfv2" | "gnuabielfv2" => {
                abi = Some(Abi::Standard);
                continue;
            }
            _ => {}
        }
        let word = part.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
        match word {
            "linux" => os = Some(Os::Linux),
            "freebsd" => {
                let major = part[word.len()..].split('.').next().unwrap_or("");
                freebsd = Some(if major.is_empty() { 0 } else { major.parse::<u16>().map_err(|_| unknown())? });
                os = Some(Os::Freebsd(0));
            }
            "windows" | "win" => os = Some(Os::Windows),
            "darwin" | "macos" | "macosx" => os = Some(Os::Macos),
            "gnu" | "gnullvm" => gnu = true,
            "pc" | "unknown" | "none" | "apple" | "gnueabihf" | "gnuabi" | "gnuabielfv" | "msvc" | "elf" | "w" => {}
            // The soft-float convention of ARM Linux (`arm-linux-gnueabi`):
            // its profile says it.
            "gnueabi" if arm.is_some() => {}
            // MinGW-w64 (`x86_64-w64-mingw32`, `x86_64-pc-windows-gnu`):
            // the programs are linked with its run-time ([`crate::mingw`]).
            "mingw" => os = Some(Os::Windows),
            "cygwin" => {
                return Err(format!(
                    "{name}: Cygwin is not a target of ryvex cc (its long has 64 bits, its C library is its own); \
                     x86_64-windows and aarch64-windows link msvcrt.dll, x86_64-w64-mingw32 and \
                     aarch64-w64-mingw32 the run-time of MinGW-w64"
                ));
            }
            "android" | "androideabi" => {
                let level = &part[word.len()..];
                android = Some(if level.is_empty() { 0 } else { level.parse::<u16>().map_err(|_| unknown())? });
                os = os.or(Some(Os::Linux));
            }
            "musl" | "musleabihf" | "uclibc" => {
                return Err(format!(
                    "{name}: ryvex cc compiles for the GNU C library on Linux, and for bionic on Android, not {part}"
                ));
            }
            _ => return Err(unknown()),
        }
    }
    let mut target = Target::parse(&format!("{arch_name}-{}", os.unwrap_or_default().name())).ok_or_else(unknown)?;
    if let Some(version) = freebsd {
        if abi.is_some() || android.is_some() || gnu {
            return Err(unknown());
        }
        if let Some(why) = ryvex_codegen::freebsd::refused(target.arch) {
            return Err(format!("{name}: {why}"));
        }
        return Ok(Target::freebsd(target.arch, version));
    }
    if let Some(api) = android {
        if target.os != Os::Linux || abi.is_some() {
            return Err(unknown());
        }
        if let Some(why) = ryvex_codegen::android::refused(target.arch) {
            return Err(format!("{name}: {why}"));
        }
        return Ok(Target::android(target.arch, api));
    }
    if target == Target::new(Arch::Ppc64, Os::Linux) {
        target.abi = abi.unwrap_or(if gnu { Abi::Elfv1 } else { Abi::Standard });
    } else if abi == Some(Abi::Elfv1) {
        return Err(format!("{name}: ELFv1 is a convention of big-endian PowerPC64 Linux"));
    }
    Ok(target)
}

/// The value of an option: joined (`-Idir`, `-std=c99`) or the next
/// argument (`-I dir`).
fn value(args: &mut std::collections::VecDeque<String>, flag: &str, joined: &str) -> Result<String, String> {
    if joined.is_empty() { args.pop_front().ok_or_else(|| format!("{flag} needs a value")) } else { Ok(joined.into()) }
}

/// The options `-f...` accepted because they change nothing RYVEX does.
const NO_EFFECT_F: &[&str] = &[
    "function-sections",
    "no-function-sections",
    "data-sections",
    "no-data-sections",
    "hosted",
    "trapping-math",
    "no-trapping-math",
    "finite-math-only",
    "no-finite-math-only",
    "signed-zeros",
    "no-signed-zeros",
    "plt",
    "no-plt",
    "semantic-interposition",
    "no-semantic-interposition",
    "ident",
    "no-ident",
    "lto",
    "no-lto",
    "fat-lto-objects",
    "no-fat-lto-objects",
    "inline-functions",
    "no-inline-functions",
    "inline-small-functions",
    "unroll-loops",
    "no-unroll-loops",
    "delete-null-pointer-checks",
    "no-delete-null-pointer-checks",
    "color-diagnostics",
    "no-color-diagnostics",
    "show-column",
    "no-show-column",
    "verbose-asm",
    "keep-inline-functions",
    "merge-constants",
    "no-merge-constants",
    "strict-volatile-bitfields",
    "no-strict-volatile-bitfields",
    "visibility-inlines-hidden",
    "no-sanitize-recover",
    "no-signaling-nans",
    "canon-prefix-map",
    "eliminate-unused-debug-types",
    "no-eliminate-unused-debug-types",
    "use-linker-plugin",
    "no-use-linker-plugin",
    "var-tracking",
    "no-var-tracking",
    "var-tracking-assignments",
    "no-var-tracking-assignments",
    "no-sanitize",
];

/// The passes of GCC an option `-f...`, `-fno-...` or `-f...=N` turns on or
/// off, and what its optimizer is allowed: the program means the same with
/// and without. The builds of distributions and the compilers that write C
/// name some.
const PASSES_OF_GCC: &[&str] = &[
    "aggressive-loop-optimizations",
    "align-functions",
    "align-jumps",
    "align-labels",
    "align-loops",
    "allow-store-data-races",
    "associative-math",
    "auto-inc-dec",
    "branch-count-reg",
    "caller-saves",
    "code-hoisting",
    "combine-stack-adjustments",
    "compare-elim",
    "conserve-stack",
    "cprop-registers",
    "crossjumping",
    "cse-follow-jumps",
    "cse-skip-blocks",
    "defer-pop",
    "delete-dead-exceptions",
    "devirtualize",
    "devirtualize-at-ltrans",
    "devirtualize-speculatively",
    "early-inlining",
    "expensive-optimizations",
    "forward-propagate",
    "function-cse",
    "gcse",
    "gcse-after-reload",
    "gcse-las",
    "gcse-lm",
    "gcse-sm",
    "graphite-identity",
    "hoist-adjacent-loads",
    "if-conversion",
    "if-conversion2",
    "indirect-inlining",
    "inline-functions-called-once",
    "inline-limit",
    "inline-small-functions",
    "ivopts",
    "live-range-shrinkage",
    "loop-block",
    "loop-interchange",
    "loop-nest-optimize",
    "loop-strip-mine",
    "loop-unroll-and-jam",
    "lra-remat",
    "merge-all-constants",
    "modulo-sched",
    "modulo-sched-allow-regmoves",
    "move-loop-invariants",
    "move-loop-stores",
    "partial-inlining",
    "peel-loops",
    "peephole",
    "peephole2",
    "predictive-commoning",
    "prefetch-loop-arrays",
    "reciprocal-math",
    "ree",
    "rename-registers",
    "reorder-blocks",
    "reorder-blocks-and-partition",
    "reorder-functions",
    "rerun-cse-after-loop",
    "schedule-fusion",
    "schedule-insns",
    "schedule-insns2",
    "section-anchors",
    "shrink-wrap",
    "shrink-wrap-separate",
    "split-ivs-in-unroller",
    "split-loops",
    "split-paths",
    "split-wide-types",
    "ssa-backprop",
    "ssa-phiopt",
    "stdarg-opt",
    "store-merging",
    "strict-flex-arrays",
    "thread-jumps",
    "tracer",
    "unroll-all-loops",
    "unsafe-math-optimizations",
    "unswitch-loops",
    "variable-expansion-in-unroller",
    "version-loops-for-strides",
    "vpt",
    "web",
];

/// Those of which there are many, by the start of their names.
const PASSES_OF_GCC_PREFIX: &[&str] = &[
    "ipa-",
    "ira-",
    "isolate-erroneous-paths-",
    "reorder-blocks-algorithm",
    "sched-",
    "simd-cost-model",
    "tree-",
    "vect-cost-model",
];

/// Whether `-fNAME` is an option of an optimizer that says how and not what.
pub fn is_pass_of_gcc(name: &str) -> bool {
    let name = name.strip_prefix("no-").unwrap_or(name);
    let word = name.split('=').next().unwrap_or(name);
    PASSES_OF_GCC.binary_search(&word).is_ok() || PASSES_OF_GCC_PREFIX.iter().any(|p| name.starts_with(p))
}

/// The options `-f...=VALUE` (or `-f...` with a prefix) accepted with no
/// effect.
const NO_EFFECT_F_PREFIX: &[&str] = &[
    "lto=",
    "diagnostics-",
    "no-diagnostics-",
    "message-length=",
    "debug-prefix-map=",
    "file-prefix-map=",
    "macro-prefix-map=",
    "no-sanitize=",
    "excess-precision=",
    "stack-protector",
    "max-errors=",
    "error-limit=",
    "template-depth=",
    "tabstop=",
];

/// The command line with what `-fhardened` of GCC stands for in its place:
/// first, so that an option of the command that says otherwise wins. The
/// checks of `_FORTIFY_SOURCE` need the optimizer; an executable of
/// position is not made where the command says how it is linked.
fn hardened(args: Vec<String>) -> Vec<String> {
    let mut all = vec!["-D_GLIBCXX_ASSERTIONS", "-ftrivial-auto-var-init=zero"];
    all.extend(["-fstack-protector-strong", "-fstack-clash-protection", "-fcf-protection=full"]);
    let level = args.iter().rfind(|a| a.starts_with("-O"));
    if level.is_some_and(|a| a != "-O0") {
        all.push("-D_FORTIFY_SOURCE=3");
    }
    let says = |names: &[&str]| args.iter().any(|a| names.contains(&a.as_str()));
    let position = ["-fPIC", "-fpic", "-fPIE", "-fpie", "-fno-PIC", "-fno-pic", "-fno-PIE", "-fno-pie"];
    if !says(&position) && !says(&["-static", "-no-pie", "-nopie", "-r", "-shared"]) {
        all.extend(["-fPIE", "-pie"]);
    }
    let mut out: Vec<String> = all.into_iter().map(str::to_string).collect();
    out.extend(args.into_iter().filter(|a| a != "-fhardened"));
    if !out.iter().any(|a| a == "-r") {
        out.push("-Wl,-z,relro,-z,now".into());
    }
    out
}

/// Reads the command line of `ryvex cc` (what `linkopt::take` and the
/// options of the incremental builds left of it).
pub fn parse(mut args: Vec<String>) -> Result<Line, String> {
    if args.iter().any(|a| a == "-fhardened") {
        args = hardened(args);
    }
    let mut line = Line {
        opts: ryvex_c::Options::default(),
        inputs: vec![],
        stage: Stage::Link,
        precompiles: false,
        out: None,
        deps: None,
        imports: vec![],
        headers: None,
        query: None,
        verbose: false,
        markers: true,
        help: false,
        debug: false,
        dump_macros: false,
        model: Model::Static,
        hidden_by_default: false,
        tls: None,
        emit_ir: false,
        output: Output::Executable,
        sysroot: None,
        cpu: Features::BASELINE,
        stack_realign: false,
        no_async_tables: false,
        unwind_tables: false,
        frame_pointer: None,
        leaf_frame_pointer: false,
        red_zone: true,
        stack_align: 16,
        stack_probes: false,
        zero_regs: None,
        protection: Default::default(),
        speculation: Default::default(),
        jump_tables: true,
        kernel: false,
        thumb: false,
        arm: ryvex_codegen::arm::Profile::DEFAULT,
        opt_goal: ryvex_codegen::opt_goal::Goal::BestDebugging,
        mingw: false,
        mingw_root: None,
        assembler: ryvex_asm::file::Options::default(),
    };
    let mut args: std::collections::VecDeque<String> = args.into();
    // `-x c` until `-x none`.
    let mut language: Option<String> = None;
    let mut stdin_read = false;
    // Whether an option says the position of the code, and which files of
    // `-specs=` ask for one: those of Fedora.
    let (mut position_said, mut specs_cc1, mut specs_ld) = (false, false, false);
    // `-fcf-protection=`, `-mbranch-protection=`: what they ask for depends
    // on the target.
    let mut protection: Option<String> = None;
    // `-Wa,...`, read at the end: they depend on the target.
    let mut assembler_words: Vec<String> = vec![];
    // The standard of `-std=`, applied at the end (the last one counts).
    let mut standard: Option<String> = None;
    let mut freestanding = false;
    // -fvectorize, -fno-vectorize: the last one.
    let mut vectorize: Option<bool> = None;
    // -mthumb, -marm: the last one.
    let mut thumb = false;
    // `-fgnuc-version`, where it is given.
    let mut gnuc: Option<Option<[u32; 3]>> = None;
    // The triple of the last --target, and -mcpu=, -march=, -mfpu=,
    // -mfloat-abi= (the last of each), read for 32-bit ARM once the target
    // is known.
    let mut triple_name: Option<String> = None;
    // -mabi=: checked once the target is known, whatever their order.
    let mut mabi: Option<String> = None;
    let (mut mcpu, mut march, mut mfpu, mut float_abi): (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    ) = (None, None, None, None);
    // --sysroot: where the headers of the C library are, once the target
    // is known (Android has some for each architecture); -nostdinc wins.
    let (mut sysroot, mut nostdinc): (Option<PathBuf>, bool) = (None, false);
    let mut half = false;
    let (mut profile, mut fentry) = (false, false);
    let mut stack_boundary: Option<String> = None;
    let (mut kernel, mut jump_tables) = (false, None);
    let mut guard = ryvex_codegen::stack_protector::Options::default();
    let mut deps = Deps::default();
    let mut wants_deps = false;
    // `-march=` and the extensions of x86-64 (`-msse4.1`...), read in their
    // order once the target is known.
    let mut cpu_options: Vec<String> = vec![];
    let mut aligned = false;
    let mut check_divisions = None;
    while let Some(a) = args.pop_front() {
        let o = &mut line.opts;
        let deps_flag = |d: &mut Deps, only: bool, system: bool| {
            d.only |= only;
            d.system = system;
        };
        o.conversions.flag(&a);
        position_said |= matches!(
            a.as_str(),
            "-fPIC" | "-fpic" | "-fPIE" | "-fpie" | "-fno-PIC" | "-fno-pic" | "-fno-PIE" | "-fno-pie" | "-r"
        );
        match a.as_str() {
            "-c" => line.stage = line.stage.min(Stage::Object),
            "-E" => line.stage = Stage::Preprocess,
            "-fsyntax-only" => line.stage = line.stage.min(Stage::Syntax),
            "-S" => line.stage = line.stage.min(Stage::Assembly),
            "-emit-ir" => line.emit_ir = true,
            "-o" => line.out = Some(PathBuf::from(value(&mut args, "-o", "")?)),
            "-v" => line.verbose = true,
            "--version" => line.query = Some(Query::Version),
            "-dumpmachine" => line.query = Some(Query::DumpMachine),
            "-dumpversion" | "-dumpfullversion" => line.query = Some(Query::DumpVersion),
            "-h" | "--help" | "help" => line.help = true,
            "-pipe"
            | "-pedantic"
            | "-pedantic-errors"
            | "-w"
            | "-W"
            | "-fpermissive"
            | "-fno-permissive"
            | "-Qunused-arguments"
            | "-no-integrated-as"
            | "-no-canonical-prefixes" => {}
            "-ansi" => standard = Some("c90".into()),
            "-trigraphs" | "-ftrigraphs" => line.opts.trigraphs = Some(true),
            "-fno-trigraphs" => line.opts.trigraphs = Some(false),
            "-P" => line.markers = false,
            "-dM" => line.dump_macros = true,
            "-C" => line.opts.comments = true,
            "-mregparm=0" | "-mregparm=1" | "-mregparm=2" | "-mregparm=3" => {
                o.regparm = a.as_bytes()[a.len() - 1] - b'0';
            }
            "-nostdinc" => nostdinc = true,
            "-pthread" => {
                o.define("_REENTRANT");
                line.inputs.push(Input::Link(a));
            }
            "-static" | "-rdynamic" | "-s" | "-nostdlib" | "-nostartfiles" | "-nodefaultlibs" | "-static-libgcc"
            | "-static-libstdc++" => line.inputs.push(Input::Link(a)),
            "-no-pie" | "-nopie" => line.output = Output::Executable,
            "-pie" => line.output = Output::Pie,
            "-shared" => line.output = Output::Shared,
            "-static-pie" => {
                return Err("-static-pie: RYVEX links executables of position with the dynamic linker (-pie), \
                            not without it"
                    .into());
            }
            "-fPIC" | "-fpic" => line.model = Model::Pic,
            "-fPIE" | "-fpie" => line.model = Model::Pie,
            "-fno-PIC" | "-fno-pic" | "-fno-PIE" | "-fno-pie" => line.model = Model::Static,
            // How much the optimizer of GCC does: `--param max-unroll=4`.
            "--param" => _ = value(&mut args, "--param", "")?,
            _ if a.starts_with("--param=") => {}
            _ if a.starts_with("-fuse-ld=") => line.inputs.push(Input::Link(a)),
            "-Xlinker" | "-u" | "-T" | "-e" | "-z" => {
                let v = value(&mut args, &a, "")?;
                line.inputs.push(Input::Link(a));
                line.inputs.push(Input::Link(v));
            }
            "-M" => deps_flag(&mut deps, true, true),
            "-MM" => deps_flag(&mut deps, true, false),
            "-MD" => {
                deps_flag(&mut deps, false, true);
                wants_deps = true;
            }
            "-MMD" => {
                deps_flag(&mut deps, false, false);
                wants_deps = true;
            }
            "-MP" => deps.phony = true,
            "-MG" => return Err("-MG: a missing header is an error for RYVEX, not a file to make".into()),
            "-m64" => {
                if o.arch.data_layout().pointer_bits() != 64 {
                    return Err(format!("-m64: {} is a target of 32 bits", o.arch.name()));
                }
            }
            "-m32" | "-m16" => match o.arch {
                Arch::X86_64 | Arch::I686 if a == "-m16" => {
                    o.arch = Arch::I686;
                    half = true;
                }
                Arch::X86_64 => o.arch = Arch::I686,
                a if a.data_layout().pointer_bits() == 32 => {}
                arch => return Err(format!("{a}: no such code for {}", arch.name())),
            },
            "-target" | "--target" => {
                let name = value(&mut args, &a, "")?;
                set_target(o, parse_target(&name)?)?;
                line.mingw = mingw_triple(&name);
                triple_name = Some(name);
            }
            "--mingw" => line.mingw_root = Some(PathBuf::from(value(&mut args, "--mingw", "")?)),
            _ if a.starts_with("--mingw=") => line.mingw_root = Some(PathBuf::from(&a["--mingw=".len()..])),
            "--sysroot" => sysroot = Some(PathBuf::from(value(&mut args, "--sysroot", "")?)),
            "--import" => line.imports.push(crate::cc::import(&value(&mut args, "--import", "")?)?),
            "--print-headers" => line.headers = Some(PathBuf::from(value(&mut args, "--print-headers", "")?)),
            "-" => {
                if stdin_read {
                    return Err("-: the standard input is read once".into());
                }
                stdin_read = true;
                let mut text = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
                    .map_err(|e| format!("cannot read the standard input: {e}"))?;
                line.precompiles |= language.as_deref() == Some("c-header");
                line.inputs.push(Input::C(in_language(Source::Stdin(text), language.as_deref())));
            }
            _ if a.starts_with("--target=") => {
                let name = &a["--target=".len()..];
                set_target(o, parse_target(name)?)?;
                line.mingw = mingw_triple(name);
                triple_name = Some(name.to_string());
            }
            _ if a.starts_with("--sysroot=") => sysroot = Some(PathBuf::from(&a["--sysroot=".len()..])),
            _ if a.starts_with("-print-") || a.starts_with("--print-") => line.query = Some(Query::System(a)),
            _ if a.starts_with("-std=") => standard = Some(a["-std=".len()..].to_string()),
            _ if a.starts_with("-O") => {
                o.opt = match &a[2..] {
                    "0" => ryvex_opt::Level::O0,
                    "" | "1" | "g" => ryvex_opt::Level::O1,
                    "2" | "3" | "s" | "z" | "fast" => ryvex_opt::Level::O2,
                    n if n.parse::<u32>().is_ok() => ryvex_opt::Level::O2,
                    _ => return Err(format!("unknown option {a}")),
                };
                line.opt_goal =
                    ryvex_codegen::opt_goal::Goal::of_option(&a[2..]).ok_or(format!("unknown option {a}"))?;
            }
            "-g0"
            | "-ggdb0"
            | "-gno-record-gcc-switches"
            | "-grecord-gcc-switches"
            | "-gno-column-info"
            | "-gcolumn-info"
            | "-gstrict-dwarf"
            | "-gno-strict-dwarf" => line.debug &= !a.ends_with('0'),
            _ if a.starts_with("-g") => line.debug = true,
            _ if a.starts_with("-Wl,") => line.inputs.push(Input::Link(a)),
            _ if a.starts_with("-Wp,") => {
                // Options of the preprocessor: read as if given here; for
                // the preprocessor, -MD and -MMD take the file of the rule.
                let parts: Vec<&str> = a[4..].split(',').collect();
                match parts[..] {
                    [md @ ("-MD" | "-MMD"), file] => {
                        deps_flag(&mut deps, false, md == "-MD");
                        deps.file = Some(PathBuf::from(file));
                        wants_deps = true;
                    }
                    _ => {
                        for (i, p) in parts.iter().enumerate() {
                            args.insert(i, p.to_string());
                        }
                    }
                }
            }
            _ if a.starts_with("-Wa,") => assembler_words.extend(a[4..].split(',').map(str::to_string)),
            "-Xassembler" => assembler_words.push(value(&mut args, "-Xassembler", "")?),
            // What clang makes an error since C99 but where these ask for
            // a warning, or for none.
            "-Wno-implicit-function-declaration" | "-Wno-error=implicit-function-declaration" => {
                o.implicit_functions = true;
            }
            "-Wno-implicit-int" | "-Wno-error=implicit-int" => o.implicit_int = true,
            "-Wno-implicit" | "-Wno-error=implicit" => (o.implicit_functions, o.implicit_int) = (true, true),
            "-Werror=implicit-function-declaration" => o.implicit_functions = false,
            "-Werror=implicit-int" => o.implicit_int = false,
            "-Werror=implicit" => (o.implicit_functions, o.implicit_int) = (false, false),
            _ if a.starts_with("-W") || a.starts_with("-pedantic") => {}
            _ if a.starts_with("-MF") => deps.file = Some(PathBuf::from(value(&mut args, "-MF", &a[3..])?)),
            _ if a.starts_with("-MT") => deps.targets.push(value(&mut args, "-MT", &a[3..])?),
            _ if a.starts_with("-MQ") => deps.targets.push(make_quote(&value(&mut args, "-MQ", &a[3..])?)),
            _ if a.starts_with("-x") => {
                let lang = value(&mut args, "-x", &a[2..])?;
                language = match lang.as_str() {
                    "c" | "c-header" | "assembler" | "assembler-with-cpp" => Some(lang),
                    "none" => None,
                    _ => return Err(format!("-x {lang}: ryvex cc compiles C only")),
                };
            }
            "-include" | "-imacros" | "-isystem" | "-iquote" | "-idirafter" => {
                let v = PathBuf::from(value(&mut args, &a, "")?);
                match a.as_str() {
                    "-include" => o.includes.push(v),
                    "-imacros" => o.macros.push(v),
                    "-isystem" => o.isystem_dirs.push(v),
                    "-iquote" => o.quote_dirs.push(v),
                    _ => o.after_dirs.push(v),
                }
            }
            _ if a.starts_with("-isystem") => o.isystem_dirs.push(PathBuf::from(&a["-isystem".len()..])),
            _ if a.starts_with("-iquote") => o.quote_dirs.push(PathBuf::from(&a["-iquote".len()..])),
            _ if a.starts_with("-idirafter") => o.after_dirs.push(PathBuf::from(&a["-idirafter".len()..])),
            "-I-" => return Err("-I-: use -iquote for the directories of #include \"...\"".into()),
            _ if a.starts_with("-I") => o.include_dirs.push(PathBuf::from(value(&mut args, "-I", &a[2..])?)),
            _ if a.starts_with("-D") => {
                let def = value(&mut args, "-D", &a[2..])?;
                let name = def.split_once('=').map_or(def.as_str(), |d| d.0).to_string();
                o.undefines.retain(|u| *u != name);
                o.define(&def);
            }
            _ if a.starts_with("-U") => {
                let name = value(&mut args, "-U", &a[2..])?;
                o.defines.retain(|(k, _)| *k != name);
                o.undefines.push(name);
            }
            _ if a.starts_with("-L") => {
                let dir = value(&mut args, "-L", &a[2..])?;
                line.inputs.push(Input::Link(format!("-L{dir}")));
            }
            _ if a.starts_with("-l") => {
                let lib = value(&mut args, "-l", &a[2..])?;
                line.inputs.push(Input::Link(format!("-l{lib}")));
            }
            _ if a.starts_with("-mtune=") => {}
            _ if a.starts_with("-mcpu=") => mcpu = Some(a["-mcpu=".len()..].to_string()),
            _ if a.starts_with("-mabi=") => mabi = Some(a["-mabi=".len()..].to_string()),
            _ if a.starts_with("-mfpu=") => mfpu = Some(a["-mfpu=".len()..].to_string()),
            _ if a.starts_with("-mfloat-abi=") => float_abi = Some(a["-mfloat-abi=".len()..].to_string()),
            "-fno-omit-frame-pointer" => line.frame_pointer = Some(true),
            "-fstack-clash-protection" => line.stack_probes = true,
            "-fno-stack-clash-protection" => line.stack_probes = false,
            "-mno-red-zone" | "-mred-zone" if o.arch == Arch::X86_64 => line.red_zone = a == "-mred-zone",
            "-fomit-frame-pointer" => line.frame_pointer = Some(false),
            "-mno-omit-leaf-frame-pointer" | "-momit-leaf-frame-pointer" => {
                line.leaf_frame_pointer = a == "-mno-omit-leaf-frame-pointer"
            }
            // How the code reaches the thread-local variables is chosen by
            // `-ftls-model=`.
            _ if a.starts_with("-mtls-dialect=") => {}
            "-fcf-protection" => protection = Some("-fcf-protection=full".into()),
            "-fno-cf-protection" => protection = None,
            _ if a.starts_with("-fcf-protection=") => protection = Some(a),
            _ if a.starts_with("-mbranch-protection=") && o.arch == Arch::Aarch64 => protection = Some(a),
            "-fjump-tables" | "-fno-jump-tables" => jump_tables = Some(a == "-fjump-tables"),
            _ if a.starts_with("-mprefer-vector-width=") && matches!(o.arch, Arch::X86_64 | Arch::I686) => {}
            // The precision of x87, which the start-up code of the program
            // sets: that of `long double` is the default.
            "-mpc80" if matches!(o.arch, Arch::X86_64 | Arch::I686) => {}
            // What a call with variable arguments says of its floats in al is
            // said all the same.
            "-mskip-rax-setup" | "-mno-fp-ret-in-387" if o.arch == Arch::X86_64 => {}
            "-mpc32" | "-mpc64" if matches!(o.arch, Arch::X86_64 | Arch::I686) => line.inputs.push(Input::Link(a)),
            // (Read once the architecture is known: `-m32` may be after it.)
            _ if (a.starts_with("-mpreferred-stack-boundary=") || a.starts_with("-mstack-alignment="))
                && matches!(o.arch, Arch::X86_64 | Arch::I686) =>
            {
                stack_boundary = Some(a);
            }
            // The instructions of AMD, which no code of RYVEX uses, and the
            // test of Windows, of older versions of GCC.
            "-mno-3dnow" | "-mno-3dnowa" | "-mno-sse4a" if matches!(o.arch, Arch::X86_64 | Arch::I686) => {}
            "-fno-stack-check" => {}
            // The register of the platform, which RYVEX never uses.
            "-ffixed-x18" if o.arch == Arch::Aarch64 => {}
            // The code of `small` goes wherever that of `tiny` does.
            "-mcmodel=small" | "-mcmodel=tiny" if o.arch == Arch::Aarch64 => {}
            "-mstrict-align" | "-mno-unaligned-access" | "-mno-strict-align" | "-munaligned-access"
                if o.arch == Arch::Aarch64 =>
            {
                aligned = a.ends_with("strict-align") != a.starts_with("-mno");
            }
            "-mcheck-zero-division" | "-mno-check-zero-division" => {
                check_divisions = Some(!a.starts_with("-mno"));
            }
            "-mlittle-endian" if o.arch == Arch::Aarch64 => {}
            "-mstackrealign" => line.stack_realign = true,
            "-mno-stackrealign" => line.stack_realign = false,
            "-mthumb" => thumb = true,
            "-marm" => thumb = false,
            _ if a.starts_with("-march=") || Features::BASELINE.option(&a).is_some() => {
                if let Some(name) = a.strip_prefix("-march=") {
                    march = Some(name.to_string());
                }
                cpu_options.push(a)
            }
            // The code reaches every symbol from rip, in the last 2 GiB of
            // the addresses as in the first.
            // The tools of the kernel know no tables of jumps among the
            // code.
            "-mcmodel=kernel" if o.arch == Arch::X86_64 => kernel = true,
            "-mfpmath=sse" | "-mieee-fp" | "-mcmodel=small" if matches!(o.arch, Arch::X86_64 | Arch::I686) => {}
            _ if a.starts_with("-ffreestanding") => {
                freestanding = true;
                o.builtins = false;
            }
            "-fmath-errno" => o.math_errno = Some(true),
            "-ffp-contract=on" => o.fp_contract = FpContract::On,
            "-ffp-contract=fast" => o.fp_contract = FpContract::Fast,
            "-ffp-contract=fast-honor-pragmas" => o.fp_contract = FpContract::FastHonorPragmas,
            "-ffp-contract=off" => o.fp_contract = FpContract::Off,
            _ if a.starts_with("-ffp-contract=") => {
                return Err(format!("{a}: the contraction is on, off, fast or fast-honor-pragmas"));
            }
            "-fwrapv" | "-fno-strict-overflow" => o.wrapv = true,
            "-finline" | "-fno-inline" => o.no_inline = a == "-fno-inline",
            "-foptimize-sibling-calls" | "-fno-optimize-sibling-calls" => o.no_sibling_calls = a.starts_with("-fno-"),
            "-fgnu89-inline" => o.gnu89_inline = true,
            "-fno-gnu89-inline" => o.gnu89_inline = false,
            // The option of clang, whose own version is 4.2.1; 0 is none.
            _ if a.starts_with("-fgnuc-version=") => {
                let mut version = [0; 3];
                let words: Vec<&str> = a["-fgnuc-version=".len()..].split('.').collect();
                let numbers: Option<Vec<u32>> = words.iter().map(|w| w.parse().ok().filter(|&n| n < 100)).collect();
                match numbers {
                    Some(n) if n.len() <= 3 => version[..n.len()].copy_from_slice(&n),
                    _ => return Err(format!("{a}: a version is as 4.2.1")),
                }
                gnuc = Some((version[0] != 0).then_some(version));
            }
            // Nothing but the refusal of the attribute `cleanup`.
            "-fasynchronous-unwind-tables" => line.no_async_tables = false,
            "-fno-asynchronous-unwind-tables" => line.no_async_tables = true,
            "-funwind-tables" => line.unwind_tables = true,
            "-fno-unwind-tables" => line.unwind_tables = false,
            "-fexceptions" => o.exceptions = true,
            "-fno-exceptions" => o.exceptions = false,
            "-fcommon" => o.common = true,
            "-fno-common" => o.common = false,
            "-fno-wrapv" | "-fstrict-overflow" => o.wrapv = false,
            "-fvectorize" | "-ftree-vectorize" | "-ftree-loop-vectorize" => vectorize = Some(true),
            "-fno-vectorize" | "-fno-tree-vectorize" | "-fno-tree-loop-vectorize" => vectorize = Some(false),
            "-fipa-icf" | "-fipa-icf-functions" => o.merge_functions = true,
            "-fno-ipa-icf" | "-fno-ipa-icf-functions" => o.merge_functions = false,
            "-fstrict-aliasing" => o.strict_aliasing = true,
            "-fno-strict-aliasing" => o.strict_aliasing = false,
            "-fno-math-errno" => o.math_errno = Some(false),
            // As with clang, -ffast-math contracts as -ffp-contract=fast.
            "-ffast-math" => {
                o.math_errno = Some(false);
                o.fp_contract = FpContract::Fast;
                o.limited_range = true;
                o.rounding_math = false;
            }
            "-fno-fast-math" => {
                o.math_errno = None;
                o.fp_contract = FpContract::On;
                o.limited_range = false;
            }
            "-frounding-math" => o.rounding_math = true,
            "-fno-rounding-math" => o.rounding_math = false,
            "-fshort-wchar" => o.short_wchar = true,
            "-fms-extensions" | "-fms-anonymous-structs" => o.ms_extensions = true,
            "-fno-ms-extensions" | "-fno-ms-anonymous-structs" => o.ms_extensions = false,
            "-fno-short-wchar" => o.short_wchar = o.os == Os::Windows,
            "-ftrivial-auto-var-init=zero" => o.fill_locals = Some(0),
            "-ftrivial-auto-var-init=pattern" => o.fill_locals = Some(ryvex_c::PATTERN),
            "-ftrivial-auto-var-init=uninitialized" => o.fill_locals = None,
            _ if a.starts_with("-ftrivial-auto-var-init=") => {
                return Err(format!("{a}: the variables are made zero, pattern, or left uninitialized"));
            }
            // The tests of what C leaves undefined.
            _ if a.starts_with("-fsanitize=") => {
                let these = Checks::parse(&a["-fsanitize=".len()..], false).map_err(|e| format!("{a}: {e}"))?;
                o.sanitize.checks = o.sanitize.checks.with(these);
            }
            _ if a.starts_with("-fno-sanitize=") => {
                let these = Checks::parse(&a["-fno-sanitize=".len()..], true)?;
                o.sanitize.checks = o.sanitize.checks.without(these);
            }
            "-fsanitize-trap" | "-fsanitize-undefined-trap-on-error" => o.sanitize.trap = Checks::ALL,
            "-fno-sanitize-trap" => o.sanitize.trap = Checks::NONE,
            _ if a.starts_with("-fsanitize-trap=") => {
                o.sanitize.trap = o.sanitize.trap.with(Checks::parse(&a["-fsanitize-trap=".len()..], true)?);
            }
            _ if a.starts_with("-fno-sanitize-trap=") => {
                o.sanitize.trap = o.sanitize.trap.without(Checks::parse(&a["-fno-sanitize-trap=".len()..], true)?);
            }
            "-fno-sanitize-recover" => o.sanitize.fatal = Checks::ALL,
            "-fsanitize-recover" => o.sanitize.fatal = Checks::NONE,
            _ if a.starts_with("-fno-sanitize-recover=") => {
                let these = Checks::parse(&a["-fno-sanitize-recover=".len()..], true)?;
                o.sanitize.fatal = o.sanitize.fatal.with(these);
            }
            _ if a.starts_with("-fsanitize-recover=") => {
                let these = Checks::parse(&a["-fsanitize-recover=".len()..], true)?;
                o.sanitize.fatal = o.sanitize.fatal.without(these);
            }
            "-finstrument-functions" => o.instrument = true,
            "-fno-instrument-functions" => o.instrument = false,
            _ if a.starts_with("-fpatchable-function-entry=") => {
                let (all, before) = a["-fpatchable-function-entry=".len()..].split_once(',').unwrap_or_else(|| {
                    // Alone, those after the first address.
                    (&a["-fpatchable-function-entry=".len()..], "0")
                });
                let said =
                    all.parse::<u16>().ok().zip(before.parse::<u16>().ok()).filter(|(all, before)| before <= all);
                let Some((all, before)) = said else {
                    return Err(format!("{a}: how many instructions (up to 65535), and how many of them are before"));
                };
                (o.entry.before, o.entry.after) = (before, all - before);
            }
            "-pg" => profile = true,
            "-mfentry" => fentry = true,
            "-mno-fentry" => fentry = false,
            _ if a.starts_with("-fzero-call-used-regs=") => {
                let name = &a["-fzero-call-used-regs=".len()..];
                line.zero_regs = ryvex_codegen::zero_regs::Which::named(name).map_err(|e| format!("{a}: {e}"))?;
            }
            // Those that Fedora and its kin build their packages with, which
            // say the options by default of GCC there; no other is read.
            // The assembler of RYVEX, which it always uses.
            "-fintegrated-as" | "-integrated-as" => {}
            "-specs" | "--specs" => {
                let file = value(&mut args, "-specs", "")?;
                args.push_front(format!("-specs={file}"));
            }
            _ if a.starts_with("-specs=") || a.starts_with("--specs=") => {
                match a.rsplit(['/', '=']).next().unwrap_or_default() {
                    "redhat-hardened-cc1" => specs_cc1 = true,
                    "redhat-hardened-ld" => specs_ld = true,
                    // A plugin of GCC that notes how a file was built.
                    "redhat-annobin-cc1" | "redhat-annobin-select-gcc-built-plugin" | "redhat-hardened-ld-errors" => {}
                    _ => {
                        return Err(format!(
                            "{a}: RYVEX reads no file of options of GCC (it knows what those of Fedora say, \
                             redhat-hardened-cc1, redhat-hardened-ld and redhat-annobin-cc1)"
                        ));
                    }
                }
            }
            "-fcx-limited-range" => o.limited_range = true,
            "-fno-cx-limited-range" => o.limited_range = false,
            "-fbuiltin" => o.builtins = true,
            "-fno-builtin" => o.builtins = false,
            // The functions RYVEX computes in place: none of them is then.
            _ if a.strip_prefix("-fno-builtin-").is_some_and(|f| {
                let base = f.strip_suffix('f').unwrap_or(f);
                matches!(
                    base,
                    "sqrt"
                        | "floor"
                        | "ceil"
                        | "trunc"
                        | "rint"
                        | "nearbyint"
                        | "round"
                        | "roundeven"
                        | "fabs"
                        | "copysign"
                        | "fmin"
                        | "fmax"
                        | "fma"
                )
            }) =>
            {
                o.builtins = false
            }
            // The others name functions RYVEX does not compute in place.
            _ if a.starts_with("-fno-builtin-") => {}
            _ if a.starts_with("-fvisibility=") => {
                line.hidden_by_default = match &a["-fvisibility=".len()..] {
                    "hidden" | "internal" => true,
                    "default" | "protected" => false,
                    _ => return Err(format!("{a}: the visibility is default, hidden, internal or protected")),
                }
            }
            _ if a.starts_with("-ftls-model=") => {
                let name = &a["-ftls-model=".len()..];
                line.tls =
                    Some(ryvex_codegen::tls::Model::named(name).ok_or(format!(
                        "{a}: the model is global-dynamic, local-dynamic, initial-exec or local-exec"
                    ))?);
            }
            "-fsigned-char" | "-funsigned-char" | "-fno-signed-char" | "-fno-unsigned-char" => {
                let signed = matches!(a.as_str(), "-fsigned-char" | "-fno-unsigned-char");
                o.char_signed = Some(signed);
            }
            _ if matches!(o.arch, Arch::X86_64 | Arch::I686)
                && ["-mindirect-branch", "-mno-indirect-branch", "-mfunction-return", "-mharden-sls"]
                    .iter()
                    .any(|p| a.starts_with(p)) =>
            {
                line.speculation.read(&a).ok_or_else(|| format!("unknown option {a}"))??
            }
            _ if a.starts_with("-mstack-protector-guard") => {
                let (what, value) = a["-mstack-protector-guard".len()..].split_once('=').unwrap_or(("?", ""));
                let value = value.to_string();
                match what {
                    "" => guard.kind = Some(value),
                    "-reg" => guard.reg = Some(value),
                    "-symbol" => guard.symbol = Some(value),
                    "-offset" => {
                        guard.offset = Some(value.parse().map_err(|_| format!("{a}: the offset is a number"))?)
                    }
                    _ => return Err(format!("unknown option {a}")),
                }
            }
            "-fstack-protector" => o.stack_protector = ryvex_c::StackProtector::Basic,
            "-fstack-protector-strong" => o.stack_protector = ryvex_c::StackProtector::Strong,
            "-fstack-protector-all" => o.stack_protector = ryvex_c::StackProtector::All,
            // RYVEX reads no attribute `stack_protect`: no function asks.
            "-fno-stack-protector" | "-fstack-protector-explicit" => o.stack_protector = ryvex_c::StackProtector::Off,
            _ if a.starts_with("-f") => {
                let f = &a[2..];
                let known = NO_EFFECT_F.contains(&f) || NO_EFFECT_F_PREFIX.iter().any(|p| f.starts_with(p));
                if !known && !is_pass_of_gcc(f) {
                    return Err(format!("unknown option {a} (ryvex cc --help lists the options it reads)"));
                }
            }
            _ if a.starts_with('-') && a.len() > 1 => {
                return Err(format!("unknown option {a} (ryvex cc --help lists the options it reads)"));
            }
            _ => {
                line.precompiles |= match &language {
                    Some(l) => l == "c-header",
                    None => a.ends_with(".h"),
                };
                line.inputs.push(input(a, language.as_deref())?);
            }
        }
    }
    if specs_cc1 && !position_said {
        line.model = Model::Pie;
    }
    let has = |name: &str| line.inputs.iter().any(|i| matches!(i, Input::Link(a) if a == name));
    if specs_ld && line.output == Output::Executable && !has("-static") && !has("-r") {
        line.output = Output::Pie;
        line.inputs.push(Input::Link("-Wl,-z,now".into()));
    }
    let target = line.opts.target();
    if let Some(option) = protection {
        use ryvex_codegen::branch_protection::Protection;
        let (name, value) = option.split_once('=').unwrap_or_default();
        let asked = match (name, target.arch) {
            ("-mbranch-protection", _) => Protection::of_aarch64(value).map_err(|e| format!("{option}: {e}"))?,
            _ => Protection::of_x86(value)
                .ok_or_else(|| format!("{option}: the choices are full, branch, return and none"))?,
        };
        let there = match name {
            "-mbranch-protection" => target.arch == Arch::Aarch64,
            _ => matches!(target.arch, Arch::X86_64 | Arch::I686),
        };
        // The objects of ELF say it to the system; on the others it has no
        // effect.
        if there && target.os.elf() {
            line.protection = asked;
            for (name, value) in asked.macros(target.arch) {
                line.opts.define(&format!("{name}={value}"));
            }
        }
    }
    let zeroes = matches!(target.arch, Arch::X86_64 | Arch::I686 | Arch::Aarch64) && target.os.elf();
    if let Some(which) = line.zero_regs.filter(|_| !zeroes) {
        return Err(format!(
            "-fzero-call-used-regs={}: x86-64, i686 and AArch64 have it, on Linux and FreeBSD, not {}",
            which.name(),
            target.name()
        ));
    }
    if line.opts.char_signed == Some(ryvex_c::parse::char_is_signed(target)) {
        line.opts.char_signed = None;
    }
    line.assembler = assembler_options(assembler_words, line.opts.arch)?;
    if let Some(std) = standard {
        apply_standard(&mut line.opts, &std)?;
    }
    use ryvex_codegen::opt_goal::Goal;
    line.opts.small = matches!(line.opt_goal, Goal::Size | Goal::AggressiveSize);
    line.opts.vectorize = vectorize.unwrap_or(!line.opts.small);
    if line.precompiles && line.stage > Stage::Syntax {
        if line.inputs.len() != 1 {
            return Err("a header to precompile (-x c-header, FILE.h) is alone on the command line".into());
        }
        if line.stage == Stage::Assembly {
            return Err("-S: a header to precompile has no code".into());
        }
        line.stage = Stage::Object;
    }
    let of_c = line.inputs.iter().any(|i| matches!(i, Input::C(Source::File(_) | Source::Stdin(_))));
    line.cpu = cpu_of(&mut line.opts, &cpu_options, mcpu.as_deref())?;
    if aligned {
        line.cpu = line.cpu.aligned();
    }
    // As GCC and clang on each architecture.
    let checks = matches!(line.opts.arch, Arch::Loongarch64 | Arch::Mips64 | Arch::Mips64el);
    if !check_divisions.unwrap_or(checks) && divides_freely(line.opts.arch) {
        line.cpu = line.cpu.with_free_divisions();
    }
    let target = line.opts.target();
    if let Some(name) = mabi {
        check_abi(target, &name)?;
    }
    line.opts.file_assembly = crate::cc::machine(target).is_some();
    if let Some(a) = stack_boundary {
        let (name, n) = a.split_once('=').unwrap_or_default();
        let n: Option<u32> = n.parse().ok();
        let bytes = if name == "-mstack-alignment" { n } else { n.and_then(|n| 1u32.checked_shl(n)) };
        match (bytes, target.arch) {
            (Some(n @ (8 | 16)), Arch::X86_64) => line.stack_align = n,
            // Each function then aligns it for itself.
            (Some(4 | 8), Arch::I686) => line.stack_realign = true,
            (Some(16), Arch::I686) => {}
            _ => {
                return Err(format!("{a}: the stack is aligned to 16 bytes, or to 8 on x86-64 (4 or 8 on i686)"));
            }
        }
    }
    if line.stack_align < 16 && !line.cpu.has(ryvex_codegen::cpu::Features::NO_SSE) {
        // As GCC: a register of SSE is kept on the stack aligned to 16.
        return Err("a stack aligned to 8 bytes is for code without the registers of SSE (-mno-sse)".into());
    }
    // Only the backend of i686 realigns the stack.
    line.stack_realign &= target.arch == Arch::I686;
    if target.arch == Arch::Armv7 {
        let options = ArmOptions { mcpu: mcpu.as_deref(), march: march.as_deref(), mfpu: mfpu.as_deref() };
        line.arm = arm_profile(target, triple_name.as_deref(), options, float_abi.as_deref())?;
        if thumb && !line.arm.level.has_v7() {
            return Err(format!(
                "-mthumb: RYVEX writes Thumb-2 code, which ARMv7 has, not the Thumb-1 of {}: compile in A32 (-marm, \
                 the default)",
                line.arm.level.name()
            ));
        }
    } else if let Some(option) = mfpu.map(|v| format!("-mfpu={v}")).or(float_abi.map(|v| format!("-mfloat-abi={v}"))) {
        return Err(format!("{option}: an option of 32-bit ARM, not of {}", target.name()));
    }
    // Only the backend of ARMv7 writes Thumb-2, with the macros of clang.
    line.thumb = thumb && target.arch == Arch::Armv7;
    if line.thumb {
        for m in ["__thumb__=1", "__thumb2__=1", "__THUMBEL__=1"] {
            line.opts.define(m);
        }
    }
    if line.mingw_root.is_some() {
        if target.os != Os::Windows {
            return Err(format!("--mingw: the root of MinGW-w64 is for the targets of Windows, not {}", target.name()));
        }
        line.mingw = true;
    }
    if line.mingw {
        // What GCC and clang define there, not the headers of MinGW-w64;
        // the names a program may have are left out of the strict editions.
        let strict = line.opts.dialect().no_asm;
        let of_programs = ["WIN32", "WIN64", "WINNT"].into_iter().filter(|_| !strict);
        let names = ["__MINGW32__", "__MINGW64__", "__MSVCRT__", "__WIN32", "__WIN32__", "__WIN64", "__WIN64__"];
        let names = names.into_iter().chain(["__WINNT", "__WINNT__"]).chain(of_programs);
        line.opts.defines.splice(0..0, names.map(|n| (n.to_string(), None)));
    }
    line.opts.gnuc_version = gnuc.unwrap_or_else(|| gnuc_of(&line, target));
    if line.opts.common && !target.os.elf() {
        return Err(format!("-fcommon: RYVEX writes the common symbols of ELF only, not for {}", target.name()));
    }
    if profile {
        if !fentry || target.arch != Arch::X86_64 {
            return Err("-pg: RYVEX calls __fentry__ at the start of the functions of x86-64 (-pg -mfentry), and has \
                        no other call for a profile"
                .into());
        }
        if line.stage == Stage::Link {
            return Err("-pg: RYVEX compiles for it (-c), and links no program that writes its profile".into());
        }
        line.opts.entry.fentry = true;
    }
    if line.opts.entry != Default::default() && !ryvex_c::has::has_entries(target) {
        return Err(format!(
            "-fpatchable-function-entry, -mfentry: for x86-64 and AArch64, on Linux and FreeBSD, not for {}",
            target.name()
        ));
    }
    // Where RYVEX knows of no canary, the stack protector is accepted with
    // no effect, as before it had one.
    let by_thunks = line.speculation.calls != ryvex_codegen::speculation::Thunk::Keep;
    line.jump_tables = jump_tables.unwrap_or(!kernel) && !by_thunks;
    line.kernel = kernel;
    line.opts.stack_guard = guard.guard(target)?;
    if ryvex_codegen::stack_protector::guard(target).is_none() {
        line.opts.stack_protector = ryvex_c::StackProtector::Off;
    }
    line.sysroot.clone_from(&sysroot);
    if nostdinc {
        line.opts.system_include_dirs = Some(vec![]);
    } else if let Some(dir) = sysroot {
        let usr = dir.join("usr/include");
        line.opts.system_include_dirs = Some(if target.is_android() {
            vec![usr.join(ryvex_codegen::android::triple(target.arch)), usr]
        } else {
            vec![usr]
        });
    }
    if freestanding {
        line.opts.define("__STDC_HOSTED__=0");
    }
    if half && line.stage > Stage::Syntax && of_c {
        let thunks = line.speculation != Default::default();
        if line.model != Model::Static || thunks || line.stage == Stage::Link {
            return Err("-m16: the code of 16 bits is that of an object of fixed address (-c, -fno-pic), without the \
                        thunks of the jumps by registers"
                .into());
        }
        line.cpu = line.cpu.without_sse().with_half();
        line.jump_tables = false;
    }
    if line.opts.regparm > 0 && line.opts.arch != Arch::I686 {
        return Err(format!("-mregparm: a convention of i686, not of {}", target.name()));
    }
    if line.opts.comments && line.stage != Stage::Preprocess {
        return Err("-C keeps the comments in the output of -E".into());
    }
    if line.emit_ir && line.stage != Stage::Assembly {
        return Err("-emit-ir writes the module of the IR with -S".into());
    }
    // -MF, -MT and -MP alone ask nothing.
    if deps.only || wants_deps {
        line.deps = Some(deps);
    }
    Ok(line)
}

/// The architectures whose processor goes on after a division by 0
/// ([`Features::FREE_DIVISIONS`]).
fn divides_freely(arch: Arch) -> bool {
    matches!(
        arch,
        Arch::Aarch64
            | Arch::Riscv64
            | Arch::Riscv32
            | Arch::Loongarch64
            | Arch::Mips64
            | Arch::Mips64el
            | Arch::Ppc64
            | Arch::Ppc64le
    )
}

/// The extensions of x86-64 and i686 that `-march=`, `-msse4.1`,
/// `-mno-avx`... ask for, in their order; ryvex-c predefines the macros
/// clang defines for them (`__SSE4_1__`, `__AVX__`...) for the processor of
/// the thread ([`ryvex_c::pp::predefined`]), before the `-D` and `-U`. The
/// backend of i686 uses SSE4.1 and FMA for its floats (it computes the
/// vectors lane by lane). For AArch64, `-march=armv8.2-a+crypto` or
/// `-mcpu=cortex-a72` say which functions of `<arm_neon.h>` and
/// `<arm_acle.h>` a program may use: the last `-march=`, which counts more
/// than `-mcpu=`, as with clang. For RISC-V, `-march=rv64g` says a processor
/// without the instructions of 16 bits. For the other architectures `-march=` is
/// accepted (32-bit ARM reads it for its version, [`arm_profile`]), and the
/// extensions of x86 refused.
fn cpu_of(o: &mut ryvex_c::Options, options: &[String], mcpu: Option<&str>) -> Result<Features, String> {
    let mut cpu = Features::BASELINE;
    if o.arch == Arch::Aarch64 {
        let march = options.iter().rev().find_map(|a| a.strip_prefix("-march="));
        cpu = match (march, mcpu) {
            (Some(name), _) => Features::march_aarch64(name, o.os).map_err(|e| format!("-march={name}: {e}"))?,
            (None, Some(name)) => Features::mcpu_aarch64(name, o.os).map_err(|e| format!("-mcpu={name}: {e}"))?,
            _ => Features::aarch64(o.os),
        };
    }
    // The processor first, whose extensions the other options add to or take
    // from wherever they are, as with GCC and clang.
    let (of_processor, rest): (Vec<&String>, Vec<&String>) = options.iter().partition(|a| a.starts_with("-march="));
    for a in of_processor.into_iter().chain(rest) {
        match o.arch {
            Arch::X86_64 | Arch::I686 => cpu = cpu.option(a).expect("an option about the processor")?,
            Arch::Riscv64 | Arch::Riscv32 if a.starts_with("-march=") => {
                cpu = Features::march_riscv(&a["-march=".len()..], o.arch == Arch::Riscv64)
                    .map_err(|e| format!("{a}: {e}"))?
            }
            Arch::Aarch64 if a == "-mgeneral-regs-only" => cpu = cpu.without_sse(),
            _ if a.starts_with("-march=") => {}
            arch => return Err(format!("{a}: an extension of x86-64, which {} does not have", arch.name())),
        }
    }
    Ok(cpu)
}

/// `-mabi=`, by the names of clang and of GCC: the convention RYVEX has for
/// the target and no other, whose calls would not agree with its own.
fn check_abi(target: Target, name: &str) -> Result<(), String> {
    use ryvex_codegen::Abi;
    let has: &[&str] = match target.arch {
        Arch::Riscv64 | Arch::Loongarch64 => &["lp64d"],
        Arch::Riscv32 => &["ilp32d"],
        Arch::Aarch64 if target.os == Os::Macos => &["darwinpcs"],
        Arch::Aarch64 => &["aapcs", "lp64"],
        Arch::Armv7 => &["aapcs-linux"],
        Arch::Mips64 | Arch::Mips64el => &["n64", "64"],
        Arch::Ppc64 if target.abi == Abi::Elfv1 => &["elfv1"],
        Arch::Ppc64 | Arch::Ppc64le => &["elfv2"],
        _ => &[],
    };
    match has {
        [] => Err(format!("-mabi={name}: {} has no other convention than its own", target.name())),
        _ if has.contains(&name) => Ok(()),
        _ => Err(format!("-mabi={name}: the convention of {} is {}", target.name(), has[0])),
    }
}

/// `-mcpu=`, `-march=` and `-mfpu=` as given (the last of each).
struct ArmOptions<'a> {
    mcpu: Option<&'a str>,
    march: Option<&'a str>,
    mfpu: Option<&'a str>,
}

/// The profile of 32-bit ARM of a command ([`ryvex_codegen::arm`]): that of
/// the triple (ARMv7-A without one), the processor of `-mcpu=`, the version
/// of `-march=` (with the unit of floats of each), the unit of `-mfpu=`, the
/// convention of `-mfloat-abi=`, as clang reads them. The floats cross calls
/// in the VFP registers with `gnueabihf`, and on ARMv7-A Linux unless the
/// triple says `gnueabi` (`armv7`, `armv7-linux`: RYVEX's names, hard
/// float as they always were); in the core registers otherwise, Android
/// whatever it is told. The older versions are compiled for Linux and
/// Android.
fn arm_profile(
    target: Target,
    triple: Option<&str>,
    o: ArmOptions,
    float_abi: Option<&str>,
) -> Result<Profile, String> {
    let parts: Vec<&str> = triple.map(|t| t.split('-').collect()).unwrap_or_default();
    let soft = parts.contains(&"gnueabi") || target.is_android();
    let mut profile = Profile { hard_float: !soft, ..Profile::DEFAULT };
    if let Some(p) = Profile::of_triple(parts.first().copied().unwrap_or(""), parts.contains(&"gnueabihf")) {
        profile = p?;
        profile.hard_float |= profile.level.has_v7() && !soft;
    }
    if let Some(cpu) = o.mcpu
        && let Some(found) = ryvex_codegen::arm::Level::of_mcpu(cpu)
    {
        let (level, vfp) = found?;
        profile = Profile { level, vfp, ..profile };
    }
    if let Some(arch) = o.march {
        let level = ryvex_codegen::arm::Level::of_march(arch)?;
        profile = Profile { level, vfp: level.has_vfp(), ..profile };
    }
    if let Some(fpu) = o.mfpu {
        profile = profile.with_fpu(fpu)?;
    }
    if let Some(abi) = float_abi {
        profile = profile.with_float_abi(abi)?;
    }
    if target.is_android() && profile.hard_float {
        return Err(format!(
            "-mfloat-abi=hard: Android passes floats in the core registers ({}), as its libraries do",
            target.name()
        ));
    }
    if profile != Profile::DEFAULT && target.is_freebsd() {
        return Err(format!("{}: RYVEX compiles for ARMv7-A with hard float there", target.name()));
    }
    profile.checked()
}

/// A text read as `-x` says: C, or assembly.
fn in_language(source: Source, language: Option<&str>) -> Source {
    match language {
        Some("assembler") => Source::Assembly { text: Box::new(source), preprocessed: false },
        Some("assembler-with-cpp") => Source::Assembly { text: Box::new(source), preprocessed: true },
        _ => source,
    }
}

/// The options of GNU as (`-Wa,...`, `-Xassembler`): those that ask for what
/// the assembler of RYVEX does are read, the others refused by their name.
fn assembler_options(words: Vec<String>, arch: Arch) -> Result<ryvex_asm::file::Options, String> {
    let mut to = ryvex_asm::file::Options::default();
    let mut words = words.into_iter();
    while let Some(w) = words.next() {
        let mut next = |what: &str| words.next().ok_or(format!("-Wa,{what} needs a value"));
        match w.as_str() {
            "--noexecstack" => to.noexecstack = true,
            "-I" => to.include.push(next("-I")?.into()),
            "--defsym" => {
                let def = next("--defsym")?;
                let read = def.split_once('=').and_then(|(name, n)| {
                    let hex = n.strip_prefix("0x").map(|h| i64::from_str_radix(h, 16));
                    Some((name.to_string(), hex.unwrap_or_else(|| n.parse()).ok()?))
                });
                to.symbols.push(read.ok_or(format!("-Wa,--defsym,{def}: NAME=NUMBER is wanted"))?);
            }
            "--64" if arch == Arch::X86_64 => {}
            "--32" if arch == Arch::I686 => {}
            // What it does already, or that changes messages alone; the
            // instructions of every processor are read; no line of the
            // source is told to a debugger.
            ""
            | "--fatal-warnings"
            | "--warn"
            | "--no-warn"
            | "-W"
            | "--divide"
            | "-mrelax-relocations=yes"
            | "-mx86-used-note=no"
            | "--generate-missing-build-notes=no"
            | "--nocompress-debug-sections"
            | "-g"
            | "--gen-debug"
            | "-g0" => {}
            _ if w.starts_with("--gdwarf-") || w.starts_with("-gdwarf-") => {}
            _ if w.starts_with("--compress-debug-sections") => {}
            _ if ["-march=", "-mtune=", "-mcpu="].iter().any(|p| w.starts_with(p)) => {}
            _ if w.starts_with("-I") => to.include.push(w[2..].into()),
            _ => return Err(format!("-Wa,{w}: the assembler of RYVEX does not have this option")),
        }
    }
    Ok(to)
}

/// A file of the command line: C, assembly, or for the linker.
fn input(a: String, language: Option<&str>) -> Result<Input, String> {
    if language.is_some() {
        return Ok(Input::C(in_language(Source::File(PathBuf::from(a)), language)));
    }
    let ext = Path::new(&a).extension().and_then(|e| e.to_str()).unwrap_or("");
    match ext {
        "c" | "i" | "h" => Ok(Input::C(Source::File(PathBuf::from(a)))),
        "s" => Ok(Input::C(in_language(Source::File(PathBuf::from(a)), Some("assembler")))),
        "S" | "sx" => Ok(Input::C(in_language(Source::File(PathBuf::from(a)), Some("assembler-with-cpp")))),
        "asm" => Err(format!("{a}: RYVEX assembles the syntax of GNU as alone (FILE.s, FILE.S)")),
        "cc" | "cpp" | "cxx" | "c++" | "C" | "cp" | "ii" | "m" | "mm" | "M" => {
            Err(format!("{a}: ryvex cc compiles C only (C++ and Objective-C are not C)"))
        }
        _ => Ok(Input::Link(a)),
    }
}

fn set_target(o: &mut ryvex_c::Options, target: Target) -> Result<(), String> {
    (o.arch, o.os, o.abi) = (target.arch, target.os, target.abi);
    if o.arch == Arch::Wasm32 {
        return Err("ryvex cc compiles for x86_64, aarch64, riscv64, loongarch64, ppc64le, ppc64, \
                    mips64el, mips64, s390x, sparc64, i686, riscv32 and armv7"
            .into());
    }
    if let (true, Some(why)) = (target.is_freebsd(), ryvex_codegen::freebsd::refused(target.arch)) {
        return Err(format!("{}: {why}", target.name()));
    }
    if ryvex_c::abi::Conv::of(target).is_none() && target.os != Os::Linux {
        return Err(format!("ryvex cc does not compile for {} yet", target.name()));
    }
    if let (true, Some(why)) = (target.is_android(), ryvex_codegen::android::refused(target.arch)) {
        return Err(format!("{}: {why}", target.name()));
    }
    Ok(())
}

/// `-std=`: the edition of C ([`ryvex_c::Standard`]), which gives
/// `__STDC_VERSION__` as GCC and clang set it, and `__STRICT_ANSI__` for
/// those of ISO (`c99`, not `gnu99`). C17 without the option, as with
/// clang 21 (GCC 15 reads `gnu23`). The editions of C before C23 are read
/// alike but for the macro, and for what C89 has of its own
/// ([`ryvex_c::Options::dialect`]); C23 (`c23`, `gnu23`, `c2x`, `gnu2x`,
/// `iso9899:2024`) as [`ryvex_c::Standard::C23`] says. C2y is refused.
fn apply_standard(o: &mut ryvex_c::Options, std: &str) -> Result<(), String> {
    use ryvex_c::Standard;
    let (gnu, year) = match std.strip_prefix("gnu") {
        Some(y) => (true, y),
        None => (false, std.strip_prefix("iso9899:").or_else(|| std.strip_prefix('c')).unwrap_or(std)),
    };
    o.standard = match year {
        "89" | "90" | "1990" => Standard::C89,
        "199409" => Standard::C94,
        "99" | "9x" | "1999" | "199x" => Standard::C99,
        "11" | "1x" | "2011" => Standard::C11,
        "17" | "18" | "2017" | "2018" => Standard::C17,
        "2x" | "23" | "2024" => Standard::C23,
        "2y" => return Err(format!("-std={std}: RYVEX's C front-end reads C up to C23, not C2y")),
        _ => return Err(format!("-std={std}: not a standard of C")),
    };
    o.iso = !gnu;
    o.defines.retain(|(k, _)| k != "__STRICT_ANSI__");
    if !gnu {
        o.define("__STRICT_ANSI__");
    }
    Ok(())
}

/// A target of make as `-MQ` quotes it: `$` doubled, white space and `#`
/// escaped.
pub fn make_quote(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '$' => out.push_str("$$"),
            ' ' | '\t' => {
                out.push('\\');
                out.push(c);
            }
            '#' => out.push_str("\\#"),
            _ => out.push(c),
        }
    }
    out
}

/// The rule of make for a unit: its target depends on the files it read.
pub fn rule(deps: &Deps, default_target: &str, files: &[String]) -> String {
    let targets = if deps.targets.is_empty() { make_quote(default_target) } else { deps.targets.join(" ") };
    let mut out = format!("{targets}:");
    let mut width = out.len();
    for f in files {
        let f = make_quote(f);
        if width + f.len() > 76 {
            out.push_str(" \\\n ");
            width = 1;
        }
        out.push(' ');
        out.push_str(&f);
        width += f.len() + 1;
    }
    out.push('\n');
    if deps.phony {
        for f in files.iter().skip(1) {
            out.push_str(&format!("\n{}:\n", make_quote(f)));
        }
    }
    out
}

/// The C compiler of this system, which links: `RYVEX_SYSTEM_CC`, else `CC`
/// unless it is RYVEX (a build that runs `make CC="ryvex cc"` has it in its
/// environment), else the first of `cc`, `gcc` and `clang` in the path that
/// is not RYVEX.
pub fn system_cc() -> String {
    if let Ok(cc) = std::env::var("RYVEX_SYSTEM_CC")
        && !cc.is_empty()
    {
        return cc;
    }
    let me = std::env::current_exe().and_then(std::fs::canonicalize).ok();
    let is_me = |prog: &str| -> bool {
        let found = if prog.contains('/') {
            Some(PathBuf::from(prog))
        } else {
            std::env::var_os("PATH")
                .and_then(|path| std::env::split_paths(&path).map(|d| d.join(prog)).find(|p| p.is_file()))
        };
        let Some(found) = found else { return true };
        let canonical = std::fs::canonicalize(&found).ok();
        canonical.is_none() || canonical == me
    };
    // By the name of the program: a compiler may be in a directory that has
    // the name of RYVEX.
    let named_ryvex = |cc: &str| Path::new(cc).file_name().is_some_and(|name| name.to_string_lossy().contains("ryvex"));
    let from_env = std::env::var("CC")
        .ok()
        .filter(|cc| !cc.is_empty() && !cc.contains(char::is_whitespace) && !named_ryvex(cc) && !is_me(cc));
    from_env
        .into_iter()
        .chain(["cc", "gcc", "clang"].map(String::from))
        .find(|c| !is_me(c))
        .unwrap_or_else(|| "cc".into())
}

/// Answers a query: `--version`, `-dumpmachine`, `-dumpversion`, `-print-...`.
pub fn answer(query: &Query, line: &Line) -> Result<std::process::ExitCode, String> {
    let target = line.opts.target();
    // The convention of the floats of 32-bit ARM names the triple.
    let _arm = ryvex_codegen::arm::scoped(line.arm);
    match query {
        Query::Version => {
            println!("{}", version_line());
            println!("Target: {}", if line.mingw { mingw_machine(target) } else { triple(target) });
            println!("This is the C compiler of RYVEX (C17 and C23), not GCC or Clang: it reads their command line.");
        }
        Query::DumpMachine if line.mingw => println!("{}", mingw_machine(target)),
        Query::DumpMachine => println!("{}", triple(target)),
        Query::DumpVersion => println!("{}", env!("CARGO_PKG_VERSION")),
        Query::System(flag) => {
            let cc = system_cc();
            let status = std::process::Command::new(&cc)
                .arg(flag)
                .env(LINKING, "1")
                .status()
                .map_err(|e| format!("{flag} is asked of the system C compiler, and {cc} cannot run: {e}"))?;
            if !status.success() {
                return Ok(std::process::ExitCode::from(1));
            }
        }
    }
    Ok(std::process::ExitCode::SUCCESS)
}

/// The GNU name of a target of MinGW-w64: `x86_64-w64-mingw32`.
fn mingw_machine(target: Target) -> String {
    ryvex_codegen::mingw::sysroot::triple(target.arch).unwrap_or("mingw32").to_string()
}

/// The first line of `--version` and `-v`.
pub fn version_line() -> String {
    format!("RYVEX ryvex cc version {} (C17 and C23; the command line of GCC and Clang)", env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// `-mabi=` names the convention the target has, before `--target=` or
    /// after it; another is refused, whose calls would not agree.
    #[test]
    fn the_convention_is_that_of_the_target() {
        let of = |target: &str, abi: &str| {
            let (target, abi) = (format!("--target={target}"), format!("-mabi={abi}"));
            let one = parse(args(&["-c", "a.c", &target, &abi])).map(|_| ());
            assert_eq!(parse(args(&["-c", "a.c", &abi, &target])).map(|_| ()), one);
            one
        };
        for (target, abi) in [
            ("riscv64-linux-gnu", "lp64d"),
            ("riscv32-linux-gnu", "ilp32d"),
            ("loongarch64-linux-gnu", "lp64d"),
            ("aarch64-linux-gnu", "lp64"),
            ("aarch64-linux-gnu", "aapcs"),
            ("powerpc64le-linux-gnu", "elfv2"),
            ("powerpc64-linux-gnu", "elfv1"),
            ("mips64el-linux-gnuabi64", "64"),
        ] {
            assert_eq!(of(target, abi), Ok(()), "{target} {abi}");
        }
        for (target, abi, why) in [
            ("riscv64-linux-gnu", "lp64", "-mabi=lp64: the convention of riscv64-linux is lp64d"),
            ("riscv64-linux-gnu", "ilp32d", "-mabi=ilp32d: the convention of riscv64-linux is lp64d"),
            ("aarch64-linux-gnu", "ilp32", "-mabi=ilp32: the convention of aarch64-linux is aapcs"),
            ("x86_64-linux-gnu", "ms", "-mabi=ms: x86_64-linux has no other convention than its own"),
        ] {
            assert_eq!(of(target, abi), Err(why.to_string()), "{target} {abi}");
        }
    }

    /// `-fhardened`, and the files of options of Fedora: what the command
    /// says otherwise wins, wherever it is.
    #[test]
    fn the_options_of_distributions_that_stand_for_others() {
        let of = |line: &str| parse(args(&line.split(' ').collect::<Vec<_>>())).unwrap();
        let hard = of("-O2 -fhardened a.c");
        assert_eq!((hard.model, hard.output), (Model::Pie, Output::Pie));
        assert!(hard.stack_probes && hard.opts.fill_locals == Some(0));
        assert_eq!(hard.link_args().collect::<Vec<_>>(), ["-Wl,-z,relro,-z,now"]);
        let hard = of("-fno-pie -no-pie -ftrivial-auto-var-init=uninitialized -fhardened a.c");
        assert_eq!((hard.model, hard.output, hard.opts.fill_locals), (Model::Static, Output::Executable, None));
        assert_eq!(of("-shared -fPIC -fhardened a.c").output, Output::Shared);
        let (cc1, ld) = ("-specs=/usr/lib/rpm/redhat/redhat-hardened-cc1", "-specs=/x/redhat-hardened-ld");
        assert_eq!(of(&format!("{cc1} -c a.c")).model, Model::Pie);
        assert_eq!(of(&format!("-fPIC {cc1} -c a.c")).model, Model::Pic);
        assert_eq!(of(&format!("{cc1} -fno-pie -c a.c")).model, Model::Static);
        assert_eq!(of(&format!("{ld} a.o")).output, Output::Pie);
        assert_eq!(of(&format!("{ld} -shared a.o")).output, Output::Shared);
        assert_eq!(of(&format!("{ld} -static a.o")).output, Output::Executable);
        assert!(parse(args(&["-specs=mine", "a.c"])).unwrap_err().contains("-specs=mine"));
        let zeros = |line: &str| of(line).zero_regs.map(|w| w.name());
        assert_eq!(zeros("-fzero-call-used-regs=used-gpr -c a.c"), Some("used-gpr"));
        assert_eq!(zeros("-fzero-call-used-regs=used-gpr -fzero-call-used-regs=skip -c a.c"), None);
        let other = ["-c", "--target=s390x-linux-gnu", "-fzero-call-used-regs=used-gpr", "a.c"];
        assert!(parse(args(&other)).unwrap_err().contains("s390x"));
    }

    #[test]
    fn response_files_are_split_as_gcc_does() {
        assert_eq!(
            split_response("-c  'a b.c'\n\"-DX=\\\"y\\\"\" -o\tz.o"),
            args(&["-c", "a b.c", "-DX=\"y\"", "-o", "z.o"])
        );
        assert_eq!(split_response("''"), args(&[""]));
    }

    #[test]
    fn triples_name_targets() {
        assert_eq!(parse_target("x86_64-pc-linux-gnu").unwrap().name(), "x86_64-linux");
        assert_eq!(parse_target("aarch64-apple-darwin23.1").unwrap().name(), "aarch64-macos");
        assert_eq!(parse_target("x86_64-pc-windows-msvc").unwrap().name(), "x86_64-windows");
        assert_eq!(parse_target("arm-linux-gnueabihf").unwrap().name(), "armv7-linux");
        assert_eq!(parse_target("riscv64").unwrap().name(), "riscv64-linux");
        assert_eq!(parse_target("x86_64-w64-mingw32").unwrap().name(), "x86_64-windows");
        assert_eq!(parse_target("x86_64-pc-windows-gnu").unwrap().name(), "x86_64-windows");
        assert_eq!(parse_target("aarch64-w64-mingw32").unwrap().name(), "aarch64-windows");
        assert_eq!(parse_target("aarch64-pc-windows-gnullvm").unwrap().name(), "aarch64-windows");
        assert!(parse_target("x86_64-pc-cygwin").unwrap_err().contains("Cygwin"));
        assert!(parse_target("x86_64-linux-musl").unwrap_err().contains("GNU C library"));
        assert_eq!(parse_target("aarch64-linux-android21").unwrap(), Target::android(Arch::Aarch64, 21));
        assert_eq!(parse_target("x86_64-unknown-linux-android").unwrap(), Target::android(Arch::X86_64, 0));
        assert_eq!(triple(Target::android(Arch::Aarch64, 35)), "aarch64-linux-android35");
        assert_eq!(parse_target("armv7a-linux-androideabi21").unwrap(), Target::android(Arch::Armv7, 21));
        assert!(parse_target("armv7a-linux-androideabi21").unwrap().softfp());
        assert_eq!(parse_target("i686-linux-android24").unwrap(), Target::android(Arch::I686, 24));
        assert!(parse_target("loongarch64-linux-android21").unwrap_err().contains("loongarch64"));
        assert!(parse_target("aarch64-linux-androidx").is_err());
        assert_eq!(parse_target("x86_64-unknown-freebsd15.1").unwrap(), Target::freebsd(Arch::X86_64, 15));
        assert_eq!(parse_target("amd64-freebsd").unwrap(), Target::freebsd(Arch::X86_64, 0));
        assert_eq!(parse_target("aarch64-unknown-freebsd14").unwrap().name(), "aarch64-freebsd14");
        assert_eq!(triple(Target::freebsd(Arch::Aarch64, 15)), "aarch64-unknown-freebsd15");
        assert!(parse_target("powerpc64-unknown-freebsd15.1").unwrap_err().contains("FreeBSD"));
        assert!(parse_target("x86_64-unknown-freebsdx").is_err());
        assert!(parse_target("x86_64-unknown-freebsd15-android").is_err());
        assert!(parse_target("vax-dec-vms").is_err());
        assert_eq!(parse_target("powerpc64-linux-gnu").unwrap(), Target::PPC64_ELFV1);
        assert_eq!(parse_target("powerpc64-unknown-linux-gnu").unwrap(), Target::PPC64_ELFV1);
        assert_eq!(parse_target("ppc64-elfv1").unwrap(), Target::PPC64_ELFV1);
        for t in ["ppc64", "powerpc64-linux", "powerpc64-linux-gnuabielfv2", "ppc64-elfv2"] {
            assert_eq!(parse_target(t).unwrap(), Target::new(Arch::Ppc64, Os::Linux), "{t}");
        }
        assert!(parse_target("powerpc64le-linux-gnuabielfv1").is_err());
        for t in [
            "x86_64",
            "aarch64",
            "i686",
            "armv7",
            "mips64el",
            "aarch64-macos",
            "x86_64-windows",
            "ppc64",
            "ppc64-elfv1",
            "aarch64-linux-android",
            "x86_64-linux-android29",
            "x86_64-freebsd",
            "aarch64-unknown-freebsd15.1",
            "riscv64-freebsd14",
        ] {
            let target = parse_target(t).unwrap();
            assert_eq!(parse_target(&triple(target)).unwrap(), target, "{t}");
        }
    }

    #[test]
    fn options_of_gcc() {
        let l = parse(args(&[
            "-c", "-O2", "-g", "-Wall", "-Wextra", "-fPIC", "-std=c99", "-Iinc", "-I", "inc2", "-DA=1", "-DB", "-UB",
            "-isystem", "sys", "-include", "config.h", "-MMD", "-MP", "-MF", "x.d", "a.c", "-o", "a.o",
        ]))
        .unwrap();
        assert_eq!(l.stage, Stage::Object);
        assert_eq!(l.opts.opt, ryvex_opt::Level::O2);
        assert_eq!(l.opts.include_dirs, vec![PathBuf::from("inc"), PathBuf::from("inc2")]);
        assert!(l.opts.defines.iter().any(|(k, v)| k == "A" && v.as_deref() == Some("1")));
        assert!(!l.opts.defines.iter().any(|(k, _)| k == "B"));
        assert_eq!(l.opts.standard, ryvex_c::Standard::C99);
        assert!(l.opts.defines.iter().any(|(k, _)| k == "__STRICT_ANSI__"));
        assert_eq!(l.sources().count(), 1);
        let d = l.deps.unwrap();
        assert!(!d.only && !d.system && d.phony && d.file == Some(PathBuf::from("x.d")));
        let l = parse(args(&["a.o", "-L.", "-lz", "b.c", "-Wl,--as-needed", "-pthread", "-o", "p"])).unwrap();
        let link: Vec<&str> = l.link_args().collect();
        assert_eq!(link, ["a.o", "-L.", "-lz", "-Wl,--as-needed", "-pthread"]);
        assert_eq!(parse(args(&["-S", "a.c"])).unwrap().stage, Stage::Assembly);
        assert_eq!(parse(args(&["-c", "-S", "a.c"])).unwrap().stage, Stage::Assembly);
        assert!(parse(args(&["-S", "-emit-ir", "a.c"])).unwrap().emit_ir);
        assert!(parse(args(&["-c", "-emit-ir", "a.c"])).unwrap_err().contains("-S"));
        for refused in [&["-static-pie", "a.o"][..], &["-fsanitize=address"], &["-mavx512f"], &["-std=c2y"]] {
            assert!(parse(args(refused)).is_err(), "{refused:?}");
        }
        let l = parse(args(&["-c", "-Wa,--noexecstack,-Iinc", "x.s", "y.S", "-x", "assembler", "z"])).unwrap();
        assert_eq!(l.sources().count(), 3);
        assert!(parse(args(&["-c", "-Wa,--frobnicate", "x.s"])).unwrap_err().contains("-Wa,--frobnicate"));
        assert!(parse(args(&["-frobnicate"])).unwrap_err().contains("-frobnicate"));
        // What the packages of Ubuntu are built with, then what the C of
        // Gambit is.
        let build = "-c -g -O2 -fno-omit-frame-pointer -mno-omit-leaf-frame-pointer -ffile-prefix-map=/a=. -flto=auto \
                     -ffat-lto-objects -fstack-protector-strong -fstack-clash-protection -Wformat \
                     -Werror=format-security -fcf-protection -fdebug-prefix-map=/a=/b -Wdate-time a.c";
        assert!(parse(args(&build.split_whitespace().collect::<Vec<_>>())).unwrap().keeps_frame_pointer());
        let l = parse(args(&["-fschedule-insns2", "-fno-trapping-math", "-Wdisabled-optimization", "-mpc64", "a.o"]));
        assert_eq!(l.unwrap().link_args().collect::<Vec<_>>(), ["-mpc64", "a.o"]);
        let line = "-z now -c --param ssp-buffer-size=4 --param=max-unroll-times=2 -fdevirtualize-at-ltrans a.c";
        let l = parse(args(&line.split(' ').collect::<Vec<_>>())).unwrap();
        assert_eq!(l.link_args().collect::<Vec<_>>(), ["-z", "now"]);
        for pass in ["-fno-gcse", "-fno-tree-pre", "-fipa-pta", "-falign-loops=32", "-fsched-pressure", "-fweb"] {
            assert!(parse(args(&["-c", pass, "a.c"])).is_ok(), "{pass}");
        }
        // Those that change what the program does, or what is written.
        for not in ["-fzero-call-used-regs=all", "-ftrivial-auto-var-init=some", "-fstack-usage"] {
            assert!(parse(args(&["-c", not, "a.c"])).unwrap_err().contains(not), "{not}");
        }
        assert!(parse(args(&["-c", "--target=aarch64", "-mbranch-protection=standard", "a.c"])).is_ok());
        assert!(parse(args(&["-c", "--target=x86_64-linux", "-mbranch-protection=standard", "a.c"])).is_err());
        assert!(PASSES_OF_GCC.is_sorted());
        // The contraction of products: on by default, as with clang.
        let contract = |a: &[&str]| parse(args(a)).unwrap().opts.fp_contract;
        assert_eq!(contract(&["a.c"]), FpContract::On);
        assert_eq!(contract(&["-ffp-contract=off", "a.c"]), FpContract::Off);
        assert_eq!(contract(&["-ffp-contract=off", "-ffp-contract=fast", "a.c"]), FpContract::Fast);
        assert_eq!(contract(&["-ffp-contract=fast-honor-pragmas", "a.c"]), FpContract::FastHonorPragmas);
        assert_eq!(contract(&["-ffast-math", "a.c"]), FpContract::Fast);
        assert_eq!(contract(&["-ffast-math", "-ffp-contract=on", "a.c"]), FpContract::On);
        assert_eq!(contract(&["-ffast-math", "-fno-fast-math", "a.c"]), FpContract::On);
        assert!(parse(args(&["-ffp-contract=sometimes", "a.c"])).is_err());
        let pointer = |a: &[&str]| parse(args(a)).unwrap().keeps_frame_pointer();
        assert!(pointer(&["--target=riscv64-linux-gnu", "a.c"]));
        assert!(!pointer(&["--target=riscv64-linux-gnu", "-O2", "a.c"]));
        assert!(pointer(&["--target=riscv64-linux-gnu", "-O2", "-fno-omit-frame-pointer", "a.c"]));
        assert!(pointer(&["--target=riscv64-linux-android", "-O2", "a.c"]));
        assert!(!pointer(&["--target=aarch64-linux-android", "-O2", "a.c"]));
        let leaf = |a: &[&str]| pointer(&[&["--target=aarch64-linux-gnu", "a.c"], a].concat());
        assert!(!leaf(&["-O0"]) && !leaf(&["-fno-omit-frame-pointer"]));
        assert!(leaf(&["-O2", "-mno-omit-leaf-frame-pointer"]));
        assert!(!leaf(&["-mno-omit-leaf-frame-pointer", "-momit-leaf-frame-pointer"]));
        assert!(!leaf(&["-mno-omit-leaf-frame-pointer", "-fomit-frame-pointer"]));
        let rounding = |a: &[&str]| parse(args(a)).unwrap().opts.rounding_math;
        assert!(!rounding(&["a.c"]));
        assert!(rounding(&["-frounding-math", "a.c"]));
        assert!(!rounding(&["-frounding-math", "-fno-rounding-math", "a.c"]));
        assert!(!rounding(&["-frounding-math", "-ffast-math", "a.c"]));
        assert!(rounding(&["-ffast-math", "-frounding-math", "a.c"]));
        assert!(rounding(&["-frounding-math", "-fno-fast-math", "a.c"]));
        assert!(parse(args(&["-fvisibility=secret", "a.c"])).is_err());
        assert!(parse(args(&["-ftls-model=fast", "a.c"])).is_err());
    }

    /// `-std=`: the edition of C, `__STRICT_ANSI__` for those of ISO, the
    /// last one counts; C17 without it, as with clang 21.
    #[test]
    fn standards_of_c() {
        use ryvex_c::Standard;
        let std = |a: &[&str]| {
            let l = parse(args(a)).unwrap();
            (l.opts.standard, l.opts.defines.iter().any(|(k, _)| k == "__STRICT_ANSI__"))
        };
        assert_eq!(std(&["a.c"]), (Standard::C17, false));
        assert_eq!(std(&["-std=c23", "a.c"]), (Standard::C23, true));
        assert_eq!(std(&["-std=gnu23", "a.c"]), (Standard::C23, false));
        assert_eq!(std(&["-std=c2x", "a.c"]), (Standard::C23, true));
        assert_eq!(std(&["-std=gnu2x", "a.c"]), (Standard::C23, false));
        assert_eq!(std(&["-std=iso9899:2024", "a.c"]), (Standard::C23, true));
        assert_eq!(std(&["-std=c23", "-std=gnu11", "a.c"]), (Standard::C11, false));
        assert_eq!(std(&["-ansi", "a.c"]), (Standard::C89, true));
        assert_eq!(std(&["-std=iso9899:199409", "a.c"]), (Standard::C94, true));
        assert!(parse(args(&["-std=gnu2y", "a.c"])).unwrap_err().contains("C2y"));
        // What the lexer reads otherwise in the editions of ISO.
        let syntax = |a: &[&str]| {
            let s = parse(args(a)).unwrap().opts.syntax();
            (s.trigraphs, s.digraphs, s.line_comments)
        };
        assert_eq!(syntax(&["a.c"]), (false, true, true));
        assert_eq!(syntax(&["-std=gnu89", "a.c"]), (false, true, true));
        assert_eq!(syntax(&["-ansi", "a.c"]), (true, false, false));
        assert_eq!(syntax(&["-std=iso9899:199409", "a.c"]), (true, true, false));
        assert_eq!(syntax(&["-std=c17", "a.c"]), (true, true, true));
        assert_eq!(syntax(&["-std=c23", "a.c"]), (false, true, true));
        assert_eq!(syntax(&["-trigraphs", "-std=gnu17", "a.c"]), (true, true, true));
        assert_eq!(syntax(&["-fno-trigraphs", "-std=c17", "a.c"]), (false, true, true));
        // What C89 lets a unit leave out, and the options that allow it.
        let dialect = |a: &[&str]| {
            let d = parse(args(a)).unwrap().opts.dialect();
            (d.implicit_functions, d.implicit_int, d.gnu_inline)
        };
        assert_eq!(dialect(&["a.c"]), (false, false, false));
        assert_eq!(dialect(&["-std=gnu89", "-fno-gnu89-inline", "a.c"]), (true, true, true));
        assert_eq!(dialect(&["-Wno-implicit-int", "-fgnu89-inline", "a.c"]), (false, true, true));
        assert_eq!(dialect(&["-Wno-implicit-function-declaration", "a.c"]), (true, false, false));
        assert_eq!(dialect(&["-Wno-implicit-function-declaration", "-std=c23", "a.c"]), (false, false, false));
        assert!(parse(args(&["-std=c++17", "a.c"])).is_err());
    }

    /// `-march=` and the extensions of x86-64: in their order, with the
    /// macros of clang; refused for the other architectures but -march=.
    #[test]
    fn extensions_of_x86_64() {
        use ryvex_codegen::cpu::Features;
        let target = |more: &[&'static str]| -> Vec<&'static str> {
            [&["--target=x86_64-linux-gnu", "-c", "a.c"][..], more].concat()
        };
        let l = parse(args(&target(&["-msse4.1"]))).unwrap();
        assert_eq!(l.cpu, Features::BASELINE.with(Features::SSE4_1));
        let predefined = |l: &Line| ryvex_codegen::cpu::with(l.cpu, || ryvex_c::pp::predefined(l.opts.target()));
        assert!(predefined(&l).lines().any(|m| m == "#define __SSE4_1__ 1"));
        assert!(!predefined(&l).contains("__SSE4_2__"));
        // FMA stays, as with clang.
        let l = parse(args(&target(&["-march=x86-64-v3", "-mno-avx2"]))).unwrap();
        assert_eq!(l.cpu, Features::X86_64_V3.without(Features::AVX2));
        assert!(l.cpu.has(Features::AVX) && l.cpu.has(Features::FMA) && !l.cpu.has(Features::AVX2));
        // -mavx2 does not fuse; -mfma does, and implies AVX.
        let l = parse(args(&target(&["-mavx2"]))).unwrap();
        assert!(!l.cpu.has(Features::FMA) && !predefined(&l).contains("__FMA__"));
        let l = parse(args(&target(&["-mfma"]))).unwrap();
        assert_eq!(l.cpu, Features::BASELINE.with(Features::FMA));
        assert!(predefined(&l).contains("#define __FMA__ 1") && predefined(&l).contains("__AVX__"));
        // (It has PCLMUL and others too, which the level v3 does not.)
        let haswell = Features::of_cpu("haswell").unwrap();
        assert!(haswell.has(Features::X86_64_V3) && haswell.has(Features::PCLMUL));
        assert_eq!(parse(args(&target(&["-march=haswell"]))).unwrap().cpu, haswell);
        assert_eq!(parse(args(&target(&["-march=pentium4", "-mtune=generic"]))).unwrap().cpu, Features::BASELINE);
        let l = parse(args(&target(&[]))).unwrap();
        assert_eq!(l.cpu, Features::BASELINE);
        assert!(!predefined(&l).contains("__SSE3__"));
        let l = parse(args(&target(&["-march=x86-64-v3"]))).unwrap();
        assert!(["__AVX__", "__AVX2__", "__POPCNT__"].iter().all(|m| predefined(&l).contains(m)));
        if let Some(native) = Features::native() {
            assert_eq!(parse(args(&target(&["-march=native"]))).unwrap().cpu, native);
        }
        let arm = ["--target=aarch64-linux-gnu", "-c", "a.c"];
        let arm64 = |more: &[&'static str]| parse(args(&[&arm[..], more].concat())).map(|l| l.cpu);
        assert_eq!(arm64(&[]), Ok(Features::BASELINE.with_free_divisions()));
        assert_eq!(arm64(&["-march=armv8-a+crc"]), Ok(Features::CRC.with_free_divisions()));
        assert!(arm64(&["-march=armv8.2-a", "-mcpu=apple-m1"]).unwrap().has(Features::RDM));
        assert!(!arm64(&["-march=armv8.2-a", "-mcpu=apple-m1"]).unwrap().has(Features::SHA3));
        assert!(arm64(&["-mcpu=cortex-a72"]).unwrap().has(Features::A64_AES));
        assert!(arm64(&["-march=armv8-a+avx"]).unwrap_err().contains("avx"));
        let l = parse(args(&[&arm[..], &["-march=armv8-a+crc"]].concat())).unwrap();
        assert!(predefined(&l).contains("#define __ARM_FEATURE_CRC32 1"));
        assert!(!predefined(&l).contains("__ARM_FEATURE_AES"));
        // Every Mac of Apple has what the M1 has.
        let mac = parse(args(&["--target=arm64-apple-macos", "-c", "a.c"])).unwrap();
        assert!(mac.cpu.has(Features::SHA3) && predefined(&mac).contains("#define __ARM_FEATURE_DOTPROD 1"));
        assert!(parse(args(&[&arm[..], &["-mavx"]].concat())).unwrap_err().contains("x86-64"));
        // i686 as x86-64: SSE4.1 and FMA for its floats, the macros of clang.
        let i686 = parse(args(&["--target=i686-linux-gnu", "-msse4.2", "-c", "a.c"])).unwrap();
        assert_eq!(i686.cpu, Features::BASELINE.with(Features::SSE4_2));
        assert!(predefined(&i686).contains("#define __SSE4_1__ 1"));
        let i686 = parse(args(&["--target=i686-linux-gnu", "-march=haswell", "-c", "a.c"])).unwrap();
        assert_eq!(i686.cpu, haswell);
        assert!(predefined(&i686).contains("#define __FMA__ 1"));
        let i686 = parse(args(&["--target=i686-linux-gnu", "-march=pentium4", "-c", "a.c"])).unwrap();
        assert_eq!(i686.cpu, Features::BASELINE);
        let i686 = parse(args(&["--target=i686-linux-gnu", "-mno-sse", "-c", "a.c"])).unwrap();
        assert_eq!(i686.cpu, Features::NO_SSE);
        // Linux, for its own code.
        let kernel =
            ["-mno-sse", "-mno-mmx", "-mno-sse2", "-mno-avx", "-mno-80387", "-mskip-rax-setup", "-mcmodel=kernel"];
        for options in [&kernel[..], &["-mgeneral-regs-only"], &["-msoft-float"]] {
            let l = parse(args(&target(options))).unwrap();
            assert_eq!(l.cpu, Features::NO_SSE);
            assert!(!predefined(&l).contains("__SSE"));
        }
        let mut a64 = vec!["-mgeneral-regs-only", "-mstrict-align", "-mlittle-endian", "-ffixed-x18", "-mcmodel=tiny"];
        let l = parse(args(&[&arm[..], &a64[..]].concat())).unwrap();
        assert_eq!(l.cpu, Features::NO_SSE.aligned().with_free_divisions());
        assert_eq!(Features::parse_names(&l.cpu.names()), Some(l.cpu));
        a64.push("-mno-strict-align");
        a64.push("-mcheck-zero-division");
        assert_eq!(parse(args(&[&arm[..], &a64[..]].concat())).unwrap().cpu, Features::NO_SSE);
    }

    /// A division by 0 stops the program where the code of GCC does.
    #[test]
    fn the_divisions_by_zero() {
        use ryvex_codegen::cpu::Features;
        for (arch, by_default) in
            [("aarch64", false), ("riscv64", false), ("powerpc64le", false), ("loongarch64", true)]
        {
            let checks = |options: &[&str]| {
                let target = format!("--target={arch}-linux-gnu");
                let l = parse(args(&[&[&target[..], "-c", "a.c"], options].concat())).unwrap();
                !l.cpu.has(Features::FREE_DIVISIONS)
            };
            assert_eq!(checks(&[]), by_default, "{arch}");
            assert!(checks(&["-mcheck-zero-division"]), "{arch}");
            assert!(!checks(&["-mno-check-zero-division"]), "{arch}");
        }
    }

    /// The instructions of 16 bits of RISC-V, there unless `-march=` names an
    /// architecture without them; the macros of clang.
    #[test]
    fn the_architectures_of_riscv() {
        use ryvex_codegen::cpu::Features;
        for (bits, other) in [("64", "32"), ("32", "64")] {
            let read = |march: Option<&str>| {
                let mut a = vec![format!("--target=riscv{bits}-linux-gnu"), "-c".into(), "a.c".into()];
                a.extend(march.map(|m| format!("-march={m}")));
                parse(a).map(|l| {
                    let text = ryvex_codegen::cpu::with(l.cpu, || ryvex_c::pp::predefined(l.opts.target()));
                    let text =
                        ["__riscv_compressed 1", "__riscv_c 2000000", "__riscv_zca 1000000", "__riscv_zcd 1000000"]
                            .map(|m| text.contains(&format!("#define {m}\n")));
                    (l.cpu, text)
                })
            };
            for march in [None, Some(format!("rv{bits}gc")), Some(format!("rv{bits}imafdc_zba"))] {
                assert_eq!(
                    read(march.as_deref()),
                    Ok((Features::BASELINE.with_free_divisions(), [true; 4])),
                    "{march:?}"
                );
            }
            for march in [format!("rv{bits}g"), format!("rv{bits}imafd_zicsr")] {
                assert_eq!(read(Some(&march)), Ok((Features::NO_C.with_free_divisions(), [false; 4])), "{march}");
            }
            for march in [format!("rv{bits}imac"), format!("rv{other}gc")] {
                assert!(read(Some(&march)).unwrap_err().contains(&march), "{march}");
            }
        }
    }

    /// The versions of 32-bit ARM as clang 21 reads their triples
    /// (`arm-linux-gnueabi` and `arm-linux-androideabi` ARMv4T without VFP,
    /// `arm-linux-gnueabihf` ARMv6KZ with VFPv2, `armv5te-...` ARMv5TE),
    /// then `-mcpu=`, `-march=`, `-mfpu=` and `-mfloat-abi=`; the macros of
    /// clang for each; Thumb-1, the hard-float convention without VFP and
    /// VFP before ARMv6 refused.
    #[test]
    fn versions_of_arm_as_clang_reads_them() {
        use ryvex_codegen::arm::{Level, Profile};
        let profile = |more: &[&str]| parse(args(&[more, &["-c", "a.c"]].concat())).map(|l| l.arm);
        let p = |level, vfp, hard_float| Ok(Profile { level, vfp, hard_float });
        assert_eq!(profile(&["--target=arm-linux-gnueabi"]), p(Level::V4t, false, false));
        assert_eq!(profile(&["--target=arm-linux-androideabi21"]), p(Level::V4t, false, false));
        assert_eq!(profile(&["--target=arm-linux-gnueabihf"]), p(Level::V6kz, true, true));
        assert_eq!(profile(&["--target=armv5te-linux-gnueabi"]), p(Level::V5te, false, false));
        assert_eq!(profile(&["--target=armv6-linux-androideabi21"]), p(Level::V6, true, false));
        assert_eq!(profile(&["--target=armv7a-linux-gnueabihf"]), Ok(Profile::DEFAULT));
        assert_eq!(profile(&["--target=armv7a-linux-gnueabi"]), p(Level::V7, true, false));
        assert_eq!(profile(&["--target=armv7a-linux-androideabi21"]), p(Level::V7, true, false));
        // Without an environment: RYVEX's names of ARMv7 as they were, the
        // older versions as clang reads them.
        assert_eq!(profile(&["--target=armv7-linux"]), Ok(Profile::DEFAULT));
        assert_eq!(profile(&["--target=armv7"]), Ok(Profile::DEFAULT));
        assert_eq!(profile(&["--target=arm-linux"]), p(Level::V4t, false, false));
        assert_eq!(profile(&["--target=armv6-linux"]), p(Level::V6, true, false));
        // The options after the triple, as clang reads them.
        assert_eq!(profile(&["--target=arm-linux-gnueabihf", "-march=armv7-a"]), Ok(Profile::DEFAULT));
        assert_eq!(profile(&["--target=armv7a-linux-gnueabi", "-mcpu=arm926ej-s"]), p(Level::V5te, false, false));
        assert_eq!(profile(&["--target=armv6-linux-gnueabi", "-mfloat-abi=soft"]), p(Level::V6, false, false));
        assert_eq!(profile(&["--target=armv7a-linux-gnueabihf", "-mfpu=vfpv3-d16"]), Ok(Profile::DEFAULT));
        assert_eq!(
            profile(&["--target=armv7a-linux-androideabi21", "-mfloat-abi=softfp", "-mfpu=vfpv3-d16"]),
            p(Level::V7, true, false)
        );
        assert!(profile(&["--target=armv5te-linux-gnueabihf"]).unwrap_err().contains("hard-float"));
        assert!(profile(&["--target=armv5te-linux-gnueabi", "-mfpu=vfp"]).unwrap_err().contains("ARMv6"));
        assert!(profile(&["--target=arm-linux-gnueabi", "-mthumb"]).unwrap_err().contains("Thumb-1"));
        assert!(profile(&["--target=armv7a-linux-androideabi21", "-mfloat-abi=hard"]).unwrap_err().contains("Android"));
        assert!(profile(&["--target=x86_64-linux-gnu", "-mfloat-abi=soft"]).unwrap_err().contains("32-bit ARM"));
        assert!(parse_target("armv4-linux-gnueabi").unwrap_err().contains("ARMv4T"));
        assert!(parse_target("thumbv6m-none-eabi").is_err());
        assert!(parse_target("arm-none-eabi").is_err());
        assert!(parse_target("x86_64-linux-gnueabi").is_err());
        // The macros of the version, and of the floats of each.
        let macros = |triple: &str| {
            let l = parse(args(&[&format!("--target={triple}"), "-c", "a.c"])).unwrap();
            ryvex_codegen::arm::with(l.arm, || ryvex_c::pp::predefined(l.opts.target()))
        };
        let v4t = macros("arm-linux-gnueabi");
        assert!(v4t.contains("__ARM_ARCH 4\n") && v4t.contains("__ARM_ARCH_4T__") && v4t.contains("__SOFTFP__"));
        assert!(!v4t.contains("__ARM_PCS_VFP") && !v4t.contains("__ARM_FP ") && !v4t.contains("__ARM_ARCH_PROFILE"));
        let v6kz = macros("arm-linux-gnueabihf");
        assert!(v6kz.contains("__ARM_ARCH_6KZ__") && v6kz.contains("__ARM_PCS_VFP") && v6kz.contains("__ARM_FP 0xc"));
        assert!(!v6kz.contains("__SOFTFP__") && !v6kz.contains("__ARM_VFPV3__"));
        let android = macros("armv5te-linux-androideabi21");
        assert!(android.contains("__ARM_ARCH_5TE__") && android.contains("__SOFTFP__"));
        // -dumpmachine: Debian's names of the two conventions.
        let soft = parse(args(&["--target=arm-linux-gnueabi", "-c", "a.c"])).unwrap();
        assert_eq!(ryvex_codegen::arm::with(soft.arm, || triple(soft.opts.target())), "arm-linux-gnueabi");
    }

    /// `-mthumb` and `-marm` for armv7, the last one counting; a triple of
    /// Thumb is armv7 in A32, as for clang's driver; accepted with no
    /// effect elsewhere.
    #[test]
    fn thumb_on_armv7() {
        let arm = |more: &[&str]| {
            let l = parse(args(&[&["--target=armv7a-linux-gnueabihf", "-c", "a.c"][..], more].concat())).unwrap();
            let defined = l.opts.defines.iter().any(|(k, _)| k == "__thumb2__");
            assert_eq!(defined, l.thumb);
            l.thumb
        };
        assert!(!arm(&[]));
        assert!(arm(&["-mthumb"]));
        assert!(!arm(&["-mthumb", "-marm"]));
        assert!(arm(&["-marm", "-mthumb"]));
        assert!(!arm(&["--target=thumbv7a-linux-gnueabihf"]));
        assert!(arm(&["--target=thumbv7a-linux-gnueabihf", "-mthumb"]));
        assert_eq!(parse_target("thumbv7a-linux-gnueabihf").unwrap().name(), "armv7-linux");
        let android = parse(args(&["--target=armv7a-linux-androideabi21", "-mthumb", "-c", "a.c"])).unwrap();
        assert!(android.thumb);
        let x64 = parse(args(&["--target=x86_64-linux-gnu", "-mthumb", "-c", "a.c"])).unwrap();
        assert!(!x64.thumb);
    }

    /// Android's ARMv7 as clang 21 of the NDK has it: A32 for every
    /// spelling of its triple (that of the NDK's guide, that of its CMake
    /// toolchain file, a thumbv7 one, at every API level) unless the
    /// command says -mthumb; the options the toolchain file of the NDK
    /// passes (-mthumb by default, nothing for ANDROID_ARM_MODE=arm) are
    /// read, the last of -mthumb and -marm counting.
    #[test]
    fn thumb_on_armv7_android_as_clang_and_the_ndk_have_it() {
        let thumb = |list: &[&str]| {
            let l = parse(args(&[list, &["-c", "a.c"][..]].concat())).unwrap();
            assert!(l.opts.target().is_android(), "{list:?}");
            assert_eq!(l.opts.defines.iter().any(|(k, _)| k == "__thumb__"), l.thumb, "{list:?}");
            l.thumb
        };
        for triple in [
            "armv7a-linux-androideabi21",
            "armv7a-linux-androideabi35",
            "armv7-none-linux-androideabi21",
            "thumbv7a-linux-androideabi21",
        ] {
            let target = format!("--target={triple}");
            assert!(!thumb(&[&target]), "{triple}");
            assert!(thumb(&[&target, "-mthumb"]), "{triple}");
            assert!(!thumb(&[&target, "-mthumb", "-marm"]), "{triple}");
        }
        // What the toolchain file of the NDK (android-legacy.toolchain.cmake,
        // the default of r30) gives every compilation of armeabi-v7a.
        let ndk = [
            "--target=armv7-none-linux-androideabi21",
            "-g",
            "-DANDROID",
            "-fdata-sections",
            "-ffunction-sections",
            "-funwind-tables",
            "-fstack-protector-strong",
            "-no-canonical-prefixes",
            "-D_FORTIFY_SOURCE=2",
            "-march=armv7-a",
            "-Wformat",
            "-Werror=format-security",
            "-fPIE",
        ];
        assert!(!thumb(&ndk));
        assert!(thumb(&[&ndk[..], &["-mthumb"]].concat()));
    }

    /// The names of cross compilers, as clang and GCC read theirs: the
    /// target before -clang, -gcc or -cc, which --target overrides.
    #[test]
    fn the_target_of_the_name_of_a_cross_compiler() {
        assert_eq!(target_of_name("/ndk/bin/armv7a-linux-androideabi21-clang"), Some("armv7a-linux-androideabi21"));
        assert_eq!(target_of_name("aarch64-linux-gnu-gcc"), Some("aarch64-linux-gnu"));
        assert_eq!(target_of_name("x86_64-linux-android29-cc.exe"), Some("x86_64-linux-android29"));
        for name in ["ryvex-cc", "cc", "gcc", "clang", "ryvex", "-clang", "/usr/bin/clang-21"] {
            assert_eq!(target_of_name(name), None, "{name}");
        }
        assert!(invoked_as_cc("armv7a-linux-androideabi21-clang"));
        assert!(invoked_as_cc("/usr/local/bin/ryvex-cc") && !invoked_as_cc("ryvex"));
        let line = parse(args(&["--target=armv7a-linux-androideabi21", "-mthumb", "-c", "a.c"])).unwrap();
        assert_eq!(line.opts.target(), Target::android(Arch::Armv7, 21));
        assert!(line.thumb);
        let overridden = parse(args(&["--target=armv7a-linux-androideabi21", "--target=aarch64-linux-android29"]));
        assert_eq!(overridden.unwrap().opts.target(), Target::android(Arch::Aarch64, 29));
    }

    /// The loops are vectorized but at the levels of size, unless the last
    /// option about it says otherwise.
    #[test]
    fn the_options_of_the_vectorizer() {
        let vectorize = |more: &[&str]| {
            let l = parse(args(&[&["--target=x86_64-linux-gnu", "-c", "a.c"][..], more].concat())).unwrap();
            let vectors = l.opts.data_layout().vectors;
            assert_eq!(l.opts.vectorize, vectors == ryvex_ir::Vectors::Sse2);
            l.opts.vectorize
        };
        assert!(vectorize(&["-O2"]) && vectorize(&["-O3"]) && vectorize(&["-Os", "-O2"]));
        assert!(!vectorize(&["-Os"]) && !vectorize(&["-Oz"]) && vectorize(&["-ftree-vectorize", "-Oz"]));
        assert!(!vectorize(&["-O2", "-fno-tree-vectorize"]) && !vectorize(&["-fno-vectorize", "-O2"]));
        assert!(vectorize(&["-O2", "-fno-vectorize", "-fvectorize"]));
    }

    /// `-fno-ipa-icf`: functions that are the same stay two.
    #[test]
    fn functions_put_together_or_not() {
        let merges = |more: &[&str]| {
            let l = parse(args(&[&["--target=x86_64-linux-gnu", "-O2", "a.c"][..], more].concat())).unwrap();
            assert_eq!(l.opts.merge_functions, l.opts.data_layout().merges);
            l.opts.merge_functions
        };
        assert!(merges(&[]) && merges(&["-fno-ipa-icf", "-fipa-icf"]));
        assert!(!merges(&["-fno-ipa-icf"]) && !merges(&["-fno-ipa-icf-functions"]));
    }

    /// What the option -O says the build optimizes for (the build
    /// attributes of ARMv7): the last one, the best debugging without one,
    /// the level of RYVEX aside (-Os is its -O2, with the goal of size).
    #[test]
    fn the_goal_of_the_option_o() {
        use ryvex_codegen::opt_goal::Goal;
        let goal = |more: &[&str]| {
            let l = parse(args(&[&["--target=armv7a-linux-gnueabihf", "-c", "a.c"][..], more].concat())).unwrap();
            (l.opt_goal, l.opts.opt)
        };
        assert_eq!(goal(&[]), (Goal::BestDebugging, ryvex_opt::Level::O0));
        assert_eq!(goal(&["-O2"]), (Goal::Speed, ryvex_opt::Level::O2));
        assert_eq!(goal(&["-Og"]), (Goal::Speed, ryvex_opt::Level::O1));
        assert_eq!(goal(&["-O3"]), (Goal::AggressiveSpeed, ryvex_opt::Level::O2));
        assert_eq!(goal(&["-O2", "-Os"]), (Goal::Size, ryvex_opt::Level::O2));
        assert_eq!(goal(&["-Oz", "-O0"]), (Goal::BestDebugging, ryvex_opt::Level::O0));
    }

    /// `-mstackrealign` for i686 (and -m32), the last of it and
    /// `-mno-stackrealign` counting; accepted with no effect elsewhere.
    #[test]
    fn the_stack_realigned_on_i686() {
        let i686 = |more: &[&'static str]| -> bool {
            parse(args(&[&["--target=i686-linux-gnu", "-c", "a.c"][..], more].concat())).unwrap().stack_realign
        };
        assert!(!i686(&[]));
        assert!(i686(&["-mstackrealign"]));
        assert!(!i686(&["-mstackrealign", "-mno-stackrealign"]));
        assert!(i686(&["-mno-stackrealign", "-mstackrealign"]));
        let android = parse(args(&["--target=i686-linux-android21", "-mstackrealign", "-c", "a.c"])).unwrap();
        assert!(android.stack_realign);
        let m32 = parse(args(&["--target=x86_64-linux-gnu", "-m32", "-mstackrealign", "-c", "a.c"])).unwrap();
        assert!(m32.stack_realign);
        let x64 = parse(args(&["--target=x86_64-linux-gnu", "-mstackrealign", "-c", "a.c"])).unwrap();
        assert!(!x64.stack_realign);
    }

    /// What Linux is built with, on x86-64 and i686, and what is refused of
    /// it.
    #[test]
    fn options_of_kernels() {
        use ryvex_codegen::cpu::Features;
        let of = |more: &[&str]| {
            let target = if more.contains(&"-m16") { "--target=x86_64-linux-gnu" } else { more[0] };
            parse(args(&[&[target, "-c", "a.c"][..], more].concat()))
        };
        let (x64, i686, arm) = ("--target=x86_64-linux-gnu", "--target=i686-linux-gnu", "--target=aarch64-linux-gnu");
        // The sign of char, where it is not that of the target.
        let sign = |target, a| of(&[target, a]).unwrap().opts.char_signed;
        assert_eq!((sign(x64, "-fsigned-char"), sign(x64, "-funsigned-char")), (None, Some(false)));
        assert_eq!((sign(arm, "-fsigned-char"), sign(arm, "-funsigned-char")), (Some(true), None));
        // The stack: 8 bytes only without SSE, wherever the options are.
        assert_eq!(of(&[x64, "-mpreferred-stack-boundary=3", "-mno-sse"]).unwrap().stack_align, 8);
        assert_eq!(of(&[x64, "-mno-sse", "-mstack-alignment=8"]).unwrap().stack_align, 8);
        assert_eq!(of(&[x64, "-mpreferred-stack-boundary=4"]).unwrap().stack_align, 16);
        assert!(of(&[x64, "-mpreferred-stack-boundary=3"]).is_err());
        assert!(of(&[x64, "-mno-sse", "-mpreferred-stack-boundary=5"]).is_err());
        assert!(of(&[i686, "-mpreferred-stack-boundary=2"]).unwrap().stack_realign);
        assert!(of(&[arm, "-mpreferred-stack-boundary=3"]).is_err());
        // No tables of jumps with the code of a kernel, nor with thunks.
        assert!(of(&[x64]).unwrap().jump_tables);
        let kernel = of(&[x64, "-mcmodel=kernel"]).unwrap();
        assert!(kernel.kernel && !kernel.jump_tables);
        assert!(of(&[x64, "-mcmodel=kernel", "-fjump-tables"]).unwrap().jump_tables);
        assert!(!of(&[x64, "-mindirect-branch=thunk-extern"]).unwrap().jump_tables);
        // The tables of the unwinder.
        assert!(of(&[x64]).unwrap().unwinds());
        assert!(!of(&[x64, "-fno-asynchronous-unwind-tables"]).unwrap().unwinds());
        assert!(of(&[x64, "-fno-asynchronous-unwind-tables", "-funwind-tables"]).unwrap().unwinds());
        assert!(of(&[x64, "-fno-asynchronous-unwind-tables", "-fexceptions"]).unwrap().unwinds());
        // The conventions of i686, and the code of the 16-bit modes.
        assert_eq!(of(&[i686, "-mregparm=3"]).unwrap().opts.regparm, 3);
        assert!(of(&[x64, "-mregparm=3"]).is_err() && of(&[i686, "-mregparm=4"]).is_err());
        let half = of(&["-m16", "-mregparm=3", "-Os"]).unwrap();
        assert!(half.opts.arch == Arch::I686 && half.cpu.has(Features::HALF) && half.cpu.has(Features::NO_SSE));
        assert!(half.opts.small && !half.opts.vectorize && !of(&[x64, "-O2"]).unwrap().opts.small);
        assert!(of(&["-m16", "-fPIC"]).is_err() && of(&[arm, "-m16"]).is_err());
        assert!(parse(args(&[x64, "-m16", "a.c"])).is_err());
        // The comments, in the output of the preprocessor alone.
        assert!(of(&[x64, "-C"]).is_err() && parse(args(&[x64, "-E", "-C", "a.c"])).unwrap().opts.comments);
        assert!(of(&[x64, "-fno-inline"]).unwrap().opts.no_inline);
        assert!(of(&[x64, "-fno-optimize-sibling-calls"]).unwrap().opts.no_sibling_calls);
        assert!(of(&[x64, "-fms-extensions"]).unwrap().opts.ms_extensions);
    }

    #[test]
    fn position_independent_code_and_outputs() {
        use ryvex_codegen::pic::Model;
        let l = parse(args(&["-c", "-fPIC", "-fvisibility=hidden", "a.c"])).unwrap();
        assert_eq!((l.model, l.hidden_by_default, l.output), (Model::Pic, true, Output::Executable));
        let l = parse(args(&["-fPIC", "-fno-pic", "-fvisibility=default", "a.c"])).unwrap();
        assert_eq!((l.model, l.hidden_by_default), (Model::Static, false));
        assert_eq!(parse(args(&["-fpie", "-c", "a.c"])).unwrap().model, Model::Pie);
        assert_eq!(parse(args(&["-shared", "a.o", "-o", "liba.so"])).unwrap().output, Output::Shared);
        let l = parse(args(&["-pie", "a.c"])).unwrap();
        assert_eq!(l.output, Output::Pie);
        assert_eq!(l.link_args().count(), 0);
        assert_eq!(parse(args(&["-pie", "-no-pie", "a.c"])).unwrap().output, Output::Executable);
        assert_eq!(Output::Shared.flag(), "-shared");
    }

    #[test]
    fn debugging_information() {
        let debug = |a: &[&str]| parse(args(a)).unwrap().debug;
        assert!(!debug(&["-c", "a.c"]) && debug(&["-c", "-g", "a.c"]));
        for on in ["-g3", "-ggdb", "-ggdb3", "-gdwarf-4", "-gdwarf", "-g1"] {
            assert!(debug(&[on, "-c", "a.c"]), "{on}");
        }
        assert!(!debug(&["-g", "-g0", "-c", "a.c"]) && !debug(&["-ggdb", "-ggdb0", "-c", "a.c"]));
        assert!(debug(&["-g0", "-g", "-c", "a.c"]));
        assert!(!debug(&["-gno-column-info", "-c", "a.c"]) && debug(&["-g", "-gcolumn-info", "-c", "a.c"]));
    }

    #[test]
    fn the_macros_defined() {
        let l = parse(args(&["-dM", "-E", "a.c"])).unwrap();
        assert!(l.dump_macros && l.stage == Stage::Preprocess);
        assert!(!parse(args(&["-E", "a.c"])).unwrap().dump_macros);
    }

    #[test]
    fn rules_of_make() {
        let d = Deps { phony: true, ..Deps::default() };
        let r = rule(&d, "a b.o", &args(&["a.c", "x$.h"]));
        assert_eq!(r, "a\\ b.o: a.c x$$.h\n\nx$$.h:\n");
    }
}
