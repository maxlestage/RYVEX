//! The C front-end of RYVEX: C17 source to a module of the RYVEX IR, with no
//! other compiler involved, and C23 with [`Standard::C23`] (`-std=c23`).
//!
//! - [`pp`]: the preprocessor, with the freestanding headers of RYVEX
//!   (`stddef.h`, `stdint.h`, `stdbool.h`, `stdarg.h`, `limits.h`,
//!   `float.h`, `stdatomic.h`...) and the headers of a C library: those of the system for
//!   Linux, RYVEX's own for Windows and macOS;
//!   For x86-64 and i686, the headers of the vectors (`xmmintrin.h` to
//!   `immintrin.h`, `x86intrin.h`, `intrin.h` on Windows...), and for
//!   AArch64 `arm_neon.h` and `arm_acle.h`, short because the compiler has
//!   their functions: see [`simd`];
//! - [`parse`]: the parser, which also checks types and builds a typed tree
//!   ([`ast`]), with the C types of [`types`];
//! - [`codegen`]: the lowering of the tree to the IR, with the calling
//!   conventions of [`abi`]; the module is verified, then optimized by
//!   `ryvex-opt`.
//!
//! Types follow LP64 (x86-64, AArch64, RISC-V 64, LoongArch64, PowerPC64 and
//! MIPS64 in both byte orders, s390x and SPARC64 on Linux; x86-64 and
//! AArch64 on macOS), ILP32 (i686, RISC-V 32 and ARMv7 on Linux: `int`,
//! `long` and pointers of 32 bits, `long long` of 64; on i686 a `long long`
//! or a `double` member is aligned to 4 bytes, as the System V convention
//! of i386 has it) or, for Windows on x86-64 and ARM64, LLP64 with the
//! layout of the Microsoft compiler: [`Options::os`] names the system, and the
//! predefined macros, the headers RYVEX provides, the layout of types and
//! the calling convention follow it. Structures are passed and returned by
//! value as the target's C convention says where the IR can express it; see
//! [`abi`].
//!
//! `long double` is the binary128 of IEEE 754 on Linux on RISC-V 64,
//! LoongArch64 and MIPS64 (both byte orders), SPARC64, AArch64, RISC-V 32
//! and s390x, as there in C: 16 bytes aligned to 16 (to 8 on s390x), its
//! values in the two doublewords of their bytes (as an `__int128`'s),
//! passed and returned as the convention of each target has it (integer
//! registers on RISC-V 64 and LoongArch, float registers on MIPS64 and
//! SPARC64, a whole `q` register on AArch64, by address on RISC-V 32 and
//! s390x, the result through the address the caller gives), its constants
//! converted exactly ([`quad`]), its arithmetic, comparisons and
//! conversions calls of the functions clang calls: those of libgcc
//! (`__addtf3`, `__lttf2`, `__extenddftf2`, `__fixtfdi`...), the `_Qp_`
//! functions of the C library on SPARC64. On s390x, where the processor
//! computes with the type and libgcc has no such function, they are
//! functions of its instructions the backend adds to the module
//! ([`ryvex_codegen::s390x_quad`]), but the conversions with `__int128`,
//! libgcc's as clang calls them. The headers of glibc see the type in
//! `__LONG_DOUBLE_128__`, as with GCC and clang. The IR has no 128-bit value: on AArch64 it marks the two
//! halves of one in a signature (`Function::quads`), and a call that
//! passes one goes through a function of the backend that loads the
//! registers from an image of them ([`abi`]). On RISC-V 64, LoongArch64,
//! MIPS64 and SPARC64 a structure that holds one is passed by the address
//! of a copy, which is not the C convention: calls of other modules with
//! one are refused; AArch64 (its homogeneous aggregates of up to four in
//! vector registers), RISC-V 32 and s390x pass them as C does. On x86-64 and i686
//! Linux it is the 80-bit extended type of x87, as there in C: 16 bytes
//! aligned to 16 (12 aligned to 4 on i686), the 80 bits of its value in two
//! `i64` (the significand, then the sign and the exponent; the padding
//! after them says nothing), its constants converted exactly ([`quad`]),
//! passed on the stack (at a multiple of 16 bytes on x86-64, whatever
//! registers are left, a structure that holds one too), returned in st0, a
//! structure of a lone one too on x86-64. Its arithmetic, comparisons and
//! conversions are instructions of x87, in functions the backend adds to
//! the module ([`ryvex_codegen::x87`]): libgcc has no function for them on
//! x86, but those of `__int128` (`__fixxfti`, `__floattixf`...), which
//! ryvex-c calls as clang does. Elsewhere `long double` is `double`, which
//! is what Windows, macOS on Apple Silicon and the EABI of ARMv7 have.
//! macOS on x86-64 has the 80 bits of x87 in C, but keeps the 64-bit type
//! in RYVEX: its headers give the functions of `double` for those of `long
//! double`. Little-endian PowerPC64 keeps the 64-bit type too: its C
//! library offers it, as with GCC's `-mlong-double-64`, which its
//! headers see (they then call the functions of `double` for those of
//! `long double`); code compiled with the type of 128 bits does not agree
//! with it. The operand of `?:` that a constant condition leaves out is not
//! compiled, so that the type-generic macros of the C library, which name
//! the functions of every floating type, do not call the others.
//!
//! `_Float16` is there where clang has it, but on s390x: x86-64, i686,
//! AArch64, ARM, RISC-V and LoongArch64, with its literals (`1.5f16`),
//! `__FLT16_MAX__` and the like, and `FLT16_MAX` of `<float.h>` where
//! `__STDC_WANT_IEC_60559_TYPES_EXT__` is defined; `__fp16`, a type of
//! storage that every operation makes a `float`, on AArch64 and ARM. The IR
//! has no float of 16 bits: a value is an `i16` of its bits, in the low half
//! of an `f32` in a call, and its arithmetic is done in `f32` ([`codegen`]).
//! That rounds as an operation of 16 bits would, since 24 bits hold twice 11
//! and 2 more; the fused multiplication and addition, for which that is not
//! so, is done in `f64`. On AArch64 each operation is rounded; elsewhere an
//! expression is computed in `float` and its assignments, its casts and its
//! arguments are rounded, as clang does (`-ffloat16-excess-precision=standard`).
//! A conversion is rounded once, from whatever type: by the instruction of
//! AArch64, by F16C where the options give it, else by functions RYVEX
//! writes ([`ryvex_codegen::half`]), not those of libgcc or compiler-rt. Not
//! supported, with an error: `_Complex _Float16`, vectors of it but on
//! AArch64, where each element is computed as a scalar, its signaling NaNs,
//! and on Apple Silicon a call that gives one on the stack to a function of
//! another module.
//!
//! `__int128` and `unsigned __int128` (and `__int128_t`, `__uint128_t`) are
//! there on the targets of 64 bits, 16 bytes aligned to 16 (to 8 on s390x),
//! with `__SIZEOF_INT128__`; the IR has no such integer, so [`codegen`]
//! computes with the two doublewords of each value, and calls functions it
//! adds to the module for division and the conversions to and from floats.
//! The targets of 32 bits refuse the type, as their C compilers do. Not
//! supported, with an error: a bit-field of that type, a `case` of a
//! `switch` on it beyond 64 bits, the builtins of overflow on it.
//!
//! `char` is signed on x86-64, i686, LoongArch, MIPS and SPARC, unsigned on
//! the other Linux targets, and `wchar_t` is `int` on all of them but
//! AArch64 and ARMv7, where it is `unsigned int`. On the
//! big-endian targets (MIPS64, s390x, PowerPC64, SPARC64) the first
//! bit-field of a unit takes its highest bits, and data, wide strings and
//! the constants the optimizer computes through memory are in the byte
//! order of the target. The `long double` of 64 bits is that of musl on
//! big-endian PowerPC64, whose convention RYVEX follows there (ELFv2).
//!
//! The headers of the C library are read on this machine for Linux, which
//! has them: those of the target under the root `$RYVEX_CROSS_ROOT` names,
//! where the linker finds its libraries, if it has those of the kernel too
//! and follows the convention of the target, else under `/usr`. Where the
//! target has none (a cross compilation with no C library of the target),
//! those of the host stand in, with headers of RYVEX in the place of the
//! few that depend on the architecture (`bits/wordsize.h`,
//! `bits/endianness.h` for `<endian.h>`, `gnu/stubs.h`): enough for the
//! types and the macros of the standard headers, not for the structures of
//! the system the host lays out in its own way. `__GNUC__` is only defined
//! when it is asked for ([`Options::gnuc_version`], which `ryvex cc`
//! sets); what the headers of glibc leave out without it,
//! headers of RYVEX in front of a few of them put back: the macros of
//! `<math.h>` that tell the class of a float are the builtins (`signbit` is
//! 1 as with clang, and a constant of a constant), `register_t` is the
//! integer of a register, `strdupa` is there. The signaling NaNs of
//! `<math.h>` (`SNAN`) and `_Float128` are left out then. `<tgmath.h>` is
//! RYVEX's own over every C library, on complex numbers too. For Windows
//! and macOS they are part of RYVEX ([`libc_headers`]): the headers of C17,
//! written for `msvcrt.dll` and for libSystem, found after the directories
//! of [`Options::include_dirs`] and left aside when
//! [`Options::system_include_dirs`] names the directories of other ones.
//!
//! - Windows on x86-64 and ARM64: `msvcrt.dll` is the library of C89 with a part of
//!   C99. The headers declare what it exports and define, as `static`
//!   functions over it, what it lacks and C can express: `snprintf`,
//!   `strtoll`, `round`, `trunc`, `rint`, `log2`, `cbrt`, `remainder`, the
//!   functions for `float` and `long double`, `swprintf` with a size,
//!   `asctime` as C writes it, `<fenv.h>` over `_controlfp`... Left out:
//!   `fma`, `erf`, `erfc`, `lgamma`, `tgamma`, `vscanf` and its family,
//!   `aligned_alloc` and `quick_exit`. `<complex.h>` is all written in C,
//!   but for the trigonometric and hyperbolic functions and their inverses,
//!   which it declares: they are in the libraries of MinGW-w64, and the link
//!   of a program that calls one with `msvcrt.dll` alone is refused.
//!   Its `printf` is the one of the system: every version reads `%I64d` and
//!   `%Iu`, old ones do not read `%lld` or `%zu`, none reads `%F`, an
//!   infinity is written `1.#INF`, and a number in the middle of two texts is
//!   rounded away from zero. `setjmp` gives `_setjmp` no frame, so that
//!   `longjmp` only puts the registers back;
//! - macOS on x86-64 and Apple Silicon: the functions of C17 as libSystem
//!   names them (`FILE` only by its address, `errno` through `__error`...),
//!   but `quick_exit`. On x86-64 the functions for `long double` are defined
//!   over those for `double`: the library's take the 80-bit type.
//!
//! Neither has `<threads.h>` or `<uchar.h>`, nor the headers of the system itself (`<windows.h>`, `<unistd.h>`).
//!
//! C23 ([`Options::standard`]): `bool`, `true`, `false`, `nullptr` and
//! `nullptr_t` (of `<stddef.h>`), `constexpr` (scalars as constants, the
//! others as constant objects), `static_assert`, `alignas`, `alignof`,
//! `thread_local`, `typeof_unqual`, `auto` without a type, enumerations of a
//! fixed type, `[[...]]` (those of GNU followed as `__attribute__`, the
//! standard ones read), `u8` character constants, the empty initializer
//! (for arrays of variable length too), labels before declarations and at
//! the end of blocks, parameters without names in definitions, `int f()`
//! as `int f(void)`, no definitions of the old style nor implicit
//! declarations, `#elifdef`, `#elifndef`, `#embed` (with `limit`, `prefix`,
//! `suffix`, `if_empty` and `clang::offset`), `__has_embed`,
//! `__has_c_attribute`, `__VA_OPT__`, `true` and `false` in `#if`, and
//! `<stdckdint.h>`. Some are there in every edition, as with clang: the
//! separators of digits, binary constants, `[[...]]`, `_BitInt(N)` and
//! `__auto_type`, `#elifdef`, `#embed`, `__VA_OPT__`. `_BitInt(N)` goes up
//! to 128 bits on the targets of 64 bits ([`types::BITINT_MAXWIDTH`], which
//! is clang's limit too but on x86) and to 64 on those of 32: in the storage
//! of the smallest standard integer that holds it, beyond 64 bits in two
//! doublewords aligned to 8 bytes (16 on AArch64 and LoongArch64), as clang
//! lays it out on every target, and passed as clang passes it ([`abi`]).
//! Beyond 64 bits it has the limits of `__int128` (above); on LoongArch64 a
//! structure of one, aligned to 16 bytes, does not cross a call to another
//! module. Not supported: `_BitInt` beyond 128 bits, the decimal floats
//! (`_Decimal32`...), the builtins `__builtin_stdc_...` (the C library's
//! `<stdbit.h>` calls its own functions).
//!
//! C89 (`-std=c89`, `-std=gnu89`): a declaration without a type is an
//! `int`, a function called without a declaration is `int f()` (one of the
//! C library has its own type), and `inline` is that of GNU before C99
//! (`-fgnu89-inline`, the attribute `gnu_inline`): an `inline` definition is
//! an external one, an `extern inline` one is only there to be inlined. The
//! first two are errors in the later editions, as with clang since 16, but
//! with `-Wno-implicit-int` and `-Wno-implicit-function-declaration` before
//! C23. `restrict` is an identifier in C89, `inline` in the C89 of ISO, and
//! `asm` in every edition of ISO, `typeof` in those before C23, where their
//! GNU spellings (`__inline__`, `__restrict`...) stay keywords
//! ([`Dialect::plain_words`]). The C89 of ISO has no digraphs, and `//` before a `*` divides there
//! and in C94; the editions of ISO before C23 have the trigraphs
//! ([`lex::Syntax`]).
//!
//! The conversions of pointers that C asks a cast for are errors where GCC
//! 14 and clang 21 both refuse them (between a pointer and an integer,
//! between functions of other types), and warnings where one of them warns
//! ([`conversions`], [`Compiled::warnings`]): the options and the pragmas
//! of both change that. There are no other warnings.
//!
//! No type reaches 2^61 bytes, or 2^32 on the targets of 32 bits, as with
//! clang. The operands of `sizeof` and `typeof` whose type has a variable
//! length are evaluated, as C says.
//!
//! The functions of the C library have their names under `__builtin_` too
//! (`__builtin_printf`, `__builtin_malloc`...), whatever the program
//! declares; `__label__` declares the labels of a block.
//! `__builtin_return_address` and `__builtin_frame_address` give those of
//! the function itself (level 0), but on SPARC64 and Windows on ARM64, and on
//! x86 and AArch64 those of its callers, through the chain of the frames
//! (`-fno-omit-frame-pointer`).
//! `__builtin_setjmp` and `__builtin_longjmp` are compiled on x86-64 and
//! AArch64, with the buffer of clang ([`ryvex_ir::SETJMP`]), and refused
//! elsewhere.
//!
//! Labels as values, as interpreters use them: `&&label` and `goto *e`, in
//! tables of labels and of the differences of two labels, static or not. The
//! value of `&&label` is not an address in the code but a number
//! ([`ast::Label::number`]), small, never null, the same each time, that no
//! other label of the unit has; `goto *e` is a switch on these numbers. A
//! program may do with the value all that has a meaning: compare it, store
//! it, take the difference of two, go to it. It is not a place in the code
//! for a profiler or a debugger, and two units may use the same numbers. The
//! tables are plain constants, without a relocation, and a function with
//! labels is inlined as any other (the labels of its copies are the same,
//! which GCC does not promise). A `goto *e` to a value that is no label of
//! its function stops the program, as does one into a statement expression
//! or into the scope of an array of variable length, which clang refuses for
//! every label the function has. Out of such a scope, the memory of the
//! array is given back, which GCC and clang do not do. The backends of
//! machine code jump by a table when the labels are enough for it
//! ([`ryvex_codegen::switches`]), copied at the end of each `goto *` when the
//! code before it, which the `goto`s of a scope share, is short, and else
//! search the number in a few comparisons (always for Windows on ARM64);
//! WebAssembly has its own table.
//!
//! A local declared without a value begins again each time the code passes
//! by its declaration, as C has it: in a loop, or in a function with
//! labels, one the optimizer can keep in registers is made zero there, so
//! that nothing of it lives from one turn to the next.
//!
//! `_Atomic` is part of a type ([`types::Type::Atomic`]), as a qualifier and
//! as `_Atomic(T)`: integers, `_Bool`, enumerations, pointers, `float` and
//! `double`, in objects, members, arrays and behind pointers. Each read of
//! such an object, each assignment, compound assignment, `++` and `--` is
//! one atomic operation, sequentially consistent: a call of a small
//! function of machine code the backend adds to the object
//! ([`ryvex_codegen::threads`]), in a loop of compare-and-exchange where
//! there is none for it (every update but the sums of integers and
//! pointers). `<stdatomic.h>` is RYVEX's own, over the builtins of
//! clang `__c11_atomic_...`; those of GCC and clang, `__atomic_...` and
//! `__sync_...`, are there too, on any object of 1, 2, 4 or 8 bytes. The
//! memory orders asked are not told apart: every operation has the
//! strongest. Every target of the front-end has these operations, up to 8
//! bytes (4 on RISC-V 32), but the processors of ARM before ARMv7: there an
//! object may be declared, each operation the target lacks is an error,
//! never a plain access, and `__STDC_NO_ATOMICS__` is defined where it has
//! none. Not supported, with an error: atomic structures, unions, vectors,
//! `_BitInt` and types of 16 bytes (`long double` where it is wider than
//! `double`); an operation on an object aligned to less than its size (a
//! member of a packed structure); structures with atomic members passed by
//! value, which GCC and clang pass in two ways. The `_Complex` numbers may
//! be atomic whatever their size, with the same operations (a compound
//! assignment is one operation, which clang does in two): those the target
//! has no instruction for (`_Complex double` but on AArch64, Windows and
//! macOS, `_Complex long double` where it has 32 bytes, an object aligned to
//! less than its size) are calls of libatomic, as with clang and GCC, and
//! the program is linked with `-latomic`. Windows and macOS have no
//! libatomic, and an object that is not aligned is refused there. The
//! parameters and the result of a function are values: `void f(_Atomic
//! int)` declares the same function as `void f(int)`.
//!
//! `#pragma STDC FENV_ACCESS ON`, to the end of the compound statement it
//! begins or of the unit at file scope: the operations on `float` and
//! `double` of a function with such code are done when the program runs, in
//! the rounding mode in force, and raise their exceptions, whether their
//! results are used or not. The front-end folds none, but in the
//! initializers of static objects, and marks the function
//! ([`ryvex_ir::Function::strict_float`]): the optimizer leaves it as it is
//! at every level, neither inlining it nor inlining in it. A conversion
//! between a float and an integer, of 64 and 128 bits too, rounds the
//! number with its sign, is inexact only when its value changes, and
//! invalid when the integer does not hold it. Clang follows the pragma
//! on x86-64, i686, AArch64, RISC-V, PowerPC64 and s390x; RYVEX on every
//! target. [`Options::rounding_math`] (`-frounding-math`) says it of the
//! whole unit, until a pragma says otherwise. In the other functions, the
//! compiler computes what it can, rounded to nearest, and the exceptions are
//! not kept, as C allows; what is left for the program rounds as the
//! processor is told to.
//!
//! A function that calls `setjmp` is compiled without optimization, so that
//! every variable is in memory when `longjmp` comes back to it.
//!
//! Old-style (K&R) definitions are compiled as C89 has them: the
//! parameters declared after the declarator (an `int` when not), the
//! arguments of a call promoted to `int` or `double` and converted to the
//! declared types on entry. A call of a function never declared declares
//! it `extern int f()`, as C89 and GCC up to 13 do (a builtin aside,
//! `__builtin_...`, which stays an error). [`debug`] gives, with
//! [`lower_debug`], what `cc -g` writes: the line of each instruction and
//! the variables of each function.
//!
//! Arrays of variable length take their memory from the stack where they
//! are declared and give it back at the end of their block, at each turn
//! of a loop around them and after a `break`, a `continue` or a `goto` out
//! of it; `sizeof` of them is computed when the program runs. `alloca`,
//! `__builtin_alloca` and `__builtin_alloca_with_align` take memory until
//! the function returns. A parameter can be an array of such arrays, in every
//! dimension (`int a[n][m]`): the lengths are evaluated on entry. Such arrays
//! in structures or with static storage are refused. The backend of
//! WebAssembly does not compile them.
//!
//! `_FORTIFY_SOURCE` is as clang has it, with the headers of bionic, of
//! glibc (through headers of RYVEX in front of a few of its own, which only
//! give its checks to GCC and clang) and RYVEX's own for macOS: the sizes
//! of objects (`__builtin_object_size`, `__builtin_dynamic_object_size`),
//! `__builtin_constant_p`, the builtins of the checking functions, clang's
//! overloads of C functions with `pass_object_size`, `enable_if` and
//! `diagnose_if`, `gnu_inline`; what the parser leaves is decided once the
//! module is optimized ([`fortify`]). So is a call of a function with the
//! attribute `error`, which is refused if the optimizer leaves it. GCC's
//! `__builtin_va_arg_pack` and `__builtin_va_arg_pack_len` hand the variable
//! arguments of a function whole to another: the function has no code of its
//! own, each call of it by its name compiles a copy that has the types of its
//! arguments as parameters; its address and `va_start` in it are refused.
//!
//! What a program says of its symbols to the linker, by attributes in any
//! of their spellings (`__attribute__((weak))`, `((__weak__))`,
//! `[[gnu::weak]]`), is followed as by GCC and clang ([`parse`]):
//!
//! - `weak`, on the definition of a function or of a variable, which another
//!   module may replace (its code is not inlined, its value not folded), or
//!   on a declaration, whose symbol may be absent: its address is compared
//!   with null when the program runs, and is no constant condition;
//!   `#pragma weak name` says it of the name wherever the pragma is in the
//!   unit, `#pragma weak name = other` makes a weak name of a definition;
//! - `alias("target")`, another name of a function or of a variable the unit
//!   defines, before or after it, through other aliases too; `weakref`;
//! - `ifunc("resolver")`, on Linux for the architectures of
//!   [`ryvex_codegen::elf::has_ifuncs`]: a function whose address is the one
//!   the resolver, a function of the unit, returns to the loader;
//! - `section("name")`, on functions and variables, those `static` of a
//!   function too, with the type and the flags clang gives the section
//!   (`.init_array`, `.fini_array`, `.preinit_array`, `.ctors`, `.dtors`,
//!   `.bss.name`, notes): the program reads one whose name is one of C
//!   between `__start_name` and `__stop_name`, which the linker of RYVEX
//!   gives too;
//! - `used`, what is kept though nothing of the unit names it, and `retain`,
//!   what the linker keeps too when it leaves out what nothing reaches
//!   (`SHF_GNU_RETAIN`). A `static` definition with `retain` alone is kept,
//!   where clang drops it.
//!
//! Refused, with an error, besides what GCC and clang refuse: `alias` in a
//! function, and on macOS, which has none; an alias of an `ifunc`; an alias
//! of a thread-local variable, and a thread-local one that may be absent; a
//! thread-local variable in a section that is not one of `.tdata` or
//! `.tbss`; two sections for one symbol. On Windows the symbols are the weak
//! externals of COFF, which lld-link does not look for in libraries.
//!
//! On x86-64 but macOS, a function may have the convention of Windows
//! (`ms_abi`) or that of System V (`sysv_abi`), whichever the target has: it
//! is a part of its type. `__builtin_ms_va_list` is the list of the variable
//! arguments of the first. On Windows the functions `sysv_abi` with variable
//! arguments are refused.
//!
//! The variables with the attribute `cleanup` are cleaned at the end of
//! their scopes, and with [`Options::exceptions`] when an exception leaves
//! them (but on macOS, where it is refused).
//!
//! Not supported, with an error: the conventions of i686, and `ms_abi` on
//! macOS, where they change a call (a function that is only declared with
//! one may stay unused);
//! `_Imaginary`; without [`Options::file_assembly`], `asm` outside of the
//! functions and the functions of assembly alone (`naked`); the global
//! variables in a register; `va_arg` of
//! a structure on x86-64, AArch64 and RISC-V Linux, where `va_list` is not a
//! pointer; calls to functions of other modules whose structure arguments
//! or result the IR cannot pass as C does (see [`abi`]).
//!
//! Inline assembly (`asm("text" : outputs : inputs : clobbers : labels)`) is
//! compiled for x86-64, i686, AArch64 and RISC-V by the assembler of RYVEX
//! (`ryvex-asm`), which knows the instructions programs write there, the
//! system ones and those of SSE and NEON among them, local labels and the
//! names of symbols (on Linux, Android and FreeBSD). The operands have the
//! constraints of GCC: registers of a class or by their letter, memory,
//! constants, digits, `+`, `&`, `%`, several alternatives, the conditions
//! of the flags (`=@ccz`), and local variables with a register (`register
//! long r8 asm("r8")`); `asm goto` jumps to the labels of the function. The
//! optimizer looks into none, and moves, merges and removes none that has
//! an effect. What the assembler does not know is refused with its text:
//! an instruction, a directive but `.byte` and those like it and
//! `.p2align`, the registers of x87, MMX and AVX-512, the vectors of RISC-V. The other targets
//! take an empty statement only, a barrier for the optimizer.
//!
//! `__builtin_cpu_supports("avx2")`, `__builtin_cpu_is("haswell")` and
//! `__builtin_cpu_init` ask the processor of x86 what it has, by functions
//! of the unit's own ([`cpuid`]); they are refused on the others.
//!
//! `_Complex` numbers ([`complex`]) of `float`, `double` and `long double`,
//! and those of integers of GNU C, are passed and returned as clang does on
//! each target ([`abi`]), with the constants (`1.0i`, `2.0fj`), `__real__`,
//! `__imag__`, `~` for the conjugate and `__builtin_complex` of GNU C. An
//! initializer `{re, im}` gives both parts, as with clang (GCC warns and
//! reads the first alone). `#pragma STDC CX_LIMITED_RANGE` changes nothing:
//! the products and the quotients are always those of Annex G, but with
//! [`Options::limited_range`]. Refused, with an error: an `_Atomic` one, a
//! vector or a mode of one, and `_Imaginary`.
//!
//! Writing a `const` object by an assignment, `++` or `--` is refused, as is
//! the assignment of a whole structure with a `const` member, where both GCC
//! and clang refuse it: a bit-field declared `const`, of which GCC only
//! warns, and a structure with an array of structures with `const` members,
//! which clang accepts, are assigned. The other rules of the qualifiers are
//! not checked (a pointer to `const` given where one to the plain type is
//! wanted, of which GCC and clang warn).
//!
//! An `inline` definition of C99, without `extern`, is not the external one
//! of the function: the calls by name of the unit call a local copy of it,
//! and the address of the function is that of the external definition, of
//! another unit, or of this one if a later declaration says `extern` or no
//! `inline`. On Windows, where no other unit need define the function, its
//! address is that of the copy.
//!
//! With [`Options::common`] (`-fcommon`), a variable defined without a value
//! is a common symbol; ELF only.

pub mod abi;
pub mod ast;
pub mod codegen;
pub mod complex;
pub mod consteval;
pub mod contract;
pub mod conversions;
pub mod cpuid;
pub mod debug;
pub mod diag;
pub mod fortify;
pub mod has;
pub mod interlocked;
pub mod lex;
pub mod parse;
pub mod pp;
pub mod rounding;
pub mod sanitize;
pub mod simd;
pub mod sqrt;
mod stack;
pub mod types;
mod wire;

pub use ryvex_codegen::quad;

pub use diag::{Diagnostic, Diagnostics, Severity};
pub use pp::{builtin_headers, libc_headers};
pub use ryvex_codegen::stack_protector::{Guard as StackGuard, Holds, Level as StackProtector};
pub use ryvex_codegen::{Abi, Arch, Os, Target};
pub use ryvex_opt::Level;

use std::path::{Path, PathBuf};
use std::rc::Rc;

/// What a compilation needs besides the source.
#[derive(Clone, Debug)]
pub struct Options {
    /// Directories searched by `#include`, before those of the system (`-I`).
    pub include_dirs: Vec<PathBuf>,
    /// Directories searched by `#include "..."` only, after the directory of
    /// the file that includes and before [`Options::include_dirs`] (`-iquote`).
    pub quote_dirs: Vec<PathBuf>,
    /// Directories searched after [`Options::include_dirs`] and before the
    /// headers of RYVEX and of the system, as those of the system are
    /// (`-isystem`).
    pub isystem_dirs: Vec<PathBuf>,
    /// Directories searched after those of the system (`-idirafter`).
    pub after_dirs: Vec<PathBuf>,
    /// Files read before the source, as if it began with an `#include
    /// "FILE"` of each (`-include FILE`): a file of that name in the current
    /// directory first, else the directories of `#include`.
    pub includes: Vec<PathBuf>,
    /// The files read before those for their macros alone (`-imacros`).
    pub macros: Vec<PathBuf>,
    /// Macros defined before the source (`-D name[=value]`; no value is 1).
    pub defines: Vec<(String, Option<String>)>,
    /// Macros undefined before the source (`-U name`).
    pub undefines: Vec<String>,
    /// The directories of the system's headers; `None` for those of the C
    /// library of the target: the directories of Linux
    /// ([`pp::system_include_dirs`]), or the headers RYVEX has for Windows
    /// and macOS ([`libc_headers`]).
    pub system_include_dirs: Option<Vec<PathBuf>>,
    pub arch: Arch,
    /// The system of the target: its data model, its predefined macros and
    /// its calling convention. Linux unless said.
    pub os: Os,
    /// The conventions of the target, where its architecture has two:
    /// ELFv1 for big-endian PowerPC64 with glibc. The standard ones unless
    /// said.
    pub abi: Abi,
    /// How much to optimize the module.
    pub opt: Level,
    /// The functions given a stack protector once optimized
    /// (`-fstack-protector-strong` and the others): none unless said, as
    /// with clang, for Android too ([`ryvex_codegen::stack_protector`]).
    pub stack_protector: StackProtector,
    /// Where the canary is, if the options say it
    /// ([`ryvex_codegen::stack_protector::Options`]).
    pub stack_guard: Option<StackGuard>,
    /// Whether the functions of mathematics of the C library set `errno`
    /// (`-fmath-errno`, `-fno-math-errno`, `-ffast-math`): `None` for the
    /// default of the target, as clang has it (see [`Options::math_errno`]).
    pub math_errno: Option<bool>,
    /// Whether the calls to the functions of the C library the compiler
    /// knows may be computed in place (see [`sqrt`] and [`rounding`]): not with
    /// `-fno-builtin` or `-ffreestanding`.
    pub builtins: bool,
    /// Whether the optimizer follows the rules of C on the types of the
    /// objects that loads and stores reach (`-fstrict-aliasing`, the
    /// default, as with clang): an access of a `double` changes no `int`
    /// and no pointer, and two members of one structure at other bytes are
    /// other objects ([`ryvex_ir::TypeTag`]). `-fno-strict-aliasing` takes
    /// the tags out of the module before the optimizer, for code that reads
    /// an object through another type than a character type or a union.
    pub strict_aliasing: bool,
    /// Whether the signed arithmetic of C wraps (`-fwrapv`,
    /// `-fno-strict-overflow`): the promises not to wrap (`nsw`) are taken
    /// out of the module before the optimizer, which then decides nothing
    /// from an overflow that cannot happen (`x + 1 > x`).
    pub wrapv: bool,
    /// `-fno-inline`: no function is inlined, but those of the attribute
    /// `always_inline`.
    pub no_inline: bool,
    /// `-fno-optimize-sibling-calls`: a call that ends a function is never a
    /// jump ([`ryvex_ir::Siblings::Never`]).
    pub no_sibling_calls: bool,
    /// Whether the optimizer computes several turns of a loop at once on
    /// the vectors of the target, at `-O2` ([`ryvex_opt::vectorize`]):
    /// not with `-fno-vectorize`, nor at `-Os` and `-Oz`, since the loop as
    /// it was stays beside the new one.
    pub vectorize: bool,
    /// Whether two functions that are the same become one, at `-O2`
    /// ([`ryvex_opt::merge`]): not with `-fno-ipa-icf`.
    pub merge_functions: bool,
    /// Whether the code is to be small rather than fast at `-O2` (`-Os` and
    /// `-Oz`): no loop is unrolled, no jump threaded, and a function called
    /// from several places stays one.
    pub small: bool,
    /// Which products of `float` and `double` are computed with the sum or
    /// the difference they are an operand of as one multiplication-addition
    /// of the IR (`fmuladd`), rounded once where the target has the fused
    /// instruction (AArch64, RISC-V, POWER, s390x, LoongArch, x86-64 with
    /// FMA): see [`FpContract`]. `#pragma STDC FP_CONTRACT ON`, `OFF` and
    /// `DEFAULT` (and `#pragma clang fp contract(on|off|fast)`) change it
    /// for the rest of the compound statement they begin, or of the unit at
    /// file scope, as with clang, but under [`FpContract::Fast`].
    pub fp_contract: FpContract,
    /// The tests of what C leaves undefined that the program gets
    /// (`-fsanitize=`, see [`sanitize`]): none unless said.
    pub sanitize: sanitize::Sanitize,
    /// Whether the operations on floats are done in the rounding mode in
    /// force (`-frounding-math`): `#pragma STDC FENV_ACCESS` is `ON` from the
    /// start of the unit, until one says otherwise.
    pub rounding_math: bool,
    /// The edition of C the unit is read as (`-std=`): C17 unless said, as
    /// with clang. It gives `__STDC_VERSION__`, and C23 the words, the
    /// prototypes and the rest that are its own ([`Standard::C23`]).
    pub standard: Standard,
    /// Whether `inline` is that of GNU C89 in the editions from C99 on too
    /// (`-fgnu89-inline`): an `inline` definition is an external one, and
    /// an `extern inline` one is only there to be inlined.
    pub gnu89_inline: bool,
    /// `-fexceptions`: an exception of C++ may go through the functions of
    /// the unit (or the end of a thread, by `pthread_exit`), and cleans the
    /// variables with the attribute `cleanup` on its way, as GCC and clang
    /// do: their functions have the personality routine of C
    /// (`__gcc_personality_v0`). The attribute is then refused on macOS.
    pub exceptions: bool,
    /// Whether the caller assembles the text of `asm("...")` out of the
    /// functions ([`Compiled::assembly`]); it is refused otherwise.
    pub file_assembly: bool,
    /// The version of GCC the unit is told of (`-fgnuc-version=14.2.0`): `__GNUC__`, `__GNUC_MINOR__`, `__GNUC_PATCHLEVEL__`,
    /// the macro that names the rule of its `inline` functions, and
    /// `__NO_INLINE__` at `-O0`. None here, where `ryvex cc` has one by
    /// default: the headers and the programs then take the paths of standard
    /// C they have, or ask `__has_builtin` and `__has_attribute` ([`has`]).
    pub gnuc_version: Option<[u32; 3]>,
    /// Whether a variable defined without a value (`int x;` at file scope)
    /// is a common symbol (`-fcommon`): the linker makes one variable of
    /// those of the same name of several objects, or keeps the definition
    /// with a value. ELF only.
    pub common: bool,
    /// Whether the products and the quotients of `_Complex` numbers are the
    /// plain formulas (`-fcx-limited-range`, `-ffast-math`), without what
    /// Annex G of C asks for infinities and NaNs, nor care for the parts
    /// whose squares overflow.
    pub limited_range: bool,
    /// What the bytes of the automatic objects declared without an
    /// initializer, and those of the memory of `alloca`, are made: 0
    /// (`-ftrivial-auto-var-init=zero`), or [`PATTERN`]
    /// (`-ftrivial-auto-var-init=pattern`); but for those with the attribute
    /// `uninitialized` and that of `__builtin_alloca_uninitialized`. As with
    /// clang and GCC, one that a jump goes past the declaration of is not.
    pub fill_locals: Option<u8>,
    /// Whether each function calls `__cyg_profile_func_enter` first and
    /// `__cyg_profile_func_exit` last (`-finstrument-functions`), but for
    /// those with the attribute `no_instrument_function`.
    pub instrument: bool,
    /// What the code of each function starts with, for a tracer
    /// (`-fpatchable-function-entry=`, `-pg -mfentry`): where the attributes
    /// `patchable_function_entry` and, for the call, `no_instrument_function`
    /// do not say otherwise.
    pub entry: ryvex_ir::Entry,
    /// Whether `wchar_t` is an `unsigned short` whatever the system
    /// (`-fshort-wchar`), as in the programs of EFI.
    pub short_wchar: bool,
    /// How many registers, 0 to 3, hold the first arguments of the
    /// functions on i686 (`-mregparm=`).
    pub regparm: u8,
    /// Whether plain `char` is signed (`-fsigned-char`, `-funsigned-char`),
    /// where it is not as the target has it ([`parse::char_is_signed`]).
    pub char_signed: Option<bool>,
    /// Whether a structure with a tag, or a name of one, is an anonymous
    /// member where no name follows (`-fms-extensions`).
    pub ms_extensions: bool,
    /// The position of the code (`-fPIC`, `-fPIE`), which the unit is told of
    /// by `__PIC__` and `__PIE__`: the code itself is made for that of the
    /// thread ([`ryvex_codegen::pic::current`]).
    pub position: ryvex_codegen::pic::Model,
    /// Whether a function may be called without a declaration, in C99 and
    /// the editions after too (`-Wno-implicit-function-declaration`, as
    /// clang has it): C89 has it, C23 never.
    pub implicit_functions: bool,
    /// The same for a declaration without a type, an `int`
    /// (`-Wno-implicit-int`).
    pub implicit_int: bool,
    /// What the options say of the conversions of pointers without a cast.
    pub conversions: conversions::Asked,
    /// Whether the edition is that of ISO (`-std=c99`) and not that of GNU
    /// (`-std=gnu99`), which has no trigraphs, and in C89 the digraphs and
    /// the comments of one line ([`Options::syntax`]). `__STRICT_ANSI__` is
    /// for the driver to define.
    pub iso: bool,
    /// Whether there are trigraphs (`-trigraphs`, `-fno-trigraphs`), where
    /// the edition does not say.
    pub trigraphs: Option<bool>,
    /// The unit is assembly for the preprocessor alone (`FILE.S`, `-x
    /// assembler-with-cpp`): `__ASSEMBLER__` is defined, a `#` may start a
    /// comment, and `##` may join what is no token of C
    /// ([`Preprocessed::assembly`]).
    pub assembler: bool,
    /// The comments stay in the text of [`Preprocessed::text`] (`-C`), but
    /// for those of a directive or among the arguments of a macro. Such a
    /// unit is not for the parser.
    pub comments: bool,
}

/// The bytes of the variables that `-ftrivial-auto-var-init=pattern` fills:
/// those of GCC, an address of no program and a large number.
pub const PATTERN: u8 = 0xfe;

/// What the parser has to know of the edition of C and of the options on
/// what a unit may leave out ([`Options::dialect`]). The default is C17.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dialect {
    /// C23: its words, `int f()` as a prototype.
    pub c23: bool,
    /// [`Options::implicit_functions`], or C89.
    pub implicit_functions: bool,
    /// [`Options::implicit_int`], or C89.
    pub implicit_int: bool,
    /// What is said of the conversions of pointers without a cast
    /// ([`Options::conversions`]).
    pub conversions: conversions::Conversions,
    /// [`Options::gnu89_inline`], or C89.
    pub gnu_inline: bool,
    /// Not [`Options::builtins`]: `strlen` is a function as any other.
    pub no_builtins: bool,
    /// Whether `asm` is an identifier as any other: in the editions of ISO.
    pub no_asm: bool,
    /// The same for `typeof`: in those before C23.
    pub no_typeof: bool,
    /// The same for `inline`, which C99 brought: in the C89 of ISO.
    pub no_inline: bool,
    /// The same for `restrict`: in C89, that of GNU too.
    pub no_restrict: bool,
    /// The names of floating types that GCC has as words since its version 7
    /// (`_Float32`, `_Float128`).
    pub float_words: bool,
    /// [`Options::common`].
    pub common: bool,
    /// [`Options::limited_range`].
    pub limited_range: bool,
    /// [`Options::fill_locals`].
    pub fill_locals: Option<u8>,
    /// [`Options::instrument`].
    pub instrument: bool,
    /// [`Options::entry`].
    pub entry: ryvex_ir::Entry,
    /// Whether the lengths of arrays are tested ([`Options::sanitize`]).
    pub vla_bound: bool,
    /// [`Options::short_wchar`].
    pub short_wchar: bool,
    /// [`Options::regparm`].
    pub regparm: u8,
    /// [`Options::char_signed`].
    pub char_signed: Option<bool>,
    /// [`Options::ms_extensions`].
    pub ms_extensions: bool,
    /// [`Options::exceptions`].
    pub exceptions: bool,
    /// [`Options::file_assembly`].
    pub file_assembly: bool,
}

impl Dialect {
    /// The words that are identifiers in the dialect and keywords in others.
    /// Their GNU spellings (`__inline__`, `__restrict`, `__asm__`,
    /// `__typeof__`) are keywords everywhere.
    pub fn plain_words(&self) -> impl Iterator<Item = &'static str> {
        let words = [
            (self.no_asm, "asm"),
            (self.no_typeof, "typeof"),
            (self.no_inline, "inline"),
            (self.no_restrict, "restrict"),
        ];
        words.into_iter().filter(|w| w.0).map(|w| w.1)
    }
}

impl Options {
    /// What the parser has to know of these options.
    pub fn dialect(&self) -> Dialect {
        let c89 = self.standard < Standard::C99;
        let c23 = self.standard == Standard::C23;
        Dialect {
            c23,
            implicit_functions: c89 || self.implicit_functions && !c23,
            implicit_int: c89 || self.implicit_int && !c23,
            conversions: self.conversions.conversions(c89),
            gnu_inline: c89 || self.gnu89_inline,
            no_builtins: !self.builtins,
            no_asm: self.iso,
            no_typeof: self.iso && !c23,
            no_inline: self.iso && c89,
            no_restrict: c89,
            float_words: self.gnuc_version.is_some_and(|v| v[0] >= 7),
            common: self.common,
            limited_range: self.limited_range,
            fill_locals: self.fill_locals,
            instrument: self.instrument,
            entry: self.entry,
            vla_bound: self.sanitize.checks.has(sanitize::Checks::VLA_BOUND),
            short_wchar: self.short_wchar,
            regparm: self.regparm,
            char_signed: self.char_signed,
            ms_extensions: self.ms_extensions,
            exceptions: self.exceptions,
            file_assembly: self.file_assembly,
        }
    }

    /// What the lexer has to know of these options, as clang has it.
    pub fn syntax(&self) -> lex::Syntax {
        lex::Syntax {
            trigraphs: self.trigraphs.unwrap_or(self.iso && self.standard != Standard::C23) && !self.assembler,
            digraphs: (!self.iso || self.standard != Standard::C89) && !self.assembler,
            line_comments: !self.iso || self.standard >= Standard::C99 || self.assembler,
            assembler: self.assembler,
            comments: self.comments,
        }
    }
}

/// An edition of C (`-std=c99`, `-std=gnu23`...). The GNU editions are the
/// same here: what tells them apart is [`Options::iso`], and
/// `__STRICT_ANSI__`, which the driver defines.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Standard {
    /// C89 (and C90): no `__STDC_VERSION__`.
    C89,
    /// C89 with its amendment of 1994: `199409L`.
    C94,
    C99,
    C11,
    /// C17 (and C18), the default.
    #[default]
    C17,
    /// C23: `bool`, `true`, `false`, `nullptr`, `constexpr`,
    /// `static_assert`, `alignas`, `alignof`, `thread_local` and
    /// `typeof_unqual` are words of the language; `auto` without a type
    /// takes that of its initializer; `int f()` is a prototype without
    /// parameters, and definitions of the old style are refused, as with
    /// clang; `true` and `false` are 1 and 0 in `#if`.
    C23,
}

impl Standard {
    /// The value of `__STDC_VERSION__`, none for C89.
    pub fn version(self) -> Option<&'static str> {
        match self {
            Standard::C89 => None,
            Standard::C94 => Some("199409L"),
            Standard::C99 => Some("199901L"),
            Standard::C11 => Some("201112L"),
            Standard::C17 => Some("201710L"),
            Standard::C23 => Some("202311L"),
        }
    }
}

/// What `-ffp-contract=` says of the products of floats
/// ([`Options::fp_contract`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FpContract {
    /// `off`: every product is rounded before the sum.
    Off,
    /// `on`, the default, as with clang: a product that is an operand of a
    /// sum or a difference in the same expression (`a * b + c`, `c - a *
    /// b`, `-(a * b) + c`, `s += a * b`) is one `fmuladd` with it. A
    /// product kept in a variable is not contracted, nor one converted
    /// before the sum.
    #[default]
    On,
    /// `fast` (and `-ffast-math`): from -O1 on, once optimized, every
    /// product whose only use is a sum or a difference of the same block,
    /// through variables too, whatever the pragmas say (those that say `on`
    /// are contracted as `on` too), as LLVM fuses them on x86-64 and
    /// AArch64; none at -O0, as there. RISC-V, LoongArch and s390x contract
    /// within expressions at -O0, and RISC-V and POWER fuse a product used
    /// twice with both sums, as LLVM does there ([`contract`]).
    Fast,
    /// `fast-honor-pragmas`: `fast` where no pragma says otherwise. A
    /// function all of whose code is `fast` is contracted as with `fast`
    /// (before the optimizer, within its expressions, if it calls or names
    /// a function of the unit that is not); in the others, the code under
    /// `fast` is contracted as `on`.
    FastHonorPragmas,
}

impl FpContract {
    /// What `-ffp-contract=` calls it.
    pub fn name(self) -> &'static str {
        match self {
            FpContract::Off => "off",
            FpContract::On => "on",
            FpContract::Fast => "fast",
            FpContract::FastHonorPragmas => "fast-honor-pragmas",
        }
    }
}

impl Default for Options {
    fn default() -> Options {
        Options {
            include_dirs: vec![],
            quote_dirs: vec![],
            isystem_dirs: vec![],
            after_dirs: vec![],
            includes: vec![],
            macros: vec![],
            defines: vec![],
            undefines: vec![],
            system_include_dirs: None,
            arch: Arch::host().filter(|a| *a != Arch::Wasm32).unwrap_or(Arch::X86_64),
            os: Os::Linux,
            abi: Abi::Standard,
            opt: Level::O0,
            stack_protector: StackProtector::Off,
            stack_guard: None,
            math_errno: None,
            builtins: true,
            strict_aliasing: true,
            wrapv: false,
            no_inline: false,
            no_sibling_calls: false,
            vectorize: true,
            merge_functions: true,
            small: false,
            fp_contract: FpContract::On,
            sanitize: Default::default(),
            rounding_math: false,
            standard: Standard::C17,
            gnu89_inline: false,
            exceptions: false,
            file_assembly: false,
            gnuc_version: None,
            common: false,
            limited_range: false,
            fill_locals: None,
            instrument: false,
            entry: ryvex_ir::Entry::default(),
            short_wchar: false,
            regparm: 0,
            char_signed: None,
            ms_extensions: false,
            position: ryvex_codegen::pic::Model::Static,
            implicit_functions: false,
            implicit_int: false,
            conversions: conversions::Asked::default(),
            iso: false,
            trigraphs: None,
            assembler: false,
            comments: false,
        }
    }
}

impl Options {
    /// The options of a compilation for Linux on `arch`.
    pub fn new(arch: Arch, opt: Level) -> Options {
        Options { arch, opt, ..Options::default() }
    }

    /// The options of a compilation for a target.
    pub fn for_target(target: Target, opt: Level) -> Options {
        Options { arch: target.arch, os: target.os, abi: target.abi, opt, ..Options::default() }
    }

    /// What the optimizer is told of the target.
    pub fn data_layout(&self) -> ryvex_ir::DataLayout {
        let mut layout = self.arch.data_layout().with_small(self.small).with_merges(self.merge_functions);
        if self.os == Os::Windows {
            layout = layout.with_given(layout.given.min(4));
        }
        if self.vectorize { layout } else { layout.with_vectors(ryvex_ir::Vectors::None) }
    }

    pub fn target(&self) -> Target {
        Target { abi: self.abi, ..Target::new(self.arch, self.os) }
    }

    /// Whether the functions of mathematics set `errno`: as said, else as
    /// clang has it for the target, yes but on Android, macOS and FreeBSD.
    pub fn math_errno(&self) -> bool {
        let t = self.target();
        self.math_errno.unwrap_or(!(t.is_android() || t.os == Os::Macos || t.is_freebsd()))
    }

    /// Adds a `-D` option: `name` or `name=value`.
    pub fn define(&mut self, def: &str) {
        match def.split_once('=') {
            Some((k, v)) => self.defines.push((k.to_string(), Some(v.to_string()))),
            None => self.defines.push((def.to_string(), None)),
        }
    }
}

/// A compiled translation unit: the module, and what the IR does not say of
/// it that a backend needs.
#[derive(Clone, Debug)]
pub struct Compiled {
    pub module: ryvex_ir::Module,
    /// The functions with variable arguments of other modules that the
    /// module calls by name, with the number of values of the IR each call
    /// passes for the named parameters. On Apple Silicon the arguments after
    /// them go on the stack, which the IR does not say: the table is for
    /// `ryvex_a64::darwin::compile`. Sorted by name.
    pub variadic: Vec<(String, usize)>,
    /// The symbols whose declarations say their visibility (C's
    /// `__attribute__((visibility(...)))`): `true` for those hidden, `false`
    /// for those of the default visibility. Sorted by name. What the
    /// command line says (`-fvisibility=hidden`) applies to the others.
    pub visibility: Vec<(String, bool)>,
    /// The functions defined whose frame keeps what the stack protector
    /// protects, with what it is ([`Holds`]; the others hold nothing).
    /// Sorted by name.
    pub frames: Vec<(String, Holds)>,
    /// The functions whose products are contracted with the sums of
    /// other statements (`-ffp-contract=fast`), each with whether once
    /// optimized, else before the optimizer ([`contract::fast_functions`]).
    /// Sorted by name.
    pub fast_contract: Vec<(String, bool)>,
    /// The text in assembly of the `asm("...")` out of the functions, in
    /// their order, with marks of their lines (`# 12 "file.c"`): its object
    /// is to be joined to that of the module. Empty where there is none, and
    /// always without [`Options::file_assembly`].
    pub assembly: String,
    /// The errors of the calls of functions with the attribute `error`, by
    /// the number each has in the module: [`optimize_unit`] gives those of the
    /// calls the optimizer leaves.
    pub refused: Vec<Diagnostic>,
    /// The warnings of the unit, in their order.
    pub warnings: Vec<Diagnostic>,
    /// Whether something was left unsaid because it is in a header of the
    /// system: another unit of the same tokens, in other files, may have
    /// something to say.
    pub unsaid: bool,
}

impl Compiled {
    /// The symbols of the unit that are hidden: those said so, and with
    /// `hidden_by_default` (`-fvisibility=hidden`) those it defines and
    /// exports that are not said to have the default visibility. What the
    /// object of the unit gives [`ryvex_codegen::pic`].
    pub fn hidden(&self, hidden_by_default: bool) -> Vec<String> {
        let said: std::collections::HashMap<&str, bool> =
            self.visibility.iter().map(|(name, hidden)| (name.as_str(), *hidden)).collect();
        let mut out: Vec<String> =
            self.visibility.iter().filter(|(_, hidden)| *hidden).map(|(name, _)| name.clone()).collect();
        if hidden_by_default {
            let m = &self.module;
            let defined = m
                .functions
                .iter()
                .filter(|f| !f.linkage.is_local() && !f.blocks.is_empty())
                .map(|f| &f.name)
                .chain(m.data.iter().filter(|d| !d.linkage.is_local()).map(|d| &d.name))
                .chain(m.aliases.iter().filter(|a| !a.linkage.is_local()).map(|a| &a.name))
                .chain(m.ifuncs.iter().filter(|i| !i.linkage.is_local()).map(|i| &i.name));
            out.extend(defined.filter(|name| !said.contains_key(name.as_str())).cloned());
        }
        out.sort();
        out.dedup();
        out
    }
}

/// Compiles a C file to a verified and optimized module.
pub fn compile(source_path: &Path, options: &Options) -> Result<ryvex_ir::Module, Diagnostics> {
    compile_unit(source_path, options).map(|c| c.module)
}

/// Compiles a C file as [`compile`] does, and keeps what the backend of the
/// target needs beside the module.
pub fn compile_unit(source_path: &Path, options: &Options) -> Result<Compiled, Diagnostics> {
    let text = read_source(source_path)?;
    compile_source(&source_path.display().to_string(), Some(source_path.to_path_buf()), &text, options)
}

/// Compiles C source given as text; `name` is the file name shown in
/// diagnostics, and `#include "..."` looks in the current directory first.
pub fn compile_str(name: &str, source: &str, options: &Options) -> Result<ryvex_ir::Module, Diagnostics> {
    compile_source(name, None, source, options).map(|c| c.module)
}

/// Compiles C source given as text as [`compile_unit`] compiles a file.
pub fn compile_str_unit(name: &str, source: &str, options: &Options) -> Result<Compiled, Diagnostics> {
    compile_source(name, None, source, options)
}

/// Preprocesses and checks C source given as text, without generating
/// code: the typed tree, with the types of the target and every function
/// declared (what `ryvex abi` reads signatures from), but not the bodies of
/// the functions nor the initializers. `path`, when given, is where
/// `#include "..."` looks first.
pub fn parse_str_unit(
    name: &str,
    path: Option<PathBuf>,
    source: &str,
    options: &Options,
) -> Result<ast::Unit, Diagnostics> {
    stack::on_large_stack(|| {
        let (mut unit, ..) = parse_source(name, path, source, options)?;
        // Trees as high as the program is long: released on this stack.
        unit.functions.iter_mut().for_each(|f| f.body = ast::Stmt::Empty);
        unit.globals.iter_mut().for_each(|g| g.init = None);
        Ok(unit)
    })
}

/// A translation unit after the preprocessor: what the parser and the
/// lowering to the IR read, and nothing else. Two units whose
/// [`Preprocessed::key`] is the same give the same module (before the
/// optimizer), whatever their text, their headers, the options that made
/// them: a build can keep what the front-end makes of one under that key.
pub struct Preprocessed {
    tokens: Vec<lex::Token>,
    /// Those of `#pragma STDC FP_CONTRACT` and `FENV_ACCESS` with where they
    /// are, `None` for `DEFAULT`, `true` for `ON`.
    pragmas: parse::Pragmas,
    map: diag::SourceMap,
    target: Target,
    conv: abi::Conv,
    /// [`Options::fp_contract`].
    fp_contract: FpContract,
    /// [`Options::sanitize`].
    sanitize: sanitize::Sanitize,
    /// [`Options::dialect`].
    dialect: Dialect,
    /// The first header that depends on the architecture and is that of the
    /// host, read for another architecture whose own headers are not on
    /// this machine: what it says of the C library (the size of `jmp_buf`,
    /// the values of constants) may be wrong for the target.
    pub foreign_header: Option<PathBuf>,
}

impl Preprocessed {
    /// Everything the parser and the lowering read of the unit: the target,
    /// the version of 32-bit ARM and the convention of its floats
    /// (`ryvex_codegen::arm`, nothing for the default), the kind and text of
    /// each token, the packing of structures, the contraction of
    /// products (`-ffp-contract=` and its pragmas), the access to the
    /// environment of floats, the symbols `#pragma weak` names and the
    /// extensions of the processor that pragmas give to functions. The
    /// places of the tokens (lines, files) reach only diagnostics, and are
    /// left out: a comment or a blank line changes nothing.
    pub fn key(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.tokens.len() * 8);
        out.extend_from_slice(b"ryvex-c front-end 50\0");
        out.extend_from_slice(self.target.name().as_bytes());
        out.push(0);
        let arm = ryvex_codegen::arm::current().key();
        if !arm.is_empty() {
            out.extend_from_slice(b"arm ");
            out.extend_from_slice(&arm);
            out.push(0);
        }
        if self.fp_contract != FpContract::On {
            out.extend_from_slice(format!("-ffp-contract={}\0", self.fp_contract.name()).as_bytes());
        }
        if !self.sanitize.checks.is_none() {
            out.extend_from_slice(self.sanitize.key().as_bytes());
        }
        // What the tests say names the places.
        if self.sanitize.speaks() {
            for t in &self.tokens {
                let (file, line) = self.map.place(t.loc);
                out.extend_from_slice(file.as_bytes());
                out.push(0);
                out.extend_from_slice(&line.to_le_bytes());
                out.extend_from_slice(&t.loc.col.to_le_bytes());
            }
        }
        if self.pragmas.fenv {
            out.extend_from_slice(b"-frounding-math\0");
        }
        // The parser reads C23 in its own way; the other editions differ
        // only by `__STDC_VERSION__`, which the tokens say, and by what they
        // let a unit leave out.
        let d = self.dialect;
        for (on, name) in [
            (d.c23, &b"-std=c23\0"[..]),
            (d.implicit_functions, b"implicit functions\0"),
            (d.implicit_int, b"implicit int\0"),
            (d.gnu_inline, b"-fgnu89-inline\0"),
            (d.no_builtins, b"-fno-builtin\0"),
            (d.no_asm, b"no asm\0"),
            (d.no_typeof, b"no typeof\0"),
            (d.no_inline, b"no inline\0"),
            (d.no_restrict, b"no restrict\0"),
            (d.common, b"-fcommon\0"),
            (d.limited_range, b"-fcx-limited-range\0"),
            (d.fill_locals == Some(0), b"-ftrivial-auto-var-init=zero\0"),
            (d.fill_locals == Some(PATTERN), b"-ftrivial-auto-var-init=pattern\0"),
            (d.instrument, b"-finstrument-functions\0"),
            (d.short_wchar, b"-fshort-wchar\0"),
            (d.regparm == 1, b"-mregparm=1\0"),
            (d.regparm == 2, b"-mregparm=2\0"),
            (d.regparm == 3, b"-mregparm=3\0"),
            (d.ms_extensions, b"-fms-extensions\0"),
            (d.char_signed == Some(true), b"-fsigned-char\0"),
            (d.char_signed == Some(false), b"-funsigned-char\0"),
            (d.exceptions, b"-fexceptions\0"),
            (d.file_assembly, b"asm of the file\0"),
        ] {
            if on {
                out.extend_from_slice(name);
            }
        }
        out.extend_from_slice(&d.conversions.key());
        let ryvex_ir::Entry { before, after, fentry } = d.entry;
        if d.entry != ryvex_ir::Entry::default() {
            out.extend_from_slice(format!("entry {before} {after} {fentry}\0").as_bytes());
        }
        for t in &self.tokens {
            let kind = match t.kind {
                lex::Kind::Ident | lex::Kind::Name => b'i',
                lex::Kind::Number => b'n',
                lex::Kind::Char => b'c',
                lex::Kind::Str => b's',
                lex::Kind::Punct => b'p',
                lex::Kind::Other | lex::Kind::Comment => b'o',
                lex::Kind::Eof => b'e',
            };
            out.push(kind);
            out.extend_from_slice(&(t.text.len() as u32).to_le_bytes());
            out.extend_from_slice(t.text.as_bytes());
        }
        out.push(0);
        for (at, pack) in &self.pragmas.packs {
            out.extend_from_slice(&(*at as u64).to_le_bytes());
            out.extend_from_slice(&pack.to_le_bytes());
        }
        for (at, hidden, _) in &self.pragmas.visibilities {
            let hidden = hidden.map_or("none", |h| if h { "hidden" } else { "default" });
            out.extend_from_slice(format!("visibility {at} {hidden}\0").as_bytes());
        }
        // The pragmas of contraction (a misplaced one is an error, never
        // kept).
        out.extend_from_slice(&(self.pragmas.contracts.len() as u64).to_le_bytes());
        for (at, mode, _) in &self.pragmas.contracts {
            out.extend_from_slice(&(*at as u64).to_le_bytes());
            out.extend_from_slice(mode.map_or("default", |m| m.name()).as_bytes());
            out.push(0);
        }
        for (at, on, _) in &self.pragmas.fenvs {
            out.extend_from_slice(if *on { b"fenv on " } else { b"fenv off" });
            out.extend_from_slice(&(*at as u64).to_le_bytes());
        }
        for w in &self.pragmas.weaks {
            let target = w.target.as_deref().map(|t| format!(" = {t}")).unwrap_or_default();
            out.extend_from_slice(format!("weak {}{target}\0", w.name).as_bytes());
        }
        for (at, said, _) in &self.pragmas.diagnostics {
            out.extend_from_slice(b"diagnostic ");
            out.extend_from_slice(&said.key());
            out.extend_from_slice(&(*at as u64).to_le_bytes());
        }
        for t in &self.pragmas.targets {
            out.extend_from_slice(format!("target {} {}\0", t.at, t.cpu.names()).as_bytes());
        }
        out
    }

    /// The files the preprocessor read, in the order it read them: the name
    /// shown in diagnostics, and the text.
    pub fn sources(&self) -> impl Iterator<Item = (&str, &str)> {
        self.map.files.iter().filter(|f| !f.said).map(|f| (f.name.as_str(), &*f.text))
    }

    /// The files on disk the unit was made of, in the order they were
    /// read, the main file first: what a rule of `make` depends on (`cc
    /// -M`). The name is the one diagnostics show, the path where the file
    /// was read; the headers of RYVEX, which are no files, are left out, and
    /// so is the standard input.
    pub fn files(&self) -> impl Iterator<Item = (&str, &Path)> {
        let files = self.map.files.iter().filter(|f| !f.name.starts_with('<') && !f.said);
        files.filter_map(|f| Some((f.name.as_str(), f.path.as_deref()?)))
    }

    /// The text of the unit after the preprocessor, as `cc -E` writes it:
    /// the tokens on the lines of their source, a line marker (`# 12
    /// "file.h"`) where the file changes or lines are skipped, unless
    /// `markers` is false (`-P`), then the lines alone. The pragmas that
    /// change what the tokens mean (`pack`, the contraction and the
    /// environment of floats, the extensions of the processor) are written where they were, `pack` with the
    /// packing it leaves; those that make symbols weak, which say it of the
    /// whole unit wherever they are, before the first token.
    pub fn text(&self, markers: bool) -> String {
        let mut out = String::new();
        // The file and the line the output is at.
        let mut at: Option<(u32, u32)> = None;
        let mut last: &str = "";
        // Two tokens written together that would be read as one.
        let glued = |a: &str, b: &str| {
            let word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.';
            let sign = |c: char| "+-*/%<>=!&|^.#:".contains(c);
            match (a.chars().last(), b.chars().next()) {
                (Some(x), Some(y)) => (word(x) && word(y)) || (sign(x) && sign(y)),
                _ => false,
            }
        };
        // The pragmas, by the index of the token each is before.
        let mut pragmas: Vec<(usize, String)> = vec![];
        for w in &self.pragmas.weaks {
            pragmas.push((
                0,
                match &w.target {
                    Some(target) => format!("weak {} = {target}", w.name),
                    None => format!("weak {}", w.name),
                },
            ));
        }
        for &(at, pack) in &self.pragmas.packs {
            let n = if pack == 0 { String::new() } else { pack.to_string() };
            pragmas.push((at, format!("pack({n})")));
        }
        for (at, _, text) in &self.pragmas.visibilities {
            pragmas.push((*at, format!("GCC visibility {text}")));
        }
        for (at, mode, _) in &self.pragmas.contracts {
            pragmas.push(match mode {
                Some(mode) => (*at, format!("clang fp contract({})", mode.name())),
                None => (*at, "STDC FP_CONTRACT DEFAULT".into()),
            });
        }
        for (at, on, _) in &self.pragmas.fenvs {
            pragmas.push((*at, format!("STDC FENV_ACCESS {}", if *on { "ON" } else { "OFF" })));
        }
        for (at, _, text) in &self.pragmas.diagnostics {
            pragmas.push((*at, text.clone()));
        }
        for t in &self.pragmas.targets {
            pragmas.push((t.at, t.text.clone()));
        }
        pragmas.sort_by_key(|(at, _)| *at);
        let mut pragmas = pragmas.into_iter().peekable();
        for (i, t) in self.tokens.iter().enumerate() {
            while let Some((_, pragma)) = pragmas.next_if(|(before, _)| *before <= i) {
                if at.take().is_some() {
                    out.push('\n');
                }
                out.push_str(&format!("#pragma {pragma}\n"));
            }
            let place = self.map.lines.place(t.loc);
            let (file, line) = (place.file, place.line);
            match at {
                Some((f, l)) if f == file && l == line => {
                    if t.space || glued(last, &t.text) {
                        out.push(' ');
                    }
                }
                Some((f, l)) if f == file && line > l && line - l <= 8 => {
                    for _ in l..line {
                        out.push('\n');
                    }
                }
                _ => {
                    if at.is_some() {
                        out.push('\n');
                    }
                    if markers {
                        out.push_str(&marker(&self.map, t.loc));
                    }
                }
            }
            out.push_str(&t.text);
            last = &t.text;
            at = Some((file, line + t.last_line() - t.loc.line));
        }
        out.push('\n');
        out
    }
}

impl Preprocessed {
    /// The text of a unit of assembly ([`Options::assembler`]) for the
    /// assembler: as [`Preprocessed::text`], with the spaces of the source
    /// alone, which count there (`.` and `Lfoo` are `.Lfoo`).
    pub fn assembly(&self, markers: bool) -> String {
        let word = |c: char| c.is_alphanumeric() || c == '_';
        let glued = |a: &lex::Token, b: &lex::Token| {
            let Some(first) = b.text.chars().next() else { return false };
            // Two words that the replacement of a macro puts together.
            a.text.ends_with(word) && (word(first) || first == '.' && a.kind == lex::Kind::Number)
        };
        let mut out = String::new();
        let mut last: Option<&lex::Token> = None;
        let place = |t: &lex::Token| self.map.lines.place(t.loc);
        let end = |t: &lex::Token| place(t).line + t.last_line() - t.loc.line;
        for t in &self.tokens {
            let (file, line) = (place(t).file, place(t).line);
            match last {
                Some(l) if place(l).file == file && end(l) == line => {
                    if t.space || glued(l, t) {
                        out.push(' ');
                    }
                }
                Some(l) if place(l).file == file && line > end(l) && line - end(l) <= 8 => {
                    out.extend((end(l)..line).map(|_| '\n'));
                }
                _ => {
                    if last.is_some() {
                        out.push('\n');
                    }
                    if markers {
                        out.push_str(&marker(&self.map, t.loc));
                    }
                }
            }
            out.push_str(&t.text);
            last = Some(t);
        }
        out.push('\n');
        out
    }
}

/// The line that says in assembly which line of a source the next one is.
fn marker(map: &diag::SourceMap, loc: diag::Loc) -> String {
    let (name, line) = map.place(loc);
    format!("# {line} \"{}\"\n", name.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Preprocesses a C file: the first half of [`compile_unit`].
pub fn preprocess_unit(source_path: &Path, options: &Options) -> Result<Preprocessed, Diagnostics> {
    let text = read_source(source_path)?;
    preprocess_source(&source_path.display().to_string(), Some(source_path.to_path_buf()), &text, options)
}

/// Preprocesses C source given by its text (standard input, for `cc -`):
/// `#include "..."` looks in the current directory first.
pub fn preprocess_unit_str(name: &str, source: &str, options: &Options) -> Result<Preprocessed, Diagnostics> {
    preprocess_source(name, None, source, options)
}

/// Preprocesses a C file, or C source given by its text (`path` none), and
/// gives the macros defined at its end, as `cc -dM -E` writes them.
pub fn macro_definitions(name: &str, path: Option<&Path>, options: &Options) -> Result<String, Diagnostics> {
    let source = match path {
        Some(p) => read_source(p)?,
        None => String::new(),
    };
    macro_definitions_of(name, path.map(Path::to_path_buf), &source, options)
}

/// [`macro_definitions`] of C source given as text.
pub fn macro_definitions_of(
    name: &str,
    path: Option<PathBuf>,
    source: &str,
    options: &Options,
) -> Result<String, Diagnostics> {
    let mut pp = pp::Preprocessor::new(options);
    let path = path.or_else(|| std::env::current_dir().ok().map(|d| d.join(name)));
    match pp.run(name, path, Rc::from(source), options) {
        Ok(_) => Ok(pp.definitions()),
        Err(e) => Err(Diagnostics::single(e.render(&pp.map))),
    }
}

/// The text of a source file.
fn read_source(source_path: &Path) -> Result<String, Diagnostics> {
    match std::fs::read(source_path) {
        Ok(b) => Ok(lex::source_text(&b)),
        Err(e) => Err(Diagnostics::single(Diagnostic::new(
            Severity::Error,
            format!("cannot read {}: {e}", source_path.display()),
        ))),
    }
}

fn preprocess_source(
    name: &str,
    path: Option<PathBuf>,
    source: &str,
    options: &Options,
) -> Result<Preprocessed, Diagnostics> {
    if options.arch == Arch::Wasm32 {
        return Err(Diagnostics::single(Diagnostic::new(
            Severity::Error,
            format!("{} is not a target of the C front-end", options.arch.name()),
        )));
    }
    let target = options.target();
    if options.stack_protector != StackProtector::Off && ryvex_codegen::stack_protector::guard(target).is_none() {
        return Err(Diagnostics::single(Diagnostic::new(
            Severity::Error,
            ryvex_codegen::stack_protector::refused(options.stack_protector, target),
        )));
    }
    let Some(conv) = abi::Conv::of(target) else {
        return Err(Diagnostics::single(Diagnostic::new(
            Severity::Error,
            format!("{} is not a target of the C front-end yet (its calling convention is not written)", target.name()),
        )));
    };
    let mut pp = pp::Preprocessor::new(options);
    let path = path.or_else(|| std::env::current_dir().ok().map(|d| d.join(name)));
    let tokens = match pp.run(name, path, Rc::from(source), options) {
        Ok(t) => t,
        Err(e) => return Err(Diagnostics::single(e.render(&pp.map))),
    };
    let pragmas = parse::Pragmas {
        packs: std::mem::take(&mut pp.packs),
        visibilities: std::mem::take(&mut pp.visibilities),
        contracts: std::mem::take(&mut pp.contracts),
        fenvs: std::mem::take(&mut pp.fenv),
        fenv: options.rounding_math,
        weaks: std::mem::take(&mut pp.weaks),
        targets: std::mem::take(&mut pp.targets),
        diagnostics: std::mem::take(&mut pp.diagnostics.said),
        system_files: pp.map.files.iter().map(|f| f.system).collect(),
        lines: pp.map.lines.clone(),
    };
    Ok(Preprocessed {
        tokens,
        pragmas,
        map: pp.map,
        target,
        conv,
        fp_contract: options.fp_contract,
        sanitize: options.sanitize,
        dialect: options.dialect(),
        foreign_header: pp.foreign_header,
    })
}

/// The tree of a unit, the convention of its target, and the map of its
/// sources that diagnostics are rendered with.
fn parse_source(
    name: &str,
    path: Option<PathBuf>,
    source: &str,
    options: &Options,
) -> Result<(ast::Unit, abi::Conv, diag::SourceMap), Diagnostics> {
    parse_preprocessed(preprocess_source(name, path, source, options)?)
}

fn parse_preprocessed(mut p: Preprocessed) -> Result<(ast::Unit, abi::Conv, diag::SourceMap), Diagnostics> {
    lex::undigraph(&mut p.tokens);
    match parse::parse_packed(p.tokens, p.target, p.pragmas, p.dialect) {
        Ok(mut unit) => {
            unit.fp_contract = p.fp_contract;
            unit.sanitize = p.sanitize;
            if p.sanitize.speaks() {
                unit.places.files = p.map.files.iter().map(|f| f.name.clone()).collect();
                unit.places.lines = p.map.lines.clone();
            }
            Ok((unit, p.conv, p.map))
        }
        Err(errors) => Err(Diagnostics(errors.iter().map(|e| e.render(&p.map)).collect())),
    }
}

/// The second half of [`compile_unit`] but the optimizer: parses a unit,
/// lowers it to the IR and verifies the module. What no function of it
/// uses (the `static` functions and variables of the headers first) is
/// removed, at every level: the module is as [`optimize_unit`] takes it.
pub fn lower(p: Preprocessed) -> Result<Compiled, Diagnostics> {
    lower_with(p, false).map(|(c, _)| c)
}

/// [`lower`], with what a debugger needs of the unit (`cc -g`): the lines of
/// the code of each function as lowered (before the optimizer, which keeps
/// none of them) and its variables.
///
/// The code of the module has marks for a debugger ([`ryvex_ir::Inst::Debug`]):
/// where each variable is declared, and where its scope ends, which the
/// optimizer follows to the values each holds. They make no code; a
/// backend is given the module without them ([`ryvex_ir::Function::without_debug`]),
/// which is that of [`lower`] once optimized as well.
pub fn lower_debug(p: Preprocessed) -> Result<(Compiled, debug::UnitDebug), Diagnostics> {
    lower_with(p, true)
}

fn lower_with(p: Preprocessed, marks: bool) -> Result<(Compiled, debug::UnitDebug), Diagnostics> {
    stack::on_large_stack(|| lower_here(p, marks))
}

fn lower_here(p: Preprocessed, marks: bool) -> Result<(Compiled, debug::UnitDebug), Diagnostics> {
    let regparm = p.dialect.regparm;
    let (mut unit, conv, map) = parse_preprocessed(p)?;
    let (mut module, variadic, lines, copies) =
        match codegen::generate_with_marks(&unit, conv, codegen::DebugMarks(marks)) {
            Ok(m) => m,
            Err(e) => return Err(Diagnostics::single(e.render(&map))),
        };
    let copied = copies.iter().map(|c| c.origin().clone()).collect::<Vec<_>>().into_iter();
    unit.functions.extend(copies.into_iter().map(Rc::unwrap_or_clone));
    memory_calls(&mut module, regparm);
    if let Err(e) = ryvex_ir::verify::module(&module) {
        return Err(Diagnostics::single(Diagnostic::new(
            Severity::Error,
            format!("internal error: the generated module does not verify: {e}"),
        )));
    }
    // At every level: the `static` functions and variables nothing uses,
    // those of the headers first, are not compiled further, and what only
    // they call is not asked of the C library.
    //
    // So are the variables of their blocks, `used` or not: a function that
    // is not compiled has none (GCC, clang).
    let copied: std::collections::HashSet<Rc<str>> = copied.collect();
    let inner = unit.used_in.iter().filter(|(_, f)| !copied.contains(*f));
    let inner = inner.map(|(s, f)| (s.to_string(), f.to_string())).collect();
    ryvex_opt::globaldce::run_with(&mut module, &inner);
    let mut naked = String::new();
    for f in unit.functions.iter().filter(|f| f.naked) {
        if module.function(&f.name).is_none() {
            continue;
        }
        let machine = codegen::asm::machine(conv).expect("the attribute is refused without an assembler");
        let hidden = unit.visibility.get(&f.name).is_some_and(|hidden| *hidden).then_some("hidden");
        let text = ryvex_asm::naked::take(machine, &mut module, &f.name, hidden, ryvex_asm::naked::End::Nothing)
            .map_err(|e| Diagnostics::single(Diagnostic::at(Severity::Error, &e, f.loc, &map)))?;
        naked += &marker(&map, f.loc);
        naked += &text;
    }
    for f in &mut unit.functions {
        let Some(kind) = f.interrupt.filter(|_| module.function(&f.name).is_some()) else { continue };
        let machine = codegen::asm::machine(conv).expect("the attribute is refused without an assembler");
        let hidden = unit.visibility.get(&f.name).is_some_and(|hidden| *hidden).then_some("hidden");
        let text = ryvex_asm::interrupt::enter(machine, &mut module, &f.name, hidden, kind).map_err(|e| {
            Diagnostics::single(Diagnostic::at(Severity::Error, format!("'{}': {e}", f.name), f.loc, &map))
        })?;
        naked += &marker(&map, f.loc);
        naked += &text;
        f.name = format!("{}{}", f.name, ryvex_asm::interrupt::SUFFIX).into();
    }
    let mut frames: Vec<(String, Holds)> = (unit.functions.iter().zip(&lines))
        .filter(|(_, l)| l.holds != Holds::Nothing)
        .map(|(f, l)| (f.name.to_string(), l.holds))
        .collect();
    frames.sort();
    let unit_fast: Vec<(String, bool)> =
        unit.functions.iter().zip(&lines).map(|(f, l)| (f.name.to_string(), l.fast_contract)).collect();
    let fast_contract = contract::fast_functions(&module, &unit_fast);
    let info = debug::of_unit(&unit, &map, &module, lines);
    let mut visibility: Vec<(String, bool)> = unit.visibility.iter().map(|(s, h)| (s.to_string(), *h)).collect();
    visibility.sort();
    let assembly = unit.assembly.iter().map(|(text, loc)| marker(&map, *loc) + text + "\n").chain([naked]).collect();
    let refused = unit.refused.iter().map(|(loc, m)| Diagnostic::at(Severity::Error, m, *loc, &map)).collect();
    let warnings = unit.warnings.iter().map(|(loc, m)| Diagnostic::at(Severity::Warning, m, *loc, &map)).collect();
    let compiled = Compiled {
        module,
        variadic,
        visibility,
        frames,
        fast_contract,
        assembly,
        refused,
        warnings,
        unsaid: unit.unsaid,
    };
    Ok((compiled, info))
}

/// The last step of [`compile_unit`]: the roundings of the C library in
/// place ([`rounding`]), the optimizer, at the level of the options, for
/// their target, the products of `-ffp-contract=fast` contracted
/// ([`contract`]), the sizes of objects and the checks of `_FORTIFY_SOURCE`
/// ([`fortify`]), the square roots of the C library in place where the
/// processor has the instruction ([`sqrt`]), then the stack protector the options ask
/// for (checked to be one of the target by [`preprocess_unit`]). Each
/// function asks for it before the optimizer, with what its frame holds,
/// so that a function that gets arrays by inlining is protected, as clang
/// protects it.
///
/// An error for each call of a function with the attribute `error` that is
/// left at the end.
pub fn optimize_unit(c: &mut Compiled, options: &Options) -> Result<(), Diagnostics> {
    let target = options.target();
    if !options.strict_aliasing {
        for d in c.module.functions.iter_mut().flat_map(|f| f.insts.iter_mut()) {
            d.tag = ryvex_ir::TypeTag::NONE;
        }
    }
    if options.no_inline {
        for f in c.module.functions.iter_mut() {
            if matches!(f.inline, ryvex_ir::Inline::Auto | ryvex_ir::Inline::Hint) {
                f.inline = ryvex_ir::Inline::Never;
            }
        }
    }
    if options.no_sibling_calls {
        c.module.functions.iter_mut().for_each(|f| f.siblings = ryvex_ir::Siblings::Never);
    }
    if options.wrapv {
        for d in c.module.functions.iter_mut().flat_map(|f| f.insts.iter_mut()) {
            if let ryvex_ir::Inst::Bin(_, _, _, wrap) = &mut d.inst {
                *wrap = ryvex_ir::Wrap::NONE;
            }
        }
    }
    if ryvex_codegen::stack_protector::guard(target).is_some() {
        let holds = |name: &str| match c.frames.binary_search_by(|(f, _)| f.as_str().cmp(name)) {
            Ok(i) => c.frames[i].1,
            Err(_) => Holds::Nothing,
        };
        ryvex_codegen::stack_protector::request(&mut c.module, options.stack_protector, holds);
    }
    // The roundings, `fabs` and `copysign` in place, as clang does.
    if options.builtins {
        rounding::expand(&mut c.module);
    }
    // `-ffp-contract=fast`: the products and the sums of other statements
    // too, once optimized, as LLVM fuses them (before the optimizer, within
    // their expressions, in a function the inliner could bring code a
    // pragma keeps apart).
    let fast = options.opt != Level::O0 || contract::at_o0(options.arch);
    let contract_where = |c: &mut Compiled, optimized: bool| {
        let aggressive = contract::aggressive(options.arch);
        for f in &mut c.module.functions {
            if let Ok(i) = c.fast_contract.binary_search_by(|(n, _)| n.as_str().cmp(&f.name))
                && c.fast_contract[i].1 == optimized
                && !f.strict_float
            {
                contract::contract(f, aggressive);
            }
        }
    };
    if fast {
        contract_where(c, false);
    }
    let layout = options.data_layout();
    ryvex_opt::optimize_for(&mut c.module, options.opt, layout);
    if fast {
        contract_where(c, true);
    }
    // The sizes of the objects `_FORTIFY_SOURCE` checks, and the checks
    // that cannot fail left out, as LLVM does once it has optimized.
    fortify::resolve(&mut c.module, &mut c.variadic, options.opt, layout, options.builtins);
    // The square roots in place from -O1 on, as clang does.
    if sqrt::in_place(options.arch) && options.opt != Level::O0 && options.builtins {
        let level = options.opt;
        sqrt::expand(&mut c.module, options.math_errno(), |f| ryvex_opt::optimize_function_for(f, level, layout));
    }
    ryvex_codegen::stack_protector::protect_module_with(&mut c.module, target, options.stack_guard.as_ref());
    memory_calls(&mut c.module, options.regparm);
    if c.refused.is_empty() {
        return Ok(());
    }
    let left: Vec<Diagnostic> =
        fortify::left(&mut c.module, options.opt).into_iter().filter_map(|n| c.refused.get(n).cloned()).collect();
    if left.is_empty() { Ok(()) } else { Err(Diagnostics(left)) }
}

/// With `-mregparm=`, the calls of the memory functions that no source
/// writes (the copy of a structure, a loop made one) are of that convention
/// as those of the program are, which defines them: as GCC.
fn memory_calls(module: &mut ryvex_ir::Module, regparm: u8) {
    use ryvex_ir::{Callee, Conv, Inst};
    if regparm == 0 {
        return;
    }
    for d in module.functions.iter_mut().flat_map(|f| f.insts.iter_mut()) {
        if let Inst::Call(name, args, sret) = &mut d.inst
            && matches!(&name[..], "memcpy" | "memmove" | "memset" | "memcmp")
        {
            let (name, args) = (std::mem::take(name), std::mem::take(args));
            d.inst = Inst::CallAs(Conv::Regparm(regparm), Callee::Symbol(name), args, *sret);
        }
    }
}

fn compile_source(name: &str, path: Option<PathBuf>, source: &str, options: &Options) -> Result<Compiled, Diagnostics> {
    let mut c = lower(preprocess_source(name, path, source, options)?)?;
    optimize_unit(&mut c, options)?;
    Ok(c)
}

/// Preprocesses C source and gives the text of its tokens, one line of
/// output per line of source where possible (as `cc -E` does, roughly).
pub fn preprocess_str(name: &str, source: &str, options: &Options) -> Result<String, Diagnostics> {
    let mut pp = pp::Preprocessor::new(options);
    let tokens = match pp.run(name, None, Rc::from(source), options) {
        Ok(t) => t,
        Err(e) => return Err(Diagnostics::single(e.render(&pp.map))),
    };
    let mut out = String::new();
    let mut last: Option<diag::Loc> = None;
    for t in &tokens {
        match last {
            Some(l) if l.file == t.loc.file && l.line == t.loc.line => out.push(' '),
            Some(_) => out.push('\n'),
            None => {}
        }
        out.push_str(&t.text);
        last = Some(t.loc);
    }
    out.push('\n');
    Ok(out)
}

/// The symbols a module uses without defining them: what a C library or
/// other objects must give at link time.
pub fn external_symbols(m: &ryvex_ir::Module) -> Vec<String> {
    let mut out = vec![];
    let mut add = |name: &str| {
        if !m.defines(name) && !out.iter().any(|x: &String| x == name) {
            out.push(name.to_string());
        }
    };
    for f in &m.functions {
        for b in &f.blocks {
            for &v in &b.insts {
                match f.inst(v) {
                    ryvex_ir::Inst::Call(name, ..)
                    | ryvex_ir::Inst::Addr(name)
                    | ryvex_ir::Inst::CallAs(_, ryvex_ir::Callee::Symbol(name), ..) => add(name),
                    // Called where the target has no fused instruction.
                    ryvex_ir::Inst::Fma(ryvex_ir::FmaOp::Fused, ..) => {
                        let t = f.value_type(v);
                        add(if t.lane().map_or(t, ryvex_ir::Lane::ty) == ryvex_ir::Type::F32 { "fmaf" } else { "fma" })
                    }
                    _ => {}
                }
            }
        }
    }
    for d in &m.data {
        for r in &d.relocs {
            add(&r.symbol);
        }
    }
    out.sort();
    out
}

/// Whether a module can be linked by RYVEX alone into a static executable:
/// every symbol it uses is defined in it or by the runtime of RYVEX
/// (`memcpy`, `memmove`, `memset`, `memcmp`) or by its backend (the calls
/// through an image of the registers, [`ryvex_codegen::aapcs64`] and
/// [`ryvex_codegen::sysv`], `__builtin_setjmp` and `__builtin_longjmp`, and
/// the atomic operations of [`ryvex_codegen::threads`]) or by its linker (the bounds of the sections
/// of the module, `__start_NAME` and `__stop_NAME`). Its constructors and destructors, if it has
/// some, are those of Linux: the startup code of the executable runs them
/// ([`ryvex_codegen::runtime::add_startup`]); those of macOS and Windows
/// are run by their C library.
pub fn is_freestanding(m: &ryvex_ir::Module) -> bool {
    let rt = ryvex_codegen::runtime::module();
    let calls = [ryvex_codegen::aapcs64::CALL, ryvex_codegen::sysv::CALL, ryvex_codegen::sysv::CALL_YMM];
    let backend = [&calls[..], &[ryvex_ir::SETJMP, ryvex_ir::LONGJMP]].concat();
    let atomic = ryvex_codegen::threads::is_atomic;
    let bound = |s: &str| ryvex_codegen::elf::is_bound_of_section(m, s);
    let given = |s: &String| rt.function(s).is_some() || backend.contains(&s.as_str()) || atomic(s) || bound(s);
    external_symbols(m).iter().all(given)
        && !m.data.iter().any(|d| {
            d.section.as_deref().is_some_and(|s| {
                s == ryvex_codegen::macho::MOD_INIT_FUNC || ryvex_codegen::coff::is_structor_section(s)
            })
        })
}
