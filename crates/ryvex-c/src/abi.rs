//! The C calling conventions of the targets, on top of the calling
//! convention of the IR.
//!
//! The IR passes scalars only: each backend puts integers and floats in the
//! registers of the target's C convention, in order, then on the stack, 8
//! bytes each, and returns up to two values (the call's own and one extra
//! result) in the result registers, four floats on AArch64. A C signature
//! maps onto it as follows:
//!
//! - integers narrower than `int` travel as `i32`, extended as their type
//!   says (what the SysV x86-64 convention expects of a caller);
//! - a structure or union of at most 16 bytes travels in pieces of at most
//!   8 bytes, each an `i64` or a float, as the target classifies it: SysV
//!   eightbytes on x86-64, homogeneous float aggregates and the rest on
//!   AArch64 (a homogeneous aggregate of 3 or 4 floats in as many);
//! - a larger structure goes by address of a copy, as AArch64 wants, and is
//!   returned through a hidden pointer given as the first argument, marked
//!   `sret` in the IR: AArch64 passes it in x8, the others as the first
//!   argument.
//!
//! Where the IR cannot say what the C convention wants, the mapping is still
//! consistent between functions compiled by RYVEX, and [`Sig::c_abi`] says
//! why it does not match the C convention: the compiler then refuses calls
//! to functions of other modules with that signature.
//!
//! On x86-64 an argument the C convention passes whole on the stack is
//! there as in a call of clang: a structure of the class MEMORY (larger
//! than 16 bytes, or packed with a member out of its alignment), and one of
//! two pieces that finds a register for only one of them. It travels as
//! the `i64` values of its bytes ([`Class::Stack`]), after the values that
//! take the registers left, and the later arguments still take those
//! registers: the values are put in another order ([`Sig::order`]) with
//! values the callee ignores filling the integer registers no argument
//! takes ([`Sig::pads`]), as for an `__int128` (below). What is left out
//! there is such a structure aligned to more than 8 bytes. A structure of
//! the class MEMORY is returned through a hidden pointer, as the
//! convention has it.
//!
//! On AArch64 (Linux, and Windows but for functions with variable
//! arguments) the mapping is the C convention: a packed structure of at
//! most 16 bytes travels in integer registers as any other of its size, as
//! an argument and as a result; a homogeneous aggregate of 3 or 4 floats is
//! returned in v0 to v3; and a structure the registers left do not hold
//! goes whole to the stack, values that the callee ignores filling those
//! registers ([`Sig::pads`]) so that no later argument takes one. One of
//! floats goes there as the doublewords of its bytes, `f64` values that
//! only the stack has left to take: a `float` value would take 8 bytes
//! there, where the structure has its members 4 bytes apart. On every
//! AArch64 system, a union of floats of one type is a homogeneous aggregate
//! of the floats of its largest member, as clang has it.
//!
//! Functions with variable arguments defined in C are given a signature that
//! receives every argument register, so that `va_start` can save them, and
//! read the arguments on the stack, as many as they were given, from their
//! address ([`ryvex_ir::Inst::StackArgs`]): they follow the C convention for
//! their callers, whoever they are, and so do their calls, which give every
//! register and as many words of the stack as the arguments take. [`Slots`] follows each argument to its
//! registers or to the stack as the convention does: a structure that does
//! not find all the registers it needs goes whole to the stack, as do those
//! of the class MEMORY of x86-64 ([`whole_on_the_stack`]).
//! `va_arg` reads a structure where the convention has it: on x86-64 in the
//! save area when every eightbyte had a register, else on the stack; on
//! AArch64 in the save area of its kind of registers or on the stack, and
//! through its address when it has more than 16 bytes and is not a
//! homogeneous float aggregate. The structures the mapping does not pass as
//! the C convention does are refused there ([`va_arg_refused`]): on x86-64
//! those aligned to more than 16 bytes; on AArch64 those whose members
//! align them to more than 8 bytes, but those of 16 bytes that are in an
//! even pair of registers ([`even_pair`]).
//!
//! `va_arg` reads a vector of GCC where clang's caller puts it
//! ([`va_arg_vector_refused`] says where it does not): on x86-64 one of 16
//! bytes in the save area of the registers of SSE, which a function with
//! variable arguments receives whole ([`fpr_halves`]), else on the stack
//! at a multiple of 16 bytes, a smaller one as a structure of its size; on
//! AArch64 Linux one of 16 bytes in the save area of the vector registers
//! or on the stack at a multiple of 16, one of 8 bytes there too, one of 4
//! in the save area of the integer registers, a larger one through its
//! address; elsewhere in the words of the arguments as a call passes it
//! ([`vector`]): through its address on Windows on x86-64 and s390x, in an
//! even pair of words on RISC-V 64 and LoongArch for 16 bytes.
//!
//! A structure, a union or an array with vectors among its members is
//! passed and returned as clang does on the 64-bit targets
//! ([`vector_aggregate`]): the classes of its eightbytes merged on x86-64
//! (a vector of 8 bytes of the class SSE, one of 16 bytes alone whole in a
//! register of SSE, one of 32 bytes alone in a ymm register in a build for
//! AVX), 1 to 4 vectors of one size a homogeneous aggregate in vector
//! registers on AArch64, the integers of its words elsewhere. On i686,
//! RISC-V 32 and ARMv7, where some go to registers of SSE or floats, and
//! where a vector of 16 bytes or more would go to a vector register
//! (PowerPC64), RYVEX has its own convention for it, by the address of a
//! copy, which it refuses with a function of another module.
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
//! An `__int128` result is in xmm0, as clang and GCC return it: two `f64`
//! that hold its two doublewords, which the backend puts in the two halves
//! of xmm0 (an argument goes by the address of a copy, as any value of 16
//! bytes). Every signature maps onto the convention.
//!
//! # Windows on ARM64
//!
//! AAPCS64 as on Linux, the address of a result in memory in x8. All but
//! the functions with variable arguments. Those receive every argument, the
//! named ones too, in x0 to x7 then in 8-byte words of the stack, and no
//! float register: the mapping gives such a signature integers only, a
//! float as the bits it is (a `float` in the low half of its value), a
//! structure of at most 16 bytes as one or two `i64` that hold its bytes,
//! a homogeneous float aggregate too, and a larger one by the address of a
//! copy. A structure may then have its first half in x7 and the other on
//! the stack, as the convention allows there. The backend places integers
//! that way whatever the callee: it needs to be told nothing, and a call
//! through a pointer is placed as a call by name. `va_list` is a pointer
//! that walks 8-byte words; the named parameters of a function with
//! variable arguments are followed by the words of x0 to x7 they leave,
//! which it saves right below its arguments on the stack
//! ([`variadic_words`]).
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
//!
//! # Linux on RISC-V, LoongArch64, PowerPC64, MIPS64, s390x, SPARC64, i686 and ARMv7
//!
//! The mapping is the C convention itself, checked against clang in both
//! directions under qemu (`tests/cross.rs`). What is left out is named by
//! [`Sig::c_abi`]: an aggregate aligned to more than 8 bytes passed by
//! value, on RISC-V and LoongArch a structure of a float and a bit-field,
//! and on SPARC64 a structure with a float and an integer in one doubleword
//! and an empty structure passed by value.
//! `long double` is the binary128 of IEEE 754 on RISC-V 64, LoongArch64,
//! MIPS64, SPARC64, s390x and RISC-V 32, and the 80-bit type of x87 on
//! x86-64 and i686, as in C there (see `long double` below); on PowerPC64
//! the `double` of the machine, which the C library of little-endian
//! PowerPC64 offers as an option (`-mlong-double-64`) and musl has on
//! big-endian PowerPC64.
//!
//! **RISC-V and LoongArch64 (LP64D).** Integers in a0 to a7, floats in fa0 to fa7, then
//! in the integer registers left, then on the stack. A structure of at most
//! 16 bytes travels in one or two integer registers (the second half on the
//! stack when one register is left), or, when it is one float, two floats,
//! or a float and an integer, in the registers of their kinds if there are
//! enough of both, packed or not; a union is never taken apart. A structure
//! of one `_Complex` integer alone is two integers in two registers, as clang
//! has it (the `_Complex` integer itself is the bytes of a structure of two).
//! A larger one goes by the address of a copy. Variable arguments are integers,
//! floats included; `va_list` is a pointer.
//!
//! **i686 (System V i386).** Every argument is on the stack, in order, in
//! words of 4 bytes: `long long` and `double` take two, with no hole
//! before them, and a structure or union its bytes rounded up to a word.
//! Integers are returned in eax (and edx), floats in st0. Every aggregate
//! is returned through a hidden pointer, the first argument, which the
//! function takes off the stack itself (`ret 4`, the `sret` flag of the
//! IR), an empty one too; an empty argument takes no room. Variable
//! arguments are passed as named ones are; `va_list` is a pointer that
//! walks the words of the stack. A function with variable arguments
//! reads as many of them as its caller gives.
//!
//! **RISC-V 32 (ILP32D).** Integers in a0 to a7, floats in fa0 to fa7, then
//! in the integer registers left (a `double` in two), then the stack, in
//! words of 4 bytes. A `long long` or a `double` in integer registers takes
//! two of them, its low half in a7 and its high half on the stack when only
//! a7 is left. An aggregate of at most 8 bytes travels in one or two
//! integer registers (one pair for one aligned to 8 bytes), or, when it is
//! one float, two floats, or a float and an integer of at most 4 bytes, in
//! the registers of their kinds if there are enough of both; a larger one
//! goes by the address of a copy and is returned through a hidden pointer
//! in a0. Variable arguments are integers, floats as their bits; one of 8
//! bytes aligned to 8 takes an even pair of registers, or 8 bytes of the
//! stack at a multiple of 8. `va_list` is a pointer: a function with
//! variable arguments saves the integer registers its named parameters
//! leave below its arguments on the stack, and reads them all. What is left out is that of RISC-V 64:
//! an aggregate aligned to more than 8 bytes passed by value, a structure
//! of a float and a bit-field.
//!
//! **ARMv7 (AAPCS-VFP, the hard-float EABI).** Integers in r0 to r3, a
//! `long long` in an even pair, then the stack, in words of 4 bytes, 8 bytes
//! at a multiple of 8 for a `long long` or a `double`. A `float` takes the
//! lowest free of s0 to s15, filling the hole a `double` leaves, a `double`
//! the lowest free of d0 to d7 (s0 and s1 are d0); a homogeneous aggregate
//! of up to four floats or doubles takes as many consecutive registers. A
//! float that finds none goes to the stack, and no later float takes a
//! register. Any other aggregate is passed by value in words, from an even
//! register when it is aligned to 8, in the core registers left and then on
//! the stack when nothing is there yet ([`signature_aapcs`]). The backend
//! places scalars that way in their order: the values are given in another
//! order ([`Sig::order`]), with values the callee ignores in the holes
//! ([`Sig::pads`]). The result is in r0 (r0 and r1), s0 or d0, a
//! homogeneous aggregate in s0 to s3 or d0 to d3, another aggregate of at
//! most 4 bytes in r0, a larger one in memory through the address in r0. A
//! function with variable arguments follows the base standard, its named
//! arguments and its result too: no float register, floats as their bits.
//! `va_list` is a pointer: such a function saves the core registers its
//! named parameters leave below its arguments on the stack, and reads them
//! all. `char` is unsigned.
//! What is left out is an aggregate aligned to more than 8 bytes passed by
//! value.
//!
//! On i686 `long double` is the 80-bit type of x87 in 12 bytes, aligned to
//! 4, as in C there: on the stack, returned in st0 (see `long double`
//! below); on ARMv7 the `double` of the machine, as in C there. On RISC-V
//! 32 it is the binary128
//! of IEEE 754, as in C there: by the address of a copy, as any value of
//! more than 8 bytes, and returned through the address the caller gives
//! (see `long double` below). The
//! checks of `tests/cross.rs` run these conventions between ryvex-c and
//! clang in both directions, natively on an x86-64 host for i686 and under
//! qemu for RISC-V 32 and ARMv7.
//!
//! **PowerPC64 (ELFv2, both byte orders).** Each argument has its doublewords
//! in the list of parameters, the first eight in r3 to r10; a float also
//! takes the next of f1 to f13 and leaves its doubleword unused. The
//! backend gives the value at index *i* of the IR the doubleword *i*, and
//! the floats the float registers in order: the values of a signature are
//! put in that order ([`Sig::order`]), the floats at the indices no
//! doubleword value takes. A homogeneous aggregate of up to eight floats or
//! doubles travels in float registers member by member; the members that
//! find none are in the doublewords of the aggregate. Every other aggregate
//! is passed by value, a doubleword after the other, whatever its size, and
//! returned in r3 and r4 up to 16 bytes, in memory above. The floats among
//! variable arguments, and those of a call without a prototype, go both in
//! their doubleword and in a float register. Integers are extended to 64
//! bits by the caller. `va_list` is a pointer. In big-endian, as the
//! convention is on musl, an aggregate of fewer than 8 bytes that is not in
//! float registers is the integer its bytes make, at the low end of its
//! doubleword ([`Class::Right`]), as an argument, a variable one and a
//! result; so is a `float` alone in a structure that finds no float
//! register, as a `float` is. The doublewords of larger aggregates are
//! their bytes in order.
//!
//! **MIPS64 (n64, both byte orders).** Eight positions, each `$4` to `$11`
//! or `$f12` to `$f19` by the type of the value, then the stack. An
//! aggregate is passed by value, a doubleword after the other; a doubleword
//! that is a `double` member of the structure itself goes in the float
//! register of its position when the parameter is named. A structure of at
//! most 16 bytes is returned in `$2` and `$3`, or in `$f0` and `$f2` when it
//! has one or two members, all floats; a larger one in memory. Variable
//! arguments are integers; `va_list` is a pointer. In big-endian the
//! doublewords of an aggregate are its bytes in order, so a small structure
//! is in the high bytes of its register. In little-endian the last four
//! bytes of a structure of 4, 12, 20... bytes are an `int`, extended to its
//! register as any `int`.
//!
//! **s390x.** Five integer registers (r2 to r6), four float registers (f0,
//! f2, f4, f6), then 8-byte slots of the stack, the value at their end.
//! Integers are extended to 64 bits by the caller. A structure of 1, 2, 4 or
//! 8 bytes is passed as the integer its bytes make; one whose only member is
//! a `float` or a `double`, through structures of one member, as that
//! float; every other by the address of a copy. Every aggregate is returned
//! in memory. `va_list` is the structure of four fields of the system: a
//! function with variable arguments saves r2 to r6 and the four float
//! registers where `va_arg` finds them.
//!
//! **SPARC64 (V9).** Each argument has positions, doublewords of the
//! parameters: the first six in `%o0` to `%o5` for an integer, the first
//! sixteen in the float register of the position for a float (`%d0`,
//! `%d2`... for a double, `%f1`, `%f3`... for a single), as the backend puts
//! the value at index *i* of the IR. Integers are extended to 64 bits by
//! the caller. An aggregate of up to 16 bytes is passed by value, a
//! doubleword after the other, and returned so up to 32 bytes (from `%o0`
//! and `%d0`); larger ones go by the address of a copy and are returned in
//! memory. A doubleword holds integers in an integer register, or floats
//! only in the float register of its position, its bytes as they are in
//! memory (a `double` of the IR): a `float` at its start is in the even
//! single register, one at its end in the odd one. As clang does, the
//! members of arrays are integers, and a union is the member clang keeps
//! for it. Variable arguments, floats and structures included, are in the
//! integer registers and the stack; `va_list` is a pointer. (clang leaves
//! the `float` members of a structure among variable arguments in float
//! registers, where `va_arg` does not look; GCC does as RYVEX.)
//!
//! # `__int128`
//!
//! The targets of 64 bits have it (those of 32 bits refuse the type). The
//! IR has no integer of 128 bits: an `__int128` is two `i64`, its low and
//! its high doublewords, in the order of its bytes in memory, as an
//! argument and as a result ([`Class::Pieces`]); a result comes in two
//! registers (rax and rdx, x0 and x1, a0 and a1...) but on s390x (in
//! memory) and Windows on x86-64 (in xmm0, two `f64` of its bits).
//! Where the two travel:
//!
//! - x86-64 System V: two registers, or the whole value on the stack at a
//!   multiple of 16 bytes when fewer than two are left; the registers left
//!   still take the later arguments (the values are reordered,
//!   [`Sig::order`], with [`Sig::pads`] in the holes);
//! - AArch64 Linux and Windows: an even pair of x0 to x7, else the stack
//!   at a multiple of 16 bytes, and no later argument takes a register;
//!   macOS: any pair, the stack at a multiple of 16 bytes, variable
//!   arguments too;
//! - RISC-V 64 and LoongArch64: the next two places, the low half in a7 and
//!   the high one on the stack when one register is left, both on the
//!   stack at a multiple of 16 bytes; a variable one from an even register;
//! - PowerPC64 and MIPS64: the next two doublewords, with no alignment;
//! - SPARC64: an even pair of places (as GCC and clang 20; clang 18 takes
//!   the next ones), as an aggregate aligned to 16 bytes ([`signature`]);
//! - s390x: by the address of a copy, returned in memory; aligned to 8
//!   bytes there, as clang lays it out;
//! - Windows on x86-64: by the address of a copy, returned in xmm0 (as two
//!   `f64` of its bits, the low doubleword first); on ARM64, a variable one
//!   from an even word ([`va_even`], where clang's caller puts it).
//!
//! A `_BitInt` of more than 64 bits (up to 128) is two `i64` too, and
//! travels as an `__int128` ([`as_int128`]) but on x86-64: System V has it
//! as a structure of two `long` (on the stack at a multiple of 8 bytes),
//! Windows returns it in memory. The bits above its own are unspecified in
//! those registers: the front-end extends them again.
//!
//! # `long double`
//!
//! On RISC-V 64, LoongArch64, MIPS64, SPARC64, AArch64 Linux, RISC-V 32 and
//! s390x ([`Conv::quad_long_double`]) it is the binary128 of IEEE 754, 16
//! bytes aligned to 16 (to 8 on s390x), and travels as the two doublewords
//! of its bytes, in the order of memory, as an `__int128` does
//! ([`Class::Pieces`]), or by address:
//!
//! - RISC-V 64 and LoongArch64: two `i64`, in the places of an `__int128`
//!   (the next two registers, the low half in a7 and the high one on the
//!   stack when one is left; a variable one from an even register); its
//!   result in a0 and a1;
//! - MIPS64 (n64) and SPARC64: a named one two `f64`, in the float
//!   registers of an even place and the next ([`Sig::pads`] fill an odd
//!   one): $f12+n and $f13+n on MIPS64, the quad register of %d(2n) and
//!   %d(2n+2) on SPARC64; its result in $f0 and $f2, %d0 and %d2. A variable one is two `i64` from an even place, as GCC has it
//!   ([`va_even`]).
//! - AArch64 Linux (AAPCS64): two `f64` that the IR marks as the halves of
//!   one value ([`quads`], `Function::quads` and `Function::quad_ret` of
//!   the IR): the backend receives it whole in the next of q0 to q7, else
//!   on the stack at a multiple of 16 bytes, and returns it in q0. A
//!   homogeneous aggregate of one to four of them ([`quad_members`]) takes
//!   as many vector registers, or goes whole on the stack once they are
//!   not enough, as the variable arguments do on Linux; `va_arg` reads them
//!   in the save area of the vector registers (`__vr_top`, `__vr_offs`),
//!   16 bytes each. A larger structure with one is passed by the address
//!   of a copy, and returned through x8. A call that passes or returns one
//!   goes through `__ryvex_aapcs64_call` of the backend, which loads the
//!   registers of the convention from an image of them the caller writes
//!   ([`ryvex_codegen::aapcs64`]), as the IR has no 128-bit value.
//! - RISC-V 32 (ILP32D): by the address of a copy, as every value of more
//!   than 8 bytes, a variable one too; its result through the address the
//!   caller gives (sret).
//! - s390x: by the address of a copy, as an `__int128`, a variable one too
//!   (`va_arg` reads the address in its slot); its result through the
//!   address the caller gives in %r2 (sret). A structure that holds one
//!   too, as every structure of more than 8 bytes.
//!
//! The functions of the compiler's library that compute with it (libgcc's
//! `__addtf3` and the others, the `_Qp_` functions of the C library of
//! SPARC64, which take the addresses of their operands, as libgcc's do on
//! RISC-V 32) take and give it so too. libgcc has none on s390x, where the
//! processor computes with the type: its arithmetic, comparisons and
//! conversions call functions of the backend that use those instructions
//! ([`ryvex_codegen::s390x_quad`]), by address as on RISC-V 32; those with
//! `__int128` call libgcc (`__fixtfti`, `__floattitf`...), as clang does.
//! On RISC-V 64, LoongArch64, MIPS64
//! and SPARC64 a structure that holds one is passed by the address of a
//! copy, its place in the registers of each convention not being written;
//! the C convention does otherwise, and [`Sig::c_abi`] says so. AArch64,
//! RISC-V 32 and s390x place them as C does: on AArch64 a structure of 16 bytes
//! that holds one with something else (a union of one and a `long`) is in
//! an even pair of integer registers, or at a multiple of 16 bytes of the
//! stack, as an `__int128` ([`even_pair`]), a named argument, a variable
//! one and a result in x0 and x1.
//!
//! On x86-64 and i686 Linux ([`x87_long_double`]) it is the 80-bit extended
//! type of x87, 16 bytes aligned to 16 on x86-64 and 12 aligned to 4 on
//! i686, two values in the IR as well: an `i64` of the significand (with
//! its integer bit) and one of the sign and the exponent (an `i32` on
//! i686), the padding after them unread.
//!
//! - x86-64 (System V): of the classes X87 and X87UP, always in memory: on
//!   the stack at a multiple of 16 bytes, whatever registers are left
//!   (the signature fills them so); a variable one too, which `va_arg`
//!   reads from the overflow area. A structure that holds one is of the
//!   class MEMORY: on the stack at a multiple of 16 bytes, returned through
//!   the address the caller gives, but a structure of a lone one, which is
//!   returned as its member.
//! - i686: its 12 bytes on the stack, as any argument.
//! - The result is in st0 ([`Class::X87`]): the function of the IR returns
//!   nothing, loads the value just before it returns (a call of
//!   `__ryvex_x87_return`, with its address), and the caller stores it just
//!   after the call (`__ryvex_x87_result`); the backends add those
//!   functions, with those of its arithmetic ([`ryvex_codegen::x87`]).
//!
//! Windows has the 64-bit type, as do macOS on Apple Silicon and, in RYVEX,
//! macOS on x86-64 (see [`long_double_refused`]).

use crate::types::{IntKind, Type, Types};
use ryvex_codegen::{Abi, Arch, Os, Target};
use ryvex_ir::Type as T;
use std::cell::Cell;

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
    /// AAPCS64 as Windows changes it.
    WinArm64,
    /// LoongArch LP64D.
    La64,
    /// PowerPC64 ELFv2, in either byte order.
    Elfv2,
    /// PowerPC64 ELFv1, big-endian (glibc): as ELFv2 but that no aggregate
    /// goes in float registers and every aggregate is returned in memory.
    Elfv1,
    /// MIPS n64, in either byte order.
    N64,
    /// s390x.
    S390x,
    /// SPARC V9, 64 bits.
    V9,
    /// System V on i386 (i686 Linux).
    I386,
    /// RISC-V ILP32D (RISC-V 32 Linux).
    Ilp32d,
    /// The AAPCS with its VFP variant (ARMv7 Linux, hard float); on Android
    /// its base standard, soft float ([`crate::types::Types::soft_float`]).
    AapcsVfp,
}

impl Conv {
    /// The convention of a target; `None` when the front-end has none for it.
    pub fn of(target: Target) -> Option<Conv> {
        if target.is_android() && !ryvex_codegen::android::supported(target.arch) {
            return None;
        }
        // FreeBSD has the conventions of Linux on the architectures RYVEX
        // compiles for there.
        if target.is_freebsd() {
            let linux = ryvex_codegen::freebsd::supported(target.arch).then(|| Target::new(target.arch, Os::Linux));
            return linux.and_then(Conv::of);
        }
        match (target.arch, target.os) {
            (Arch::X86_64, Os::Linux | Os::Macos) => Some(Conv::SysV),
            (Arch::X86_64, Os::Windows) => Some(Conv::Win64),
            (Arch::Aarch64, Os::Linux) => Some(Conv::Aapcs64),
            (Arch::Aarch64, Os::Macos) => Some(Conv::Apple64),
            (Arch::Aarch64, Os::Windows) => Some(Conv::WinArm64),
            (Arch::Riscv64, Os::Linux) => Some(Conv::Lp64d),
            (Arch::Loongarch64, Os::Linux) => Some(Conv::La64),
            (Arch::Ppc64, Os::Linux) if target.abi == Abi::Elfv1 => Some(Conv::Elfv1),
            (Arch::Ppc64le | Arch::Ppc64, Os::Linux) => Some(Conv::Elfv2),
            (Arch::Mips64el | Arch::Mips64, Os::Linux) => Some(Conv::N64),
            (Arch::S390x, Os::Linux) => Some(Conv::S390x),
            (Arch::Sparc64, Os::Linux) => Some(Conv::V9),
            (Arch::I686, Os::Linux) => Some(Conv::I386),
            (Arch::Riscv32, Os::Linux) => Some(Conv::Ilp32d),
            (Arch::Armv7, Os::Linux) => Some(Conv::AapcsVfp),
            _ => None,
        }
    }

    /// The convention of a function whose type says `conv`, on a target
    /// whose own convention is `self`.
    pub fn of_function(self, conv: ryvex_ir::Conv) -> Conv {
        match conv {
            ryvex_ir::Conv::Win64 => Conv::Win64,
            ryvex_ir::Conv::SysV => Conv::SysV,
            ryvex_ir::Conv::C | ryvex_ir::Conv::Swift | ryvex_ir::Conv::Regparm(_) => self,
        }
    }

    /// Whether `va_list` is a pointer to the variable arguments in order:
    /// 8-byte words on Windows, macOS on Apple Silicon, RISC-V 64,
    /// LoongArch, PowerPC, MIPS and SPARC; 4-byte words on i686,
    /// RISC-V 32 and ARMv7 ([`Conv::words32`]).
    pub fn va_list_is_pointer(self) -> bool {
        matches!(
            self,
            Conv::Win64
                | Conv::WinArm64
                | Conv::Apple64
                | Conv::Lp64d
                | Conv::La64
                | Conv::Elfv2
                | Conv::Elfv1
                | Conv::N64
                | Conv::V9
                | Conv::I386
                | Conv::Ilp32d
                | Conv::AapcsVfp
        )
    }

    /// Whether the processor reads and writes an integer at an address that
    /// is not a multiple of its size in one access (x86-64, i686, AArch64,
    /// LoongArch64, PowerPC64, s390x) or two (MIPS64: `lwl`/`lwr`,
    /// `ldl`/`ldr`), as clang has it: the copies of bytes that are not
    /// aligned are made of its widest integers there
    /// ([`crate::codegen`]). SPARC64, RISC-V and 32-bit ARM (ARM before
    /// ARMv7 among them) split such an access in bytes
    /// (`ryvex_codegen::unaligned`), which a copy makes itself.
    pub fn takes_misaligned(self) -> bool {
        !matches!(self, Conv::V9 | Conv::Lp64d | Conv::Ilp32d | Conv::AapcsVfp)
    }

    /// Whether the variable arguments are in 4-byte words, with the
    /// pointers of 4 bytes: i686, RISC-V 32 and ARMv7.
    pub fn words32(self) -> bool {
        matches!(self, Conv::I386 | Conv::Ilp32d | Conv::AapcsVfp)
    }

    /// Whether a function with variable arguments takes all of them, the
    /// named ones too, and gives its result as the base standard of the
    /// AAPCS has it, without float registers (ARMv7): [`signature`] maps
    /// such a signature onto integers only.
    pub fn variadic_base(self) -> bool {
        self == Conv::AapcsVfp
    }

    /// Whether every argument of a function with variable arguments, the
    /// named ones too, travels as an integer (Windows on ARM64).
    pub fn variadic_all_integers(self) -> bool {
        self == Conv::WinArm64
    }

    /// Whether the address of a result in memory travels in x8, apart from
    /// the arguments (AArch64 but macOS, where the backend does the same
    /// with the `sret` flag).
    fn sret_apart(self) -> bool {
        matches!(self, Conv::Aapcs64 | Conv::WinArm64)
    }

    /// Whether the floats among the variable arguments of a call travel as
    /// integers, in the integer registers (RISC-V, LoongArch, MIPS, SPARC).
    pub fn variable_floats_as_integers(self) -> bool {
        matches!(self, Conv::Lp64d | Conv::La64 | Conv::N64 | Conv::V9 | Conv::Ilp32d)
    }

    /// Whether `long double` is the binary128 of IEEE 754 in RYVEX, as in
    /// the C convention of the target: RISC-V 64, LoongArch64, MIPS64,
    /// SPARC64, AArch64 Linux, RISC-V 32 and s390x (see the module).
    pub fn quad_long_double(self) -> bool {
        matches!(self, Conv::Lp64d | Conv::La64 | Conv::N64 | Conv::V9 | Conv::Aapcs64 | Conv::Ilp32d | Conv::S390x)
    }

    /// Whether the mapping of [`signature`] is the C convention itself for
    /// every signature the front-end accepts but those [`Sig::c_abi`]
    /// names: the Linux targets but x86-64 and AArch64.
    fn exact(self) -> bool {
        matches!(self, Conv::Lp64d | Conv::La64 | Conv::Elfv2 | Conv::Elfv1 | Conv::N64 | Conv::S390x | Conv::V9)
    }
}

/// Whether `long double` is the 80-bit extended type of x87 in RYVEX, as
/// in the C convention of the target: x86-64 and i686 Linux, but Android
/// (see the module), and x86-64 FreeBSD. macOS on x86-64 has it too in C,
/// where RYVEX keeps the 64-bit `double` (see [`long_double_refused`]).
pub fn x87_long_double(target: Target) -> bool {
    matches!((target.arch, target.os), (Arch::X86_64 | Arch::I686, Os::Linux) | (Arch::X86_64, Os::Freebsd(_)))
        && !target.is_android()
}

/// Whether `long double` is the binary128 of IEEE 754 on a target: where
/// its C convention has it ([`Conv::quad_long_double`]), and on x86-64
/// Android, whose System V convention passes it whole in a register of SSE
/// (its classes are SSE and SSEUP), as a vector of 16 bytes ([`sysv_quad`]).
pub fn binary128_long_double(target: Target) -> bool {
    Conv::of(target).is_some_and(Conv::quad_long_double) || target.arch == Arch::X86_64 && target.is_android()
}

/// Whether a target has `_Float128`: where `long double` is that format,
/// and on x86-64 Linux and FreeBSD, where it is `__float128` too
/// ([`has_float128_word`]).
pub fn has_float128(target: Target) -> bool {
    binary128_long_double(target) || has_float128_word(target)
}

/// Whether a target has `__float128`, as clang has it.
pub fn has_float128_word(target: Target) -> bool {
    matches!((target.arch, target.os), (Arch::X86_64, Os::Linux | Os::Freebsd(_)))
}

/// Why a `long double` does not cross a call as the C convention of a
/// target has it, where RYVEX has the 64-bit `double` for it and the C
/// compilers of the system another type. No target is left so: the two
/// agree on Windows, macOS on Apple Silicon, ARMv7 and big-endian PowerPC64
/// in ELFv2 (as musl has it); RYVEX has the type of C where it is binary128
/// (RISC-V, LoongArch64, MIPS64, SPARC64, AArch64 Linux, s390x) and the
/// 80-bit type of x87 (x86-64 and i686 Linux); PowerPC64 with glibc
/// (little-endian, and big-endian in ELFv1) has a C library that takes
/// the 64-bit type as an option it chooses when the compiler says so (its
/// headers then call the functions for `double`, as with GCC's
/// `-mlong-double-64`); macOS on x86-64 has the 80-bit type in C, but the
/// headers of RYVEX give its functions for `long double` over those for
/// `double`. A target whose C library has no such option would name
/// itself here: its calls of other modules that pass or return a `long
/// double` are then refused, and `va_arg` of one.
pub fn long_double_refused(target: Target) -> Option<&'static str> {
    let _ = target;
    None
}

/// Whether a type has a `long double` or a `_Float128` in it.
pub fn has_long_double(t: &Type, types: &Types) -> bool {
    match t {
        Type::Double(true) | Type::Float128 => true,
        Type::Array(e, _) => has_long_double(e, types),
        Type::Record(id) => types.record(*id).fields.iter().any(|f| has_long_double(&f.ty, types)),
        Type::Const(t) | Type::Volatile(t) | Type::Aligned(t, _) => has_long_double(t, types),
        _ => false,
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

/// How one C argument or result crosses a call.
#[derive(Clone, Debug, PartialEq)]
pub enum Class {
    /// Nothing (an empty structure, or `void`).
    Ignore,
    /// A scalar, in one value of the IR.
    Scalar(T),
    /// An aggregate in pieces: the type of each and its byte offset. ELFv2
    /// also passes so a float that goes to a doubleword of the parameters:
    /// the pieces are then those of its bytes.
    Pieces(Vec<(T, u32)>),
    /// An aggregate of 1, 2 or 4 bytes as the integer its bytes make,
    /// extended to an `i64` (s390x).
    Narrow(T),
    /// An aggregate of fewer than 8 bytes (their number) as the integer its
    /// bytes make, in the low bytes of an `i64` (PowerPC64 big-endian).
    Right(u32),
    /// An aggregate by the address of a copy.
    Indirect,
    /// x86-64: an aggregate whole on the stack, as this number of `i64`
    /// values that hold its bytes 8 by 8 (see [`signature`]).
    Stack(u32),
    /// A result in st0, the register of x87 (x86-64 and i686 Linux): a
    /// `long double` of x87, and on x86-64 a structure that is one (one
    /// member, an array or union of them). The IR has no such register:
    /// the function returns nothing there, and the value goes through
    /// memory and functions of the backend (see `long double` in the
    /// module).
    X87,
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
    /// The integer ones are positions on MIPS, and doublewords on PowerPC,
    /// where the floats leave theirs unused.
    pub regs_used: (usize, usize),
    /// ELFv2: the place in the argument list of the IR of each value, taken
    /// in the order of the parameters (the address of the result, then the
    /// values of each [`Class`]). A value in a doubleword of the parameters
    /// is at the index of that doubleword, which is how the backend finds
    /// its register; the floats, which the backend gives the float
    /// registers in order, take the indices left. ARMv7: those in core
    /// registers by register, then those in float registers, then those on
    /// the stack ([`signature_aapcs`]). Empty elsewhere: the values are in
    /// order.
    pub order: Vec<usize>,
    /// ELFv2: for each value in the order of the parameters, its doubleword;
    /// none for a value in a float register.
    pub doublewords: Vec<Option<usize>>,
    /// i686, RISC-V 32 and ARMv7: the bytes of the stack the named parameters
    /// take, the address of the result included, after which the variable
    /// arguments are. The same on RISC-V 64, LoongArch and macOS on Apple
    /// Silicon, for the place of an `__int128` among the variable
    /// arguments. 0 elsewhere.
    pub stack_bytes: u32,
}

impl Sig {
    /// Whether a parameter that is a structure has an integer of 32 bits
    /// among its pieces: what is above it in its register may be anything.
    pub fn words_in_pieces(&self) -> bool {
        let pieces = self.params.iter().filter_map(|c| if let Class::Pieces(p) = c { Some(p) } else { None });
        pieces.flatten().any(|p| p.0 == T::I32)
    }
}

/// The type in registers of a scalar C type, for a call.
pub fn scalar(t: &Type) -> T {
    match t {
        Type::Int(k, _, _) => match k {
            IntKind::Long | IntKind::LongLong | IntKind::Int128 => T::I64,
            // One of more than 64 bits: each of its two words.
            IntKind::BitInt(n) if *n > 32 => T::I64,
            _ => T::I32,
        },
        // One of 16 bits in the low half.
        Type::Half(_) | Type::Float => T::F32,
        Type::Double(_) => T::F64,
        _ => T::Ptr,
    }
}

/// The results of a function of i686 that returns a float of 16 bits.
pub const HALF_IN_XMM0: [(T, u32); 2] = [(T::I32, 0), (T::F32, 0)];

/// The type in registers of a float that is a member of an aggregate passed
/// by its members: that of the scalar, a float of 16 bits in the low half of
/// an `f32` (see [`half_at`]).
fn member_type(t: &Type) -> T {
    if t.is_half() { T::F32 } else { mem_type(t) }
}

/// Whether the scalar at `off` bytes in an aggregate is a float of 16 bits:
/// an `f32` that is a piece of the aggregate there ([`Class::Pieces`]) holds
/// it in its low half, since no convention has two in one `f32`.
pub fn half_at(t: &Type, off: u32, types: &Types) -> bool {
    let mut ls = vec![];
    let _ = scalars(t, 0, types, false, &mut ls);
    ls.iter().any(|(t, o)| *o == u64::from(off) && t.is_half())
}

/// The same for a target: PowerPC, s390x and SPARC want every integer
/// extended to 64 bits by who passes it, as its C type says, which an `i32`
/// of the IR does not promise for an `unsigned int`.
fn scalar_for(t: &Type, conv: Conv) -> T {
    match (conv, t) {
        (Conv::Elfv2 | Conv::Elfv1 | Conv::S390x | Conv::V9, Type::Int(..)) => T::I64,
        _ => scalar(t),
    }
}

/// The type in memory (and in values of the IR) of a scalar C type; that
/// of each of the two words of an `__int128`.
pub fn mem_type(t: &Type) -> T {
    match t {
        Type::Int(k, _, _) => match k {
            IntKind::Bool | IntKind::Char => T::I8,
            IntKind::Short => T::I16,
            IntKind::Int | IntKind::Long32 => T::I32,
            IntKind::Long | IntKind::LongLong | IntKind::Int128 => T::I64,
            IntKind::BitInt(n) => match n {
                ..=8 => T::I8,
                9..=16 => T::I16,
                17..=32 => T::I32,
                _ => T::I64,
            },
        },
        Type::Half(_) => T::I16,
        Type::Float => T::F32,
        Type::Double(_) => T::F64,
        Type::Atomic(t) => mem_type(t),
        _ => T::Ptr,
    }
}

/// The scalars of an aggregate, with their offsets, in order; `None` if a
/// member is not aligned as its type wants (a packed structure).
fn leaves(t: &Type, off: u64, types: &Types, out: &mut Vec<(Type, u64)>) -> Option<()> {
    scalars(t, off, types, true, out)
}

/// The same; with `aligned` false a member is taken wherever it is.
fn scalars(t: &Type, off: u64, types: &Types, aligned: bool, out: &mut Vec<(Type, u64)>) -> Option<()> {
    match t {
        Type::Record(id) => {
            let r = types.record(*id);
            for f in &r.fields {
                if f.bits.is_some() {
                    // Without a name, padding where clang's rule holds.
                    if f.name.is_none() && types.unnamed_bits_pad {
                        continue;
                    }
                    // Bit-fields are integers in their unit.
                    out.push((f.ty.clone(), off + f.offset));
                    continue;
                }
                if aligned && !(off + f.offset).is_multiple_of(types.align(&f.ty)) {
                    return None;
                }
                scalars(&f.ty, off + f.offset, types, aligned, out)?;
            }
            Some(())
        }
        Type::Array(e, n) => {
            let size = types.size(e);
            for i in 0..n.unwrap_or(0) {
                scalars(e, off + i * size, types, aligned, out)?;
            }
            Some(())
        }
        t => {
            out.push((t.clone(), off));
            Some(())
        }
    }
}

thread_local! {
    static NO_SSE: Cell<bool> = const { Cell::new(false) };
}

/// While it lives, the conventions of x86-64 and AArch64 have no vector
/// register for the arguments: no function of the unit may use one
/// (`-mno-sse`, `-mgeneral-regs-only`).
pub struct NoSse(bool);

pub fn no_sse(on: bool) -> NoSse {
    NoSse(NO_SSE.replace(on))
}

impl Drop for NoSse {
    fn drop(&mut self) {
        NO_SSE.set(self.0);
    }
}

/// Registers of each kind an argument list has, for each target. The four
/// of Windows are positions, each an integer or a float register.
fn arg_regs(conv: Conv) -> (usize, usize) {
    match conv {
        Conv::SysV if NO_SSE.get() => (6, 0),
        Conv::Aapcs64 if NO_SSE.get() => (8, 0),
        Conv::SysV => (6, 8),
        Conv::Win64 => (4, 4),
        Conv::Elfv2 | Conv::Elfv1 => (8, 13),
        Conv::S390x => (5, 4),
        Conv::V9 => (6, 16),
        Conv::I386 => (0, 0),
        _ => (8, 8),
    }
}

/// The members of a homogeneous float aggregate as ELFv2 defines it: the
/// scalars of the aggregate, through its structures, arrays and unions,
/// are all `float` or all `double`, 1 to 8 of them, and fill it. Gives
/// their type and their number.
fn homogeneous(t: &Type, types: &Types) -> Option<(T, u64)> {
    fn count(t: &Type, types: &Types, base: &mut Option<T>) -> Option<u64> {
        match t {
            Type::Record(id) => {
                let r = types.record(*id);
                let mut n = 0;
                for f in &r.fields {
                    if f.bits.is_some() {
                        return None;
                    }
                    let k = count(&f.ty, types, base)?;
                    n = if r.union { n.max(k) } else { n + k };
                }
                Some(n)
            }
            Type::Array(e, len) => Some(count(e, types, base)? * (*len)?),
            Type::Half(_) | Type::Float | Type::Double(_) => {
                let m = mem_type(t);
                if base.is_some_and(|b| b != m) {
                    return None;
                }
                *base = Some(m);
                Some(1)
            }
            _ => None,
        }
    }
    let mut base = None;
    let n = count(t, types, &mut base)?;
    let base = base?;
    ((1..=8).contains(&n) && types.size(t) == n * base.bytes() as u64).then_some((base, n))
}

/// The members of an aggregate that PowerPC64 passes in float registers:
/// those of a homogeneous aggregate in ELFv2; in ELFv1 the `float` or the
/// `double` alone in a structure, a union or an array of one, which goes
/// where that scalar would (GCC's type of such an aggregate is that of its
/// member, and clang does the same).
fn powerpc_floats(t: &Type, conv: Conv, types: &Types) -> Option<(T, u64)> {
    fn single(t: &Type, types: &Types) -> Option<T> {
        match t {
            Type::Record(id) => {
                let r = types.record(*id);
                if r.fields.len() != 1 || r.fields[0].bits.is_some() {
                    return None;
                }
                single(&r.fields[0].ty, types).filter(|f| types.size(t) == f.bytes() as u64)
            }
            Type::Array(e, Some(1)) => single(e, types),
            Type::Float | Type::Double(_) => Some(mem_type(t)),
            _ => None,
        }
    }
    match conv {
        Conv::Elfv2 => homogeneous(t, types),
        _ => single(t, types).filter(|_| t.is_record()).map(|base| (base, 1)),
    }
}

/// s390x: the type of the one `float` or `double` a structure holds and is,
/// through structures of one member.
fn single_float(t: &Type, types: &Types) -> Option<T> {
    match t {
        Type::Record(id) => {
            let r = types.record(*id);
            if r.union || r.fields.len() != 1 || r.fields[0].bits.is_some() {
                return None;
            }
            single_float(&r.fields[0].ty, types).filter(|f| types.size(t) == f.bytes() as u64)
        }
        Type::Float | Type::Double(_) => Some(mem_type(t)),
        _ => None,
    }
}

/// MIPS n64: the one or two members of a structure that has nothing but
/// floats for members, which is returned in float registers.
fn float_members(t: &Type, types: &Types) -> Option<Vec<(T, u32)>> {
    let Type::Record(id) = t else { return None };
    let r = types.record(*id);
    if r.union || r.fields.is_empty() || r.fields.len() > 2 {
        return None;
    }
    r.fields.iter().map(|f| (f.bits.is_none() && f.ty.is_float()).then(|| (mem_type(&f.ty), f.offset as u32))).collect()
}

/// MIPS n64: whether a doubleword of a structure is a `double` member of
/// its own, which travels in a float register when the parameter is named.
fn double_member(t: &Type, types: &Types, offset: u64) -> bool {
    let Type::Record(id) = t else { return false };
    let r = types.record(*id);
    !r.union && r.fields.iter().any(|f| f.bits.is_none() && f.ty == Type::Double(false) && f.offset == offset)
}

/// Whether a union is among the members of an aggregate, at any depth.
fn has_union(t: &Type, types: &Types) -> bool {
    match t {
        Type::Record(id) => {
            let r = types.record(*id);
            r.union || r.fields.iter().any(|f| has_union(&f.ty, types))
        }
        Type::Array(e, _) => has_union(e, types),
        _ => false,
    }
}

/// RISC-V and LoongArch: the integer pieces of a structure whose only
/// member, at any depth but through no union, is a `_Complex` integer. clang
/// looks for the floats of a structure and stops at the two parts of one,
/// whatever they are: they travel in two registers, if two are left.
fn lone_complex_integer(t: &Type, types: &Types) -> Option<Vec<(T, u32)>> {
    /// Adds the offsets of the `_Complex` integers; `None` for anything else.
    fn find(t: &Type, off: u64, types: &Types, out: &mut Vec<(Type, u64)>) -> Option<()> {
        match t.unqualified() {
            t if t.is_complex() => out.push((t.complex_part().filter(|p| !p.is_float())?.clone(), off)),
            Type::Record(id) => {
                let r = types.record(*id);
                for f in r.fields.iter().filter(|f| !matches!(f.bits, Some((_, 0)))) {
                    if r.union || f.bits.is_some() {
                        return None;
                    }
                    find(&f.ty, off + f.offset, types, out)?;
                }
            }
            Type::Array(e, n) => {
                for i in 0..n.unwrap_or(0).min(2) {
                    find(e, off + i * types.size(e), types, out)?;
                }
            }
            _ => return None,
        }
        Some(())
    }
    let mut found = vec![];
    if t.is_complex() {
        return None;
    }
    find(t, 0, types, &mut found)?;
    let [(part, off)] = &found[..] else { return None };
    let piece = mem_int(part, types);
    Some(vec![(piece, *off as u32), (piece, (*off + types.size(part)) as u32)])
}

/// Whether a bit-field is among the members of an aggregate, at any depth.
fn has_bit_field(t: &Type, types: &Types) -> bool {
    match t {
        Type::Record(id) => types.record(*id).fields.iter().any(|f| f.bits.is_some() || has_bit_field(&f.ty, types)),
        Type::Array(e, _) => has_bit_field(e, types),
        _ => false,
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

/// AArch64: the members of a homogeneous floating-point aggregate, 1 to 4
/// of one float type, with their offsets. `ls` are the leaves of the
/// aggregate, `packed` whether a member is out of its alignment (which
/// makes none). With a union, the members of each are counted once, as
/// clang does: a union of floats of one type is as many floats as its
/// largest member has.
fn hfa_a64(t: &Type, types: &Types, ls: &[(Type, u64)], packed: bool) -> Option<Vec<(T, u32)>> {
    if has_union(t, types) {
        let (base, n) = homogeneous(t, types).filter(|h| h.1 <= 4)?;
        // One of integers has no such base: this is of floats of 16 bits.
        let register = if base == T::I16 { T::F32 } else { base };
        return Some((0..n as u32).map(|i| (register, i * base.bytes())).collect());
    }
    (!packed && is_hfa(ls)).then(|| ls.iter().map(|(t, o)| (member_type(t), *o as u32)).collect())
}

/// Whether a structure read with `va_arg` is found through the address its
/// word holds, on the targets whose `va_list` is a pointer.
pub fn va_arg_indirect(t: &Type, conv: Conv, types: &Types) -> bool {
    matches!(classify(t, conv, types, Pass::Variable).0, Class::Indirect)
}

/// Whether the type of a list of variable arguments is that of the
/// convention of Windows, `char *`, where a `va_list` is a structure.
pub fn is_ms_list(t: &Type) -> bool {
    matches!(t.unqualified(), Type::Ptr(p) if matches!(p.unqualified(), Type::Int(IntKind::Char, ..)))
}

/// Why `va_arg` does not read a value of this type, if it does not: the
/// structures aligned to more than 16 bytes on x86-64, and on AArch64 those
/// whose members align them to more than 8 bytes but those in an even pair
/// of registers ([`even_pair`]), which the convention places otherwise
/// than the mapping, a `long double` where C has another type for it than
/// RYVEX ([`long_double_refused`]), and the vectors of [`va_arg_vector_refused`].
pub fn va_arg_refused(t: &Type, conv: Conv, types: &Types) -> Option<&'static str> {
    if let Some(why) = types.long_double_refused
        && has_long_double(t, types)
    {
        return Some(why);
    }
    if t.is_vector() {
        return va_arg_vector_refused(t, conv, types);
    }
    match conv {
        // AArch64: a homogeneous aggregate of `long double` is in the save
        // area of the vector registers or on the stack, as the others; a
        // larger structure is found through its address.
        Conv::Aapcs64
            if quad_members(t, conv, types) > 0
                || matches!(classify(t, conv, types, Pass::Variable).0, Class::Indirect) =>
        {
            None
        }
        // x86-64: one aligned to 16 bytes is in the save area when it has
        // every register it wants, else at a multiple of 16 bytes of the
        // stack.
        Conv::SysV if t.is_record() && types.align(t) > 16 => Some("a structure aligned to more than 16 bytes"),
        // AArch64: one aligned to 16 bytes by its members is in an even
        // pair of registers ([`even_pair`]); by an attribute of its own,
        // where any other is.
        Conv::Aapcs64 if t.is_record() && natural_align(t, types) > 8 && !even_pair(t, conv, types) => {
            Some("a structure aligned to more than 8 bytes")
        }
        _ => None,
    }
}

/// Why `va_arg` does not read a vector of this type, if it does not: where
/// a call does not pass it ([`vector_refused`]: in the registers of SSE,
/// NEON or the floats of i686, ARMv7 and SPARC64, those of Altivec for one
/// of 16 bytes on PowerPC64, whole in a vector register on macOS and
/// Windows on ARM64, one of more than 16 bytes on x86-64, and one of one
/// `double` on x86-64 Linux), and where clang's `va_arg` does not read it
/// where clang's caller puts it, so that neither tells where it is: one of
/// more than 16 bytes on PowerPC64 and Windows on ARM64 (`va_arg` reads it
/// in place, the caller gives the address of a copy), one of 8 bytes or
/// fewer of several elements on Windows on x86-64 (`va_arg` reads it in
/// place, the caller gives an address, as for a larger one), one of more
/// than 4 bytes and at most 8 on Windows on ARM64 (the caller puts it in a
/// vector register, `va_arg` reads an integer register), and one of fewer
/// than 8 bytes on big-endian MIPS64 (each at its own end of the
/// doubleword). The others are read as clang reads them, where its caller
/// puts them ([`vector`]).
pub fn va_arg_vector_refused(t: &Type, conv: Conv, types: &Types) -> Option<&'static str> {
    let (_, n) = t.vector()?;
    if let Some(why) = vector_refused(t, conv, types, Pass::Variable) {
        return Some(why);
    }
    let size = types.size(t);
    match conv {
        Conv::Elfv2 | Conv::Elfv1 | Conv::WinArm64 if size > 16 => Some(
            "a vector of more than 16 bytes (clang's va_arg reads it in place, its caller passes the address of a copy)",
        ),
        Conv::Win64 if size <= 8 && n > 1 => Some(
            "a vector of 8 bytes or fewer of several elements on Windows (clang's va_arg reads it in place, its caller passes the address of a copy)",
        ),
        Conv::WinArm64 if size > 4 && size <= 8 => Some(
            "a vector of 8 bytes on Windows on ARM64 (clang's caller puts it in a vector register, its va_arg reads an integer register)",
        ),
        Conv::N64 if types.big_endian && size < 8 => Some(
            "a vector of fewer than 8 bytes on big-endian MIPS64 (clang's va_arg reads it at the other end of its doubleword than its caller puts it)",
        ),
        _ => None,
    }
}

/// AArch64 Linux: whether an aggregate travels in an even pair of integer
/// registers, or in 16 bytes of the stack at a multiple of 16, as an
/// `__int128` does: one of 16 bytes that is not a homogeneous aggregate of
/// floats, whose members align it to 16 bytes (an `__int128`, a `long
/// double` with something else, as in a union of one and a `long`, or a
/// member that asks for it), as AAPCS64 rounds the register up for a
/// composite aligned to 16. What the structure asks for itself is not
/// counted, as clang counts it: such a structure aligned to 16 bytes by an
/// attribute alone is in the next two registers. `va_arg` reads it so too.
/// Windows on ARM64 counts it, as clang does there: every such aggregate
/// aligned to 16 bytes, by its members or by an attribute (a union of a
/// vector of 16 bytes and floats too), but among variable arguments.
pub fn even_pair(t: &Type, conv: Conv, types: &Types) -> bool {
    let align = match conv {
        Conv::Aapcs64 => natural_align(t, types),
        Conv::WinArm64 => types.align(t),
        _ => return false,
    };
    t.is_record()
        && types.size(t) == 16
        && align == 16
        && matches!(classify_value(t, conv, types, Pass::Named).0, Class::Pieces(ps) if ps.iter().all(|p| p.0 == T::I64))
}

/// The alignment of a type without what a structure asks for itself
/// ([`crate::types::Record::natural_align`]).
pub fn natural_align(t: &Type, types: &Types) -> u64 {
    match t {
        Type::Record(id) => types.record(*id).natural_align,
        Type::Array(e, _) | Type::Const(e) | Type::Volatile(e) | Type::Aligned(e, _) => natural_align(e, types),
        t => types.align(t),
    }
}

/// Whether an aggregate that goes whole on the stack starts at a multiple
/// of 16 bytes there: aligned to 16 bytes, by its members alone on AArch64
/// Linux ([`natural_align`]).
pub fn stack_even(t: &Type, conv: Conv, types: &Types) -> bool {
    if conv == Conv::Aapcs64 { natural_align(t, types) == 16 } else { types.align(t) == 16 }
}

/// AArch64 Linux: how many `long double` of 128 bits a type is as an
/// argument or a result, each whole in a vector register: 1 for one, and
/// for a homogeneous aggregate of them (1 to 4, through structures, arrays
/// and unions, a union counted as its largest member, nothing else in it
/// and no member out of its alignment) their number. 1 also for a vector
/// of 16 bytes, on AArch64 Linux and x86-64 (in a register of SSE). 0 for
/// any other type, and on the other targets.
pub fn quad_members(t: &Type, conv: Conv, types: &Types) -> usize {
    fn count(t: &Type, types: &Types) -> Option<u64> {
        match t {
            Type::Const(t) | Type::Volatile(t) | Type::Aligned(t, _) => count(t, types),
            Type::Record(id) => {
                let r = types.record(*id);
                let mut n = 0;
                for f in &r.fields {
                    if f.bits.is_some() {
                        return None;
                    }
                    let k = count(&f.ty, types)?;
                    n = if r.union { n.max(k) } else { n + k };
                }
                Some(n)
            }
            Type::Array(e, len) => Some(count(e, types)? * (*len)?),
            t if types.is_quad(t) && !types.is_x87(t) => Some(1),
            _ => None,
        }
    }
    // A vector of 16 bytes, whole in a register of SSE or NEON.
    if matches!(conv, Conv::Aapcs64 | Conv::SysV) && t.vector().is_some() {
        return usize::from(types.size(t) == 16);
    }
    // An aggregate with vectors: of the classes SSE and SSEUP on x86-64
    // (a vector of 16 bytes, or a union of them), a homogeneous aggregate
    // of 1 to 4 vectors of 16 bytes on AArch64 Linux.
    if matches!(conv, Conv::Aapcs64 | Conv::SysV)
        && (t.is_record() || matches!(t, Type::Array(..)))
        && has_vector(t, types)
    {
        let mut ls = vec![];
        if leaves(t, 0, types, &mut ls).is_none() || has_long_double(t, types) {
            return 0;
        }
        return match conv {
            Conv::SysV => {
                usize::from(types.size(t) == 16 && sysv_eightbytes(t, types) == [Eightbyte::Sse, Eightbyte::SseUp])
            }
            _ => match vector_ha(t, types, 4) {
                Some((16, n)) => n,
                _ => 0,
            },
        };
    }
    let sysv = conv == Conv::SysV;
    if conv != Conv::Aapcs64 && !sysv || types.is_x87(t) {
        return 0;
    }
    if types.is_quad(t) {
        return 1;
    }
    if !t.is_record() {
        return 0;
    }
    let mut ls = vec![];
    if leaves(t, 0, types, &mut ls).is_none() {
        return 0;
    }
    // x86-64 Android: a structure of one (SSE and SSEUP) in one register,
    // a larger one in memory (the class MEMORY).
    let most = if sysv { 1 } else { 4 };
    match count(t, types) {
        Some(n) if (1..=most).contains(&n) && types.size(t) == 16 * n => n as usize,
        _ => 0,
    }
}

/// AArch64 Linux: the values of the IR of a signature that are the low
/// halves of a `long double` of 128 bits (each followed by its high half),
/// by their index among the parameters, and whether the results are such
/// halves: what [`ryvex_ir::Function::quads`] and
/// [`ryvex_ir::Function::quad_ret`] say of a definition, and what a call
/// places whole in vector registers. The same for the vectors of 16 bytes
/// on AArch64 Linux and x86-64 ([`quad_members`]). Nothing on the other
/// targets.
pub fn quads(params: &[Type], ret: &Type, sig: &Sig, conv: Conv, types: &Types) -> (Vec<u32>, bool) {
    // (x86-64 Android has its binary128 `long double` there too.)
    if !matches!(conv, Conv::Aapcs64 | Conv::SysV) {
        return (vec![], false);
    }
    let mut at = usize::from(sig.sret);
    let mut out = vec![];
    // A vector that is one value ([`whole_vectors`]) has no halves.
    let whole = |c: &Class| matches!(c, Class::Pieces(ps) if ps[0].0.is_vector());
    for (i, (p, c)) in params.iter().zip(&sig.params).enumerate() {
        at += sig.pads[i].len();
        let n = if whole(c) { 0 } else { quad_members(p, conv, types) };
        // Where the values are put in another order (x86-64), the place
        // of the first half there; the second follows it.
        let place = |k: usize| sig.order.get(k).copied().unwrap_or(k) as u32;
        out.extend((0..n).map(|k| place(at + 2 * k)));
        at += match c {
            Class::Ignore => 0,
            Class::Pieces(ps) => ps.len(),
            Class::Stack(words) => *words as usize,
            _ => 1,
        };
    }
    (out, !whole(&sig.ret) && quad_members(ret, conv, types) > 0)
}

/// Whether the C convention passes an argument of this type whole on the
/// stack, by value, where [`classify`] gives [`Class::Indirect`]: on x86-64
/// the structures of the class MEMORY (more than 16 bytes, with a member
/// out of its alignment, or with a `long double` of x87), aligned to at
/// most 16 bytes (at a multiple of 16 bytes of the stack then), which
/// [`signature`] passes as [`Class::Stack`]. The calls that give every
/// register and stack word of a function with variable arguments put them
/// there, and such a function reads them there.
pub fn whole_on_the_stack(t: &Type, conv: Conv, types: &Types) -> bool {
    conv == Conv::SysV
        && t.is_record()
        && types.align(t) <= 16
        && matches!(classify(t, conv, types, Pass::Named).0, Class::Indirect)
}

/// Whether a type has a number of 128 bits in it, a `long double` or a
/// `_Float128`.
fn has_quad(t: &Type, types: &Types) -> bool {
    match t {
        Type::Array(e, _) => has_quad(e, types),
        Type::Record(id) => types.record(*id).fields.iter().any(|f| has_quad(&f.ty, types)),
        t => types.is_quad(t) && !types.is_x87(t),
    }
}

/// Whether a type has a `long double` of x87 in it.
fn has_x87(t: &Type, types: &Types) -> bool {
    match t {
        Type::Array(e, _) => has_x87(e, types),
        Type::Record(id) => types.record(*id).fields.iter().any(|f| has_x87(&f.ty, types)),
        t => types.is_x87(t),
    }
}

/// x86-64: whether a structure of a `long double` of x87 is one as a
/// result, in st0 ([`Class::X87`]): of 16 bytes, its scalars all `long
/// double` (one member, an array of one, a union of them).
fn x87_alone(t: &Type, types: &Types) -> bool {
    let mut ls = vec![];
    types.size(t) == 16
        && leaves(t, 0, types, &mut ls).is_some()
        && !ls.is_empty()
        && ls.iter().all(|(l, o)| types.is_x87(l) && *o == 0)
}

/// The class of an aggregate argument or result on a target, and whether
/// it fits the C convention when passed (`None`: it does).
fn aggregate(t: &Type, conv: Conv, types: &Types, pass: Pass) -> (Class, Option<String>) {
    let ret = pass == Pass::Result;
    let size = types.size(t);
    if size == 0 {
        // i386 returns even an empty structure in memory.
        if conv == Conv::I386 && ret {
            return (Class::Indirect, None);
        }
        // SPARC gives an empty structure the doubleword of an argument.
        let why = (conv == Conv::V9 && !ret).then(|| "an empty structure passed by value on SPARC64".to_string());
        return (Class::Ignore, why);
    }
    // A `long double` of 128 bits in a structure. AArch64: a homogeneous
    // aggregate of them in vector registers, a larger structure by the
    // address of a copy, one of 16 bytes in two integer registers, from an
    // even one ([`even_pair`]). RISC-V 32 and s390x: by the address of a
    // copy, as every aggregate of more than 8 bytes, and returned in
    // memory (s390x has a structure of a lone `float` or `double` in a
    // float register, not one of a `long double`). Elsewhere its place in the
    // registers of the convention is not written; by the address of a copy,
    // a result in memory, as RYVEX alone has it.
    // A `long double` of x87 in a structure: x86-64 has the class MEMORY
    // for it, but a result that is one (st0, as one alone); i686 passes and
    // returns it as any other.
    let x87 = has_x87(t, types);
    if x87 && conv == Conv::SysV {
        return match pass {
            Pass::Result if x87_alone(t, types) => (Class::X87, None),
            _ => (Class::Indirect, None),
        };
    }
    if !x87 && has_quad(t, types) {
        return match conv {
            Conv::Aapcs64 => match quad_members(t, conv, types) as u32 {
                0 if size > 16 => (Class::Indirect, None),
                0 => (Class::Pieces((0..size.div_ceil(8) as u32).map(|i| (T::I64, i * 8)).collect()), None),
                n => (Class::Pieces((0..2 * n).map(|i| (T::F64, i * 8)).collect()), None),
            },
            Conv::Ilp32d | Conv::S390x => (Class::Indirect, None),
            // x86-64: a structure of one in a register of SSE, a
            // larger one of the class MEMORY (whole on the stack as an
            // argument, returned through the address the caller gives).
            Conv::SysV => match quad_members(t, conv, types) {
                1 => (Class::Pieces(vec![(T::F64, 0), (T::F64, 8)]), None),
                _ if size > 16 => (Class::Indirect, None),
                _ => (
                    Class::Indirect,
                    Some("a structure of 16 bytes with a long double of 128 bits and another member passed or returned by value".into()),
                ),
            },
            _ => {
                (Class::Indirect, Some("a structure with a long double of 128 bits passed or returned by value".into()))
            }
        };
    }
    let mut ls = vec![];
    let packed = leaves(t, 0, types, &mut ls).is_none();
    let eightbytes = size.div_ceil(8) as u32;
    let int_pieces = || Class::Pieces((0..eightbytes).map(|i| (T::I64, i * 8)).collect());
    // What the new conventions do with an alignment above that of a
    // doubleword (an even register, a hole on the stack) is not written.
    let aligned = || (types.align(t) > 8).then(|| ALIGNED.to_string());
    match conv {
        Conv::I386 => {
            // Returned in memory, passed on the stack in words of 4 bytes,
            // whatever the members and the size.
            if ret {
                return (Class::Indirect, None);
            }
            (Class::Pieces((0..size.div_ceil(4) as u32).map(|i| (T::I32, i * 4)).collect()), None)
        }
        Conv::Ilp32d => {
            if pass != Pass::Variable
                && let Some(c) = ilp32d_floats(t, types)
            {
                return c;
            }
            match lone_complex_integer(t, types) {
                Some(pieces) if pass != Pass::Variable && pieces[0].0 == T::I64 => {
                    (ilp32d_integers(t, types), Some("a structure of a _Complex long long passed by value".into()))
                }
                Some(pieces) if pass != Pass::Variable => (Class::Pieces(pieces), None),
                _ => (ilp32d_integers(t, types), None),
            }
        }
        Conv::AapcsVfp => {
            // A homogeneous aggregate in float registers (as a result, the
            // floats two by two in `d` registers); the others in words, a
            // result of more than 4 bytes in memory.
            let hfa = if pass == Pass::Variable || types.soft_float { None } else { arm_hfa(t, types) };
            if ret {
                return match hfa {
                    Some((base, n)) => (Class::Pieces(arm_hfa_result(base, n)), None),
                    None if size <= 4 => (Class::Pieces(vec![(T::I32, 0)]), None),
                    None => (Class::Indirect, None),
                };
            }
            if let Some((base, n)) = hfa {
                return (Class::Pieces((0..n).map(|i| (base, i * base.bytes())).collect()), None);
            }
            (Class::Pieces(arm_words(size)), aligned())
        }
        Conv::La64 | Conv::Lp64d => {
            if pass != Pass::Variable
                && let Some(pieces) = lone_complex_integer(t, types)
            {
                return (Class::Pieces(pieces), None);
            }
            if size > 16 {
                return (Class::Indirect, None);
            }
            // One float, two floats, or a float and an integer go in the
            // registers of their kinds when the parameter is named,
            // wherever a packed structure has them; a union never does, nor
            // a float beside a pointer, which is not an integer there.
            let mut ls = vec![];
            let _ = scalars(t, 0, types, false, &mut ls);
            let floats = ls.iter().filter(|(t, _)| t.is_float()).count();
            let pointer = ls.iter().any(|(t, _)| matches!(t.unqualified(), Type::Ptr(_)));
            if pass != Pass::Variable && floats > 0 && ls.len() <= 2 && !pointer && !has_union(t, types) {
                if has_bit_field(t, types) {
                    return (int_pieces(), Some("a structure of a float and a bit-field passed by value".into()));
                }
                let pieces = ls
                    .iter()
                    .map(|(t, o)| (if t.is_float() { member_type(t) } else { mem_int(t, types) }, *o as u32))
                    .collect();
                return (Class::Pieces(pieces), aligned());
            }
            (int_pieces(), aligned())
        }
        Conv::Elfv2 | Conv::Elfv1 => {
            // ELFv1 returns every aggregate in memory.
            if ret && conv == Conv::Elfv1 {
                return (Class::Indirect, None);
            }
            // The members of a homogeneous aggregate (ELFv2), or the float
            // alone in one (ELFv1), go in float registers; among variable
            // arguments, [`signature`] adds them to the doublewords.
            if pass != Pass::Variable
                && let Some((base, n)) = powerpc_floats(t, conv, types)
            {
                return (Class::Pieces((0..n as u32).map(|i| (base, i * base.bytes())).collect()), None);
            }
            if ret && size > 16 {
                return (Class::Indirect, None);
            }
            // Big-endian: fewer than 8 bytes are the integer they make, at
            // the low end of their doubleword.
            if types.big_endian && size < 8 {
                return (Class::Right(size as u32), if ret { None } else { aligned() });
            }
            // The others by value whatever their size: a doubleword each.
            (int_pieces(), if ret { None } else { aligned() })
        }
        Conv::V9 => {
            // Up to 16 bytes as an argument, 32 as a result, in the
            // registers of their doublewords; larger ones by the address of
            // a copy, or in memory.
            if size > if ret { 32 } else { 16 } {
                return (Class::Indirect, None);
            }
            if pass == Pass::Variable {
                return (int_pieces(), aligned());
            }
            // A doubleword that holds floats and nothing else is in the
            // float register of its position, the bytes as they are in
            // memory: a `float` at its start in the even single register, at
            // its end in the odd one. One that holds floats and integers
            // has them in both kinds of registers, which the IR does not
            // say.
            let mut parts = vec![];
            sparc_parts(t, 0, types, &mut parts);
            let mut mixed = false;
            let pieces = (0..eightbytes)
                .map(|i| {
                    let (lo, hi) = (i as u64 * 8, i as u64 * 8 + 8);
                    let inside: Vec<bool> =
                        parts.iter().filter(|(o, n, _)| *o < hi && o + n > lo).map(|p| p.2).collect();
                    let floats = inside.iter().any(|&f| f);
                    let both = floats && inside.iter().any(|&f| !f);
                    mixed |= both;
                    (if floats && !both { T::F64 } else { T::I64 }, i * 8)
                })
                .collect();
            let why = if mixed {
                Some("a structure of a float and an integer in one doubleword passed by value on SPARC64".into())
            } else if ret {
                None
            } else {
                aligned()
            };
            (Class::Pieces(pieces), why)
        }
        Conv::N64 => {
            // Little-endian: when 4 bytes of the structure are left for
            // its last doubleword, they travel as an `int`, extended like
            // every `int` in a register, which the code of clang expects.
            let last = |mut pieces: Vec<(T, u32)>| {
                if !types.big_endian && size % 8 == 4 {
                    pieces[eightbytes as usize - 1].0 = T::I32;
                }
                Class::Pieces(pieces)
            };
            if ret {
                if size > 16 {
                    return (Class::Indirect, None);
                }
                return match float_members(t, types) {
                    Some(members) => (Class::Pieces(members), None),
                    None => (last((0..eightbytes).map(|i| (T::I64, i * 8)).collect()), None),
                };
            }
            // By value whatever the size, a doubleword each: one that is a
            // `double` member in a float register when the parameter is
            // named.
            let pieces = (0..eightbytes)
                .map(|i| {
                    let double = pass == Pass::Named && double_member(t, types, i as u64 * 8);
                    (if double { T::F64 } else { T::I64 }, i * 8)
                })
                .collect();
            (last(pieces), aligned())
        }
        Conv::S390x => {
            if ret {
                return (Class::Indirect, None);
            }
            if let Some(float) = single_float(t, types) {
                return (Class::Pieces(vec![(float, 0)]), None);
            }
            match size {
                8 => (int_pieces(), None),
                1 => (Class::Narrow(T::I8), None),
                2 => (Class::Narrow(T::I16), None),
                4 => (Class::Narrow(T::I32), None),
                _ => (Class::Indirect, None),
            }
        }
        Conv::Win64 => {
            // The sizes of the integer registers, whatever the members.
            if matches!(size, 1 | 2 | 4 | 8) { (int_pieces(), None) } else { (Class::Indirect, None) }
        }
        Conv::Apple64 => {
            if let Some(members) = hfa_a64(t, types, &ls, packed) {
                // On the stack of variable arguments each value takes 8
                // bytes: floats of 4 bytes travel packed in integers.
                if pass == Pass::Variable && members[0].0 == T::F32 {
                    return (int_pieces(), None);
                }
                return (Class::Pieces(members), None);
            }
            if size > 16 { (Class::Indirect, None) } else { (int_pieces(), None) }
        }
        Conv::SysV => {
            // The class MEMORY: whole on the stack as an argument, which
            // [`signature`] does for those aligned to at most 8 bytes.
            if size > 16 || packed {
                return if ret || types.align(t) <= 16 {
                    (Class::Indirect, None)
                } else {
                    let why = "a structure of the class MEMORY aligned to more than 16 bytes passed by value on x86-64";
                    (Class::Indirect, Some(why.into()))
                };
            }
            // The bits of a bit-field are integers in every eightbyte they
            // reach, which in a packed structure may be past the one of
            // its unit.
            let mut bits = vec![false; eightbytes as usize];
            bit_field_eightbytes(t, 0, types, &mut bits);
            let within = |i: u32| {
                let lo = i as u64 * 8;
                ls.iter().filter(move |(t, o)| *o < lo + 8 && *o + types.size(t) > lo)
            };
            // The last eightbyte of a structure aligned to 16 bytes may be
            // padding alone: of no class, it takes no register.
            let padding = eightbytes == 2 && !bits[1] && within(1).next().is_none() && within(0).next().is_some();
            // So is any eightbyte that holds only bit-fields without a name
            // where they are padding, the first one too; a structure of
            // nothing else is not passed.
            let holds = |i: u32| !types.unnamed_bits_pad || bits[i as usize] || within(i).next().is_some();
            if !(0..eightbytes).any(holds) {
                return (Class::Ignore, None);
            }
            let pieces = (0..eightbytes - u32::from(padding))
                .filter(|&i| holds(i))
                .map(|i| {
                    // A vector of 8 bytes is of the class SSE, as a
                    // `double` ([`vector_aggregate`]); an integer of 16
                    // bytes is in both eightbytes.
                    let sse = !bits[i as usize]
                        && within(i).all(|(t, _)| t.is_float() || t.is_vector() && types.size(t) == 8);
                    (if sse { T::F64 } else { T::I64 }, i * 8)
                })
                .collect();
            (Class::Pieces(pieces), None)
        }
        // The variable arguments of Windows: the bytes of the structure in
        // integer registers or words, whatever its members.
        Conv::WinArm64 if pass == Pass::Variable => {
            if size > 16 {
                (Class::Indirect, None)
            } else {
                (int_pieces(), None)
            }
        }
        Conv::Aapcs64 | Conv::WinArm64 => {
            if let Some(members) = hfa_a64(t, types, &ls, packed) {
                return (Class::Pieces(members), None);
            }
            // Larger structures are returned through x8 (`sret`).
            if size > 16 {
                return (Class::Indirect, None);
            }
            // The others in integer registers, packed ones too: a member out
            // of its alignment makes no homogeneous aggregate.
            (int_pieces(), None)
        }
    }
}

/// What [`Sig::c_abi`] says of a structure aligned to more than a
/// doubleword passed by value on RISC-V, LoongArch, PowerPC64, MIPS64 and
/// SPARC64 (see [`aggregate`]).
const ALIGNED: &str = "a structure aligned to more than 8 bytes passed by value";

/// x86-64: marks the eightbytes of an aggregate (at `off` bytes in the one
/// passed) that hold bits of a bit-field, of a width other than 0; not of
/// one without a name where clang's rule holds ([`Types::unnamed_bits_pad`]).
fn bit_field_eightbytes(t: &Type, off: u64, types: &Types, out: &mut [bool]) {
    match t {
        Type::Record(id) => {
            for f in &types.record(*id).fields {
                match f.bits {
                    Some((_, 0)) => {}
                    Some(_) if f.name.is_none() && types.unnamed_bits_pad => {}
                    Some((lo, width)) => {
                        let first = 8 * (off + f.offset) + lo as u64;
                        let last = first + width as u64 - 1;
                        for e in first / 64..=last / 64 {
                            if let Some(e) = out.get_mut(e as usize) {
                                *e = true;
                            }
                        }
                    }
                    None => bit_field_eightbytes(&f.ty, off + f.offset, types, out),
                }
            }
        }
        Type::Array(e, n) => {
            let size = types.size(e);
            for i in 0..n.unwrap_or(0) {
                bit_field_eightbytes(e, off + i * size, types, out);
            }
        }
        _ => {}
    }
}

/// SPARC V9: the scalars of an aggregate as clang sees them when it passes
/// it, with their offsets and sizes, and whether each goes to a float
/// register: a `float` or a `double` at an offset that is a multiple of its
/// size, through structures (not arrays, whose members are all integers to
/// it). A union is the member clang keeps for it (the most aligned, then
/// the largest, the first of equals) and integers for the bytes after it.
fn sparc_parts(t: &Type, off: u64, types: &Types, out: &mut Vec<(u64, u64, bool)>) {
    match t {
        Type::Const(t) | Type::Volatile(t) | Type::Aligned(t, _) => sparc_parts(t, off, types, out),
        Type::Record(id) => {
            let r = types.record(*id);
            if r.union {
                let mut kept: Option<&crate::types::Field> = None;
                for f in &r.fields {
                    let better = kept.is_none_or(|k| {
                        let (a, b) = (types.align(&f.ty), types.align(&k.ty));
                        a > b || (a == b && types.size(&f.ty) > types.size(&k.ty))
                    });
                    if better {
                        kept = Some(f);
                    }
                }
                let mut covered = 0;
                if let Some(f) = kept {
                    covered = types.size(&f.ty);
                    if f.bits.is_some() {
                        out.push((off, covered, false));
                    } else {
                        sparc_parts(&f.ty, off, types, out);
                    }
                }
                if covered < r.size {
                    out.push((off + covered, r.size - covered, false));
                }
                return;
            }
            for f in &r.fields {
                if f.bits.is_some() {
                    out.push((off + f.offset, types.size(&f.ty), false));
                } else {
                    sparc_parts(&f.ty, off + f.offset, types, out);
                }
            }
        }
        Type::Float | Type::Double(_) => {
            let n = types.size(t);
            out.push((off, n, off.is_multiple_of(n)));
        }
        t => out.push((off, types.size(t), false)),
    }
}

/// RISC-V ILP32D: an aggregate in the integer registers, as the integer
/// convention has it: of at most 8 bytes, one word, two, or the `i64` of a
/// pair when it is aligned to 8 bytes (which an even pair holds among
/// variable arguments, and the stack at a multiple of 8); a larger one by
/// the address of a copy.
fn ilp32d_integers(t: &Type, types: &Types) -> Class {
    let size = types.size(t);
    if size > 8 {
        Class::Indirect
    } else if types.align(t) == 8 {
        Class::Pieces(vec![(T::I64, 0)])
    } else {
        Class::Pieces((0..size.div_ceil(4) as u32).map(|i| (T::I32, i * 4)).collect())
    }
}

/// RISC-V ILP32D: the structures of the floating-point convention, one
/// float, two, or a float and an integer of at most 4 bytes (not a pointer),
/// through structures and arrays but not unions: their members in the
/// registers of their kinds, packed or not. `None` for the others.
fn ilp32d_floats(t: &Type, types: &Types) -> Option<(Class, Option<String>)> {
    if has_union(t, types) {
        return None;
    }
    let mut ls = vec![];
    let _ = scalars(t, 0, types, false, &mut ls);
    let floats = ls.iter().filter(|(t, _)| t.is_float()).count();
    let small_int = |t: &Type| matches!(t, Type::Int(..)) && types.size(t) <= 4;
    if floats == 0 || ls.len() > 2 || !ls.iter().all(|(t, _)| t.is_float() || small_int(t)) {
        return None;
    }
    if has_bit_field(t, types) {
        return Some((
            ilp32d_integers(t, types),
            Some("a structure of a float and a bit-field passed by value".into()),
        ));
    }
    let pieces = ls.iter().map(|(t, o)| (if t.is_float() { member_type(t) } else { T::I32 }, *o as u32)).collect();
    Some((Class::Pieces(pieces), None))
}

/// The integer piece of a float-and-integer aggregate of LP64D.
fn mem_int(t: &Type, types: &Types) -> T {
    if types.size(t) == 8 { T::I64 } else { T::I32 }
}

/// The class of one argument or result.
pub fn classify(t: &Type, conv: Conv, types: &Types, pass: Pass) -> (Class, Option<String>) {
    let (class, why) = classify_value(t, conv, types, pass);
    match types.long_double_refused {
        Some(w) if why.is_none() && has_long_double(t, types) => (class, Some(w.into())),
        _ => (class, why),
    }
}

fn classify_value(t: &Type, conv: Conv, types: &Types, pass: Pass) -> (Class, Option<String>) {
    if let Some(class) = t.complex_part().and_then(|part| complex(part, conv, types, pass)) {
        return (class, None);
    }
    match t {
        Type::Void => (Class::Ignore, None),
        Type::Vector(..) => vector(t, conv, types, pass),
        // i686 passes every aggregate on the stack, in words.
        Type::Record(_) | Type::Array(..) if has_vector(t, types) && conv == Conv::I386 && pass != Pass::Result => {
            let words = types.size(t).div_ceil(4) as u32;
            (Class::Pieces((0..words).map(|i| (T::I32, 4 * i)).collect()), Some(VECTOR_MEMBER.into()))
        }
        Type::Record(_) | Type::Array(..) if has_vector(t, types) => match vector_aggregate(t, conv, types, pass) {
            Some(class) => (class, None),
            None => (Class::Indirect, Some(VECTOR_MEMBER.into())),
        },
        Type::Record(_) | Type::Array(..) => aggregate(t, conv, types, pass),
        t if t.is_wide_int() => int128(t, conv, pass),
        // i686 returns one in xmm0, where the others are in st0: that is the
        // second result of a function of the IR. The first, in eax, which a
        // callee may write as it wants, says nothing.
        t if t.is_half() && conv == Conv::I386 => {
            (if pass == Pass::Result { Class::Pieces(HALF_IN_XMM0.to_vec()) } else { Class::Scalar(T::I32) }, None)
        }
        t if types.is_x87(t) => x87(conv, pass),
        t if types.is_quad(t) => quad(conv, pass),
        t => (Class::Scalar(scalar_for(t, conv)), None),
    }
}

/// Whether the convention passes a `_Complex` number, of parts of the type
/// `part`, as two arguments, its parts: PowerPC64 does, and MIPS64 when they
/// are floats. The code makes two arguments of it before [`signature`].
///
/// Two `float` among the variable arguments of MIPS64 are one, of 8 bytes, as
/// GCC has them and as `va_arg` of clang reads them; a caller by clang gives
/// two, which no `va_arg` reads, not its own.
pub fn complex_apart(part: &Type, conv: Conv, variable: bool) -> bool {
    match conv {
        Conv::Elfv2 | Conv::Elfv1 => true,
        Conv::N64 => part.is_float() && !(variable && *part == Type::Float),
        _ => false,
    }
}

/// The parameters of a function as [`signature`] takes them: two for each
/// `_Complex` one that [`complex_apart`] tells.
pub fn params_apart(params: &[Type], conv: Conv) -> Vec<Type> {
    let two = |t: &Type| match t.complex_part() {
        Some(part) if complex_apart(part, conv, false) => vec![part.clone(); 2],
        _ => vec![t.clone()],
    };
    params.iter().flat_map(two).collect()
}

/// Whether the parts of a `_Complex` integer are the two results of a
/// function, each as an integer of its type is one: on PowerPC64 and
/// MIPS64.
pub fn complex_results(part: &Type, conv: Conv) -> bool {
    matches!(conv, Conv::Elfv2 | Conv::Elfv1 | Conv::N64) && part.is_integer()
}

/// The class of a `_Complex` number of parts of the type `part` where the
/// convention does not treat it as the structure of its two parts, as clang
/// does it (`None` elsewhere):
///
/// - x86-64 returns one of two `long double` of x87 in st0 and st1 (the
///   class COMPLEX_X87), a structure of them in memory;
/// - i686 returns one of 8 bytes or less in edx and eax, a structure in
///   memory;
/// - PowerPC64 returns the parts in two registers of their kind, and so
///   does MIPS64 but for two `long double`, in memory;
/// - s390x passes and returns every one by address;
/// - RISC-V, LoongArch and SPARC64 pass one of two `long double` of 128 bits
///   by address, and return it in memory, but SPARC64 in float registers.
fn complex(part: &Type, conv: Conv, types: &Types, pass: Pass) -> Option<Class> {
    let ret = pass == Pass::Result;
    let size = types.size(part);
    let two = |t| Class::Pieces(vec![(t, 0), (t, size as u32)]);
    let wide = types.is_quad(part);
    match conv {
        Conv::SysV if ret && types.is_x87(part) => Some(Class::X87),
        Conv::I386 if ret && size <= 4 => Some(Class::Pieces(vec![(if size == 4 { T::I64 } else { T::I32 }, 0)])),
        Conv::Elfv2 | Conv::Elfv1 | Conv::N64 if ret && !wide => Some(two(scalar_for(part, conv))),
        Conv::N64 if ret => Some(Class::Indirect),
        Conv::S390x => Some(Class::Indirect),
        Conv::V9 if wide && ret => Some(Class::Pieces((0..4).map(|i| (T::F64, 8 * i)).collect())),
        Conv::V9 | Conv::Lp64d | Conv::La64 | Conv::Ilp32d if wide => Some(Class::Indirect),
        _ => None,
    }
}

/// Whether the build is for a processor with AVX, whose ymm registers
/// System V passes the vectors of 32 bytes in.
fn ymm() -> bool {
    ryvex_codegen::cpu::current().has(ryvex_codegen::cpu::Features::AVX)
}

/// What [`Sig::c_abi`] says of a structure, a union or an array with a
/// vector among its members, passed or returned by value: the classes of
/// the conventions for them (the homogeneous aggregates of vectors of
/// AArch64, the classes SSEUP of x86-64) are not followed.
const VECTOR_MEMBER: &str = "a structure or union with a vector member passed by value";

/// The class of a structure, a union or an array with vectors of GCC among
/// its members, where RYVEX passes and returns it as clang does; `None`
/// elsewhere (see [`VECTOR_MEMBER`]):
///
/// - x86-64 System V: the classes of its eightbytes merged as the
///   convention merges those of the members ([`sysv_eightbytes`]), a union
///   too: a vector of 8 bytes of the class SSE (the low half of a register
///   of SSE, as a `double`), but one of one `double`, which makes the
///   aggregate of the class MEMORY (in memory, whole on the stack as an
///   argument), and one of one `long long`, an integer on macOS and
///   FreeBSD; one of 16 bytes SSE and SSEUP, whole in one register of
///   SSE when nothing else
///   shares its eightbytes ([`quad_members`]); one of 32 bytes alone (in a
///   structure, an array of one, a union of such) whole in a ymm register
///   in a build for AVX ([`lone_ymm`]), but among variable arguments; the
///   others of more than 16 bytes of the class MEMORY;
/// - AArch64: a homogeneous aggregate of 1 to 4 vectors of one size (of
///   8 or 16 bytes, whatever their elements, a union of them as its largest
///   member, [`vector_ha`]), in as many vector registers (`d` registers
///   for those of 8 bytes, whole `q` registers for those of 16 on Linux,
///   [`quad_members`]), or whole on the stack once they run out; the others
///   as the other structures, in integer registers up to 16 bytes, by the
///   address of a copy beyond;
/// - Windows on x86-64 and s390x: as the other structures, whatever their
///   members;
/// - RISC-V 64 and LoongArch64: in the integer registers of its words, as
///   an `__int128` at 16 bytes aligned to 16, by the address of a copy
///   beyond 16 bytes;
/// - PowerPC64: as the other structures when no vector has 16 bytes or
///   more; with one, as a result only, but a homogeneous aggregate of
///   them, which ELFv2 returns in vector registers;
/// - MIPS64 and SPARC64: as the other structures, those aligned to 16 too
///   (from an even doubleword on MIPS64; on SPARC64 named only, from an
///   even place as clang 20 and later count them, [`v9_clang_places`]).
///
/// Members out of their alignment are left out, and the homogeneous
/// aggregates of vectors of 16 bytes among the variable arguments of macOS.
fn vector_aggregate(t: &Type, conv: Conv, types: &Types, pass: Pass) -> Option<Class> {
    if matches!(conv, Conv::I386 | Conv::Ilp32d | Conv::AapcsVfp) || types.size(t) == 0 {
        return None;
    }
    let mut ls = vec![];
    leaves(t, 0, types, &mut ls)?;
    let plain = |pass| {
        let (class, why) = aggregate(t, conv, types, pass);
        why.is_none().then_some(class)
    };
    let size = types.size(t);
    match conv {
        Conv::Win64 | Conv::S390x => plain(pass),
        // In the integer registers of its doublewords, whatever its members
        // (a vector makes no aggregate of floats), as an `__int128` when it
        // has 16 bytes aligned to 16 ([`vector_pair`]); by the address of
        // a copy beyond 16 bytes.
        Conv::Lp64d | Conv::La64 if size > 16 => Some(Class::Indirect),
        Conv::Lp64d | Conv::La64 => {
            Some(Class::Pieces((0..size.div_ceil(8) as u32).map(|i| (T::I64, 8 * i)).collect()))
        }
        // A vector of 16 bytes or more: a homogeneous aggregate of them is
        // in the vector registers of Altivec, which RYVEX refuses, and an
        // aggregate aligned to 16 in an even doubleword, which it refuses
        // for the others; the others as the other structures.
        Conv::Elfv2 | Conv::Elfv1 => {
            let large = ls.iter().any(|(l, _)| l.is_vector() && types.size(l) >= 16);
            let altivec = conv == Conv::Elfv2 && matches!(vector_ha(t, types, 8), Some((16, _)));
            if large && (pass != Pass::Result || altivec) {
                return None;
            }
            plain(pass)
        }
        // As the other structures, but an aggregate aligned to 16 bytes:
        // from an even doubleword on MIPS64 (as a vector aligned so,
        // [`va_even`]); on SPARC64 when it is named, from an even place as
        // clang counts them ([`v9_clang_places`]).
        Conv::N64 | Conv::V9 => match aggregate(t, conv, types, pass) {
            (class, None) => Some(class),
            (class, Some(w)) if w == ALIGNED && (conv == Conv::N64 || pass == Pass::Named) => Some(class),
            _ => None,
        },
        Conv::SysV if has_long_double(t, types) => plain(pass),
        Conv::SysV if types.size(t) > 16 => match lone_ymm(t, types) {
            Some(lane) if pass != Pass::Variable && ymm() => Some(Class::Pieces(vec![(T::Wide(lane), 0)])),
            // The class MEMORY.
            _ => plain(pass),
        },
        Conv::SysV => {
            let classes = sysv_eightbytes(t, types);
            if classes.contains(&Eightbyte::Memory) {
                return Some(Class::Indirect);
            }
            // Padding alone takes no register.
            let used = classes.iter().rposition(|c| *c != Eightbyte::None).map_or(classes.len(), |i| i + 1);
            let pieces = classes[..used]
                .iter()
                .enumerate()
                .filter(|(_, c)| !types.unnamed_bits_pad || **c != Eightbyte::None)
                .map(|(i, c)| (if *c == Eightbyte::Integer { T::I64 } else { T::F64 }, 8 * i as u32));
            Some(Class::Pieces(pieces.collect()))
        }
        _ => match vector_ha(t, types, 4) {
            None => plain(pass),
            // The variable arguments of Windows: in integer registers.
            Some(_) if conv == Conv::WinArm64 && pass == Pass::Variable => plain(pass),
            Some((8, n)) => Some(Class::Pieces((0..n as u32).map(|k| (T::F64, 8 * k)).collect())),
            Some((16, n)) if conv == Conv::Aapcs64 => {
                Some(Class::Pieces((0..2 * n as u32).map(|k| (T::F64, 8 * k)).collect()))
            }
            // Among the variable arguments of macOS.
            Some(_) if pass == Pass::Variable => None,
            Some((_, n)) => {
                let t = T::Vector(vector_lane(t, types));
                Some(Class::Pieces((0..n as u32).map(|k| (t, 16 * k)).collect()))
            }
        },
    }
}

/// The class of an eightbyte of an aggregate of x86-64 System V.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Eightbyte {
    /// Padding alone.
    None,
    Integer,
    Sse,
    /// The high half of a vector of 16 bytes, in the register of SSE of
    /// the eightbyte before it.
    SseUp,
    Memory,
}

/// x86-64 System V: the classes of the eightbytes of an aggregate of at
/// most 16 bytes, its members in place, as the convention merges those of
/// its members (of each member of a union): MEMORY over the others, then
/// INTEGER, then SSE (which SSEUP gives with SSE); an eightbyte SSEUP that
/// does not follow one SSE is SSE. A vector of at most 4 bytes is an
/// integer; one of 8 bytes is SSE, but one of one `double`, MEMORY, and on
/// macOS and FreeBSD one of one `long long`, INTEGER ([`Types::mmx_integer`]);
/// one of 16 bytes SSE then SSEUP.
fn sysv_eightbytes(t: &Type, types: &Types) -> Vec<Eightbyte> {
    use Eightbyte as E;
    fn merge(a: E, b: E) -> E {
        match (a, b) {
            _ if a == b => a,
            (E::None, x) | (x, E::None) => x,
            (E::Memory, _) | (_, E::Memory) => E::Memory,
            (E::Integer, _) | (_, E::Integer) => E::Integer,
            _ => E::Sse,
        }
    }
    let n = types.size(t).div_ceil(8) as usize;
    let mut classes = vec![E::None; n];
    let mut ls = vec![];
    let _ = leaves(t, 0, types, &mut ls);
    let mut bits = vec![false; n];
    bit_field_eightbytes(t, 0, types, &mut bits);
    for (i, b) in bits.iter().enumerate() {
        if *b {
            classes[i] = E::Integer;
        }
    }
    for (l, off) in &ls {
        let at = (*off / 8) as usize;
        let mut put = |k: usize, c: E| {
            if let Some(x) = classes.get_mut(k) {
                *x = merge(*x, c);
            }
        };
        match l.vector() {
            Some((e, 1)) if types.size(l) == 8 && *e == Type::Double(false) => put(at, E::Memory),
            Some((e, 1)) if types.size(l) == 8 && e.is_integer() && types.mmx_integer => put(at, E::Integer),
            Some(_) => match types.size(l) {
                ..=4 => put(at, E::Integer),
                8 => put(at, E::Sse),
                16 => {
                    put(at, E::Sse);
                    put(at + 1, E::SseUp);
                }
                _ => put(at, E::Memory),
            },
            None if l.is_float() => put(at, E::Sse),
            None if l.is_wide_int() => {
                put(at, E::Integer);
                put(at + 1, E::Integer);
            }
            None => put(at, E::Integer),
        }
    }
    for i in 0..n {
        if classes[i] == E::SseUp && (i == 0 || classes[i - 1] != E::Sse) {
            classes[i] = E::Sse;
        }
    }
    classes
}

/// x86-64 System V: the lane of the vector of 32 bytes that an aggregate
/// of 32 bytes is alone (a structure of one member, an array of one, a
/// union of such, at any depth), which clang passes as that vector, in a
/// ymm register in a build for AVX.
fn lone_ymm(t: &Type, types: &Types) -> Option<ryvex_ir::Lane> {
    if types.size(t) != 32 {
        return None;
    }
    match t {
        Type::Vector(e, n, _) => Some(ymm_lane(e, *n)),
        Type::Array(e, Some(1)) => lone_ymm(e, types),
        Type::Record(id) => {
            let r = types.record(*id);
            let mut lane = None;
            for f in &r.fields {
                if f.bits.is_some() {
                    return None;
                }
                let l = lone_ymm(&f.ty, types)?;
                lane.get_or_insert(l);
            }
            lane
        }
        _ => None,
    }
}

/// The lane of the vector of 32 bytes of the IR that holds a vector of
/// GCC of `n` elements of 32 bytes.
fn ymm_lane(elem: &Type, n: u32) -> ryvex_ir::Lane {
    ryvex_ir::Lane::of(scalar(elem)).filter(|l| 2 * l.count() == n).unwrap_or(ryvex_ir::Lane::I64)
}

/// The size of the vectors (8 or 16 bytes) of a homogeneous aggregate of
/// 1 to `most` vectors and their number, as clang counts them: the vectors
/// of one size, whatever their elements, a union as its largest member, and
/// no padding (AArch64; PowerPC64 for those of 16 bytes).
fn vector_ha(t: &Type, types: &Types, most: u64) -> Option<(u64, usize)> {
    fn count(t: &Type, types: &Types, base: &mut Option<u64>) -> Option<u64> {
        match t {
            Type::Vector(..) => {
                let size = types.size(t);
                if !matches!(size, 8 | 16) || base.is_some_and(|b| b != size) {
                    return None;
                }
                *base = Some(size);
                Some(1)
            }
            Type::Record(id) => {
                let r = types.record(*id);
                let mut n = 0;
                for f in &r.fields {
                    if f.bits.is_some() {
                        return None;
                    }
                    let k = count(&f.ty, types, base)?;
                    n = if r.union { n.max(k) } else { n + k };
                }
                Some(n)
            }
            Type::Array(e, len) => Some(count(e, types, base)? * (*len)?),
            _ => None,
        }
    }
    let mut base = None;
    let n = count(t, types, &mut base)?;
    let base = base?;
    ((1..=most).contains(&n) && types.size(t) == n * base).then_some((base, n as usize))
}

/// The size of the vectors (8 or 16 bytes) of a structure of one to four of
/// them and nothing else, and their number: `uint8x16x3_t`.
pub fn vectors_of(t: &Type, types: &Types) -> Option<(u64, usize)> {
    if t.is_record() && has_vector(t, types) { vector_ha(t, types, 4) } else { None }
}

/// Whether a vector of GCC is among the members of an aggregate, at any
/// depth.
pub fn has_vector(t: &Type, types: &Types) -> bool {
    match t {
        Type::Vector(..) => true,
        Type::Record(id) => types.record(*id).fields.iter().any(|f| has_vector(&f.ty, types)),
        Type::Array(e, _) | Type::Const(e) | Type::Volatile(e) | Type::Aligned(e, _) => has_vector(e, types),
        _ => false,
    }
}

/// Why the C convention of a target is not followed for a vector of GCC
/// (`vector_size`) passed or returned by value, or for an aggregate with
/// one among its members; `None` where it is. What clang does: x86-64
/// passes those of 32 and 64 bytes in memory but returns them in
/// registers of SSE (GCC in memory), and so one of one `double` on Linux
/// and macOS; PowerPC64 passes those of 16 bytes
/// in the vector registers of Altivec, i686, ARMv7 and SPARC64 vectors
/// in registers of SSE, NEON and of floats; macOS and Windows on ARM64
/// put one of 16 bytes among variable arguments where RYVEX does not look
/// for it; AArch64 returns one of fewer than 8 bytes (but a `float`
/// alone) widened, each element in a larger one of a vector register.
///
/// A build for AVX passes and returns one of 32 bytes in a ymm register on
/// x86-64 (System V), as clang and GCC do then, but among variable
/// arguments, which are in memory.
pub fn vector_refused(t: &Type, conv: Conv, types: &Types, pass: Pass) -> Option<&'static str> {
    let Some((elem, n)) = t.vector() else {
        let refused = matches!(t, Type::Record(_) | Type::Array(..))
            && has_vector(t, types)
            && vector_aggregate(t, conv, types, pass).is_none();
        return refused.then_some(VECTOR_MEMBER);
    };
    let size = types.size(t);
    match conv {
        Conv::Aapcs64 | Conv::Apple64 | Conv::WinArm64
            if pass == Pass::Result && size < 8 && !(n == 1 && elem.is_float()) =>
        {
            Some(
                "a vector of fewer than 8 bytes returned by value (clang returns its elements widened in a vector register)",
            )
        }
        Conv::SysV if size == 32 && pass != Pass::Variable && ymm() => None,
        Conv::SysV | Conv::Win64 if size > 16 => Some("a vector of more than 16 bytes passed by value"),
        Conv::SysV if t.vector() == Some((&Type::Double(false), 1)) => {
            Some("a vector of one double passed by value (clang returns it in xmm0, GCC in memory)")
        }
        Conv::Elfv2 | Conv::Elfv1 if size == 16 => {
            Some("a vector of 16 bytes passed by value (PowerPC64 passes it in a vector register of Altivec)")
        }
        Conv::Apple64 | Conv::WinArm64 if size == 16 && pass == Pass::Variable => {
            Some("a vector of 16 bytes among variable arguments")
        }
        Conv::I386 | Conv::AapcsVfp | Conv::V9 => Some("a vector passed by value"),
        _ => None,
    }
}

/// The class of a vector of GCC, as clang passes and returns one (where
/// [`vector_refused`] says why not, a class RYVEX keeps between its own
/// functions):
///
/// - x86-64: up to 4 bytes in an integer register, 8 in the low half of a
///   register of SSE (but one `double` alone, in memory), 16 whole in one
///   ([`quads`]: two `f64`, the halves), 32 whole in a ymm register in a
///   build for AVX (a vector of 32 bytes of the IR);
/// - AArch64: up to 4 bytes in an integer register, 8 in a `d` register,
///   16 whole in a `q` register (one vector of the IR, [`whole_vectors`],
///   two halves for the functions with variable arguments of Linux,
///   [`quads`]), more by the address of a copy and in memory;
/// - RISC-V 64 and LoongArch: in the integer registers of their
///   doublewords up to 16 bytes, as an `__int128` (at an even place
///   among variable arguments); more by the address of a copy and in
///   memory; RISC-V 32: up to 8 bytes as an `int` or a `long long`;
/// - PowerPC64: up to 8 bytes in an integer register, as the integer they
///   make; more than 16 by the address of a copy and in memory;
/// - MIPS64: as a structure of its size, in its doublewords (from an even
///   register when it is aligned to 16 bytes); returned in v0 and v1 up to
///   16 bytes, in memory beyond;
/// - s390x: by the address of a copy, and in memory;
/// - Windows on x86-64: by the address of a copy aligned to 16 bytes, but
///   one of one element as that element; returned in xmm0 (in rax, one of
///   one 64-bit integer).
fn vector(t: &Type, conv: Conv, types: &Types, pass: Pass) -> (Class, Option<String>) {
    let (elem, n) = t.vector().expect("a vector");
    let size = types.size(t);
    let ret = pass == Pass::Result;
    let why = vector_refused(t, conv, types, pass).map(String::from);
    let words =
        |w: T, bytes: u64| Class::Pieces((0..size.div_ceil(bytes) as u32).map(|i| (w, i * bytes as u32)).collect());
    let class = match conv {
        Conv::SysV | Conv::Apple64 | Conv::Aapcs64 | Conv::WinArm64 => match size {
            // AArch64: a `float` alone, returned in s0.
            4 if ret && conv != Conv::SysV && n == 1 && elem.is_float() => Class::Pieces(vec![(T::F32, 0)]),
            ..=4 => Class::Pieces(vec![(T::I32, 0)]),
            8 if conv == Conv::SysV && n == 1 && *elem == Type::Double(false) => {
                if ret {
                    Class::Indirect
                } else {
                    Class::Stack(1)
                }
            }
            // macOS and FreeBSD on x86-64: a lone `long` or `long long` in an
            // integer register, as clang has it there.
            8 if conv == Conv::SysV && types.mmx_integer && n == 1 && elem.is_integer() => {
                Class::Pieces(vec![(T::I64, 0)])
            }
            8 => Class::Pieces(vec![(T::F64, 0)]),
            16 if matches!(conv, Conv::Apple64 | Conv::WinArm64) && pass != Pass::Variable => {
                Class::Pieces(vec![(T::Vector(vector_lane(t, types)), 0)])
            }
            16 => Class::Pieces(vec![(T::F64, 0), (T::F64, 8)]),
            // A build for AVX: whole in a ymm register.
            32 if conv == Conv::SysV && pass != Pass::Variable && ymm() => {
                Class::Pieces(vec![(T::Wide(ymm_lane(elem, n)), 0)])
            }
            _ => Class::Indirect,
        },
        Conv::Lp64d | Conv::La64 if size <= 16 => words(T::I64, 8),
        Conv::Elfv2 | Conv::Elfv1 if size < 8 && types.big_endian => Class::Right(size as u32),
        Conv::Elfv2 | Conv::Elfv1 if size <= 8 => Class::Pieces(vec![(T::I64, 0)]),
        Conv::N64 if !ret || size <= 16 => words(T::I64, 8),
        Conv::Ilp32d if size <= 4 => Class::Pieces(vec![(T::I32, 0)]),
        Conv::Ilp32d if size == 8 => Class::Pieces(vec![(T::I64, 0)]),
        Conv::Win64 if n == 1 && elem.is_float() => Class::Pieces(vec![(scalar(elem), 0)]),
        Conv::Win64 if n == 1 => Class::Pieces(vec![(T::I64, 0)]),
        Conv::Win64 if ret && size <= 4 => Class::Pieces(vec![(T::F32, 0)]),
        Conv::Win64 if ret && size <= 16 => words(T::F64, 8),
        Conv::I386 if !ret => words(T::I32, 4),
        _ => Class::Indirect,
    };
    (class, why)
}

/// The class of a `long double` of 128 bits: its two doublewords, in the
/// order of memory, in integer registers on RISC-V 64 and LoongArch, in
/// float registers on MIPS and SPARC64 but among variable arguments, in
/// one vector register on AArch64 and in one register of SSE on x86-64
/// Android (see [`quads`]); by the address of a copy on RISC-V 32, as
/// every scalar of more than 8 bytes, and on s390x, as an `__int128`, and
/// returned in memory.
fn quad(conv: Conv, pass: Pass) -> (Class, Option<String>) {
    if matches!(conv, Conv::Ilp32d | Conv::S390x) {
        return (Class::Indirect, None);
    }
    // (A function `ms_abi` of Android on x86-64.)
    if conv == Conv::Win64 {
        return (Class::Indirect, Some("a `long double` of 128 bits in the convention of Windows".into()));
    }
    let floats =
        matches!(conv, Conv::N64 | Conv::V9) && pass != Pass::Variable || matches!(conv, Conv::Aapcs64 | Conv::SysV);
    let t = if floats { T::F64 } else { T::I64 };
    (Class::Pieces(vec![(t, 0), (t, 8)]), None)
}

/// The class of a `long double` of x87: in st0 as a result; as an
/// argument the 10 bytes of its value and the padding after them, in two
/// `i64` on x86-64 (where [`signature`] puts them on the stack at a
/// multiple of 16 bytes), in an `i64` and an `i32` on i686 (12 bytes of
/// the stack). The functions of the convention of Windows (`ms_abi`, whose
/// own `long double` is a `double`) have it as any value of 16 bytes, by the
/// address of a copy and returned in memory, as GCC does it (clang passes
/// and returns it in the stack of x87).
fn x87(conv: Conv, pass: Pass) -> (Class, Option<String>) {
    match (conv, pass) {
        (Conv::Win64, _) => (Class::Indirect, None),
        (_, Pass::Result) => (Class::X87, None),
        (Conv::I386, _) => (Class::Pieces(vec![(T::I64, 0), (T::I32, 8)]), None),
        _ => (Class::Pieces(vec![(T::I64, 0), (T::I64, 8)]), None),
    }
}

/// The class of an `__int128`: by the address of a copy on s390x, and as
/// an argument on Windows on x86-64; elsewhere the two doublewords of its
/// bytes, the high one first in big-endian as in memory. Windows returns
/// one in xmm0: two `f64` of its bits, which the backend puts in the two
/// halves of xmm0. A `_BitInt` of more than 64 bits as an `__int128`, but
/// returned in memory by Windows on x86-64.
fn int128(t: &Type, conv: Conv, pass: Pass) -> (Class, Option<String>) {
    match (conv, pass) {
        (Conv::Win64, _) if t.is_wide_bitint() => (Class::Indirect, None),
        (Conv::S390x, _) | (Conv::Win64, Pass::Named | Pass::Variable) => (Class::Indirect, None),
        (Conv::Win64, Pass::Result) => (Class::Pieces(vec![(T::F64, 0), (T::F64, 8)]), None),
        _ => (Class::Pieces(vec![(T::I64, 0), (T::I64, 8)]), None),
    }
}

/// Whether an integer of two doublewords is where the convention puts an
/// `__int128`: one is, and a `_BitInt` of more than 64 bits, but on x86-64
/// System V, which has that one as a structure of two `long`: with fewer
/// than two registers left, on the stack at a multiple of 8 bytes.
pub fn as_int128(t: &Type, conv: Conv) -> bool {
    t.is_int128() || t.is_wide_bitint() && conv != Conv::SysV
}

/// Whether a value of this type is at an even place of the arguments, a
/// multiple of 16 bytes on the stack, where a function with variable
/// arguments of the targets whose `va_list` is a pointer reads it: an
/// `__int128` on RISC-V, LoongArch, SPARC64, Windows on ARM64 and macOS on
/// Apple Silicon, a `long double` of 128 bits on RISC-V 64, LoongArch,
/// MIPS64 and SPARC64, a vector of 16 bytes aligned to 16 on RISC-V 64 and
/// LoongArch ([`vector_pair`]), a vector aligned to 16 bytes or more on
/// MIPS64, or an aggregate with vectors aligned so.
pub fn va_even(t: &Type, conv: Conv, types: &Types) -> bool {
    as_int128(t, conv) && matches!(conv, Conv::Lp64d | Conv::La64 | Conv::V9 | Conv::WinArm64 | Conv::Apple64)
        || matches!(t, Type::Double(true) | Type::Float128)
            && matches!(conv, Conv::Lp64d | Conv::La64 | Conv::N64 | Conv::V9)
        || vector_pair(t, conv, types)
        || conv == Conv::N64 && vector_like(t, types) && types.align(t) >= 16
}

/// SPARC64: the places of the parameters an argument of this type takes as
/// clang counts them to align an aggregate of 16 bytes: a doubleword for an
/// integer narrower than 64 bits and for an aggregate passed by the address
/// of a copy, those of its doublewords for an aggregate passed by value (one
/// at least), its size in whole doublewords for the other scalars, so none
/// for a `float` or a vector of 4 bytes, whose positions the backend counts
/// all the same.
fn v9_clang_places(t: &Type, types: &Types) -> usize {
    let size = types.size(t) as usize;
    match t {
        Type::Const(t) | Type::Volatile(t) | Type::Aligned(t, _) => v9_clang_places(t, types),
        Type::Record(_) | Type::Array(..) if size > 16 => 1,
        Type::Record(_) | Type::Array(..) => size.div_ceil(8).max(1),
        t if t.is_integer() && size < 8 => 1,
        _ => size / 8,
    }
}

/// RISC-V 64 and LoongArch: a vector of 16 bytes aligned to 16, or an
/// aggregate of 16 bytes with vectors aligned so, which clang passes as an
/// `__int128` (an `i128` of its IR): at an even place among variable
/// arguments, and at a multiple of 16 bytes of the stack.
pub fn vector_pair(t: &Type, conv: Conv, types: &Types) -> bool {
    matches!(conv, Conv::Lp64d | Conv::La64) && vector_like(t, types) && types.size(t) == 16 && types.align(t) >= 16
}

/// A vector of GCC, or an aggregate with one among its members, which
/// clang places as a vector of its alignment on RISC-V 64, LoongArch and
/// MIPS64 ([`vector_pair`], [`va_even`]).
fn vector_like(t: &Type, types: &Types) -> bool {
    t.is_vector() || (t.is_record() || matches!(t, Type::Array(..))) && has_vector(t, types)
}

/// Maps a C signature onto the IR: the types of the arguments actually
/// passed and of the result. `named` is the number of them that are named
/// parameters when the function takes variable arguments, `None` when it
/// takes none. `fill` says that the backend will not be told which
/// arguments are variable (a call through a pointer): where they must all
/// go on the stack, the registers left are filled first.
pub fn signature(params: &[Type], ret: &Type, conv: Conv, types: &Types, named: Option<usize>, fill: bool) -> Sig {
    let mut sig = signature_of(params, ret, conv, types, named, fill);
    if sig.c_abi.is_none()
        && let Some(w) = params
            .iter()
            .enumerate()
            .map(|(i, t)| {
                // Windows on ARM64: the named ones of a function with
                // variable arguments too.
                let variable = match conv {
                    Conv::Apple64 => named.is_some_and(|n| i >= n),
                    Conv::WinArm64 => named.is_some(),
                    _ => false,
                };
                vector_refused(t, conv, types, if variable { Pass::Variable } else { Pass::Named })
            })
            .chain([vector_refused(ret, conv, types, Pass::Result)])
            .flatten()
            .next()
    {
        sig.c_abi = Some(w.into());
    }
    if let Some(w) = types.long_double_refused
        && sig.c_abi.is_none()
        && params.iter().chain([ret]).any(|t| has_long_double(t, types))
    {
        sig.c_abi = Some(w.into());
    }
    sig
}

/// Whether a value of the IR is in a register of floats and vectors.
fn in_sse(t: T) -> bool {
    t.is_float() || t.is_vector()
}

/// The signature of a function of x86-64 System V or of AArch64 Linux
/// without variable arguments, each vector of 16 bytes one value of the IR
/// rather than the two halves [`signature`] gives (which the functions with
/// variable arguments receive), those of a homogeneous aggregate on AArch64
/// too: the backend passes it in the same register, or at the same place of
/// the stack, and nothing takes it apart. `sig` is what [`signature`] gave;
/// that of the other targets is left as it is (macOS and Windows on ARM64
/// have whole vectors from the start).
pub fn whole_vectors(sig: &mut Sig, params: &[Type], ret: &Type, conv: Conv, types: &Types) {
    if !matches!(conv, Conv::SysV | Conv::Aapcs64) {
        return;
    }
    // The vectors a class holds the halves of.
    let count = |t: &Type, c: &Class| match c {
        Class::Pieces(ps) if has_vector(t, types) => {
            let n = quad_members(t, conv, types);
            if ps.len() == 2 * n { n } else { 0 }
        }
        _ => 0,
    };
    let whole = |t: T, n: usize| Class::Pieces((0..n as u32).map(|k| (t, 16 * k)).collect());
    let n = count(ret, &sig.ret);
    if n > 0 {
        let t = T::Vector(vector_lane(ret, types));
        sig.ret = whole(t, n);
        sig.ir_ret = Some(t);
        sig.extra_rets = vec![t; n - 1];
    }
    // The number of each value in the order of the parameters, and the high
    // halves that are values no longer, by it.
    let mut at = usize::from(sig.sret);
    let mut gone = vec![];
    for (i, p) in params.iter().enumerate().take(sig.params.len()) {
        at += sig.pads[i].len();
        let n = count(p, &sig.params[i]);
        if n > 0 {
            let t = T::Vector(vector_lane(p, types));
            for _ in 0..n {
                let low = sig.order.get(at).copied().unwrap_or(at);
                sig.ir_params[low] = t;
                gone.push(at + 1);
                at += 2;
            }
            sig.params[i] = whole(t, n);
            continue;
        }
        at += match &sig.params[i] {
            Class::Ignore | Class::X87 => 0,
            Class::Pieces(ps) => ps.len(),
            Class::Stack(words) => *words as usize,
            _ => 1,
        };
    }
    if gone.is_empty() {
        return;
    }
    // The high half is the value after the low one, wherever they are.
    let places: Vec<usize> = gone.iter().map(|&k| sig.order.get(k).copied().unwrap_or(k)).collect();
    let mut k = 0;
    sig.ir_params.retain(|_| (!places.contains(&k), k += 1).0);
    if !sig.order.is_empty() {
        let mut k = 0;
        sig.order.retain(|_| (!gone.contains(&k), k += 1).0);
        for place in &mut sig.order {
            *place -= places.iter().filter(|&&p| p < *place).count();
        }
    }
    sig.named_values -= gone.len();
}

/// The lane of the vector of the IR for a vector of 16 bytes, or for the
/// aggregate that is one, or several on AArch64: that of its elements, of 64
/// bits for one whose elements have no lane (a vector of three of them).
fn vector_lane(t: &Type, types: &Types) -> ryvex_ir::Lane {
    match t {
        Type::Vector(e, n, _) => {
            ryvex_ir::Lane::of(scalar(e)).filter(|l| l.count() == *n).unwrap_or(ryvex_ir::Lane::I64)
        }
        Type::Const(t) | Type::Volatile(t) | Type::Aligned(t, _) | Type::Array(t, _) => vector_lane(t, types),
        Type::Record(id) => types.record(*id).fields.first().map_or(ryvex_ir::Lane::I64, |f| vector_lane(&f.ty, types)),
        _ => ryvex_ir::Lane::I64,
    }
}

fn signature_of(params: &[Type], ret: &Type, conv: Conv, types: &Types, named: Option<usize>, fill: bool) -> Sig {
    match conv {
        Conv::Win64 => return signature_win64(params, ret, types),
        Conv::WinArm64 if named.is_some() => return signature_win_arm64_variadic(params, ret, types),
        Conv::Apple64 => return signature_apple64(params, ret, types, named, fill),
        Conv::I386 => return signature_i386(params, ret, types),
        Conv::Ilp32d => return signature_ilp32d(params, ret, types, named),
        Conv::AapcsVfp => return signature_aapcs(params, ret, types, named),
        _ if conv.exact() => return signature_exact(params, ret, conv, types, named),
        _ => {}
    }
    let mut why = None;
    let (rc, rwhy) = classify(ret, conv, types, Pass::Result);
    if rwhy.is_some() {
        why = rwhy;
    }
    let mut ir_params = vec![];
    let (ret_class, sret) = match rc {
        Class::Indirect => {
            ir_params.push(T::Ptr);
            (Class::Indirect, true)
        }
        c => (c, false),
    };
    let (ir_ret, extra_rets) = match &ret_class {
        Class::Ignore => (None, vec![]),
        Class::Scalar(t) => (Some(*t), vec![]),
        // A homogeneous aggregate of 3 or 4 floats on AArch64 is returned
        // in v0 to v3: the IR has that many results there.
        Class::Pieces(p) => (Some(p[0].0), p[1..].iter().map(|x| x.0).collect()),
        Class::Indirect | Class::Narrow(_) | Class::Right(_) | Class::Stack(_) => (Some(T::Ptr), vec![]),
        Class::X87 => (None, vec![]),
    };
    let (gprs, fprs) = arg_regs(conv);
    // The hidden pointer takes the first integer register, but x8 on AArch64.
    let (mut ni, mut nf) = (usize::from(sret && !conv.sret_apart()), 0usize);
    // Words of the stack taken (AArch64).
    let mut ns = 0usize;
    let mut split = false;
    let mut wide_on_stack = false;
    let (mut classes, mut pads) = (vec![], vec![]);
    for p in params {
        let (mut c, mut w) = classify(p, conv, types, Pass::Named);
        // x86-64: a structure of the class MEMORY, or one whose pieces do
        // not all find a register of their kinds, whole on the stack (at a
        // multiple of 16 bytes when it is aligned to 16). A structure of a
        // binary128 `long double` takes one register of SSE (below).
        // A `_BitInt` of more than 64 bits is such a structure.
        let record = p.is_record() || p.is_wide_bitint();
        if conv == Conv::SysV && types.align(p) <= 16 && record && quad_members(p, conv, types) == 0 {
            let whole = match &c {
                Class::Indirect => true,
                Class::Pieces(pieces) => {
                    let need_f = pieces.iter().filter(|p| in_sse(p.0)).count();
                    ni + (pieces.len() - need_f) > gprs || nf + need_f > fprs
                }
                _ => false,
            };
            if whole {
                c = Class::Stack(types.size(p).div_ceil(8) as u32);
                w = None;
            }
        }
        if w.is_some() && why.is_none() {
            why = w;
        }
        let mut pad = vec![];
        // AArch64 Linux: a `long double` of 128 bits takes one vector
        // register, a homogeneous aggregate of them as many; when too few
        // are left, it goes to the stack at a multiple of 16 bytes (the
        // backend aligns it) and no later float takes a register: values
        // the callee ignores fill those left.
        let q = match &c {
            // Windows on ARM64: a vector of 16 bytes, whole.
            Class::Pieces(pieces) if conv == Conv::WinArm64 && pieces[0].0.is_vector() => pieces.len(),
            _ => quad_members(p, conv, types),
        };
        if q > 0 {
            if nf + q > fprs {
                pad.extend(std::iter::repeat_n(T::F64, fprs.saturating_sub(nf)));
                nf = fprs;
                ns = ns.next_multiple_of(2) + 2 * q;
            } else {
                nf += q;
            }
            ir_params.extend(&pad);
            if let Class::Pieces(pieces) = &c {
                ir_params.extend(pieces.iter().map(|x| x.0));
            }
            classes.push(c);
            pads.push(pad);
            continue;
        }
        if matches!(conv, Conv::Aapcs64 | Conv::WinArm64) {
            // An `__int128` takes an even pair of registers, or 16 bytes of
            // the stack at a multiple of 16, and so does a structure of 16
            // bytes aligned to 16 on Linux ([`even_pair`]).
            let wide = as_int128(p, conv) || even_pair(p, conv, types);
            if wide && ni % 2 == 1 && ni + 3 <= gprs {
                pad.push(T::I64);
                ni += 1;
            }
            c = whole_on_the_stack_a64(c, (&mut ni, &mut nf), &mut pad, types.size(p));
            if wide && ni >= gprs && ns % 2 == 1 {
                pad.push(T::I64);
                ns += 1;
            }
            ir_params.extend(&pad);
        }
        match &c {
            Class::Ignore => {}
            Class::Scalar(t) => {
                ir_params.push(*t);
                if t.is_float() && nf < fprs {
                    nf += 1;
                } else if !t.is_float() && ni < gprs {
                    ni += 1;
                } else {
                    ns += 1;
                }
            }
            // x86-64: an `__int128` that does not find two registers goes
            // whole to the stack, and leaves them to the later arguments
            // ([`sysv_int128_order`]).
            // x86-64: a `long double` of x87, whole on the stack at a
            // multiple of 16 bytes (the class X87 of an argument).
            Class::Pieces(pieces) if conv == Conv::SysV && types.is_x87(p) => {
                ir_params.extend(pieces.iter().map(|x| x.0));
                wide_on_stack = true;
            }
            Class::Pieces(pieces) if conv == Conv::SysV && p.is_int128() => {
                ir_params.extend(pieces.iter().map(|x| x.0));
                if ni + 2 <= gprs {
                    ni += 2;
                } else {
                    wide_on_stack = true;
                }
            }
            Class::Stack(words) => {
                ir_params.extend(std::iter::repeat_n(T::I64, *words as usize));
                wide_on_stack = true;
            }
            Class::Pieces(pieces) => {
                let need_f = pieces.iter().filter(|p| in_sse(p.0)).count();
                let need_i = pieces.len() - need_f;
                // The registers of the kind it does not take may all be
                // taken.
                let fits = (need_i == 0 || ni + need_i <= gprs) && (need_f == 0 || nf + need_f <= fprs);
                let none_left = (need_i == 0 || ni >= gprs) && (need_f == 0 || nf >= fprs);
                split |= !fits && !none_left;
                for (t, _) in pieces {
                    ir_params.push(*t);
                    let n = if in_sse(*t) { &mut nf } else { &mut ni };
                    if *n >= if in_sse(*t) { fprs } else { gprs } {
                        ns += 1;
                    }
                    *n += 1;
                }
            }
            Class::X87 => unreachable!("a result only"),
            Class::Indirect | Class::Narrow(_) | Class::Right(_) => {
                ir_params.push(T::Ptr);
                if ni >= gprs {
                    ns += 1;
                }
                ni += 1;
            }
        }
        classes.push(c);
        pads.push(pad);
    }
    let named_values = ir_params.len() - usize::from(sret);
    let mut sig = Sig {
        pads,
        params: classes,
        ret: ret_class,
        sret,
        ir_params,
        ir_ret,
        extra_rets,
        c_abi: why.or(split.then(|| SPLIT.into())),
        named_values,
        regs_used: (ni, nf),
        order: vec![],
        doublewords: vec![],
        stack_bytes: 0,
    };
    if wide_on_stack {
        sysv_order(params, types, &mut sig);
    }
    sig
}

/// x86-64: an `__int128` that does not find two integer registers is
/// whole on the stack, at a multiple of 16 bytes, and so is a `long double`
/// of x87, always, and a structure of [`Class::Stack`], at a multiple of 8
/// (16 for one aligned to 16); the registers left go to the later
/// arguments. The backend gives the registers to the values in order, then
/// the stack: the values are put in another order ([`Sig::order`]), those
/// in registers first, then values the callee ignores ([`Sig::pads`]) in
/// the integer registers no argument takes, then those on the stack in
/// their order there, with a value the callee ignores in the hole before
/// such a value aligned to 16 bytes.
fn sysv_order(params: &[Type], types: &Types, sig: &mut Sig) {
    /// Where a value goes: the rank of its place, then its index.
    const REGISTER: usize = 0;
    const FILL: usize = 1;
    const STACK: usize = 2;
    let (gprs, fprs) = arg_regs(Conv::SysV);
    // Each value in the order of the parameters, and its place: a register,
    // one no argument takes, or a word of the stack.
    let mut values: Vec<(T, (usize, usize))> = vec![];
    if sig.sret {
        values.push((T::Ptr, (REGISTER, 0)));
    }
    let (mut ni, mut nf, mut ns) = (usize::from(sig.sret), 0usize, 0usize);
    let mut pads: Vec<Vec<T>> = vec![vec![]; params.len()];
    let mut fill_at = None;
    let mut fill_index = 0;
    for (i, (p, c)) in params.iter().zip(&sig.params).enumerate() {
        let kinds: Vec<T> = match c {
            Class::Ignore => vec![],
            Class::Scalar(t) => vec![*t],
            Class::Pieces(pieces) => pieces.iter().map(|x| x.0).collect(),
            Class::Stack(words) => vec![T::I64; *words as usize],
            Class::Indirect | Class::Narrow(_) | Class::Right(_) => vec![T::Ptr],
            Class::X87 => vec![],
        };
        // A vector of 16 bytes: one register of SSE whole, or two words of
        // the stack from a multiple of 16 bytes, where the backend puts it.
        if quad_members(p, Conv::SysV, types) > 0 {
            if nf < fprs {
                nf += 1;
                values.extend([(T::F64, (REGISTER, 0)); 2]);
            } else {
                ns = ns.next_multiple_of(2);
                values.extend([(T::F64, (STACK, ns)), (T::F64, (STACK, ns + 1))]);
                ns += 2;
            }
            continue;
        }
        let whole = matches!(c, Class::Stack(_)) || p.is_int128() && ni + 2 > gprs || types.is_x87(p);
        if whole {
            if fill_at.is_none() {
                fill_at = Some(i);
                fill_index = values.len();
            }
            if types.align(p) == 16 && ns % 2 == 1 {
                pads[i].push(T::I64);
                values.push((T::I64, (STACK, ns)));
                ns += 1;
            }
            for t in kinds {
                values.push((t, (STACK, ns)));
                ns += 1;
            }
            continue;
        }
        for t in kinds {
            let (n, limit) = if in_sse(t) { (&mut nf, fprs) } else { (&mut ni, gprs) };
            if *n < limit {
                *n += 1;
                values.push((t, (REGISTER, 0)));
            } else {
                values.push((t, (STACK, ns)));
                ns += 1;
            }
        }
    }
    let Some(f) = fill_at else { return };
    // The registers no argument takes, after those the arguments take and
    // before the stack.
    let fill = gprs - ni;
    pads[f].splice(0..0, std::iter::repeat_n(T::I64, fill));
    values.splice(fill_index..fill_index, std::iter::repeat_n((T::I64, (FILL, 0)), fill));
    let mut at: Vec<usize> = (0..values.len()).collect();
    // Stable: the registers keep the order of the parameters.
    at.sort_by_key(|&k| values[k].1);
    let mut order = vec![0; values.len()];
    for (place, &k) in at.iter().enumerate() {
        order[k] = place;
    }
    sig.ir_params = at.iter().map(|&k| values[k].0).collect();
    sig.pads = pads;
    sig.order = order;
}

/// AAPCS64 for a structure whose pieces do not all find a register of
/// their kind (Windows on ARM64): it goes whole to the stack, and no later
/// argument takes a register of that kind. Values the callee ignores fill
/// those registers (`pad`), and the members of a homogeneous aggregate of
/// floats travel as the doublewords of its bytes, `f64` values that only
/// the stack has left to take: a `float` value would take 8 bytes there,
/// where the structure has its members 4 bytes apart.
fn whole_on_the_stack_a64(c: Class, (ni, nf): (&mut usize, &mut usize), pad: &mut Vec<T>, size: u64) -> Class {
    let Class::Pieces(pieces) = &c else { return c };
    let float = pieces[0].0.is_float();
    let n = if float { nf } else { ni };
    if *n + pieces.len() <= 8 {
        return c;
    }
    pad.extend(std::iter::repeat_n(if float { T::F64 } else { T::I64 }, 8usize.saturating_sub(*n)));
    *n = (*n).max(8);
    if !float {
        return c;
    }
    Class::Pieces((0..size.div_ceil(8) as u32).map(|i| (T::F64, i * 8)).collect())
}

/// What [`Sig::c_abi`] says when the only thing the signature does not do
/// as the C convention is a structure that finds registers for a part of
/// its pieces: the convention has it whole on the stack, and [`Slots`]
/// too, for the calls that give every register and stack word.
pub const SPLIT: &str = "a structure split between registers and the stack";

/// The conventions of RISC-V, LoongArch, PowerPC, MIPS and s390x: every
/// argument is followed to its register or its place on the stack, so that each
/// value of the IR lands where the backend of the target puts a value of
/// its type at its index.
fn signature_exact(params: &[Type], ret: &Type, conv: Conv, types: &Types, named: Option<usize>) -> Sig {
    let mut why = classify(ret, conv, types, Pass::Result).1;
    let (ret_class, ir_ret, extra_rets) = result(ret, conv, types);
    // The address of a result is the first argument.
    let sret = ret_class == Class::Indirect;
    let mut ir = if sret { vec![T::Ptr] } else { vec![] };
    let (gprs, fprs) = arg_regs(conv);
    // Integer registers, float registers and words of the stack taken; on
    // MIPS, PowerPC and SPARC the first counts positions, in registers or
    // not.
    let (mut ni, mut nf, mut ns) = (usize::from(sret), 0usize, 0usize);
    let positions = matches!(conv, Conv::N64 | Conv::Elfv2 | Conv::Elfv1 | Conv::V9);
    let mut doublewords: Vec<Option<usize>> = if sret { vec![Some(0)] } else { vec![] };
    let (mut classes, mut pads) = (vec![], vec![]);
    // SPARC64: the places as clang counts them ([`v9_clang_places`]), the
    // address of a result first.
    let mut clang_places = usize::from(sret);
    for (i, p) in params.iter().enumerate() {
        let variable = named.is_some_and(|n| i >= n);
        let (mut c, w) = classify(p, conv, types, if variable { Pass::Variable } else { Pass::Named });
        if why.is_none() {
            why = w;
        }
        // An `__int128` or a `long double` of 128 bits: at an even place on
        // SPARC64 (and MIPS64 for a `long double`), and on RISC-V and
        // LoongArch when it is a variable argument; there, at a multiple of
        // 16 bytes on the stack when no register is left for it.
        // MIPS64: a vector aligned to 16 bytes or more, at an even place;
        // RISC-V 64 and LoongArch: one of 16 bytes as an `__int128`.
        let mut pad = vec![];
        let even_vector = conv == Conv::N64 && vector_like(p, types) && types.align(p) >= 16;
        if as_int128(p, conv) || types.is_quad(p) || even_vector || vector_pair(p, conv, types) {
            match conv {
                Conv::V9 if ni % 2 == 1 => {
                    pad.push(T::I64);
                    ni += 1;
                }
                Conv::N64 if ni % 2 == 1 && (types.is_quad(p) || even_vector) => {
                    pad.push(T::I64);
                    ni += 1;
                }
                Conv::La64 | Conv::Lp64d => {
                    if variable && ni % 2 == 1 && ni < gprs {
                        pad.push(T::I64);
                        ni += 1;
                    }
                    if ni >= gprs && ns % 2 == 1 {
                        pad.push(T::I64);
                        ns += 1;
                    }
                }
                _ => {}
            }
        }
        // SPARC64: an aggregate aligned to 16 bytes passed in registers
        // starts at an even place of those clang counts, which are not
        // always those of the backend (clang 20 and later; GCC aligns it
        // too). A variable one is refused.
        if conv == Conv::V9 {
            let aligned = p.is_record() && types.align(p) > 8 && types.size(p) <= 16;
            if aligned && !variable && clang_places % 2 == 1 {
                pad.push(T::I64);
                ni += 1;
                clang_places += 1;
            }
            clang_places += v9_clang_places(p, types);
        }
        ir.extend(&pad);
        pads.push(pad);
        // An integer register, or a word of the stack.
        let integer = |ni: &mut usize, ns: &mut usize| {
            if positions || *ni < gprs {
                *ni += 1;
            } else {
                *ns += 1;
            }
        };
        match conv {
            Conv::Elfv2 | Conv::Elfv1 => {
                let size = types.size(p);
                let left = fprs - nf;
                // Big-endian: a variable `float` alone in a structure, at the
                // end of its doubleword, and in a float register.
                if variable && c == Class::Right(4) && powerpc_floats(p, conv, types).is_some() {
                    c = Class::Pieces(vec![(T::I32, 0)]);
                }
                match &c {
                    Class::Scalar(t) if t.is_float() => {
                        let t = *t;
                        if variable {
                            // In its doubleword, where a function that
                            // walks its arguments reads it, and in a float
                            // register for one defined otherwise.
                            // A `float` is a part of a `_Complex` one:
                            // at the low end of the doubleword.
                            let mut pieces = vec![(if t == T::F32 { T::I32 } else { T::I64 }, 0)];
                            doublewords.push(Some(ni));
                            if left > 0 {
                                pieces.push((t, 0));
                                doublewords.push(None);
                                nf += 1;
                            }
                            c = Class::Pieces(pieces);
                        } else if left > 0 {
                            doublewords.push(None);
                            nf += 1;
                        } else {
                            // No float register left: its bits in its
                            // doubleword, a `float` in the low half.
                            c = Class::Pieces(vec![(if t == T::F32 { T::I32 } else { T::I64 }, 0)]);
                            doublewords.push(Some(ni));
                        }
                        ni += 1;
                    }
                    Class::Pieces(members) if members[0].0.is_float() => {
                        // A homogeneous aggregate: its members in float
                        // registers while there are some, the doublewords
                        // of the others as they are in memory. Those come
                        // first: the half of one may belong to a member
                        // that has a register, which a caller leaves unset.
                        let k = members.len().min(left);
                        let mut pieces = vec![];
                        if k == 0 && members[..] == [(T::F32, 0)] {
                            // A `float` alone: as a `float` is, at the low
                            // end of its doubleword.
                            pieces.push((T::I32, 0));
                            doublewords.push(Some(ni));
                        } else if k < members.len() {
                            for d in members[k].1 as u64 / 8..size.div_ceil(8) {
                                pieces.push((T::I64, d as u32 * 8));
                                doublewords.push(Some(ni + d as usize));
                            }
                        }
                        pieces.extend_from_slice(&members[..k]);
                        doublewords.extend(std::iter::repeat_n(None, k));
                        nf += k;
                        ni += size.div_ceil(8) as usize;
                        c = Class::Pieces(pieces);
                    }
                    Class::Pieces(images) => {
                        let mut pieces = images.clone();
                        doublewords.extend((0..images.len()).map(|d| Some(ni + d)));
                        if variable && let Some((base, n)) = powerpc_floats(p, conv, types) {
                            let k = (n as usize).min(left);
                            pieces.extend((0..k as u32).map(|j| (base, j * base.bytes())));
                            doublewords.extend(std::iter::repeat_n(None, k));
                            nf += k;
                        }
                        ni += images.len();
                        c = Class::Pieces(pieces);
                    }
                    Class::Ignore => {}
                    _ => {
                        doublewords.push(Some(ni));
                        ni += 1;
                    }
                }
            }
            Conv::La64 | Conv::Lp64d => {
                if let Class::Pieces(pieces) = &c {
                    // A structure for float registers that does not find
                    // those it needs travels as one of integers.
                    let need_f = pieces.iter().filter(|p| p.0.is_float()).count();
                    let need_i = pieces.len() - need_f;
                    let apart = need_f > 0 || lone_complex_integer(p, types).is_some();
                    if apart && !variable && (nf + need_f > fprs || ni + need_i > gprs) {
                        let size = types.size(p);
                        if why.is_none() && types.align(p) > 8 {
                            why = Some(ALIGNED.into());
                        }
                        c = if size > 16 {
                            Class::Indirect
                        } else {
                            Class::Pieces((0..size.div_ceil(8) as u32).map(|i| (T::I64, i * 8)).collect())
                        };
                    }
                }
                match &c {
                    Class::Ignore => {}
                    // A float without a float register takes an integer one.
                    Class::Scalar(t) if t.is_float() && !variable && nf < fprs => nf += 1,
                    Class::Pieces(pieces) => {
                        for (t, _) in pieces {
                            if t.is_float() {
                                nf += 1;
                            } else {
                                integer(&mut ni, &mut ns);
                            }
                        }
                    }
                    _ => integer(&mut ni, &mut ns),
                }
            }
            Conv::N64 | Conv::V9 => match &c {
                // A place for each value: a register of the kind of the
                // value, or a word of the stack.
                Class::Ignore => {}
                Class::Pieces(pieces) => ni += pieces.len(),
                _ => ni += 1,
            },
            _ => {
                // s390x: one value for each argument, in the next register
                // of its kind or the next word of the stack.
                let float = match &c {
                    Class::Scalar(t) => t.is_float(),
                    Class::Pieces(pieces) => pieces[0].0.is_float(),
                    _ => false,
                };
                if c == Class::Ignore {
                } else if !float {
                    integer(&mut ni, &mut ns);
                } else if nf < fprs {
                    nf += 1;
                } else {
                    ns += 1;
                }
            }
        }
        match &c {
            Class::Ignore | Class::X87 => {}
            Class::Scalar(t) => ir.push(*t),
            Class::Pieces(pieces) => ir.extend(pieces.iter().map(|x| x.0)),
            Class::Narrow(_) | Class::Right(_) => ir.push(T::I64),
            Class::Stack(words) => ir.extend(std::iter::repeat_n(T::I64, *words as usize)),
            Class::Indirect => ir.push(T::Ptr),
        }
        classes.push(c);
    }
    let named_values = ir.len() - usize::from(sret);
    let (mut order, mut ir_params) = (vec![], ir);
    if matches!(conv, Conv::Elfv2 | Conv::Elfv1) {
        order = elfv2_order(&doublewords, ni, ni);
        let natural = ir_params.clone();
        for (k, &at) in order.iter().enumerate() {
            ir_params[at] = natural[k];
        }
    }
    Sig {
        pads,
        params: classes,
        ret: ret_class,
        sret,
        ir_params,
        ir_ret,
        extra_rets,
        c_abi: why,
        named_values,
        regs_used: (ni, nf),
        order,
        doublewords,
        stack_bytes: if matches!(conv, Conv::La64 | Conv::Lp64d) { 8 * ns as u32 } else { 0 },
    }
}

/// ELFv2: the index in the argument list of the IR of each value. Those of
/// the first `count` doublewords of the parameters are at the index of
/// theirs. The floats take, in order, the indices of the doublewords no
/// value is in (their own, for the first float of each), then those from
/// `after`.
fn elfv2_order(doublewords: &[Option<usize>], count: usize, after: usize) -> Vec<usize> {
    let mut taken = vec![false; count];
    for d in doublewords.iter().flatten() {
        taken[*d] = true;
    }
    let mut free = (0..count).filter(|d| !taken[*d]);
    let mut next = after;
    doublewords
        .iter()
        .map(|d| {
            d.or_else(|| free.next()).unwrap_or_else(|| {
                next += 1;
                next - 1
            })
        })
        .collect()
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
        Class::Right(n) => (Class::Right(n), Some(T::I64), vec![]),
        Class::Indirect | Class::Narrow(_) | Class::Stack(_) => (Class::Indirect, Some(T::Ptr), vec![]),
        Class::X87 => (Class::X87, None, vec![]),
    }
}

/// System V on i386: every argument on the stack, in order, in words of 4
/// bytes (8 for `long long` and `double`, with no hole before them); every
/// aggregate is returned through a hidden pointer, the first argument,
/// which the function takes off the stack itself (the backend does, for
/// the `sret` flag). Variable arguments are passed as named ones are.
fn signature_i386(params: &[Type], ret: &Type, types: &Types) -> Sig {
    let conv = Conv::I386;
    let (ret_class, ir_ret, extra_rets) = result(ret, conv, types);
    let sret = ret_class == Class::Indirect;
    let mut ir_params = if sret { vec![T::Ptr] } else { vec![] };
    let mut classes = vec![];
    for p in params {
        let c = classify(p, conv, types, Pass::Named).0;
        match &c {
            Class::Scalar(t) => ir_params.push(*t),
            Class::Pieces(pieces) => ir_params.extend(pieces.iter().map(|x| x.0)),
            _ => {}
        }
        classes.push(c);
    }
    let named_values = ir_params.len() - usize::from(sret);
    let stack_bytes = ir_params.iter().map(|&t| if matches!(t, T::I64 | T::F64) { 8 } else { 4 }).sum();
    Sig {
        pads: vec![vec![]; classes.len()],
        params: classes,
        ret: ret_class,
        sret,
        ir_params,
        ir_ret,
        extra_rets,
        c_abi: None,
        named_values,
        regs_used: (0, 0),
        order: vec![],
        doublewords: vec![],
        stack_bytes,
    }
}

/// The convention of a function of i686 with the attribute `regparm(n)`,
/// for the backend, which sees the words of the arguments alone: a structure
/// that finds not enough registers goes whole to the stack, and what
/// follows it too, so that the registers given are those before it. An error
/// where GCC would give those after an argument that takes none of its words
/// there (a `long double`, a structure with floats).
pub fn regparm(n: u8, params: &[Type], sig: &Sig, types: &Types) -> Result<ryvex_ir::Conv, String> {
    let (n, mut used) = (usize::from(n), usize::from(sig.sret));
    let mut apart = None;
    let mut full = false;
    for (t, class) in params.iter().zip(&sig.params) {
        let words = match class {
            Class::Scalar(T::F32 | T::F64) => 0,
            Class::Scalar(T::I64) => 2,
            Class::Scalar(_) => 1,
            Class::Pieces(pieces) => {
                let mut members = vec![];
                let known = leaves(t, 0, types, &mut members).is_some();
                let floats = !known || members.iter().any(|m| m.0.is_float());
                if !matches!(t.value(), Type::Record(_)) || floats && pieces.len() <= n {
                    apart = apart.or(Some(t));
                    continue;
                }
                pieces.len()
            }
            _ => 0,
        };
        if words == 0 || full {
            continue;
        }
        if used + words > n {
            full = true;
        } else if let Some(t) = apart {
            return Err(format!(
                "an argument of the type '{}' before one in a register (regparm) is not supported",
                types.name(t)
            ));
        } else {
            used += words;
        }
    }
    Ok(match (used, full || apart.is_some()) {
        (0, true) => ryvex_ir::Conv::C,
        (_, true) => ryvex_ir::Conv::Regparm(used as u8),
        _ => ryvex_ir::Conv::Regparm(n as u8),
    })
}

/// Where the RISC-V 32 backend puts the values of an argument list, as the
/// ILP32D convention does: integers in a0 to a7, an `i64` in two of them
/// (its low half in a7 and its high half on the stack when only a7 is
/// left), floats in fa0 to fa7, then in the integer registers left (an
/// `f64` as two words), then the stack in words of 4 bytes, those of 8
/// bytes at a multiple of 8.
#[derive(Clone, Copy, Debug, Default)]
struct Rv32Place {
    ni: usize,
    nf: usize,
    stack: u32,
}

impl Rv32Place {
    /// Places a value: the words of the save area it is in, a0 at 0 and
    /// the stack from 32 (none for a float register).
    fn place(&mut self, t: T) -> Vec<u32> {
        if t.is_float() && self.nf < 8 {
            self.nf += 1;
            return vec![];
        }
        let reg = |k: usize| 4 * k as u32;
        if !matches!(t, T::I64 | T::F64) {
            if self.ni < 8 {
                self.ni += 1;
                return vec![reg(self.ni - 1)];
            }
            self.stack += 4;
            return vec![32 + self.stack - 4];
        }
        if self.ni <= 6 {
            self.ni += 2;
            vec![reg(self.ni - 2), reg(self.ni - 1)]
        } else if self.ni == 7 {
            self.ni = 8;
            self.stack += 4;
            vec![reg(7), 32 + self.stack - 4]
        } else {
            self.stack = self.stack.next_multiple_of(8) + 8;
            vec![32 + self.stack - 8, 32 + self.stack - 4]
        }
    }
}

/// i686, RISC-V 32 and ARMv7: the 4-byte words of the area of the
/// arguments each value of an argument list is in, low half first, as byte
/// offsets: the stack on i686; on RISC-V 32, a0 to a7 at 0 to 28 and the
/// stack from 32, none for a value in a float register; on ARMv7, whose
/// variable arguments are in the base standard, r0 to r3 at 0 to 12 and
/// the stack from 16. This is the area a function with
/// variable arguments sees, the words of a variable argument of 8 bytes
/// aligned to 8 bytes at a multiple of 8.
pub fn area_words(conv: Conv, values: &[T]) -> Vec<Vec<u32>> {
    if conv == Conv::AapcsVfp {
        // The base standard: r0 to r3 at 0 to 12, the stack from 16; a
        // float as an integer of its size.
        let wide = |t: T| matches!(t, T::I64 | T::F64);
        let integers: Vec<T> = values.iter().map(|&t| if wide(t) { T::I64 } else { T::I32 }).collect();
        return arm_backend_places(&integers)
            .into_iter()
            .zip(values)
            .map(|(place, &t)| {
                let first = match place {
                    ArmLoc::Core(r) => 4 * r,
                    ArmLoc::Stack(at) => 16 + at,
                    ArmLoc::Vfp(_) => unreachable!("integers only"),
                };
                if wide(t) { vec![first, first + 4] } else { vec![first] }
            })
            .collect();
    }
    if conv == Conv::Ilp32d {
        let mut at = Rv32Place::default();
        return values.iter().map(|&t| at.place(t)).collect();
    }
    let mut stack = 0;
    values
        .iter()
        .map(|&t| {
            let n = if matches!(t, T::I64 | T::F64) { 2 } else { 1 };
            stack += 4 * n;
            (0..n).map(|i| stack - 4 * n + 4 * i).collect()
        })
        .collect()
}

/// RISC-V ILP32D: integers in a0 to a7, floats in fa0 to fa7, then the
/// stack, as [`Rv32Place`] has it, which the backend does. A `long long` and
/// a `double` take two integer registers when they are there; an aggregate
/// of the floating-point convention ([`ilp32d_floats`]) that does not find
/// the registers it needs travels as one of integers ([`ilp32d_integers`]).
/// The variable arguments are integers, floats as their bits; those of 8
/// bytes aligned to 8 take an even pair of registers: a value the callee
/// ignores fills the odd one before ([`Sig::pads`]).
fn signature_ilp32d(params: &[Type], ret: &Type, types: &Types, named: Option<usize>) -> Sig {
    let conv = Conv::Ilp32d;
    let mut why = classify(ret, conv, types, Pass::Result).1;
    let (ret_class, ir_ret, extra_rets) = result(ret, conv, types);
    let sret = ret_class == Class::Indirect;
    let mut ir_params = if sret { vec![T::Ptr] } else { vec![] };
    let mut at = Rv32Place::default();
    if sret {
        at.place(T::Ptr);
    }
    let (mut classes, mut pads) = (vec![], vec![]);
    let mut named_part = None;
    for (i, p) in params.iter().enumerate() {
        if named == Some(i) {
            named_part = Some((ir_params.len(), at));
        }
        let variable = named.is_some_and(|n| i >= n);
        let (mut c, w) = classify(p, conv, types, if variable { Pass::Variable } else { Pass::Named });
        if why.is_none() {
            why = w;
        }
        if let Class::Pieces(pieces) = &c {
            let need_f = pieces.iter().filter(|p| p.0.is_float()).count();
            let need_i = pieces.len() - need_f;
            let apart = need_f > 0 || !variable && lone_complex_integer(p, types).is_some();
            if apart && (at.nf + need_f > 8 || at.ni + need_i > 8) {
                c = ilp32d_integers(p, types);
            }
        }
        let values: Vec<T> = match &c {
            Class::Ignore | Class::X87 => vec![],
            Class::Scalar(t) if variable && t.is_float() => vec![if *t == T::F32 { T::I32 } else { T::I64 }],
            Class::Scalar(t) => vec![*t],
            Class::Pieces(pieces) => pieces.iter().map(|x| x.0).collect(),
            Class::Stack(words) => vec![T::I64; *words as usize],
            Class::Indirect | Class::Narrow(_) | Class::Right(_) => vec![T::Ptr],
        };
        let mut pad = vec![];
        if variable && values == [T::I64] && at.ni < 8 && at.ni % 2 == 1 {
            pad.push(T::I32);
        }
        for &t in pad.iter().chain(&values) {
            at.place(t);
        }
        ir_params.extend(&pad);
        ir_params.extend(&values);
        classes.push(c);
        pads.push(pad);
    }
    let (values, named_at) = named_part.unwrap_or((ir_params.len(), at));
    Sig {
        pads,
        params: classes,
        ret: ret_class,
        sret,
        ir_params,
        ir_ret,
        extra_rets,
        c_abi: why,
        named_values: values - usize::from(sret),
        regs_used: (named_at.ni, named_at.nf),
        order: vec![],
        doublewords: vec![],
        stack_bytes: named_at.stack,
    }
}

/// AAPCS-VFP: the members of a homogeneous floating-point aggregate, 1 to
/// 4 `float` or `double` (a union counted as its largest member) that fill
/// it with no padding; their type and number. As on AArch64, a member out
/// of its alignment makes none.
pub fn arm_hfa(t: &Type, types: &Types) -> Option<(T, u32)> {
    let mut ls = vec![];
    let packed = leaves(t, 0, types, &mut ls).is_none();
    let members = hfa_a64(t, types, &ls, packed)?;
    let (base, n) = (members[0].0, members.len() as u32);
    // Floats of 16 bits make none: their size is not that of `f32`s.
    (types.size(t) == u64::from(n * base.bytes())).then_some((base, n))
}

/// AAPCS-VFP: the results of a homogeneous aggregate, in s0 to s3 or d0 to
/// d3. The backend gives each result a `d` register of its own, an `f32` in
/// its low half: the `float` members travel two by two as the `f64` of their
/// bytes, which is s0 and s1 in d0, the last one alone in an `f32`.
fn arm_hfa_result(base: T, n: u32) -> Vec<(T, u32)> {
    if base == T::F64 {
        return (0..n).map(|i| (T::F64, 8 * i)).collect();
    }
    (0..n.div_ceil(2)).map(|i| (if 2 * i + 1 < n { T::F64 } else { T::F32 }, 8 * i)).collect()
}

/// The 4-byte words of an aggregate of `size` bytes, as the core registers
/// and the stack hold it.
fn arm_words(size: u64) -> Vec<(T, u32)> {
    (0..size.div_ceil(4) as u32).map(|i| (T::I32, 4 * i)).collect()
}

/// Where the AAPCS puts a value of an argument list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArmLoc {
    /// A core register, r0 to r3; an `i64` takes this one and the next.
    Core(u32),
    /// A float register by the number of its first `s` register: an `f32` in
    /// s0 to s15, an `f64` in the `d` register of an even one.
    Vfp(u32),
    /// The stack, this many bytes above the stack pointer of the call.
    Stack(u32),
}

impl ArmLoc {
    /// The registers or words of a value of type `t` there, as `ryvex abi`
    /// writes them: `r2:r3`, `s1`, `d2`, `stack+8:stack+12`.
    pub fn name(self, t: T) -> String {
        let wide = matches!(t, T::I64 | T::F64);
        match self {
            ArmLoc::Core(r) if wide => format!("r{r}:r{}", r + 1),
            ArmLoc::Core(r) => format!("r{r}"),
            ArmLoc::Vfp(s) if wide => format!("d{}", s / 2),
            ArmLoc::Vfp(s) => format!("s{s}"),
            ArmLoc::Stack(at) if wide => format!("stack+{at}:stack+{}", at + 4),
            ArmLoc::Stack(at) => format!("stack+{at}"),
        }
    }
}

/// The allocation of the AAPCS (its stage C): the next core register
/// (NCRN), the next stacked argument address (NSAA), and the `s` registers
/// taken (all of them once a float went to the stack).
#[derive(Clone, Copy, Debug, Default)]
struct ArmState {
    ncrn: u32,
    nsaa: u32,
    s: u16,
}

impl ArmState {
    /// Where [`ArmState::integer`] would put an integer, taking nothing.
    fn peek(&self, t: T) -> ArmLoc {
        let mut copy = *self;
        copy.integer(t)
    }

    fn stack(&mut self, size: u32, align: u32) -> u32 {
        self.nsaa = self.nsaa.next_multiple_of(align);
        self.nsaa += size;
        self.nsaa - size
    }

    /// An integer of 4 or 8 bytes (an `i64` in an even pair of registers,
    /// never split, else 8 bytes of the stack at a multiple of 8).
    fn integer(&mut self, t: T) -> ArmLoc {
        if t != T::I64 {
            if self.ncrn < 4 {
                self.ncrn += 1;
                return ArmLoc::Core(self.ncrn - 1);
            }
            return ArmLoc::Stack(self.stack(4, 4));
        }
        self.ncrn = self.ncrn.next_multiple_of(2);
        if self.ncrn <= 2 {
            self.ncrn += 2;
            return ArmLoc::Core(self.ncrn - 2);
        }
        self.ncrn = 4;
        ArmLoc::Stack(self.stack(8, 8))
    }

    /// The words of an aggregate (`dw`: aligned to 8 bytes, from an even
    /// register and a multiple of 8 on the stack): in the core registers
    /// left, split with the stack when nothing is on the stack yet, else
    /// all on the stack.
    fn words(&mut self, n: u32, dw: bool) -> Vec<ArmLoc> {
        if dw {
            self.ncrn = self.ncrn.next_multiple_of(2).min(4);
        }
        if n <= 4 - self.ncrn || (self.ncrn < 4 && self.nsaa == 0) {
            return (0..n)
                .map(|_| {
                    if self.ncrn < 4 {
                        self.ncrn += 1;
                        ArmLoc::Core(self.ncrn - 1)
                    } else {
                        ArmLoc::Stack(self.stack(4, 4))
                    }
                })
                .collect();
        }
        self.ncrn = 4;
        let at = self.stack(4 * n, if dw { 8 } else { 4 });
        (0..n).map(|i| ArmLoc::Stack(at + 4 * i)).collect()
    }

    /// `n` consecutive float registers of a kind, the lowest free ones:
    /// the number of the first `s` register.
    fn vfp(&mut self, n: u32, double: bool) -> Option<u32> {
        let (step, count) = if double { (2, 2 * n) } else { (1, n) };
        let mask = ((1u32 << count) - 1) as u16;
        let first = (0..=16 - count).step_by(step).find(|&s| self.s & (mask << s) == 0)?;
        self.s |= mask << first;
        Some(first)
    }
}

/// The values of one argument with their places, and its class.
fn arm_argument(t: &Type, types: &Types, at: &mut ArmState, base: bool) -> (Class, Vec<(T, ArmLoc)>) {
    if t.is_float() {
        let ft = scalar(t);
        let bits = if ft == T::F32 { T::I32 } else { T::I64 };
        if base {
            return (Class::Scalar(bits), vec![(bits, at.integer(bits))]);
        }
        if let Some(s) = at.vfp(1, ft == T::F64) {
            return (Class::Scalar(ft), vec![(ft, ArmLoc::Vfp(s))]);
        }
        // No float register left: on the stack, and no later float takes a
        // register. The value travels as its bits, which the backend puts
        // on the stack where the registers of its kind are all taken.
        at.s = u16::MAX;
        let size = ft.bytes();
        return (Class::Scalar(bits), vec![(bits, ArmLoc::Stack(at.stack(size, size)))]);
    }
    if !t.is_record() && !matches!(t, Type::Array(..)) && !t.is_vector() {
        let st = scalar(t);
        return (Class::Scalar(st), vec![(st, at.integer(st))]);
    }
    let size = types.size(t);
    if size == 0 {
        return (Class::Ignore, vec![]);
    }
    if !base && let Some((ft, n)) = arm_hfa(t, types) {
        let step = if ft == T::F64 { 2 } else { 1 };
        if let Some(s) = at.vfp(n, ft == T::F64) {
            let pieces: Vec<(T, u32)> = (0..n).map(|i| (ft, i * ft.bytes())).collect();
            let values = (0..n).map(|i| (ft, ArmLoc::Vfp(s + step * i))).collect();
            return (Class::Pieces(pieces), values);
        }
        // Whole on the stack, in words, aligned as its members.
        at.s = u16::MAX;
        let first = at.stack(size as u32, ft.bytes());
        let pieces = arm_words(size);
        let values = pieces.iter().map(|&(w, off)| (w, ArmLoc::Stack(first + off))).collect();
        return (Class::Pieces(pieces), values);
    }
    let pieces = arm_words(size);
    let places = at.words(pieces.len() as u32, types.align(t) >= 8);
    let values = pieces.iter().zip(places).map(|(&(w, _), p)| (w, p)).collect();
    (Class::Pieces(pieces), values)
}

/// The result of a function on ARMv7: in r0 (r0 and r1), s0 or d0, a
/// homogeneous aggregate in s0 to s3 or d0 to d3, any other aggregate of at
/// most 4 bytes in r0 and a larger one in memory, its address in r0. With
/// `base` (a function with variable arguments), floats are in r0 and r1 as
/// their bits and no aggregate is homogeneous.
fn arm_result(ret: &Type, types: &Types, base: bool) -> Class {
    match ret {
        Type::Void => Class::Ignore,
        t if t.is_float() && base => Class::Scalar(if scalar(t) == T::F32 { T::I32 } else { T::I64 }),
        t if t.is_record() || matches!(t, Type::Array(..)) || t.is_vector() => {
            let size = types.size(t);
            match arm_hfa(t, types).filter(|_| !base) {
                _ if size == 0 => Class::Ignore,
                Some((ft, n)) => Class::Pieces(arm_hfa_result(ft, n)),
                None if size <= 4 => Class::Pieces(vec![(T::I32, 0)]),
                None => Class::Indirect,
            }
        }
        t => Class::Scalar(scalar(t)),
    }
}

/// Where the ARMv7 backend puts the values of an argument list of the IR,
/// in their order (its own AAPCS-VFP for scalars): integers in r0 to r3, an
/// `i64` in an even pair, never split; an `f32` in the first free `s`
/// register, an `f64` in the first free `d`; then the stack.
pub fn arm_backend_places(values: &[T]) -> Vec<ArmLoc> {
    let mut at = ArmState::default();
    values
        .iter()
        .map(|&t| match t {
            T::F32 | T::F64 => match at.vfp(1, t == T::F64) {
                Some(s) => ArmLoc::Vfp(s),
                None => {
                    at.s = u16::MAX;
                    let size = t.bytes();
                    ArmLoc::Stack(at.stack(size, size))
                }
            },
            T::I64 => at.integer(T::I64),
            _ => at.integer(T::I32),
        })
        .collect()
}

/// AAPCS-VFP (ARMv7 Linux, hard float), as the AAPCS has it: integers in r0
/// to r3, a `long long` in an even pair or 8 bytes of the stack at a
/// multiple of 8; a `float` in the lowest free of s0 to s15 (filling the hole
/// a `double` leaves), a `double` in the lowest free of d0 to d7, a
/// homogeneous aggregate in as many consecutive registers of its kind; a
/// float that does not find its registers goes to the stack, and no later
/// float takes a register. Any other aggregate goes by value, in words,
/// from an even register when it is aligned to 8: in the core registers
/// left, split with the stack when nothing is there yet, else whole on the
/// stack. The result is in r0 (r0 and r1), s0, d0, s0 to s3 or d0 to d3 for
/// a homogeneous aggregate, r0 for another of at most 4 bytes, else in
/// memory through the address in r0.
///
/// The backend places the values of the IR in their order with the same
/// rules for scalars, so the values are given in another order than that
/// of the parameters ([`Sig::order`]): those in core registers by register,
/// those in float registers by register, then those on the stack by
/// address, as integers (a float as its bits, which the backend puts on the
/// stack once the core registers are full). Values the callee ignores fill
/// the registers and words no argument takes below one that does
/// ([`Sig::pads`], all before the first parameter).
///
/// A function with variable arguments (`named`) follows the base standard
/// for every argument and its result: floats in the core registers and on
/// the stack as their bits, no homogeneous aggregate; the values are then
/// in their order, the pads of a parameter before it. Every function does
/// with soft float (Android, [`Types::soft_float`]).
fn signature_aapcs(params: &[Type], ret: &Type, types: &Types, named: Option<usize>) -> Sig {
    let base = named.is_some() || types.soft_float;
    let mut why = None;
    let ret_class = arm_result(ret, types, base);
    let sret = ret_class == Class::Indirect;
    let (ir_ret, extra_rets) = match &ret_class {
        Class::Ignore => (None, vec![]),
        Class::Scalar(t) => (Some(*t), vec![]),
        Class::Pieces(p) => (Some(p[0].0), p[1..].iter().map(|x| x.0).collect()),
        _ => (Some(T::Ptr), vec![]),
    };
    let mut at = ArmState::default();
    // Every value in the order of the parameters, with its place.
    let mut values: Vec<(T, ArmLoc)> = vec![];
    if sret {
        values.push((T::Ptr, at.integer(T::Ptr)));
    }
    let mut classes = vec![];
    let (mut named_at, mut named_backend) = (None, None);
    // In the base standard: the values and pads of each parameter, in order.
    let mut inline: Vec<(Vec<T>, Vec<T>)> = vec![];
    let mut backend = ArmState::default();
    if sret {
        backend.integer(T::Ptr);
    }
    for (i, p) in params.iter().enumerate() {
        if named == Some(i) {
            named_at = Some(at);
            named_backend = Some(backend);
        }
        if why.is_none() && types.align(p) > 8 && (p.is_record() || matches!(p, Type::Array(..))) {
            why = Some("a structure aligned to more than 8 bytes passed by value".to_string());
        }
        let (c, vs) = arm_argument(p, types, &mut at, base);
        if base {
            // Values the callee ignores until the backend would put the
            // next one where the AAPCS has it: an odd register before an
            // aggregate aligned to 8, the registers left before one that
            // goes whole to the stack, a word of the stack before one
            // aligned to 8 there.
            let mut pad = vec![];
            if let Some(&(t, want)) = vs.first() {
                while pad.len() < 8 && backend.peek(t) != want {
                    pad.push(T::I32);
                    backend.integer(T::I32);
                }
                debug_assert_eq!(backend.peek(t), want);
            }
            for &(t, _) in &vs {
                backend.integer(t);
            }
            inline.push((pad, vs.iter().map(|v| v.0).collect()));
        }
        values.extend(vs);
        classes.push(c);
    }
    // In the base standard, the registers and the stack the backend gives
    // the named values, after which the variable arguments are.
    let named_at = if base { named_backend.unwrap_or(backend) } else { named_at.unwrap_or(at) };
    let regs_used = (named_at.ncrn as usize, named_at.s.count_ones() as usize);
    if base {
        let mut ir_params = if sret { vec![T::Ptr] } else { vec![] };
        let mut pads = vec![];
        let mut named_values = None;
        for (i, (pad, vs)) in inline.into_iter().enumerate() {
            if named == Some(i) {
                named_values = Some(ir_params.len());
            }
            ir_params.extend(&pad);
            ir_params.extend(vs);
            pads.push(pad);
        }
        let named_values = named_values.unwrap_or(ir_params.len()) - usize::from(sret);
        return Sig {
            pads,
            params: classes,
            ret: ret_class,
            sret,
            ir_params,
            ir_ret,
            extra_rets,
            c_abi: why,
            named_values,
            regs_used,
            order: vec![],
            doublewords: vec![],
            stack_bytes: named_at.nsaa,
        };
    }
    // The order of the IR: the values in core registers, those in float
    // registers, then those on the stack, each group by place, with what
    // fills the holes below each value.
    enum Item {
        Value(usize),
        Pad(T),
    }
    let mut ir: Vec<Item> = vec![];
    let by = |key: fn(ArmLoc) -> Option<u32>| {
        let mut v: Vec<(u32, usize)> = values.iter().enumerate().filter_map(|(i, x)| Some((key(x.1)?, i))).collect();
        v.sort();
        v
    };
    let mut r = 0;
    for (reg, i) in by(|l| if let ArmLoc::Core(r) = l { Some(r) } else { None }) {
        while r < reg {
            ir.push(Item::Pad(T::I32));
            r += 1;
        }
        ir.push(Item::Value(i));
        r += if values[i].0 == T::I64 { 2 } else { 1 };
    }
    let mut s_taken = 0u16;
    for (s, i) in by(|l| if let ArmLoc::Vfp(s) = l { Some(s) } else { None }) {
        for hole in 0..s {
            if s_taken & (1 << hole) == 0 {
                ir.push(Item::Pad(T::F32));
                s_taken |= 1 << hole;
            }
        }
        s_taken |= if values[i].0 == T::F64 { 3 << s } else { 1 << s };
        ir.push(Item::Value(i));
    }
    let stacked = by(|l| if let ArmLoc::Stack(at) = l { Some(at) } else { None });
    if !stacked.is_empty() {
        while r < 4 {
            ir.push(Item::Pad(T::I32));
            r += 1;
        }
    }
    let mut word = 0;
    for (off, i) in stacked {
        while word < off {
            ir.push(Item::Pad(T::I32));
            word += 4;
        }
        ir.push(Item::Value(i));
        word += if values[i].0 == T::I64 { 8 } else { 4 };
    }
    // The natural order: the address of the result, the pads, the values
    // of the parameters.
    let npads = ir.iter().filter(|x| matches!(x, Item::Pad(_))).count();
    let first = usize::from(sret);
    let natural = |i: usize| if i < first { i } else { i + npads };
    let mut order = vec![0; ir.len()];
    let mut ir_params = vec![];
    let mut pad_list = vec![];
    for (at, item) in ir.iter().enumerate() {
        match *item {
            Item::Value(i) => {
                order[natural(i)] = at;
                ir_params.push(values[i].0);
            }
            Item::Pad(t) => {
                order[first + pad_list.len()] = at;
                pad_list.push(t);
                ir_params.push(t);
            }
        }
    }
    debug_assert!({
        let placed = arm_backend_places(&ir_params);
        values.iter().enumerate().all(|(i, v)| placed[order[natural(i)]] == v.1)
    });
    let identity = order.iter().enumerate().all(|(k, &at)| k == at);
    let mut pads = vec![vec![]; classes.len()];
    if let Some(p) = pads.first_mut() {
        *p = pad_list;
    }
    Sig {
        pads,
        params: classes,
        ret: ret_class,
        sret,
        named_values: ir_params.len() - first,
        ir_params,
        ir_ret,
        extra_rets,
        c_abi: why,
        regs_used,
        order: if identity { vec![] } else { order },
        doublewords: vec![],
        stack_bytes: named_at.nsaa,
    }
}

/// ARMv7: where each value of the argument list of a signature is, taken in
/// the order of the parameters (the address of the result, the pads, the
/// values of each [`Class`]), as the backend places the list of the IR.
pub fn arm_places(sig: &Sig) -> Vec<(T, ArmLoc)> {
    let places = arm_backend_places(&sig.ir_params);
    let at = |k: usize| if sig.order.is_empty() { k } else { sig.order[k] };
    (0..sig.ir_params.len()).map(|k| (sig.ir_params[at(k)], places[at(k)])).collect()
}

/// The Microsoft convention: one value for each argument.
fn signature_win64(params: &[Type], ret: &Type, types: &Types) -> Sig {
    let (ret_class, ir_ret, extra_rets) = result(ret, Conv::Win64, types);
    let c_abi = classify(ret, Conv::Win64, types, Pass::Result).1;
    let sret = ret_class == Class::Indirect;
    let mut ir_params = if sret { vec![T::Ptr] } else { vec![] };
    let mut classes = vec![];
    for p in params {
        let c = classify(p, Conv::Win64, types, Pass::Named).0;
        match &c {
            Class::Ignore | Class::X87 => {}
            Class::Scalar(t) => ir_params.push(*t),
            // A vector of one float or double: that float.
            Class::Pieces(ps) if ps[..] == [(T::F32, 0)] || ps[..] == [(T::F64, 0)] => ir_params.push(ps[0].0),
            Class::Pieces(_) => ir_params.push(T::I64),
            Class::Stack(words) => ir_params.extend(std::iter::repeat_n(T::I64, *words as usize)),
            Class::Indirect | Class::Narrow(_) | Class::Right(_) => ir_params.push(T::Ptr),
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
        c_abi,
        named_values,
        order: vec![],
        doublewords: vec![],
        stack_bytes: 0,
    }
}

/// A function with variable arguments of Windows on ARM64: every value an
/// integer, named or not (see the module). The result is returned as by any
/// function.
fn signature_win_arm64_variadic(params: &[Type], ret: &Type, types: &Types) -> Sig {
    let conv = Conv::WinArm64;
    let mut sig = signature(&[], ret, conv, types, None, false);
    let (mut classes, mut pads) = (vec![], vec![]);
    for p in params {
        let c = classify(p, conv, types, Pass::Variable).0;
        // An `__int128` at an even place.
        let odd = (sig.ir_params.len() - usize::from(sig.sret)) % 2 == 1;
        let pad = if as_int128(p, conv) && odd { vec![T::I64] } else { vec![] };
        sig.ir_params.extend(&pad);
        pads.push(pad);
        match &c {
            Class::Ignore | Class::X87 => {}
            Class::Scalar(t) => sig.ir_params.push(if t.is_float() { T::I64 } else { *t }),
            Class::Pieces(pieces) => sig.ir_params.extend(pieces.iter().map(|_| T::I64)),
            Class::Stack(words) => sig.ir_params.extend(std::iter::repeat_n(T::I64, *words as usize)),
            Class::Indirect | Class::Narrow(_) | Class::Right(_) => sig.ir_params.push(T::Ptr),
        }
        classes.push(c);
    }
    sig.named_values = sig.ir_params.len() - usize::from(sig.sret);
    sig.regs_used = (sig.named_values.min(8), 0);
    sig.pads = pads;
    sig.params = classes;
    sig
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
    // The bytes of the stack taken, and those the named parameters take.
    let mut stack = 0u32;
    let mut named_stack = None;
    let mut c_abi = None;
    for (i, p) in params.iter().enumerate() {
        let mut pad = vec![];
        if named == Some(i) {
            named_values = ir_params.len() - usize::from(sret);
            regs_used = (ni, nf);
            named_stack = Some(stack);
            if fill {
                pad.extend(std::iter::repeat_n(T::I64, 8 - ni));
                pad.extend(std::iter::repeat_n(T::F64, 8 - nf));
            }
        }
        let variable = named.is_some_and(|n| i >= n);
        let mut c = classify(p, conv, types, if variable { Pass::Variable } else { Pass::Named }).0;
        // Each value on the stack at a multiple of its size.
        let on_stack = |stack: &mut u32, t: T| *stack = stack.next_multiple_of(t.bytes()) + t.bytes();
        let mut in_regs = true;
        match &mut c {
            Class::Ignore | Class::X87 => {}
            // A variable argument: 8 bytes of stack.
            Class::Scalar(t) if variable => {
                if !t.is_float() && *t != T::Ptr {
                    *t = T::I64;
                }
                in_regs = false;
            }
            _ if variable => in_regs = false,
            Class::Scalar(t) if t.is_float() => {
                in_regs = nf < 8;
                nf = (nf + 1).min(8);
            }
            Class::Scalar(t) => {
                if ni < 8 {
                    ni += 1;
                } else {
                    // On the stack: its own size.
                    *t = mem_type(p);
                    in_regs = false;
                }
            }
            Class::Pieces(pieces) => {
                let float = in_sse(pieces[0].0);
                let n = if float { &mut nf } else { &mut ni };
                if *n + pieces.len() <= 8 {
                    *n += pieces.len();
                } else {
                    // Whole on the stack, and its registers stay unused.
                    pad.extend(std::iter::repeat_n(if float { T::F64 } else { T::I64 }, 8 - *n));
                    *n = 8;
                    in_regs = false;
                }
            }
            Class::Stack(_) => in_regs = false,
            Class::Indirect | Class::Narrow(_) | Class::Right(_) => {
                in_regs = ni < 8;
                ni = (ni + 1).min(8);
            }
        }
        if !in_regs {
            // Two bytes of the stack there, which no value of the IR has.
            if !variable
                && c != Class::Ignore
                && (p.is_half() || matches!(&c, Class::Pieces(ps) if ps.iter().any(|x| half_at(p, x.1, types))))
            {
                c_abi = Some("a float of 16 bits on the stack".into());
            }
            // An `__int128` on the stack is at a multiple of 16 bytes.
            if as_int128(p, conv) && stack.next_multiple_of(8) % 16 == 8 {
                pad.push(T::I64);
                on_stack(&mut stack, T::I64);
            }
            match &c {
                Class::Scalar(t) => on_stack(&mut stack, *t),
                Class::Pieces(pieces) => pieces.iter().for_each(|x| on_stack(&mut stack, x.0)),
                Class::Stack(words) => (0..*words).for_each(|_| on_stack(&mut stack, T::I64)),
                Class::Indirect | Class::Narrow(_) | Class::Right(_) => on_stack(&mut stack, T::Ptr),
                Class::Ignore | Class::X87 => {}
            }
        }
        ir_params.extend(&pad);
        match &c {
            Class::Ignore | Class::X87 => {}
            Class::Scalar(t) => ir_params.push(*t),
            Class::Pieces(pieces) => ir_params.extend(pieces.iter().map(|x| x.0)),
            Class::Stack(words) => ir_params.extend(std::iter::repeat_n(T::I64, *words as usize)),
            Class::Indirect | Class::Narrow(_) | Class::Right(_) => ir_params.push(T::Ptr),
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
        c_abi,
        pads,
        named_values,
        regs_used,
        order: vec![],
        doublewords: vec![],
        stack_bytes: named_stack.unwrap_or(stack),
    }
}

/// Where a value of the IR lands in the C convention: the register of its
/// kind, or a word of the stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    Gpr(usize),
    Fpr(usize),
    /// AArch64 Linux: the high 64 bits of a vector register, where a
    /// `long double` of 128 bits has its high half; x86-64: of a register of
    /// SSE, where a vector of 16 bytes has its high half.
    FprHigh(usize),
    Stack(usize),
}

/// Follows the arguments of a function to their places, one after the
/// other, on the targets whose functions with variable arguments receive
/// every register ([`variadic_params`]): x86-64, AArch64 and s390x.
pub struct Slots {
    conv: Conv,
    gprs: usize,
    fprs: usize,
    words: usize,
}

impl Slots {
    pub fn new(conv: Conv) -> Slots {
        Slots { conv, gprs: 0, fprs: 0, words: 0 }
    }

    /// The place of a scalar: the next register of its kind, or the next
    /// word of the stack.
    pub fn scalar(&mut self, t: T) -> Slot {
        let (gprs, fprs) = arg_regs(self.conv);
        let (count, limit) = if t.is_float() { (&mut self.fprs, fprs) } else { (&mut self.gprs, gprs) };
        if *count < limit {
            *count += 1;
            return if t.is_float() { Slot::Fpr(*count - 1) } else { Slot::Gpr(*count - 1) };
        }
        Slot::Stack(self.stack(1))
    }

    /// The registers of the pieces of an aggregate; `None` when the
    /// registers left are too few for all of them: it then goes whole to
    /// the stack ([`Slots::stack`]), and on AArch64 no later argument takes
    /// a register of the kinds it wanted.
    pub fn pieces(&mut self, pieces: &[T]) -> Option<Vec<Slot>> {
        let (gprs, fprs) = arg_regs(self.conv);
        let floats = pieces.iter().filter(|t| t.is_float()).count();
        let ints = pieces.len() - floats;
        if self.gprs + ints <= gprs && self.fprs + floats <= fprs {
            return Some(pieces.iter().map(|&t| self.scalar(t)).collect());
        }
        if self.conv.sret_apart() {
            if ints > 0 {
                self.gprs = gprs;
            }
            if floats > 0 {
                self.fprs = fprs;
            }
        }
        None
    }

    /// Leaves no float register to the arguments that follow.
    pub fn no_more_floats(&mut self) {
        self.fprs = arg_regs(self.conv).1;
    }

    /// The places of the two doublewords of an `__int128`: two integer
    /// registers, an even pair on AArch64; else 16 bytes of the stack at a
    /// multiple of 16, and on AArch64 no later argument takes an integer
    /// register (on x86-64 they may).
    pub fn int128(&mut self) -> [Slot; 2] {
        let gprs = arg_regs(self.conv).0;
        if self.conv.sret_apart() {
            self.gprs = self.gprs.next_multiple_of(2).min(gprs);
        }
        if self.gprs + 2 <= gprs {
            self.gprs += 2;
            return [Slot::Gpr(self.gprs - 2), Slot::Gpr(self.gprs - 1)];
        }
        if self.conv.sret_apart() {
            self.gprs = gprs;
        }
        self.words = self.words.next_multiple_of(2);
        let first = self.stack(2);
        [Slot::Stack(first), Slot::Stack(first + 1)]
    }

    /// AArch64 Linux: the places of the halves of `n` values of `long
    /// double` of 128 bits (one, or a homogeneous aggregate of them): a
    /// vector register each, both halves in it, when enough are left; else
    /// the stack from a multiple of 16 bytes, and no later float takes a
    /// register. x86-64: those of a vector of 16 bytes, or of a `long
    /// double` of 128 bits on Android (`n` is 1), so.
    pub fn quads(&mut self, n: usize) -> Vec<[Slot; 2]> {
        let fprs = arg_regs(self.conv).1;
        if self.fprs + n <= fprs {
            self.fprs += n;
            return (self.fprs - n..self.fprs).map(|j| [Slot::Fpr(j), Slot::FprHigh(j)]).collect();
        }
        self.fprs = fprs;
        self.words = self.words.next_multiple_of(2);
        let first = self.stack(2 * n);
        (0..n).map(|k| [Slot::Stack(first + 2 * k), Slot::Stack(first + 2 * k + 1)]).collect()
    }

    /// Takes `n` words of the stack: the index of the first.
    pub fn stack(&mut self, n: usize) -> usize {
        self.words += n;
        self.words - n
    }

    /// Takes `n` words of the stack, from a multiple of 16 bytes with
    /// `even` (x86-64: a value aligned to 16 bytes, a `long double` of x87
    /// or a structure).
    pub fn stack_from(&mut self, n: usize, even: bool) -> usize {
        if even {
            self.words = self.words.next_multiple_of(2);
        }
        self.stack(n)
    }

    /// The integer registers, float registers and words of the stack taken.
    pub fn taken(&self) -> (usize, usize, usize) {
        (self.gprs, self.fprs, self.words)
    }
}

/// The signature of the IR of a function with variable arguments: every
/// integer register, then every float register. It reads what it was given
/// on the stack from the address of those arguments
/// ([`ryvex_ir::Inst::StackArgs`]), as many words as there are; a call
/// passes the words it needs after the registers, by the index
/// [`variadic_index`] gives them. Not for the targets whose `va_list` is a
/// pointer, see [`variadic_words`]. On AArch64 Linux and x86-64 each float
/// register is two `f64`, its low and high halves ([`fpr_halves`]).
pub fn variadic_params(conv: Conv) -> Vec<T> {
    let (gprs, fprs) = arg_regs(conv);
    let mut v = vec![T::I64; gprs];
    v.extend(std::iter::repeat_n(T::F64, fprs * fpr_halves(conv)));
    v
}

/// The values of the IR of a float register among [`variadic_params`]: 2
/// on AArch64 Linux, whose vector registers hold a `long double` of 128
/// bits whole, and on x86-64, whose registers of SSE hold a vector of 16
/// bytes whole, or a `long double` of 128 bits on Android (the parameters
/// are [`ryvex_ir::Function::quads`]), else 1.
pub fn fpr_halves(conv: Conv) -> usize {
    if matches!(conv, Conv::Aapcs64 | Conv::SysV) { 2 } else { 1 }
}

/// The index, in [`variadic_params`], of a slot: past them for a word of
/// the stack, in the arguments of a call.
pub fn variadic_index(slot: Slot, conv: Conv) -> usize {
    let (gprs, fprs) = arg_regs(conv);
    let halves = fpr_halves(conv);
    match slot {
        Slot::Gpr(i) => i,
        Slot::Fpr(i) => gprs + halves * i,
        Slot::FprHigh(i) => gprs + halves * i + 1,
        Slot::Stack(i) => gprs + halves * fprs + i,
    }
}

pub fn gpr_count(conv: Conv) -> usize {
    arg_regs(conv).0
}

pub fn fpr_count(conv: Conv) -> usize {
    arg_regs(conv).1
}

/// The signature of the IR of a function with variable arguments on the
/// targets whose `va_list` is a pointer, see [`variadic_words`].
#[derive(Clone, Debug, PartialEq)]
pub struct Words {
    pub params: Vec<T>,
    /// The index of the first word of variable arguments the function
    /// receives in a register, and the number of them: those of the
    /// argument registers the named parameters leave. The others are on
    /// the stack, after the named parameters there: a call passes them
    /// after these, as many as it needs.
    pub first: usize,
    pub count: usize,
    /// The index of each value of the named parameters, taken in their
    /// order (as [`Sig::order`]).
    pub order: Vec<usize>,
    /// The type of a word: `i64`, or `i32` on i686, RISC-V 32 and ARMv7.
    pub word: T,
    /// The bytes right below the arguments on the stack where the function
    /// saves the words of the registers ([`ryvex_ir::Inst::StackArgs`]):
    /// the room of the argument registers of the convention.
    pub below: u32,
    /// Where `va_start` points, in bytes from the arguments on the stack:
    /// the first word of the registers (below them, a negative number), or
    /// the first word of the stack after the named parameters. The words of
    /// the registers follow it there, each where the convention keeps its
    /// register.
    pub start: i32,
    /// Whether the first word is at an odd multiple of 8 bytes, see
    /// [`va_even`].
    pub odd: bool,
}

/// The signature of the IR of a function with variable arguments on the
/// targets whose `va_list` is a pointer: the values of its named parameters
/// (`named` maps them alone), then the words of variable arguments of the
/// registers they leave ([`Words`]). The function saves those words right
/// below its arguments on the stack, which follow them: `va_list` walks
/// the variable arguments in the memory the convention has them in, as
/// many as a caller gives.
///
/// Windows: the positions after the named values, of the four (x86-64,
/// below which the caller leaves 32 bytes for them) or of x0 to x7 (ARM64).
/// Apple Silicon: values fill the argument registers left, which hold no
/// variable argument; the words are all on the stack. RISC-V and LoongArch:
/// the integer registers the named parameters leave, then the stack. MIPS:
/// the positions left of the eight, then the stack. PowerPC: the
/// doublewords after those of the named parameters, in registers up to the
/// eighth (the caller leaves room for the eight below the arguments); the
/// floats of the named parameters that have no index among their own
/// doublewords come after the words. SPARC64: the positions left of the
/// six, whose room the caller leaves too.
///
/// i686, RISC-V 32 and ARMv7: the words have 4 bytes: on i686 all are on the
/// stack after the named parameters; on RISC-V 32 and ARMv7, the integer
/// registers they leave come first ([`area_words`]).
pub fn variadic_words(conv: Conv, named: &Sig) -> Words {
    let values = named.ir_params.len();
    let regs = named.regs_used.0;
    // The room below the arguments on the stack, the size of a word, and
    // the registers of the words.
    let (below, size, total) = match conv {
        Conv::Win64 => (32, 8, 4),
        Conv::WinArm64 | Conv::Lp64d | Conv::La64 | Conv::N64 | Conv::Elfv2 | Conv::Elfv1 => (64, 8, 8),
        Conv::V9 => (48, 8, 6),
        Conv::Ilp32d => (32, 4, 8),
        Conv::AapcsVfp => (16, 4, 4),
        _ => (0, if conv == Conv::I386 { 4 } else { 8 }, 0),
    };
    // The registers the named parameters take, in words: positions where
    // the convention counts them so.
    let taken = match conv {
        Conv::Win64 | Conv::N64 | Conv::V9 => values,
        // The hidden pointer is in x8, not among them.
        Conv::WinArm64 => values - usize::from(named.sret),
        _ => regs,
    }
    .min(total);
    let count = total - taken;
    let start = if count > 0 {
        size * taken as i32 - below as i32
    } else {
        match conv {
            Conv::Win64 => 8 * (values as i32 - 4),
            Conv::WinArm64 => 8 * (values - usize::from(named.sret)) as i32 - 64,
            Conv::N64 => 8 * (values as i32 - 8),
            Conv::V9 => 8 * (values as i32 - 6),
            Conv::Elfv2 | Conv::Elfv1 => 8 * (regs as i32 - 8),
            Conv::Apple64 => named.stack_bytes.next_multiple_of(8) as i32,
            _ => named.stack_bytes as i32,
        }
    };
    // Whether the first word is at an odd place of the arguments (an odd
    // register or word of the stack), which is then at an odd multiple of 8
    // bytes: `va_arg` finds an `__int128` at a multiple of 16 there
    // ([`va_even`]).
    let odd = size == 8 && start.rem_euclid(16) == 8;
    if conv.words32() {
        let mut params = named.ir_params.clone();
        params.extend(std::iter::repeat_n(T::I32, count));
        let order = (0..values).collect();
        return Words { params, first: values, count, order, word: T::I32, below, start, odd: false };
    }
    if matches!(conv, Conv::Elfv2 | Conv::Elfv1) {
        let first = regs;
        let end = first.max(8);
        let order = elfv2_order(&named.doublewords, first, end);
        let mut params = vec![T::I64; order.iter().map(|i| i + 1).max().unwrap_or(0).max(end)];
        for (k, &at) in order.iter().enumerate() {
            params[at] = named.ir_params[named.order[k]];
        }
        return Words { params, first, count: end - first, order, word: T::I64, below, start, odd: false };
    }
    let mut v = named.ir_params.clone();
    if conv == Conv::Apple64 {
        v.extend(std::iter::repeat_n(T::I64, 8 - named.regs_used.0));
        v.extend(std::iter::repeat_n(T::F64, 8 - named.regs_used.1));
    }
    let first = v.len();
    v.extend(std::iter::repeat_n(T::I64, count));
    Words { params: v, first, count, order: (0..values).collect(), word: T::I64, below, start, odd }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{DOUBLE, INT, IntKind, LONG, Member, Packing, Record};

    fn rec(types: &mut Types, members: Vec<Type>) -> Type {
        let id = types.records.len() as u32;
        types.records.push(Record {
            tag: None,
            union: false,
            fields: vec![],
            size: 0,
            align: 1,
            natural_align: 1,
            complete: false,
        });
        let members = members.into_iter().map(|t| Member::new(Some("m".into()), t)).collect();
        types.layout(id, members, Packing::default());
        Type::Record(id)
    }

    /// `_Complex` numbers where they are not passed or returned as the
    /// structure of their two parts.
    #[test]
    fn complex_numbers() {
        let complex = |t: &Type| Type::complex(t).unwrap();
        let (float, double, wide) = (complex(&Type::Float), complex(&DOUBLE), complex(&Type::Double(true)));
        let int = complex(&INT);
        let types = |quad, x87| Types { quad, x87, ..Types::default() }.with_complex();
        let plain = types(false, false);
        let class = |t: &Type, conv, types: &Types, pass| classify(t, conv, types, pass).0;
        let pieces = |ps: &[(T, u32)]| Class::Pieces(ps.to_vec());
        // x86-64: a `_Complex float` in one register, one of x87 in memory,
        // but in st0 and st1 as a result.
        let x87 = types(true, true);
        assert_eq!(class(&float, Conv::SysV, &x87, Pass::Named), pieces(&[(T::F64, 0)]));
        assert_eq!(class(&double, Conv::SysV, &x87, Pass::Result), pieces(&[(T::F64, 0), (T::F64, 8)]));
        assert_eq!(class(&wide, Conv::SysV, &x87, Pass::Result), Class::X87);
        assert_eq!(class(&wide, Conv::SysV, &x87, Pass::Named), Class::Indirect);
        // i686: eight bytes in edx and eax, more in memory.
        assert_eq!(class(&float, Conv::I386, &x87, Pass::Result), pieces(&[(T::I64, 0)]));
        assert_eq!(class(&double, Conv::I386, &x87, Pass::Result), Class::Indirect);
        // s390x: always by address.
        for t in [&float, &double, &int] {
            assert_eq!(class(t, Conv::S390x, &types(true, false), Pass::Named), Class::Indirect);
            assert_eq!(class(t, Conv::S390x, &types(true, false), Pass::Result), Class::Indirect);
        }
        // RISC-V: two of 128 bits by address, the others as a structure.
        let quad = types(true, false);
        assert_eq!(class(&wide, Conv::Lp64d, &quad, Pass::Named), Class::Indirect);
        assert_eq!(class(&float, Conv::Lp64d, &quad, Pass::Named), pieces(&[(T::F32, 0), (T::F32, 4)]));
        // A structure of one `_Complex` integer alone: two registers, if two
        // are left.
        let mut t = types(true, false);
        let alone = rec(&mut t, vec![int.clone()]);
        assert_eq!(class(&int, Conv::Lp64d, &t, Pass::Named), pieces(&[(T::I64, 0)]));
        assert_eq!(class(&alone, Conv::Lp64d, &t, Pass::Named), pieces(&[(T::I32, 0), (T::I32, 4)]));
        assert_eq!(class(&alone, Conv::Lp64d, &t, Pass::Variable), pieces(&[(T::I64, 0)]));
        assert_eq!(class(&alone, Conv::Aapcs64, &t, Pass::Named), pieces(&[(T::I64, 0)]));
        let sig = signature(&vec![alone; 5], &INT, Conv::La64, &t, None, false);
        assert_eq!(sig.params[3], pieces(&[(T::I32, 0), (T::I32, 4)]));
        assert_eq!(sig.params[4], pieces(&[(T::I64, 0)]));
        // PowerPC64: two arguments, variable ones too, and two results.
        let four = [INT, float.clone(), int.clone()];
        let parts = [INT, Type::Float, Type::Float, INT, INT];
        assert_eq!(params_apart(&four, Conv::Elfv2), parts);
        assert!(complex_apart(&INT, Conv::Elfv1, true) && complex_results(&INT, Conv::Elfv1));
        assert_eq!(class(&float, Conv::Elfv2, &plain, Pass::Result), pieces(&[(T::F32, 0), (T::F32, 4)]));
        // MIPS64: two arguments of the floats alone, but one of two `float`
        // among variable arguments.
        assert_eq!(params_apart(&four, Conv::N64), [INT, Type::Float, Type::Float, int.clone()]);
        assert!(!complex_apart(&Type::Float, Conv::N64, true) && complex_apart(&DOUBLE, Conv::N64, true));
        assert_eq!(class(&double, Conv::N64, &quad, Pass::Result), pieces(&[(T::F64, 0), (T::F64, 8)]));
        assert_eq!(class(&wide, Conv::N64, &quad, Pass::Result), Class::Indirect);
        // The others: as the structure.
        for conv in [Conv::Aapcs64, Conv::Win64, Conv::Lp64d, Conv::La64, Conv::V9, Conv::AapcsVfp] {
            assert_eq!(params_apart(&four, conv), four);
        }
    }

    #[test]
    fn structures_of_vectors() {
        let mut t = Types { quad: false, ..Types::default() };
        let v2f = t.vector_of(Type::Float, 2);
        let v4s = t.vector_of(Type::int(IntKind::Short, true), 4);
        let v4f = t.vector_of(Type::Float, 4);
        let one_double = t.vector_of(DOUBLE, 1);
        let pair = rec(&mut t, vec![v2f.clone(), v4s.clone()]);
        let mixed = rec(&mut t, vec![v2f.clone(), LONG]);
        let floats = rec(&mut t, vec![Type::Float, Type::Float, v2f.clone()]);
        let whole = rec(&mut t, vec![v4f.clone()]);
        let two = rec(&mut t, vec![v4f.clone(), v4f.clone()]);
        let five = rec(&mut t, vec![v2f.clone(), v2f.clone(), v2f.clone(), v2f.clone(), v2f.clone()]);
        let odd = rec(&mut t, vec![one_double, LONG]);
        let named = |ty: &Type, conv| classify(ty, conv, &t, Pass::Named);
        let f64s = |offsets: &[u32]| Class::Pieces(offsets.iter().map(|&o| (T::F64, o)).collect());
        // x86-64: a vector of 8 bytes is of the class SSE; one of 16 alone
        // whole in a register of SSE; more than 16 bytes in memory.
        assert_eq!(named(&pair, Conv::SysV), (f64s(&[0, 8]), None));
        assert_eq!(named(&mixed, Conv::SysV), (Class::Pieces(vec![(T::F64, 0), (T::I64, 8)]), None));
        assert_eq!(named(&floats, Conv::SysV), (f64s(&[0, 8]), None));
        assert_eq!(named(&whole, Conv::SysV), (f64s(&[0, 8]), None));
        assert_eq!(quad_members(&whole, Conv::SysV, &t), 1);
        assert_eq!(quad_members(&pair, Conv::SysV, &t), 0);
        assert_eq!(named(&two, Conv::SysV), (Class::Indirect, None));
        // AArch64: homogeneous aggregates of vectors of one size in vector
        // registers, the others as other structures.
        assert_eq!(named(&pair, Conv::Aapcs64), (f64s(&[0, 8]), None));
        assert_eq!(named(&mixed, Conv::Aapcs64), (Class::Pieces(vec![(T::I64, 0), (T::I64, 8)]), None));
        assert_eq!(named(&floats, Conv::Aapcs64), (Class::Pieces(vec![(T::I64, 0), (T::I64, 8)]), None));
        assert_eq!(named(&two, Conv::Aapcs64), (f64s(&[0, 8, 16, 24]), None));
        assert_eq!(quad_members(&two, Conv::Aapcs64, &t), 2);
        assert_eq!(named(&five, Conv::Aapcs64), (Class::Indirect, None));
        // Windows on ARM64 and macOS: whole vectors from the start.
        let wholes = |t: T, n: u32| (Class::Pieces((0..n).map(|k| (t, 16 * k)).collect()), None);
        assert_eq!(named(&two, Conv::WinArm64), wholes(T::Vector(ryvex_ir::Lane::F32), 2));
        assert_eq!(named(&two, Conv::Apple64), wholes(T::Vector(ryvex_ir::Lane::F32), 2));
        assert!(classify(&two, Conv::Apple64, &t, Pass::Variable).1.is_some());
        // Windows on x86-64: by the size alone.
        assert_eq!(named(&whole, Conv::Win64), (Class::Indirect, None));
        // A vector of one double: of the class MEMORY on x86-64, a vector
        // of 8 bytes as the others on AArch64.
        assert_eq!(named(&odd, Conv::SysV), (Class::Indirect, None));
        assert_eq!(named(&odd, Conv::Aapcs64), (Class::Pieces(vec![(T::I64, 0), (T::I64, 8)]), None));
        // Unions: the classes of their members merged on x86-64, whole in
        // a register of SSE for vectors of 16 bytes alone; on AArch64 a
        // homogeneous aggregate of vectors of one size, else integers.
        let union = |t: &mut Types, members: Vec<Type>| {
            let id = t.records.len() as u32;
            t.records.push(Record {
                tag: None,
                union: true,
                fields: vec![],
                size: 0,
                align: 1,
                natural_align: 1,
                complete: false,
            });
            let members = members.into_iter().map(|m| Member::new(Some("m".into()), m)).collect();
            t.layout(id, members, Packing::default());
            Type::Record(id)
        };
        let v4i = t.vector_of(INT, 4);
        let v2i = t.vector_of(INT, 2);
        let floats4 = Type::Array(std::rc::Rc::new(Type::Float), Some(4));
        let quads = union(&mut t, vec![v4f.clone(), v4i.clone()]);
        let split = union(&mut t, vec![v4f.clone(), floats4]);
        let eights = union(&mut t, vec![v2f.clone(), v2i.clone()]);
        let named = |ty: &Type, conv| classify(ty, conv, &t, Pass::Named);
        assert_eq!(named(&quads, Conv::SysV), (f64s(&[0, 8]), None));
        assert_eq!(quad_members(&quads, Conv::SysV, &t), 1);
        assert_eq!(named(&split, Conv::SysV), (f64s(&[0, 8]), None));
        assert_eq!(quad_members(&split, Conv::SysV, &t), 0);
        assert_eq!(quad_members(&quads, Conv::Aapcs64, &t), 1);
        assert_eq!(named(&split, Conv::Aapcs64), (Class::Pieces(vec![(T::I64, 0), (T::I64, 8)]), None));
        assert!(even_pair(&split, Conv::Aapcs64, &t));
        assert_eq!(named(&eights, Conv::Aapcs64), (f64s(&[0]), None));
        assert_eq!(named(&quads, Conv::Apple64), wholes(T::Vector(ryvex_ir::Lane::F32), 1));
        // RISC-V 64 and LoongArch64: integers by size, by reference beyond
        // 16 bytes; PowerPC64: refused with a vector of 16 bytes as an
        // argument, as integers otherwise.
        let ints = |n: u32| Class::Pieces((0..n).map(|k| (T::I64, 8 * k)).collect());
        assert_eq!(named(&pair, Conv::Lp64d), (ints(2), None));
        assert_eq!(named(&quads, Conv::La64), (ints(2), None));
        assert_eq!(named(&two, Conv::Lp64d), (Class::Indirect, None));
        assert!(named(&quads, Conv::Elfv2).1.is_some());
        assert!(named(&whole, Conv::Elfv1).1.is_some());
        assert_eq!(named(&eights, Conv::Elfv2).1, None);
    }

    #[test]
    fn i386() {
        let mut t = Types { ilp32: true, align_cap: 4, ..Types::default() };
        let conv = Conv::I386;
        let llong = Type::int(IntKind::LongLong, true);
        // 12 bytes: three words on the stack, returned in memory.
        let mixed = rec(&mut t, vec![INT, DOUBLE]);
        assert_eq!(t.size(&mixed), 12);
        assert_eq!(
            classify(&mixed, conv, &t, Pass::Named).0,
            Class::Pieces(vec![(T::I32, 0), (T::I32, 4), (T::I32, 8)])
        );
        assert_eq!(classify(&mixed, conv, &t, Pass::Result).0, Class::Indirect);
        // Even an empty structure is returned in memory; as an argument it
        // takes no room.
        let empty = rec(&mut t, vec![]);
        assert_eq!(classify(&empty, conv, &t, Pass::Result).0, Class::Indirect);
        assert_eq!(classify(&empty, conv, &t, Pass::Named).0, Class::Ignore);
        let sig = signature(&[INT, llong, DOUBLE, empty], &mixed, conv, &t, None, false);
        assert!(sig.sret);
        assert_eq!(sig.ir_params, vec![T::Ptr, T::I32, T::I64, T::F64]);
        // The address of the result included.
        assert_eq!(sig.stack_bytes, 24);
    }

    #[test]
    fn riscv32() {
        let mut t = Types { ilp32: true, ..Types::default() };
        let conv = Conv::Ilp32d;
        // A float and an integer: in a float and an integer register when
        // named, in two integer ones when variable.
        let pair = rec(&mut t, vec![Type::Float, INT]);
        assert_eq!(classify(&pair, conv, &t, Pass::Named).0, Class::Pieces(vec![(T::F32, 0), (T::I32, 4)]));
        assert_eq!(classify(&pair, conv, &t, Pass::Variable).0, Class::Pieces(vec![(T::I32, 0), (T::I32, 4)]));
        let double = rec(&mut t, vec![DOUBLE]);
        assert_eq!(classify(&double, conv, &t, Pass::Result).0, Class::Pieces(vec![(T::F64, 0)]));
        // More than 8 bytes: by address, returned in memory.
        let three = rec(&mut t, vec![INT, INT, INT]);
        assert_eq!(classify(&three, conv, &t, Pass::Named).0, Class::Indirect);
        assert_eq!(classify(&three, conv, &t, Pass::Result).0, Class::Indirect);
        assert!(signature(&[INT], &three, conv, &t, None, false).sret);
    }

    #[test]
    fn armv7() {
        let mut t = Types { ilp32: true, ..Types::default() };
        let conv = Conv::AapcsVfp;
        let llong = Type::int(IntKind::LongLong, true);
        let names = |sig: &Sig| -> Vec<String> { arm_places(sig).iter().map(|&(ty, at)| at.name(ty)).collect() };
        // A float fills the hole a double leaves; a homogeneous aggregate
        // takes consecutive registers; the integers have theirs.
        let f3 = rec(&mut t, vec![Type::Float, Type::Float, Type::Float]);
        assert_eq!(arm_hfa(&f3, &t), Some((T::F32, 3)));
        let sig =
            signature(&[DOUBLE, Type::Float, f3.clone(), Type::Float, llong.clone(), INT], &f3, conv, &t, None, false);
        assert_eq!(names(&sig), ["d0", "s2", "s3", "s4", "s5", "s6", "r0:r1", "r2"]);
        // The backend places the core registers first: another order.
        assert_eq!(sig.ir_params, [T::I64, T::I32, T::F64, T::F32, T::F32, T::F32, T::F32, T::F32]);
        // Three floats returned in s0 to s2: two in d0, one in d1.
        assert_eq!((sig.ir_ret, &sig.extra_rets[..], sig.sret), (Some(T::F64), &[T::F32][..], false));
        assert!(sig.c_abi.is_none());
        // A structure aligned to 8 from an even register, split with the
        // stack; r1 left to a value the callee ignores.
        let mixed = rec(&mut t, vec![INT, DOUBLE]);
        assert_eq!(
            classify(&mixed, conv, &t, Pass::Named).0,
            Class::Pieces(vec![(T::I32, 0), (T::I32, 4), (T::I32, 8), (T::I32, 12)])
        );
        assert_eq!(classify(&mixed, conv, &t, Pass::Result).0, Class::Indirect);
        let sig = signature(&[INT, mixed.clone(), INT], &INT, conv, &t, None, false);
        // (The value in r1 first: the values the callee ignores come before
        // the first parameter.)
        assert_eq!(names(&sig), ["r1", "r0", "r2", "r3", "stack+0", "stack+4", "stack+8"]);
        assert_eq!(sig.pads[0], [T::I32]);
        assert_eq!(sig.stack_bytes, 12);
        // At most 4 bytes, returned in r0.
        let small = rec(&mut t, vec![Type::int(IntKind::Short, true), Type::int(IntKind::Char, false)]);
        assert_eq!(classify(&small, conv, &t, Pass::Result).0, Class::Pieces(vec![(T::I32, 0)]));
        // Variable arguments: the base standard for the whole call, floats
        // as their bits in the core registers.
        let sig = signature(&[DOUBLE, INT, DOUBLE], &DOUBLE, conv, &t, Some(2), false);
        assert_eq!(names(&sig), ["r0:r1", "r2", "stack+0:stack+4"]);
        assert_eq!(sig.ir_ret, Some(T::I64));
        let words = variadic_words(conv, &signature(&[DOUBLE, INT], &DOUBLE, conv, &t, Some(2), false));
        // r3 saved right below the arguments on the stack, where `va_start`
        // points.
        assert_eq!((words.below, words.start, words.count), (16, -4, 1));
    }

    #[test]
    fn loongarch() {
        let mut t = Types::default();
        let pair = rec(&mut t, vec![Type::Float, INT]);
        assert_eq!(classify(&pair, Conv::La64, &t, Pass::Named).0, Class::Pieces(vec![(T::F32, 0), (T::I32, 4)]));
        assert_eq!(classify(&pair, Conv::La64, &t, Pass::Variable).0, Class::Pieces(vec![(T::I64, 0)]));
        // A pointer is not the integer of the pair, for RISC-V either.
        for members in [vec![Type::Float, Type::ptr(INT)], vec![Type::ptr(INT), DOUBLE]] {
            let beside = rec(&mut t, members);
            for conv in [Conv::La64, Conv::Lp64d] {
                for pass in [Pass::Named, Pass::Result] {
                    assert_eq!(classify(&beside, conv, &t, pass).0, Class::Pieces(vec![(T::I64, 0), (T::I64, 8)]));
                }
            }
        }
        let big = rec(&mut t, vec![LONG, LONG, LONG]);
        assert_eq!(classify(&big, Conv::La64, &t, Pass::Named), (Class::Indirect, None));
        // No float register left: the structure is in an integer one.
        let mut params = vec![DOUBLE; 8];
        params.push(pair.clone());
        let sig = signature(&params, &pair, Conv::La64, &t, None, false);
        assert_eq!(sig.params[8], Class::Pieces(vec![(T::I64, 0)]));
        assert_eq!((sig.ir_ret, &sig.extra_rets[..], sig.sret), (Some(T::F32), &[T::I32][..], false));
        assert!(sig.c_abi.is_none() && sig.order.is_empty());
        // Packed, the members keep their registers.
        let id = t.records.len() as u32;
        t.records.push(Record {
            tag: None,
            union: false,
            fields: vec![],
            size: 0,
            align: 1,
            natural_align: 1,
            complete: false,
        });
        let members = vec![Member::new(Some("f".into()), Type::Float), Member::new(Some("d".into()), DOUBLE)];
        t.layout(id, members, Packing { packed: true, ..Packing::default() });
        let packed = classify(&Type::Record(id), Conv::La64, &t, Pass::Named).0;
        assert_eq!(packed, Class::Pieces(vec![(T::F32, 0), (T::F64, 4)]));
        // The variable arguments: the seven integer registers left, then
        // the stack.
        let named = signature(&[INT, DOUBLE], &INT, Conv::La64, &t, None, false);
        let words = variadic_words(Conv::La64, &named);
        assert_eq!((words.first, words.count, words.below, words.start), (2, 7, 64, -56));
        assert_eq!(&words.params[..3], [T::I32, T::F64, T::I64]);
        assert!(words.odd);
    }

    #[test]
    fn powerpc() {
        let mut t = Types::default();
        let floats = rec(&mut t, vec![Type::Float, Type::Float]);
        assert_eq!(classify(&floats, Conv::Elfv2, &t, Pass::Named).0, Class::Pieces(vec![(T::F32, 0), (T::F32, 4)]));
        assert_eq!(classify(&floats, Conv::Elfv2, &t, Pass::Variable).0, Class::Pieces(vec![(T::I64, 0)]));
        // Nine doubles are not a homogeneous aggregate: by value in nine
        // doublewords, returned in memory.
        let nine = rec(&mut t, vec![DOUBLE; 9]);
        let Class::Pieces(images) = classify(&nine, Conv::Elfv2, &t, Pass::Named).0 else { panic!() };
        assert!(images.len() == 9 && images.iter().all(|p| p.0 == T::I64));
        assert_eq!(classify(&nine, Conv::Elfv2, &t, Pass::Result).0, Class::Indirect);
        // The integers at the index of their doubleword, the floats at the
        // indices left, in the order of their registers.
        let sig = signature(&[INT, Type::Float, floats.clone(), LONG], &INT, Conv::Elfv2, &t, None, false);
        assert_eq!(sig.doublewords, [Some(0), None, None, None, Some(3)]);
        assert_eq!(sig.order, [0, 1, 2, 4, 3]);
        assert_eq!(sig.ir_params, [T::I64, T::F32, T::F32, T::I64, T::F32]);
        assert_eq!(sig.regs_used, (4, 3));
        assert_eq!(elfv2_order(&[Some(0), None, None, Some(1)], 2, 2), [0, 2, 3, 1]);
        // A variable float: in its doubleword and in a float register.
        let sig = signature(&[LONG, DOUBLE], &INT, Conv::Elfv2, &t, Some(1), false);
        assert_eq!(sig.params[1], Class::Pieces(vec![(T::I64, 0), (T::F64, 0)]));
        assert_eq!(sig.ir_params, [T::I64, T::I64, T::F64]);
        // The fourteenth float has no register: its bits in its doubleword.
        let sig = signature(&[DOUBLE; 14], &INT, Conv::Elfv2, &t, None, false);
        assert_eq!(sig.params[13], Class::Pieces(vec![(T::I64, 0)]));
        assert_eq!(sig.order[13], 13);
        // Seven floats of which five find a register: the doublewords of
        // the others first.
        let seven = rec(&mut t, vec![Type::Float; 7]);
        let mut params = vec![DOUBLE; 8];
        params.push(seven);
        let sig = signature(&params, &INT, Conv::Elfv2, &t, None, false);
        let Class::Pieces(pieces) = &sig.params[8] else { panic!() };
        assert_eq!(pieces[..3], [(T::I64, 16), (T::I64, 24), (T::F32, 0)]);
        assert_eq!(pieces.len(), 7);
        assert!(sig.c_abi.is_none());
        // The words of variable arguments follow the doublewords of the
        // named parameters.
        let named = signature(&[LONG, DOUBLE], &INT, Conv::Elfv2, &t, None, false);
        let words = variadic_words(Conv::Elfv2, &named);
        assert_eq!((words.first, words.count, &words.order[..]), (2, 6, &[0, 1][..]));
        assert_eq!((words.params.len(), words.below, words.start), (8, 64, -48));
        assert_eq!(&words.params[..3], [T::I64, T::F64, T::I64]);
    }

    #[test]
    fn powerpc_big_endian() {
        let mut t = Types { big_endian: true, ..Types::default() };
        let conv = Conv::Elfv2;
        let three = rec(&mut t, vec![Type::Array(std::rc::Rc::new(Type::char_type(false)), Some(3))]);
        // Fewer than 8 bytes: the integer they make, as an argument, a
        // variable one and a result.
        for pass in [Pass::Named, Pass::Variable, Pass::Result] {
            assert_eq!(classify(&three, conv, &t, pass).0, Class::Right(3));
        }
        let ints = rec(&mut t, vec![INT, INT, INT]);
        assert_eq!(classify(&ints, conv, &t, Pass::Named).0, Class::Pieces(vec![(T::I64, 0), (T::I64, 8)]));
        let sig = signature(&[INT, three.clone()], &three, conv, &t, None, false);
        assert_eq!((sig.ir_params, sig.ir_ret, sig.sret), (vec![T::I64, T::I64], Some(T::I64), false));
        // A float alone in a structure: in a float register, else as a
        // `float` is, at the end of its doubleword.
        let float = rec(&mut t, vec![Type::Float]);
        assert_eq!(classify(&float, conv, &t, Pass::Named).0, Class::Pieces(vec![(T::F32, 0)]));
        let mut params = vec![DOUBLE; 13];
        params.push(float.clone());
        let sig = signature(&params, &INT, conv, &t, None, false);
        assert_eq!(sig.params[13], Class::Pieces(vec![(T::I32, 0)]));
        // Among variable arguments: at the end of its doubleword, and in a
        // float register.
        let sig = signature(&[LONG, float], &INT, conv, &t, Some(1), false);
        assert_eq!(sig.params[1], Class::Pieces(vec![(T::I32, 0), (T::F32, 0)]));
        assert!(!va_arg_indirect(&three, conv, &t) && sig.c_abi.is_none());
    }

    /// ELFv1, glibc's on big-endian PowerPC64: as ELFv2 but that a
    /// structure of floats travels as its doublewords, and that every
    /// structure is returned in memory.
    #[test]
    fn powerpc_elfv1() {
        assert_eq!(Conv::of(Target::PPC64_ELFV1), Some(Conv::Elfv1));
        assert_eq!(Conv::of(Target::new(Arch::Ppc64, Os::Linux)), Some(Conv::Elfv2));
        let mut t = Types { big_endian: true, ..Types::default() };
        let conv = Conv::Elfv1;
        let floats = rec(&mut t, vec![Type::Float, Type::Float]);
        let float = rec(&mut t, vec![Type::Float]);
        let three = rec(&mut t, vec![Type::Array(std::rc::Rc::new(Type::char_type(false)), Some(3))]);
        for pass in [Pass::Named, Pass::Variable] {
            assert_eq!(classify(&floats, conv, &t, pass).0, Class::Pieces(vec![(T::I64, 0)]));
            assert_eq!(classify(&three, conv, &t, pass).0, Class::Right(3));
        }
        // A float alone in a structure goes as a float would.
        assert_eq!(classify(&float, conv, &t, Pass::Named).0, Class::Pieces(vec![(T::F32, 0)]));
        for result in [&floats, &float, &three] {
            assert_eq!(classify(result, conv, &t, Pass::Result).0, Class::Indirect);
        }
        let sig = signature(&[floats.clone(), DOUBLE, float.clone()], &floats, conv, &t, None, false);
        assert!(sig.sret && sig.c_abi.is_none());
        assert_eq!(sig.params[0], Class::Pieces(vec![(T::I64, 0)]));
        assert_eq!(sig.params[2], Class::Pieces(vec![(T::F32, 0)]));
        assert_eq!(sig.regs_used, (4, 2));
        // Among variable arguments: at the end of its doubleword, and in a
        // float register.
        let sig = signature(&[LONG, float], &INT, conv, &t, Some(1), false);
        assert_eq!(sig.params[1], Class::Pieces(vec![(T::I32, 0), (T::F32, 0)]));
        // Scalars as in ELFv2.
        let sig = signature(&[INT, Type::Float, LONG], &DOUBLE, conv, &t, None, false);
        let v2 = signature(&[INT, Type::Float, LONG], &DOUBLE, Conv::Elfv2, &t, None, false);
        assert_eq!((sig.ir_params, sig.order, sig.ir_ret), (v2.ir_params, v2.order, v2.ir_ret));
    }

    #[test]
    fn sparc() {
        let mut t = Types { big_endian: true, ..Types::default() };
        let conv = Conv::V9;
        // A doubleword of floats only is in the float register of its
        // position, whatever the floats; one of integers in an integer
        // register.
        let floats = rec(&mut t, vec![Type::Float, Type::Float, DOUBLE]);
        assert_eq!(classify(&floats, conv, &t, Pass::Named).0, Class::Pieces(vec![(T::F64, 0), (T::F64, 8)]));
        let float = rec(&mut t, vec![Type::Float]);
        assert_eq!(classify(&float, conv, &t, Pass::Result).0, Class::Pieces(vec![(T::F64, 0)]));
        let mixed = rec(&mut t, vec![LONG, DOUBLE]);
        assert_eq!(classify(&mixed, conv, &t, Pass::Named).0, Class::Pieces(vec![(T::I64, 0), (T::F64, 8)]));
        // The members of an array are integers to clang.
        let array = rec(&mut t, vec![Type::Array(std::rc::Rc::new(DOUBLE), Some(2))]);
        assert_eq!(classify(&array, conv, &t, Pass::Named).0, Class::Pieces(vec![(T::I64, 0), (T::I64, 8)]));
        // Among variable arguments, integers.
        assert_eq!(classify(&floats, conv, &t, Pass::Variable).0, Class::Pieces(vec![(T::I64, 0), (T::I64, 8)]));
        // A float and an integer in one doubleword: refused.
        let shared = rec(&mut t, vec![INT, Type::Float]);
        assert!(classify(&shared, conv, &t, Pass::Named).1.is_some());
        // Up to 16 bytes as an argument, 32 as a result.
        let big = rec(&mut t, vec![DOUBLE, LONG, DOUBLE, LONG]);
        assert_eq!(classify(&big, conv, &t, Pass::Named).0, Class::Indirect);
        let Class::Pieces(four) = classify(&big, conv, &t, Pass::Result).0 else { panic!() };
        assert_eq!(four.iter().map(|p| p.0).collect::<Vec<_>>(), [T::F64, T::I64, T::F64, T::I64]);
        // Aligned to 16 bytes: from an even place as clang counts them,
        // where a `float` takes none, the address of a result one.
        let v4f = Type::Vector(std::rc::Rc::new(Type::Float), 4, 16);
        let one16 = rec(&mut t, vec![v4f]);
        let sig = signature(&[INT, one16.clone()], &Type::Void, conv, &t, None, false);
        assert_eq!(sig.ir_params, [T::I64, T::I64, T::I64, T::I64]);
        let sig = signature(&[Type::Float, one16.clone()], &Type::Void, conv, &t, None, false);
        assert_eq!(sig.ir_params, [T::F32, T::I64, T::I64]);
        let huge = rec(&mut t, vec![LONG; 5]);
        let sig = signature(&[INT, one16.clone()], &huge, conv, &t, None, false);
        assert_eq!(sig.ir_params, [T::Ptr, T::I64, T::I64, T::I64]);
        let sig = signature(&[INT, Type::Float, mixed.clone(), huge.clone()], &huge, conv, &t, None, false);
        assert!(sig.sret && sig.c_abi.is_none());
        assert_eq!(sig.ir_params, [T::Ptr, T::I64, T::F32, T::I64, T::F64, T::Ptr]);
        // The words of variable arguments: the positions left of the six of
        // integer registers, then the stack.
        let named = signature(&[INT, DOUBLE], &INT, conv, &t, None, false);
        let words = variadic_words(conv, &named);
        assert_eq!((words.first, words.count, words.below, words.start), (2, 4, 48, -32));
        assert!(conv.va_list_is_pointer() && conv.variable_floats_as_integers());
    }

    #[test]
    fn mips() {
        let mut t = Types::default();
        let mixed = rec(&mut t, vec![DOUBLE, LONG]);
        assert_eq!(classify(&mixed, Conv::N64, &t, Pass::Named).0, Class::Pieces(vec![(T::F64, 0), (T::I64, 8)]));
        assert_eq!(classify(&mixed, Conv::N64, &t, Pass::Variable).0, Class::Pieces(vec![(T::I64, 0), (T::I64, 8)]));
        assert_eq!(classify(&mixed, Conv::N64, &t, Pass::Result).0, Class::Pieces(vec![(T::I64, 0), (T::I64, 8)]));
        let floats = rec(&mut t, vec![DOUBLE, Type::Float]);
        assert_eq!(classify(&floats, Conv::N64, &t, Pass::Result).0, Class::Pieces(vec![(T::F64, 0), (T::F32, 8)]));
        // Two floats share a doubleword: no `double` member, an integer.
        let pair = rec(&mut t, vec![Type::Float, Type::Float]);
        assert_eq!(classify(&pair, Conv::N64, &t, Pass::Named).0, Class::Pieces(vec![(T::I64, 0)]));
        let big = rec(&mut t, vec![LONG, DOUBLE, LONG]);
        assert_eq!(classify(&big, Conv::N64, &t, Pass::Result).0, Class::Indirect);
        // By value whatever the size; a value for each position.
        let sig = signature(&[INT, big.clone(), Type::Float], &big, Conv::N64, &t, None, false);
        assert!(sig.sret && sig.c_abi.is_none());
        assert_eq!(sig.ir_params, [T::Ptr, T::I32, T::I64, T::F64, T::I64, T::F32]);
        assert_eq!(sig.regs_used.0, 6);
        let named = signature(&[INT, DOUBLE], &INT, Conv::N64, &t, None, false);
        let words = variadic_words(Conv::N64, &named);
        assert_eq!((words.first, words.count, words.below, words.start), (2, 6, 64, -48));
        // Twelve bytes: the last four as an `int` in little-endian, in the
        // high half of their doubleword in big-endian.
        let ints = rec(&mut t, vec![INT, INT, INT]);
        for pass in [Pass::Named, Pass::Variable, Pass::Result] {
            assert_eq!(classify(&ints, Conv::N64, &t, pass).0, Class::Pieces(vec![(T::I64, 0), (T::I32, 8)]));
        }
        t.big_endian = true;
        assert_eq!(classify(&ints, Conv::N64, &t, Pass::Named).0, Class::Pieces(vec![(T::I64, 0), (T::I64, 8)]));
    }

    #[test]
    fn binary128_of_aarch64_and_riscv32() {
        let ld = Type::Double(true);
        let mut t = Types { quad: true, ..Types::default() };
        let conv = Conv::Aapcs64;
        let two = rec(&mut t, vec![ld.clone(), ld.clone()]);
        let five = rec(&mut t, vec![ld.clone(); 5]);
        let mixed = rec(&mut t, vec![Type::int(IntKind::Char, true), ld.clone()]);
        let nested = rec(&mut t, vec![two.clone(), Type::Array(std::rc::Rc::new(ld.clone()), Some(2))]);
        assert_eq!((t.size(&ld), t.align(&ld)), (16, 16));
        // Homogeneous aggregates of up to four, whole in vector registers.
        assert_eq!(quad_members(&ld, conv, &t), 1);
        assert_eq!(quad_members(&two, conv, &t), 2);
        assert_eq!(quad_members(&nested, conv, &t), 4);
        assert_eq!(quad_members(&five, conv, &t), 0);
        assert_eq!(quad_members(&mixed, conv, &t), 0);
        assert_eq!(quad_members(&two, Conv::Lp64d, &t), 0);
        let halves = |n: u32| Class::Pieces((0..2 * n).map(|i| (T::F64, 8 * i)).collect());
        assert_eq!(classify(&ld, conv, &t, Pass::Named), (halves(1), None));
        assert_eq!(classify(&two, conv, &t, Pass::Variable), (halves(2), None));
        assert_eq!(classify(&nested, conv, &t, Pass::Result), (halves(4), None));
        assert_eq!(classify(&five, conv, &t, Pass::Named), (Class::Indirect, None));
        assert_eq!(classify(&mixed, conv, &t, Pass::Result), (Class::Indirect, None));
        // The halves of each in the IR, which the backend joins.
        let params = [INT, ld.clone(), DOUBLE, two.clone(), five.clone()];
        let sig = signature(&params, &two, conv, &t, None, false);
        assert!(sig.c_abi.is_none() && !sig.sret);
        assert_eq!(quads(&params, &two, &sig, conv, &t), (vec![1, 4, 6], true));
        // Past the eight registers: whole on the stack, 16 bytes each.
        let many = vec![ld.clone(); 10];
        let sig = signature(&many, &ld, conv, &t, None, false);
        assert_eq!(quads(&many, &ld, &sig, conv, &t).0, (0..10).map(|i| 2 * i).collect::<Vec<u32>>());
        assert!(sig.pads.iter().all(Vec::is_empty));
        // An aggregate the registers left are too few for: they are left
        // empty (a value for the one left), and it goes on the stack.
        let late = [DOUBLE, DOUBLE, DOUBLE, DOUBLE, DOUBLE, DOUBLE, DOUBLE, two.clone(), ld.clone()];
        let sig = signature(&late, &INT, conv, &t, None, false);
        assert_eq!(sig.pads[7], [T::F64]);
        assert_eq!(quads(&late, &INT, &sig, conv, &t), (vec![8, 10, 12], false));
        assert_eq!(va_arg_refused(&two, conv, &t), None);
        assert_eq!(va_arg_refused(&five, conv, &t), None);
        assert_eq!(long_double_refused(Target::new(Arch::Aarch64, Os::Linux)), None);
        // A union of one and a `long`: an even pair of integer registers,
        // as an `__int128`, or 16 bytes of the stack at a multiple of 16; in
        // x0 and x1 as a result.
        let id = t.records.len() as u32;
        t.records.push(Record {
            tag: None,
            union: true,
            fields: vec![],
            size: 0,
            align: 1,
            natural_align: 1,
            complete: false,
        });
        t.layout(
            id,
            vec![Member::new(Some("v".into()), ld.clone()), Member::new(Some("l".into()), LONG)],
            Packing::default(),
        );
        let union = Type::Record(id);
        let ints = Class::Pieces(vec![(T::I64, 0), (T::I64, 8)]);
        assert!(even_pair(&union, conv, &t) && !even_pair(&union, Conv::Apple64, &t));
        assert_eq!(classify(&union, conv, &t, Pass::Named), (ints.clone(), None));
        let sig = signature(&[INT, union.clone(), INT], &union, conv, &t, None, false);
        assert_eq!(
            (&sig.pads[1][..], &sig.ir_params[..]),
            (&[T::I64][..], &[T::I32, T::I64, T::I64, T::I64, T::I32][..])
        );
        assert_eq!((sig.ir_ret, &sig.extra_rets[..], sig.c_abi), (Some(T::I64), &[T::I64][..], None));
        let mut late = vec![LONG; 7];
        late.extend([union.clone(), INT, union.clone()]);
        let sig = signature(&late, &INT, conv, &t, None, false);
        // x7 left empty, the union at stack+0, the int at 16, a word left
        // empty, the union at 32.
        assert_eq!((&sig.pads[7][..], &sig.pads[9][..]), (&[T::I64][..], &[T::I64][..]));
        assert_eq!(va_arg_refused(&union, conv, &t), None);
        // Aligned to 16 bytes by an attribute of its own alone: in the next
        // two registers.
        let id = t.records.len() as u32;
        t.records.push(Record {
            tag: None,
            union: false,
            fields: vec![],
            size: 0,
            align: 1,
            natural_align: 1,
            complete: false,
        });
        let members = vec![Member::new(Some("a".into()), LONG), Member::new(Some("b".into()), LONG)];
        t.layout(id, members, Packing { align: 16, ..Packing::default() });
        let attribute = Type::Record(id);
        assert_eq!((t.align(&attribute), natural_align(&attribute, &t)), (16, 8));
        assert!(!even_pair(&attribute, conv, &t) && va_arg_refused(&attribute, conv, &t).is_none());
        let sig = signature(&[INT, attribute.clone()], &INT, conv, &t, None, false);
        assert!(sig.pads[1].is_empty() && sig.c_abi.is_none());
        // RISC-V 32: by the address of a copy, returned through a hidden
        // address.
        let mut t = Types { quad: true, ilp32: true, ..Types::default() };
        let conv = Conv::Ilp32d;
        let two = rec(&mut t, vec![ld.clone(), ld.clone()]);
        assert_eq!(classify(&ld, conv, &t, Pass::Named), (Class::Indirect, None));
        assert_eq!(classify(&two, conv, &t, Pass::Variable), (Class::Indirect, None));
        let sig = signature(&[INT, ld.clone(), two.clone()], &ld, conv, &t, None, false);
        assert!(sig.sret && sig.c_abi.is_none());
        assert_eq!(sig.ir_params, [T::Ptr, T::I32, T::Ptr, T::Ptr]);
        assert_eq!(quads(std::slice::from_ref(&ld), &ld, &sig, conv, &t), (vec![], false));
        assert_eq!(long_double_refused(Target::new(Arch::Riscv32, Os::Linux)), None);
    }

    #[test]
    fn s390x() {
        let mut t = Types::default();
        let float = rec(&mut t, vec![Type::Float]);
        let wrapped = rec(&mut t, vec![float.clone()]);
        assert_eq!(classify(&wrapped, Conv::S390x, &t, Pass::Named).0, Class::Pieces(vec![(T::F32, 0)]));
        let int = rec(&mut t, vec![INT]);
        assert_eq!(classify(&int, Conv::S390x, &t, Pass::Named).0, Class::Narrow(T::I32));
        let two = rec(&mut t, vec![INT, Type::Float]);
        assert_eq!(classify(&two, Conv::S390x, &t, Pass::Named).0, Class::Pieces(vec![(T::I64, 0)]));
        let three = rec(&mut t, vec![Type::Array(std::rc::Rc::new(Type::char_type(true)), Some(3))]);
        assert_eq!(classify(&three, Conv::S390x, &t, Pass::Named).0, Class::Indirect);
        let pair = rec(&mut t, vec![DOUBLE, DOUBLE]);
        assert_eq!(classify(&pair, Conv::S390x, &t, Pass::Named).0, Class::Indirect);
        // Every structure is returned in memory; integers are 64 bits wide.
        let sig = signature(&[INT, float.clone(), int, pair], &float, Conv::S390x, &t, None, false);
        assert!(sig.sret && sig.c_abi.is_none());
        assert_eq!(sig.ir_params, [T::Ptr, T::I64, T::F32, T::I64, T::Ptr]);
        assert_eq!(sig.regs_used, (4, 1));
        assert!(!Conv::S390x.va_list_is_pointer());
        // A binary128 `long double`, 16 bytes aligned to 8: by the address
        // of a copy, a variable one too, and returned through the address
        // the caller gives; a structure that holds one as well, even one of
        // it alone.
        let mut t = Types { quad: true, big_endian: true, align_cap: 8, ..Types::default() };
        let conv = Conv::S390x;
        assert!(conv.quad_long_double());
        let ld = Type::Double(true);
        assert_eq!((t.size(&ld), t.align(&ld)), (16, 8));
        let one = rec(&mut t, vec![ld.clone()]);
        for pass in [Pass::Named, Pass::Variable, Pass::Result] {
            assert_eq!(classify(&ld, conv, &t, pass), (Class::Indirect, None));
            assert_eq!(classify(&one, conv, &t, pass), (Class::Indirect, None));
        }
        let sig = signature(&[INT, ld.clone(), DOUBLE, one], &ld, conv, &t, None, false);
        assert!(sig.sret && sig.c_abi.is_none());
        assert_eq!(sig.ir_params, [T::Ptr, T::I64, T::Ptr, T::F64, T::Ptr]);
        assert_eq!(sig.regs_used, (4, 1));
        assert_eq!(long_double_refused(Target::new(Arch::S390x, Os::Linux)), None);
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
        // The class MEMORY: its three words on the stack, after values that
        // fill the five integer registers the address of the result leaves.
        assert_eq!(sig.params, [Class::Stack(3)]);
        assert_eq!(sig.ir_params, [&[T::Ptr][..], &[T::I64; 5], &[T::I64; 3]].concat());
        assert_eq!(sig.pads, [vec![T::I64; 5]]);
        assert!(sig.order.is_empty() || sig.order.iter().enumerate().all(|(k, &i)| k == i));
        assert!(sig.c_abi.is_none());
        let sig = signature(&[], &big, Conv::SysV, &t, None, false);
        assert!(sig.c_abi.is_none());
        // A packed structure with a member out of its alignment is of the
        // class MEMORY too; the integer after it takes the register it left.
        let id = t.records.len() as u32;
        t.records.push(Record {
            tag: None,
            union: false,
            fields: vec![],
            size: 0,
            align: 1,
            natural_align: 1,
            complete: false,
        });
        let members = vec![Member::new(Some("c".into()), Type::char_type(true)), Member::new(Some("i".into()), INT)];
        t.layout(id, members, Packing { packed: true, ..Packing::default() });
        let p5 = Type::Record(id);
        assert_eq!(classify(&p5, Conv::SysV, &t, Pass::Named), (Class::Indirect, None));
        let sig = signature(&[p5.clone(), LONG, p5.clone()], &p5, Conv::SysV, &t, None, false);
        assert!(sig.sret && sig.c_abi.is_none());
        assert_eq!(sig.params, [Class::Stack(1), Class::Scalar(T::I64), Class::Stack(1)]);
        // The address of the result and the `long` in rdi and rsi, four
        // values in the registers left, the two structures on the stack.
        assert_eq!(sig.ir_params, [T::Ptr, T::I64, T::I64, T::I64, T::I64, T::I64, T::I64, T::I64]);
        assert_eq!(sig.pads, [vec![T::I64; 4], vec![], vec![]]);
        // In the order of the parameters: the address, the four values, the
        // first structure, the `long`, the second structure.
        assert_eq!(sig.order, [0, 2, 3, 4, 5, 6, 1, 7]);
        // Two pieces with one integer register left: whole on the stack,
        // and the `int` after it takes that register.
        let pair = rec(&mut t, vec![LONG, LONG]);
        let five = vec![LONG; 5];
        let sig = signature(&[five.clone(), vec![pair, INT]].concat(), &Type::Void, Conv::SysV, &t, None, false);
        assert!(sig.c_abi.is_none());
        assert_eq!(sig.params[5], Class::Stack(2));
        assert_eq!(sig.ir_params, [&[T::I64; 5][..], &[T::I32], &[T::I64; 2]].concat());
        // Bit-fields reach the second eightbyte of a packed structure: an
        // integer there, not a float.
        let id = t.records.len() as u32;
        t.records.push(Record {
            tag: None,
            union: false,
            fields: vec![],
            size: 0,
            align: 1,
            natural_align: 1,
            complete: false,
        });
        let members = vec![
            Member::new(Some("a".into()), Type::char_type(true)),
            Member { width: Some(20), ..Member::new(Some("b".into()), INT) },
            Member::new(Some("c".into()), Type::char_type(true)),
            Member { width: Some(40), ..Member::new(Some("d".into()), Type::int(IntKind::LongLong, true)) },
        ];
        t.layout(id, members, Packing { packed: true, ..Packing::default() });
        let bf = Type::Record(id);
        assert_eq!(t.size(&bf), 10);
        assert_eq!(classify(&bf, Conv::SysV, &t, Pass::Named).0, Class::Pieces(vec![(T::I64, 0), (T::I64, 8)]));
    }

    /// Bit-fields without a name: an INTEGER for GCC, whose convention Linux
    /// has, padding for clang, whose convention macOS, FreeBSD and Android
    /// have (as clang passes each to them).
    #[test]
    fn unnamed_bit_fields_on_x86_64() {
        let long = || Type::int(IntKind::Long, true);
        let named = |ty: Type| Member::new(Some("m".into()), ty);
        let hole = |ty: Type, width: u32| Member { width: Some(width), ..Member::new(None, ty) };
        let gcc = vec![(T::I64, 0), (T::I64, 8)];
        let cases = [
            (vec![named(long()), hole(INT, 32)], gcc.clone(), vec![(T::I64, 0)]),
            (vec![hole(long(), 64), named(long())], gcc.clone(), vec![(T::I64, 8)]),
            (vec![hole(long(), 64), named(DOUBLE)], vec![(T::I64, 0), (T::F64, 8)], vec![(T::F64, 8)]),
            (vec![named(DOUBLE), hole(INT, 32)], vec![(T::F64, 0), (T::I64, 8)], vec![(T::F64, 0)]),
            (vec![named(Type::Float), hole(INT, 32)], vec![(T::I64, 0)], vec![(T::F64, 0)]),
            (vec![hole(long(), 64)], vec![(T::I64, 0)], vec![]),
        ];
        for (n, (members, linux, clang)) in cases.into_iter().enumerate() {
            for (pad, want) in [(false, linux), (true, clang)] {
                let mut t = Types { unnamed_bits_pad: pad, ..Types::default() };
                let id = rec(&mut t, vec![]);
                let Type::Record(at) = id else { panic!() };
                t.layout(at, members.clone(), Packing::default());
                let want = if want.is_empty() { Class::Ignore } else { Class::Pieces(want) };
                for pass in [Pass::Named, Pass::Result] {
                    assert_eq!(classify(&id, Conv::SysV, &t, pass).0, want, "case {n}, padding: {pad}");
                }
            }
        }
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
        // RISC-V: with one float register left, two floats go in integer
        // registers, as a variable argument does.
        let pair = rec(&mut t, vec![DOUBLE, DOUBLE]);
        let mut params = vec![DOUBLE; 7];
        params.push(pair.clone());
        let sig = signature(&params, &INT, Conv::Lp64d, &t, None, false);
        assert_eq!(sig.ir_params[7..], [T::I64, T::I64]);
        assert!(sig.c_abi.is_none(), "{:?}", sig.c_abi);
        let (c, _) = classify(&pair, Conv::Lp64d, &t, Pass::Variable);
        assert_eq!(c, Class::Pieces(vec![(T::I64, 0), (T::I64, 8)]));
        assert!(Conv::Lp64d.va_list_is_pointer());
        let big = rec(&mut t, vec![LONG, LONG, LONG]);
        let sig = signature(std::slice::from_ref(&big), &INT, Conv::Aapcs64, &t, None, false);
        assert_eq!((sig.ir_params, sig.c_abi), (vec![T::Ptr], None));
        // Returned through x8: the eight argument registers stay free.
        let sig = signature(&[LONG, LONG, LONG, LONG, LONG, LONG, mixed.clone()], &big, Conv::Aapcs64, &t, None, false);
        assert!(sig.sret);
        assert_eq!(sig.ir_params.len(), 9);
        assert!(sig.c_abi.is_none(), "{:?}", sig.c_abi);
        // Three floats are returned in s0 to s2.
        let sig = signature(&[], &hfa, Conv::Aapcs64, &t, None, false);
        assert_eq!((sig.sret, sig.ir_ret, &sig.extra_rets[..]), (false, Some(T::F32), &[T::F32, T::F32][..]));
        assert!(sig.c_abi.is_none());
    }

    #[test]
    fn aarch64_linux_is_the_c_convention() {
        let conv = Conv::Aapcs64;
        let mut t = Types::default();
        let hfa3 = rec(&mut t, vec![Type::Float; 3]);
        let d3 = rec(&mut t, vec![DOUBLE; 3]);
        let pair = rec(&mut t, vec![LONG, LONG]);
        // A packed structure of 13 bytes: two integer registers, as an
        // argument, a variable one and a result.
        let id = t.records.len() as u32;
        t.records.push(Record {
            tag: None,
            union: false,
            fields: vec![],
            size: 0,
            align: 1,
            natural_align: 1,
            complete: false,
        });
        let members = vec![
            Member::new(Some("c".into()), Type::char_type(true)),
            Member::new(Some("i".into()), INT),
            Member::new(Some("l".into()), LONG),
        ];
        t.layout(id, members, Packing { packed: true, ..Packing::default() });
        let packed = Type::Record(id);
        assert_eq!(t.size(&packed), 13);
        for pass in [Pass::Named, Pass::Variable, Pass::Result] {
            assert_eq!(classify(&packed, conv, &t, pass), (Class::Pieces(vec![(T::I64, 0), (T::I64, 8)]), None));
        }
        let sig = signature(&[packed.clone(), INT], &packed, conv, &t, None, false);
        assert_eq!(
            (sig.sret, &sig.ir_params[..], &sig.extra_rets[..]),
            (false, &[T::I64, T::I64, T::I32][..], &[T::I64][..])
        );
        assert!(sig.c_abi.is_none() && va_arg_refused(&packed, conv, &t).is_none());
        // Three floats when two float registers are left: whole on the
        // stack, as the doublewords of their bytes, the two registers
        // filled; three doubles there are three doublewords too.
        let mut params = vec![DOUBLE; 6];
        params.extend([hfa3.clone(), INT, d3.clone(), Type::Float]);
        let sig = signature(&params, &hfa3, conv, &t, None, false);
        assert_eq!(sig.pads[6], [T::F64, T::F64]);
        assert_eq!(sig.params[6], Class::Pieces(vec![(T::F64, 0), (T::F64, 8)]));
        assert!(sig.pads[8].is_empty());
        assert_eq!(sig.params[8], Class::Pieces(vec![(T::F64, 0), (T::F64, 8), (T::F64, 16)]));
        assert_eq!(sig.ir_params.len(), 6 + 2 + 2 + 1 + 3 + 1);
        assert!(sig.c_abi.is_none());
        // Two integers when one register is left: whole on the stack too,
        // no longer split.
        let mut params = vec![LONG; 7];
        params.extend([pair.clone(), LONG]);
        let sig = signature(&params, &INT, conv, &t, None, false);
        assert_eq!((sig.pads[7].clone(), sig.c_abi), (vec![T::I64], None));
        // A union of floats of one type: the floats of its largest member.
        let d2 = rec(&mut t, vec![DOUBLE, DOUBLE]);
        let id = t.records.len() as u32;
        t.records.push(Record {
            tag: None,
            union: true,
            fields: vec![],
            size: 0,
            align: 1,
            natural_align: 1,
            complete: false,
        });
        let members = vec![Member::new(Some("a".into()), DOUBLE), Member::new(Some("b".into()), d2)];
        t.layout(id, members, Packing::default());
        let union = Type::Record(id);
        for conv in [Conv::Aapcs64, Conv::Apple64, Conv::WinArm64] {
            assert_eq!(classify(&union, conv, &t, Pass::Named).0, Class::Pieces(vec![(T::F64, 0), (T::F64, 8)]));
        }
    }

    #[test]
    fn windows_on_arm64() {
        let conv = Conv::of(Target::new(Arch::Aarch64, Os::Windows)).unwrap();
        assert_eq!(conv, Conv::WinArm64);
        assert!(conv.va_list_is_pointer() && conv.variadic_all_integers());
        let mut t = Types::default();
        let hfa3 = rec(&mut t, vec![Type::Float; 3]);
        let d2 = rec(&mut t, vec![DOUBLE, DOUBLE]);
        let big = rec(&mut t, vec![LONG, LONG, LONG]);
        let pair = rec(&mut t, vec![LONG, LONG]);
        // Named: AAPCS64, the three floats returned in s0 to s2, the
        // address of a large result in x8, apart from the arguments.
        let sig = signature(&[DOUBLE, hfa3.clone()], &hfa3, conv, &t, None, false);
        assert_eq!((sig.ir_ret, &sig.extra_rets[..], sig.c_abi), (Some(T::F32), &[T::F32, T::F32][..], None));
        assert_eq!(sig.ir_params, [T::F64, T::F32, T::F32, T::F32]);
        let sig = signature(&[INT], &big, conv, &t, None, false);
        assert_eq!((sig.sret, &sig.ir_params[..], sig.regs_used), (true, &[T::Ptr, T::I32][..], (1, 0)));
        // A structure the registers left do not hold goes whole to the
        // stack; values fill the registers, which no later argument takes.
        let mut params = vec![LONG; 7];
        params.extend([pair.clone(), LONG]);
        let sig = signature(&params, &INT, conv, &t, None, false);
        assert_eq!((sig.pads[7].clone(), sig.c_abi), (vec![T::I64], None));
        assert_eq!(sig.ir_params.len(), 7 + 1 + 2 + 1);
        // The floats of one on the stack travel as its doublewords.
        let mut params = vec![DOUBLE; 6];
        params.push(hfa3.clone());
        let sig = signature(&params, &INT, conv, &t, None, false);
        assert_eq!(sig.pads[6], [T::F64, T::F64]);
        assert_eq!(sig.params[6], Class::Pieces(vec![(T::F64, 0), (T::F64, 8)]));
        // Variable arguments: integers only, the named ones too.
        let sig = signature(&[Type::Float, d2.clone(), hfa3.clone(), big.clone()], &d2, conv, &t, Some(1), false);
        assert_eq!(sig.ir_params, [T::I64, T::I64, T::I64, T::I64, T::I64, T::Ptr]);
        assert_eq!((sig.ir_ret, &sig.extra_rets[..], sig.named_values), (Some(T::F64), &[T::F64][..], 6));
        let sig = signature(&[INT], &big, conv, &t, Some(1), false);
        assert_eq!((sig.sret, &sig.ir_params[..]), (true, &[T::Ptr, T::I32][..]));
        // The hidden pointer leaves the eight registers to the arguments.
        let words = variadic_words(conv, &sig);
        assert_eq!((words.first, words.count, words.start), (2, 7, -56));
        assert!(va_arg_indirect(&big, conv, &t) && !va_arg_indirect(&d2, conv, &t));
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
        let short = Type::int(crate::types::IntKind::Short, true);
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
        let mut s = Slots::new(Conv::SysV);
        assert_eq!([s.scalar(T::Ptr), s.scalar(T::F64), s.scalar(T::I64)], [Slot::Gpr(0), Slot::Fpr(0), Slot::Gpr(1)]);
        // x86-64: an aggregate the registers left cannot hold goes whole
        // to the stack, and the register stays for the next argument.
        for _ in 0..3 {
            s.scalar(T::I64);
        }
        assert_eq!(s.pieces(&[T::I64, T::I64]), None);
        assert_eq!(s.stack(2), 0);
        assert_eq!(s.pieces(&[T::F64, T::I64]), Some(vec![Slot::Fpr(1), Slot::Gpr(5)]));
        assert_eq!(s.scalar(T::I64), Slot::Stack(2));
        assert_eq!(s.taken(), (6, 2, 3));
        // AArch64: after it, no argument takes a register of that kind.
        let mut s = Slots::new(Conv::Aapcs64);
        for _ in 0..7 {
            s.scalar(T::I64);
        }
        assert_eq!(s.pieces(&[T::I64, T::I64]), None);
        assert_eq!(s.stack(2), 0);
        assert_eq!(s.scalar(T::I64), Slot::Stack(2));
        assert_eq!(s.pieces(&[T::F32, T::F32]), Some(vec![Slot::Fpr(0), Slot::Fpr(1)]));
    }

    #[test]
    fn structures_va_arg_does_not_read() {
        let mut t = Types::default();
        let small = rec(&mut t, vec![LONG, DOUBLE]);
        let big = rec(&mut t, vec![LONG, LONG, LONG]);
        for conv in [Conv::SysV, Conv::Aapcs64, Conv::Lp64d, Conv::La64, Conv::S390x, Conv::Win64, Conv::V9] {
            assert_eq!(va_arg_refused(&small, conv, &t), None);
            assert_eq!(va_arg_refused(&big, conv, &t), None);
        }
        // x86-64 has the large one on the stack, AArch64 its address.
        assert!(whole_on_the_stack(&big, Conv::SysV, &t) && !whole_on_the_stack(&small, Conv::SysV, &t));
        assert!(!whole_on_the_stack(&big, Conv::Aapcs64, &t));
    }
}
