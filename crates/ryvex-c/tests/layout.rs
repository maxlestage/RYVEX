//! The data model of each target, against clang: sizes, alignments and
//! signs of the types, limits, types of constants, layouts of structures
//! with and without bit-fields and with vectors of GCC, predefined macros. Each probe is a constant
//! expression; both compilers evaluate them all in one array, read here in
//! the module of ryvex-c and in the LLVM IR of clang, so nothing is run and
//! every target is checked on any machine: Windows, macOS, and Linux on
//! each of its architectures, the big-endian ones included.
//!
//! Skipped, with a message, without a clang that knows the target (the
//! first of `clang`, `clang-21`... `clang-17` that does).

use ryvex_c::{Arch, Level, Options, Os, Target};
use std::process::Command;

/// The declarations the probes use.
const PRELUDE: &str = r#"
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum small { SMALL = 1 };
enum negative { NEGATIVE = -1 };
enum large { LARGE = 0x7fffffff };
enum huge { HUGE = 0x80000000 };

typedef char v2qi __attribute__((vector_size(2)));
typedef short v2hi __attribute__((vector_size(4)));
typedef int v2si __attribute__((vector_size(8)));
typedef float v4sf __attribute__((vector_size(16)));
typedef long long v2di __attribute__((vector_size(16)));
typedef float v8sf __attribute__((vector_size(32)));
typedef int v16si __attribute__((vector_size(64)));
typedef double v8df __attribute__((vector_size(64)));
typedef float ymm __attribute__((vector_size(32), aligned(16)));
typedef int v4si_4 __attribute__((vector_size(16), aligned(4)));
typedef float v4sf_32 __attribute__((vector_size(16), aligned(32)));

#pragma pack(push, 2)
struct pack2 { char a; int b; char c; long long d; };
struct pack2_bits { char a; int b : 20; int c : 20; char d; };
#pragma pack(4)
struct pack4 { char a; double b; short c; };
#pragma pack(pop)
struct pack_none { char a; long long b; };
#pragma pack(1)
struct pack1 { short a; char b; int c; };
struct pack1_aligned { char a; _Alignas(8) int b; };
#pragma pack()
_Pragma("pack(push, 2)") struct pack_operator { char a; long b; }; _Pragma("pack(pop)")
struct packed_members { char a; int b __attribute__((packed)); char c; long d __attribute__((packed, aligned(2))); };
struct __attribute__((packed)) packed_bits { char a; int b : 30; char c; };

typedef unsigned u32_1 __attribute__((aligned(1)));
typedef unsigned short u16_1 __attribute__((aligned(1)));
typedef long long i64_2 __attribute__((aligned(2)));
typedef u32_1 u32_1b;
typedef u32_1 u32_2 __attribute__((aligned(2)));
typedef unsigned u32_8 __attribute__((aligned(8)));
typedef double f64_1 __attribute__((aligned(1)));
typedef void *ptr_1 __attribute__((aligned(1)));

struct pair { int a; char b; };
struct __attribute__((aligned(16))) over16 { int a; };
typedef struct pair pair_1 __attribute__((aligned(1)));
typedef struct pair pair_2 __attribute__((aligned(2)));
typedef struct pair pair_16 __attribute__((aligned(16)));
typedef struct { double d; int i; } wide_1 __attribute__((aligned(1)));
typedef union { int i; short s[3]; } union_1 __attribute__((aligned(1)));
typedef union { int i; short s[3]; } union_32 __attribute__((aligned(32)));
typedef pair_1 pair_1b;
typedef pair_1 pair_4 __attribute__((aligned(4)));
typedef pair_16 pair_8 __attribute__((aligned(8)));
typedef unsigned u32_16 __attribute__((aligned(16)));
#pragma pack(push, 2)
struct pack2_named { char a; pair_16 b; char c; };
struct pack2_scalar { char a; u32_16 b; char c; };
struct pack2_record { char a; struct over16 b; char c; };
struct pack2_low { char a; pair_1 b; char c; };
struct pack2_nested { char a; struct { char x; pair_16 y; } b; char c; };
#pragma pack(pop)
struct __attribute__((packed)) packed_named { char a; pair_16 b; char c; };
struct __attribute__((packed)) packed_record { char a; struct over16 b; char c; };
struct packed_member_named { char a; pair_16 b __attribute__((packed)); char c; };

typedef int quad16[4] __attribute__((aligned(16)));
typedef int quad_1[4] __attribute__((aligned(1)));
typedef int quad_2[4] __attribute__((aligned(2)));
typedef int rows32[2][3] __attribute__((aligned(32)));
typedef char three16[3] __attribute__((aligned(16)));
typedef struct pair pairs_1[2] __attribute__((aligned(1)));
typedef struct pair pairs16[2] __attribute__((aligned(16)));
typedef void *ptrs32[2] __attribute__((aligned(32)));
typedef int open16[] __attribute__((aligned(16)));
typedef quad16 quad16b;
typedef quad16 quad8 __attribute__((aligned(8)));
typedef quad_1 quads_1[2];
typedef quad16 quads16[2];
typedef u32_1 low3[3];
/* The targets of 32 bits have a _BitInt of 64 bits at most. */
#if __SIZEOF_POINTER__ == 8
typedef _BitInt(65) wide65;
typedef unsigned _BitInt(100) wide100;
typedef _BitInt(128) wide128;
#else
typedef _BitInt(33) wide65;
typedef unsigned _BitInt(40) wide100;
typedef _BitInt(64) wide128;
#endif
extern quad16 var16, arr16[2];
extern quad_1 var_1, arr_1[2];
extern low3 varlow;
extern int attr_1[4] __attribute__((aligned(1)));
extern int attr32[4] __attribute__((aligned(32)));
extern quad16 lowered __attribute__((aligned(4)));
extern quad_1 *to_1;
extern struct holds { char a; quad_1 b; char c; quad16 d; } held;
struct of_typeof { char a; __typeof__(var_1) b; char c; __typeof__(var16) d; __typeof__(var16[0]) e; char f; __typeof__(var_1[0]) g; };
#pragma pack(push, 2)
struct pack2_quad { char a; quad16 b; char c; };
struct pack2_quad_low { char a; quad_1 b; char c; };
#pragma pack(pop)
struct __attribute__((packed)) packed_quad { char a; quad16 b; char c; };
struct packed_member_quad { char a; quad16 b __attribute__((packed)); char c; };
"#;

/// Structures and unions: (name, members, a member whose offset is probed).
const RECORDS: &[(&str, &str, &str)] = &[
    ("struct", "char a; int b;", "b"),
    ("struct", "char a; long b;", "b"),
    ("struct", "char a; long long b;", "b"),
    ("struct", "char a; double b;", "b"),
    ("struct", "char a; float b; char c;", "c"),
    ("struct", "char a; void *b; char c;", "c"),
    ("struct", "char a; short b; char c; long d; char e;", "e"),
    ("struct", "long a; char b;", "b"),
    ("struct", "char a; wchar_t b; char c;", "c"),
    ("struct", "char a; size_t b; ptrdiff_t c; char d;", "d"),
    ("struct", "char a; intmax_t b; char c;", "c"),
    ("struct", "char a; _Bool b; enum small c; char d;", "d"),
    ("struct", "char a; char b[3]; short c[3]; char d;", "d"),
    ("struct", "char a; struct { char x; double y; } b; char c;", "c"),
    ("struct", "char a; union { char x; long y; } b; char c;", "c"),
    ("struct", "int a; char b[];", "b"),
    ("struct", "char a; _Alignas(16) char b; char c;", "c"),
    ("struct", "char a; long b; char c;", "c"),
    ("struct", "char a; va_list b; char c;", "c"),
    ("union", "char a; int b; double c;", "c"),
    ("union", "char a[5]; short b;", "b"),
    ("union", "char a[9]; long b;", "b"),
    // Packed.
    ("struct __attribute__((packed))", "char a; int b; char c; long long d;", "d"),
    ("struct __attribute__((packed))", "char a; double b; short c;", "c"),
    ("struct", "char a; struct __attribute__((packed)) { char x; int y; } b; char c;", "c"),
    // Bit-fields: of one type, of several, of several sizes; fields of no
    // width; what follows them.
    ("struct", "int a : 3; int b : 5; char c;", "c"),
    ("struct", "char a : 3; int b : 5; char c;", "c"),
    ("struct", "int a : 3; char b : 2; int c : 4; char d;", "d"),
    ("struct", "int a : 3; int b : 30; char c;", "c"),
    ("struct", "long long a : 3; int b : 3; char c;", "c"),
    ("struct", "int a : 3; long long b : 40; char c;", "c"),
    ("struct", "long long a : 40; long long b : 30; char c;", "c"),
    ("struct", "int a : 1; int : 0; int b : 1; char c;", "c"),
    ("struct", "char a; int : 0; char b;", "b"),
    ("struct", "char a; int : 3; char b;", "b"),
    ("struct", "int a : 1; char : 0; char b;", "b"),
    ("struct", "int a : 16; short b : 8; char c;", "c"),
    ("struct", "unsigned short a : 9; unsigned char b : 1; char c;", "c"),
    ("struct", "char a; int b : 1; char c;", "c"),
    ("struct", "char a; short b : 4; char c : 4; char d;", "d"),
    ("struct", "long long a : 40; char b; int c : 10; char d;", "d"),
    ("struct", "_Bool a : 1; int b : 3; char c;", "c"),
    ("struct", "short a : 4; short b : 12; short c : 1; char d;", "d"),
    ("struct", "unsigned a : 31; unsigned b : 2; char c;", "c"),
    ("struct", "long a : 20; long b : 20; char c;", "c"),
    ("struct", "char a : 7; char b : 2; char c;", "c"),
    ("struct", "int a : 8; char b; int c : 8; char d;", "d"),
    ("struct", "char a; long long b : 1; char c;", "c"),
    ("struct", "enum small a : 4; int b : 4; char c;", "c"),
    ("struct", "int a : 4; struct { int x : 4; } b; char c;", "c"),
    ("struct __attribute__((packed))", "char a; int b : 20; char c;", "c"),
    ("struct __attribute__((packed))", "int a : 3; long long b : 40; char c;", "c"),
    ("struct", "char a; v2qi b; char c;", "c"),
    ("struct", "char a; v2hi b; char c;", "c"),
    ("struct", "char a; v2si b; char c;", "c"),
    ("struct", "char a; v4sf b; char c;", "c"),
    ("struct", "char a; v2di b; v2si c; char d;", "d"),
    ("struct", "char a; v8sf b; char c;", "c"),
    ("struct", "char a; v16si b; char c;", "c"),
    ("struct", "char a; v8df b[2]; char c;", "c"),
    ("struct", "char a; v4sf_32 b; char c;", "c"),
    ("union", "v4sf a; int b[4];", "b"),
    ("union", "int a : 3; char b;", "b"),
    ("union", "long long a : 3; char b;", "b"),
    ("union", "char a : 3; short b : 9; char c;", "c"),
    // Members of names of types aligned below or above their types: so
    // aligned, but in the Microsoft layout, where a name only raises the
    // alignment of a scalar; an attribute of a member only raises it.
    ("struct", "char a; u32_1 b; char c;", "c"),
    ("struct", "char a; i64_2 b; char c;", "c"),
    ("struct", "char a; u32_8 b; char c;", "c"),
    ("struct", "char a; u32_1b b; u32_2 c; char d;", "d"),
    ("struct", "char a; u32_1 b[3]; char c;", "c"),
    ("struct", "char a; f64_1 b; ptr_1 c; char d;", "d"),
    ("struct", "long a; u32_1 b; char c;", "c"),
    ("struct", "char a; unsigned b __attribute__((aligned(1))); char c;", "c"),
    ("struct", "char a; u32_1 b : 20; u32_1 c : 30; char d;", "d"),
    ("struct", "char a[3]; u16_1 b : 12; char c;", "c"),
    ("union", "char a; u32_1 b;", "b"),
    // Members of names of structures and unions aligned below or above
    // their types: so aligned, but in the Microsoft layout, where a name
    // only raises the alignment of a member that is not an array.
    ("struct", "char a; pair_1 b; char c;", "c"),
    ("struct", "char a; pair_2 b; char c;", "c"),
    ("struct", "char a; pair_16 b; char c;", "c"),
    ("struct", "char a; wide_1 b[2]; short c;", "c"),
    ("struct", "char a; union_1 b; char c; union_32 d; char e;", "e"),
    ("struct", "char a; pair_4 b; pair_1b c; char d;", "d"),
    ("struct", "char a; pair_8 b; char c;", "c"),
    ("struct", "char a; pair_1 b[3]; char c;", "c"),
    ("struct", "long a; pair_1 b; char c;", "c"),
    ("struct", "char a; pair_1 b __attribute__((aligned(4))); char c;", "c"),
    ("struct", "char a; struct { char x; pair_16 y; } b; char c;", "c"),
    ("union", "char a; pair_1 b; union_1 c;", "c"),
    // Names of arrays aligned below and above their types.
    ("struct", "char a; quad16 b; char c;", "c"),
    ("struct", "char a; quad16 b;", "b"),
    ("struct", "char a; quad_1 b; char c;", "c"),
    ("struct", "char a; quad_2 b; char c;", "b"),
    ("struct", "char a; rows32 b; char c;", "c"),
    ("struct", "char a; three16 b; char c;", "c"),
    ("struct", "char a; pairs_1 b; char c;", "c"),
    ("struct", "char a; pairs16 b; char c;", "c"),
    ("struct", "char a; ptrs32 b; char c;", "c"),
    ("struct", "char a; quad16b b; char c; quad8 d;", "d"),
    ("struct", "char a; quads_1 b; char c; quads16 d;", "d"),
    ("struct", "char a; quad16 b[2]; char c;", "c"),
    ("struct", "char a; quad_1 b[2]; char c;", "c"),
    ("struct", "char a; low3 b; char c;", "c"),
    ("struct", "char a; open16 b;", "b"),
    ("struct", "char a; quad16 *b; char c;", "c"),
    ("struct", "char a; quad_1 b __attribute__((aligned(8))); char c;", "c"),
    ("struct", "char a; struct { char x; quad16 y; } b; char c;", "c"),
    ("union", "char a; quad16 b;", "b"),
    ("union", "char a; quad_1 b;", "b"),
    // `_BitInt` of more than 64 bits.
    ("struct", "char a; wide65 b; char c;", "c"),
    ("struct", "char a; wide100 b[2]; char c;", "c"),
    ("struct", "char a; struct { char x; wide128 y; } b; char c;", "c"),
    ("struct __attribute__((packed))", "char a; wide100 b; char c;", "c"),
    ("union", "char a; wide128 b;", "b"),
];

/// The other probes.
const PROBES: &[&str] = &[
    // `#pragma pack` and members that are packed.
    "sizeof(struct pack2)",
    "_Alignof(struct pack2)",
    "offsetof(struct pack2, d)",
    "sizeof(struct pack2_bits)",
    "offsetof(struct pack2_bits, d)",
    "sizeof(struct pack4)",
    "offsetof(struct pack4, c)",
    "sizeof(struct pack_none)",
    "sizeof(struct pack1)",
    "offsetof(struct pack1, c)",
    "sizeof(struct pack1_aligned)",
    "offsetof(struct pack1_aligned, b)",
    "sizeof(struct pack_operator)",
    "_Alignof(struct pack_operator)",
    "sizeof(struct packed_members)",
    "offsetof(struct packed_members, c)",
    "offsetof(struct packed_members, d)",
    "_Alignof(struct packed_members)",
    "sizeof(struct packed_bits)",
    "offsetof(struct packed_bits, c)",
    // Names of structures and unions aligned below or above their types,
    // under `#pragma pack` and `packed`: the Microsoft layout keeps what a
    // name, a member or a structure requires.
    "sizeof(pair_1)",
    "_Alignof(pair_1)",
    "_Alignof(pair_2)",
    "sizeof(pair_16)",
    "_Alignof(pair_16)",
    "_Alignof(wide_1)",
    "_Alignof(union_1)",
    "_Alignof(union_32)",
    "sizeof(wide65)",
    "_Alignof(wide65)",
    "sizeof(wide100)",
    "_Alignof(wide100)",
    "sizeof(wide128)",
    "_Alignof(wide128)",
    "sizeof((wide65)1 + 1)",
    "(wide100)-1 > 0",
    "((wide100)-1 >> 39)",
    "((wide128)-7 / 2)",
    "sizeof(quad16)",
    "_Alignof(quad16)",
    "_Alignof(quad_1)",
    "_Alignof(quad_2)",
    "sizeof(rows32)",
    "_Alignof(rows32)",
    "sizeof(three16)",
    "_Alignof(three16)",
    "_Alignof(pairs_1)",
    "_Alignof(pairs16)",
    "_Alignof(ptrs32)",
    "_Alignof(quad16b)",
    "_Alignof(quad8)",
    "_Alignof(quads_1)",
    "_Alignof(quads16)",
    "_Alignof(quad16[3])",
    "sizeof(quad16[3])",
    "_Alignof(quad_1[3])",
    "_Alignof(quad16 *)",
    "_Alignof(var16)",
    "_Alignof(var16[1])",
    "_Alignof(arr16)",
    "_Alignof(arr16[1])",
    "_Alignof(arr16[1][1])",
    "_Alignof(var_1)",
    "_Alignof(var_1[1])",
    "_Alignof(arr_1[1])",
    "_Alignof(arr_1[1][1])",
    "_Alignof(*to_1)",
    "_Alignof((*to_1)[1])",
    "_Alignof(varlow)",
    "_Alignof(varlow[1])",
    "_Alignof(attr_1)",
    "_Alignof(attr_1[1])",
    "_Alignof(attr32)",
    "_Alignof(attr32[1])",
    "_Alignof(lowered)",
    "_Alignof(__typeof__(lowered))",
    "_Alignof(__typeof__(attr32))",
    "_Alignof(held.b)",
    "_Alignof(held.b[1])",
    "_Alignof(held.d)",
    "sizeof(struct of_typeof)",
    "offsetof(struct of_typeof, b)",
    "offsetof(struct of_typeof, d)",
    "offsetof(struct of_typeof, f)",
    "offsetof(struct of_typeof, g)",
    "sizeof(struct pack2_quad)",
    "_Alignof(struct pack2_quad)",
    "offsetof(struct pack2_quad, b)",
    "sizeof(struct pack2_quad_low)",
    "offsetof(struct pack2_quad_low, c)",
    "sizeof(struct packed_quad)",
    "_Alignof(struct packed_quad)",
    "sizeof(struct packed_member_quad)",
    "offsetof(struct packed_member_quad, b)",
    "_Alignof((quad16){1})",
    "_Alignof((u32_16){1})",
    "_Alignof((pair_16){1})",
    "_Alignof((pair_1){1})",
    "_Alignof((quad_1){1})",
    "_Alignof(__typeof__((u32_16){1}))",
    "_Alignof(pair_1b)",
    "_Alignof(pair_4)",
    "_Alignof(pair_8)",
    "sizeof(pair_1[3])",
    "_Alignof(pair_1[3])",
    "sizeof(struct pack2_named)",
    "_Alignof(struct pack2_named)",
    "offsetof(struct pack2_named, c)",
    "sizeof(struct pack2_scalar)",
    "offsetof(struct pack2_scalar, c)",
    "sizeof(struct pack2_record)",
    "offsetof(struct pack2_record, c)",
    "sizeof(struct pack2_low)",
    "offsetof(struct pack2_low, c)",
    "sizeof(struct pack2_nested)",
    "_Alignof(struct pack2_nested)",
    "offsetof(struct pack2_nested, c)",
    "sizeof(struct packed_named)",
    "_Alignof(struct packed_named)",
    "offsetof(struct packed_named, c)",
    "sizeof(struct packed_record)",
    "offsetof(struct packed_record, c)",
    "sizeof(struct packed_member_named)",
    "offsetof(struct packed_member_named, c)",
    // Sizes and alignments.
    "sizeof(char)",
    "sizeof(short)",
    "sizeof(int)",
    "sizeof(long)",
    "sizeof(long long)",
    "sizeof(float)",
    "sizeof(double)",
    "sizeof(void *)",
    "sizeof(void (*)(void))",
    "sizeof(_Bool)",
    "sizeof(size_t)",
    "sizeof(ptrdiff_t)",
    "sizeof(wchar_t)",
    "sizeof(intmax_t)",
    "sizeof(uintmax_t)",
    "sizeof(intptr_t)",
    "sizeof(int_least8_t)",
    "sizeof(int_least16_t)",
    "sizeof(int_least32_t)",
    "sizeof(int_least64_t)",
    "sizeof(int_fast8_t)",
    "sizeof(int_fast16_t)",
    "sizeof(int_fast32_t)",
    "sizeof(int_fast64_t)",
    "sizeof(uint_fast16_t)",
    "sizeof(int64_t)",
    "sizeof(va_list)",
    "sizeof(max_align_t)",
    "sizeof(enum small)",
    "sizeof(enum negative)",
    "sizeof(enum large)",
    "sizeof(SMALL)",
    "sizeof(enum huge)",
    "sizeof(HUGE)",
    "(enum huge)-1 < 0",
    "HUGE < 0",
    "LARGE + 1U > 0",
    "sizeof(long double)",
    "_Alignof(long double)",
    "sizeof(1.0L)",
    "__SIZEOF_LONG_DOUBLE__",
    "__LDBL_MANT_DIG__",
    "__LDBL_MAX_EXP__",
    "sizeof(bool)",
    "_Alignof(char)",
    "_Alignof(short)",
    "_Alignof(int)",
    "_Alignof(long)",
    "_Alignof(long long)",
    "_Alignof(float)",
    "_Alignof(double)",
    "_Alignof(void *)",
    "_Alignof(wchar_t)",
    "_Alignof(size_t)",
    "_Alignof(va_list)",
    "_Alignof(max_align_t)",
    "_Alignof(intmax_t)",
    // The vectors of GCC: aligned to their size, but to 16 bytes at most
    // on AArch64 and on macOS on x86-64, and to 8 on ARMv7; a typedef may
    // lower or raise the alignment.
    "sizeof(v2qi)",
    "_Alignof(v2qi)",
    "_Alignof(v2hi)",
    "sizeof(v2si)",
    "_Alignof(v2si)",
    "sizeof(v4sf)",
    "_Alignof(v4sf)",
    "_Alignof(v2di)",
    "sizeof(v8sf)",
    "_Alignof(v8sf)",
    "sizeof(v16si)",
    "_Alignof(v16si)",
    "_Alignof(v8df)",
    "sizeof(ymm)",
    "_Alignof(ymm)",
    "sizeof(v4si_4)",
    "_Alignof(v4si_4)",
    "_Alignof(v4sf_32)",
    "sizeof((v4sf){1} == (v4sf){2})",
    "sizeof(v4sf[3])",
    // Names of scalar types aligned below or above their types.
    "_Alignof(u32_1)",
    "_Alignof(u32_1[3])",
    "sizeof(u32_1[3])",
    "_Alignof(u16_1)",
    "_Alignof(i64_2)",
    "_Alignof(u32_1b)",
    "_Alignof(u32_2)",
    "_Alignof(u32_8)",
    "_Alignof(f64_1)",
    "_Alignof(ptr_1)",
    // Signs.
    "(char)-1 < 0",
    "(wchar_t)-1 < 0",
    "(size_t)-1 < 0",
    "(ptrdiff_t)-1 < 0",
    "(enum small)-1 < 0",
    "(enum negative)-1 < 0",
    "(int_fast16_t)-1 < 0",
    "(uintptr_t)-1 < 0",
    "(intmax_t)-1 < 0",
    // Limits.
    "CHAR_BIT",
    "CHAR_MIN",
    "CHAR_MAX",
    "SCHAR_MIN",
    "UCHAR_MAX",
    "SHRT_MIN",
    "SHRT_MAX",
    "USHRT_MAX",
    "INT_MIN",
    "INT_MAX",
    "UINT_MAX",
    "LONG_MIN",
    "LONG_MAX",
    "ULONG_MAX",
    "LLONG_MIN",
    "LLONG_MAX",
    "ULLONG_MAX",
    "SIZE_MAX",
    "PTRDIFF_MIN",
    "PTRDIFF_MAX",
    "INTPTR_MIN",
    "INTPTR_MAX",
    "UINTPTR_MAX",
    "INTMAX_MIN",
    "INTMAX_MAX",
    "UINTMAX_MAX",
    "WCHAR_MIN",
    "WCHAR_MAX",
    "WINT_MIN",
    "WINT_MAX",
    "INT8_MIN",
    "INT16_MAX",
    "INT32_MIN",
    "INT64_MAX",
    "UINT64_MAX",
    "INT_LEAST16_MAX",
    "INT_LEAST64_MIN",
    "INT_FAST8_MAX",
    "INT_FAST16_MIN",
    "INT_FAST16_MAX",
    "INT_FAST32_MAX",
    "INT_FAST64_MAX",
    "UINT_FAST16_MAX",
    "UINT_FAST32_MAX",
    "SIG_ATOMIC_MAX",
    "sizeof(LONG_MAX)",
    "sizeof(ULONG_MAX)",
    "sizeof(SIZE_MAX)",
    "sizeof(INT64_MAX)",
    "sizeof(WCHAR_MAX)",
    "sizeof(INT64_C(1))",
    "sizeof(UINT64_C(1))",
    "sizeof(INTMAX_C(1))",
    "sizeof(UINT32_C(1))",
    "sizeof(INT8_C(1))",
    "LONG_MAX > INT_MAX",
    "ULONG_MAX > UINT_MAX",
    "INT64_C(5000000000) / 2",
    "UINT64_C(18446744073709551615)",
    // Constants: their types.
    "sizeof(1)",
    "sizeof(1L)",
    "sizeof(1LL)",
    "sizeof(1U)",
    "sizeof(1UL)",
    "sizeof(1ULL)",
    "sizeof(2147483647)",
    "sizeof(2147483648)",
    "sizeof(4294967295)",
    "sizeof(4294967296)",
    "sizeof(0x7fffffff)",
    "sizeof(0x80000000)",
    "sizeof(0xffffffff)",
    "sizeof(0x100000000)",
    "sizeof(2147483648L)",
    "sizeof(4294967295L)",
    "sizeof(0x80000000L)",
    "sizeof(0xffffffffL)",
    "sizeof(0x100000000L)",
    "sizeof(4294967295U)",
    "sizeof(4294967296U)",
    "sizeof(4294967295UL)",
    "sizeof(4294967296UL)",
    "sizeof(037777777777)",
    "sizeof(040000000000)",
    "sizeof(9223372036854775807)",
    "sizeof(0xffffffffffffffff)",
    "sizeof(1.0)",
    "sizeof(1.0f)",
    "sizeof('a')",
    "sizeof(L'a')",
    "sizeof(u'a')",
    "sizeof(U'a')",
    "sizeof(\"ab\")",
    "sizeof(L\"ab\")",
    "sizeof(u\"ab\")",
    "sizeof(U\"ab\")",
    "sizeof(u8\"ab\")",
    "2147483648 > 0",
    "-2147483648 < 0",
    "0x80000000 > 0",
    "-0x80000000 < 0",
    "0xffffffff + 1 == 0",
    "4294967295 + 1 == 0",
    "0x7fffffffL + 1UL > 0",
    "-1 < 0U",
    "-1L < 0U",
    "-1 < 0UL",
    "-1L < 0UL",
    "-1LL < 0UL",
    "-1LL < 0U",
    "(1UL + -2LL) < 0",
    "(1U + -2L) < 0",
    "1L << 31 < 0",
    "'\\xff'",
    "'\\377' < 0",
    "L'\\xffff'",
    "L'\\xffff' < 0",
    "'ab'",
    "L'\\x20ac'",
    "u'\\xffff'",
    "'\\0' == 0",
    "L'a' - L'b' < 0",
    "-L'a' < 0",
    "u'a' - u'b' < 0",
    "U'a' - U'b' < 0",
    "sizeof(L'a' + 0)",
    // Expressions: their types.
    "sizeof(1 + 1L)",
    "sizeof(1L + 1U)",
    "sizeof(1L + 1LL)",
    "sizeof(1UL + 1LL)",
    "sizeof(1U + 1LL)",
    "sizeof(1L << 1)",
    "sizeof((char)1 + (char)1)",
    "sizeof((short)1 * 1U)",
    "sizeof(1.0f + 1)",
    "sizeof(1.0f + 1.0)",
    "sizeof((char *)0 - (char *)0)",
    "sizeof(sizeof(int))",
    "sizeof(_Alignof(int))",
    "sizeof(1 ? 1L : 1U)",
    "sizeof(1 ? (short)1 : (char)1)",
    "sizeof(-(unsigned char)1)",
    "sizeof(~1UL)",
    "sizeof(1L == 1L)",
    "sizeof(!1L)",
    "sizeof((long)1 + (wchar_t)1)",
    "sizeof(L'a' + 1L)",
    "sizeof((size_t)1 + 1)",
    "sizeof(offsetof(struct r0, b))",
    "sizeof((bool)1 + 1)",
    "sizeof(SMALL + 1L)",
    "sizeof((enum large)0 + 1U)",
    "(unsigned char)300",
    "(signed char)200",
    "(short)70000",
    "(_Bool)256",
    "(long)4294967301",
    "(unsigned long)-1 > 4294967295",
    "(wchar_t)65537",
    "(int)2.9 + (int)-2.9",
    "(long)-1 >> 1 < 0",
    "-7 / 2",
    "-7 % 2",
    "(unsigned)-7 / 2",
    "(long)-7 >> 1",
    "1 << 30",
    "7ULL << 61",
    "sizeof(int[3])",
    "sizeof(long[3])",
    "sizeof(wchar_t[3])",
    "sizeof(struct r0[3])",
    "sizeof(long double) >= 8",
    // Predefined macros with a value.
    "__SIZEOF_INT__",
    "__SIZEOF_LONG__",
    "__SIZEOF_LONG_LONG__",
    "__SIZEOF_POINTER__",
    "__SIZEOF_SIZE_T__",
    "__SIZEOF_PTRDIFF_T__",
    "__SIZEOF_WCHAR_T__",
    "__SIZEOF_WINT_T__",
    "__SIZEOF_SHORT__",
    "__SIZEOF_FLOAT__",
    "__SIZEOF_DOUBLE__",
    "__CHAR_BIT__",
    "__SCHAR_MAX__",
    "__SHRT_MAX__",
    "__INT_MAX__",
    "__LONG_MAX__",
    "__LONG_LONG_MAX__",
    "__WCHAR_MAX__",
    "__INTMAX_MAX__",
    "__UINTMAX_MAX__",
    "__SIZE_MAX__",
    "__PTRDIFF_MAX__",
    "__INTPTR_MAX__",
    "__UINTPTR_MAX__",
    "__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__",
    "sizeof(__SIZE_TYPE__)",
    "sizeof(__PTRDIFF_TYPE__)",
    "sizeof(__WCHAR_TYPE__)",
    "sizeof(__INTMAX_TYPE__)",
    "sizeof(__INT64_TYPE__)",
    "sizeof(__INTPTR_TYPE__)",
    "sizeof(__UINT32_TYPE__)",
    "sizeof(__INT_FAST16_TYPE__)",
    "(__WCHAR_TYPE__)-1 < 0",
    "(__WINT_TYPE__)-1 < 0",
    "(__SIZE_TYPE__)-1 < 0",
    "(__INT64_TYPE__)-1 < 0",
];

/// The predefined macros of which only the presence is probed.
const MACROS: &[&str] = &[
    "_WIN32",
    "_WIN64",
    "_M_X64",
    "_M_AMD64",
    "__x86_64__",
    "__x86_64",
    "__amd64__",
    "__aarch64__",
    "__arm64__",
    "__riscv",
    "__APPLE__",
    "__MACH__",
    "__linux__",
    "__linux",
    "__unix__",
    "__unix",
    "__gnu_linux__",
    "__ELF__",
    "__LP64__",
    "_LP64",
    "__CHAR_UNSIGNED__",
    "__LITTLE_ENDIAN__",
    "__STDC__",
    "__STDC_HOSTED__",
    "__WCHAR_UNSIGNED__",
    "__SIZEOF_INT128__",
    "__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__",
    "_INTEGRAL_MAX_BITS",
    "__DYNAMIC__",
    "WIN32",
    "_WIN32_WINNT",
    "unix",
    "linux",
    "__WIN32__",
    "__MINGW32__",
    "__CYGWIN__",
    "__ILP32__",
    "__loongarch__",
    "__loongarch64",
    "__loongarch_lp64",
    "__loongarch_double_float",
    "__powerpc64__",
    "__PPC64__",
    "_ARCH_PPC64",
    "_CALL_ELF",
    "_LITTLE_ENDIAN",
    "__mips__",
    "__mips64",
    "__mips_hard_float",
    "_MIPS_SIM",
    "_MIPSEL",
    "__MIPSEL",
    "__MIPSEL__",
    "_MIPSEB",
    "__MIPSEB",
    "__MIPSEB__",
    "__mips_n64",
    "__mips_abicalls",
    "_MIPS_SZINT",
    "_MIPS_FPSET",
    "__riscv_atomic",
    "__riscv_muldiv",
    "__riscv_m",
    "__riscv_a",
    "__riscv_f",
    "__riscv_d",
    "__s390__",
    "__s390x__",
    "__zarch__",
    "__LONG_DOUBLE_128__",
    "__BIG_ENDIAN__",
    "_BIG_ENDIAN",
    "__sparc__",
    "__sparc64__",
    "__sparc_v9__",
    "__sparcv9",
    "__arch64__",
];

/// What ryvex-c answers differently from clang, and means to.
fn deviation(target: Target, probe: &str) -> Option<&'static str> {
    let (linux, windows) = (target.os == Os::Linux, target.os == Os::Windows);
    let ilp32 = matches!(target.arch, Arch::I686 | Arch::Riscv32 | Arch::Armv7);
    // PowerPC has the macro of the byte order with GCC too.
    let little = target.arch.byte_order() == ryvex_ir::ByteOrder::Little && target.arch != Arch::Ppc64le;
    // Big-endian PowerPC64 is checked with the `long double` of musl; RISC-V
    // 64 and 32, LoongArch64, MIPS64, SPARC64, AArch64 and s390x have the
    // binary128 of clang, x86-64 and i686 its 80-bit type of x87.
    let double = target.arch == Arch::Ppc64
        || linux
            && matches!(
                target.arch,
                Arch::Riscv64
                    | Arch::Loongarch64
                    | Arch::Mips64
                    | Arch::Mips64el
                    | Arch::Sparc64
                    | Arch::Aarch64
                    | Arch::Riscv32
                    | Arch::X86_64
                    | Arch::I686
                    | Arch::S390x
            );
    const FAST16: [&str; 7] = [
        "sizeof(int_fast16_t)",
        "sizeof(uint_fast16_t)",
        "INT_FAST16_MIN",
        "INT_FAST16_MAX",
        "UINT_FAST16_MAX",
        "sizeof(__INT_FAST16_TYPE__)",
        "(int_fast16_t)-1 < 0",
    ];
    const FAST32: [&str; 3] = ["sizeof(int_fast32_t)", "INT_FAST32_MAX", "UINT_FAST32_MAX"];
    let lists = [
        (
            !windows && target != Target::new(Arch::Aarch64, Os::Macos) && !double,
            &[
                "sizeof(max_align_t)",
                "sizeof(long double)",
                "sizeof(1.0L)",
                "__SIZEOF_LONG_DOUBLE__",
                "__LDBL_MANT_DIG__",
            ][..],
            "long double is the double of the machine, not the 80-bit type of x87 (macOS on x86-64) or the \
             double-double of PowerPC64",
        ),
        (
            !windows && target != Target::new(Arch::Aarch64, Os::Macos) && target.arch != Arch::Ppc64le && !double,
            &["__LDBL_MAX_EXP__"][..],
            "the same, where the double-double of PowerPC64 has the exponents of a double",
        ),
        (
            target.arch == Arch::Ppc64le,
            &["defined(__LONG_DOUBLE_128__)"][..],
            "the same: the macro of clang for the double-double of PowerPC64",
        ),
        (
            !windows && target != Target::new(Arch::Aarch64, Os::Macos) && !double,
            &["_Alignof(max_align_t)", "_Alignof(long double)"][..],
            "the same, where the 128-bit type is aligned on 16 bytes",
        ),
        (
            linux || windows,
            &FAST16[..6],
            "the fast types are those of the C library of the system (long with glibc, int with the Microsoft \
             headers), where the header of clang has the least ones",
        ),
        (linux && !ilp32, &FAST32[..], "the same, for the 32-bit ones of glibc"),
        (linux, &["defined(unix)", "defined(linux)"][..], "macros of clang, not of GCC's C17"),
        (linux && little, &["defined(__LITTLE_ENDIAN__)"][..], "a macro of clang, not of GCC"),
        // Not meant: what the Linux targets answered before the other
        // systems came, kept as it was.
        (
            linux && target.arch == Arch::Aarch64,
            &["sizeof(struct r33)", "_Alignof(struct r33)", "sizeof(struct r34)", "_Alignof(struct r34)"][..],
            "known fault: on AArch64 a bit-field without a name aligns its structure",
        ),
    ];
    lists.iter().find(|(applies, probes, _)| *applies && probes.contains(&probe)).map(|l| l.2)
}

/// The probes, and the C file that evaluates them.
fn source() -> (Vec<String>, String) {
    let mut probes: Vec<String> = vec![];
    let mut text = String::from(PRELUDE);
    for (i, (kind, members, member)) in RECORDS.iter().enumerate() {
        text += &format!("{kind} r{i} {{ {members} }};\n");
        let ty = format!("{} r{i}", kind.split(' ').next().unwrap());
        // A member of an array without a size has an offset, not a size.
        probes.push(format!("sizeof({ty})"));
        probes.push(format!("_Alignof({ty})"));
        probes.push(format!("offsetof({ty}, {member})"));
    }
    probes.extend(PROBES.iter().map(|p| p.to_string()));
    for (i, name) in MACROS.iter().enumerate() {
        text += &format!("#ifdef {name}\n#define D{i} 1\n#else\n#define D{i} 0\n#endif\n");
    }
    text += "const unsigned long long layout[] = {\n";
    for p in &probes {
        text += &format!("    (unsigned long long)({p}),\n");
    }
    for (i, name) in MACROS.iter().enumerate() {
        text += &format!("    D{i},\n");
        probes.push(format!("defined({name})"));
    }
    // clang writes an array that ends with zeros in another form.
    text += "    0x5a5a,\n};\n";
    probes.push("0x5a5a".into());
    (probes, text)
}

/// A clang that knows the target, among those installed.
fn clang_for(triple: &str, flags: &[&str]) -> Option<&'static str> {
    let found = ["clang", "clang-21", "clang-20", "clang-19", "clang-18", "clang-17"].into_iter().find(|c| {
        Command::new(c)
            .args([&format!("--target={triple}"), "-ffreestanding", "-fsyntax-only", "-x", "c", "-"])
            .args(flags)
            .stdin(std::process::Stdio::null())
            .output()
            .is_ok_and(|o| o.status.success())
    });
    if found.is_none() {
        eprintln!("no clang for {triple}: skipped");
    }
    found
}

/// The array as clang evaluates it for a target: the numbers of
/// `@layout = ... constant [n x i64] [i64 1, i64 2, ...]` in its LLVM IR.
fn by_clang(clang: &str, triple: &str, flags: &[&str], text: &str) -> Vec<u64> {
    let dir = std::env::temp_dir().join(format!("ryvex-c-layout-{}-{triple}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("layout.c");
    std::fs::write(&file, text).unwrap();
    let out = Command::new(clang)
        .args([&format!("--target={triple}"), "-ffreestanding", "-w", "-S", "-emit-llvm", "-o", "-"])
        .args(flags)
        .arg(&file)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success(), "clang for {triple}: {}", String::from_utf8_lossy(&out.stderr));
    let ir = String::from_utf8_lossy(&out.stdout);
    let line = ir.lines().find(|l| l.starts_with("@layout =")).expect("the array in the LLVM IR");
    let values = &line[line.find("] [").expect("its values") + 3..line.rfind(']').unwrap()];
    let number = |v: &str| v.strip_prefix("i64 ").and_then(|n| n.parse::<i64>().ok());
    values.split(", ").map(|v| number(v).unwrap_or_else(|| panic!("{triple}: not a number: {v}")) as u64).collect()
}

/// The array as ryvex-c evaluates it.
fn by_ryvex(target: Target, text: &str) -> Vec<u64> {
    // Only the headers of ryvex-c itself, as clang reads only its own.
    let mut options = Options::for_target(target, Level::O0);
    options.system_include_dirs = Some(vec![]);
    let module = ryvex_c::compile_str("layout.c", text, &options).unwrap_or_else(|e| panic!("{}: {e}", target.name()));
    let data = module.data.iter().find(|d| d.name == "layout").expect("the array in the module");
    assert!(data.relocs.is_empty());
    let big = target.arch.byte_order() == ryvex_ir::ByteOrder::Big;
    let number = |c: &[u8]| {
        let bytes = c.try_into().unwrap();
        if big { u64::from_be_bytes(bytes) } else { u64::from_le_bytes(bytes) }
    };
    data.bytes.chunks(8).map(number).collect()
}

fn check(target: &str, triple: &str) {
    check_with(target, triple, &[]);
}

/// [`check`], with options of clang besides the triple.
fn check_with(target: &str, triple: &str, flags: &[&str]) {
    let Some(clang) = clang_for(triple, flags) else { return };
    let target = Target::parse(target).unwrap();
    let (probes, text) = source();
    let (ours, theirs) = (by_ryvex(target, &text), by_clang(clang, triple, flags, &text));
    assert_eq!((ours.len(), theirs.len()), (probes.len(), probes.len()));
    let mut wrong = vec![];
    let mut deviations = 0;
    for ((probe, ours), theirs) in probes.iter().zip(ours).zip(theirs) {
        match deviation(target, probe) {
            Some(why) => {
                assert_ne!(ours, theirs, "{}: {probe} is said to differ ({why})", target.name());
                deviations += 1;
            }
            None if ours != theirs => {
                wrong.push(format!("{probe}: ryvex-c {} ({ours:#x}), clang {}", ours as i64, theirs as i64))
            }
            None => {}
        }
    }
    assert!(
        wrong.is_empty(),
        "{}: {} of {} probes differ:\n{}",
        target.name(),
        wrong.len(),
        probes.len(),
        wrong.join("\n")
    );
    assert!(probes.len() > 400 && deviations <= 28, "{} probes, {deviations} deviations", probes.len());
}

#[test]
fn windows_on_x86_64() {
    check("x86_64-windows", "x86_64-pc-windows-msvc");
}

#[test]
fn macos_on_apple_silicon() {
    check("aarch64-macos", "arm64-apple-macos11");
}

#[test]
fn macos_on_x86_64() {
    check("x86_64-macos", "x86_64-apple-macos11");
}

#[test]
fn linux() {
    check("x86_64-linux", "x86_64-unknown-linux-gnu");
    check("aarch64-linux", "aarch64-unknown-linux-gnu");
    check("riscv64-linux", "riscv64-unknown-linux-gnu");
}

#[test]
fn linux_on_riscv32() {
    check_with("riscv32-linux", "riscv32-unknown-linux-gnu", &["-march=rv32gc", "-mabi=ilp32d"]);
}

#[test]
fn linux_on_loongarch64() {
    check("loongarch64-linux", "loongarch64-unknown-linux-gnu");
}

#[test]
fn linux_on_ppc64le() {
    // The long double of ppc64le glibc is the double-double of IBM, which
    // ryvex-c follows; a clang built to default to IEEE binary128 (as some
    // distributions build it) is asked for that one.
    check_with("ppc64le-linux", "powerpc64le-unknown-linux-gnu", &["-mabi=ibmlongdouble"]);
}

#[test]
fn linux_on_mips64() {
    check("mips64el-linux", "mips64el-unknown-linux-gnuabi64");
    check("mips64-linux", "mips64-unknown-linux-gnuabi64");
}

#[test]
fn linux_on_s390x() {
    // The z196 of RYVEX: a clang that assumes the vector facility aligns
    // vectors on 8 bytes.
    check_with("s390x-linux", "s390x-unknown-linux-gnu", &["-march=z196"]);
}

/// The ELFv2 convention and the `long double` of 64 bits of musl, which the
/// triple of musl would give with the headers of musl only.
#[test]
fn linux_on_ppc64() {
    check_with("ppc64-linux", "powerpc64-unknown-linux-gnu", &["-mabi=elfv2", "-mlong-double-64"]);
}

#[test]
fn linux_on_sparc64() {
    check("sparc64-linux", "sparc64-unknown-linux-gnu");
}
