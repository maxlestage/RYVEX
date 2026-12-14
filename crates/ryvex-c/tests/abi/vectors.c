/* The vectors of GCC (`__attribute__((vector_size(N)))`) across calls,
   compiled twice, as side A (-DSIDE_A) and as side B, like abi.c: each
   side defines the functions below under its own prefix and calls those
   of the other side and its own, and every result goes to check().

   Vectors of 2, 4, 8, 16, 32 and 64 bytes, of integers and of floats, as
   arguments and results: among integers and floats, after the registers
   are all taken (on the stack), through a pointer to a function, through
   the address of one, and among variable arguments (passed by each, read
   by the va_arg of each, through a pointer to the function too). The vectors of 16 bytes are left out on
   PowerPC64 (clang passes them in the registers of Altivec, which RYVEX
   refuses) and on Windows on ARM64 (whole in a vector register, which
   its backend does not place: refused), those of 32 and 64 bytes on x86-64 (clang returns them in
   registers of SSE, GCC in memory: refused) but those of 32 bytes in a
   build for AVX (in ymm registers), and on x86-64 Linux one of
   one double; on AArch64 the results of fewer than 8 bytes. Then
   structures and unions of vectors on the 64-bit targets, below. i686
   and ARMv7 pass vectors in registers RYVEX refuses: the file is not run
   there; on SPARC64, which passes a vector alone in float registers, the
   structures and unions alone. */

#include <stdarg.h>

#ifdef SIDE_A
#define MINE(name) a_##name
#define THEIRS(name) b_##name
#else
#define MINE(name) b_##name
#define THEIRS(name) a_##name
#endif

/* SPARC64: a vector alone in registers of floats, which RYVEX refuses;
   only the structures and unions of vectors run there. */
#ifdef __sparc__
#define BARE 0
#else
#define BARE 1
#endif

#if defined(__powerpc__) || defined(_WIN32) && defined(__aarch64__) || !BARE
#define HAS16 0
#else
#define HAS16 1
#endif
/* x86-64 System V: clang passes a vector of one double in memory and
   returns it in xmm0, GCC returns it in memory (refused). */
#if defined(__x86_64__) && !defined(_WIN32) || !BARE
#define ONE_DOUBLE 0
#else
#define ONE_DOUBLE 1
#endif
/* AArch64: clang returns a vector of fewer than 8 bytes with its elements
   widened in a vector register (refused). */
#if defined(__aarch64__) || !BARE
#define SMALL_RESULTS 0
#else
#define SMALL_RESULTS 1
#endif
/* x86-64: those of 32 bytes in ymm registers in a build for AVX (System
   V), refused otherwise; those of 64 bytes refused. */
#if (!defined(__x86_64__) || defined(__AVX__) && !defined(_WIN32)) && BARE
#define HAS32 1
#else
#define HAS32 0
#endif
#if defined(__x86_64__) || !BARE
#define HAS64 0
#else
#define HAS64 1
#endif

typedef unsigned long long u64;
typedef long long i64;

typedef signed char v2c __attribute__((vector_size(2)));
typedef unsigned char v4c __attribute__((vector_size(4)));
typedef float v1f __attribute__((vector_size(4)));
typedef int v2i __attribute__((vector_size(8)));
typedef float v2f __attribute__((vector_size(8)));
typedef double v1d __attribute__((vector_size(8)));
typedef long long v1l __attribute__((vector_size(8)));
typedef short v4s __attribute__((vector_size(8)));
typedef float v4f __attribute__((vector_size(16)));
typedef int v4i __attribute__((vector_size(16)));
typedef double v2d __attribute__((vector_size(16)));
typedef short v8s __attribute__((vector_size(16)));
typedef long long v2l __attribute__((vector_size(16)));
typedef float v8f __attribute__((vector_size(32)));
typedef long long v4l __attribute__((vector_size(32)));
typedef double v8d __attribute__((vector_size(64)));

void check(u64 value);

/* Each element in one value; a float as four times itself. */
#define FOLD(v, n, conv)                          \
    do {                                          \
        u64 h_ = 17;                              \
        for (int i_ = 0; i_ < (n); i_++)          \
            h_ = h_ * 31 + (u64)conv((v)[i_]);    \
        check(h_);                                \
    } while (0)
#define INT(x) (x)
#define FLT(x) ((i64)((x) * 4))

#if SMALL_RESULTS
v2c MINE(c2)(v2c a, int k) { return a + (signed char)k; }
v4c MINE(c4)(int k, v4c a, v4c b) { return (a ^ b) + (unsigned char)k; }
#endif
#if BARE
/* The small ones as arguments only. */
i64 MINE(small)(v2c a, int k, v4c b, v2c c) { return (a[0] + 3 * a[1]) * k + b[0] + 5 * b[1] + 7 * b[2] + b[3] - c[1]; }
v1f MINE(f1)(v1f a, float x) { return a * x; }
v2i MINE(i2)(v2i a, i64 k, v2i b) { return a * b + (int)k; }
v2f MINE(f2)(double d, v2f a, float x, v2f b) { return a + b * x + (float)d; }
#if ONE_DOUBLE
v1d MINE(d1)(v1d a, int k, v1d b) { return a - b + k; }
#endif
v4s MINE(s4)(v4s a, v4s b) { return (a << 2) - b; }
#endif

#if HAS16
v4f MINE(f4)(v4f a, v4f b) { return a * b + 1; }
v4i MINE(i4)(int k, v4i a, double d, v4i b, i64 l) { return (a - b) * k + (int)d + (int)l; }
v2d MINE(d2)(v2d a, float x, v2d b) { return a / 2 + b * x; }
v8s MINE(s8)(v8s a, short k) { return a * k + (v8s){1, 2, 3, 4, 5, 6, 7, 8}; }
v2l MINE(l2)(v2l a, v2l b) { return a + (b << 3); }
/* Ten: the registers of vectors of most targets taken, the last ones on
   the stack. */
v4f MINE(ten)(v4f a, v4f b, v4f c, v4f d, v4f e, v4f f, v4f g, v4f h, v4f i, v4f j) {
    return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h + 9 * i + 10 * j;
}
/* Floats first, then the vectors and more floats. */
v2d MINE(after_floats)(double a, double b, double c, double d, double e, double f, double g, v2d x, double h, v2d y,
                       float i) {
    return x * (a + b + c + d) + y * (e + f + g) + h + i;
}
/* The integer registers taken. */
v4i MINE(after_ints)(i64 a, i64 b, i64 c, i64 d, i64 e, i64 f, i64 g, v4i x, i64 h, v4i y) {
    return x * (int)(a + b + c) + y * (int)(d + e + f) + (int)(g + h);
}
/* A small vector among large ones. */
v2f MINE(mixed)(v4f a, v2f b, v4i c, v4c d) {
    return b + (v2f){a[0] + (float)c[1], a[3] - (float)d[2]};
}
#endif

#if HAS32
v8f MINE(f8)(v8f a, int k, v8f b) { return a + b * (float)k; }
v4l MINE(l4)(v4l a, v4l b, i64 k) { return a - b + k; }
#endif
#if HAS64
v8d MINE(d8)(v8d a, double x) { return a * x; }
#endif

/* Vectors among variable arguments, among integers and doubles, read by
   va_arg on each side: in the save areas of the registers, past them on
   the stack, by the address of a copy where the convention passes them so.

   Left out where RYVEX refuses va_arg of them, which is where clang's
   va_arg does not read them where clang's caller puts them: on Windows,
   those of 8 bytes or fewer of several elements (x64: clang's caller
   passes their address, its va_arg reads them in place; ARM64: those of
   8 bytes, which its caller puts in a vector register); on big-endian
   MIPS64 those of 4 bytes (at the other end of their doubleword); those
   of 32 bytes on PowerPC64 and Windows on ARM64 (va_arg reads them in
   place, the caller passes their address), and where calls refuse them
   (x86-64, where they are in memory even in a build for AVX). */
#if defined(__mips__) && defined(__MIPSEB__) || !BARE
#define VARY_SMALL 0
#else
#define VARY_SMALL 1
#endif
#if defined(_WIN32) || !BARE
#define VARY 0
#else
#define VARY 1
#endif
#if HAS32 && !defined(__powerpc__) && !defined(_WIN32) && !defined(__x86_64__)
#define VARY32 1
#else
#define VARY32 0
#endif
/* Those of 4 bytes or fewer, as the integer they make: not on Windows on
   x64 (several elements) nor on big-endian MIPS64. */
#if VARY_SMALL && !(defined(_WIN32) && defined(__x86_64__))
#define VARY4 1
#else
#define VARY4 0
#endif
/* The vectors of one element, which Windows on x64 passes as that
   element: not one of 8 bytes on Windows on ARM64 (in a vector register)
   and on x86-64 Linux (one double, refused), nor one of 4 bytes on
   big-endian MIPS64. */
#if ONE_DOUBLE && VARY_SMALL && !(defined(_WIN32) && defined(__aarch64__))
#define VARY_ONE 1
#else
#define VARY_ONE 0
#endif

/* Each value a variable argument gives, folded into one. */
#define MIX(h, x) ((h) = (h) * 1000003 + (u64)(x))
#define MIX_INT(h, v, n)                  \
    do {                                  \
        for (int i_ = 0; i_ < (n); i_++)  \
            MIX(h, (v)[i_]);              \
    } while (0)
#define MIX_FLT(h, v, n)                  \
    do {                                  \
        for (int i_ = 0; i_ < (n); i_++)  \
            MIX(h, FLT((v)[i_]));         \
    } while (0)

#if VARY
u64 MINE(vary)(int n, ...) {
    va_list ap;
    va_start(ap, n);
    u64 h = (u64)n;
    v2i a = va_arg(ap, v2i);
    MIX_INT(h, a, 2);
    MIX(h, FLT(va_arg(ap, double)));
    v2f b = va_arg(ap, v2f);
    MIX_FLT(h, b, 2);
#if VARY_SMALL
    v4c c = va_arg(ap, v4c);
    MIX_INT(h, c, 4);
    v1f f = va_arg(ap, v1f);
    MIX_FLT(h, f, 1);
#endif
    MIX(h, va_arg(ap, int));
    va_end(ap);
    return h;
}
#endif
#if HAS16
u64 MINE(vary16)(int n, ...) {
    va_list ap;
    va_start(ap, n);
    u64 h = (u64)n;
    v4f e = va_arg(ap, v4f);
    MIX_FLT(h, e, 4);
    MIX(h, va_arg(ap, int));
    v2l l = va_arg(ap, v2l);
    MIX_INT(h, l, 2);
    MIX(h, FLT(va_arg(ap, double)));
    v8s s = va_arg(ap, v8s);
    MIX_INT(h, s, 8);
    va_end(ap);
    return h;
}

/* Ten vectors of 16 bytes, eight integers, doubles: the registers of
   each kind all taken, the last vectors on the stack after an odd number
   of words. */
u64 MINE(vary_many)(int n, ...) {
    va_list ap;
    va_start(ap, n);
    u64 h = (u64)n;
    for (int i = 0; i < 8; i++) {
        v4f v = va_arg(ap, v4f);
        MIX_FLT(h, v, 4);
    }
    for (int i = 0; i < 8; i++)
        MIX(h, va_arg(ap, i64));
    v4i x = va_arg(ap, v4i);
    MIX_INT(h, x, 4);
    MIX(h, FLT(va_arg(ap, double)));
    v2d y = va_arg(ap, v2d);
    MIX_FLT(h, y, 2);
    MIX(h, va_arg(ap, int));
    va_end(ap);
    return h;
}

/* A va_list given to another function, which reads the vectors. */
static u64 MINE(read_list)(int n, va_list ap) {
    u64 h = (u64)n;
    for (int i = 0; i < n; i++) {
        v4i v = va_arg(ap, v4i);
        MIX_INT(h, v, 4);
        MIX(h, va_arg(ap, int));
    }
    return h;
}

u64 MINE(vary_list)(int n, ...) {
    va_list ap;
    va_start(ap, n);
    u64 h = MINE(read_list)(n, ap);
    va_end(ap);
    return h;
}
#endif
#if VARY4
u64 MINE(vary4)(int n, ...) {
    va_list ap;
    va_start(ap, n);
    u64 h = (u64)n;
    v2c a = va_arg(ap, v2c);
    MIX_INT(h, a, 2);
    MIX(h, va_arg(ap, int));
    v4c b = va_arg(ap, v4c);
    MIX_INT(h, b, 4);
    MIX(h, FLT(va_arg(ap, double)));
    v1f c = va_arg(ap, v1f);
    MIX_FLT(h, c, 1);
    va_end(ap);
    return h;
}
#endif
#if VARY_ONE
u64 MINE(vary1)(int n, ...) {
    va_list ap;
    va_start(ap, n);
    u64 h = (u64)n;
    v1f f = va_arg(ap, v1f);
    MIX_FLT(h, f, 1);
    MIX(h, va_arg(ap, int));
    v1d d = va_arg(ap, v1d);
    MIX_FLT(h, d, 1);
    va_end(ap);
    return h;
}
#endif
#if VARY32
u64 MINE(vary32)(int n, ...) {
    va_list ap;
    va_start(ap, n);
    u64 h = (u64)n;
    MIX(h, va_arg(ap, int));
    v4l l = va_arg(ap, v4l);
    MIX_INT(h, l, 4);
    MIX(h, FLT(va_arg(ap, double)));
    v8f f = va_arg(ap, v8f);
    MIX_FLT(h, f, 8);
    MIX(h, va_arg(ap, i64));
    va_end(ap);
    return h;
}
#endif

/* Structures and arrays of vectors by value, where RYVEX passes them as
   clang does (the 64-bit targets): of the class SSE for a vector of 8
   bytes on x86-64 System V, whole in a register of SSE for one of 16 bytes
   alone, in memory beyond 16 bytes; homogeneous aggregates of 1 to 4
   vectors of one size in vector registers on AArch64 (d registers for 8
   bytes), the others in integer registers or by the address of a copy;
   as the other structures on Windows on x64; in the integer registers of
   their doublewords or by reference elsewhere. Those of vectors of 16
   bytes are left out on Windows on ARM64 (whole in vector registers,
   refused as a vector of 16 bytes alone is). Among variable arguments,
   read by the va_arg of each side, but on Windows and macOS. */
#if __SIZEOF_POINTER__ == 8
#define STRUCTS 1
#else
#define STRUCTS 0
#endif
/* PowerPC64: an argument holding a vector of 16 bytes or more is refused
   (in the vector registers of Altivec, or aligned to 16 in an even
   doubleword). */
#if STRUCTS && !defined(__powerpc__)
#define ARGS16 1
#else
#define ARGS16 0
#endif
#if ARGS16 && !(defined(_WIN32) && defined(__aarch64__))
#define STRUCTS16 1
#else
#define STRUCTS16 0
#endif
/* Among variable arguments: not on SPARC64, where clang's caller leaves
   the floats of a structure in float registers, which its own va_arg
   does not read. */
#if STRUCTS && !defined(_WIN32) && !defined(__APPLE__) && BARE
#define VARY_STRUCTS 1
#else
#define VARY_STRUCTS 0
#endif
#if VARY_STRUCTS && STRUCTS16
#define VARY_UNIONS 1
#else
#define VARY_UNIONS 0
#endif

#if STRUCTS
struct hva2 { v2f a; v2f b; };
struct hva3 { v4s a[3]; };
struct mixed8 { v2i a; i64 b; };
struct floats8 { float x; float y; v2f z; };
struct five { v2f a, b, c, d, e; };
struct one8 { v4s a; };

struct hva2 MINE(st_hva2)(struct hva2 x, int k, struct hva2 y) {
    struct hva2 r = {x.a * y.b + (float)k, x.b - y.a};
    return r;
}
struct hva3 MINE(st_hva3)(double d, struct hva3 x, struct one8 y) {
    struct hva3 r = {{x.a[0] + y.a, x.a[1] * y.a, x.a[2] - (short)d}};
    return r;
}
struct mixed8 MINE(st_mixed8)(struct mixed8 x, struct floats8 f) {
    struct mixed8 r = {x.a * 3 + (int)f.x, x.b + (i64)(f.z[1] * 4) + (i64)f.y};
    return r;
}
struct floats8 MINE(st_floats8)(struct floats8 f, float s) {
    struct floats8 r = {f.y * s, f.x + s, f.z * s};
    return r;
}
struct five MINE(st_five)(struct five x, struct one8 o, int k) {
    struct five r = {x.e, x.d + (float)k, x.c, x.b * 2, x.a + (float)o.a[3]};
    return r;
}
/* The vector registers of most targets taken: the last ones whole on the
   stack. */
#if BARE
v2f MINE(st_many)(struct hva2 a, struct hva2 b, struct hva2 c, struct hva2 d, struct hva2 e, v2f f) {
    return a.a + b.b + c.a * 2 + d.b * 3 + e.a * 4 + e.b + f;
}
#endif
#endif
#if STRUCTS16
struct one16 { v4f a; };
struct two16 { v4i a; v4i b; };
struct one16 MINE(st_one16)(struct one16 x, float s, struct one16 y) {
    struct one16 r = {x.a * s + y.a};
    return r;
}
struct two16 MINE(st_two16)(struct two16 x, int k) {
    struct two16 r = {x.b + k, x.a - x.b};
    return r;
}
#endif
/* Unions with vectors, and vectors of one element of 8 bytes in
   structures: on x86-64 System V the classes of the members merged by
   eightbyte, a union too (SSE for floats and vectors of 8 bytes, SSE and
   SSEUP for one of 16 bytes, whole in one register when nothing else
   shares its eightbytes, INTEGER over SSE, the class MEMORY for a vector
   of one double, in memory and whole on the stack); on AArch64 a union of
   vectors of one size is a homogeneous aggregate of its largest member,
   and the vectors of one element of 8 bytes are vectors of 8 bytes as the
   others; the others in integer registers, an even pair for 16 bytes
   aligned to 16; on Windows on x64 by their size. */
#if STRUCTS
union u4f { v4f v; float f[4]; };
union u2f { v2f v; double d; };
union u2i { v2f v; v2i i; };
union u4i { v4f v; int i[4]; };
struct nest { union u2i x; v2f y; };
struct one1 { v1d a; };
struct two1 { v1l a; v1d b; };
struct onel { v1l a; i64 k; };

union u2f MINE(un_u2f)(union u2f a, union u2i b, double d) {
    union u2f r;
    r.v = a.v + b.v * (float)d;
    return r;
}
#if ARGS16
union u4f MINE(un_u4f)(union u4f a, int k, union u4f b) {
    union u4f r;
    r.v = a.v * (float)k + b.v;
    r.f[2] += a.f[0];
    return r;
}
union u4i MINE(un_u4i)(union u4i a, union u2i b) {
    a.i[1] += b.i[0];
    a.i[3] -= b.i[1];
    return a;
}
#endif
struct nest MINE(st_nest)(struct nest a, float x) {
    a.x.v = a.x.v * x + a.y;
    a.y = a.y - x;
    return a;
}
struct one1 MINE(st_one1)(struct one1 a, double d, struct one1 b) {
    struct one1 r = {a.a * d - b.a};
    return r;
}
struct two1 MINE(st_two1)(struct two1 a, i64 k, struct one1 o) {
    struct two1 r = {a.a + k, a.b * 2 + o.a};
    return r;
}
struct onel MINE(st_onel)(struct onel a, struct onel b) {
    struct onel r = {a.a - b.a, a.k * b.k};
    return r;
}

/* Of 32 bytes: one vector alone in a structure, an array of one or a
   union of such, in a ymm register in a build for AVX on x86-64 System V
   (in memory otherwise, which RYVEX refuses for an argument: there, as
   results alone), by the address of a copy and in memory elsewhere. */
#if defined(__x86_64__) && !defined(_WIN32) && !defined(__AVX__) || !ARGS16
#define Y32ARGS 0
#else
#define Y32ARGS 1
#endif
struct y8f { v8f a; };
struct y4l { struct { v4l x; } in; };
struct ya { v8f a[1]; };
union yu { v8f a; v4l b; };
struct y8f MINE(st_y8f_make)(float x, int k) {
    struct y8f r = {{x, 1, 2, 3, x + 4, 5, (float)k, -x}};
    return r;
}
union yu MINE(un_yu_make)(i64 k) {
    union yu r;
    r.b = (v4l){k, k << 33, -k, 5};
    return r;
}
#if Y32ARGS
struct y8f MINE(st_y8f)(struct y8f a, int k, struct y8f b) {
    struct y8f r = {a.a + b.a * (float)k};
    return r;
}
struct y4l MINE(st_y4l)(struct y4l a, struct ya b, double d) {
    struct y4l r;
    r.in.x = a.in.x * 3 + (i64)(b.a[0][2] * 4) + (i64)d;
    return r;
}
union yu MINE(un_yu)(union yu a, i64 k) {
    a.b = a.b - k;
    return a;
}
#endif
#endif
#if STRUCTS16
union u4q { v4f v; v4i i; };
union um { v2f v; v4f q; };
union u4q MINE(un_u4q)(union u4q a, union u4q b, float x) {
    union u4q r;
    r.v = a.v * x + b.v;
    return r;
}
union um MINE(un_um)(union um a, int k) {
    union um r;
    r.q = a.q + (float)k;
    return r;
}
#if BARE
/* Nine: the registers of vectors taken, the last one on the stack. */
v4f MINE(un_many)(union u4q a, union u4q b, union u4q c, union u4q d, union u4q e, union u4q f, union u4q g,
                  union u4q h, union u4q i) {
    return a.v + 2 * b.v + 3 * c.v + 4 * d.v + 5 * e.v + 6 * f.v + 7 * g.v + 8 * h.v + 9 * i.v;
}
#endif
#endif
#if VARY_UNIONS
u64 MINE(vary_unions)(int n, ...) {
    va_list ap;
    va_start(ap, n);
    u64 h = (u64)n;
    union u4f a = va_arg(ap, union u4f);
    MIX_FLT(h, a.f, 4);
    MIX(h, va_arg(ap, int));
    struct one1 o = va_arg(ap, struct one1);
    MIX_FLT(h, o.a, 1);
    union u2i u = va_arg(ap, union u2i);
    MIX_INT(h, u.i, 2);
    struct onel l = va_arg(ap, struct onel);
    MIX(h, l.a[0]);
    MIX(h, l.k);
    union u4q q = va_arg(ap, union u4q);
    MIX_INT(h, q.i, 4);
    union u4i w = va_arg(ap, union u4i);
    MIX_INT(h, w.i, 4);
    MIX(h, FLT(va_arg(ap, double)));
    va_end(ap);
    return h;
}
#endif

#if VARY_STRUCTS
u64 MINE(vary_structs)(int n, ...) {
    va_list ap;
    va_start(ap, n);
    u64 h = (u64)n;
    struct hva2 a = va_arg(ap, struct hva2);
    MIX_FLT(h, a.a, 2);
    MIX_FLT(h, a.b, 2);
    MIX(h, va_arg(ap, int));
    struct mixed8 m = va_arg(ap, struct mixed8);
    MIX_INT(h, m.a, 2);
    MIX(h, m.b);
    struct floats8 f = va_arg(ap, struct floats8);
    MIX(h, FLT(f.x));
    MIX_FLT(h, f.z, 2);
    struct hva3 s = va_arg(ap, struct hva3);
    MIX_INT(h, s.a[2], 4);
    MIX(h, FLT(va_arg(ap, double)));
    va_end(ap);
    return h;
}
#endif

#if BARE
typedef v2i (*vfn)(v2i, i64, v2i);
vfn MINE(pick)(void) { return MINE(i2); }

void MINE(store)(v2f a, v4c b, v2f *pa, v4c *pb) {
    *pa = a + 1;
    *pb = b - 1;
}
#endif

#if SMALL_RESULTS
v2c THEIRS(c2)(v2c, int);
v4c THEIRS(c4)(int, v4c, v4c);
#endif
#if BARE
i64 THEIRS(small)(v2c, int, v4c, v2c);
v1f THEIRS(f1)(v1f, float);
v2i THEIRS(i2)(v2i, i64, v2i);
v2f THEIRS(f2)(double, v2f, float, v2f);
#endif
#if ONE_DOUBLE
v1d THEIRS(d1)(v1d, int, v1d);
#endif
#if BARE
v4s THEIRS(s4)(v4s, v4s);
#endif
#if HAS16
v4f THEIRS(f4)(v4f, v4f);
v4i THEIRS(i4)(int, v4i, double, v4i, i64);
v2d THEIRS(d2)(v2d, float, v2d);
v8s THEIRS(s8)(v8s, short);
v2l THEIRS(l2)(v2l, v2l);
v4f THEIRS(ten)(v4f, v4f, v4f, v4f, v4f, v4f, v4f, v4f, v4f, v4f);
v2d THEIRS(after_floats)(double, double, double, double, double, double, double, v2d, double, v2d, float);
v4i THEIRS(after_ints)(i64, i64, i64, i64, i64, i64, i64, v4i, i64, v4i);
v2f THEIRS(mixed)(v4f, v2f, v4i, v4c);
#endif
#if HAS32
v8f THEIRS(f8)(v8f, int, v8f);
v4l THEIRS(l4)(v4l, v4l, i64);
#endif
#if HAS64
v8d THEIRS(d8)(v8d, double);
#endif
#if VARY
u64 THEIRS(vary)(int, ...);
#endif
#if HAS16
u64 THEIRS(vary16)(int, ...);
u64 THEIRS(vary_many)(int, ...);
u64 THEIRS(vary_list)(int, ...);
#endif
#if VARY4
u64 THEIRS(vary4)(int, ...);
#endif
#if VARY_ONE
u64 THEIRS(vary1)(int, ...);
#endif
#if VARY32
u64 THEIRS(vary32)(int, ...);
#endif
#if BARE
vfn THEIRS(pick)(void);
#endif
#if STRUCTS
struct hva2 THEIRS(st_hva2)(struct hva2, int, struct hva2);
struct hva3 THEIRS(st_hva3)(double, struct hva3, struct one8);
struct mixed8 THEIRS(st_mixed8)(struct mixed8, struct floats8);
struct floats8 THEIRS(st_floats8)(struct floats8, float);
struct five THEIRS(st_five)(struct five, struct one8, int);
#if BARE
v2f THEIRS(st_many)(struct hva2, struct hva2, struct hva2, struct hva2, struct hva2, v2f);
#endif
#endif
#if STRUCTS16
struct one16 THEIRS(st_one16)(struct one16, float, struct one16);
struct two16 THEIRS(st_two16)(struct two16, int);
#endif
#if VARY_STRUCTS
u64 THEIRS(vary_structs)(int, ...);
#endif
#if STRUCTS
union u2f THEIRS(un_u2f)(union u2f, union u2i, double);
#if ARGS16
union u4f THEIRS(un_u4f)(union u4f, int, union u4f);
union u4i THEIRS(un_u4i)(union u4i, union u2i);
#endif
struct nest THEIRS(st_nest)(struct nest, float);
struct one1 THEIRS(st_one1)(struct one1, double, struct one1);
struct two1 THEIRS(st_two1)(struct two1, i64, struct one1);
struct onel THEIRS(st_onel)(struct onel, struct onel);
struct y8f THEIRS(st_y8f_make)(float, int);
union yu THEIRS(un_yu_make)(i64);
#if Y32ARGS
struct y8f THEIRS(st_y8f)(struct y8f, int, struct y8f);
struct y4l THEIRS(st_y4l)(struct y4l, struct ya, double);
union yu THEIRS(un_yu)(union yu, i64);
#endif
#endif
#if STRUCTS16
union u4q THEIRS(un_u4q)(union u4q, union u4q, float);
union um THEIRS(un_um)(union um, int);
#if BARE
v4f THEIRS(un_many)(union u4q, union u4q, union u4q, union u4q, union u4q, union u4q, union u4q, union u4q,
                    union u4q);
#endif
#endif
#if VARY_UNIONS
u64 THEIRS(vary_unions)(int, ...);
#endif

#if BARE
void THEIRS(store)(v2f, v4c, v2f *, v4c *);
#endif

/* Each case with the function of the other side, then with that of this
   one. */
#define BOTH(n, conv, name, ...)                    \
    do {                                            \
        FOLD(THEIRS(name)(__VA_ARGS__), n, conv);   \
        FOLD(MINE(name)(__VA_ARGS__), n, conv);     \
    } while (0)

void MINE(run)(i64 k) {
    int j = (int)k;
    float x = (float)j / 2;
    v2c c2 = {(signed char)(j * 3), (signed char)(100 + j)};
    v4c c4 = {(unsigned char)j, 200, (unsigned char)(j * 7), 9}, c4b = {1, 2, (unsigned char)(250 + j), 4};
    v1f f1 = {x + 1};
    v2i i2 = {j, j * 1000}, i2b = {-7, j + 3};
    v2f f2 = {x, x + 2}, f2b = {3, x * 4};
    v1d d1 = {x * 8};
    v4s s4 = {(short)j, -3, 300, (short)(j * j)}, s4b = {5, 6, (short)j, -8};
    check(sizeof(v2c) + 10 * sizeof(v4c) + 100 * sizeof(v2i) + 1000 * sizeof(v1d));
#if SMALL_RESULTS
    BOTH(2, INT, c2, c2, j);
    BOTH(4, INT, c4, j, c4, c4b);
#endif
#if BARE
    check((u64)THEIRS(small)(c2, j, c4b, c2 + 1));
    check((u64)MINE(small)(c2, j, c4b, c2 + 1));
    BOTH(1, FLT, f1, f1, x);
    BOTH(2, INT, i2, i2, k, i2b);
    BOTH(2, FLT, f2, x * 2, f2, x, f2b);
    BOTH(4, INT, s4, s4, s4b);
#endif
#if ONE_DOUBLE
    BOTH(1, FLT, d1, d1, j, d1 + 1);
#endif
#if HAS16
    v4f f4 = {x, x + 1, -x, 2 * x}, f4b = {3, x, 0.5f, -1};
    v4i i4 = {j, -j, j * j, 77}, i4b = {1, 2, 3, j};
    v2d d2 = {x * 3, -x}, d2b = {0.25, x + 5};
    v8s s8 = {1, (short)j, 3, -4, 5, 6, (short)(j * 9), 8};
    v2l l2 = {k << 40, -k}, l2b = {k, 1000000007};
    BOTH(4, FLT, f4, f4, f4b);
    BOTH(4, INT, i4, j, i4, x, i4b, k * 3);
    BOTH(2, FLT, d2, d2, x, d2b);
    BOTH(8, INT, s8, s8, (short)(j + 1));
    BOTH(2, INT, l2, l2, l2b);
    BOTH(4, FLT, ten, f4, f4b, f4 + 1, f4b + 2, f4 * 2, f4b * 3, f4 - 1, f4b - 2, f4 + f4b, f4 - f4b);
    BOTH(2, FLT, after_floats, x, x + 1, x + 2, x + 3, x + 4, x + 5, x + 6, d2, x + 7, d2b, x + 8);
    BOTH(4, INT, after_ints, k, k + 1, k + 2, k + 3, k + 4, k + 5, k + 6, i4, k + 7, i4b);
    BOTH(2, FLT, mixed, f4, f2, i4, c4);
#endif
#if HAS32
    v8f f8 = {x, 1, 2, 3, x + 4, 5, 6, -x}, f8b = {1, x, 1, x, 2, x, 2, x};
    v4l l4 = {k, k << 33, -k, 5}, l4b = {k * 3, 7, k << 20, -9};
    BOTH(8, FLT, f8, f8, j, f8b);
    BOTH(4, INT, l4, l4, l4b, k);
#endif
#if HAS64
    v8d d8 = {x, 1, 2, 3, 4, 5, 6, x * 7};
    BOTH(8, FLT, d8, d8, x + 1);
#endif
    /* Variable arguments: the function of the other side, that of this
       one, then each through a pointer. */
#define VARIABLE(name, ...)                                         \
    do {                                                            \
        check(THEIRS(name)(__VA_ARGS__));                           \
        check(MINE(name)(__VA_ARGS__));                             \
        u64 (*p_[2])(int, ...) = {THEIRS(name), MINE(name)};        \
        check(p_[k & 1](__VA_ARGS__));                              \
        check(p_[1 - (k & 1)](__VA_ARGS__));                        \
    } while (0)
#if VARY && VARY_SMALL
    VARIABLE(vary, j, i2, (double)(x * 3), f2b, c4b, f1, j + 1);
#elif VARY
    VARIABLE(vary, j, i2, (double)(x * 3), f2b, j + 1);
#endif
#if HAS16
    VARIABLE(vary16, j + 1, f4b, j * 5, l2, (double)x, s8);
    VARIABLE(vary_many, j, f4, f4b, f4 + 1, f4b + 2, f4 * 2, f4b * 3, f4 - 1, f4b - 2, k, k + 1, k + 2, k + 3, k + 4,
             k + 5, k + 6, k + 7, i4, (double)(x + 9), d2b, j * 3);
    VARIABLE(vary_list, 3, i4, j, i4b, j + 1, i4 + i4b, j + 2);
#endif
#if VARY4
    VARIABLE(vary4, j, c2, j * 3, c4, (double)(x - 1), f1);
#endif
#if VARY_ONE
    VARIABLE(vary1, j, f1, j * 9, d1);
#endif
#if VARY32
    {
        v8f f8 = {x, 1, 2, 3, x + 4, 5, 6, -x};
        v4l l4 = {k, k << 33, -k, 5};
        VARIABLE(vary32, j, j * 7, l4, (double)x, f8, k * 11);
    }
#endif
#if STRUCTS
    {
        struct hva2 h1 = {f2, f2b}, h2 = {f2b * 2, f2 + 1};
        struct one8 o = {s4b};
        struct hva3 t = {{s4, s4b, s4 + s4b}};
        struct mixed8 m = {i2, k * 5};
        struct floats8 fl = {x, x + 1, f2b};
        struct five fv = {f2, f2b, f2 * 3, f2b + 4, f2 - f2b};
        for (int side = 0; side < 2; side++) {
            struct hva2 r1 = (side ? MINE(st_hva2) : THEIRS(st_hva2))(h1, j, h2);
            FOLD(r1.a, 2, FLT);
            FOLD(r1.b, 2, FLT);
            struct hva3 r2 = (side ? MINE(st_hva3) : THEIRS(st_hva3))(x * 3, t, o);
            for (int i = 0; i < 3; i++)
                FOLD(r2.a[i], 4, INT);
            struct mixed8 r3 = (side ? MINE(st_mixed8) : THEIRS(st_mixed8))(m, fl);
            FOLD(r3.a, 2, INT);
            check((u64)r3.b);
            struct floats8 r4 = (side ? MINE(st_floats8) : THEIRS(st_floats8))(fl, x);
            check((u64)FLT(r4.x) + 7 * (u64)FLT(r4.y));
            FOLD(r4.z, 2, FLT);
            struct five r5 = (side ? MINE(st_five) : THEIRS(st_five))(fv, o, j);
            FOLD(r5.a, 2, FLT);
            FOLD(r5.b, 2, FLT);
            FOLD(r5.e, 2, FLT);
#if BARE
            v2f r6 = (side ? MINE(st_many) : THEIRS(st_many))(h1, h2, h1, h2, h1, f2);
            FOLD(r6, 2, FLT);
#endif
        }
#if VARY_STRUCTS
        VARIABLE(vary_structs, j, h1, j * 3, m, fl, t, (double)x);
#endif
    }
#endif
#if STRUCTS16
    {
        v4f q = {x, 1, -x, 3}, qb = {2, x, 4, x * x};
        v4i qi = {j, 2, -j, 4}, qib = {7, j * j, 9, -1};
        struct one16 a = {q}, b = {qb};
        struct two16 c = {qi, qib};
        for (int side = 0; side < 2; side++) {
            struct one16 r1 = (side ? MINE(st_one16) : THEIRS(st_one16))(a, x, b);
            FOLD(r1.a, 4, FLT);
            struct two16 r2 = (side ? MINE(st_two16) : THEIRS(st_two16))(c, j);
            FOLD(r2.a, 4, INT);
            FOLD(r2.b, 4, INT);
        }
    }
#endif
#if STRUCTS
    {
        v4f q = {x, 1, -x, 3}, qb = {2, x, 4, x * x};
        union u4f a = {q}, b = {qb};
        union u2f c = {f2};
        union u2i d = {f2b};
        union u4i e = {qb};
        struct nest ne = {{f2}, f2b};
        struct one1 o = {d1}, o2 = {d1 * 3};
        struct two1 t = {{k * 7}, d1 + 2};
        struct onel l = {{k << 35}, k + 9}, l2 = {{-k}, 3};
        for (int side = 0; side < 2; side++) {
#if ARGS16
            union u4f r1 = (side ? MINE(un_u4f) : THEIRS(un_u4f))(a, j, b);
            FOLD(r1.f, 4, FLT);
            union u4i r3 = (side ? MINE(un_u4i) : THEIRS(un_u4i))(e, d);
            FOLD(r3.i, 4, INT);
#endif
            union u2f r2 = (side ? MINE(un_u2f) : THEIRS(un_u2f))(c, d, x * 2);
            FOLD(r2.v, 2, FLT);
            struct nest r4 = (side ? MINE(st_nest) : THEIRS(st_nest))(ne, x);
            FOLD(r4.x.v, 2, FLT);
            FOLD(r4.y, 2, FLT);
            struct one1 r5 = (side ? MINE(st_one1) : THEIRS(st_one1))(o, x + 1, o2);
            FOLD(r5.a, 1, FLT);
            struct two1 r6 = (side ? MINE(st_two1) : THEIRS(st_two1))(t, k, o);
            FOLD(r6.a, 1, INT);
            FOLD(r6.b, 1, FLT);
            struct onel r7 = (side ? MINE(st_onel) : THEIRS(st_onel))(l, l2);
            FOLD(r7.a, 1, INT);
            check((u64)r7.k);
            struct y8f r8 = (side ? MINE(st_y8f_make) : THEIRS(st_y8f_make))(x, j);
            FOLD(r8.a, 8, FLT);
            union yu r9 = (side ? MINE(un_yu_make) : THEIRS(un_yu_make))(k);
            FOLD(r9.b, 4, INT);
#if Y32ARGS
            struct y8f r10 = (side ? MINE(st_y8f) : THEIRS(st_y8f))(r8, j, r8);
            FOLD(r10.a, 8, FLT);
            struct y4l yl = {{r9.b}};
            struct ya ya = {{r8.a}};
            struct y4l r11 = (side ? MINE(st_y4l) : THEIRS(st_y4l))(yl, ya, x);
            FOLD(r11.in.x, 4, INT);
            union yu r12 = (side ? MINE(un_yu) : THEIRS(un_yu))(r9, k * 3);
            FOLD(r12.b, 4, INT);
#endif
        }
#if VARY_UNIONS
        {
            union u4q uq = {q};
            VARIABLE(vary_unions, j, a, j * 5, o, d, l, uq, e, (double)x);
        }
#endif
    }
#endif
#if STRUCTS16
    {
        v4f q = {x, 1, -x, 3}, qb = {2, x, 4, x * x};
        union u4q a = {q}, b = {qb};
        union um m;
        m.q = qb;
        for (int side = 0; side < 2; side++) {
            union u4q r1 = (side ? MINE(un_u4q) : THEIRS(un_u4q))(a, b, x);
            FOLD(r1.v, 4, FLT);
            union um r2 = (side ? MINE(un_um) : THEIRS(un_um))(m, j);
            FOLD(r2.q, 4, FLT);
#if BARE
            v4f r3 = (side ? MINE(un_many) : THEIRS(un_many))(a, b, a, b, a, b, a, b, b);
            FOLD(r3, 4, FLT);
#endif
        }
    }
#endif
#if BARE
    FOLD(THEIRS(pick)()(i2b, k, i2), 2, INT);
    FOLD(MINE(pick)()(i2b, k, i2), 2, INT);
    v2f pa;
    v4c pb;
    THEIRS(store)(f2, c4, &pa, &pb);
    FOLD(pa, 2, FLT);
    FOLD(pb, 4, INT);
    MINE(store)(f2b, c4b, &pa, &pb);
    FOLD(pa, 2, FLT);
    FOLD(pb, 4, INT);
#endif
}
