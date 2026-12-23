/* The types of expressions, as _Generic, typeof and
   __builtin_types_compatible_p see them: `const` and `volatile` are part of
   the type a pointer points to, and go through members, arrays, `&`, `*`,
   the conditional operator, casts and assignments; an enumeration is
   compatible with its integer type and with no other enumeration; `char` is
   neither `signed char` nor `unsigned char`. */
#include "free.h"

/* The type of an object, by the type of its address. */
#define Q(x) \
    say(#x, _Generic(&(x), int *: "int", const int *: "const int", volatile int *: "volatile int", \
        const volatile int *: "const volatile int", int (*)[3]: "int[3]", const int (*)[3]: "const int[3]", \
        int **: "int*", int *const *: "int*const", const int **: "const int*", \
        const int *const *: "const int*const", default: "other"))
/* The type of a value. */
#define V(x) \
    say(#x, _Generic((x), int *: "int*", const int *: "const int*", volatile int *: "volatile int*", \
        const volatile int *: "const volatile int*", void *: "void*", const void *: "const void*", \
        volatile void *: "volatile void*", const volatile void *: "const volatile void*", \
        int (*)[3]: "int(*)[3]", const int (*)[3]: "const int(*)[3]", char *: "char*", \
        const char *: "const char*", int **: "int**", int *const *: "int*const*", \
        const int **: "const int**", default: "other"))
#define KIND(x) \
    say(#x, _Generic((x), char: "char", signed char: "signed char", unsigned char: "unsigned char", \
        short: "short", unsigned short: "unsigned short", int: "int", unsigned: "unsigned", long: "long", \
        unsigned long: "unsigned long", long long: "long long", unsigned long long: "unsigned long long", \
        _Bool: "bool", float: "float", double: "double", long double: "long double", char *: "char*", \
        signed char *: "signed char*", unsigned char *: "unsigned char*", const char *: "const char*", \
        const signed char *: "const signed char*", const unsigned char *: "const unsigned char*", \
        char **: "char**", wchar_t *: "wchar_t*", void *: "void*", const void *: "const void*", \
        default: "other"))
#define SAME(a, b) say(#a " | " #b, __builtin_types_compatible_p(a, b) ? "yes" : "no")
#define SAY(x) say("", x)

static void say(const char *what, const char *type) {
    put_str(what);
    put_str(": ");
    put_str(type);
    put_char('\n');
}

typedef __WCHAR_TYPE__ wchar_t;
typedef unsigned char byte;
typedef const int ci;
typedef int A3[3];
typedef int *ip;
struct in {
    int x;
    const int y;
    int *p;
    const int *q;
    int *const r;
    int a[3];
    const int b[3];
    volatile int v;
    struct { int z; };
    union { const int w; float f; } u;
};
static struct in s;
static const struct in cs;
static volatile struct in vs;
static struct in *ps;
static const struct in *pcs;
static const volatile struct in *pcv;
static ci gi;
static const A3 ga;
static ci gb[3];
static ci gm[2][3];
static A3 gc;
static int gd[2][3];
static const ip gp;
static ip const *gpp;
enum e1 { a, b };
enum e2 { c, d };
enum neg { m = -1 };
enum big { B = 1ull << 40 };
/* After `enum e1`, a `:` may start its underlying type. */
typedef enum e1 E1;
typedef enum e2 E2;
typedef enum neg Neg;
static enum e1 x1;
static enum e2 x2;
static enum neg x3;
static unsigned u;
int f1(const char *);
int f2(char *);
int f3(const int);
int f4(int);

/* Of objects, by their addresses. */
static void objects(void) {
    ci l = 1;
    volatile int lv;
    const volatile int lcv = 0;
    const int *pc = 0;
    int *p = 0;
    const int la[3] = {0};
    int *const kp = 0;
    Q(s.x); Q(s.y); Q(s.p); Q(s.q); Q(s.r); Q(s.a); Q(s.b); Q(s.v); Q(s.z); Q(s.u.w); Q(cs.x); Q(cs.y); Q(cs.p);
    Q(cs.q); Q(cs.r); Q(cs.a); Q(cs.b); Q(cs.v); Q(cs.z); Q(cs.u.w); Q(vs.x); Q(vs.y); Q(ps->x); Q(ps->y);
    Q(pcs->x); Q(pcs->a); Q(pcs->p); Q(pcv->x); Q((*pcs).z); Q(gi); Q(ga); Q(gb); Q(gm[1]); Q(gm[1][2]); Q(gc);
    Q(gd[0]); Q(gp); Q(*gpp); Q(**gpp); Q(ga[1]); Q(cs.a[1]); Q(la); Q(*la); Q(kp); Q(l); Q(lv); Q(lcv); Q(*pc);
    Q(*(int *)pc); Q(*(const int *)p); Q((const int){3}); Q((int){3}); Q((const int[3]){3}); Q((ci[3]){3}[1]);
}

/* Of pointers computed. */
static void values(void) {
    const int *pc = 0;
    int *p = 0;
    void *vp = 0;
    const void *cvp = 0;
    volatile int *pv = 0;
    int i = 0;
    const int la[3] = {0};
    char *cp = 0;
    unsigned char *ucp = 0;
    int *const kp = 0;
    V(pc); V(p); V(pc+1); V(1+pc); V(pc-1); V(&*pc); V(&pc[1]); V(&*la); V(la); V(gm); V(gm[0]); V(gd); V(ga+1);
    V(cs.a); V(vs.a); V(cs.b); V(&gpp[0][0]); V(&gp); V(gpp); V(1?p:pc); V(1?pc:p); V(1?p:p); V(i?pv:pc);
    V(1?p:vp); V(1?pc:vp); V(1?vp:pc); V(1?cvp:p); V(1?pv:cvp); V(1?pc:0); V(1?0:pc); V(1?pc:(void *)0);
    V(1?(void *)0:p); V(1?p:(const void *)0); V(1?p:(void *)i); V(1?p:(void *)(void *)0);
    V(1?p:(void *)(long)0); V(1?cp:ucp); V(1?p:cp); V(1?"a":cp); V(1?(const char *)"a":cp); V(1 ? la : p);
    V(1?gd:0); V(p?:pc); V(pc?:p); V(p=0); V(pc=p); V((pc=p, p)); V((0, pc)); V(pc++); V(++pc);
    V(pc+=1); V(({ pc; })); V(({ la; })); V((void *)pc); V((const void *)p); V((int *)pc); V((const int *)p);
    V(kp); V("x");
}

/* What typeof and __auto_type keep: the qualifiers of an object, not those
   of a value. */
static void kept(void) {
    ci l = 1;
    const int *pc = 0;
    const int la[3] = {0};
    int *const kp = 0;
    __typeof__(l) t1 = 1; __typeof__(+l) t2 = 1; __typeof__((int)l) t3 = 1; __typeof__(la) t4 = {0};
    __typeof__(*pc) t5 = 1;
    __typeof__(const int) t6 = 1; __typeof__(const int*) t7 = 0; __typeof__(pc) t8 = 0; __typeof__(la[0]) t9 = 1;
    __typeof__(volatile int) t10 = 1; __typeof__(cs.x) t11 = 1; __typeof__(l+0) t12; __typeof__(1?l:l) t13;
    __typeof__((l,l)) t14;
    __typeof__(({l; })) t15; __typeof__(kp) t16 = 0; __typeof__(__typeof__(l)) t17 = 1; __auto_type t18 = l;
    __auto_type t19 = la; __auto_type t20 = kp;
    Q(t1); Q(t2); Q(t3); Q(t4); Q(t5); Q(t6); Q(t7); Q(t8); Q(t9); Q(t10); Q(t11); Q(t12); Q(t13); Q(t14);
    Q(t15); Q(t16); Q(t17); Q(t18); Q(t19); Q(t20);
}

static void choices(void) {
    ci l = 1;
    int *const kp = 0;
    SAY(_Generic(l, const int: "const int", int: "int"));
    SAY(_Generic(cs, const struct in: "const", struct in: "plain"));
    SAY(_Generic(kp, int *const: "const", int *: "plain"));
    SAY(_Generic(f1, int (*)(char *): "char *", int (*)(const char *): "const char *"));
    SAY(_Generic(&f2, int (*)(const char *): "const char *", int (*)(char *): "char *"));
    SAY(_Generic(f3, int (*)(int): "int", default: "?"));
    SAY(_Generic(f4, int (*)(const int): "int", default: "?")); SAY(_Generic(x1, E2: "e2", E1: "e1"));
    SAY(_Generic(x2, E1: "e1", E2: "e2")); SAY(_Generic(x1, unsigned: "unsigned", int: "int"));
    SAY(_Generic(a, E1: "e1", default: "int")); SAY(_Generic(&x1, E2 *: "e2", E1 *: "e1"));
    SAY(_Generic(x1+0, E1: "e1", default: "int")); SAY(_Generic(+x3, Neg: "neg", default: "?"));
    SAY(_Generic(1?x1:x1, E1: "e1", default: "no"));
    SAY(_Generic((enum e1)1, E2: "e2", E1: "e1"));
    SAY(_Generic((enum e2)u, E1: "e1", E2: "e2")); SAY(_Generic(x1=1, E2: "e2", E1: "e1"));
    SAY(_Generic(1L+1LL, long: "l", long long: "ll"));
    SAY(_Generic(1UL+1LL, unsigned long: "ul", unsigned long long: "ull", default: "?"));
}

static void compatible(void) {
    SAME(int, const int); SAME(int *, const int *); SAME(const int *, const int *); SAME(int *const, int *);
    SAME(const int[3], int[3]); SAME(const int[3], const int[]); SAME(int[3], int[]); SAME(int[3], int[4]);
    SAME(enum e1, enum e2); SAME(enum e1, enum e1); SAME(enum e1, unsigned); SAME(enum e1, int);
    SAME(enum e2, unsigned); SAME(enum neg, int); SAME(enum e1 *, enum e2 *); SAME(enum e1 *, unsigned *);
    SAME(__typeof__(a), int); SAME(__typeof__(x1), enum e1); SAME(__typeof__(x1), enum e2);
    SAME(int (const char *), int (char *)); SAME(int (const int), int (int)); SAME(int (*)(void), int (*)());
    SAME(volatile int *, int *); SAME(volatile int, int); SAME(ci *, const int *);
    SAME(const A3 *, const int (*)[3]); SAME(A3 *, const int (*)[3]); SAME(struct in *, const struct in *);
    SAME(long, long long); SAME(char, signed char); SAME(char, unsigned char); SAME(__typeof__(cs), struct in);
    SAME(__typeof__(&cs), struct in *); SAME(__typeof__(&cs), const struct in *); SAME(int **, const int **);
    SAME(const int **, const int **); SAME(enum e1(void), enum e2(void)); SAME(enum big, unsigned long);
    SAME(enum big*, unsigned long *); SAME(__typeof__(B), enum big); SAME(char, signed char);
    SAME(char, unsigned char); SAME(signed char, unsigned char); SAME(char *, signed char *);
    SAME(wchar_t, __WCHAR_TYPE__); SAME(__typeof__(u8"a"[0]), char); SAME(byte, unsigned char);
    SAME(const enum e1 *, const unsigned *); SAME(const enum e1 *, const enum e1 *);
    SAME(const enum e1 *, const enum e2 *); SAME(volatile enum neg *, volatile int *);
}

struct chars {
    char c;
    signed char s;
    unsigned char u;
    char a[2];
    unsigned char b[2];
    const char *k;
};
char *f(void);
const unsigned char *g(void);
unsigned char h(void);
enum ce { X };

/* Of characters and of arithmetic. */
static void arithmetic(void) {
    static struct chars s;
    static const struct chars cs;
    static enum ce ce;
    static char c, *st;
    static signed char sc;
    static unsigned char uc, *b;
    static byte u;
    static const char *p;
    static char *const cst;
    static short sh;
    static float fl;
    static long l;
    static long long ll;
    static int i;
    static void *vp;
    KIND(c); KIND(sc); KIND(uc); KIND(u); KIND('a'); KIND(*p); KIND((char)1); KIND((signed char)1);
    KIND((byte)1); KIND(c+0); KIND(+c); KIND(-sh); KIND(~uc); KIND(!c); KIND(c=1); KIND(c++); KIND(++uc);
    KIND(uc+=1); KIND(1?c:c); KIND(1?uc:sc); KIND((0, c)); KIND((0, uc)); KIND(({c;})); KIND("a"); KIND(u8"a");
    KIND(L"a"); KIND("a"[0]); KIND(&"a"[0]); KIND(__func__); KIND(&sc); KIND(&uc); KIND(&s.a[0]); KIND(s.a);
    KIND(s.b); KIND(cs.a); KIND(cs.b); KIND(cs.k); KIND(s.k); KIND(f()); KIND(g()); KIND(h()); KIND(b);
    KIND(st); KIND(cst); KIND(&st); KIND(1?st:p); KIND(1?(char *)0:(void *)0); KIND(s.c); KIND(sizeof 1);
    KIND((char *)0-(char *)0); KIND(l+ll); KIND(ll+l); KIND(1u+l); KIND(1ul+ll); KIND(fl); KIND(fl+fl);
    KIND(fl+1); KIND(fl*1.0); KIND(1.0L); KIND(1l<<ll); KIND(i<<l); KIND(1?1:1.0); KIND(1?i:l); KIND(!l);
    KIND(l==l); KIND(ce); KIND(__builtin_expect(i, 1)); KIND(__builtin_expect(c, 1));
    KIND(__builtin_strlen("a")); KIND(__builtin_offsetof(struct chars, u)); KIND((void *)0); KIND(&c);
    KIND(*&c); KIND(c?:sc); KIND(__builtin_constant_p(1)); KIND(__builtin_popcount(1));
    KIND(__builtin_bswap16(1)); KIND(__builtin_bswap64(1)); KIND(__builtin_bswap32(1));
    KIND(__builtin_object_size(p, 0)); KIND(__builtin_types_compatible_p(int, int)); KIND(__builtin_clzl(1));
    KIND(__builtin_ffsll(1)); KIND(__alignof__(int)); KIND(__builtin_fabs(1)); KIND(__builtin_isnan(1.0));
    KIND(1 ? vp : p); KIND(__builtin_alloca(3)); KIND(__sync_fetch_and_add(&l, 1));
    KIND(__atomic_load_n(&uc, 0));
}

int main(void) {
    objects();
    values();
    kept();
    choices();
    compatible();
    arithmetic();
    flush();
    return 0;
}
