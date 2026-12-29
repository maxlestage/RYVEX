/* What a program built with -fsanitize= calls where a test fails: it says
   what happened on the standard error, as the libubsan of GCC and clang does,
   once for each place, and goes on, or stops the program (the functions in
   _abort, and all of them where UBSAN_OPTIONS says halt_on_error=1). Compiled
   for the target with the program; needs `write`, `getenv` and `_exit`. */

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef __UINTPTR_TYPE__ word;
#ifdef __SIZEOF_INT128__
typedef __int128 sint;
typedef unsigned __int128 uint;
#else
typedef long long sint;
typedef unsigned long long uint;
#endif

#ifdef _WIN32
int _write(int, const void *, unsigned);
#define write(fd, p, n) _write(fd, p, (unsigned)(n))
#else
long write(int, const void *, __SIZE_TYPE__);
#endif
char *getenv(const char *);
_Noreturn void _exit(int);

struct place { const char *file; u32 line, column; };
struct type { u16 kind, info; char name[1]; };

/* The line being made: written at once, so that those of two threads are
   not mixed. */
struct line { unsigned n; char text[1000]; };

static void put(struct line *l, const char *s) {
    while (*s && l->n < sizeof l->text) l->text[l->n++] = *s++;
}

static void digits(struct line *l, uint v, unsigned base, int least) {
    char t[2] = {0, 0}, at[48];
    int n = 0;
    do at[n++] = "0123456789abcdef"[(int)(v % base)]; while ((v /= base) != 0 || n < least);
    while (n) t[0] = at[--n], put(l, t);
}

static void decimal(struct line *l, sint v) {
    if (v < 0) put(l, "-");
    digits(l, v < 0 ? -(uint)v : (uint)v, 10, 1);
}

static void address(struct line *l, word p) {
    put(l, "0x");
    digits(l, p, 16, sizeof p == 8 ? 12 : 8);
}

/* As %g. */
static void real(struct line *l, double v) {
    if (v != v) return put(l, "nan");
    if (v < 0) put(l, "-"), v = -v;
    if (v > 1.7976931348623157e308) return put(l, "inf");
    int e = 0;
    if (v != 0) {
        while (v >= 1e16) v /= 1e16, e += 16;
        while (v >= 10) v /= 10, e++;
        while (v < 1e-15) v *= 1e16, e -= 16;
        while (v < 1) v *= 10, e--;
    }
    u32 six = (u32)(v * 1e5 + 0.5);
    if (six >= 1000000) six /= 10, e++;
    char d[7] = "000000", one[2] = {0, 0};
    for (int i = 5; i >= 0; i--) d[i] = (char)('0' + six % 10), six /= 10;
    int n = 6;
    while (n > 1 && d[n - 1] == '0') n--;
    if (e >= -4 && e < 0) {
        put(l, "0.");
        for (int i = -1; i > e; i--) put(l, "0");
        d[n] = 0;
        return put(l, d);
    }
    int point = e >= 0 && e < 6 ? e : 0;
    for (int i = 0; i < n || i <= point; i++) {
        one[0] = d[i];
        put(l, one);
        if (i == point && i + 1 < n) put(l, ".");
    }
    if (e < 0 || e >= 6) {
        put(l, e < 0 ? "e-" : "e+");
        digits(l, (uint)(e < 0 ? -e : e), 10, 2);
    }
}

static int is_signed(const struct type *t) { return t->kind == 0 && (t->info & 1); }
static unsigned bits(const struct type *t) { return 1u << (t->info >> 1); }

/* The value of an integer: in the word, or where it says. */
static uint raw(const struct type *t, word v) {
    unsigned n = bits(t);
    if (n <= 8 * sizeof v) return v;
#ifdef __SIZEOF_INT128__
    if (n == 128) return *(uint *)v;
#endif
    return *(u64 *)v;
}

static sint extended(const struct type *t, word v) {
    unsigned up = 8 * sizeof(uint) - bits(t);
    return (sint)(raw(t, v) << up) >> up;
}

static uint whole(const struct type *t, word v) {
    unsigned up = 8 * sizeof(uint) - bits(t);
    return raw(t, v) << up >> up;
}

static int negative(const struct type *t, word v) { return is_signed(t) && extended(t, v) < 0; }

static void value(struct line *l, const struct type *t, word v) {
    if (t->kind == 0) {
        if (is_signed(t)) decimal(l, extended(t, v));
        else digits(l, whole(t, v), 10, 1);
    } else if (t->kind == 1) {
        union { u32 w; float f; } a;
        union { u64 w; double f; } b;
        if (t->info == 32) a.w = (u32)v, real(l, a.f);
        else if (t->info == 64 && sizeof v == 8) b.w = v, real(l, b.f);
        else if (t->info == 64) real(l, *(double *)v);
        else real(l, (double)*(long double *)v);
    } else {
        put(l, "<unknown>");
    }
}

/* Starts a line, unless one was said of the place already. */
static int starts(struct line *l, struct place *at) {
    u32 column = at->column;
    at->column = ~0u;
    l->n = 0;
    if (column == ~0u) return 0;
    if (!at->file) {
        put(l, "<unknown>");
    } else {
        put(l, at->file);
        put(l, ":");
        digits(l, at->line, 10, 1);
        if (column) put(l, ":"), digits(l, column, 10, 1);
    }
    put(l, ": runtime error: ");
    return 1;
}

static int stops(void) {
    const char *said = getenv("UBSAN_OPTIONS"), *want = "halt_on_error=1";
    for (; said && *said; said++) {
        int i = 0;
        while (want[i] && said[i] == want[i]) i++;
        if (!want[i]) return 1;
    }
    return 0;
}

static void ends(struct line *l, int stop) {
    if (l->n == sizeof l->text) l->n--;
    put(l, "\n");
    long done = write(2, l->text, l->n);
    (void)done;
    if (stop || stops()) _exit(1);
}

/* A function that says something and goes on, and one that stops. */
#define HANDLER(name, params, args)                                       \
    static void name params;                                              \
    void __ubsan_handle_##name params;                                    \
    void __ubsan_handle_##name params { name args; }                 \
    void __ubsan_handle_##name##_abort params;                            \
    void __ubsan_handle_##name##_abort params { name args; _exit(1); }    \
    static void name params

struct of_type { struct place at; const struct type *type; };

static void overflow(struct of_type *d, word a, const char *op, word b) {
    struct line l;
    if (!starts(&l, &d->at)) return;
    put(&l, is_signed(d->type) ? "signed" : "unsigned");
    put(&l, " integer overflow: ");
    value(&l, d->type, a);
    put(&l, op);
    value(&l, d->type, b);
    put(&l, " cannot be represented in type ");
    put(&l, d->type->name);
    ends(&l, 0);
}

HANDLER(add_overflow, (struct of_type *d, word a, word b), (d, a, b)) { overflow(d, a, " + ", b); }
HANDLER(sub_overflow, (struct of_type *d, word a, word b), (d, a, b)) { overflow(d, a, " - ", b); }
HANDLER(mul_overflow, (struct of_type *d, word a, word b), (d, a, b)) { overflow(d, a, " * ", b); }

HANDLER(negate_overflow, (struct of_type *d, word a), (d, a)) {
    struct line l;
    if (!starts(&l, &d->at)) return;
    put(&l, "negation of ");
    value(&l, d->type, a);
    put(&l, " cannot be represented in type ");
    put(&l, d->type->name);
    if (is_signed(d->type)) put(&l, "; cast to an unsigned type to negate this value to itself");
    ends(&l, 0);
}

HANDLER(divrem_overflow, (struct of_type *d, word a, word b), (d, a, b)) {
    struct line l;
    if (!starts(&l, &d->at)) return;
    if (is_signed(d->type) && extended(d->type, b) == -1) {
        put(&l, "division of ");
        value(&l, d->type, a);
        put(&l, " by -1 cannot be represented in type ");
        put(&l, d->type->name);
    } else {
        put(&l, "division by zero");
    }
    ends(&l, 0);
}

struct of_shift { struct place at; const struct type *type, *count; };

HANDLER(shift_out_of_bounds, (struct of_shift *d, word a, word b), (d, a, b)) {
    struct line l;
    if (!starts(&l, &d->at)) return;
    if (negative(d->count, b) || whole(d->count, b) >= bits(d->type)) {
        put(&l, "shift exponent ");
        value(&l, d->count, b);
        if (negative(d->count, b)) {
            put(&l, " is negative");
        } else {
            put(&l, " is too large for ");
            digits(&l, bits(d->type), 10, 1);
            put(&l, "-bit type ");
            put(&l, d->type->name);
        }
    } else if (negative(d->type, a)) {
        put(&l, "left shift of negative value ");
        value(&l, d->type, a);
    } else {
        put(&l, "left shift of ");
        value(&l, d->type, a);
        put(&l, " by ");
        value(&l, d->count, b);
        put(&l, " places cannot be represented in type ");
        put(&l, d->type->name);
    }
    ends(&l, 0);
}

struct of_index { struct place at; const struct type *array, *index; };

HANDLER(out_of_bounds, (struct of_index *d, word i), (d, i)) {
    struct line l;
    if (!starts(&l, &d->at)) return;
    put(&l, "index ");
    value(&l, d->index, i);
    put(&l, " out of bounds for type ");
    put(&l, d->array->name);
    ends(&l, 0);
}

struct of_object { struct place at; const struct type *type; u8 align, kind; };

HANDLER(type_mismatch_v1, (struct of_object *d, word p), (d, p)) {
    static const char *const kinds[] = {"load of", "store to", "reference binding to", "member access within",
        "member call on", "constructor call on", "downcast of", "downcast of", "upcast of", "cast to virtual base of",
        "_Nonnull binding to", "dynamic operation on"};
    struct line l;
    word align = (word)1 << d->align;
    if (!starts(&l, &d->at)) return;
    put(&l, d->kind < sizeof kinds / sizeof *kinds ? kinds[d->kind] : "access of");
    if (!p) {
        put(&l, " null pointer of type ");
        put(&l, d->type->name);
    } else if (p & (align - 1)) {
        put(&l, " misaligned address ");
        address(&l, p);
        put(&l, " for type ");
        put(&l, d->type->name);
        put(&l, ", which requires ");
        digits(&l, align, 10, 1);
        put(&l, " byte alignment");
    } else {
        put(&l, " address ");
        address(&l, p);
        put(&l, " with insufficient space for an object of type ");
        put(&l, d->type->name);
    }
    ends(&l, 0);
}

HANDLER(pointer_overflow, (struct place *d, word p, word to), (d, p, to)) {
    struct line l;
    if (!starts(&l, d)) return;
    if (!p && !to) {
        put(&l, "applying zero offset to null pointer");
    } else if (!p) {
        put(&l, "applying non-zero offset ");
        digits(&l, to, 10, 1);
        put(&l, " to null pointer");
    } else if (!to) {
        put(&l, "applying non-zero offset to non-null pointer ");
        address(&l, p);
        put(&l, " produced null pointer");
    } else if ((p >> (8 * sizeof p - 1)) == (to >> (8 * sizeof p - 1))) {
        put(&l, to < p ? "addition of unsigned offset to " : "subtraction of unsigned offset from ");
        address(&l, p);
        put(&l, " overflowed to ");
        address(&l, to);
    } else {
        put(&l, "pointer index expression with base ");
        address(&l, p);
        put(&l, " overflowed to ");
        address(&l, to);
    }
    ends(&l, 0);
}

HANDLER(vla_bound_not_positive, (struct of_type *d, word n), (d, n)) {
    struct line l;
    if (!starts(&l, &d->at)) return;
    put(&l, "variable length array bound evaluates to non-positive value ");
    value(&l, d->type, n);
    ends(&l, 0);
}

struct of_cast { struct place at; const struct type *from, *to; };

HANDLER(float_cast_overflow, (struct of_cast *d, word v), (d, v)) {
    struct line l;
    if (!starts(&l, &d->at)) return;
    value(&l, d->from, v);
    put(&l, " is outside the range of representable values of type ");
    put(&l, d->to->name);
    ends(&l, 0);
}

HANDLER(load_invalid_value, (struct of_type *d, word v), (d, v)) {
    struct line l;
    if (!starts(&l, &d->at)) return;
    put(&l, "load of value ");
    value(&l, d->type, v);
    put(&l, ", which is not a valid value for type ");
    put(&l, d->type->name);
    ends(&l, 0);
}

struct of_builtin { struct place at; u8 kind; };

HANDLER(invalid_builtin, (struct of_builtin *d), (d)) {
    struct line l;
    if (!starts(&l, &d->at)) return;
    put(&l, d->kind == 0   ? "passing zero to __builtin_ctz(), which is not a valid argument"
            : d->kind == 1 ? "passing zero to __builtin_clz(), which is not a valid argument"
                           : "assumption is violated during execution");
    ends(&l, 0);
}

struct of_argument { struct place at, said; int n; };

HANDLER(nonnull_arg, (struct of_argument *d), (d)) {
    struct line l;
    if (!starts(&l, &d->at)) return;
    put(&l, "null pointer passed as argument ");
    decimal(&l, d->n);
    put(&l, ", which is declared to never be null");
    ends(&l, 0);
}

HANDLER(nonnull_return_v1, (struct place *said, struct place *at), (said, at)) {
    struct line l;
    (void)said;
    if (!starts(&l, at)) return;
    put(&l, "null pointer returned from function declared to never return null");
    ends(&l, 0);
}

struct of_alignment { struct place at, said; const struct type *type; };

HANDLER(alignment_assumption, (struct of_alignment *d, word p, word align, word off), (d, p, align, off)) {
    struct line l;
    (void)p;
    if (!starts(&l, &d->at)) return;
    put(&l, "assumption of ");
    digits(&l, align, 10, 1);
    put(&l, " byte alignment ");
    if (off) put(&l, "(with offset of "), digits(&l, off, 10, 1), put(&l, " byte) ");
    put(&l, "for pointer of type ");
    put(&l, d->type->name);
    put(&l, " failed");
    ends(&l, 0);
}

void __ubsan_handle_builtin_unreachable(struct place *at);
void __ubsan_handle_builtin_unreachable(struct place *at) {
    struct line l;
    if (starts(&l, at)) {
        put(&l, "execution reached an unreachable program point");
        ends(&l, 1);
    }
    _exit(1);
}

void __ubsan_handle_missing_return(struct place *at);
void __ubsan_handle_missing_return(struct place *at) {
    struct line l;
    if (starts(&l, at)) {
        put(&l, "execution reached the end of a value-returning function without returning a value");
        ends(&l, 1);
    }
    _exit(1);
}
