/* A small C library for the targets the tests have none for: what the
   programs of tests/c use (see common.h), over the two functions the test
   gives, `write` and `exit`, and the memory functions of RYVEX's runtime.
   clang compiles it for the target, so a program imported by RYVEX calls
   it, and is called back by it (qsort), with the convention of C. The
   program is compiled with -Dmain=test_main: `main` here runs it and
   writes what is left to print.

   Numbers are formatted the same way whoever calls, which is all the
   tests compare; the last digit of a float may not be the one another
   library prints. */
typedef unsigned long size_t;
typedef __builtin_va_list va_list;
#define va_start(ap, x) __builtin_va_start(ap, x)
#define va_arg(ap, t) __builtin_va_arg(ap, t)
#define va_end(ap) __builtin_va_end(ap)

long write(int, const void *, size_t);
void *memcpy(void *, const void *, size_t);
void *memset(void *, int, size_t);
int test_main(void);

/* --- Output ----------------------------------------------------------- */

static char pending[4096];
static size_t pending_count;

static void flush(void) {
    if (pending_count)
        write(1, pending, pending_count);
    pending_count = 0;
}

int putchar(int c) {
    if (pending_count == sizeof pending)
        flush();
    pending[pending_count++] = (char)c;
    return (unsigned char)c;
}

int puts(const char *s) {
    while (*s)
        putchar(*s++);
    putchar('\n');
    return 0;
}

int main(void) {
    int status = test_main();
    flush();
    return status;
}

/* --- Strings ---------------------------------------------------------- */

size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n])
        n++;
    return n;
}

int strcmp(const char *a, const char *b) {
    while (*a && *a == *b)
        a++, b++;
    return (unsigned char)*a - (unsigned char)*b;
}

char *strcpy(char *to, const char *from) {
    char *start = to;
    while ((*to++ = *from++))
        ;
    return start;
}

int atoi(const char *s) {
    int negative = 0, value = 0;
    while (*s == ' ' || *s == '\t' || *s == '\n')
        s++;
    if (*s == '-' || *s == '+')
        negative = *s++ == '-';
    while (*s >= '0' && *s <= '9')
        value = value * 10 + (*s++ - '0');
    return negative ? -value : value;
}

/* --- Memory ----------------------------------------------------------- */

/* Blocks are taken one after the other and never taken back. Each has its
   size before it, for realloc. */
static _Alignas(16) char heap[16 << 20];
static size_t heap_used;

void *malloc(size_t size) {
    size_t whole = (size + 16 + 15) & ~(size_t)15;
    if (whole < size || whole > sizeof heap - heap_used)
        return 0;
    char *block = heap + heap_used;
    heap_used += whole;
    *(size_t *)block = size;
    return block + 16;
}

void *calloc(size_t count, size_t size) {
    void *p = malloc(count * size);
    return p ? memset(p, 0, count * size) : p;
}

void *realloc(void *old, size_t size) {
    void *p = malloc(size);
    if (p && old) {
        size_t had = *(size_t *)((char *)old - 16);
        memcpy(p, old, had < size ? had : size);
    }
    return p;
}

void free(void *p) { (void)p; }

/* --- Sorting ---------------------------------------------------------- */

void qsort(void *base, size_t count, size_t size, int (*compare)(const void *, const void *)) {
    char *items = base;
    for (size_t gap = count / 2; gap; gap /= 2)
        for (size_t i = gap; i < count; i++)
            for (size_t j = i; j >= gap; j -= gap) {
                char *a = items + (j - gap) * size, *b = items + j * size;
                if (compare(a, b) <= 0)
                    break;
                for (size_t k = 0; k < size; k++) {
                    char t = a[k];
                    a[k] = b[k];
                    b[k] = t;
                }
            }
}

/* --- Mathematics ------------------------------------------------------ */

/* The instruction of the machine: compiled with -fno-math-errno. */
double sqrt(double x) { return __builtin_sqrt(x); }

double floor(double x) {
    if (!(x > -4503599627370496.0 && x < 4503599627370496.0))
        return x;
    double whole = (double)(long long)x;
    return whole > x ? whole - 1 : whole;
}

/* The targets of 32 bits have no integers of 128 bits. */
#ifdef __SIZEOF_INT128__
/* Divisions of 128 bits, which a compiler calls by these names: one bit
   of the quotient at a time. */
typedef unsigned __int128 u128;
typedef __int128 i128;

static u128 divide(u128 a, u128 b, u128 *rest) {
    u128 quotient = 0, r = 0;
    for (int i = 127; i >= 0; i--) {
        r = (r << 1) | ((a >> 127) & 1);
        a <<= 1;
        quotient <<= 1;
        if (r >= b) {
            r -= b;
            quotient |= 1;
        }
    }
    *rest = r;
    return quotient;
}

u128 __udivti3(u128 a, u128 b) {
    u128 rest;
    return divide(a, b, &rest);
}

u128 __umodti3(u128 a, u128 b) {
    u128 rest;
    divide(a, b, &rest);
    return rest;
}

i128 __divti3(i128 a, i128 b) {
    u128 rest, q = divide(a < 0 ? -(u128)a : (u128)a, b < 0 ? -(u128)b : (u128)b, &rest);
    return (a < 0) != (b < 0) ? -(i128)q : (i128)q;
}

i128 __modti3(i128 a, i128 b) {
    u128 rest;
    divide(a < 0 ? -(u128)a : (u128)a, b < 0 ? -(u128)b : (u128)b, &rest);
    return a < 0 ? -(i128)rest : (i128)rest;
}

/* A product of 128 bits, which a compiler calls by this name where the
   machine has no instruction for its high half (SPARC64): from products
   of 32 bits, with no product of 128 bits. */
u128 __multi3(u128 a, u128 b) {
    unsigned long long al = (unsigned long long)a, bl = (unsigned long long)b;
    unsigned long long a0 = al & 0xffffffff, a1 = al >> 32, b0 = bl & 0xffffffff, b1 = bl >> 32;
    unsigned long long p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    unsigned long long mid = (p00 >> 32) + (p01 & 0xffffffff) + (p10 & 0xffffffff);
    unsigned long long lo = (mid << 32) | (p00 & 0xffffffff);
    unsigned long long hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32) + al * (unsigned long long)(b >> 64) +
                            (unsigned long long)(a >> 64) * bl;
    return ((u128)hi << 64) | lo;
}

#endif

/* Counts of bits, which a compiler calls by these names where the machine
   has no instruction for them (SPARC64 with LLVM 20 and later). Written
   with tests and a table, no loop a compiler would turn back into the
   operation it calls these for. */
int __clzdi2(unsigned long long x) {
    int n = 0;
    if (!(x >> 32)) n += 32, x <<= 32;
    if (!(x >> 48)) n += 16, x <<= 16;
    if (!(x >> 56)) n += 8, x <<= 8;
    if (!(x >> 60)) n += 4, x <<= 4;
    if (!(x >> 62)) n += 2, x <<= 2;
    if (!(x >> 63)) n += 1;
    return n;
}

int __ctzdi2(unsigned long long x) {
    int n = 0;
    if (!(x << 32)) n += 32, x >>= 32;
    if (!(x << 48)) n += 16, x >>= 16;
    if (!(x << 56)) n += 8, x >>= 8;
    if (!(x << 60)) n += 4, x >>= 4;
    if (!(x << 62)) n += 2, x >>= 2;
    if (!(x << 63)) n += 1;
    return n;
}

int __clzsi2(unsigned x) { return __clzdi2((unsigned long long)x << 32); }

int __ctzsi2(unsigned x) { return __ctzdi2(x | 0x100000000ULL); }

static const unsigned char nibble_bits[16] = {0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4};

int __popcountdi2(unsigned long long x) {
    return nibble_bits[x & 15] + nibble_bits[x >> 4 & 15] + nibble_bits[x >> 8 & 15] + nibble_bits[x >> 12 & 15] +
           nibble_bits[x >> 16 & 15] + nibble_bits[x >> 20 & 15] + nibble_bits[x >> 24 & 15] +
           nibble_bits[x >> 28 & 15] + nibble_bits[x >> 32 & 15] + nibble_bits[x >> 36 & 15] +
           nibble_bits[x >> 40 & 15] + nibble_bits[x >> 44 & 15] + nibble_bits[x >> 48 & 15] +
           nibble_bits[x >> 52 & 15] + nibble_bits[x >> 56 & 15] + nibble_bits[x >> 60 & 15];
}

int __popcountsi2(unsigned x) { return __popcountdi2(x); }

int __paritydi2(unsigned long long x) { return __popcountdi2(x) & 1; }

int __paritysi2(unsigned x) { return __popcountdi2(x) & 1; }

#ifdef __SIZEOF_INT128__
/* An integer of 128 bits as a float: its two halves, added. */
double __floatuntidf(u128 x) {
    return (double)(unsigned long long)(x >> 64) * 18446744073709551616.0 + (double)(unsigned long long)x;
}

double __floattidf(i128 x) { return x < 0 ? -__floatuntidf(-(u128)x) : __floatuntidf((u128)x); }
#endif

/* --- printf ----------------------------------------------------------- */

/* Where formatted text goes: to the output, or to a buffer of `room`
   bytes. `count` is what the whole text takes. */
struct sink {
    int output;
    char *to;
    size_t room, count;
};

static void emit(struct sink *s, char c) {
    if (s->output)
        putchar(c);
    else if (s->count + 1 < s->room)
        s->to[s->count] = c;
    s->count++;
}

static int unsigned_digits(char *to, unsigned long long v, unsigned base, int upper) {
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    char tmp[32];
    int n = 0, len = 0;
    do
        tmp[n++] = digits[v % base];
    while (v /= base);
    while (n)
        to[len++] = tmp[--n];
    return len;
}

/* The digits of a float that is neither negative, infinite nor NaN, with
   `precision` digits after the point. */
static int fixed_digits(char *to, double x, int precision, int point_always) {
    char whole[340];
    int n = 0, len = 0;
    double w = x;
    if (x < 18446744073709551616.0) {
        unsigned long long i = (unsigned long long)x;
        w = (double)i;
        n = unsigned_digits(whole, i, 10, 0);
    } else {
        /* Too large for an integer: the digits of the float itself. */
        char reversed[340];
        int r = 0;
        double left = x;
        while (left >= 1 && r < 330) {
            double tenth = floor(left / 10);
            int digit = (int)(left - tenth * 10);
            reversed[r++] = (char)('0' + (digit < 0 ? 0 : digit > 9 ? 9 : digit));
            left = tenth;
        }
        while (r)
            whole[n++] = reversed[--r];
    }
    double fraction = x - w;
    if (fraction < 0)
        fraction = 0;
    char after[64];
    if (precision > 60)
        precision = 60;
    for (int i = 0; i < precision; i++) {
        fraction *= 10;
        int digit = (int)fraction;
        after[i] = (char)('0' + digit);
        fraction -= digit;
    }
    if (fraction >= 0.5) {
        /* Round up: through the digits after the point, then before it. */
        int i = precision - 1;
        while (i >= 0 && after[i] == '9')
            after[i--] = '0';
        if (i >= 0)
            after[i]++;
        else {
            int j = n - 1;
            while (j >= 0 && whole[j] == '9')
                whole[j--] = '0';
            if (j >= 0)
                whole[j]++;
            else
                to[len++] = '1';
        }
    }
    for (int i = 0; i < n; i++)
        to[len++] = whole[i];
    if (precision || point_always)
        to[len++] = '.';
    for (int i = 0; i < precision; i++)
        to[len++] = after[i];
    return len;
}

/* The same number as d.ddd and a power of ten; `*power` is that power. */
static int exponent_digits(char *to, double x, int precision, int point_always, int upper, int *power) {
    int e = 0;
    if (x != 0) {
        while (x >= 10)
            x /= 10, e++;
        while (x < 1)
            x *= 10, e--;
    }
    char digits[64];
    if (precision > 60)
        precision = 60;
    for (int i = 0; i <= precision; i++) {
        int digit = (int)x;
        digits[i] = (char)('0' + digit);
        x = (x - digit) * 10;
    }
    if (x >= 5) {
        int i = precision;
        while (i >= 0 && digits[i] == '9')
            digits[i--] = '0';
        if (i >= 0)
            digits[i]++;
        else {
            digits[0] = '1';
            e++;
        }
    }
    int len = 0;
    to[len++] = digits[0];
    if (precision || point_always)
        to[len++] = '.';
    for (int i = 1; i <= precision; i++)
        to[len++] = digits[i];
    to[len++] = upper ? 'E' : 'e';
    to[len++] = e < 0 ? '-' : '+';
    unsigned magnitude = e < 0 ? -e : e;
    if (magnitude < 10)
        to[len++] = '0';
    len += unsigned_digits(to + len, magnitude, 10, 0);
    *power = e;
    return len;
}

static int float_digits(char *to, double x, char kind, int precision, int alternate) {
    int upper = kind >= 'A' && kind <= 'Z', power;
    if (x != x || x > 1.7976931348623157e308) {
        const char *text = x != x ? (upper ? "NAN" : "nan") : (upper ? "INF" : "inf");
        memcpy(to, text, 3);
        return 3;
    }
    if (precision < 0)
        precision = 6;
    if (kind == 'f' || kind == 'F')
        return fixed_digits(to, x, precision, alternate);
    if (kind == 'e' || kind == 'E')
        return exponent_digits(to, x, precision, alternate, upper, &power);
    /* %g: the shorter of the two forms, without the zeros at the end. */
    if (precision == 0)
        precision = 1;
    char probe[400];
    exponent_digits(probe, x, precision - 1, 0, upper, &power);
    int len, fixed = power >= -4 && power < precision;
    if (fixed)
        len = fixed_digits(to, x, precision - 1 - power, alternate);
    else
        len = exponent_digits(to, x, precision - 1, alternate, upper, &power);
    if (alternate)
        return len;
    int end = len, has_point = 0;
    for (int i = 0; i < len; i++) {
        if (to[i] == 'e' || to[i] == 'E') {
            end = i;
            break;
        }
        has_point |= to[i] == '.';
    }
    if (!has_point)
        return len;
    int keep = end;
    while (to[keep - 1] == '0')
        keep--;
    if (to[keep - 1] == '.')
        keep--;
    for (int i = end; i < len; i++)
        to[keep++] = to[i];
    return keep;
}

static void format(struct sink *s, const char *f, va_list ap) {
    for (; *f; f++) {
        if (*f != '%') {
            emit(s, *f);
            continue;
        }
        int left = 0, zero = 0, plus = 0, space = 0, alternate = 0;
        for (f++;; f++) {
            if (*f == '-')
                left = 1;
            else if (*f == '0')
                zero = 1;
            else if (*f == '+')
                plus = 1;
            else if (*f == ' ')
                space = 1;
            else if (*f == '#')
                alternate = 1;
            else
                break;
        }
        int width = 0, precision = -1;
        if (*f == '*') {
            width = va_arg(ap, int);
            f++;
            if (width < 0)
                left = 1, width = -width;
        }
        while (*f >= '0' && *f <= '9')
            width = width * 10 + (*f++ - '0');
        if (*f == '.') {
            precision = 0;
            if (*++f == '*') {
                precision = va_arg(ap, int);
                f++;
            }
            while (*f >= '0' && *f <= '9')
                precision = precision * 10 + (*f++ - '0');
        }
        /* 0: int, 1: long, 2: long long; char and short come as int. */
        int size = 0;
        for (;; f++) {
            if (*f == 'l')
                size++;
            else if (*f == 'z' || *f == 'j' || *f == 't')
                size = 1;
            else if (*f != 'h')
                break;
        }
        char body[400], sign = 0;
        const char *text = body, *prefix = "";
        int len = 0, zeros = 0;
        switch (*f) {
        case 'd':
        case 'i': {
            long long v = size == 0 ? va_arg(ap, int) : size == 1 ? va_arg(ap, long) : va_arg(ap, long long);
            sign = v < 0 ? '-' : plus ? '+' : space ? ' ' : 0;
            len = unsigned_digits(body, v < 0 ? 0ull - (unsigned long long)v : (unsigned long long)v, 10, 0);
            break;
        }
        case 'u':
        case 'x':
        case 'X':
        case 'o': {
            unsigned long long v = size == 0   ? va_arg(ap, unsigned)
                                   : size == 1 ? va_arg(ap, unsigned long)
                                               : va_arg(ap, unsigned long long);
            unsigned base = *f == 'u' ? 10 : *f == 'o' ? 8 : 16;
            len = unsigned_digits(body, v, base, *f == 'X');
            if (alternate && v)
                prefix = *f == 'x' ? "0x" : *f == 'X' ? "0X" : *f == 'o' ? "0" : "";
            break;
        }
        case 'p':
            len = unsigned_digits(body, (unsigned long long)va_arg(ap, void *), 16, 0);
            prefix = "0x";
            break;
        case 'c':
            body[len++] = (char)va_arg(ap, int);
            precision = -1;
            zero = 0;
            break;
        case 's':
            text = va_arg(ap, const char *);
            if (!text)
                text = "(null)";
            while (text[len] && (precision < 0 || len < precision))
                len++;
            precision = -1;
            zero = 0;
            break;
        case 'f':
        case 'F':
        case 'e':
        case 'E':
        case 'g':
        case 'G': {
            double v = va_arg(ap, double);
            /* The sign is in the bits: -0.0 and NaN have one too. */
            unsigned long long bits;
            memcpy(&bits, &v, sizeof bits);
            sign = bits >> 63 ? '-' : plus ? '+' : space ? ' ' : 0;
            if (bits >> 63)
                v = -v;
            len = float_digits(body, v, *f, precision, alternate);
            if (v != v || v > 1.7976931348623157e308)
                zero = 0;
            precision = -1;
            break;
        }
        case '%':
            body[len++] = '%';
            precision = -1;
            zero = 0;
            break;
        default:
            /* Not a conversion: the text as written. */
            emit(s, '%');
            if (!*f)
                return;
            emit(s, *f);
            continue;
        }
        if (precision >= 0) {
            /* The least number of digits of an integer. */
            zeros = precision > len ? precision - len : 0;
            zero = 0;
        }
        int taken = (sign != 0) + (int)strlen(prefix) + zeros + len;
        int pad = width > taken ? width - taken : 0;
        if (!left && !zero)
            for (; pad; pad--)
                emit(s, ' ');
        if (sign)
            emit(s, sign);
        for (; *prefix; prefix++)
            emit(s, *prefix);
        if (!left)
            for (; pad; pad--)
                emit(s, '0');
        for (; zeros; zeros--)
            emit(s, '0');
        for (int i = 0; i < len; i++)
            emit(s, text[i]);
        for (; pad; pad--)
            emit(s, ' ');
    }
}

int vsnprintf(char *to, size_t room, const char *f, va_list ap) {
    struct sink s = {0, to, room, 0};
    format(&s, f, ap);
    if (room)
        to[s.count < room ? s.count : room - 1] = 0;
    return (int)s.count;
}

int snprintf(char *to, size_t room, const char *f, ...) {
    va_list ap;
    va_start(ap, f);
    int n = vsnprintf(to, room, f, ap);
    va_end(ap);
    return n;
}

int sprintf(char *to, const char *f, ...) {
    va_list ap;
    va_start(ap, f);
    int n = vsnprintf(to, (size_t)-1 >> 1, f, ap);
    va_end(ap);
    return n;
}

int printf(const char *f, ...) {
    struct sink s = {1, 0, 0, 0};
    va_list ap;
    va_start(ap, f);
    format(&s, f, ap);
    va_end(ap);
    return (int)s.count;
}
