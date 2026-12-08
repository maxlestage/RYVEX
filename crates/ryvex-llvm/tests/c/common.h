/* The declarations of the C library the tests use, written here so that the
   programs need no system header and compile for other targets as well. */

typedef unsigned long size_t;

#ifdef __cplusplus
extern "C" {
#endif
int printf(const char *, ...);
int puts(const char *);
int putchar(int);
void *malloc(size_t);
void *calloc(size_t, size_t);
void *realloc(void *, size_t);
void free(void *);
size_t strlen(const char *);
int strcmp(const char *, const char *);
char *strcpy(char *, const char *);
void *memcpy(void *, const void *, size_t);
void *memset(void *, int, size_t);
int sprintf(char *, const char *, ...);
int snprintf(char *, size_t, const char *, ...);
int atoi(const char *);
void qsort(void *, size_t, size_t, int (*)(const void *, const void *));
double sqrt(double);
double floor(double);
typedef __builtin_va_list va_list;
int vsnprintf(char *, size_t, const char *, va_list);
#ifdef __cplusplus
}
#endif

#define va_start(ap, x) __builtin_va_start(ap, x)
#define va_arg(ap, t) __builtin_va_arg(ap, t)
#define va_end(ap) __builtin_va_end(ap)
#define va_copy(d, s) __builtin_va_copy(d, s)

/* Printing with putchar only: the RYVEX interpreter runs these programs. */
static void print_str(const char *s) {
    while (*s)
        putchar(*s++);
}

static void print_uint(unsigned long long x) {
    char buf[24];
    int n = 0;
    do {
        buf[n++] = (char)('0' + x % 10);
        x /= 10;
    } while (x);
    while (n)
        putchar(buf[--n]);
}

static void print_int(long long x) {
    if (x < 0) {
        putchar('-');
        print_uint(0ull - (unsigned long long)x);
    } else {
        print_uint((unsigned long long)x);
    }
}

static void print_hex(unsigned long long x) {
    const char *digits = "0123456789abcdef";
    char buf[16];
    int n = 0;
    do {
        buf[n++] = digits[x & 15];
        x >>= 4;
    } while (x);
    print_str("0x");
    while (n)
        putchar(buf[--n]);
}

static void show(const char *label, long long x) {
    print_str(label);
    putchar('=');
    print_int(x);
    putchar('\n');
}
