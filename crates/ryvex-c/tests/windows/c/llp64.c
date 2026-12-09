/* The data model of Windows at work: long has 32 bits, long long and the
   pointers 64, wchar_t 16 and no sign. */
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static long twice(long v) { return v * 2; }
static unsigned long shifted(unsigned long v, int n) { return v << n; }
static long long wide(long v) { return v; }
static size_t length(const wchar_t *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static wchar_t greeting[] = L"h\x00e9llo \x20ac";
static const wchar_t *words[] = {L"one", L"two", L"three"};
static long table[] = {1, -2, 2147483647, -2147483647 - 1};
static unsigned long masks[] = {0xffffffffUL, 0x80000000UL, 1UL << 31};

int main(void) {
    printf("sizes %d %d %d %d %d %d\n", (int)sizeof(long), (int)sizeof(long long), (int)sizeof(void *),
           (int)sizeof(size_t), (int)sizeof(wchar_t), (int)sizeof(long double));
    printf("limits %ld %ld %lu %I64d %I64u\n", LONG_MAX, LONG_MIN, ULONG_MAX, LLONG_MAX, (unsigned long long)SIZE_MAX);

    /* Arithmetic on 32 bits, with the conversions around it. */
    unsigned long u = 4000000000UL;
    printf("ulong %lu %lu %lu\n", u + u, shifted(u, 1), shifted(1, 31));
    long l = 2000000000;
    printf("long %ld %I64d %I64d\n", twice(l / 2), wide(l) * 4, (long long)l * 4);
    printf("mixed %d %d %d\n", -1L < 0U, -1LL < 0UL, (1UL + -2LL) < 0);
    printf("constants %d %d %d %d\n", (int)sizeof(2147483648), (int)sizeof(0x80000000), (int)sizeof(0xffffffffL),
           (int)sizeof(4294967296L));
    long long big = 5000000000;
    l = (long)big;
    printf("narrowed %ld %lu\n", l, (unsigned long)big);
    for (int i = 0; i < 4; i++) printf("table %ld %I64d\n", table[i], (long long)table[i] * 3);
    for (int i = 0; i < 3; i++) printf("mask %lx %I64x\n", masks[i], (unsigned long long)masks[i] << 4);
    __int64 i64 = 1;
    unsigned __int64 top = (unsigned __int64)1 << 63;
    printf("int64 %I64d %I64u %d\n", i64 << 40, top, (int)sizeof(__int32));

    /* Pointers and sizes do not fit in a long. */
    char *base = (char *)0;
    char *far = base + 0x123456789a;
    ptrdiff_t distance = far - base;
    printf("distance %I64d %d\n", (long long)distance, (int)sizeof(far - base));
    uintptr_t address = (uintptr_t)far;
    printf("address %I64x %lx\n", (unsigned long long)address, (unsigned long)address);
    size_t count = (size_t)1 << 33;
    printf("size %I64u %d\n", (unsigned long long)count, (int)sizeof(sizeof(int)));

    /* Wide characters: 16 bits, without a sign. */
    wchar_t w = (wchar_t)-1;
    printf("wchar %d %d %d\n", w > 0, (int)w, (int)sizeof(L'a'));
    printf("wide %d %d %d %x %x\n", (int)sizeof greeting, (int)length(greeting), (int)wcslen(greeting), greeting[1],
           greeting[6]);
    wchar_t copy[16];
    wcscpy(copy, words[2]);
    wcscat(copy, L"!");
    printf("wcs %d %d %d %ls\n", (int)wcslen(copy), wcscmp(words[0], words[1]) < 0, wcscmp(copy, L"three!"), copy);
    char narrow[16];
    size_t n = wcstombs(narrow, words[1], sizeof narrow);
    printf("wcstombs %d %s\n", (int)n, narrow);
    wchar_t back[8];
    n = mbstowcs(back, "abc", 8);
    printf("mbstowcs %d %d %d\n", (int)n, back[0], back[2]);
    printf("wcstol %ld\n", wcstol(L"-12345xyz", NULL, 10));
    wchar_t pair[] = L"\U0001f600";
    printf("pair %d %x %x\n", (int)(sizeof pair / sizeof pair[0]), pair[0], pair[1]);

    /* long double is double. */
    long double ld = 2.5L;
    double d = (double)(ld * 3);
    printf("long double %.2f %d\n", d, ld * 2 == 5.0);
    return (int)(sizeof(long) + sizeof(wchar_t));
}
