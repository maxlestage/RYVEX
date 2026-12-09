/* wctype.h for Windows (x86-64, ARM64): provided by RYVEX, for msvcrt.dll.
   Wide characters are 16-bit units of UTF-16. */
#ifndef __RYVEX_WCTYPE_H
#define __RYVEX_WCTYPE_H

#ifndef __RYVEX_WINT_T
#define __RYVEX_WINT_T
typedef __WINT_TYPE__ wint_t;
#endif
typedef unsigned short wctype_t;
typedef int wctrans_t;

#ifndef WEOF
#define WEOF ((wint_t)0xffff)
#endif

int iswalnum(wint_t);
int iswalpha(wint_t);
int iswcntrl(wint_t);
int iswdigit(wint_t);
int iswgraph(wint_t);
int iswlower(wint_t);
int iswpunct(wint_t);
int iswspace(wint_t);
int iswupper(wint_t);
int iswxdigit(wint_t);
wint_t towlower(wint_t);
wint_t towupper(wint_t);

/* Names of the library that are not of C. is_wctype tells whether a
   character has one of the properties of a set of bits. */
int is_wctype(wint_t, wctype_t);
int iswascii(wint_t);

/* Of C99, which the library does not have. */
static inline int iswblank(wint_t c) {
    return c == L' ' || c == L'\t';
}

/* The library counts the tabulation among the characters that print. */
static inline int iswprint(wint_t c) {
    return c != L'\t' && is_wctype(c, 0x157);
}

/* The classes by name: the bits of the library for each, and a number of
   this header for "blank", which the library has no bit for. */
static inline wctype_t wctype(const char *name) {
    static const struct {
        const char *name;
        wctype_t bits;
    } classes[12] = {
        {"alnum", 0x107}, {"alpha", 0x103}, {"blank", 0x4000}, {"cntrl", 0x20}, {"digit", 0x4},  {"graph", 0x117},
        {"lower", 0x2},   {"print", 0x157}, {"punct", 0x10},   {"space", 0x8},  {"upper", 0x1},  {"xdigit", 0x80},
    };
    int i, k;
    for (i = 0; i < 12; i++) {
        for (k = 0; classes[i].name[k] == name[k]; k++) {
            if (name[k] == 0) return classes[i].bits;
        }
    }
    return 0;
}

static inline int iswctype(wint_t c, wctype_t type) {
    if (type == 0x4000) return iswblank(c);
    if (type == 0x157) return iswprint(c);
    return is_wctype(c, type);
}

/* The two mappings of C: 1 to lower case, 2 to upper case. */
static inline wctrans_t wctrans(const char *name) {
    static const char names[2][8] = {"tolower", "toupper"};
    int i, k;
    for (i = 0; i < 2; i++) {
        for (k = 0; names[i][k] == name[k]; k++) {
            if (name[k] == 0) return i + 1;
        }
    }
    return 0;
}

static inline wint_t towctrans(wint_t c, wctrans_t mapping) {
    if (mapping == 1) return towlower(c);
    if (mapping == 2) return towupper(c);
    return c;
}

#endif
