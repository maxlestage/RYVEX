/* ctype.h for Windows (x86-64, ARM64): provided by RYVEX, for msvcrt.dll. */
#ifndef __RYVEX_CTYPE_H
#define __RYVEX_CTYPE_H

int isalnum(int);
int isalpha(int);
int iscntrl(int);
int isdigit(int);
int isgraph(int);
int islower(int);
int isprint(int);
int ispunct(int);
int isspace(int);
int isupper(int);
int isxdigit(int);
int tolower(int);
int toupper(int);

/* Of C99, which the library does not have. */
static inline int isblank(int c) {
    return c == ' ' || c == '\t';
}

/* Names of the library that are not of C. */
int __isascii(int);
int __toascii(int);
int __iscsym(int);
int __iscsymf(int);

#endif
