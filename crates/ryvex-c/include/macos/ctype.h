/* ctype.h for macOS: provided by RYVEX, for libSystem. */
#ifndef __RYVEX_CTYPE_H
#define __RYVEX_CTYPE_H

int isalnum(int);
int isalpha(int);
int isblank(int);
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

/* Names of the library that are not of C. */
int isascii(int);
int toascii(int);

#endif
