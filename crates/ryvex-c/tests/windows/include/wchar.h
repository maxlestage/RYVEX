/* What the tests use of <wchar.h>, as msvcrt.dll has it: wchar_t has 16
   bits. */
#ifndef TEST_WCHAR_H
#define TEST_WCHAR_H

#include <stddef.h>

size_t wcslen(const wchar_t *);
wchar_t *wcscpy(wchar_t *, const wchar_t *);
wchar_t *wcscat(wchar_t *, const wchar_t *);
int wcscmp(const wchar_t *, const wchar_t *);
wchar_t *wcschr(const wchar_t *, wchar_t);
size_t wcstombs(char *, const wchar_t *, size_t);
size_t mbstowcs(wchar_t *, const char *, size_t);
long wcstol(const wchar_t *, wchar_t **, int);
int swprintf(wchar_t *, const wchar_t *, ...);

#endif
