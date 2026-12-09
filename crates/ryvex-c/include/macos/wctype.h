/* wctype.h for macOS: provided by RYVEX, for libSystem. Wide characters
   are 32-bit code points. */
#ifndef __RYVEX_WCTYPE_H
#define __RYVEX_WCTYPE_H

#ifndef __RYVEX_WINT_T
#define __RYVEX_WINT_T
typedef __WINT_TYPE__ wint_t;
#endif
typedef unsigned int wctype_t;
typedef int wctrans_t;

#ifndef WEOF
#define WEOF ((wint_t)-1)
#endif

int iswalnum(wint_t);
int iswalpha(wint_t);
int iswblank(wint_t);
int iswcntrl(wint_t);
int iswdigit(wint_t);
int iswgraph(wint_t);
int iswlower(wint_t);
int iswprint(wint_t);
int iswpunct(wint_t);
int iswspace(wint_t);
int iswupper(wint_t);
int iswxdigit(wint_t);
int iswctype(wint_t, wctype_t);
wctype_t wctype(const char *);
wint_t towlower(wint_t);
wint_t towupper(wint_t);
wint_t towctrans(wint_t, wctrans_t);
wctrans_t wctrans(const char *);

#endif
