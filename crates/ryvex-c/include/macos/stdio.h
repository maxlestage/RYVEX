/* stdio.h for macOS: provided by RYVEX, for libSystem. */
#ifndef __RYVEX_STDIO_H
#define __RYVEX_STDIO_H

#include <stdarg.h>
#include <stddef.h>

/* A stream is only known by its address. */
#ifndef __RYVEX_FILE
#define __RYVEX_FILE
typedef struct __sFILE FILE;
#endif

typedef long long fpos_t;

extern FILE *__stdinp;
extern FILE *__stdoutp;
extern FILE *__stderrp;
#define stdin __stdinp
#define stdout __stdoutp
#define stderr __stderrp

#define EOF (-1)
#define BUFSIZ 1024
#define FILENAME_MAX 1024
#define FOPEN_MAX 20
#define TMP_MAX 308915776
#define L_tmpnam 1024
#define _IOFBF 0
#define _IOLBF 1
#define _IONBF 2
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2

int remove(const char *);
int rename(const char *, const char *);
FILE *tmpfile(void);
char *tmpnam(char *);
int fclose(FILE *);
int fflush(FILE *);
FILE *fopen(const char *restrict, const char *restrict);
FILE *freopen(const char *restrict, const char *restrict, FILE *restrict);
void setbuf(FILE *restrict, char *restrict);
int setvbuf(FILE *restrict, char *restrict, int, size_t);
int fprintf(FILE *restrict, const char *restrict, ...);
int fscanf(FILE *restrict, const char *restrict, ...);
int printf(const char *restrict, ...);
int scanf(const char *restrict, ...);
int snprintf(char *restrict, size_t, const char *restrict, ...);
int sprintf(char *restrict, const char *restrict, ...);
int sscanf(const char *restrict, const char *restrict, ...);
int vfprintf(FILE *restrict, const char *restrict, va_list);
int vfscanf(FILE *restrict, const char *restrict, va_list);
int vprintf(const char *restrict, va_list);
int vscanf(const char *restrict, va_list);
int vsnprintf(char *restrict, size_t, const char *restrict, va_list);
int vsprintf(char *restrict, const char *restrict, va_list);
int vsscanf(const char *restrict, const char *restrict, va_list);
int fgetc(FILE *);
char *fgets(char *restrict, int, FILE *restrict);
int fputc(int, FILE *);
int fputs(const char *restrict, FILE *restrict);
int getc(FILE *);
int getchar(void);
int putc(int, FILE *);
int putchar(int);
int puts(const char *);
int ungetc(int, FILE *);
size_t fread(void *restrict, size_t, size_t, FILE *restrict);
size_t fwrite(const void *restrict, size_t, size_t, FILE *restrict);
int fgetpos(FILE *restrict, fpos_t *restrict);
int fseek(FILE *, long, int);
int fsetpos(FILE *, const fpos_t *);
long ftell(FILE *);
void rewind(FILE *);
void clearerr(FILE *);
int feof(FILE *);
int ferror(FILE *);
void perror(const char *);

/* Of the system, not of C. */
int fileno(FILE *);
FILE *fdopen(int, const char *);
FILE *popen(const char *, const char *);
int pclose(FILE *);
int fseeko(FILE *, long long, int);
long long ftello(FILE *);
long getline(char **restrict, size_t *restrict, FILE *restrict);

/* _FORTIFY_SOURCE: the formats written to arrays checked against their
   sizes, as the SDK has them (secure/_stdio.h). */
/* What _FORTIFY_SOURCE asks, as the SDK has it (secure/_common.h): on by
   default (level 2) when the unit is optimized, -D_FORTIFY_SOURCE=0 or
   -U_FORTIFY_SOURCE turns it off; the builtins of the checking functions
   (__builtin___memcpy_chk...) call those of libSystem (__memcpy_chk)
   where the size of the object is known. In <string.h>, <strings.h> and
   <stdio.h>. */
#ifndef __RYVEX_FORTIFY_H
#define __RYVEX_FORTIFY_H

#if !defined(_FORTIFY_SOURCE) && defined(__OPTIMIZE__) && __OPTIMIZE__
#define _FORTIFY_SOURCE 2
#endif

#undef _USE_FORTIFY_LEVEL
#if defined(_FORTIFY_SOURCE) && _FORTIFY_SOURCE > 0
#if _FORTIFY_SOURCE > 1
#define _USE_FORTIFY_LEVEL 2
#else
#define _USE_FORTIFY_LEVEL 1
#endif
#else
#define _USE_FORTIFY_LEVEL 0
#endif

#define __darwin_obsz0(object) __builtin_object_size(object, 0)
#define __darwin_obsz(object) __builtin_object_size(object, _USE_FORTIFY_LEVEL > 1 ? 1 : 0)

#endif
#if _USE_FORTIFY_LEVEL > 0
#undef sprintf
#define sprintf(str, ...) __builtin___sprintf_chk(str, 0, __darwin_obsz(str), __VA_ARGS__)
#undef snprintf
#define snprintf(str, len, ...) __builtin___snprintf_chk(str, len, 0, __darwin_obsz(str), __VA_ARGS__)
#undef vsprintf
#define vsprintf(str, format, ap) __builtin___vsprintf_chk(str, 0, __darwin_obsz(str), format, ap)
#undef vsnprintf
#define vsnprintf(str, len, format, ap) __builtin___vsnprintf_chk(str, len, 0, __darwin_obsz(str), format, ap)
#endif

#endif
