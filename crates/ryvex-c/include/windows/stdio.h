/* stdio.h for Windows (x86-64, ARM64): provided by RYVEX, for msvcrt.dll.

   The library is the one of C89 with a part of C99. This header defines
   over what it has: snprintf and vsnprintf. It leaves out what nothing in
   the library can do: vscanf, vfscanf and vsscanf.

   Its printf and scanf are those of the system. Every version reads %I64d
   and %Iu for 64-bit integers and sizes; old ones read neither %lld, %zu,
   %hhd, %jd nor %td, none reads %F, and %s in the wide functions is a wide
   text (%hs is a narrow one, %ls a wide one, in both families). An
   infinity is printed as 1.#INF and a NaN as 1.#QNAN, a tie is rounded away
   from zero (%.0f of 2.5 is 3), and scanf reads neither inf, nan nor
   hexadecimal floats. */
#ifndef __RYVEX_STDIO_H
#define __RYVEX_STDIO_H

#include <stdarg.h>
#include <stddef.h>

#ifndef __RYVEX_FILE
#define __RYVEX_FILE
typedef struct _iobuf {
    char *_ptr;
    int _cnt;
    char *_base;
    int _flag;
    int _file;
    int _charbuf;
    int _bufsiz;
    char *_tmpfname;
} FILE;
#endif

typedef long long fpos_t;

/* The three streams are the first elements of an array of the library. */
FILE *__iob_func(void);
#define stdin (&__iob_func()[0])
#define stdout (&__iob_func()[1])
#define stderr (&__iob_func()[2])

#define EOF (-1)
#define BUFSIZ 512
#define FILENAME_MAX 260
#define FOPEN_MAX 20
#define TMP_MAX 32767
#define L_tmpnam 260
#define _IOFBF 0x0000
#define _IOLBF 0x0040
#define _IONBF 0x0004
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
int sprintf(char *restrict, const char *restrict, ...);
int sscanf(const char *restrict, const char *restrict, ...);
int vfprintf(FILE *restrict, const char *restrict, va_list);
int vprintf(const char *restrict, va_list);
int vsprintf(char *restrict, const char *restrict, va_list);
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

/* Names of the library that are not of C. _snprintf and _vsnprintf do not
   end a text that fills the array, and return -1 when it does not fit;
   _vscprintf is the length a text would have. */
int _snprintf(char *, size_t, const char *, ...);
int _vsnprintf(char *, size_t, const char *, va_list);
int _scprintf(const char *, ...);
int _vscprintf(const char *, va_list);
int _fileno(FILE *);
FILE *_fdopen(int, const char *);
FILE *_popen(const char *, const char *);
int _pclose(FILE *);
int _fseeki64(FILE *, long long, int);
long long _ftelli64(FILE *);
int _flushall(void);
int _fcloseall(void);
int _unlink(const char *);

/* The exponent of %e and %g has three digits unless two are asked for;
   the start-up code of a program RYVEX links asks for two, as C wants. */
#define _TWO_DIGIT_EXPONENT 1
unsigned _set_output_format(unsigned);
unsigned _get_output_format(void);

/* Of C99, over what the library has: the text is always ended, and the
   result is the length the whole text has. */
static inline int vsnprintf(char *restrict s, size_t n, const char *restrict format, va_list ap) {
    va_list again;
    int r = -1;
    va_copy(again, ap);
    if (n != 0) {
        r = _vsnprintf(s, n, format, ap);
        if (r < 0 || (size_t)r >= n) s[n - 1] = 0;
    }
    if (r < 0) r = _vscprintf(format, again);
    va_end(again);
    return r;
}

static inline int snprintf(char *restrict s, size_t n, const char *restrict format, ...) {
    va_list ap;
    int r;
    va_start(ap, format);
    r = vsnprintf(s, n, format, ap);
    va_end(ap);
    return r;
}

#endif
