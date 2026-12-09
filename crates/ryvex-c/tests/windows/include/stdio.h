/* What the tests use of <stdio.h>, as msvcrt.dll has it: these files stand
   for the headers of a Windows SDK, which RYVEX does not have. They are
   given to ryvex-c and to clang alike. */
#ifndef TEST_STDIO_H
#define TEST_STDIO_H

#include <stdarg.h>
#include <stddef.h>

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

/* The three streams are the first elements of an array of the library. */
FILE *__iob_func(void);
#define stdin (&__iob_func()[0])
#define stdout (&__iob_func()[1])
#define stderr (&__iob_func()[2])

#define EOF (-1)
#define BUFSIZ 512

int printf(const char *, ...);
int fprintf(FILE *, const char *, ...);
int sprintf(char *, const char *, ...);
int vprintf(const char *, va_list);
int vfprintf(FILE *, const char *, va_list);
int vsprintf(char *, const char *, va_list);
int _vsnprintf(char *, size_t, const char *, va_list);
int _vscprintf(const char *, va_list);
int sscanf(const char *, const char *, ...);
int puts(const char *);
int putchar(int);
int putc(int, FILE *);
int fputc(int, FILE *);
int fputs(const char *, FILE *);
int getchar(void);
int fgetc(FILE *);
char *fgets(char *, int, FILE *);
FILE *fopen(const char *, const char *);
int fclose(FILE *);
int fflush(FILE *);
size_t fread(void *, size_t, size_t, FILE *);
size_t fwrite(const void *, size_t, size_t, FILE *);
int remove(const char *);
void perror(const char *);

/* msvcrt.dll has no snprintf: what it has neither ends a text that does not
   fit nor tells its length. */
static int vsnprintf(char *s, size_t n, const char *format, va_list ap) {
    va_list again;
    va_copy(again, ap);
    int r = n ? _vsnprintf(s, n, format, ap) : -1;
    if (n && (r < 0 || (size_t)r >= n)) s[n - 1] = 0;
    if (r < 0) r = _vscprintf(format, again);
    va_end(again);
    return r;
}

static int snprintf(char *s, size_t n, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    int r = vsnprintf(s, n, format, ap);
    va_end(ap);
    return r;
}

#endif
