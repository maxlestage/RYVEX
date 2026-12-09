/* <stdio.h>: formatted output and input, files, positions, buffers. */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static int format(char *to, size_t size, const char *how, ...) {
    va_list ap;
    int n;
    va_start(ap, how);
    n = vsnprintf(to, size, how, ap);
    va_end(ap);
    return n;
}

static int format_all(char *to, const char *how, ...) {
    va_list ap;
    int n;
    va_start(ap, how);
    n = vsprintf(to, how, ap);
    va_end(ap);
    return n;
}

static int print(FILE *to, const char *how, ...) {
    va_list ap;
    int n;
    va_start(ap, how);
    n = to ? vfprintf(to, how, ap) : vprintf(how, ap);
    va_end(ap);
    return n;
}

static void formats(void) {
    char text[64];
    int n;
    printf("[%d] [%5d] [%-5d] [%05d] [%+d] [% d] [%.3d]\n", 42, 42, 42, 42, 42, 42, 7);
    printf("[%u] [%x] [%X] [%#x] [%o] [%#o] [%c] [%%]\n", 3000000000u, 255, 255, 255, 8, 8, 'c');
    printf("[%ld] [%lu] [%lx] [%hd] [%hu]\n", -2000000000L, 4000000000UL, 0xfffffffful, (short)-7, (unsigned short)65535);
    printf("[%s] [%10s] [%-10s] [%.2s] [%*s] [%-*s]\n", "text", "right", "left", "cut", 6, "star", 6, "star");
    /* No number is in the middle of two texts: the libraries do not all
       round those the same way. */
    printf("[%f] [%.2f] [%10.3f] [%-10.1f] [%+.1f] [%.0f]\n", 3.14159265, 2.71828, 1.5, 1.26, 1.0, 2.6);
    printf("[%e] [%.3e] [%E] [%g] [%g] [%g] [%G]\n", 12345.678, 0.00012345, 1.0, 0.0001, 1e-5, 123456789.0, 1e20);
    printf("[%g] [%g] [%.3g] [%#g] [%10g]\n", 100000.0, 1000000.0, 3.14159, 1.5, 0.5);
    n = snprintf(text, sizeof text, "%d-%s-%c", 12, "ab", 'z');
    printf("snprintf: %d [%s]\n", n, text);
    memset(text, '#', sizeof text);
    n = snprintf(text, 8, "%s", "a text too long");
    printf("cut: %d [%s] %c\n", n, text, text[8]);
    memset(text, '#', sizeof text);
    n = snprintf(text, 5, "%s", "exact");
    printf("one too long: %d [%s]\n", n, text);
    n = snprintf(text, 6, "%s", "exact");
    printf("fits: %d [%s]\n", n, text);
    n = snprintf(NULL, 0, "%d items at %.2f", 3, 9.99);
    printf("length alone: %d\n", n);
    text[0] = '!';
    n = snprintf(text, 1, "%d", 123456);
    printf("room for the end only: %d [%s]\n", n, text);
    n = format(text, 10, "%s and %d", "variable", 5);
    printf("vsnprintf: %d [%s]\n", n, text);
    n = format(text, sizeof text, "%d %s %g", 1, "two", 3.0);
    printf("vsnprintf: %d [%s]\n", n, text);
    n = format_all(text, "%05d|%-4s|", 42, "ab");
    printf("vsprintf: %d [%s]\n", n, text);
    n = sprintf(text, "%s", "");
    printf("empty: %d [%s]\n", n, text);
    n = print(NULL, "vprintf %d %s\n", 7, "seven");
    printf("printed %d\n", n);
}

static void scans(void) {
    int a = 0, b = 0, n, used = 0;
    unsigned x = 0;
    long l = 0;
    short h = 0;
    float f = 0;
    double d = 0;
    char word[16], rest[16], c = 0;
    n = sscanf("12 -34 ff 1.5 2.25 word!", "%d %d %x %f %lf %15s", &a, &b, &x, &f, &d, word);
    printf("%d: %d %d %u %g %g %s\n", n, a, b, x, f, d, word);
    n = sscanf("  77777777777,x", "%ld,%c", &l, &c);
    printf("%d: %d %c\n", n, l != 0, c);
    n = sscanf("123abc", "%2d%hd%s%n", &a, &h, rest, &used);
    printf("%d: %d %d %s, %d read\n", n, a, h, rest, used);
    n = sscanf("key = value", "%[a-z] = %[^\n]", word, rest);
    printf("%d: [%s] [%s]\n", n, word, rest);
    n = sscanf("5 skipped 6", "%d %*s %d", &a, &b);
    printf("%d: %d %d\n", n, a, b);
    n = sscanf("", "%d", &a);
    printf("nothing: %d\n", n == EOF);
    n = sscanf("x", "%d", &a);
    printf("no number: %d\n", n);
}

static void files(void) {
    const char *name = "stdio_h.tmp", *other = "stdio_h.moved";
    char line[32], buffer[BUFSIZ];
    int numbers[4] = {1, -2, 300000, -4}, back[4] = {0, 0, 0, 0};
    fpos_t position;
    FILE *f;
    long at;
    int c, n;

    remove(name);
    remove(other);
    printf("not there: %d\n", fopen(name, "rb") == NULL);
    f = fopen(name, "wb");
    printf("opened: %d\n", f != NULL);
    if (!f) return;
    n = fprintf(f, "line %d\n", 1);
    n += fputs("line two\n", f) >= 0;
    n += fputc('3', f) == '3';
    n += putc('\n', f) == '\n';
    n += print(f, "%s %d\n", "line", 4);
    printf("written: %d, at %ld\n", n, ftell(f));
    printf("closed: %d\n", fclose(f));

    f = fopen(name, "rb");
    printf("%s", fgets(line, sizeof line, f));
    c = fgetc(f);
    printf("%c, back %c", c, ungetc(c, f));
    printf(", again %c\n", getc(f));
    fgets(line, sizeof line, f);
    printf("i%s", line);
    fgetpos(f, &position);
    at = ftell(f);
    printf("%c at %ld\n", fgetc(f), at);
    fseek(f, -7, SEEK_END);
    printf("%s", fgets(line, sizeof line, f));
    printf("end: %d", feof(f) != 0);
    printf(", more: %d", fgets(line, sizeof line, f) != NULL);
    printf(", end: %d\n", feof(f) != 0);
    clearerr(f);
    printf("cleared: %d %d\n", feof(f), ferror(f));
    fsetpos(f, &position);
    printf("%c", fgetc(f));
    fseek(f, 5, SEEK_SET);
    printf("%c", fgetc(f));
    fseek(f, 2, SEEK_CUR);
    printf("%c", fgetc(f));
    rewind(f);
    at = ftell(f);
    printf("%c at %ld\n", fgetc(f), at);
    n = fscanf(f, "ine %d line %s", &c, line);
    printf("fscanf: %d: %d %s\n", n, c, line);
    fclose(f);

    f = fopen(name, "ab");
    fputs("more\n", f);
    fclose(f);
    printf("renamed: %d\n", rename(name, other));
    f = fopen(other, "rb");
    for (n = 0; (c = fgetc(f)) != EOF;) n += c == '\n';
    printf("%d lines, at %ld\n", n, ftell(f));
    f = freopen(other, "wb+", f);
    printf("again: %d\n", f != NULL);
    printf("buffer: %d\n", setvbuf(f, buffer, _IOFBF, sizeof buffer));
    printf("items written: %d\n", (int)fwrite(numbers, sizeof numbers[0], 4, f));
    printf("flushed: %d\n", fflush(f));
    rewind(f);
    printf("items read: %d", (int)fread(back, sizeof back[0], 8, f));
    printf(": %d %d %d %d, end %d\n", back[0], back[1], back[2], back[3], feof(f) != 0);
    fclose(f);
    printf("removed: %d", remove(other));
    printf(", again: %d\n", remove(other) != 0);
}

int main(void) {
    formats();
    scans();
    files();
    printf("%d %d %d\n", EOF < 0, BUFSIZ >= 256, FOPEN_MAX >= 8 && FILENAME_MAX > 8 && L_tmpnam > 0 && TMP_MAX >= 25);
    puts("puts");
    fputs("to stdout", stdout);
    putchar('\n');
    fprintf(stderr, "to stderr\n");
    printf("%d\n", stdin != stdout && stdout != stderr);
    return 0;
}
