/* <wchar.h>: wide texts. What is printed goes through the narrow
   functions: a stream takes one kind of characters. */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int sign(int v) {
    return (v > 0) - (v < 0);
}

/* A wide text of ASCII, as a narrow one. */
static const char *narrow(const wchar_t *w) {
    static char texts[4][64];
    static int next;
    char *to = texts[next++ % 4];
    size_t i;
    for (i = 0; w[i] && i < 63; i++) to[i] = (char)w[i];
    to[i] = 0;
    return to;
}

static int format(wchar_t *to, size_t size, const wchar_t *how, ...) {
    va_list ap;
    int n;
    va_start(ap, how);
    n = vswprintf(to, size, how, ap);
    va_end(ap);
    return n;
}

int main(void) {
    wchar_t a[32] = L"hello", b[32], sentence[] = L"one, two;three", *word, *place, *end;
    const wchar_t *text = L"the quick brown fox";
    const char *source;
    const wchar_t *wsource;
    char bytes[32];
    mbstate_t state;
    int n;

    printf("%d %d %d\n", (int)wcslen(L""), (int)wcslen(a), (int)wcslen(text));
    wcscpy(b, a);
    wcscat(b, L" world");
    printf("%s\n", narrow(b));
    wmemset(b, L'x', 10);
    b[10] = 0;
    wcsncpy(b, L"abc", 2);
    wcsncpy(b + 5, L"q", 3);
    printf("%s %d%d\n", narrow(b), (int)b[6], (int)b[7]);
    wcscpy(b, L"ab");
    wcsncat(b, L"cdefgh", 3);
    printf("%s\n", narrow(b));
    printf("%d %d %d\n", sign(wcscmp(L"abc", L"abd")), sign(wcscmp(L"abc", L"abc")), sign(wcscmp(L"b", L"abc")));
    printf("%d %d %d\n", sign(wcsncmp(L"abcd", L"abcf", 3)), sign(wcsncmp(L"abcd", L"abcf", 4)),
           sign(wcscoll(L"abc", L"abd")));
    printf("%s %s %d\n", narrow(wcschr(text, L'q')), narrow(wcsrchr(text, L'o')), wcschr(text, L'z') == NULL);
    printf("%d %d\n", (int)wcsspn(text, L"eht "), (int)wcscspn(text, L"kq"));
    printf("%s %s %d\n", narrow(wcspbrk(text, L"xbw")), narrow(wcsstr(text, L"brown")), wcsstr(text, L"red") == NULL);
    for (word = wcstok(sentence, L" ,;", &place); word; word = wcstok(NULL, L" ,;", &place)) {
        printf("[%s]", narrow(word));
    }
    printf("\n");

    wmemcpy(b, L"12345678", 9);
    wmemmove(b + 2, b, 6);
    printf("%s", narrow(b));
    wmemmove(b, b + 1, 7);
    printf(" %s\n", narrow(b));
    printf("%d %d %d\n", sign(wmemcmp(L"abc", L"abd", 3)), wmemcmp(L"abc", L"abd", 2),
           (int)(wmemchr(text, L'k', 19) - text));
    printf("%d\n", wmemchr(text, L'k', 5) == NULL);

    printf("%ld", wcstol(L"  -123rest", &end, 10));
    printf(" [%s]\n", narrow(end));
    printf("%lu %ld %g %g\n", wcstoul(L"ff", NULL, 16), wcstol(L"0x10", NULL, 0), wcstod(L"2.5e2", NULL),
           (double)wcstof(L"0.5", NULL));
    printf("%d %d\n", wcstoll(L"-9223372036854775807", NULL, 10) == -9223372036854775807LL,
           wcstoull(L"18446744073709551615", NULL, 10) == 18446744073709551615ULL);

    n = swprintf(b, 32, L"%d-%ls-%c", 12, L"wide", 'z');
    printf("%d [%s]\n", n, narrow(b));
    n = swprintf(b, 4, L"%ls", L"too long");
    printf("%d\n", n < 0);
    n = format(b, 32, L"%05d|%x|%ls", 42, 255, L"end");
    printf("%d [%s]\n", n, narrow(b));
    n = 0;
    printf("%d", swscanf(L"17 wide 2.5", L"%d %ls", &n, b));
    printf(" %d [%s]\n", n, narrow(b));

    printf("%d %d %d %d\n", btowc('a') == L'a', wctob(L'b') == 'b', btowc(EOF) == WEOF, wctob(WEOF) == EOF);
    memset(&state, 0, sizeof state);
    printf("%d", mbsinit(&state) != 0);
    n = (int)mbrtowc(b, "m", 1, &state);
    printf(" %d %d", n, b[0] == L'm');
    n = (int)wcrtomb(bytes, L'w', &state);
    printf(" %d %c", n, bytes[0]);
    printf(" %d %d\n", (int)mbrlen("x", 1, &state), mbsinit(NULL) != 0);
    source = "several";
    n = (int)mbsrtowcs(b, &source, 32, &state);
    printf("%d [%s] %d\n", n, narrow(b), source == NULL);
    wsource = L"back again";
    n = (int)wcsrtombs(bytes, &wsource, 32, &state);
    printf("%d [%s] %d\n", n, bytes, wsource == NULL);
    printf("%d %d\n", WCHAR_MAX > 0x7fff, WCHAR_MIN <= 0);
    return 0;
}
