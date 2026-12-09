/* <ctype.h>: every class over the characters of ASCII, and the two
   conversions. */
#include <ctype.h>
#include <stdio.h>

static void show(const char *name, int (*is)(int)) {
    int c, n = 0;
    printf("%-8s", name);
    for (c = 0; c < 128; c++) {
        if (is(c)) {
            n++;
            if (c > 32 && c < 127) putchar(c);
        }
    }
    printf(" (%d)\n", n);
}

int main(void) {
    int c, changed = 0;
    show("alnum", isalnum);
    show("alpha", isalpha);
    show("blank", isblank);
    show("cntrl", iscntrl);
    show("digit", isdigit);
    show("graph", isgraph);
    show("lower", islower);
    show("print", isprint);
    show("punct", ispunct);
    show("space", isspace);
    show("upper", isupper);
    show("xdigit", isxdigit);
    for (c = 0; c < 128; c++) {
        if (tolower(c) != c) changed++;
        if (toupper(c) != c) changed++;
        if (toupper(tolower(c)) != toupper(c)) printf("%d does not come back\n", c);
    }
    printf("%d changed, %c%c%c%c\n", changed, tolower('Q'), toupper('q'), tolower('7'), toupper('!'));
    printf("EOF: %d %d %d\n", isalpha(EOF), isspace(EOF), tolower(EOF) == EOF);
    printf("blank: %d %d %d\n", isblank(' ') != 0, isblank('\t') != 0, isblank('\n') != 0);
    return 0;
}
