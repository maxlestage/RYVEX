/* <wctype.h>: the classes of wide characters over ASCII, by function and
   by name, and the mappings. */
#include <stdio.h>
#include <wctype.h>

static void show(const char *name, int (*is)(wint_t)) {
    wctype_t type = wctype(name);
    int n = 0, same = 1;
    wint_t c;
    printf("%-8s", name);
    for (c = 0; c < 128; c++) {
        if (is(c)) {
            n++;
            if (c > 32 && c < 127) putchar((int)c);
        }
        same &= !is(c) == !iswctype(c, type);
    }
    printf(" (%d)%s\n", n, same ? "" : ": not as iswctype says");
}

int main(void) {
    wctrans_t lower = wctrans("tolower"), upper = wctrans("toupper");
    int changed = 0, same = 1;
    wint_t c;
    show("alnum", iswalnum);
    show("alpha", iswalpha);
    show("blank", iswblank);
    show("cntrl", iswcntrl);
    show("digit", iswdigit);
    show("graph", iswgraph);
    show("lower", iswlower);
    show("print", iswprint);
    show("punct", iswpunct);
    show("space", iswspace);
    show("upper", iswupper);
    show("xdigit", iswxdigit);
    for (c = 0; c < 128; c++) {
        changed += towlower(c) != c;
        changed += towupper(c) != c;
        same &= towctrans(c, lower) == towlower(c) && towctrans(c, upper) == towupper(c);
    }
    printf("%d changed, mappings by name the same: %d\n", changed, same);
    printf("%c%c%c\n", (int)towlower(L'W'), (int)towupper(L'w'), (int)towctrans(L'x', upper));
    printf("no such class: %d, no such mapping: %d\n", wctype("nothing") == 0, wctrans("nothing") == 0);
    printf("WEOF: %d %d\n", iswalpha(WEOF), towlower(WEOF) == WEOF);
    return 0;
}
