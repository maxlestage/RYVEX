/* <locale.h>: the locale of C, which every program starts in. */
#include <limits.h>
#include <locale.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    struct lconv *c;
    const int categories[] = {LC_ALL, LC_COLLATE, LC_CTYPE, LC_MONETARY, LC_NUMERIC, LC_TIME};
    int i, k, apart = 1;
    printf("at the start: %s\n", setlocale(LC_ALL, NULL));
    printf("set to C: %s\n", setlocale(LC_ALL, "C"));
    printf("numbers: %s\n", setlocale(LC_NUMERIC, NULL));
    printf("no such locale: %d\n", setlocale(LC_ALL, "no such locale") == NULL);
    for (i = 0; i < 6; i++) {
        for (k = i + 1; k < 6; k++) apart &= categories[i] != categories[k];
    }
    printf("categories apart: %d\n", apart);
    c = localeconv();
    printf("point [%s], thousands [%s], grouping [%s]\n", c->decimal_point, c->thousands_sep, c->grouping);
    printf("money: [%s] [%s] [%s] [%s] [%s] [%s] [%s]\n", c->int_curr_symbol, c->currency_symbol, c->mon_decimal_point,
           c->mon_thousands_sep, c->mon_grouping, c->positive_sign, c->negative_sign);
    printf("unknown: %d %d %d %d %d %d %d %d\n", c->int_frac_digits == CHAR_MAX, c->frac_digits == CHAR_MAX,
           c->p_cs_precedes == CHAR_MAX, c->p_sep_by_space == CHAR_MAX, c->n_cs_precedes == CHAR_MAX,
           c->n_sep_by_space == CHAR_MAX, c->p_sign_posn == CHAR_MAX, c->n_sign_posn == CHAR_MAX);
    printf("%.2f\n", 1234.5);
    return 0;
}
