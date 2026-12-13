#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include "text.h"

int text_words(const char *text, char words[][16], int max) {
    int n = 0;
    while (*text && n < max) {
        while (*text && !isalpha((unsigned char)*text))
            text++;
        int len = 0;
        while (isalpha((unsigned char)*text)) {
            if (len < 15)
                words[n][len++] = (char)tolower((unsigned char)*text);
            text++;
        }
        if (len) {
            words[n][len] = 0;
            n++;
        }
    }
    return n;
}

static int alphabetical(const void *a, const void *b) {
    return strcmp(a, b);
}

void text_sort(char words[][16], int n) {
    qsort(words, (size_t)n, 16, alphabetical);
}

unsigned long text_hash(const char *s) {
    unsigned long h = 5381;
    while (*s)
        h = h * 33 ^ (unsigned char)*s++;
    return h;
}
