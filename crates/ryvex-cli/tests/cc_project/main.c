#include <stdio.h>
#include <string.h>
#include "shapes.h"
#include "table.h"
#include "text.h"

static const char *poem =
    "The quick brown fox jumps over the lazy dog; the dog sleeps, "
    "and the fox runs over the hills. Quick, quick, said the bird.";

static void show(const char *word, int count, void *data) {
    int *total = data;
    *total += count;
    if (count > 1)
        printf("  %-6s %d\n", word, count);
}

int main(void) {
    printf("%s from demo %d (C %ld)\n", GREETING, DEMO_VERSION, (long)__STDC_VERSION__);

    struct shape list[] = {
        { CIRCLE, 1.5, 0, 0 },
        { RECTANGLE, 2, 3.25, 0 },
        { TRIANGLE, 3, 4, 5 },
        { CIRCLE, 0.5, 0, 0 },
        { RECTANGLE, 10, 0.1, 0 },
    };
    int n = (int)(sizeof list / sizeof list[0]);
    shapes_sort(list, n);
    for (int i = 0; i < n; i++)
        printf("%-9s area %8.4f perimeter %8.4f\n", shape_name(list[i].kind), shape_area(&list[i]),
               shape_perimeter(&list[i]));
    printf("areas measured: %d\n", shapes_measured > 0);

    char words[64][16];
    int count = text_words(poem, words, 64);
    struct table *t = table_new();
    for (int i = 0; i < count; i++)
        table_add(t, words[i]);
    text_sort(words, count);
    printf("%d words, %d different, first %s, last %s\n", count, table_size(t), words[0], words[count - 1]);
    int total = 0;
    table_each(t, show, &total);
    printf("total %d, 'the' %d, 'cat' %d, hash %lu\n", total, table_count(t, "the"), table_count(t, "cat"),
           text_hash("ryvex") % 100000);
    table_free(t);
    return 0;
}
