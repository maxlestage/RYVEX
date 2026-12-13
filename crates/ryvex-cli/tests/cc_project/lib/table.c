#include <stdlib.h>
#include <string.h>
#include "table.h"
#include "text.h"

struct slot {
    char *word;
    int count;
};

struct table {
    struct slot slots[TABLE_SLOTS];
    int size;
};

struct table *table_new(void) {
    return calloc(1, sizeof(struct table));
}

static struct slot *find(const struct table *t, const char *word) {
    unsigned long h = text_hash(word) % TABLE_SLOTS;
    for (int i = 0; i < TABLE_SLOTS; i++) {
        const struct slot *s = &t->slots[(h + (unsigned long)i) % TABLE_SLOTS];
        if (!s->word || strcmp(s->word, word) == 0)
            return (struct slot *)s;
    }
    return NULL;
}

void table_add(struct table *t, const char *word) {
    struct slot *s = find(t, word);
    if (!s)
        return;
    if (!s->word) {
        s->word = malloc(strlen(word) + 1);
        strcpy(s->word, word);
        t->size++;
    }
    s->count++;
}

int table_count(const struct table *t, const char *word) {
    const struct slot *s = find(t, word);
    return s && s->word ? s->count : 0;
}

int table_size(const struct table *t) {
    return t->size;
}

void table_each(const struct table *t, void (*f)(const char *, int, void *), void *data) {
    for (int i = 0; i < TABLE_SLOTS; i++)
        if (t->slots[i].word)
            f(t->slots[i].word, t->slots[i].count, data);
}

void table_free(struct table *t) {
    for (int i = 0; i < TABLE_SLOTS; i++)
        free(t->slots[i].word);
    free(t);
}
