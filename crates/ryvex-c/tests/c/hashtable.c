/* A hash table with chaining and resizing, keyed by strings: word counts. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct entry {
    char *key;
    int count;
    struct entry *next;
};

struct table {
    struct entry **buckets;
    size_t nbuckets, size;
};

static unsigned long hash(const char *s) {
    unsigned long h = 5381;
    while (*s) h = h * 33 ^ (unsigned char)*s++;
    return h;
}

static void grow(struct table *t) {
    size_t n = t->nbuckets * 2;
    struct entry **b = calloc(n, sizeof *b);
    for (size_t i = 0; i < t->nbuckets; i++) {
        struct entry *e = t->buckets[i];
        while (e) {
            struct entry *next = e->next;
            size_t k = hash(e->key) % n;
            e->next = b[k];
            b[k] = e;
            e = next;
        }
    }
    free(t->buckets);
    t->buckets = b;
    t->nbuckets = n;
}

static struct entry *lookup(struct table *t, const char *key, int create) {
    size_t k = hash(key) % t->nbuckets;
    for (struct entry *e = t->buckets[k]; e; e = e->next)
        if (strcmp(e->key, key) == 0) return e;
    if (!create) return NULL;
    if (t->size + 1 > t->nbuckets * 3 / 4) {
        grow(t);
        k = hash(key) % t->nbuckets;
    }
    struct entry *e = malloc(sizeof *e);
    e->key = strdup(key);
    e->count = 0;
    e->next = t->buckets[k];
    t->buckets[k] = e;
    t->size++;
    return e;
}

static int by_count(const void *a, const void *b) {
    const struct entry *x = *(struct entry *const *)a, *y = *(struct entry *const *)b;
    if (x->count != y->count) return y->count - x->count;
    return strcmp(x->key, y->key);
}

static const char text[] =
    "it was the best of times it was the worst of times it was the age of wisdom "
    "it was the age of foolishness it was the epoch of belief it was the epoch of "
    "incredulity it was the season of light it was the season of darkness it was "
    "the spring of hope it was the winter of despair";

int main(void) {
    struct table t = { calloc(4, sizeof(struct entry *)), 4, 0 };
    char word[32];
    const char *p = text;
    int words = 0;
    while (*p) {
        while (*p == ' ') p++;
        int n = 0;
        while (*p && *p != ' ' && n < 31) word[n++] = *p++;
        word[n] = 0;
        if (n) {
            lookup(&t, word, 1)->count++;
            words++;
        }
    }
    struct entry **all = malloc(t.size * sizeof *all);
    size_t k = 0;
    for (size_t i = 0; i < t.nbuckets; i++)
        for (struct entry *e = t.buckets[i]; e; e = e->next) all[k++] = e;
    qsort(all, k, sizeof *all, by_count);
    printf("words %d distinct %zu buckets %zu\n", words, t.size, t.nbuckets);
    for (size_t i = 0; i < 6; i++) printf("%s %d\n", all[i]->key, all[i]->count);
    printf("missing %p\n", (void *)lookup(&t, "zebra", 0));
    for (size_t i = 0; i < k; i++) {
        free(all[i]->key);
        free(all[i]);
    }
    free(all);
    free(t.buckets);
    return (int)t.size;
}
