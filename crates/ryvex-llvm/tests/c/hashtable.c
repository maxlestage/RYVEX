/* A hash table of strings with chaining, on the heap. */
#include "common.h"

struct Item { char *key; int value; struct Item *next; };
struct Table { struct Item **buckets; unsigned size, count; };

static unsigned hash(const char *s) {
    unsigned h = 2166136261u;
    while (*s)
        h = (h ^ (unsigned char)*s++) * 16777619u;
    return h;
}

static struct Table *create(unsigned size) {
    struct Table *t = malloc(sizeof *t);
    t->buckets = calloc(size, sizeof *t->buckets);
    t->size = size;
    t->count = 0;
    return t;
}

static struct Item **find(struct Table *t, const char *key) {
    struct Item **p = &t->buckets[hash(key) % t->size];
    while (*p && strcmp((*p)->key, key) != 0)
        p = &(*p)->next;
    return p;
}

static void put(struct Table *t, const char *key, int value) {
    struct Item **p = find(t, key);
    if (*p) {
        (*p)->value = value;
        return;
    }
    struct Item *it = malloc(sizeof *it);
    it->key = malloc(strlen(key) + 1);
    strcpy(it->key, key);
    it->value = value;
    it->next = 0;
    *p = it;
    t->count++;
}

static int get(struct Table *t, const char *key, int dflt) {
    struct Item *it = *find(t, key);
    return it ? it->value : dflt;
}

static int del(struct Table *t, const char *key) {
    struct Item **p = find(t, key);
    if (!*p)
        return 0;
    struct Item *it = *p;
    *p = it->next;
    free(it->key);
    free(it);
    t->count--;
    return 1;
}

static void destroy(struct Table *t) {
    for (unsigned i = 0; i < t->size; i++)
        while (t->buckets[i])
            del(t, t->buckets[i]->key);
    free(t->buckets);
    free(t);
}

int main(void) {
    struct Table *t = create(31);
    char key[32];
    for (int i = 0; i < 300; i++) {
        sprintf(key, "key%d", i * 7);
        put(t, key, i);
    }
    put(t, "key0", -1);
    int removed = 0;
    for (int i = 0; i < 300; i += 3) {
        sprintf(key, "key%d", i * 7);
        removed += del(t, key);
    }
    long sum = 0;
    for (int i = 0; i < 300; i++) {
        sprintf(key, "key%d", i * 7);
        sum += get(t, key, 1000);
    }
    unsigned longest = 0;
    for (unsigned i = 0; i < t->size; i++) {
        unsigned n = 0;
        for (struct Item *it = t->buckets[i]; it; it = it->next)
            n++;
        if (n > longest)
            longest = n;
    }
    printf("count %u removed %d sum %ld longest %u get %d\n", t->count, removed, sum, longest, get(t, "key7", 0));
    destroy(t);
    return (int)(sum % 256);
}
