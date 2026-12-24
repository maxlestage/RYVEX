/* __builtin_prefetch: the arguments are evaluated, once each, the addresses
   need not be of an object, and what is around keeps its values. Needs no
   C library. */
#include "free.h"

static void show(const char *label, long v) {
    put_str(label);
    put_char(' ');
    put_long(v);
    put_char('\n');
}

struct node {
    struct node *next;
    long value;
};

static struct node nodes[200];
static long table[1024];
static int calls;

static const long *place(long i) {
    calls++;
    return &table[i];
}

static long walk(const struct node *n) {
    long sum = 0;
    for (; n; n = n->next) {
        __builtin_prefetch(n->next);
        sum = (sum * 3 + n->value) & 0xfffff;
    }
    return sum;
}

static long lookup(const long *keys, long n) {
    long sum = 0;
    for (long i = 0; i < n; i++) {
        __builtin_prefetch(&table[(keys[i] * 7) & 1023], 0, 1);
        __builtin_prefetch(&table[(keys[i] * 5) & 1023], 0, 2);
        sum += table[(keys[i] * 7) & 1023] ^ i;
    }
    return sum;
}

static long fill(long n) {
    long sum = 0;
    for (long i = 0; i < n; i++) {
        __builtin_prefetch(&table[i + 16], 1);
        __builtin_prefetch((char *)table + 512 * i, 1, 0);
        table[i] = i * i - 7;
        sum += table[i / 2];
    }
    return sum;
}

int main(void) {
    show("fill", fill(1024));
    for (int i = 0; i < 200; i++) {
        nodes[i].value = i ^ 5;
        nodes[i].next = i < 199 ? &nodes[(i * 7 + 1) % 200 > i ? (i * 7 + 1) % 200 : i + 1] : 0;
    }
    show("walk", walk(nodes));
    show("lookup", lookup(table, 1000));
    const char *p = "text";
    __builtin_prefetch(p++);
    __builtin_prefetch(p++, 0, 3);
    __builtin_prefetch(place(3), 1, 2);
    __builtin_prefetch(0);
    __builtin_prefetch((void *)16, 0, 0);
    long kept = 5;
    long *q = &kept;
    __builtin_prefetch(q, 1);
    *q += 3;
    __builtin_prefetch(&kept);
    show("after", (p[0] == 'x') * 100 + calls * 10 + kept);
    flush();
    return 0;
}
