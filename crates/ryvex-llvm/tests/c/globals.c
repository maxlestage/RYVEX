/* Globals with addresses inside: pointer tables, strings, nested aggregates. */
#include "common.h"

struct Entry { const char *name; int value; const int *ref; };
static int numbers[6] = {10, 20, 30, 40, 50, 60};
int counter = 5;
int *where = &numbers[3];
const char *words[] = {"alpha", "beta", "gamma", "delta", 0};
const char greeting[] = "greetings";
const char *const tail = greeting + 4;
struct Entry table[] = {
    {"first", 1, &numbers[0]},
    {"second", 2, &numbers[5]},
    {"third", 3, &counter},
};
struct { int a; struct { char c[3]; long l; } inner[2]; double d; } nested = {1, {{"ab", 2}, {"cd", 3}}, 4.5};
static int add(int a, int b) { return a + b; }
static int sub(int a, int b) { return a - b; }
static int mul(int a, int b) { return a * b; }
int (*const ops[])(int, int) = {add, sub, mul};
struct Op { char sym; int (*fn)(int, int); } named_ops[] = {{'+', add}, {'-', sub}, {'*', mul}};
long long big_init = 0x123456789abcdefLL;
unsigned short shorts[] = {1, 2, 65535};
char *self_ref = (char *)&self_ref;

static int next_id(void) {
    static int id = 100;
    return id++;
}

int main(void) {
    for (const char **w = words; *w; w++)
        printf("%s ", *w);
    printf("\n%s %s %d\n", greeting, tail, *where);
    for (int i = 0; i < 3; i++)
        printf("%s %d %d\n", table[i].name, table[i].value, *table[i].ref);
    counter += 10;
    printf("counter via table %d\n", *table[2].ref);
    printf("nested %d %s %ld %s %ld %.1f\n", nested.a, nested.inner[0].c, nested.inner[0].l, nested.inner[1].c,
           nested.inner[1].l, nested.d);
    int acc = 7;
    for (int i = 0; i < 3; i++)
        acc = ops[i](acc, 3);
    for (int i = 0; i < 3; i++)
        printf("%c%d ", named_ops[i].sym, named_ops[i].fn(12, 4));
    printf("\nacc %d big %llx shorts %d\n", acc, big_init, shorts[0] + shorts[1] + shorts[2]);
    printf("ids %d %d %d self %d\n", next_id(), next_id(), next_id(), self_ref == (char *)&self_ref);
    where[1] = 99;
    printf("numbers[4] %d\n", numbers[4]);
    return acc + numbers[4];
}
