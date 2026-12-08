/* Globals and statics: initializers with addresses (relocations), static
   locals, tentative definitions, const tables. */
#include <stdio.h>

struct node { int value; struct node *next; };

struct node n3 = { 3, 0 };
struct node n2 = { 2, &n3 };
struct node n1 = { 1, &n2 };
struct node *head = &n1;

int counter;
int counter;
int table[] = { 10, 20, 30, 40 };
int *third = &table[2];
int *past = table + 4;
const char *greeting = "hi there";
const char *words[] = { "alpha", "beta", "gamma" };
char letters[] = { 'x', 'y', 'z', 0 };
char *letter_ptr = letters + 1;
long sizes[] = { sizeof(int), sizeof(long), sizeof(struct node) };
double ratios[] = { 0.5, 1.0 / 3, 2e-3 };
float fv = 1.25f;
unsigned char bytes[4] = { 255, 128 };
static int hidden = 7;
int (*fns[2])(int);
struct { const char *name; int (*fn)(int); } ops[2];

static int twice(int x) { return 2 * x; }
static int thrice(int x) { return 3 * x; }

int (*const chosen)(int) = twice;
struct { const char *label; int (*fn)(int); } named[] = { { "twice", twice }, { "thrice", thrice } };

static int next_id(void) {
    static int id = 100;
    return id++;
}

static int calls(void) {
    static int n;
    static const char *last = "none";
    printf("last %s\n", last);
    last = "some";
    return ++n;
}

int main(void) {
    int s = 0;
    for (struct node *p = head; p; p = p->next) s += p->value;
    printf("list %d\n", s);
    printf("third %d past %d\n", *third, past[-1]);
    printf("%s %s %s\n", greeting, words[2], letter_ptr);
    printf("sizes %ld %ld %ld\n", sizes[0], sizes[1], sizes[2]);
    printf("ratios %.4f %.4f %.4f %.2f\n", ratios[0], ratios[1], ratios[2], fv);
    printf("bytes %u %u %u\n", bytes[0], bytes[1], bytes[3]);
    int id1 = next_id();
    int id2 = next_id();
    printf("ids %d %d %d\n", id1, id2, next_id() + 0 * hidden);
    calls();
    printf("calls %d\n", calls());
    fns[0] = twice;
    fns[1] = thrice;
    printf("fns %d %d %d\n", fns[0](5), fns[1](5), chosen(21));
    for (int i = 0; i < 2; i++) printf("%s %d\n", named[i].label, named[i].fn(i + 1));
    counter += 5;
    printf("counter %d hidden %d\n", counter, hidden);
    ops[1].name = "set";
    printf("ops %s %d\n", ops[1].name, ops[0].fn == 0);
    return s + counter;
}
