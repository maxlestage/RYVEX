/* Labels as values, the extension of GCC: `&&label`, `goto *e`, tables of
   labels and of the differences of two labels, labels of a block, functions
   with labels that are inlined. Needs no C library. */
#include "free.h"

#define NOINLINE __attribute__((noinline))

static void show(const char *name, long v) {
    put_str(name);
    put_str(": ");
    put_long(v);
    put_char('\n');
}

/* An interpreter whose instructions each go to the next one, through a
   static table of labels. */
enum { PUSH, ADD, MUL, DUP, SWAP, DEC, JUMP_IF, POP, HALT };

NOINLINE static long run(const int *pc) {
    static const void *const table[] = {
        [PUSH] = &&push, [ADD] = &&add, [MUL] = &&mul, [DUP] = &&dup, [SWAP] = &&swap,
        [DEC] = &&dec, [JUMP_IF] = &&jump_if, [POP] = &&pop, [HALT] = &&halt,
    };
    const int *start = pc;
    long stack[16], *sp = stack, t;
#define NEXT goto *table[*pc++]
    NEXT;
push:
    *sp++ = *pc++;
    NEXT;
add:
    sp--;
    sp[-1] += sp[0];
    NEXT;
mul:
    sp--;
    sp[-1] *= sp[0];
    NEXT;
dup:
    sp[0] = sp[-1];
    sp++;
    NEXT;
swap:
    t = sp[-1];
    sp[-1] = sp[-2];
    sp[-2] = t;
    NEXT;
dec:
    sp[-1]--;
    NEXT;
jump_if:
    pc = sp[-1] ? start + *pc : pc + 1;
    NEXT;
pop:
    sp--;
    NEXT;
halt:
    return sp[-1];
}

/* The same with a table of offsets, smaller than addresses. */
NOINLINE static int offsets(const char *s) {
    static const int all[] = {&&letter - &&digit, &&digit - &&digit, &&other - &&digit, &&end - &&digit};
    static const short small[] = {&&other - &&letter, &&letter - &&letter};
    int n = 0, c;
again:
    c = *s++;
    goto *(&&digit + all[c == 0 ? 3 : c >= '0' && c <= '9' ? 1 : c >= 'a' && c <= 'z' ? 0 : 2]);
letter:
    n += 1;
    goto again;
digit:
    n += 100;
    goto again;
other:
    n += 10000;
    goto again;
end:
    if (n < 1000000) {
        n += 1000000;
        s = "a-";
        goto *(void *)((char *)&&letter + small[n % 2]);
    }
    return n;
}

/* The number of a label as a pointer: compared, tested, kept in an object,
   given to a function and back. */
struct state {
    void *next;
    int value;
};

NOINLINE static void *same(void *p) { return p; }

/* A function that goes on where it stopped. */
NOINLINE static int resume(struct state *s) {
    if (s->next) goto *s->next;
    s->value = 1;
    s->next = &&second;
    return s->value;
second:
    s->value *= 10;
    s->next = same(&&third);
    return s->value;
third:
    if (s->next == &&second) return -1;
    s->value += 7;
    s->next = 0;
    return s->value;
}

/* Labels of a block, in a macro used twice: each use has its own. (GCC and
   clang want no other in the function, as they may jump to all of them.) */
#define CHOOSE(which, a, b)                                                                                            \
    ({                                                                                                                 \
        __label__ first, second, done;                                                                                 \
        static void *const to[2] = {&&first, &&second};                                                                \
        int result;                                                                                                    \
        goto *to[which];                                                                                               \
    first:                                                                                                             \
        result = (a);                                                                                                  \
        goto done;                                                                                                     \
    second:                                                                                                            \
        result = (b);                                                                                                  \
    done:                                                                                                              \
        result;                                                                                                        \
    })

#ifdef __RYVEX__
NOINLINE static int choose(int a, int b) { return CHOOSE(a, 1, 2) * 100 + CHOOSE(b, 3, 4) + 10000 * a; }
#else
NOINLINE static int left(int a) { return CHOOSE(a, 1, 2); }
NOINLINE static int right(int b) { return CHOOSE(b, 3, 4); }
NOINLINE static int choose(int a, int b) { return left(a) * 100 + right(b) + 10000 * a; }
#endif

/* Inlined twice in one function by RYVEX, whose labels are numbers, and
   called otherwise. */
#ifdef __RYVEX__
__attribute__((always_inline))
#endif
static inline int pick(int k, int x) {
    void *const to[] = {&&twice, &&square, &&none};
    goto *to[k];
twice:
    return 2 * x;
square:
    return x * x;
none:
    return x;
}

NOINLINE static int inlined(int a, int b) { return pick(a, 7) * 1000 + pick(b, 9); }

static void *volatile seen;

/* Labels whose address is only read. */
#define HERE ({ __label__ here; here: (long)&&here; })

NOINLINE static int here(void) {
    long a = HERE, b = HERE;
    seen = 0;
    return (a != 0) + 2 * (b != 0);
}

NOINLINE static int marks(void) {
    void *p = &&after;
    goto *p;
after:
    return (p != 0) + 2 * (&&after == p);
}

/* Several blocks, a computed goto back, and values that live across. */
NOINLINE static int across(int n) {
    int a = 1, b = 0, i = 0;
    void *next = &&fib;
loop:
    if (i++ == n) next = &&done;
    goto *next;
fib: {
    int t = a + b;
    b = a;
    a = t;
}
    if (a > 0) goto loop;
done:
    return a;
}

/* A local without a value where it is declared: it keeps what is written
   in it through the jumps inside its block, a jump into the block past its
   declaration too. */
NOINLINE static long kept(int n) {
    static void *const to[] = {&&first, &&more, &&end};
    long total = 0;
    if (n > 3) goto inside;
    {
        int x;
        goto *to[0];
    inside:
        x = 100;
        goto more;
    first:
        x = n;
    more:
        x += 2;
        total += x;
        goto *to[total < 1000 ? 1 : 2];
    end:
        total += x;
    }
    return total;
}

int main(void) {
    static const int sum[] = {PUSH, 1, PUSH, 10, DUP, PUSH, 5, ADD, SWAP, POP, DUP, ADD, HALT};
    static const int power[] = {PUSH, 1, PUSH, 20, /* 4: */ SWAP, PUSH, 3, MUL, SWAP, DEC, JUMP_IF, 4, POP, HALT};
    show("sum", run(sum));
    show("power", run(power));
    show("offsets", offsets("ab12-c"));
    struct state s = {0, 0};
    for (int i = 0; i < 4; i++) show("resume", resume(&s));
    show("choose", choose(0, 1));
    show("choose", choose(1, 0));
    show("inlined", inlined(0, 1));
    show("inlined", inlined(1, 2));
    show("pick", pick(1, 12));
    show("here", here());
    show("marks", marks());
    show("across", across(30));
    show("kept", kept(3));
    show("kept", kept(4));
    flush();
    return 0;
}
