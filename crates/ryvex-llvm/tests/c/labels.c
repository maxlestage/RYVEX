/* Labels as values, as interpreters use them: tables of labels, static and
   of a function, tables of differences, code of a small machine translated
   to labels, labels compared and kept in structures. */
#include "common.h"

enum { PUSH, ADD, MUL, SWAP, DUP, JNZ, DROP, HALT };

static long run(const int *code, long input) {
    static const void *const go[] = {&&push, &&add, &&mul, &&swap, &&dup, &&jnz, &&drop, &&halt};
    long stack[16], *sp = stack, t;
    const int *pc = code;
    *sp++ = input;
#define NEXT goto *go[*pc++]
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
swap:
    t = sp[-1];
    sp[-1] = sp[-2];
    sp[-2] = t;
    NEXT;
dup:
    sp[0] = sp[-1];
    sp++;
    NEXT;
jnz:
    t = *--sp;
    if (t)
        pc += *pc;
    else
        pc++;
    NEXT;
drop:
    sp--;
    NEXT;
halt:
    return sp[-1];
#undef NEXT
}

/* The distances from one label, in 32 bits, as a shared library has them. */
static int relative(const unsigned char *text) {
    static const int to[] = {&&other - &&other, &&digit - &&other, &&space - &&other, &&end - &&other};
    int digits = 0, spaces = 0, others = 0, c;
again:
    c = *text++;
    goto *(&&other + to[c == 0 ? 3 : c == ' ' ? 2 : c >= '0' && c <= '9']);
digit:
    digits = digits * 10 + c - '0';
    goto again;
space:
    spaces++;
    goto again;
other:
    others++;
    goto again;
end:
    return digits * 100 + spaces * 10 + others;
}

/* The program is translated to labels once, in a variable of the file. */
static struct step {
    const void *go;
    long value;
} steps[8];
static int ready;

static long threaded(long x, int n) {
    if (!ready) {
        const void *labels[] = {&&twice, &&plus, &&minus, &&done};
        int i;
        for (i = 0; i < 8; i++) {
            steps[i].go = labels[i == 7 ? 3 : i % 3];
            steps[i].value = i * i;
        }
        ready = 1;
    }
    {
        const struct step *s = steps + n;
        goto *s->go;
    twice:
        x *= 2;
        s++;
        goto *s->go;
    plus:
        x += s - steps;
        s++;
        goto *s->go;
    minus:
        x -= 3;
        s++;
        goto *s->go;
    done:
        return x;
    }
}

/* A label kept for later, null when there is none. */
static int kept(int n) {
    void *after = 0, *first = 0;
    int count = 0;
loop:
    if (after)
        goto *after;
    after = n & 1 ? &&odd : &&even;
    first = after;
    count += 100;
    goto loop;
odd:
    count++;
    after = &&even;
    goto loop;
even:
    count += 10;
    if (after == &&even && first == &&odd)
        count += 1000;
    if (first != &&odd)
        count += 2000;
    return count;
}

static int depth(int n) {
    void *back = n > 0 ? &&deeper : &&stop;
    goto *back;
deeper:
    return 1 + depth(n - 1) * 2;
stop:
    return 1;
}

int main(void) {
    /* The factorial: the counter and the product below it. */
    static const int factorial[] = {PUSH, 1, SWAP, DUP, JNZ, 4, DROP, HALT, 0,
                                    /* n! */ DUP, PUSH, -1, ADD, SWAP, HALT};
    static const int square[] = {DUP, MUL, PUSH, 7, ADD, HALT};
    static const int count[] = {PUSH, -1, ADD, DUP, JNZ, -5, PUSH, 42, ADD, HALT};
    int i;
    for (i = 1; i < 6; i++)
        printf("%ld %ld %ld\n", run(factorial, i), run(square, i), run(count, i));
    printf("%d\n", relative((const unsigned char *)"12 abc 34 x"));
    for (i = 0; i < 8; i++)
        printf("%ld ", threaded(10, i));
    printf("\n%d %d %d\n", kept(1), kept(2), depth(9));
    return 0;
}
