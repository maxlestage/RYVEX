/* __builtin_object_size and __builtin_dynamic_object_size of four types
   on pointers into arrays, members, unions, strings, variables of the
   module, memory of malloc, through parameters: what clang gives, at the
   same level (the front-end computes most of them, the optimized module
   the others). */
#include <stdio.h>
#include <stdlib.h>

struct S {
    char a[3];
    int b;
    char c[10];
};
struct T {
    char x[4];
    char y[4];
    int z;
};
union U {
    char a[4];
    int b[4];
};
struct N {
    int n;
    struct T t;
    char tail[2];
};
/* A flexible member with elements, which its object holds; old-style
   members at the end, over an array of characters. */
struct F {
    int n;
    char f[];
};
struct O {
    int n;
    char f[1];
};
static struct F flexible = {1, "01234"}, bytes = {1, {1, 2, 3, 4, 5, 6, 7, 8, 9}}, none = {1};
static struct S gs;
struct T gt;
extern char ext[];
char ext[7];

#define B(e)                                                                                                   \
    printf("%-16s %3ld %3ld %3ld %3ld | %3ld %3ld %3ld %3ld\n", #e, (long)__builtin_object_size(e, 0),          \
           (long)__builtin_object_size(e, 1), (long)__builtin_object_size(e, 2),                               \
           (long)__builtin_object_size(e, 3), (long)__builtin_dynamic_object_size(e, 0),                      \
           (long)__builtin_dynamic_object_size(e, 1), (long)__builtin_dynamic_object_size(e, 2),              \
           (long)__builtin_dynamic_object_size(e, 3))

__attribute__((noinline)) static void param(struct T *p, struct S *ps, char *q, int i) {
    B(p->x);
    B(p->y);
    B(&p->z);
    B(&p->x[1]);
    B(p);
    B(ps->c);
    B(ps->a);
    B(&ps->c[2]);
    B(q);
    B(q + 1);
    B(&p->y[i]);
}

int main(int argc, char **argv) {
    char buf[10];
    struct S s;
    struct T t;
    union U u;
    char m[3][5];
    struct N n;
    int k = argc;
    char *pc = buf + 2;
    B(buf);
    B(buf + 3);
    B(&buf[9]);
    B(&buf[10]);
    B(&buf[12]);
    B(s.a);
    B(&s.b);
    B(s.c);
    B(&s);
    B(s.c + 2);
    B((char *)&s + 1);
    B(&s.a[1]);
    B(t.x);
    B(&t.x[1]);
    B((char *)&t);
    B(t.y + 1);
    B("hello");
    B(gs.a);
    B(&gs);
    B(gs.c);
    B(gt.y);
    B(ext);
    B(u.a);
    B(u.b);
    B(&u.b[1]);
    B(m[1]);
    B(&m[1][2]);
    B(m);
    B(&m[2]);
    B(&n.t);
    B(n.t.x);
    B(n.tail);
    B(&n.t.z);
    B(&buf[k]);
    B(buf + k);
    B(pc);
    B(argv[0]);
    param(&t, &s, buf, k);
    char *h = malloc(12);
    B(flexible.f);
    B(&flexible.f);
    B(&flexible.f[2]);
    B(&flexible);
    B(bytes.f);
    B(none.f);
    B(((struct F *)&n)->f);
    B(((struct O *)&n)->f);
    B(h);
    B(h + 4);
    free(h);
    return 0;
}
