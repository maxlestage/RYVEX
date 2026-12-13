/* Old-style (K&R) definitions, as autoconf's C89 check and old code have
   them: parameters declared after the declarator, in another order, of
   types that arguments are promoted from (char, short, float), arrays and
   functions as pointers; calls through a declaration without prototype.
   (A parameter not declared at all is an int in C89; clang refuses it.) */
#include <stdio.h>

static double half(x, c)
    float x;
    char c;
{
    return x / 2 + c;
}

static long mix(s, u, b, n)
    unsigned char u;
    short s;
    int n;
    signed char b;
{
    return s * 1000L + u * 10 + b + n;
}

static int first(v, len, f)
    int v[];
    unsigned len;
    int f();
{
    return len ? f(v[0]) + v[len - 1] : -1;
}

static int twice(n)
    int n;
{
    return 2 * n;
}

static char *pick(p, i)
    char **p;
    int i;
{
    return p[i];
}

static float scale(f, by)
    float f;
    double by;
{
    return f * by;
}

int old_sum();

int old_sum(a, b)
    long a, b;
{
    return (int)(a - b);
}

int main(void)
{
    int nums[3] = {4, 5, 6};
    char *names[] = {"zero", "one"};
    printf("%g\n", half(5.0f, 2));
    printf("%g\n", half(3.0, 'a'));
    printf("%ld\n", mix(-7, 255, -3, 9));
    printf("%ld\n", mix(70000, 300, 200, 1));
    printf("%d\n", first(nums, 3, twice));
    printf("%d\n", first(nums, 0, twice));
    printf("%s\n", pick(names, 1));
    printf("%g\n", scale(1.5f, 0.5));
    printf("%d\n", old_sum(50L, 8L));
    return 0;
}
