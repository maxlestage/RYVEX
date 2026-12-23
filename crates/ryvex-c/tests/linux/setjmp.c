/* What a function reads after the second return of setjmp, while the way of
 * the first return needed every register for something else: a volatile
 * variable, by its address, and one that did not change. */
#include <setjmp.h>
#include <stdio.h>

static jmp_buf back;

__attribute__((noinline)) int thrower(int x) {
    if (x == 40)
        longjmp(back, 7);
    return x;
}

__attribute__((noinline)) int changed(int n) {
    volatile int saved = n;
    int how = setjmp(back);
    if (how == 0) {
        int a = n, b = a + 1, c = b + 1, d = c + 1, e = d + 1, h = e + 1, i = h + 1, j = i + 1, k = j + 1, l = k + 1,
            m = l + 1, o = m + 1;
        saved = n + 100;
        a += thrower(b), b += thrower(c), c += thrower(d), d += thrower(e), e += thrower(h);
        return a + b + c + d + e + h + i + j + k + l + m + o + thrower(n);
    }
    return -saved - 1000 * how;
}

__attribute__((noinline)) int nested(int n) {
    volatile int saved = n;
    if (setjmp(back) == 0)
        return thrower(1) +
               (thrower(2) +
                (thrower(3) +
                 (thrower(4) +
                  (thrower(5) +
                   (thrower(6) +
                    (thrower(7) +
                     (thrower(8) + (thrower(9) + (thrower(10) + (thrower(11) + (thrower(12) + thrower(n))))))))))));
    return saved;
}

int main(void) {
    int bad = changed(3) != 135 || changed(40) != -7140 || nested(3) != 81 || nested(40) != 40;
    fputs(bad ? "wrong\n" : "right\n", stdout);
    return bad;
}
