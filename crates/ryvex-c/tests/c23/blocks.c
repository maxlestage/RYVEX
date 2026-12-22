/* Attributes of C23 before a block, as before any statement, and
   __VA_OPT__ with nothing between its parentheses, which is the empty
   sequence whether the macro has arguments or not; `#__VA_OPT__(...)`,
   the string of what it holds with the arguments in place. */
#include "../c/free.h"

#define PASTE(...) x ## __VA_OPT__() ## y
#define LEFT(...) __VA_OPT__() ## y
#define RIGHT(...) x ## __VA_OPT__()
#define COUNT(first, ...) (first __VA_OPT__(+ 100))

#define TEXT(x, ...) #__VA_OPT__(x ## x __VA_ARGS__ : #x)
#define VALUE 12

static int steps(int n) {
    int s = 0;
    if (n > 2) [[likely]] {
        s += 10;
    } else [[unlikely]] {
        s += 20;
    }
    [[]] {
        s++;
    }
    for (int i = 0; i < n; i++) [[]] [[]] {
        s += i;
    }
    return s;
}

int main(void) {
    int xy = 7, y = 30, x = 500;
    put_long(steps(1));
    put_char(' ');
    put_long(steps(5));
    put_char(' ');
    put_long(PASTE(1) + PASTE());
    put_char(' ');
    put_long(LEFT(1) + RIGHT(2, 3));
    put_char(' ');
    put_long(COUNT(1) + COUNT(2, 3));
    put_char('\n');
    put_str("[" TEXT(a) "][" TEXT(a,) "][" TEXT(a, b, VALUE) "][" TEXT(, "q\\n"  z) "]\n");
    flush();
    return 0;
}
