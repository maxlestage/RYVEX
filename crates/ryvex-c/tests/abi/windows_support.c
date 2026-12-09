/* The program around the two sides of abi.c, for Windows. */
#include <stdio.h>

void a_run(long long);
void b_run(long long);

static int count;

void check(unsigned long long value) { printf("%d: %I64u\n", ++count, value); }

int main(void) {
    a_run(1);
    b_run(1);
    a_run(-3);
    b_run(-3);
    return count % 100 + 1;
}
