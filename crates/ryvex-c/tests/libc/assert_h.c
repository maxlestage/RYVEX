/* <assert.h>: assertions that hold, NDEBUG, static_assert. The assertion
   that fails is in the tests of each system: what it prints is not the
   same everywhere. */
#include <assert.h>
#include <stdio.h>

static_assert(sizeof(int) == 4, "int has 32 bits");

static int calls;

static int counted(int v) {
    calls++;
    return v;
}

int main(void) {
    assert(counted(1));
    assert(counted(2) == 2 && "a text in the expression");
    printf("with assertions: %d calls\n", calls);
#define NDEBUG
#include <assert.h>
    assert(counted(0));
    printf("without: %d calls\n", calls);
#undef NDEBUG
#include <assert.h>
    assert(counted(3));
    printf("with again: %d calls\n", calls);
    return 0;
}
