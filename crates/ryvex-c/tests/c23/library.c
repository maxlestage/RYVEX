/* C23 with the C library: <stdckdint.h>, nullptr_t and unreachable of
   <stddef.h>, the macros of <limits.h> and <stdint.h> for C23, assert,
   thread_local, and the functions of <string.h> and
   <stdlib.h> as the C library declares them in C23. */
#include <assert.h>
#include <limits.h>
#include <stdbool.h>
#include <stdckdint.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

thread_local int per_thread = 5;

static int classify(int v) {
    if (v == 1)
        return 10;
    if (v == 2)
        return 20;
    unreachable();
}

int main(void) {
    int r;
    bool o1 = ckd_add(&r, INT_MAX, 1);
    printf("ckd_add %d %d\n", o1, r);
    bool o2 = ckd_sub(&r, 10, 3);
    printf("ckd_sub %d %d\n", o2, r);
    long long ll;
    bool o3 = ckd_mul(&ll, 1 << 20, 1 << 20);
    printf("ckd_mul %d %lld\n", o3, ll);
    unsigned char uc;
    bool o4 = ckd_add(&uc, 200, 100);
    printf("ckd_add narrow %d %u\n", o4, uc);
    unsigned u;
    bool o5 = ckd_sub(&u, 0, 1);
    printf("ckd_sub unsigned %d %u\n", o5, u);

    nullptr_t np = nullptr;
    char *s = np;
    printf("nullptr %d %zu\n", s == NULL, sizeof np);
    printf("unreachable %d\n", classify(1) + classify(2));
    printf("widths %d %d %d\n", BOOL_WIDTH, BOOL_MAX, INT_WIDTH);
    printf("stdint %d %d\n", INT32_WIDTH, UINT8_WIDTH);
    assert(per_thread == 5);
    printf("thread_local %d\n", ++per_thread);

    const char *text = "hello, world";
    const char *comma = strchr(text, ',');
    printf("strchr %td\n", comma - text);
    char buf[16];
    snprintf(buf, sizeof buf, "%s", "abc");
    printf("snprintf %s %zu\n", buf, strlen(buf));
    printf("strtol %ld\n", strtol("0x1f", nullptr, 16));
    return 0;
}
