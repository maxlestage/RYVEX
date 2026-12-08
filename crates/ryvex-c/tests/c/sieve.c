/* The sieve of Eratosthenes, with bits packed in words. Needs no C library. */
#include "free.h"

#define LIMIT 100000

static unsigned long composite[LIMIT / 64 + 1];

static int is_set(unsigned n) { return (composite[n / 64] >> (n % 64)) & 1; }
static void set(unsigned n) { composite[n / 64] |= 1UL << (n % 64); }

int main(void) {
    int count = 0;
    unsigned long sum = 0;
    unsigned last = 0;
    for (unsigned i = 2; i < LIMIT; i++) {
        if (is_set(i)) continue;
        count++;
        sum += i;
        last = i;
        if (count <= 10) {
            put_long(i);
            put_char(' ');
        }
        for (unsigned long j = (unsigned long)i * i; j < LIMIT; j += i) set((unsigned)j);
    }
    put_char('\n');
    put_str("primes ");
    put_long(count);
    put_str(" sum ");
    put_long((long)sum);
    put_str(" last ");
    put_long(last);
    put_char('\n');
    /* Twin primes below 1000. */
    int twins = 0;
    for (unsigned i = 3; i + 2 < 1000; i += 2)
        if (!is_set(i) && !is_set(i + 2)) twins++;
    put_str("twins ");
    put_long(twins);
    put_char('\n');
    flush();
    return count % 256;
}
