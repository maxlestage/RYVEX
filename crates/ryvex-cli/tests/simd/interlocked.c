/* The functions of the compiler of Windows that a program declares itself,
   as the headers of the system and many libraries do: with no header, and
   (`-DHEADER`) after `<intrin.h>`. It checks itself. */
#ifdef HEADER
#include <intrin.h>
#endif
typedef __int64 I64;
int printf(const char *, ...);
long _InterlockedIncrement(long volatile *);
long __cdecl _InterlockedCompareExchange(long volatile *_Destination, long _Exchange, long _Comparand);
short _InterlockedIncrement16(short volatile *p);
char _InterlockedOr8(char volatile *, char);
unsigned char _InterlockedCompareExchange128(I64 volatile *, I64, I64, I64 *);
void *_InterlockedExchangePointer(void *volatile *, void *);
unsigned char _BitScanForward64(unsigned long *, unsigned __int64);
void __cpuid(int [4], int);
unsigned char _interlockedbittestandset64(I64 volatile *, I64);
void *_ReturnAddress(void);
#pragma intrinsic(_InterlockedIncrement, _InterlockedCompareExchange, _BitScanForward64)
#pragma intrinsic(_ReturnAddress)
/* One the program has for itself. */
static long _InterlockedXor(long volatile *p, long v) { return *p = v; }
long (*by)(long volatile *) = _InterlockedIncrement;
static int bad;
#define CHECK(x) ((x) ? 0 : (bad++, printf("line %d: %s\n", __LINE__, #x)))
__attribute__((noinline)) void *r(void) { return _ReturnAddress(); }
int main(void) {
    long n = 1;
    short s = 0x7fff;
    char c = 1;
    void *p = 0;
    unsigned long i;
    int regs[4] = {0};
    CHECK(_InterlockedIncrement(&n) == 2 && by(&n) == 3 && _InterlockedCompareExchange(&n, 7, 3) == 3 && n == 7);
    CHECK(_InterlockedCompareExchange(&n, 1, 3) == 7 && n == 7);
    CHECK(_InterlockedIncrement16(&s) == -32768 && _InterlockedOr8(&c, 0x80) == 1 && c == (char)0x81);
    CHECK(_InterlockedExchangePointer(&p, &n) == 0 && p == &n);
    CHECK(_BitScanForward64(&i, 1ull << 40) && i == 40);
    __cpuid(regs, 0);
    CHECK(regs[0] > 0);
    _Alignas(16) I64 pair[2] = {1, 2}, old[2] = {1, 3}, bits[2] = {0};
    CHECK(!_InterlockedCompareExchange128(pair, 9, 8, old) && old[0] == 1 && old[1] == 2 && pair[0] == 1 && pair[1] == 2);
    CHECK(_InterlockedCompareExchange128(pair, 9, 8, old) && old[0] == 1 && old[1] == 2 && pair[0] == 8 && pair[1] == 9);
    CHECK(!_interlockedbittestandset64(bits, 65) && bits[1] == 2 && _interlockedbittestandset64(bits, 65));
    CHECK(_InterlockedXor(&n, 7) == 7 && n == 7);
    CHECK(r() > (void *)main);
    printf("%d bad\n", bad);
    return 0;
}
