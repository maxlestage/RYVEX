/* What a file says of its names: hidden ones between two pragmas, what is
 * kept for the linker alone, what goes with the function it is in. Linked
 * with -DOTHER. */
#ifdef OTHER
int hidden = 5, hidden_array[4] = { 1, 2, 3, 4 }, seen = 7;
int hidden_function(void) { return 9; }
#else
#include <stdio.h>
#pragma GCC visibility push(hidden)
extern int hidden, hidden_array[];
int hidden_function(void);
int own = 3;
#pragma GCC visibility push(default)
extern int seen;
#pragma GCC visibility pop
#pragma GCC visibility pop

/* Without their addresses in the table that the linker fills. */
__attribute__((noinline)) int *where(int i) { return i ? &hidden : 0; }
__attribute__((noinline)) int *in_array(long i) { return &hidden_array[i]; }
int *const kept[] = { &hidden, &own };

/* A table of every place a macro is in: that of a function nothing calls
 * goes with it. */
#define SAY(name) static const char *const at_##name __attribute__((used, section("places"))) = #name
extern const char *const __start_places[], *const __stop_places[];
static inline void never_called(void) { SAY(never); }
static void not_even_inline(void) { SAY(not_even); }
static inline __attribute__((pure)) int without_effect(void) { SAY(pure); return 1; }
static inline int called(int x) { SAY(called); return x + 1; }
SAY(file);

/* Zeros alone take no place in the file. */
int zeros[50000];
static struct { long a, b[3000]; } more_zeros = { 0 };
static __thread int of_a_thread[2000];

int main(void) {
  int n = 0, all = 0;
  without_effect();
  for (const char *const *p = __start_places; p < __stop_places; p++) n++, all += **p;
  int right = called(1) == 2 && n == 3 && all == 'f' + 'c' + 'p';
  right &= *where(1) == 5 && !where(0) && *in_array(2) == 3 && *kept[0] == 5 && *kept[1] == own;
  right &= hidden_function() == 9 && seen == 7;
  zeros[49999] = of_a_thread[1999] = 1, more_zeros.b[2999] = 2;
  right &= zeros[49998] + zeros[49999] + of_a_thread[1999] + more_zeros.b[2999] + more_zeros.a == 4;
  printf("%d bad\n", !right);
  return !right;
}
#endif
