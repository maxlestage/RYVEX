/* Functions that do not return, though they are said to have a result. Linked
 * with -DOTHER; the argument chooses which one ends the program. */
#include <stdlib.h>
#ifdef OTHER
long stop(int x) { exit(40 + x); }
struct big { long a[5]; } stop_big(int x) { exit(50 + x); }
__int128 stop_wide(int x) { exit(60 + x); }
double stop_double(int x) { exit(70 + x); }
#else
#include <stdio.h>
struct big { long a[5]; };
__attribute__((noreturn)) extern long stop(int);
__attribute__((noreturn)) extern struct big stop_big(int);
__attribute__((noreturn)) extern __int128 stop_wide(int);
__attribute__((noreturn)) extern double stop_double(int);
long f(int x) { switch (x) { case 1: return stop(1); case 2: return stop(2) + 1; case 3: return x; } return x ? stop(3) : 7; }
struct big g(int x) { struct big b = {{1}}; if (x) b = stop_big(x); return x > 5 ? stop_big(4) : b; }
__int128 w(int x) { return x ? stop_wide(x) + 3 : 9; }
double d(int x) { double y = x && stop_double(x) > 2; for (int i = 0; i < x; i++) y += stop_double(i); return y; }
int main(int c, char **v) { printf("%ld %ld %ld %d %g\n", f(3), f(0), g(0).a[0], (int)w(0), d(0)); fflush(stdout); return c > 1 ? f(atoi(v[1])) : 0; }
#endif
