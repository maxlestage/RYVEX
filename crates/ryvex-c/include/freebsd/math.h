/* math.h: provided by RYVEX for FreeBSD, in front of the header of its base
   system. The comparisons of C99 are builtins there for a compiler that says
   it is GCC; for another they read their operands several times. */
#include_next <math.h>

#ifdef isunordered
#undef isgreater
#define isgreater(x, y) __builtin_isgreater((x), (y))
#undef isgreaterequal
#define isgreaterequal(x, y) __builtin_isgreaterequal((x), (y))
#undef isless
#define isless(x, y) __builtin_isless((x), (y))
#undef islessequal
#define islessequal(x, y) __builtin_islessequal((x), (y))
#undef islessgreater
#define islessgreater(x, y) __builtin_islessgreater((x), (y))
#undef isunordered
#define isunordered(x, y) __builtin_isunordered((x), (y))
#endif
