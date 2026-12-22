/* math.h for the GNU C library: the header of the library, and the
   type-generic macros of C99 it gives GCC and clang (provided by RYVEX, in
   front of the headers of the system). For another compiler it calls
   functions of the library, whose results differ (`signbit` gives 8 or 128
   where the builtins give 1) and which are not constants, and its `NAN` is
   a division, which raises an exception where the program accesses the
   environment of floats. */
#include_next <math.h>

/* In the header of glibc, whole (`__USE_ISOC99` is of its <features.h>),
   for the editions of C that have these macros. */
#if defined _MATH_H && defined __USE_ISOC99
# undef NAN
# define NAN (__builtin_nanf (""))
# undef fpclassify
# define fpclassify(x) __builtin_fpclassify (FP_NAN, FP_INFINITE,	      \
     FP_NORMAL, FP_SUBNORMAL, FP_ZERO, x)
# undef signbit
# define signbit(x) __builtin_signbit (x)
# undef isfinite
# define isfinite(x) __builtin_isfinite (x)
# undef isnormal
# define isnormal(x) __builtin_isnormal (x)
# undef isnan
# define isnan(x) __builtin_isnan (x)
# undef isinf
# define isinf(x) __builtin_isinf_sign (x)
# undef isgreater
# define isgreater(x, y) __builtin_isgreater (x, y)
# undef isgreaterequal
# define isgreaterequal(x, y) __builtin_isgreaterequal (x, y)
# undef isless
# define isless(x, y) __builtin_isless (x, y)
# undef islessequal
# define islessequal(x, y) __builtin_islessequal (x, y)
# undef islessgreater
# define islessgreater(x, y) __builtin_islessgreater (x, y)
# undef isunordered
# define isunordered(x, y) __builtin_isunordered (x, y)
#endif
