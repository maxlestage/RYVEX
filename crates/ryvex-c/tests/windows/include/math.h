/* What the tests use of <math.h>. msvcrt.dll has the functions of C89; the
   tests take those of C99 from ucrtbase.dll. */
#ifndef TEST_MATH_H
#define TEST_MATH_H

#define HUGE_VAL (__builtin_huge_val())
#define INFINITY (__builtin_inff())
#define NAN (__builtin_nanf(""))
#define isnan(x) ((x) != (x))
#define isinf(x) ((x) == INFINITY || (x) == -INFINITY)
#define isfinite(x) (!isnan(x) && !isinf(x))

double sqrt(double);
double sin(double);
double cos(double);
double tan(double);
double asin(double);
double acos(double);
double atan(double);
double atan2(double, double);
double sinh(double);
double cosh(double);
double tanh(double);
double exp(double);
double log(double);
double log10(double);
double pow(double, double);
double floor(double);
double ceil(double);
double fabs(double);
double fmod(double, double);
double ldexp(double, int);
double frexp(double, int *);
double modf(double, double *);
float sqrtf(float);
float sinf(float);
float cosf(float);
float powf(float, float);
float floorf(float);
float ceilf(float);

/* In ucrtbase.dll. */
double round(double);
double trunc(double);
double hypot(double, double);
double cbrt(double);
long lround(double);

#endif
