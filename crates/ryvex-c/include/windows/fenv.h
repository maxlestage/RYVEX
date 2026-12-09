/* fenv.h for Windows (x86-64, ARM64): provided by RYVEX, for msvcrt.dll.

   The library has three functions for the floating-point environment:
   _controlfp reads and writes the control word (the rounding, the
   exceptions that trap), _statusfp reads the exceptions raised and _clearfp
   clears them all. Those of C are defined here over them.

   Nothing in the library raises an exception without computing: an
   operation that raises it is computed. So raising FE_OVERFLOW or
   FE_UNDERFLOW also raises FE_INEXACT, which C allows in feraiseexcept;
   but fesetexceptflag, fesetenv, feupdateenv and feclearexcept, which put
   exceptions back, raise FE_INEXACT with these two as well. */
#ifndef __RYVEX_FENV_H
#define __RYVEX_FENV_H

/* The bits of the library for the exceptions. */
#define FE_INEXACT 0x01
#define FE_UNDERFLOW 0x02
#define FE_OVERFLOW 0x04
#define FE_DIVBYZERO 0x08
#define FE_INVALID 0x10
#define FE_ALL_EXCEPT 0x1f

/* Its bits for the rounding, in the control word. */
#define FE_TONEAREST 0x000
#define FE_DOWNWARD 0x100
#define FE_UPWARD 0x200
#define FE_TOWARDZERO 0x300

typedef unsigned int fexcept_t;

typedef struct {
    unsigned int __control;
    unsigned int __status;
} fenv_t;

/* The environment a program starts with: no address, the functions know
   it. */
#define FE_DFL_ENV ((const fenv_t *)0)

unsigned int _controlfp(unsigned int, unsigned int);
unsigned int _statusfp(void);
unsigned int _clearfp(void);
double _copysign(double, double);
int _finite(double);

/* Every bit of the control word _controlfp may change on x86-64: the
   exceptions that do not trap and the rounding. */
#define __RYVEX_FE_CONTROL 0x0008031f
/* The control word a program starts with: no exception traps. */
#define __RYVEX_FE_DEFAULT 0x0008001f

static inline int fetestexcept(int excepts) {
    return (int)_statusfp() & excepts & FE_ALL_EXCEPT;
}

/* The operands come from the library and the results go to it, so that
   the operations are computed when the program runs. */
static inline int feraiseexcept(int excepts) {
    volatile double zero = _copysign(0.0, 1.0), one = _copysign(1.0, 1.0);
    volatile double large = _copysign(1.0e300, 1.0), small = _copysign(1.0e-300, 1.0);
    if (excepts & FE_INVALID) _finite(zero / zero);
    if (excepts & FE_DIVBYZERO) _finite(one / zero);
    if (excepts & FE_OVERFLOW) _finite(large * large);
    if (excepts & FE_UNDERFLOW) _finite(small * small);
    if (excepts & FE_INEXACT) _finite(one / (one + one + one));
    return 0;
}

static inline int feclearexcept(int excepts) {
    int raised = (int)_clearfp() & FE_ALL_EXCEPT;
    return feraiseexcept(raised & ~excepts);
}

static inline int fegetexceptflag(fexcept_t *flags, int excepts) {
    *flags = _statusfp() & (unsigned)excepts & FE_ALL_EXCEPT;
    return 0;
}

static inline int fesetexceptflag(const fexcept_t *flags, int excepts) {
    int raised = (int)_clearfp() & FE_ALL_EXCEPT;
    excepts &= FE_ALL_EXCEPT;
    return feraiseexcept((raised & ~excepts) | ((int)*flags & excepts));
}

static inline int fegetround(void) {
    return (int)(_controlfp(0, 0) & 0x300);
}

static inline int fesetround(int round) {
    if (round & ~0x300) return 1;
    _controlfp((unsigned)round, 0x300);
    return 0;
}

static inline int fegetenv(fenv_t *env) {
    env->__control = _controlfp(0, 0);
    env->__status = _statusfp();
    return 0;
}

static inline int fesetenv(const fenv_t *env) {
    _clearfp();
    _controlfp(env ? env->__control : __RYVEX_FE_DEFAULT, __RYVEX_FE_CONTROL);
    return env ? feraiseexcept((int)env->__status & FE_ALL_EXCEPT) : 0;
}

/* Keeps the environment, then clears the exceptions and lets none trap. */
static inline int feholdexcept(fenv_t *env) {
    fegetenv(env);
    _clearfp();
    _controlfp(__RYVEX_FE_DEFAULT, 0x0008001f);
    return 0;
}

static inline int feupdateenv(const fenv_t *env) {
    int raised = (int)_statusfp() & FE_ALL_EXCEPT;
    fesetenv(env);
    return feraiseexcept(raised);
}

#endif
