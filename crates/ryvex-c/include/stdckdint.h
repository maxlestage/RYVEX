/* stdckdint.h: provided by RYVEX for its C front-end. The arithmetic of
   C23 that says whether the result fits: ckd_add(&r, a, b) stores a + b,
   wrapped to the type of r, and is true when it did not fit. */
#ifndef __RYVEX_STDCKDINT_H
#define __RYVEX_STDCKDINT_H
#define __STDC_VERSION_STDCKDINT_H__ 202311L
#define ckd_add(R, A, B) ((_Bool)__builtin_add_overflow((A), (B), (R)))
#define ckd_sub(R, A, B) ((_Bool)__builtin_sub_overflow((A), (B), (R)))
#define ckd_mul(R, A, B) ((_Bool)__builtin_mul_overflow((A), (B), (R)))
#endif
