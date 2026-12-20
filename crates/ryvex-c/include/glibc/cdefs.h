/* sys/cdefs.h for the GNU C library: the header of the library, then what
   its headers need for _FORTIFY_SOURCE that it only gives GCC and clang
   (provided by RYVEX, in front of the headers of the system). The level
   is that of _FORTIFY_SOURCE when the unit is optimized (__OPTIMIZE__),
   as with clang; the checks are those of clang: the macros of the printf
   family, the inline functions of the others, but not those that need
   __builtin_va_arg_pack (open). */
#include_next <sys/cdefs.h>

/* Once the header of the library is read whole: it may be inside it
   here, when it includes <features.h>, which includes it. */
#if defined __glibc_objsize0 && !defined __RYVEX_GLIBC_FORTIFY
#define __RYVEX_GLIBC_FORTIFY 1

/* Those that RYVEX's own __REDIRECT makes, as with GCC and clang. */
#ifndef __REDIRECT_FORTIFY
# define __REDIRECT_FORTIFY __REDIRECT
#endif
#ifndef __REDIRECT_FORTIFY_NTH
# define __REDIRECT_FORTIFY_NTH __REDIRECT_NTH
#endif

#if defined _FORTIFY_SOURCE && _FORTIFY_SOURCE > 0 && defined __OPTIMIZE__ \
    && __OPTIMIZE__ > 0 && __USE_FORTIFY_LEVEL == 0
# undef __USE_FORTIFY_LEVEL
# if _FORTIFY_SOURCE > 2
#  define __USE_FORTIFY_LEVEL 3
#  undef __glibc_objsize0
#  undef __glibc_objsize
#  define __glibc_objsize0(__o) __builtin_dynamic_object_size (__o, 0)
#  define __glibc_objsize(__o) __builtin_dynamic_object_size (__o, 1)
# elif _FORTIFY_SOURCE > 1
#  define __USE_FORTIFY_LEVEL 2
# else
#  define __USE_FORTIFY_LEVEL 1
# endif

# define __glibc_safe_len_cond(__l, __s, __osz) ((__l) <= (__osz) / (__s))
# define __glibc_unsigned_or_positive(__l) \
  ((__typeof (__l)) 0 < (__typeof (__l)) -1 \
   || (__builtin_constant_p (__l) && (__l) > 0))
# define __glibc_safe_or_unknown_len(__l, __s, __osz) \
  ((__builtin_constant_p (__osz) && (__osz) == (__SIZE_TYPE__) -1) \
   || (__glibc_unsigned_or_positive (__l) \
       && __builtin_constant_p (__glibc_safe_len_cond ((__SIZE_TYPE__) (__l), \
						       (__s), (__osz))) \
       && __glibc_safe_len_cond ((__SIZE_TYPE__) (__l), (__s), (__osz))))
# define __glibc_unsafe_len(__l, __s, __osz) \
  (__glibc_unsigned_or_positive (__l) \
   && __builtin_constant_p (__glibc_safe_len_cond ((__SIZE_TYPE__) (__l), \
						   __s, __osz)) \
   && !__glibc_safe_len_cond ((__SIZE_TYPE__) (__l), __s, __osz))
# define __glibc_fortify(f, __l, __s, __osz, ...) \
  (__glibc_safe_or_unknown_len (__l, __s, __osz) \
   ? __ ## f ## _alias (__VA_ARGS__) \
   : (__glibc_unsafe_len (__l, __s, __osz) \
      ? __ ## f ## _chk_warn (__VA_ARGS__, __osz) \
      : __ ## f ## _chk (__VA_ARGS__, __osz)))
# define __glibc_fortify_n(f, __l, __s, __osz, ...) \
  (__glibc_safe_or_unknown_len (__l, __s, __osz) \
   ? __ ## f ## _alias (__VA_ARGS__) \
   : (__glibc_unsafe_len (__l, __s, __osz) \
      ? __ ## f ## _chk_warn (__VA_ARGS__, (__osz) / (__s)) \
      : __ ## f ## _chk (__VA_ARGS__, (__osz) / (__s))))

/* Inlined where they are called, never the external definition. */
# undef __fortify_function
# define __fortify_function extern __inline __attribute__ ((__always_inline__)) \
  __attribute__ ((__gnu_inline__)) __attribute__ ((__artificial__))
# undef __warnattr
# define __warnattr(msg) __attribute__ ((__warning__ (msg)))
#endif

#endif
