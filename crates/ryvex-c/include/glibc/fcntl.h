/* fcntl.h for the GNU C library: the header of the library, which checks the
   calls of open and openat with _FORTIFY_SOURCE where the compiler has
   __builtin_va_arg_pack. The headers of the library know it by the version
   of GCC, so they are told here, not in <sys/cdefs.h>: their other
   functions that would use it are the printf family, whose macros see more
   of the objects (provided by RYVEX). */
#include <features.h>

#if defined __GLIBC__ && defined __USE_FORTIFY_LEVEL && __USE_FORTIFY_LEVEL > 0 && !defined __va_arg_pack_len
# define __RYVEX_VA_ARG_PACK 1
# define __va_arg_pack() __builtin_va_arg_pack ()
# define __va_arg_pack_len() __builtin_va_arg_pack_len ()
#endif

#include_next <fcntl.h>

#ifdef __RYVEX_VA_ARG_PACK
# undef __RYVEX_VA_ARG_PACK
# undef __va_arg_pack
# undef __va_arg_pack_len
#endif
