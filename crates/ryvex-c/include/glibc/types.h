/* sys/types.h for the GNU C library: the header of the library, where
   register_t is the integer of a register, as it is for GCC and clang
   (`mode(__word__)`): the library makes it an int for another compiler
   (provided by RYVEX, in front of the headers of the system). */
#include <features.h>

#if defined __GLIBC__ && defined __USE_MISC && defined __LP64__ && !defined _SYS_TYPES_H
# define register_t __ryvex_int_register_t
# include_next <sys/types.h>
# undef register_t
typedef long int register_t;
#else
# include_next <sys/types.h>
#endif
