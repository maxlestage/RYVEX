/* sys/select.h for the GNU C library: the header of the library, and its
   checks of _FORTIFY_SOURCE, which it only includes for GCC and clang
   (provided by RYVEX, see <sys/cdefs.h>). */
#include_next <sys/select.h>

#if defined _SYS_SELECT_H && defined __RYVEX_GLIBC_FORTIFY && __USE_FORTIFY_LEVEL > 0 \
    && !defined __FD_ELT_CHECKED
# define __FD_ELT_CHECKED 1
# include <bits/select2.h>
#endif
