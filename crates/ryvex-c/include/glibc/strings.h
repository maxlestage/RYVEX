/* strings.h for the GNU C library: the header of the library, and its
   checks of _FORTIFY_SOURCE, which it only includes for GCC and clang
   (provided by RYVEX, see <sys/cdefs.h>). */
#include_next <strings.h>

#if defined _STRINGS_H && defined __RYVEX_GLIBC_FORTIFY && __USE_FORTIFY_LEVEL > 0 \
    && defined __fortify_function && (defined __USE_MISC || !defined __USE_XOPEN2K8)
# include <bits/strings_fortified.h>
#endif
