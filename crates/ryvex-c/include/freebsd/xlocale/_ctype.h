/* xlocale/_ctype.h: provided by RYVEX for FreeBSD, in front of the header of
   its base system. That header names _RuneLocale, the type <runetype.h>
   defines, which FreeBSD's <_ctype.h> reads only for a compiler that says
   it is GCC. RYVEX does not: <ctype.h> then calls the functions of the C
   library (__sbistype and the like). <runetype.h> is read first here; its
   inline function, which reads a thread-local variable, is not used. */
#include <runetype.h>
#include_next <xlocale/_ctype.h>
