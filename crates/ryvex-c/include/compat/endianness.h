/* bits/endianness.h for a target compiled with the headers of the C library
   of another architecture (the host's), when the target has none: the byte
   order is the one the compiler says, for <endian.h>. */
#ifndef _BITS_ENDIANNESS_H
#define _BITS_ENDIANNESS_H 1
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define __BYTE_ORDER __BIG_ENDIAN
#else
#define __BYTE_ORDER __LITTLE_ENDIAN
#endif
#endif
